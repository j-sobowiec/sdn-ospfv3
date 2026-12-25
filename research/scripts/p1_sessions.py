#!/usr/bin/env python3
"""P1: three independent, short sessions; run as sudo with the original project.
No project files are changed. Only the six predefined windows enter the summaries.
"""
import argparse
import csv
import hashlib
import json
import math
import os
import pwd
import re
import shutil
import signal
import statistics
import subprocess as sp
import sys
import time
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

TZ = ZoneInfo("Europe/Warsaw")
REFERENCE = "96b9d97d45f116666ec04b205b50bc7dadbd0e98"
FRR_IMAGE = "frrouting/frr:latest"
FRR_DIGEST = "sha256:990e83490108b686fd6df3b1cafa6bdbb2714acb00eedb9a89693946f46f45ce"
SOURCE_FILES = ("run_ryu.py", "controller.py", "peer.py", "packets.py",
                "config.py", "topology.py")
PHASES = ("idle", "initial", "stable_two", "stable_one",
          "openflow_recovery", "ospf_recovery")
FIXED = {"idle": 60, "stable_two": 120, "stable_one": 120}
CONTROLLER = "tcp:127.0.0.1:6653"
os.environ.update(LC_ALL="C", TZ="Europe/Warsaw")
time.tzset()


def stamp(t=None):
    return datetime.fromtimestamp(time.time() if t is None else t, TZ).isoformat(
        timespec="milliseconds")


def command(args, timeout=15):
    return sp.check_output(args, text=True, stderr=sp.STDOUT, timeout=timeout)


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def wait_until(predicate, seconds, what, delay=0.25, alive=None):
    deadline = time.monotonic() + seconds
    while True:
        if alive:
            alive()
        result = predicate()
        if result:
            return result
        if time.monotonic() >= deadline:
            raise RuntimeError("Timeout: " + what)
        time.sleep(delay)


def listening():
    return bool(command(["ss", "-H", "-ltn", "sport = :6653"]).strip())


def check_clean():
    names = command(["docker", "ps", "-a", "--format", "{{.Names}}"]).splitlines()
    bridges = command(["ovs-vsctl", "list-br"]).splitlines()
    require(not {"mn.r1", "mn.r2", "mn.r3"}.intersection(names),
            "Containernet containers already exist; stop the old topology first.")
    require(not {"s1", "s2"}.intersection(bridges),
            "OVS s1/s2 already exist; stop the old topology first.")
    require(not listening(), "TCP port 6653 is already in use.")


def git(repo, *args):
    return command(["git", "-c", f"safe.directory={repo}", "-C", str(repo), *args]).strip()


def preflight(repo, venv, logconf):
    require(os.geteuid() == 0 and os.environ.get("SUDO_USER") not in (None, "root"),
            "Run with sudo from the regular experiment user.")
    for name in ("pidstat", "stdbuf", "docker", "ovs-vsctl", "ss", "git"):
        require(shutil.which(name), "Missing program: " + name)
    require((venv / "bin/python3").is_file(), "Ryu venv not found: " + str(venv))
    require(logconf.is_file(), "Original logging.conf not found.")
    require(hashlib.sha256(logconf.read_bytes()).hexdigest() ==
            "a8e2cc020a10ef364de1af412bffd3824105f2efe5b33fd885afd85b26e3c5cf",
            "logging.conf differs from the original experiment archive.")
    git(repo, "cat-file", "-e", REFERENCE + "^{commit}")
    source_hashes = {}
    for filename in SOURCE_FILES:
        expected = git(repo, "rev-parse", REFERENCE + ":" + filename)
        actual = git(repo, "hash-object", "--no-filters", filename)
        require(expected == actual, "Source differs from tested revision: " + filename)
        source_hashes[filename] = actual
    img = json.loads(command(["docker", "image", "inspect", FRR_IMAGE]))[0]
    require(img["Id"] == FRR_DIGEST or any(
        d.endswith("@" + FRR_DIGEST) for d in (img.get("RepoDigests") or [])),
        "FRRouting image differs from the original experiment. Do not pull latest.")
    check_clean()
    return {
        "reference_commit": REFERENCE, "git_head": git(repo, "rev-parse", "HEAD"),
        "source_blob_hashes": source_hashes, "git_status": git(repo, "status", "--short"),
        "frr_image_id": img["Id"], "frr_repo_digests": img.get("RepoDigests"),
        "logging_sha256": hashlib.sha256(logconf.read_bytes()).hexdigest(),
        "script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "timezone": str(TZ), "uname": command(["uname", "-a"]).strip(),
        "os_release": Path("/etc/os-release").read_text(),
        "cpu": command(["lscpu"]), "memory": command(["free", "-b"]),
        "pidstat_version": command(["pidstat", "-V"]),
        "ovs_version": command(["ovs-vsctl", "--version"]),
        "docker_version": command(["docker", "--version"]),
        "python_system": sys.version,
        "containernet_package": command([sys.executable, "-c",
            "import importlib.metadata as m; print(m.version('mininet'))"]).strip(),
        "python_ryu": command([str(venv / "bin/python3"), "--version"]).strip(),
        "ryu_packages": command([str(venv / "bin/python3"), "-m", "pip",
                                 "list", "--format=freeze"], timeout=30),
    }


def read_samples(path, pid):
    """Parse sysstat's horizontal header and use %CPU (without -I), RSS in KiB."""
    result = {}
    names = None
    for line in path.read_text(errors="replace").splitlines():
        parts = line.split()
        if len(parts) > 2 and parts[:2] == ["#", "Time"]:
            names = parts[1:]
        elif parts and parts[0].isdigit():
            require(names is not None, "pidstat header missing.")
            # A partially written last line may be ignored until the next read.
            if len(parts) < len(names):
                continue
            row = dict(zip(names, parts))
            require({"PID", "%CPU", "RSS"}.issubset(row), "Unexpected pidstat columns.")
            if int(row["PID"]) != pid:
                raise RuntimeError("pidstat reports an unexpected PID.")
            epoch = int(row["Time"])
            require(epoch not in result, "Duplicate timestamp in pidstat.")
            cpu = float(row["%CPU"])
            rss = int(row["RSS"]) / 1024.0
            require(math.isfinite(cpu) and cpu >= 0 and rss > 0,
                    "Invalid CPU or RSS sample.")
            result[epoch] = (cpu, rss)
    return result


def event_times(path, message, after=0):
    found = []
    for line in path.read_text(errors="replace").splitlines():
        if message not in line:
            continue
        try:
            t = datetime.strptime(line[:23], "%Y-%m-%d %H:%M:%S.%f").replace(
                tzinfo=TZ).timestamp()
        except ValueError:
            continue
        if t >= after:
            found.append(t)
    return found


def save_csv(path, fields, rows):
    with path.open("x", newline="") as file:
        w = csv.DictWriter(file, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def get_results(directory, pid):
    samples = read_samples(directory / "pidstat.log", pid)
    epochs = sorted(samples)
    require(epochs and epochs[-1] - epochs[0] + 1 == len(epochs),
            "Missing timestamps during the recorded session.")
    with (directory / "windows.csv").open(newline="") as file:
        windows = list(csv.DictReader(file))
    require(tuple(w["phase"] for w in windows) == PHASES,
            "Missing, duplicate, or unordered phase.")
    result = []
    last = -1
    for w in windows:
        start, end = int(w["first_epoch"]), int(w["last_epoch"])
        require(last < start <= end, "Overlapping or invalid windows.")
        require(all(t in samples for t in range(start, end + 1)),
                "Missing samples in phase " + w["phase"])
        last = end
        cpu, rss = zip(*(samples[t] for t in range(start, end + 1)))
        if w["phase"] in FIXED:
            require(len(cpu) == FIXED[w["phase"]], "Wrong stable window size.")
        result.append(dict(
            phase=w["phase"], samples=len(cpu), cpu_mean_pct=statistics.mean(cpu),
            cpu_max_pct=max(cpu), rss_mean_mib=statistics.mean(rss), rss_max_mib=max(rss)
        ))
    return result


def session(repo, output, venv, logconf, trial, metadata):
    check_clean()
    directory = output / f"session_{trial:02d}"
    directory.mkdir(exist_ok=False)
    user = pwd.getpwnam(os.environ["SUDO_USER"])
    groups = os.getgrouplist(user.pw_name, user.pw_gid)
    user_env = os.environ.copy()
    user_env.update(HOME=user.pw_dir, USER=user.pw_name, LOGNAME=user.pw_name,
                    VIRTUAL_ENV=str(venv),
                    PATH=str(venv / "bin") + ":" + user_env.get("PATH", ""))
    top_env = os.environ.copy()
    top_env["FRR_IMAGE"] = FRR_IMAGE
    ryu = top = sampler = None
    ryu_log = directory / "ryu.log"
    pid_log = directory / "pidstat.log"
    phases = []
    checks = (directory / "checks.log").open("x", buffering=1)
    events = (directory / "events.csv").open("x", newline="", buffering=1)
    ew = csv.writer(events)
    ew.writerow(["event", "timestamp"])
    (directory / "environment.json").write_text(json.dumps(metadata, indent=2))
    shutil.copyfile(logconf, directory / "logging.conf")
    shutil.copyfile(Path(__file__), directory / "p1_sessions.py")

    def mark(name, t=None):
        t = time.time() if t is None else t
        ew.writerow([name, stamp(t)])
        events.flush()
        print(f"session {trial} {name}: {stamp(t)}", flush=True)
        return t

    def checked(args, timeout=15):
        checks.write(f"\n{stamp()} $ {' '.join(args)}\n")
        try:
            result = command(args, timeout)
            checks.write(result)
            return result
        except sp.CalledProcessError as e:
            checks.write(e.output or "")
            raise

    def alive():
        for name, process in (("Ryu", ryu), ("topology", top), ("pidstat", sampler)):
            if process is not None and process.poll() is not None:
                raise RuntimeError(f"{name} exited with status {process.returncode}.")

    def log_event(message, after, timeout=90):
        t = wait_until(lambda: next(iter(event_times(ryu_log, message, after)), None),
                       timeout, message, alive=alive)
        return t

    def neighbors():
        states = []
        for container, neighbor in (("mn.r1", "10.10.10.10"), ("mn.r2", "11.11.11.11")):
            data = json.loads(checked(["docker", "exec", container, "vtysh", "-c",
                                      "show ipv6 ospf6 neighbor json"], 5))
            states.append(next((n["state"] for n in data["neighbors"]
                                if n["neighborId"] == neighbor), "Absent"))
        return tuple(states)

    def verify_of(connected_s1=True):
        for bridge, expected in (("s1", connected_s1), ("s2", True)):
            raw = checked(["ovs-vsctl", "get", "Bridge", bridge, "controller"]).strip()
            ids = re.findall(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", raw)
            if not expected:
                require(not ids, "S1 controller was not removed.")
            else:
                require(len(ids) == 1, f"{bridge}: expected one primary controller.")
                require(checked(["ovs-vsctl", "get", "Controller", ids[0],
                                 "is_connected"]).strip() == "true",
                        f"{bridge}: OpenFlow not connected.")
                require(checked(["ovs-vsctl", "get", "Controller", ids[0],
                                 "target"]).strip().strip('"') == CONTROLLER,
                        f"{bridge}: unexpected controller address.")

    def confirm(wanted, connected_s1=True):
        wait_until(lambda: neighbors() == wanted, 30, "FRRouting states " + str(wanted),
                   delay=1, alive=alive)
        verify_of(connected_s1)
        mark("confirmed_" + "_".join(wanted))

    def sleep_seconds(seconds):
        # No FRRouting queries or status polling in stable windows.
        time.sleep(seconds)
        alive()

    def register(phase, start, end, a, b):
        require(bool(a <= b), "Invalid phase boundaries")
        require(not phases or int(phases[-1]["last_epoch"]) < a, "Overlapping windows.")
        # Let the final timestamp be written, even if pidstat samples at a
        # different fraction of the second. cpu samples have integer timestamps.
        sleep_seconds(max(0, b + 2 - time.time()))
        wait_until(lambda: all(t in read_samples(pid_log, ryu.pid)
                               for t in (a, b)), 5,
                   f"pidstat boundaries for {phase}", alive=alive)
        rows = read_samples(pid_log, ryu.pid)
        require(all(t in rows for t in range(a, b + 1)),
                "Missing sample in " + phase)
        phases.append(dict(phase=phase, trigger_timestamp=stamp(start),
                           end_timestamp=stamp(end), first_epoch=a, last_epoch=b,
                           samples=b-a+1))
        print(f"  {phase}: {b-a+1} samples ({a}..{b})", flush=True)

    def stable(phase, count):
        start = mark(phase + "_start")
        # Earliest whole nominal sampling interval certainly after the marker.
        a = math.floor(start) + 2
        b = a + count - 1
        register(phase, start, float(b), a, b)
        mark(phase + "_collected")

    def transient(phase, start, ack):
        mark(phase + "_ack", ack)
        # Keep the samples at the seconds containing each event, plus the
        # following sample to capture work after an integer-second timestamp.
        register(phase, start, ack, math.floor(start), math.floor(ack)+1)

    def stable_two_check():
        confirm(("Full", "Full"))

    def passive(enabled):
        checked(["docker", "exec", "mn.r1", "vtysh", "-c", "configure terminal",
                 "-c", "interface r1-eth2", "-c",
                 "ipv6 ospf6 passive" if enabled else "no ipv6 ospf6 passive"], 10)

    def start_sampler():
        return sp.Popen(["stdbuf", "-oL", "pidstat", "-H", "-h", "-u", "-r",
                         "-p", str(ryu.pid), "1"],
                        stdout=pid_log.open("x"), stderr=sp.STDOUT,
                        start_new_session=True)

    def terminate(process, sig=signal.SIGINT, timeout=20):
        if process is None or process.poll() is not None:
            return
        try:
            os.killpg(process.pid, sig)
            process.wait(timeout=timeout)
        except sp.TimeoutExpired:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=10)
            except sp.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait(timeout=10)

    success = False
    try:
        # Start the actual controller directly as the ordinary user, not the
        # sudo wrapper. ryu.pid is therefore exactly the PID measured.
        mark("ryu_start")
        with ryu_log.open("x") as rl:
            ryu = sp.Popen([str(venv / "bin/python3"), "-u", "run_ryu.py",
                            "--ofp-tcp-listen-port", "6653", "--log-config-file",
                            str(directory / "logging.conf"), "controller.py"],
                           cwd=repo, env=user_env, stdout=rl, stderr=sp.STDOUT,
                           start_new_session=True, user=user.pw_uid,
                           group=user.pw_gid, extra_groups=groups)
        (directory / "pid.txt").write_text(str(ryu.pid) + "\n")
        wait_until(listening, 20, "Ryu listen port", alive=alive)
        sampler = start_sampler()
        mark("pidstat_start")
        wait_until(lambda: bool(read_samples(pid_log, ryu.pid)), 10,
                   "first pidstat sample", alive=alive)

        # 1. Idle. No topology has been started.
        stable("idle", 60)
        require(not event_times(ryu_log, "[OPENFLOW][S1] connected;") and
                not event_times(ryu_log, "[OPENFLOW][S2] connected;"),
                "Unexpected switch connection during idle.")

        # 2. Initial establishment. Start at the first connected-switch log,
        # end at the later confirmation of local LSAs. Log topology launch
        # separately, without mixing its full startup delay into this phase.
        trigger = mark("topology_start")
        with (directory / "topology.log").open("x") as tl:
            top = sp.Popen([sys.executable, "-u", "topology.py"], cwd=repo,
                           env=top_env, stdin=sp.PIPE, stdout=tl, stderr=sp.STDOUT,
                           start_new_session=True)
        conn1 = log_event("[OPENFLOW][S1] connected;", trigger)
        conn2 = log_event("[OPENFLOW][S2] connected;", trigger)
        initial_start = mark("initial_connected", min(conn1, conn2))
        ack1 = log_event("[OSPF][S1] local LSAs acknowledged", trigger)
        ack2 = log_event("[OSPF][S2] local LSAs acknowledged", trigger)
        transient("initial", initial_start, max(ack1, ack2))
        stable_two_check()

        # 3. Two Full adjacencies, fixed stabilization delay.
        sleep_seconds(5)
        stable("stable_two", 120)
        require(neighbors() == ("Full", "Full"), "State changed in stable_two.")
        verify_of()

        # 4. Remove the controller configuration on S1; give FRR its Dead
        # Interval plus margin before recording 120 stable samples.
        disable = mark("openflow_disable_begin")
        checked(["ovs-vsctl", "del-controller", "s1"])
        mark("openflow_disable_end")
        log_event("[OPENFLOW][S1] disconnected", disable, timeout=15)
        sleep_seconds(45)
        confirm(("Absent", "Full"), connected_s1=False)
        stable("stable_one", 120)
        require(neighbors() == ("Absent", "Full"), "State changed in stable_one.")
        verify_of(False)

        # 5. Restore controller configuration. Include the whole intervention,
        # not just the log event that occurs after flows have been installed.
        trigger = mark("openflow_restore_begin")
        checked(["ovs-vsctl", "set-controller", "s1", CONTROLLER])
        mark("openflow_restore_end")
        log_event("[OPENFLOW][S1] reconnected;", trigger, timeout=30)
        ack = log_event("[OSPF][S1] local LSAs acknowledged", trigger)
        transient("openflow_recovery", trigger, ack)
        stable_two_check()
        checked(["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", "s1"])
        sleep_seconds(10)

        # 6. Suppress OSPF on R1 while both OpenFlow connections remain up.
        disable = mark("ospf_disable_begin")
        passive(True)
        mark("ospf_disable_end")
        sleep_seconds(45)
        log_event("[OSPF][S1] neighbor 1.1.1.1 dead; adjacency reset", disable,
                  timeout=15)
        confirm(("Absent", "Full"))
        trigger = mark("ospf_restore_begin")
        passive(False)
        mark("ospf_restore_end")
        ack = log_event("[OSPF][S1] local LSAs acknowledged", trigger)
        transient("ospf_recovery", trigger, ack)
        stable_two_check()
        mark("measurements_end")

        # A session is rejected if the unaffected peer restarted, or if an
        # additional disruption/reset occurred. Initial discovery is expected.
        require(len(event_times(ryu_log, "[OPENFLOW][S1] disconnected")) == 1,
                "Unexpected S1 OpenFlow disconnect count.")
        require(len(event_times(ryu_log, "[OPENFLOW][S1] reconnected;")) == 1,
                "Unexpected S1 OpenFlow reconnect count.")
        require(len(event_times(ryu_log, "[OSPF][S1] neighbor 1.1.1.1 dead; adjacency reset")) == 1,
                "Unexpected S1 dead-neighbor reset count.")
        require(len(event_times(ryu_log, "[OSPF][S1] Hello: discovered neighbor 1.1.1.1")) == 3,
                "Expected three S1 discoveries.")
        require(len(event_times(ryu_log, "[OSPF][S2] Hello: discovered neighbor 2.2.2.2")) == 1,
                "S2 did not maintain its initial adjacency.")
        require(not event_times(ryu_log, "[OPENFLOW][S2] disconnected") and
                not event_times(ryu_log, "[OPENFLOW][S2] reconnected;") and
                not event_times(ryu_log, "[OSPF][S2] neighbor 2.2.2.2 dead; adjacency reset"),
                "S2 was unexpectedly interrupted.")
        save_csv(directory / "windows.csv", list(phases[0]), phases)
        # Stop measurement before shutting down the topology.
        terminate(sampler)
        sampler = None
        rows = get_results(directory, ryu.pid)
        save_csv(directory / "session_summary.csv", list(rows[0]), rows)
        success = True

    finally:
        try:
            try:
                terminate(sampler)
            finally:
                try:
                    if top is not None and top.poll() is None:
                        try:
                            top.stdin.write(b"exit\n")
                            top.stdin.flush()
                            top.wait(timeout=45)
                        except (BrokenPipeError, sp.TimeoutExpired):
                            terminate(top, timeout=45)
                finally:
                    terminate(ryu)
            check_clean()
            mark("teardown_complete")
        except Exception as e:
            success = False
            (directory / "cleanup_error.txt").write_text(str(e))
            raise
        finally:
            checks.close()
            events.close()
            if success:
                (directory / "COMPLETE").write_text(stamp() + "\n")
            else:
                (directory / "INCOMPLETE").write_text(stamp() + "\n")
            for p in directory.iterdir():
                os.chown(p, user.pw_uid, user.pw_gid)
            os.chown(directory, user.pw_uid, user.pw_gid)

    print(f"Completed session {trial}: {directory}", flush=True)


def summarize(output):
    """Equal session weights. Recompute from raw data, never from rounded tables."""
    data = {}
    all_rows = []
    metadata = []
    for i in (1, 2, 3):
        path = output / f"session_{i:02d}"
        require((path / "COMPLETE").is_file() and not (path / "INCOMPLETE").exists(),
                f"Session {i} is not complete.")
        metadata.append(json.loads((path / "environment.json").read_text()))
        pid = int((path / "pid.txt").read_text())
        data[i] = {r["phase"]: r for r in get_results(path, pid)}
        all_rows.extend(dict(session=i, **r) for r in data[i].values())
    for key in ("reference_commit", "source_blob_hashes", "frr_image_id",
                "logging_sha256", "script_sha256", "pidstat_version",
                "ovs_version", "docker_version", "python_ryu", "ryu_packages",
                "containernet_package", "python_system", "uname", "os_release"):
        require(all(m[key] == metadata[0][key] for m in metadata),
                "Session metadata differ: " + key)
    rows = []
    for phase in PHASES:
        values = [data[i][phase] for i in (1, 2, 3)]
        rows.append(dict(phase=phase, sessions=3,
                         samples_total=sum(r["samples"] for r in values),
                         samples_s1=values[0]["samples"], samples_s2=values[1]["samples"],
                         samples_s3=values[2]["samples"],
                         cpu_mean_pct=statistics.mean(r["cpu_mean_pct"] for r in values),
                         cpu_max_pct=max(r["cpu_max_pct"] for r in values),
                         rss_mean_mib=statistics.mean(r["rss_mean_mib"] for r in values),
                         rss_max_mib=max(r["rss_max_mib"] for r in values)))
    save_csv(output / "per_session_summary.csv", list(all_rows[0]), all_rows)
    save_csv(output / "resources_summary_3sessions.csv", list(rows[0]), rows)
    print("phase | samples | mean CPU (%) | max CPU (%) | mean RSS (MiB) | max RSS (MiB)")
    for r in rows:
        print(f"{r['phase']} | {r['samples_total']} | {r['cpu_mean_pct']:.4f} | "
              f"{r['cpu_max_pct']:.2f} | {r['rss_mean_mib']:.3f} | {r['rss_max_mib']:.3f}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    run = sub.add_parser("run")
    run.add_argument("--repo", type=Path, required=True)
    run.add_argument("--output", type=Path, required=True)
    run.add_argument("--venv", type=Path, default=None)
    run.add_argument("--logging", type=Path, default=None)
    run.add_argument("--trials", type=int, nargs="+", choices=(1, 2, 3), required=True)
    calc = sub.add_parser("summarize")
    calc.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if args.action == "summarize":
        summarize(output)
        return
    repo = args.repo.resolve()
    venv = (args.venv or repo.parent / "ryu-env").resolve()
    logconf = (args.logging or output.parent / "logging.conf").resolve()
    require(len(set(args.trials)) == len(args.trials), "Duplicate trial numbers.")
    meta = preflight(repo, venv, logconf)
    output.mkdir(parents=True, exist_ok=True)
    user = pwd.getpwnam(os.environ["SUDO_USER"])
    os.chown(output, user.pw_uid, user.pw_gid)
    for i in args.trials:
        require(not (output / f"session_{i:02d}").exists(),
                f"Session directory already exists for trial {i}. No overwrite.")
    for i in args.trials:
        session(repo, output, venv, logconf, i, meta)
        time.sleep(3)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, sp.SubprocessError, OSError, ValueError, KeyError) as e:
        print(f"P1 stopped: {e}", file=sys.stderr)
        sys.exit(1)
