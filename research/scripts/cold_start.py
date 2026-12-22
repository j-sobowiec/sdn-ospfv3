import csv
import json
import os
import signal
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

repo = Path(sys.argv[1])
out = Path(sys.argv[2])
user = os.environ["SUDO_USER"]
python_ryu = repo.parent / "ryu-env/bin/python3"
logging_config = out.parent.parent / "logging.conf"

def stamp():
    return datetime.now().astimezone().isoformat(
        timespec="milliseconds"
    )

def listening():
    return bool(subprocess.check_output(
        ["ss", "-H", "-ltn", "sport = :6653"],
        text=True
    ).strip())

def check_clean():
    names = subprocess.check_output(
        ["docker", "ps", "-a", "--format", "{{.Names}}"],
        text=True
    ).splitlines()
    bridges = subprocess.check_output(
        ["ovs-vsctl", "list-br"], text=True
    ).splitlines()

    if any(n in names for n in ["mn.r1", "mn.r2", "mn.r3"]):
        raise RuntimeError("Pozostaly kontenery topologii")
    if any(n in bridges for n in ["s1", "s2"]):
        raise RuntimeError("Pozostaly przelaczniki topologii")
    if listening():
        raise RuntimeError("Port 6653 jest zajety")

def state(container, neighbor):
    try:
        result = subprocess.check_output(
            ["docker", "exec", container, "vtysh", "-c",
             "show ipv6 ospf6 neighbor json"],
            text=True, stderr=subprocess.DEVNULL, timeout=3
        )
        return next(
            (n["state"] for n in json.loads(result)["neighbors"]
             if n["neighborId"] == neighbor),
            "Absent"
        )
    except (subprocess.SubprocessError, ValueError, KeyError):
        return "Unavailable"

with open(out / "events.csv", "x", newline="") as events:
    writer = csv.writer(events)
    writer.writerow(["trial", "event", "timestamp"])

    def mark(trial, event):
        ts = stamp()
        writer.writerow([trial, event, ts])
        events.flush()
        print(trial, event, ts, flush=True)

    for trial in range(1, 6):
        check_clean()
        ryu = top = None

        with open(out / f"ryu_{trial}.log", "w") as rl, \
             open(out / f"topology_{trial}.log", "w") as tl:

            try:
                mark(trial, "ryu_start")
                ryu = subprocess.Popen(
                    ["sudo", "-H", "-u", user, str(python_ryu),
                     "-u", "run_ryu.py",
                     "--ofp-tcp-listen-port", "6653",
                     "--log-config-file", str(logging_config),
                     "controller.py"],
                    cwd=repo, stdout=rl,
                    stderr=subprocess.STDOUT,
                    start_new_session=True
                )

                deadline = time.monotonic() + 15
                while not listening():
                    if ryu.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError("Ryu nie uruchomil sie")
                    time.sleep(0.2)

                mark(trial, "topology_start")
                top = subprocess.Popen(
                    [sys.executable, "-u", "topology.py"],
                    cwd=repo, stdin=subprocess.PIPE,
                    stdout=tl, stderr=subprocess.STDOUT,
                    start_new_session=True
                )

                deadline = time.monotonic() + 90
                while True:
                    if top.poll() is not None:
                        raise RuntimeError("Topologia zakonczyla sie")
                    if state("mn.r1", "10.10.10.10") == "Full" and \
                       state("mn.r2", "11.11.11.11") == "Full":
                        break
                    if time.monotonic() > deadline:
                        raise RuntimeError("Nie osiagnieto Full")
                    time.sleep(0.5)

                mark(trial, "both_full")
                time.sleep(5)

            finally:
                try:
                    if top and top.poll() is None:
                        try:
                            top.stdin.write(b"exit\n")
                            top.stdin.flush()
                            top.wait(timeout=45)
                        except (BrokenPipeError, subprocess.TimeoutExpired):
                            top.send_signal(signal.SIGINT)
                            top.wait(timeout=45)
                finally:
                    if ryu and ryu.poll() is None:
                        os.killpg(ryu.pid, signal.SIGINT)
                        ryu.wait(timeout=15)

                mark(trial, "trial_end")

        check_clean()
        time.sleep(3)

    print("Zakonczono 5 prob.", flush=True)
