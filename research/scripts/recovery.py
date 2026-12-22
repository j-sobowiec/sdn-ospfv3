import csv
import json
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

log = Path(sys.argv[1])

def stamp():
    return datetime.now().astimezone().isoformat(
        timespec="milliseconds"
    )

def vty(container, *commands):
    cmd = ["docker", "exec", container, "vtysh"]
    for command in commands:
        cmd.extend(["-c", command])
    return subprocess.check_output(
        cmd, text=True, timeout=5
    )

def state(container, neighbor):
    data = json.loads(
        vty(container, "show ipv6 ospf6 neighbor json")
    )
    return next(
        (n["state"] for n in data["neighbors"]
         if n["neighborId"] == neighbor),
        "Absent"
    )

def passive(enabled):
    vty("mn.r1", "configure terminal",
        "interface r1-eth2",
        "ipv6 ospf6 passive" if enabled
        else "no ipv6 ospf6 passive")

with open(sys.argv[2], "x", newline="") as output:
    writer = csv.writer(output)
    writer.writerow(["trial", "event", "timestamp"])

    def mark(trial, event):
        ts = stamp()
        writer.writerow([trial, event, ts])
        output.flush()
        print(trial, event, ts, flush=True)

    for trial in range(1, 11):
        assert state("mn.r1", "10.10.10.10") == "Full"
        assert state("mn.r2", "11.11.11.11") == "Full"

        offset = log.stat().st_size
        mark(trial, "disable_begin")

        try:
            passive(True)
            mark(trial, "disable_end")
            time.sleep(45)

            assert state("mn.r1", "10.10.10.10") == "Absent"
            assert state("mn.r2", "11.11.11.11") == "Full"

            with log.open("rb") as f:
                f.seek(offset)
                assert b"neighbor 1.1.1.1 dead; adjacency reset" in f.read()

        finally:
            mark(trial, "restore_begin")
            passive(False)
            mark(trial, "restore_end")

        deadline = time.monotonic() + 60

        while state("mn.r1", "10.10.10.10") != "Full":
            if time.monotonic() > deadline:
                raise RuntimeError("Brak Full po odtworzeniu")
            time.sleep(1)

        assert state("mn.r2", "11.11.11.11") == "Full"
        mark(trial, "trial_complete")
        time.sleep(10)

    print("Zakonczono 10 prob.", flush=True)
