import csv
import json
import subprocess
import sys
import threading
import time
from datetime import datetime

targets = [
    ("mn.r1", "10.10.10.10"),
    ("mn.r2", "11.11.11.11"),
]

stop = threading.Event()
lock = threading.Lock()

def timestamp():
    return datetime.now().astimezone().isoformat(
        timespec="milliseconds"
    )

def monitor(container, neighbor, writer, output):
    previous = None

    while not stop.is_set():
        begin = time.monotonic()
        started = timestamp()
        state = "Unavailable"

        try:
            result = subprocess.run(
                ["docker", "exec", container, "vtysh", "-c",
                 "show ipv6 ospf6 neighbor json"],
                capture_output=True, text=True, timeout=2
            )

            if result.returncode == 0:
                data = json.loads(result.stdout)
                state = next(
                    (n["state"] for n in data["neighbors"]
                     if n["neighborId"] == neighbor),
                    "Absent"
                )
        except (ValueError, KeyError, subprocess.TimeoutExpired):
            pass

        ended = timestamp()

        with lock:
            writer.writerow(
                [started, ended, container, neighbor, state]
            )
            output.flush()

            if state != previous:
                print(ended, container, neighbor, state, flush=True)
                previous = state

        stop.wait(max(0, 0.25 - (time.monotonic() - begin)))

with open(sys.argv[1], "x", newline="") as output:
    writer = csv.writer(output)
    writer.writerow(
        ["query_start", "query_end", "router", "neighbor", "state"]
    )

    threads = [
        threading.Thread(
            target=monitor,
            args=(container, neighbor, writer, output)
        )
        for container, neighbor in targets
    ]

    for thread in threads:
        thread.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        stop.set()

    for thread in threads:
        thread.join()
