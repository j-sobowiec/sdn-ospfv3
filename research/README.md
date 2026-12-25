# Validation and performance evaluation

Validation and P2 measurements were conducted on 22 December 2026; the final three P1 sessions were conducted on 25 December 2026. All used the implementation from commit [`96b9d97d45f116666ec04b205b50bc7dadbd0e98`](https://github.com/j-sobowiec/sdn-ospfv3/commit/96b9d97d45f116666ec04b205b50bc7dadbd0e98). The [`thesis-tested`](https://github.com/j-sobowiec/sdn-ospfv3/tree/thesis-tested) branch preserves this version. Scenarios and development tests from earlier stages of the project are not part of the experimental results reported here.

Environment: Linux Mint 22.1 (based on Ubuntu 24.04), AMD Ryzen 5 PRO 4650U (6 cores, 12 threads), 16 GB RAM, Containernet 3.0, Docker 29.10.2, Open vSwitch 3.3.9, FRRouting and Ryu; one controller instance, two OVS switches, three routers and three hosts. See the [main README](../README.md) for startup instructions.

## Validation experiments

| Experiment | Method and success criteria |
|---|---|
| W1 – adjacency establishment and maintenance | Capture OSPFv3 on the `any` interface during topology startup and distinguish the logical routers by Router ID; examine Hello, DBD, LSR, LSU and LSAck messages. Confirm the Full state of both adjacencies on R1 and R2 and check that it is maintained. |
| W2 – LSAs and prefix propagation | Examine Router-LSA, Link-LSA and Intra-Area-Prefix-LSA in the W1 capture. Verify the corresponding LSDB entries and routes to both SDN LAN prefixes on R1, R2 and R3. Route computation is performed by FRRouting. |
| W3 – NDP and IPv6 forwarding | Read initial OpenFlow counters, clear selected NDP cache entries and capture NS/NA messages. Send five Echo Requests for each pair h1–h2, h1–h3 and h2–h3, then inspect counters and neighbor caches. Also initiate five Echo Requests from h3 to each of h1 and h2. Echo Replies from the logical gateway itself are not a success criterion. |
| W4a – OpenFlow connection failure | Disconnect S1 from the controller, check both adjacencies and IPv6 connectivity, then reconnect S1. Verify rule reinstallation and connectivity recovery. |
| W4b – Dead Interval | Enable passive OSPFv3 mode on r1-eth2 without disconnecting OpenFlow. Verify that the controller expires the adjacency while S2 remains operational, then restore active OSPFv3 mode and IPv6 connectivity. Check route withdrawal and reinstallation on R3. |

The experiments used Wireshark (capture filter `ip6 proto 89` for OSPFv3), Ryu logs, `vtysh`, `ovs-ofctl`, `ovs-vsctl`, `ip -6 neigh` and `ping -6`. Preparatory runs, including an unsuccessful attempt to filter OSPFv3 with tc, were excluded from the experimental results.

W4a used `sh ovs-vsctl del-controller s1` in the Containernet CLI, followed by `sh ovs-vsctl set-controller s1 tcp:127.0.0.1:6653` to restore the connection. W4b used `ipv6 ospf6 passive` on r1-eth2 through vtysh, followed by `no ipv6 ospf6 passive` to restore OSPFv3 communication. These commands apply only to the isolated laboratory environment.

## Performance experiments

### P1 – Controller resource utilization

CPU and RSS of the Python process running Ryu (excluding FRRouting and Open vSwitch) were sampled once per second using `pidstat`. CPU is expressed as a percentage of one logical CPU (not normalized to all CPUs), and RSS is expressed in MiB.

Three independent sessions were completed, each with a fresh controller and topology startup. Six measurement windows were selected in each session:

- `idle`: 60 samples before starting the topology;
- `initial`: from the first switch connection to acknowledgment of both logical routers' local LSAs;
- `stable_two`: 120 samples after confirming both adjacencies are Full and waiting 5 s;
- `stable_one`: 120 samples after disconnecting S1 from the controller and confirming S1–R1 is absent and S2–R2 is Full;
- `openflow_recovery`: from the start of the command restoring S1's OpenFlow connection to acknowledgment of S1's local LSAs;
- `ospf_recovery`: from the start of the command restoring active OSPFv3 on r1-eth2 to acknowledgment of S1's local LSAs.

Transient windows include the integer-second samples containing the start and acknowledgment events, plus the following sample. Of 1,384 recorded samples, 1,025 belong to the six selected windows (342, 342 and 341 per session); the remaining 359 were excluded. [per_session_summary.csv](results/per_session_summary.csv) contains each session's statistics. [resources_summary.csv](results/resources_summary.csv) contains the final aggregate results: means give equal weight to each session, regardless of window length, while maxima are the highest observed samples across all three sessions. These measurements are descriptive.

### P2 – Adjacency establishment and recovery times

P2 comprised five complete environment startups (both S1–R1 and S2–R2 were measured in each run) and ten S1–R1 recovery trials while S2–R2 remained operational. Recovery trials disabled OSPFv3 communication by configuring r1-eth2 as passive for approximately 45 s, verified that the controller reset the adjacency, and restored active OSPFv3 mode.

[adjacency_times.csv](results/adjacency_times.csv) contains the following measurements:

- T1, `hello_to_sync_s`: from the logged discovery of the neighbor to the `LSDB synchronized` log entry in the application;
- T2, `hello_to_observed_full_s`: from neighbor discovery to completion of the first monitoring query reporting Full in FRRouting;
- T3, `dbd_to_sync_ms`: from the logged start of the DBD exchange to `LSDB synchronized`, including subsequent synchronization stages;
- T4, `restore_end_to_observed_full_s`: the `query_end` timestamp of the first R1 monitoring query reporting Full after restoration, minus the recovery script's `restore_end` timestamp (in seconds). This field is empty for initial startup trials.

Timestamps use the host system clock with millisecond resolution. The controller's internal synchronized state is distinct from FRRouting's Full state. The monitor queried FRRouting using `show ipv6 ospf6 neighbor json` approximately every 250 ms. The observed Full timestamp includes sampling and query execution delays, so it is not the exact instant of the state transition. The two measurements obtained from one topology startup do not represent independent environment startups.

## Source data and reproducibility

The CSV files contain processed values from actual measurements, not complete logs or packet captures. Raw PCAPNG files, Ryu and pidstat logs, and FRRouting monitoring records are retained separately in the research documentation.

### Running the original measurement scripts

Run only in the isolated test environment, with the original dependencies installed, Docker access available, and no existing topology or listener on port 6653 before automated startup. The scripts and [logging.conf](logging.conf) are preserved as used in the experiments. Use fresh output paths outside the repository. The examples below assume the Ryu virtual environment is in `ryu-env` beside the repository and a host clock configured for Europe/Warsaw.

From the repository root, set these variables in each terminal:

```bash
repo="$PWD"
data="$HOME/sdn-ospfv3-measurements"
mkdir -p "$data/p2"
cp "$repo/research/logging.conf" "$data/logging.conf"
```

**P1:** `p1_sessions.py` requires sysstat (`pidstat`) and sudo from a regular user for the `run` action. It checks the source blobs against the tested commit, verifies the original logging configuration, and checks that the locally available `frrouting/frr:latest` image matches the digest recorded in the script; do not pull a newer image. Capture all three sessions and calculate the summaries:

```bash
sudo python3 research/scripts/p1_sessions.py run \
  --repo "$repo" --output "$data/p1" --venv "$repo/../ryu-env" \
  --logging "$repo/research/logging.conf" --trials 1 2 3
python3 research/scripts/p1_sessions.py summarize --output "$data/p1"
```

**P2 cold starts:** create the output directory, start `monitor_full.py` in one terminal and run `cold_start.py` in another. The latter expects the repository path, output directory, sibling Ryu virtual environment, and `logging.conf` two levels above the output directory.

```bash
mkdir -p "$data/p2/cold"
# Terminal 1
python3 research/scripts/monitor_full.py "$data/p2/cold_monitor.csv"
# Terminal 2
sudo python3 research/scripts/cold_start.py "$repo" "$data/p2/cold"
```

Stop the monitor with Ctrl+C once the five trials finish.

**P2 recovery:** start Ryu and the topology in separate terminals as in the main README, but capture Ryu logs with the original logging configuration:

```bash
# Controller terminal
"$repo/../ryu-env/bin/python3" -u run_ryu.py --ofp-tcp-listen-port 6653 \
  --log-config-file "$repo/research/logging.conf" controller.py \
  > "$data/p2/recovery_ryu.log" 2>&1
# Topology terminal
sudo python3 topology.py
# Monitoring terminal
python3 research/scripts/monitor_full.py "$data/p2/recovery_monitor.csv"
# Trial terminal, after confirming both adjacencies are Full
python3 research/scripts/recovery.py "$data/p2/recovery_ryu.log" \
  "$data/p2/recovery_events.csv"
```

Stop the monitor and shut down the topology and controller after the ten trials. The P2 CSV values are derived by matching timestamped Ryu events, trial events and monitor records; the scripts themselves retain the raw records, not the processed timing table.

Limitations: a fixed topology, one Ryu instance, two adjacencies, three resource measurement sessions, and a small number of repeated timing trials. These results do not establish scalability or prove full OSPFv3 compliance.
