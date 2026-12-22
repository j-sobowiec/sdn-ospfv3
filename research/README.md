# Validation and performance evaluation

The experiments were conducted on 22 December 2026 using implementation commit [`96b9d97d45f116666ec04b205b50bc7dadbd0e98`](https://github.com/j-sobowiec/sdn-ospfv3/commit/96b9d97d45f116666ec04b205b50bc7dadbd0e98). The [`thesis-tested`](https://github.com/j-sobowiec/sdn-ospfv3/tree/thesis-tested) branch preserves this version. Scenarios and development tests from earlier stages of the project are not part of the experimental results reported here.

Environment: Ubuntu, Containernet, Docker, FRRouting, Open vSwitch and Ryu; one controller instance, two OVS switches, three routers and three hosts. See the [main README](../README.md) for startup instructions.

## Validation experiments

| Experiment | Method and success criteria |
|---|---|
| W1 – adjacency establishment and maintenance | Capture OSPFv3 on `s1-eth1` and `s2-eth1` during topology startup; examine Hello, DBD, LSR, LSU and LSAck messages. Confirm the Full state of both adjacencies on R1 and R2 and check that it is maintained. |
| W2 – LSAs and prefix propagation | Examine Router-LSA, Link-LSA and Intra-Area-Prefix-LSA in the W1 capture. Verify the corresponding LSDB entries and routes to both SDN LAN prefixes on R1, R2 and R3. Route computation is performed by FRRouting. |
| W3 – NDP and IPv6 forwarding | Read initial OpenFlow counters, clear selected NDP cache entries and capture NS/NA messages. Send five Echo Requests for each pair h1–h2, h1–h3 and h2–h3, then inspect counters and neighbor caches. Echo Replies from the logical gateway itself are not a success criterion. |
| W4a – OpenFlow connection failure | Disconnect S1 from the controller, check both adjacencies and IPv6 connectivity, then reconnect S1. Verify rule reinstallation and connectivity recovery. |
| W4b – Dead Interval | Enable passive OSPFv3 mode on r1-eth2 without disconnecting OpenFlow. Verify that the controller expires the adjacency while S2 remains operational, then restore active OSPFv3 mode and IPv6 connectivity. |

The experiments used Wireshark (capture filter `ip6 proto 89` for OSPFv3), Ryu logs, `vtysh`, `ovs-ofctl`, `ovs-vsctl`, `ip -6 neigh` and `ping -6`. Preparatory runs, including an unsuccessful attempt to filter OSPFv3 with tc, were excluded from the experimental results.

W4a used `sh ovs-vsctl del-controller s1` in the Containernet CLI, followed by `sh ovs-vsctl set-controller s1 tcp:127.0.0.1:6653` to restore the connection. W4b used `ipv6 ospf6 passive` on r1-eth2 through vtysh, followed by `no ipv6 ospf6 passive` to restore OSPFv3 communication. These commands apply only to the isolated laboratory environment.

## Performance experiments

### P1 – Controller resource utilization

CPU and RSS of the Python process running Ryu were sampled once per second using `pidstat`. Controller log events were used to identify time windows within a single measurement session. CPU is expressed as a percentage of one logical CPU (not normalized to all CPUs), and RSS is expressed in MiB. The windows differ in duration, so the results are descriptive. See [resources_summary.csv](results/resources_summary.csv) for the processed data. Mean values are rounded.

### P2 – Adjacency establishment and recovery times

Five complete environment startups were performed (both S1–R1 and S2–R2 were measured in each run), followed by ten S1–R1 recovery trials while S2–R2 remained operational. Recovery trials disabled OSPFv3 communication by configuring r1-eth2 as passive for approximately 45 s, verified that the controller reset the adjacency, and restored active OSPFv3 mode.

[adjacency_times.csv](results/adjacency_times.csv) contains the following measurements:

- `hello_to_sync_s`: from the logged discovery of the neighbor to the `LSDB synchronized` log entry in the application;
- `hello_to_observed_full_s`: from neighbor discovery to completion of the first monitoring query reporting Full in FRRouting;
- `dbd_to_sync_ms`: from the logged start of the DBD exchange to `LSDB synchronized`, including subsequent synchronization stages.

The monitor queried FRRouting using `show ipv6 ospf6 neighbor json` approximately every 250 ms. The observed Full timestamp includes sampling and query execution delays, so it is not the exact instant of the state transition. The two measurements obtained from one topology startup do not represent independent environment startups.

## Source data and reproducibility

The CSV files contain processed values from actual measurements, not complete logs or packet captures. Raw PCAPNG files, Ryu and pidstat logs, and FRRouting monitoring records are retained separately in the research documentation.

The original measurement automation was maintained outside the implementation repository: `monitor_full.py` (FRRouting state monitoring), `cold_start.py` (five initial startup trials), `recovery.py` (ten recovery trials), and `logging.conf` (timestamped logging). These files should be preserved as used during the experiments, with any local paths or environment assumptions documented when publishing them. The intended location for the Python scripts is `research/scripts/`, with `logging.conf` in `research/`.

Limitations: a fixed topology, one Ryu instance, two adjacencies, one resource measurement session, and a small number of repeated timing trials. These results do not establish scalability or prove full OSPFv3 compliance.
