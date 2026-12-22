# SDN–OSPFv3

A custom Ryu controller application (OpenFlow 1.3) that integrates two SDN-managed IPv6 networks with conventional FRRouting routers. The project is a proof of concept developed for an engineering thesis.

A single controller instance handles two independent OSPFv3 adjacencies: S1–R1 and S2–R2. FRRouting runs on routers R1, R2 and R3. The controller originates local LSAs, implements selected Neighbor Discovery mechanisms and installs static IPv6 forwarding rules. It does not maintain a complete LSDB or run the SPF algorithm.

## Repository structure

| File or directory | Purpose |
|---|---|
| `controller.py` | OpenFlow, two Peer instances, NDP and IPv6 forwarding rules |
| `peer.py` | OSPFv3 adjacency state, messages and timers |
| `packets.py` | OSPFv3 message encoding and validation, local LSA generation |
| `config.py` | Protocol parameters, addressing and configuration of both logical SDN routers |
| `topology.py` | Topology setup and FRRouting configuration in Containernet |
| `run_ryu.py` | Ryu launcher with Eventlet |
| [docs/](docs/ARCHITECTURE.md) | Architecture description and topology diagram |
| [research/](research/README.md) | Experimental methodology and processed measurement data |

## Topology

![Topology of S1/h1, S2/h2 and R3/h3](docs/sdn_ospfv3_topology.png)

| Switch | FRR neighbor | Logical SDN router ID | LAN prefix | Transit prefix |
|---|---|---|---|---|
| S1 (DPID 1) | R1 | `10.10.10.10` | `2001:db8:1::/64` | `2001:db8:10::/64` |
| S2 (DPID 2) | R2 | `11.11.11.11` | `2001:db8:2::/64` | `2001:db8:20::/64` |

Port 1 of each OVS switch connects to its FRRouting router, and port 2 connects to its host. R1, R2 and R3 form a triangle of point-to-point links. Host h3 connects directly to R3 in the `2001:db8:3::/64` network. Hosts h1, h2 and h3 each have an IPv6 address ending in `::100`.

## Running the project

Prerequisites: Ubuntu, Python 3, Ryu with Eventlet, Scapy, Containernet, Docker, Open vSwitch (OpenFlow 1.3), and an FRRouting image with the `ospf6d` daemon. The repository does not install these dependencies automatically. The default image is `frrouting/frr:latest`; the `FRR_IMAGE` environment variable can specify a particular image.

In terminal 1, from the repository directory, activate an existing Ryu environment (adjust the path to your installation):

```bash
source ~/ryu-env/bin/activate
python3 run_ryu.py --ofp-tcp-listen-port 6653 controller.py
```

In terminal 2, from the repository directory:

```bash
sudo python3 topology.py
```

Once the topology starts, the interactive `containernet>` CLI becomes available. Exit the CLI using `exit`, then stop the controller using Ctrl+C. Do not start multiple instances of the same topology simultaneously.

The controller logs identify events for S1 and S2 separately. The `LSDB synchronized` message describes completion of the corresponding synchronization stage in the application, not confirmation of the Full state in FRRouting. Verify the Full state on the router using `show ipv6 ospf6 neighbor`.

## Experiments

Validation experiments W1–W4 and performance experiments P1–P2 were conducted according to the [experimental methodology](research/README.md). The implementation used in these experiments is commit [`96b9d97`](https://github.com/j-sobowiec/sdn-ospfv3/commit/96b9d97d45f116666ec04b205b50bc7dadbd0e98), also preserved on the [`thesis-tested`](https://github.com/j-sobowiec/sdn-ospfv3/tree/thesis-tested) branch. Superseded scenarios and development tests are retained in that version and Git history; they are not the basis of the thesis experiments.

## Implementation scope

- Two configured adjacencies in a single OSPFv3 area over point-to-point links.
- Hello, DBD, LSR, LSU and LSAck handling; local Router-LSA, Link-LSA and Intra-Area-Prefix-LSA generation; timers and retransmissions.
- DBD negotiation assumes the controller acts as Master.
- Static OpenFlow 1.3 forwarding rules and Neighbor Advertisements in response to selected Neighbor Solicitations.
- No complete LSDB or SPF algorithm in the controller. FRRouting routers perform route computation.
- This is not a general-purpose OSPFv3 router implementation; the experiments cover the stated topology.
