# Architecture

## Responsibilities

1. `topology.py` starts the three FRRouting routers R1–R2–R3 in Containernet, connected in a triangle, together with two OVS switches and hosts h1, h2 and h3. S1 connects R1 to h1, S2 connects R2 to h2, and R3 acts as the gateway for h3 through its passive OSPFv3 interface `r3-eth2`. The SDN–FRR transit networks are `2001:db8:10::/64` and `2001:db8:20::/64`, while the R3–h3 network is `2001:db8:3::/64`.
2. `controller.py` maintains the `datapaths[dpid]` and `peers[dpid]` mappings within a single Ryu process. The DPID and port associate each PacketIn with the corresponding switch. PacketOut and FlowMod messages are sent to the appropriate OVS switch. Losing the connection to S1 removes its datapath; reconnection resets its Peer and reinstalls its rules. The other Peer remains independent.
3. `peer.py` handles one adjacency per instance: S1–R1 and S2–R2, both in area `0.0.0.0`. It processes Hello, DBD, LSR, LSU and LSAck messages and implements timing mechanisms. The parameters in `config.py` are: Hello Interval 10 s, Dead Interval 40 s, retransmission interval 5 s, and LSA refresh interval 1800 s.
4. `packets.py` uses Scapy to encode and validate OSPFv3 messages and generates Router-LSA, Link-LSA and Intra-Area-Prefix-LSA. The configuration in `config.SWITCHES` specifies distinct Router IDs (`10.10.10.10`, `11.11.11.11`), MAC addresses, Interface IDs and prefixes.
5. FRRouting (`ospf6d`) on R1, R2 and R3 maintains the LSDB and computes routes using SPF. Ryu does not run FRRouting or compute SPF routes.

## OpenFlow rules and Neighbor Discovery

When a switch connects, the controller clears table 0 and installs five rules:

| Priority | Match | Action |
|---|---|---|
| 300 | IPv6, protocol 89, transit port | Send to the controller |
| 250 | ICMPv6 NS, transit or LAN port (two rules) | Send to the controller |
| 100 | LAN port, LAN gateway MAC, configured host's source address, destination `2000::/3` | Decrement Hop Limit, rewrite source and destination MAC addresses, output toward FRR |
| 100 | Transit port, transit gateway MAC, configured host's destination address | Decrement Hop Limit, rewrite source and destination MAC addresses, output toward LAN |

The rules do not provide general-purpose IPv6 forwarding. The application does not install a table-miss rule.

The controller responds to selected Neighbor Solicitations targeting `2001:db8:1::1` and `fe80::10` (S1), or `2001:db8:2::1` and `fe80::11` (S2). Its checks include the ingress port, expected source MAC address and a Hop Limit of 255. It does not implement Echo Replies for the logical gateways themselves.

Routing in the conventional part of the topology is computed by FRRouting; forwarding through OVS uses static rules defined in the application.

## Implementation limitations

This is a proof of concept for a fixed topology, not a complete OSPFv3 router. DBD negotiation assumes the controller acts as Master. Received remote LSAs are used for exchange, request and acknowledgment handling, without a complete remote LSDB or SPF. Arbitrary topologies, multiple neighbors per logical router, multiple areas and DR/BDR election are outside the implementation scope.

The internal Peer state `synchronized` is not equivalent to a confirmed Full state in FRRouting. Adjacency state, LSDB contents, routing tables and IPv6 traffic must be verified separately. See the [experimental methodology](../research/README.md).
