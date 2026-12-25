# SDN–OSPFv3

A Ryu (OpenFlow 1.3) application integrating SDN-managed IPv6 networks with FRRouting routers. Developed as part of an engineering thesis, the controller handles two independent OSPFv3 adjacencies, originates local LSAs, implements selected Neighbor Discovery mechanisms and installs static IPv6 forwarding rules. FRRouting performs route computation; the controller does not maintain a complete LSDB or run SPF.

## Requirements

A Linux host (tested on Linux Mint 22.1, based on Ubuntu 24.04), Python 3, Ryu, Eventlet, Scapy, Containernet, Docker, Open vSwitch and an FRRouting image with `ospf6d`. These dependencies must be installed separately.

## Running

From the repository directory, start the controller in a terminal with the Ryu environment activated:

```bash
source ~/ryu-env/bin/activate
python3 run_ryu.py --ofp-tcp-listen-port 6653 controller.py
```

In a separate terminal:

```bash
sudo python3 topology.py
```

To stop the environment, enter `exit` in the Containernet CLI, then stop the controller with Ctrl+C.

## Documentation and evaluation

- [Architecture](docs/ARCHITECTURE.md)
- [Experimental methodology and results](research/README.md)
- [Implementation version used in the experiments](https://github.com/j-sobowiec/sdn-ospfv3/commit/96b9d97d45f116666ec04b205b50bc7dadbd0e98)
