# MCR: A Userspace Multicast Relay for Linux

[![Build Status](https://github.com/acooks/mcr/actions/workflows/rust.yml/badge.svg)](https://github.com/acooks/mcr/actions/workflows/rust.yml)
[![codecov](https://codecov.io/gh/acooks/mcr/graph/badge.svg)](https://codecov.io/gh/acooks/mcr)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](./licenses.html)

MCR relays multicast UDP packets from one network interface to other interfaces on Linux.
MCR captures each packet below the kernel's IP stack.
Thus the kernel's Reverse Path Forwarding (RPF) check cannot drop a packet from a source that has no return route.
[Why Use MCR](./user_docs/WHY_USE_MCR.md) explains the problem and the method.

MCR has three binaries: `mcrd` is the relay, `mcrctl` is the control client, and `mcrgen` is a traffic generator for tests.

## Features

- A rule relays one input to one output or to many outputs.
- An input or an output can be a group or a unicast address. For example, MCR relays a group into a VPN tunnel.
- Each rule uses one of two egress modes, Republish or Forward. See the [Reference Manual](./user_docs/REFERENCE.md).
- `mcrctl` adds and removes rules while MCR runs. A JSON5 configuration file gives the rules at start.
- MCR includes an IGMP querier, PIM-SM and MSDP. See [Protocol Capabilities](./user_docs/PROTOCOL_CAPABILITIES.md).
- MCR counts each drop in a named counter and logs the counters. See the [Operational Guide](./user_docs/OPERATIONAL_GUIDE.md).

MCR relays IPv4 only.

## How MCR Works

The supervisor is the parent `mcrd` process.
It starts the workers, sends them the rules, and serves the control socket.
Each worker relays the packets of one interface on one thread.

A worker polls its capture socket, an `AF_PACKET` socket, with `io_uring`.
The kernel writes each captured packet into a receive ring that the worker maps into its memory.
The worker reads the packets there, without a system call or a copy.
The worker sends each copy with a non-blocking `send` or `sendmsg` call.
If an egress socket cannot take a copy, the worker drops the copy and counts the drop.

If an interface has more than one worker, the kernel divides its packets between the workers with `PACKET_FANOUT_CPU`.
See [Architecture](./developer_docs/ARCHITECTURE.md) for the details. Measured figures and the method are in [Performance](./developer_docs/PERFORMANCE.md).

## Quick Start

MCR needs Linux kernel 5.6 or later and the Rust toolchain.
The commands below run MCR as root.

Build the binaries and start the supervisor:

```bash
cargo build --release
sudo ./target/release/mcrd supervisor
```

In a second terminal, add a rule and examine it:

```bash
sudo ./target/release/mcrctl add --input-interface eth0 --input-group 239.1.1.1 \
    --input-port 5000 --outputs 239.2.2.2:6000:eth1
sudo ./target/release/mcrctl list
sudo ./target/release/mcrctl stats
```

The rule relays group `239.1.1.1`, UDP port 5000, from `eth0` to group `239.2.2.2`, port 6000, on `eth1`.
The [User Guide](./user_docs/GUIDE.md) continues from here.

## Documentation

For users:

- [User Guide](./user_docs/GUIDE.md): first run, common operations, deployment and known limits.
- [Reference Manual](./user_docs/REFERENCE.md): options, commands, configuration fields, kernel requirements and egress modes.
- [Operational Guide](./user_docs/OPERATIONAL_GUIDE.md): how to read the statistics lines.
- [Troubleshooting Guide](./user_docs/TROUBLESHOOTING.md): symptoms, causes and fixes.
- [Security Model](./user_docs/SECURITY.md): privileges and capabilities.
- [Protocol Capabilities](./user_docs/PROTOCOL_CAPABILITIES.md): IGMP, PIM-SM and MSDP.
- [Quick Performance Test](./user_docs/QUICK_TEST.md): a throughput check in a network namespace.
- [Network Namespaces](./user_docs/NAMESPACE_DEPLOYMENT.md): MCR in Linux network namespaces, and more than one instance on a host.
- [Why Use MCR](./user_docs/WHY_USE_MCR.md): the RPF problem, the method, and a comparison with `socat`.

For developers:

- [Developer Documentation](./developer_docs/README.md): architecture, build, tests and contribution rules.

## License

This project is dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](./LICENSE-APACHE) or <http://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](./LICENSE-MIT) or <http://opensource.org/licenses/MIT>)

at your option.

## Contributing

See the [Contributing Guide](./developer_docs/CONTRIBUTING.md).
