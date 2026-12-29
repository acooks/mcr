# Why Use MCR

## The Problem: Multicast From an Unroutable Source

A multicast source is often in an isolated network segment, and the receivers are in a different segment.
For security, the other segments have no route to the address of the source.

Linux can apply a Reverse Path Forwarding (RPF) check to a multicast packet before it forwards the packet or gives it to a program.
The kernel looks for a route back to the source address of the packet.
The `rp_filter` setting of the input interface selects the check. The kernel uses the higher value of `net.ipv4.conf.all.rp_filter` and `net.ipv4.conf.<interface>.rp_filter`:

| `rp_filter` | The kernel drops the packet when |
| --- | --- |
| 0 | Never: there is no check |
| 1 (strict) | The route to the source does not go through the input interface |
| 2 (loose) | There is no route to the source through any interface. A default route is sufficient to pass. |

The default settings of systemd set 2.
The kernel writes no log message for a dropped packet by default. It counts the packet in `TcpExtIPReversePathFilter` (`nstat -az TcpExtIPReversePathFilter`).

Typical cases are:

- Video from an isolated media network to a corporate or distribution network.
- Market data from an exchange network to an internal network.
- Sensor data or application messages between VLANs, security zones or VPCs that do not permit direct routing.

### Example

A camera with the address `10.10.1.100` is on a media network, `10.10.1.0/24`.
The camera sends a video stream to the group `239.0.0.1`.

A server has two interfaces: `eth0` is on the media network, and `eth1` is on a corporate network, `10.90.1.0/24`.
Receivers on the corporate network want the video stream.

The corporate network has no route to `10.10.1.100`, and its hosts have no default route.
If the server forwards the camera's packets with their original source address, the RPF check on each receiver drops them.
With strict checks, a default route on the receivers does not help if it goes through a different interface.

## The Answer: Capture and Republish

MCR is a relay that runs in userspace.
It does two steps for each packet:

1. Capture. MCR reads the Ethernet frame from an `AF_PACKET` socket on the input interface. The socket gets the frame before the kernel's IP stack processes it, so the RPF check does not apply.
2. Republish. MCR takes the UDP payload and sends it in a new UDP datagram on an `AF_INET` socket. The source address of the new datagram is an address of the MCR host.

The kernel handles the new datagram as local traffic.
The kernel does the routing, the ARP resolution and the fragmentation.
Thus an output can be a VPN tunnel, a VLAN or a unicast address, if the host has a route to it.

In the example, MCR captures the stream on `eth0` and republishes it on `eth1`.
The receivers see a source address on the corporate network, which they can route.

A rule relays in one direction only, from its input to its outputs.

A rule can use Forward mode as an alternative to Republish.
Forward mode sends the original IP packet and keeps its source address.
See the [Reference Manual](./REFERENCE.md).

## Why a Userspace Relay

The kernel has parts of an answer, but not all of it:

- The kernel can forward multicast itself (`ip mroute`), with a program such as `smcroute` or `pimd` to control it. See below.
- A custom kernel module needs kernel development skill. You must maintain it for each kernel version, and a fault in it can stop the host.
- Netfilter does not do network address translation (NAT) on incoming multicast streams. Its `conntrack` subsystem does not track multicast traffic, which has no connection.

MCR is one application.
It needs no kernel module and no change to the kernel.

## MCR and Kernel Multicast Forwarding

The kernel can forward a group from one interface to others without a userspace relay.
Use it when all of these are true:

- The receivers can accept the original source address.
- The packets pass the RPF check, or you can set `rp_filter` to 0 for both `all` and the input interface. This removes a protection against false source addresses.
- You want to forward all ports of the group. The kernel's table has no ports.

Use MCR when you need one or more of these:

- A new source address, group or port.
- A rule for one port of a group.
- An RPF check that stays on, for a source that has no return route.
- Unicast outputs.

Only one program can control the kernel's multicast forwarding table at a time.
MCR does not use this table.

## MCR and `socat`

`socat` can relay a group at low packet rates.
`socat` uses UDP sockets above the kernel's IP stack, and each stream needs its own `socat` processes.

Use MCR when you need one or more of these:

- High packet rates.
- Many streams. One supervisor holds all the rules.
- Rule changes while the relay runs.
- Capture below the IP stack, with outputs to VPN tunnels and unicast addresses.

For measurements, see [PERFORMANCE.md](../developer_docs/PERFORMANCE.md).
