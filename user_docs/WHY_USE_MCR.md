# Why Use MCR

## The Problem: Multicast From an Unroutable Source

A multicast source is often in an isolated network segment, and the receivers are in a different segment.
For security, the other segments have no route to the address of the source.

Linux applies a Reverse Path Forwarding (RPF) check to a multicast packet before it forwards the packet.
The kernel looks for a route back to the source address of the packet.
If there is no route through the interface where the packet arrived, the kernel drops the packet and reports no error.

Typical cases are:

- Video from an isolated media network to a corporate or distribution network.
- Market data from an exchange network to an internal network.
- Sensor data or application messages between VLANs, security zones or VPCs that do not permit direct routing.

### Example

A camera with the address `10.10.1.100` is on a media network, `10.10.1.0/24`.
The camera sends a video stream to the group `239.0.0.1`.

A server has two interfaces: `eth0` is on the media network, and `eth1` is on a corporate network, `10.90.1.0/24`.
Receivers on the corporate network want the video stream.

The corporate network has no route to `10.10.1.100`.
The RPF check fails there for the camera's packets, and the stream does not arrive at the receivers.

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

The kernel has no standard tool for this problem:

- A custom kernel module needs kernel development skill. You must maintain it for each kernel version, and a fault in it can stop the host.
- Netfilter does not do network address translation (NAT) on incoming multicast streams. Its `conntrack` subsystem does not track multicast traffic, which has no connection.

MCR is one application.
It needs no kernel module and no change to the kernel.

## MCR and `socat`

`socat` can relay a group at low packet rates.
`socat` uses UDP sockets above the kernel's IP stack, and each stream needs its own `socat` processes.

Use MCR when you need one or more of these:

- High packet rates.
- Many streams. One supervisor holds all the rules.
- Rule changes while the relay runs.
- Capture below the IP stack, with outputs to VPN tunnels and unicast addresses.

For measurements, see the [MCR and socat comparison](../developer_docs/comparisons/MCR_vs_socat.md).
