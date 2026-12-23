# Scenario C: Remote Site over a VPN

**The figures are assumptions.** Nothing here is measured yet.

A branch office is connected to the main office by a WireGuard tunnel over the internet. The staff at the branch watch a live video feed and hear spoken announcements from the main office. Their players join a multicast group on the branch network, as at the main office.

A WireGuard tunnel does not carry multicast by itself. So there is an MCR at each end:

```text
Main office                                              Branch office
source --239.20.0.1--> MCR A --10.100.0.2:6000--> wg0 ==internet== wg0 --> MCR B --239.20.0.1--> players
```

| Stream | Marking | Traffic |
| --- | --- | --- |
| Video | AF41 | 4 Mbit/s, 30 frames/s, a key frame of 75 KB every 2 s |
| Announcement | EF | 50 packets/s of 172 bytes |

- **Tunnel:** MTU 1420, the usual value for WireGuard.
- **Internet line of the main office:** 20 Mbit/s to the branch, 20 ms delay.

| Step | What happens | What people need |
| --- | --- | --- |
| 1 normal | Video in packets that fit in the tunnel, then an announcement with it | Each frame complete. Speech has no gap. |
| 2 large packets | The video source sends packets of 1,400 bytes, thus 1,428 bytes with their headers. They are 8 bytes too large for the tunnel. | The same, or a clear message that tells the administrator why there is no picture |
| 3 key frame | A key frame arrives during the announcement, on the slow line | The same as step 1 |
| 4 internet fails | No packet gets through for 10 s. `wg0` stays up at both ends. | Picture and sound return without help, soon after the line does |
| 5 tunnel restarts | `wg0` is deleted and made again, first at one end, then at the other, as `wg-quick down` and `up` do | The same. The other outputs of MCR A notice nothing. |
| 6 crash | The MCR worker at one end is killed | Picture and sound return quickly |

## What we expect to find

These come from the documentation and the code. The measurement must show if they are right.

- **Step 2 probably fails.** At the main office, Linux splits each large packet into two fragments to fit the tunnel. At the branch, MCR reads packets before Linux puts them together, and it drops fragments of UDP. So the branch would get speech but no video. MCR B would count `fragments`, but MCR A would count each copy as sent.
- **Step 3 depends on the line.** A key frame of 75 KB needs about 30 ms at 20 Mbit/s. An announcement behind it can wait that long. WireGuard probably does not copy the marking to the encrypted packet, so the line cannot put speech in front.
- **Step 5 at the main office** is the case that #120 changed: MCR A must continue with its other outputs.
- **Step 5 at the branch** is different: there, `wg0` is an input. The worker must restart when the interface is back. The wait between attempts grows with the length of the absence.

## Which tests serve it now

- `tunnel_multicast.sh` makes tunnel interfaces and looks at their flags. It sends no packet.
- `layerless_capture` receives from a TUN device, which is similar to WireGuard as an input. It sends ESP, not UDP.
- `supervisor_resilience` deletes inputs and outputs and makes them again, with `veth` interfaces.
- **No test sends a packet to a WireGuard, GRE or IPIP output.**

## Not in the scenario

- Tunnels that carry multicast by themselves, for example GRE
- `AddEncapRule` and `AddDecapRule`, which carry only ESP
- The security of the tunnel
- Many branches: see [one to many](one_to_many.md)
