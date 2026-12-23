# Scenario C: Remote Site over a VPN

**The figures are assumptions.**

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

## Measured

`tests/performance/remote_site/measure.py` plays the steps with a real WireGuard tunnel between two network namespaces. Two programs on 2026-12-23: `mcrd` of #122, one run for each step, and `mcrd` of #126, three runs. The computer was busy (load 23 to 35 for the first, 17 to 20 for the second). When the runs differ, the table gives the lowest and the highest.

| Step | #122 | #126 |
| --- | --- | --- |
| 1 normal | **One packet lost each second**, 10 of 3,520 video packets in 10 s. Each one makes a video frame incomplete. | Nothing lost |
| 2 large packets | **No video at all.** All 3,515 packets lost. Speech was complete. | Nothing lost |
| 3 key frame | Nothing lost because of it. Speech arrived up to 52 ms after it was sent, of which 20 ms is the line. | Nothing lost. Speech up to 53 ms. |
| 4 internet fails | The feed returned 0.9 s after the line | 0.8 to 1.0 s |
| 5 tunnel restarts at the main office | The feed returned 0.3 s after the tunnel. The local output of MCR A lost nothing. | The same |
| 5 tunnel restarts at the branch | 0.35 s with `PersistentKeepalive = 25` at the branch, **12.5 s without it** | The same: 0.3 to 0.4 s, and 12.4 to 12.6 s |
| 6 crash | The feed returned in less than 0.1 s, at both ends | The same |

### Step 1: one packet lost each second, corrected in #123

MCR B reads packets from the interface and has no socket on the port. So Linux at the branch also gets each packet, finds no program for it, and answers "port unreachable", at most one time each second. At the main office, that answer makes the next `send` of MCR A fail with `ECONNREFUSED` (errno 111). MCR A counted the failure in `tx_err` and dropped the copy.

The failed `send` also clears the error, so MCR now sends the copy again.

**Not done: a drop rule at ingress.** An `nftables` rule in the `ingress` hook at the branch stops these packets after MCR has its copy. The answers stop, and the kernel does about 5,000 fewer instructions for each packet (6,800, not 11,900). This matters only for high rates on a small system. It is not recommended, because no other program on the computer gets the packets, and nothing tells its user why. MCR cannot know if another program will want them.

### Step 2: no video, corrected in #125

Linux at the main office splits each packet into two fragments, because 1,428 bytes do not fit in 1,420. MCR B dropped fragments of UDP: `fragments=7010`. MCR A counted each copy as sent, and neither end logged a warning. MCR now joins the fragments of a packet that has a rule.

### Step 5: the wait without a keepalive

WireGuard sends nothing when its interface is made, unless `PersistentKeepalive` is set. The main office continues with the old session until it notices that no answer comes, after about 15 s. This is WireGuard, not MCR.

### Run it

```bash
cargo build --release --bins
sudo python3 tests/performance/remote_site/measure.py target/release
```

## Which tests serve it now

- `tunnel_multicast.sh` makes tunnel interfaces and looks at their flags. It sends no packet.
- `layerless_capture` receives from a TUN device, which is similar to WireGuard as an input. It sends ESP, not UDP.
- `supervisor_resilience` deletes inputs and outputs and makes them again, with `veth` interfaces.
- `tunnel::` in `tests/integration/tunnel.rs` sends a feed through a WireGuard tunnel to a second `mcrd`: packets that fit, packets that are too large, and too large with four workers. It compares each packet that arrives with the one sent.
- `test_ingress_up_while_its_worker_starts_is_received` has an input that comes up while its worker starts, as in step 5. It uses `veth` interfaces.
- **No test sends a packet to a GRE or IPIP output.**

## Not in the scenario

- Tunnels that carry multicast by themselves, for example GRE
- `AddEncapRule` and `AddDecapRule`, which carry only ESP
- The security of the tunnel
- Many branches: see [one to many](one_to_many.md)
