# Experiments of 2026-12-18

These files come from a prototype build of `mcrd` that is not in the repository.
The prototype read each variant from an environment variable. Each line names its variant in `label=`.
The results are discussed in [PERFORMANCE_HISTORY.md](../../../../../developer_docs/PERFORMANCE_HISTORY.md#experiments-2026-12-18).

| Label | Variant |
| --- | --- |
| `exp` | The recvmmsg data plane, unchanged |
| `flowacc` | Hash a flow only when it changes |
| `sockcache` | Short list of egress sockets before the hashed map |
| `user` | `flowacc` and `sockcache` |
| `sendmmsg` | One `sendmmsg` for each socket at the end of a batch |
| `sendmmsg2` | As `sendmmsg`, but a socket with one copy uses `send` |
| `rcv2m`, `rcv4m`, `rcv8m` | Capture queue of 2, 4 or 8 MB requested (twice that in effect) |
| `ring`, `ring3`, `v3-<size>` | TPACKET_V3 ring with blocks of 256 KB or `<size>`, 1 ms timer, 2 MB in all |
| `ring8m` | TPACKET_V3 ring of 8 MB |
| `ring2` | TPACKET_V2 ring of 1024 frames of 2048 bytes |
| `best` | `ring2`, `user` and `sendmmsg` |
| `old-c38`, `c38b0b6` | The recvmmsg data plane before the toolchain update |
| `main`, `main1100` | The recvmmsg data plane after the toolchain update |

| File | Content |
| --- | --- |
| `cost-round1.txt`, `cost-round2.txt` | Instructions and cycles (`INSNS=1`) |
| `loss.txt` | Delivery and capture drops (`DROPS=1`) at 300k to 500k packets/s and at saturation |
| `delay.txt` | Delay (`LAT=1`) |
| `v3cost.txt`, `v3lat.txt` | The TPACKET_V3 block size sweep |
| `toolchain-check.txt` | The recvmmsg data plane built with Rust 1.97.1 and 1.100.1 |

Limits:

- In round 1, all variants were built with Rust 1.97.1. Later rounds used 1.100.1.
- The host load was 3 to 30. In `loss.txt`, some trials of every relay lost 30% to 70% because of other processes.
- Delay tails above the 90th percentile are host noise.
