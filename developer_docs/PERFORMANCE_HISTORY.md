# Performance History

This document gives the measurements that chose the design of the data plane. It is for a developer who wants to change the design and must know what was tried.
For the performance of the current version, see [PERFORMANCE.md](PERFORMANCE.md).

The newest comparison is first. Compare figures only in one section: the sections are from different days, and some from a busy host.

## Method

- Intel Core i5-14600K, Linux 7.3.5 (Fedora 44). The relay runs on CPU 5 and the generator on CPU 7 (performance cores). One worker.
- Each build is compiled with the Rust toolchain its commit pins, with line tables.
- The harness sends ESP packets of 1300 bytes from a generator on a veth. The relay republishes them to a dummy device, and the harness counts the copies there.
- `baseline_test.sh` uses two relays on veths, 1400-byte packets and 5 seconds of traffic. It counts the packets that the first relay matched.
- Cost: hardware counters on the relay process, median of 5 trials. Delivery and delay: median of 3 trials.
- Delay: `tcpdump` timestamps each packet at the input and its last copy at the output.
- Arrivals are evenly spaced (one wakeup for each packet) or in bursts of 64. At saturation, the generator sends as fast as it can.

## Receive Ring Size and Loss (2026-12-22)

Republish without a multicast route loses packets below the rate that its CPU cost permits. A larger receive ring was compared with the current one: a build of `85fc51b` with `FRAMES` set to 4096. Highest rate with no loss, packets/s, each of three rounds. ">=": the limit of the generator. Data: [`ring-size.txt`](../tests/performance/relay_cost/results/2026-12-22-capacity/ring-size.txt).

| Packets | Outputs | 1024 slots, 2 MB (used) | 4096 slots, 8 MB |
| --- | --- | --- | --- |
| UDP, 128 bytes | 1 | 732k, 934k, 1,030k | >= 1,201k, >= 1,296k, >= 1,380k |
| UDP, 128 bytes | 3 | 449k, 520k, 602k | 573k, 573k, 602k |
| ESP, 1,400 bytes | 1 | 847k, 890k, 1,030k | >= 890k, >= 939k, >= 1,216k |
| ESP, 1,400 bytes | 3 | 495k, 495k, 472k | 520k, 573k, 495k |

- The larger ring was better in 11 of 12 pairs and equal in one. With one output, the worker then lost nothing that the generator could send.
- With three outputs the gain is 5% to 10%, less than the gain from a multicast route (27% to 34%).
- Thus short stalls cause a part of the loss. The probable source is the release of the route objects, which the kernel does in batches. This was not traced.
- The larger ring is not in use. Its effect on delay and on memory use with many workers was not measured.

## Send Path (2026-12-22)

Data: [`results/2026-12-22-send-path/`](../tests/performance/relay_cost/results/2026-12-22-send-path/). To repeat it, run [`send_path.sh`](../tests/performance/relay_cost/send_path.sh).

Two code changes, a multicast route and Forward were compared:

- **before:** commit `ba3b1ba`.
- **now:** commit `85fc51b`. The worker looks first at the egress socket after the last one that it used. Forward counts consecutive ESP copies of one flow with one hash.
- **route:** "now", with a multicast route on the output interface.

Cycles for each input packet:

| Fan-out | Arrival | before | now | route | Forward before | Forward now | naive | pollrelay |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | even, 50k/s | 8,388 | 8,318 | 7,784 | 7,213 | 7,184 | 7,855 | 9,414 |
| 1 | bursts, 50k/s | 4,274 | 4,012 | 3,790 | 3,406 | 3,809 | 4,547 | 5,764 |
| 1 | saturation | 3,895 | 3,843 | 3,564 | 3,294 | 3,237 | 4,174 | 3,984 |
| 8 | even, 50k/s | 27,710 | 27,482 | 24,589 | 21,201 | 19,970 | 25,119 | 27,086 |
| 8 | bursts, 50k/s | 22,413 | 23,375 | 19,328 | 15,584 | 15,425 | 21,259 | 22,020 |
| 8 | saturation | 23,896 | 22,742 | 19,287 | 15,592 | 15,247 | 22,753 | 22,247 |

The two code changes are small. At fan-out 8 they remove about 370 user instructions for each packet from Republish (1%) and about 2,200 from Forward (6%). Their effect on cycles is about the same size as the variation between trials (the Republish rows go from 5% less to 4% more). The gain from the route and from Forward is larger than this variation in every fan-out 8 row.

The reference relays had no multicast route.

Delivery at saturation, counted on the output device:

| Fan-out | Offered | before | now | route | Forward now | pollrelay |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | about 1.2M/s | 100% | 100% | 100% | 100% | 100% |
| 3 | about 1.4M/s | 44.3% | 44.1% | 52.0% | 68.0% | 41.6% |
| 8 | about 1.5M/s | 15.4% | 15.8% | 18.2% | 23.4% | 16.5% |

The packets that are not delivered are dropped at the capture ring (`capture_dropped`). No copy was dropped at the output.

Delay from the input packet to its last copy, median (90th percentile), µs:

| Fan-out | Arrival | before | now | route | Forward now |
| --- | --- | --- | --- | --- | --- |
| 1 | even, 10k/s | 2.3 (2.6) | 2.3 (2.6) | 2.3 (2.6) | 2.2 (2.5) |
| 1 | bursts, 50k/s | 1.8 (2.9) | 1.8 (2.9) | 1.7 (2.8) | 1.7 (2.8) |
| 8 | even, 10k/s | 6.7 (7.1) | 6.7 (7.0) | 6.3 (6.7) | 5.5 (5.9) |
| 8 | bursts, 50k/s | 139.7 (240.0) | 139.4 (240.3) | 122.5 (208.0) | 100.8 (167.8) |

In a burst of 64 at fan-out 8, a packet waits for the copies of the packets before it.

### Alternatives That Did Not Help

[`send_micro.sh`](../tests/performance/relay_cost/send_micro.sh) measures one send with no relay. Cycles for each 1300-byte copy (median of 5, [`micro.txt`](../tests/performance/relay_cost/results/2026-12-22-send-path/micro.txt)):

| Send | No route | Multicast route |
| --- | --- | --- |
| Raw ESP socket for each output (used) | 2,465 | 2,120 |
| UDP socket for each output (used) | 2,497 | 2,168 |
| Raw ESP, one `sendmmsg` for the 8 copies of a packet | 2,532 | 2,186 |
| UDP, one `sendmmsg` for the 8 copies of a packet | 2,572 | 2,229 |
| Raw ESP, system call without the C library function | 2,455 | 2,090 |
| Raw ESP with `IP_HDRINCL`, one output | 2,150 | 2,190 |
| `AF_PACKET`, as Forward sends, one output | 1,310 | 1,312 |

- **`sendmmsg` for one packet:** costs about 3% more. The probable cause is that the kernel copies a message header and an address for each copy. Not used.
- **System call without the C library function:** 0% to 1% less. Not used.
- **`IP_HDRINCL`:** 13% less without a multicast route, because the kernel does not checksum the payload and does less work to build the packet. With a multicast route it has no advantage, because the kernel does not keep the route object for these sends. It also cannot fragment. Not used.
- **Default route only:** costs the same as no route, or 2% more.
- **Output group joined on the output interface:** 2,864 (raw ESP) and 2,884 (UDP), with a multicast route.

## Data Planes Compared

To compare two commits, run [`compare.sh`](../tests/performance/relay_cost/compare.sh) (see its [README](../tests/performance/relay_cost/README.md)).

| Name | Commit | Receive | Send |
| --- | --- | --- | --- |
| io_uring | `origin/main` `27e9e94` (March 2026) | One io_uring `Recv` for each packet, into a buffer pool | One io_uring `Send` for each copy |
| recvmmsg | `5d47610` | io_uring poll, then `recvmmsg` of up to 64 packets into fixed buffers | Direct non-blocking `send` for each copy |
| ring | `e7e3aca` | io_uring poll, then up to 64 frames read in place from a TPACKET_V2 ring | Direct non-blocking `send` for each copy |

The ring data plane also hashes a flow only when the flow changes, and finds an egress socket in a short list before it hashes the key.

Two reference relays run in the same harness: `naive` (one blocking `recv` and one `send` for each packet) and `pollrelay` (a poll, a `recvmmsg` batch and a `send` for each copy).

Results:

- The ring uses 7% to 26% fewer cycles for each packet than recvmmsg. recvmmsg uses 18% to 66% fewer than io_uring.
- In bursts and at saturation with fan-out 1, the ring costs less than both reference relays. With evenly spaced packets it costs 11% more than `naive` and 12% less than `pollrelay`. At fan-out 8 it costs between 1% less and 5% more than `pollrelay`.
- At saturation with fan-out 1, the ring relays all of about 1.26M packets/s. recvmmsg relays 92.6%.
- The ring adds no delay. In these runs, the median delay through the relay is 1.8 to 2.7 µs.
- io_uring is now used only to wait. io_uring with one request for each packet cost more than plain system calls at every arrival pattern measured.

## Ring Compared with recvmmsg (2026-12-18)

The host was quiet: load average below 1. Data: [`results/2026-12-18-ring/`](../tests/performance/relay_cost/results/2026-12-18-ring/).

Cycles for each input packet:

| Fan-out | Arrival | recvmmsg | ring | naive | pollrelay |
| --- | --- | --- | --- | --- | --- |
| 1 | even, 50k/s | 10,252 | 7,893 | 7,106 | 8,960 |
| 1 | bursts, 50k/s | 5,091 | 3,794 | 4,127 | 5,461 |
| 1 | saturation | 4,342 | 3,770 | 4,181 | 3,951 |
| 8 | even, 50k/s | 29,808 | 26,670 | 24,017 | 25,687 |
| 8 | bursts, 50k/s | 23,826 | 21,592 | 20,432 | 21,791 |
| 8 | saturation | 24,307 | 22,695 | 22,285 | 21,666 |

Delivery, counted on the output device:

| Fan-out | Offered | recvmmsg | ring | pollrelay |
| --- | --- | --- | --- | --- |
| 1 | 100k to 500k/s, both shapes | 100% | 100% | 100% |
| 1 | saturation, about 1.26M/s | 92.6% | 100% | 100% |
| 3 | 100k to 500k/s, both shapes | 99.9% to 100% | 100% | 100% |
| 3 | saturation, about 1.4M/s | 35.7% | 44.2% | 42.2% |

At saturation with fan-out 3, all relays are limited by the kernel send path on one core.

Delay through the relay, fan-out 1, median (90th percentile), µs:

| Arrival | recvmmsg | ring | pollrelay |
| --- | --- | --- | --- |
| even, 1k/s | 3.0 (3.4) | 2.7 (3.0) | 2.7 (3.2) |
| even, 10k/s | 2.7 (2.9) | 2.3 (2.5) | 2.5 (2.9) |
| even, 100k/s | 2.7 (2.8) | 2.2 (2.3) | 2.5 (2.7) |
| bursts, 100k/s | 8.5 (11.8) | 1.8 (2.8) | 10.1 (14.3) |

`baseline_test.sh` at 500k packets/s: recvmmsg 89.9%, 90.4%, 90.6%; ring 93.3%, 94.1%, 93.7%. Both builds relay 100% at 100k and 300k.

Profiles at 50k evenly spaced packets/s: recvmmsg spends the most in the copy to user space (`_copy_to_iter`) and in `recvmmsg`. The ring has neither. Its largest item is the copy into the outgoing packet on the send path (`csum_partial_copy_generic`).

## Experiments (2026-12-18)

These experiments chose the design above. A prototype build took the variants from environment variables. The host was busy (load 3 to 30), so instruction counts are the reliable measure. Data, and the meaning of each label: [`results/2026-12-18-experiments/`](../tests/performance/relay_cost/results/2026-12-18-experiments/).

| Change | Result | Used |
| --- | --- | --- |
| Hash a flow only when it changes | 240 fewer user instructions for each packet | Yes |
| Short list of egress sockets before the hashed map | 240 fewer at fan-out 1, 1,500 fewer at fan-out 8 | Yes |
| One `sendmmsg` for each socket at the end of a batch | 7% to 8% fewer cycles at fan-out 8 in bursts, but about 80 µs more median delay there. Kernel instructions do not decrease. | No |
| Larger capture queue | No consistent gain. Delivery at saturation: 87% (2 MB), 92% (4 MB), 85% (8 MB), 75% (16 MB). | No |
| TPACKET_V2 ring | 3% to 26% fewer cycles, the most at fan-out 1. No added delay. | Yes |
| TPACKET_V3 ring | Fewer cycles at steady rates, but up to 0.8 ms of added median delay | No |

TPACKET_V3 gives the worker a block of frames when the block is full or when a timer expires. The timer is at least 1 ms. Smaller blocks fill sooner, so the delay is the shorter of the fill time and the timer. Fan-out 1, ring of 2 MB:

| Arrival | Delay, V3 with 4 KB blocks | Delay, V3 with 64 KB blocks | Cycles, V3 with 16 KB blocks | Cycles, V2 |
| --- | --- | --- | --- | --- |
| even, 1k/s | 512 µs | 81 µs | 9,209 | 11,931 |
| even, 10k/s | 125 µs | 539 µs | 3,732 | 8,627 |
| even, 100k/s | 15 µs | 229 µs | 3,848 | 7,899 |
| bursts, 100k/s | 3.7 µs | 40 µs | 3,569 | 3,806 |

Under load, V2 already reads many frames at each wakeup and costs about the same as V3. V3 saves cycles only at steady moderate rates, because it holds packets back.

## recvmmsg Compared with io_uring (2026-12-18)

The host was busy (load 22 to 32). Data: [`results/2026-12-18/`](../tests/performance/relay_cost/results/2026-12-18/).

| Fan-out | Measure | io_uring | recvmmsg | naive | pollrelay |
| --- | --- | --- | --- | --- | --- |
| 1 | instructions, even, 10k/s | 61,115 | 16,656 | 11,819 | 14,255 |
| 1 | instructions, bursts, 10k/s | 15,397 | 9,031 | 7,628 | 7,706 |
| 1 | instructions, saturation | 14,227 | 9,154 | 7,855 | 7,686 |
| 8 | instructions, even, 10k/s | 124,358 | 61,548 | 52,548 | 54,822 |
| 1 | delivered at saturation | 68.6% | 88.9% | | 99.7% |
| 3 | delivered at 500k/s | about 77% | 95.5% to 97% | | about 100% |

- The difference between the even and burst rows is the cost of a wakeup: about 46,000 instructions for io_uring and 7,700 for recvmmsg.
- io_uring spent the extra on poll arming for each `Recv` (`io_arm_apoll`), task work and spin locks.
- `baseline_test.sh` at 500k packets/s: io_uring 70% to 74%, recvmmsg 90% to 95%.

## Capture Queue

- io_uring (`origin/main`) requested 16 MB with `SO_RCVBUF`. The kernel caps this at `net.core.rmem_max` and doubles it. The result was 8 MB on the test host (`rmem_max` 4 MB) and about 416 KB on a stock kernel.
- recvmmsg requested 1 MB with `SO_RCVBUFFORCE`, which ignores the cap: 2 MB.
- The ring holds 1024 frames (2 MB). The receive queue size applies only if the ring cannot be set up.
- On the quiet host, neither recvmmsg nor the ring lost a packet up to 500k packets/s. Losses of 0.1% to 0.3% in earlier runs came from scheduling stalls on the busy host.

## Older Figures

Figures from November 2025 are in the git history of `origin/main` (for example `developer_docs/reports/`). Do not compare them with the figures above:

- 1.43M packets/s was not a measurement. A test added five fixed time estimates and divided one second by the sum.
- 1.85M packets/s was a benchmark of io_uring `Send` to localhost, with no relay.
- 307k, 490k, 439k and 97k packets/s came from the relay's own counters, each from one run. "Ingress" counted packets that were then dropped for lack of buffers. Kernel capture drops were not counted until October 2026. In the 439k run, about 46% of the offered packets did not reach the relay.
- The script that produced those figures was deleted on 2025-12-05.
- The only figures counted at a receiver from that period are about 119k packets/s sustained (150k offered, 60 seconds) and 400k packets/s with 0.2% loss (a run of 2.5 seconds).
