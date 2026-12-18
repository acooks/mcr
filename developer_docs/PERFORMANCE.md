# Performance

This document gives the measured cost, throughput and delay of the data plane, and how they were measured.
The raw data is in [`tests/performance/relay_cost/results/`](../tests/performance/relay_cost/results/).
To repeat a comparison between two commits, run [`compare.sh`](../tests/performance/relay_cost/compare.sh) (see its [README](../tests/performance/relay_cost/README.md)).

## Data Planes Compared

| Name | Commit | Receive | Send |
| --- | --- | --- | --- |
| io_uring | `origin/main` `27e9e94` (March 2026) | One io_uring `Recv` for each packet, into a buffer pool | One io_uring `Send` for each copy |
| recvmmsg | `5d47610` | io_uring poll, then `recvmmsg` of up to 64 packets into fixed buffers | Direct non-blocking `send` for each copy |
| ring (current) | `e7e3aca` | io_uring poll, then up to 64 frames read in place from a TPACKET_V2 ring | Direct non-blocking `send` for each copy |

The ring data plane also hashes a flow only when the flow changes, and finds an egress socket in a short list before it hashes the key.

Two reference relays run in the same harness: `naive` (one blocking `recv` and one `send` for each packet) and `pollrelay` (a poll, a `recvmmsg` batch and a `send` for each copy).

## Summary

- The ring uses 7% to 26% fewer cycles for each packet than recvmmsg. recvmmsg uses 18% to 66% fewer than io_uring.
- In bursts and at saturation with fan-out 1, the ring costs less than both reference relays. With evenly spaced packets it costs 11% more than `naive` and 12% less than `pollrelay`. At fan-out 8 it costs between 1% less and 5% more than `pollrelay`.
- At saturation with fan-out 1, the ring relays all of about 1.26M packets/s. recvmmsg relays 92.6%.
- The ring adds no delay. The median delay through the relay is 1.8 to 2.7 µs.
- io_uring is now used only to wait. io_uring with one request for each packet cost more than plain system calls at every arrival pattern measured.

## Test Host and Method

- Intel Core i5-14600K, Linux 7.3.5 (Fedora 44). The relay runs on CPU 5 and the generator on CPU 7 (performance cores). One worker.
- Each build is compiled with the Rust toolchain its commit pins, with line tables.
- The harness sends ESP packets of 1300 bytes from a generator on a veth. The relay republishes them to a dummy device, and the harness counts the copies there.
- `baseline_test.sh` uses two relays on veths, 1400-byte packets and 5 seconds of traffic. It counts the packets that the first relay matched.
- Cost: hardware counters on the relay process, median of 5 trials. Delivery and delay: median of 3 trials.
- Delay: `tcpdump` timestamps each packet at the input and its last copy at the output. The packets carry sequence numbers.
- Arrivals are evenly spaced (one wakeup for each packet) or in bursts of 64.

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

## Limits

- **Not measured:** more than one worker, physical NICs, packet sizes other than 1300 and 1400 bytes, Forward and encap egress at high rates, and the egress send buffer (a dummy device never fills it).
- **Delay tails:** the 99th percentile and above depend on the host scheduler. Compare them only on an isolated host.
- **Frame size:** a frame longer than 1972 bytes does not fit in a ring slot. The worker drops and counts it (`oversize_dropped`).

## Older Figures

Figures from November 2025 are in the git history of `origin/main` (for example `developer_docs/reports/`). Do not compare them with the figures above:

- 1.43M packets/s was not a measurement. A test added five fixed time estimates and divided one second by the sum.
- 1.85M packets/s was a benchmark of io_uring `Send` to localhost, with no relay.
- 307k, 490k, 439k and 97k packets/s came from the relay's own counters, each from one run. "Ingress" counted packets that were then dropped for lack of buffers. Kernel capture drops were not counted until October 2026. In the 439k run, about 46% of the offered packets did not reach the relay.
- The script that produced those figures was deleted on 2025-12-05.
- The only figures counted at a receiver from that period are about 119k packets/s sustained (150k offered, 60 seconds) and 400k packets/s with 0.2% loss (a run of 2.5 seconds).
