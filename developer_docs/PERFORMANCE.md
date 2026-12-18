# Performance

This document gives the measured performance of the data plane, how it was
measured, and how the figures relate to older figures in the project history.
The raw data is in
[`tests/performance/relay_cost/results/2026-12-18/`](../tests/performance/relay_cost/results/2026-12-18/).
To repeat the measurement between two commits, run
[`tests/performance/relay_cost/compare.sh`](../tests/performance/relay_cost/compare.sh).

## Summary (2026-12-18)

The comparison is between two data planes:

- **old**: `origin/main` at `27e9e94` (March 2026). One io_uring ring per
  worker. Each packet is received with one io_uring `Recv` and sent with an
  io_uring `Send`, through a buffer pool.
- **new**: this branch. io_uring only waits: one poll on the capture socket, a
  stats timeout and the command read. A worker reads up to 64 packets with one
  `recvmmsg` and sends each copy with a non-blocking `send` or `sendmsg`.

Two reference relays from the harness run beside them: `naive` (one blocking
`recv` and one `send` per packet) and `pollrelay` (a poll, a `recvmmsg` batch
and a `send` per copy, in about 90 lines).

Results:

- The new data plane uses fewer instructions per packet than the old one at
  every arrival pattern and fan-out. It is within 10% to 20% of the reference
  relays.
- The new data plane relays about 25% to 30% more at saturation and with
  fan-out 3. Delivery is counted on the output device.
- The old data plane spends about 46,000 instructions on each wakeup. The new
  one spends about 7,700. Most of the old cost is io_uring arming a poll and
  running task work for each `Recv`.
- At 300k to 500k packets/s with fan-out 1, the new data plane lost 0.1% to
  0.3% in some runs, and the old one lost none. See [Known weak points](#known-weak-points).

## Test host and conditions

- Intel Core i5-14600K, Linux 7.3.5 (Fedora 44). Relay pinned to CPU 5,
  generator to CPU 7 (performance cores).
- Both builds compiled with Rust 1.97.1 and line tables, from `git archive`
  of their commit.
- The host was busy: load average 22 to 32 during the cost runs, 5 to 22
  during the rate runs. Builds alternate trial by trial, so the load falls
  on both. Instruction counts change little with load. Cycles, CPU time and
  delivery change more.
- One worker on one core. Input on a veth, output to a dummy device (the
  harness) or a second veth (the topology test). No physical NIC.

## Cost per packet

Method: `run.sh` with `INSNS=1`. 1300-byte ESP packets, Republish to the
output. Instructions and cycles come from hardware counters on the relay
process. Median of 5 trials. The counts include about one second of idle
time around each trial.

Instructions per input packet, user and kernel:

| Fan-out | Arrival | old | new | naive | pollrelay |
| ------- | ------- | --- | --- | ----- | --------- |
| 1 | evenly spaced, 10k/s | 61,115 | 16,656 | 11,819 | 14,255 |
| 1 | evenly spaced, 50k/s | 53,868 | 15,780 | 11,309 | 13,590 |
| 1 | bursts of 64, 10k/s | 15,397 | 9,031 | 7,628 | 7,706 |
| 1 | saturation | 14,227 | 9,154 | 7,855 | 7,686 |
| 8 | evenly spaced, 10k/s | 124,358 | 61,548 | 52,548 | 54,822 |
| 8 | bursts of 64, 10k/s | 80,917 | 54,168 | 48,412 | 48,494 |
| 8 | saturation | 81,542 | 56,202 | 50,582 | 50,278 |

Evenly spaced packets give one wakeup per packet. Bursts of 64 give one
wakeup per 64 packets. The difference between the two rows is the cost of a
wakeup:

| | old | new | naive | pollrelay |
| --- | --- | --- | --- | --- |
| Instructions per wakeup | about 46,000 | about 7,700 | about 4,200 | about 6,600 |
| Instructions per packet, wakeups shared | about 15,400 | about 9,000 | about 7,600 | about 7,700 |
| Instructions per extra copy (fan-out 8 minus 1, divided by 7) | about 9,600 | about 6,700 | about 6,100 | about 6,100 |

[`summary.txt`](../tests/performance/relay_cost/results/2026-12-18/summary.txt)
also has the kernel share, cycles and CPU time.

## Where the cycles go

Method: `perf record -g` on the relay at 50k evenly spaced packets/s.
Profiles per symbol are in `profile-*.txt` in the results directory.

- **old**, fan-out 1: spin locks (7.0% and 4.2%), io_uring task work
  (`tctx_task_work_run` 3.9%, `io_poll_task_func` 1.5%), poll arming for each
  receive (`io_arm_apoll` 3.8%, `__io_arm_poll_handler` 1.3%), SipHash in user
  space (2.4%).
- **new**, fan-out 1: the copy of each packet to user space (`_copy_to_iter`
  10.2%), `packet_recvmsg`, the IP output path (`ip_finish_output2`,
  `selinux_ip_postroute`) and system call entry. These are costs that every
  relay of this kind has.

## Delivery at high rates

Method: `run.sh` at fixed rates, 3 trials, median. Delivered copies are
counted on the output device. The generator reached every requested rate;
`gen_pps` in `rate.txt` records it per trial.

| Fan-out | Offered | old | new | pollrelay |
| ------- | ------- | --- | --- | --------- |
| 1 | 100k to 300k/s | 100% | 99.9% to 100% | 100% |
| 1 | 400k to 500k/s | 100% | 99.7% to 99.9% | 100% |
| 1 | saturation, about 1.24M/s | 68.6% | 88.9% | 99.7% |
| 3 | 400k/s | 97.4% to 99.4% | 100% | 100% |
| 3 | 500k/s | 76.6% to 76.8% | 95.5% to 97.0% | 99.8% to 100% |
| 3 | saturation, about 1.4M/s | 27.4% | 34.3% | 37.9% |

## Topology test

Method: each build runs its own `tests/topologies/baseline_test.sh`: a
generator, two relays and a sink on veths, 1400-byte packets, 5 seconds of
traffic. The figure is the packets that the first relay matched, divided by
the packets sent. The relay counts them, so a capture drop shows as a lower
figure, but the sink does not count.

| Offered | old (3 runs) | new (3 runs) |
| ------- | ------------ | ------------ |
| 100k/s | 100%, 100%, 100% | 100%, 100%, 100% |
| 300k/s | 100%, 100%, 100% | 99.8%, 100%, 100% |
| 500k/s | 69.7%, 74.4%, 74.4% | 90.0%, 94.7%, 95.3% |

The old build failed the test's 70% gate in one run at 500k/s.

## Known weak points

- **Small loss during scheduling stalls.** The new capture queue is 1 MB
  requested, 2 MB effective. It holds what arrives while the worker is off its
  CPU, and it limits the delay under overload. The old queue was 16 MB. On
  this busy host, the smaller queue overflowed in some runs at 300k to 500k
  packets/s. The size is a trade-off between loss during stalls and delay
  under overload.
- **Gap to the minimal relay.** At saturation the new data plane delivers
  88.9% and `pollrelay` delivers 99.7%. The difference is MCR's own work for
  each packet: rule lookup, statistics and flow counters.
- **The copy to user space** is the largest single cost of the new data plane.
  A memory-mapped receive ring (`PACKET_RX_RING`, TPACKET_V3) or io_uring
  multishot receive with provided buffers can remove it. Neither has been
  tried in this project.
- **Not measured:** more than one worker, physical NICs, packet sizes other
  than 1300 and 1400 bytes, Forward and encap egress at high rates, latency.

## Older figures

Figures from November 2025 are in the git history (for example
`developer_docs/reports/` on `origin/main`). Do not compare them with the
figures above:

- 1.43M packets/s (November 2025) was not a measurement. The test added five
  fixed time estimates and divided one second by the sum.
- 1.85M packets/s was a benchmark of io_uring `Send` to localhost, with no
  relay.
- 307k, 490k, 439k and 97k packets/s came from the relay's own counters
  divided by the generator's run time, each from one run. "Ingress" counted
  packets that were then dropped for lack of buffers. Kernel capture drops
  were not counted until October 2026. In the 439k run, about 46% of the
  offered packets did not reach the relay.
- The script that produced those figures was deleted on 2025-12-05.
- The only figures from that period that were counted at a receiver are about
  119k packets/s sustained (150k offered, 60 seconds) and 400k packets/s with
  0.2% loss (a run of 2.5 seconds).

On this host, the old data plane relays about 370k of 500k packets/s in the
topology test. That agrees approximately with the 439k figure, with the
difference that kernel drops are now counted.
