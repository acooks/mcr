# Performance

This document gives the packet rate and the delay of one MCR worker, and how to get the best rate.
For the measurements that chose the design, see [PERFORMANCE_HISTORY.md](PERFORMANCE_HISTORY.md).

## Packet Rate

One worker uses one CPU core. These are the highest rates that one worker relayed with no loss, on an Intel Core i5-14600K performance core that no other program used. In parentheses: the total output.

<!-- markdownlint-disable MD033 -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/capacity-dark.svg">
  <img alt="Bar chart of the highest packet rate with no loss, for 1, 3 and 8 outputs. The table below has the same figures." src="images/capacity-light.svg">
</picture>
<!-- markdownlint-enable MD033 -->

| Packets | Outputs | Republish | Republish with a multicast route | Forward |
| --- | --- | --- | --- | --- |
| UDP, 128 bytes | 1 | 980k* (1.1 Gbit/s) | at least 1,360k (1.5 Gbit/s) | at least 1,250k (1.4 Gbit/s) |
| UDP, 128 bytes | 3 | 550k (1.9 Gbit/s) | 730k (2.5 Gbit/s) | 930k (3.2 Gbit/s) |
| UDP, 128 bytes | 8 | 250k (2.3 Gbit/s) | 290k (2.6 Gbit/s) | 370k (3.4 Gbit/s) |
| UDP, 1,400 bytes | 1 | 890k (10.1 Gbit/s) | at least 1,230k (14.0 Gbit/s) | at least 1,120k (12.6 Gbit/s) |
| UDP, 1,400 bytes | 3 | 520k (17.6 Gbit/s) | 660k (22.5 Gbit/s) | 890k (30.2 Gbit/s) |
| UDP, 1,400 bytes | 8 | 210k (18.6 Gbit/s) | 260k (23.8 Gbit/s) | 340k (30.3 Gbit/s) |
| ESP, 1,400 bytes | 1 | 810k (9.1 Gbit/s) | at least 1,080k* (12.2 Gbit/s) | at least 1,080k (12.2 Gbit/s) |
| ESP, 1,400 bytes | 3 | 550k (18.5 Gbit/s) | 700k (23.7 Gbit/s) | 890k (30.2 Gbit/s) |
| ESP, 1,400 bytes | 8 | 200k (17.7 Gbit/s) | 280k (25.0 Gbit/s) | 340k (30.3 Gbit/s) |

"At least": the generator could not send faster, and the worker lost nothing. \*: the last three rounds differ by 14% to 19%; all others agree within 10%.

- **Add a multicast route for Republish.** It increases the rate by 16% to 40% (see [Get the Best Rate](#get-the-best-rate)).
- **The number of copies sets the limit.** With three or more outputs, one worker sends 1.6 to 3 million copies/s in total. The packet size has a small effect on the packet rate.
- **Above the limit,** the kernel drops packets at the input, and the worker counts them in `capture_dropped`. The worker continues to relay the other packets.
- **Plan for less on a shared core.** The receive ring holds 1024 packets, about 1 ms of traffic at 1M packets/s. If other programs delay the worker for longer, it loses packets.

## Cloud Machines

The figures above are from a fast desktop CPU. A copy can cost much more on a virtual machine. This table gives the CPU time of the worker for each copy, on the machines that GitHub gives to CI jobs (Republish without a multicast route, UDP packets of 1400 bytes, 50 outputs on a dummy device, 4,000 packets/s):

| CPU | Time for each copy | Copies/s that fill one core |
| --- | --- | --- |
| AMD EPYC 7763 | 3.0 µs | 330k |
| AMD EPYC 9V74 | 2.4 µs | 410k |
| AMD EPYC 9V45 | 2.2 to 3.2 µs | 310k to 460k |
| Intel Xeon 6975P-C | 0.8 µs | 1,190k |

- **The time is in the kernel.** The kernel needs about two to four times as long for each send on these AMD machines as on the Intel ones. The packet size makes almost no difference.
- **A multicast route or Forward helps here too.** In a test of the send call alone on the AMD machines, a route made each send 14% to 17% cheaper. A send as Forward does it cost less than half.
- **CI costs more than a server of your own.** A monitoring program on the CI machines takes 7% to 13% of the time of the worker.

## Delay

Time from the input of a packet to its last copy, for ESP packets of 1400 bytes in groups of 4. Republish without a multicast route, at 10% to 90% of the highest rate:

<!-- markdownlint-disable MD033 -->
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/delay-dark.svg">
  <img alt="Line charts of the median and 90th percentile delay against the packet rate, for 1 and 8 outputs. The table below has figures at 10%, 50% and 90% load." src="images/delay-light.svg">
</picture>
<!-- markdownlint-enable MD033 -->

| Outputs | Packets/s | Median | 90th percentile | 99th percentile |
| --- | --- | --- | --- | --- |
| 1 | 81k | 1.7 µs | 2.5 µs | 42.8 µs |
| 1 | 403k | 1.7 µs | 2.7 µs | 114.1 µs |
| 1 | 726k | 1.6 µs | 13.3 µs | 327.1 µs |
| 8 | 20k | 12.1 µs | 16.4 µs | 45.3 µs |
| 8 | 98k | 12.0 µs | 16.8 µs | 164.3 µs |
| 8 | 176k | 12.9 µs | 171.3 µs | 535.0 µs |

The median does not change with the load. At a high load, some packets wait much longer.

## Get the Best Rate

1. **Add a multicast route on each output interface of a Republish rule.** Without it, the kernel makes and frees a route object for each copy. A default route does not help: the prefix must be `/4` or longer.

   ```bash
   ip route add 239.0.0.0/8 dev eth1 metric 10
   ip route add 239.0.0.0/8 dev eth2 metric 11
   ```

   Give each interface a different metric. Other programs on the host can also use these routes for multicast. To limit this, use the prefix of your output groups.

   Do not add a gateway (`via`) to the route. In a test with a gateway that did not answer, all copies on that output were lost.

   `ip route add` does not survive a reboot. To keep the route, put it in the network configuration of the host. MCR relays the same packets without the route, at a higher CPU cost.

2. **Do not join an output group on the output interface of the same host.** Each send then costs about 16% more than without a route.

3. **Give the worker a core of its own.** Pin it with a `pinning` entry (see [WORKERS_AND_CPUS.md](WORKERS_AND_CPUS.md)), and keep other programs off that core.

4. **Use Forward if its conditions are acceptable.** Forward keeps the source address, and netfilter, IPsec policies and fragmentation do not apply to it (see the [reference manual](../user_docs/REFERENCE.md)).

5. **Use more workers** if one core is not sufficient and there are several feeds. Set `--num-workers` or `pinning`. All packets of one feed go to one worker.

## Method and Limits

- **Setup:** Linux 7.3.5, 2026-12-22. The generator sends bursts of 64 packets into a veth. The relay sends to a dummy device, where the copies are counted. Both run on reserved CPUs.
- **Rate:** the highest rate, in steps of 5%, with no loss in three runs of 2 seconds. The figures are the median of three rounds.
- **Cloud machines:** 2026-12-27 and 2026-12-28, on 22 CI machines. The range is the difference between machines with the same CPU. The third column is calculated from the second, not measured.
- **Not measured:** physical NICs, more than one worker, and Encap at high rates. A physical NIC adds the cost of its driver, so expect lower rates.
- **Largest frame:** 1972 bytes. The worker drops a longer frame and counts it in `oversize_dropped`.
- **Data and scripts:** [`tests/performance/relay_cost/`](../tests/performance/relay_cost/README.md).
