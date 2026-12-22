# Performance

This document gives the packet rate and the delay of one MCR worker, and how to get the best rate.
For the measurements that chose the design, see [PERFORMANCE_HISTORY.md](PERFORMANCE_HISTORY.md).

## What One Worker Can Do

One worker uses one CPU core. These are the packet rates at which it uses all of an Intel Core i5-14600K performance core, for ESP packets of 1300 bytes. In parentheses: the total output.

| Outputs for each packet | Republish | Republish with a multicast route | Forward |
| --- | --- | --- | --- |
| 1 | 1,410k (15 Gbit/s) | 1,430k (15 Gbit/s) | 1,450k (15 Gbit/s) |
| 3 | 650k (21 Gbit/s) | 730k (23 Gbit/s) | 930k (30 Gbit/s) |
| 8 | 250k (21 Gbit/s) | 280k (24 Gbit/s) | 360k (31 Gbit/s) |

- **Plan for less than these rates.** They are calculated from the CPU time for each packet under full load. At the full rate, a burst or a short stall causes loss.
- **The number of copies sets the limit.** With three or more outputs, one worker sends 2 to 3 million copies/s in total.
- **Rates measured without loss (Republish):** about 1.2M packets/s with one output, in runs of about one second, and 500k packets/s with three outputs, in runs of 3 seconds. The maximum with three outputs is between this and the rate in the table.
- **Above the limit,** the kernel drops packets at the input, and the worker counts them in `capture_dropped`. The worker continues to relay the other packets.

## Delay

Time from the input of a packet to its last copy, for the same packets:

| Outputs | Arrival | Republish, median (90th percentile) | Forward, median (90th percentile) |
| --- | --- | --- | --- |
| 1 | 10k packets/s, evenly spaced | 2.3 µs (2.6 µs) | 2.2 µs (2.5 µs) |
| 8 | 10k packets/s, evenly spaced | 6.7 µs (7.0 µs) | 5.5 µs (5.9 µs) |
| 1 | 50k packets/s, in bursts of 64 | 1.8 µs (2.9 µs) | 1.7 µs (2.8 µs) |
| 8 | 50k packets/s, in bursts of 64 | 139 µs (240 µs) | 101 µs (168 µs) |

In a burst, a packet waits for the copies of the packets before it.

## Get the Best Rate

1. **Add a multicast route on each output interface of a Republish rule.** At 8 outputs, Republish then uses 11% to 17% fewer CPU cycles. Without the route, the kernel makes and frees a route object for each copy. A default route does not help: the prefix must be `/4` or longer.

   ```bash
   ip route add 239.0.0.0/8 dev eth1 metric 10
   ip route add 239.0.0.0/8 dev eth2 metric 11
   ```

   Give each interface a different metric. Other programs on the host can also use these routes for multicast. To limit this, use the prefix of your output groups.
2. **Do not join an output group on the output interface of the same host.** Each send then costs about 16% more than without a route.
3. **Use Forward if its conditions are acceptable.** At 8 outputs, it uses 27% to 34% fewer CPU cycles than Republish. Forward keeps the source address, and netfilter, IPsec policies and fragmentation do not apply to it (see the [reference manual](../user_docs/REFERENCE.md)).
4. **Use more workers** if one core is not sufficient (see [WORKERS_AND_CPUS.md](WORKERS_AND_CPUS.md)).

## Method and Limits

- **Setup:** Linux 7.3.5, 2026-12-22. The generator sends into a veth, and the relay sends to a dummy device, where the copies are counted. The relay and the generator each have a core. The figures are medians of 3 trials (cycles: 5). The 500k rate is from 2026-12-18.
- **Not measured:** physical NICs, more than one worker, and Encap at high rates. A physical NIC adds the cost of its driver, so expect lower rates.
- **Packet size:** most of the cost is for each copy, not for each byte. Thus small packets give a similar packet rate and a much lower bit rate.
- **Largest frame:** 1972 bytes. The worker drops a longer frame and counts it in `oversize_dropped`.
- **Data and scripts:** [`tests/performance/relay_cost/`](../tests/performance/relay_cost/README.md).
