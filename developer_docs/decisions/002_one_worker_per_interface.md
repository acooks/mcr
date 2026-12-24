# ADR 002: One Worker for Each Interface by Default

- **Status:** Accepted
- **Date:** 2025-12-04, recorded here 2026-12-24
- **Subject:** The number of workers of an interface, and how they divide its packets

## Context

The multi-interface design of 2025-12-04 said: "One worker per interface by default (conservative resource usage)", and more workers only on request.
The code did this only for rules that `mcrctl` added.
An interface in the startup configuration file got one worker for each CPU of the host.
No commit gives a reason for the difference.

The workers of an interface divided its packets by the CPU that received each packet.
When the packets of one feed arrived on two CPUs, two workers relayed them, and some left in the wrong order.

## Measurements

2026-12-24, four feeds with 20,000 packets/s in total, on a busy host with 20 CPUs (`tests/performance/packet_order/measure.py`).
The sender stayed on one CPU, or moved to a different CPU every 20 packets.

| Workers | Selected by | Out of order, of 40,000 | CPU time of the workers for each packet |
| --- | --- | --- | --- |
| 1 | - | 0 | 4.6 to 7.4 µs |
| 4 | Receiving CPU | 0 (sender on one CPU), 3,668 to 5,182 (moving) | 4.6 to 6.9 µs |
| 4 | Source and destination address | 0 | 8.1 to 10.5 µs |

Several workers that share the packets by address each get fewer packets at a time, so they wake up more often.
The highest rate of several workers is not measured.

## Decision

1. An interface has one worker by default. `--num-workers` and `pinning` give more.
2. When an interface has several workers, the source and destination address of a packet select its worker. All packets of a feed go to one worker.

## Consequences

- Packets of a feed leave in the order that they arrived, for each number of workers.
- The memory and the number of processes do not depend on the number of CPUs of the host.
- An operator with more packets than one worker can relay must set `--num-workers` or `pinning`.
- One feed cannot use more than one worker. Two busy feeds can get the same worker while a different worker is idle.
- With several workers, a worker usually does not run on the CPU that received the packet.
