# Scenario B: Unreachable Source

**The figures are assumptions.** This is a draft: the needs are not agreed and nothing is measured.

A factory keeps its machines on a network of their own. For security, the office network has no route to it, and the machines have no route to the office. The sensors on the machines send their data to multicast groups. An operator in the office watches it, and a computer there records it.

A normal router drops these packets, because it has no route back to the sensor. MCR has one interface in each network and relays them. This is the reason that MCR exists.

```text
Machine network                         Office network
40 sensors --239.30.0.1--> eth0 [MCR] eth1 --239.30.1.1--> operator's screen, recorder
```

| Stream | Traffic |
| --- | --- |
| Readings | 40 sensors, each 1 packet/s of 200 bytes |
| Vibration | 1 sensor, 2,000 packets/s of 1,000 bytes, thus 16 Mbit/s |
| Alarm | 1 packet when something is wrong. There can be days between two alarms. |

- **Nobody sends a packet again.** A lost reading is a hole in the record. A lost alarm can cause damage.
- **The rate is low.** The difficulty is to be correct for weeks, with nobody at the computer.
- **Each message contains the name of its sensor.** MCR in Republish mode replaces the source address, so the recorder cannot use it.

| Step | What happens | What people need |
| --- | --- | --- |
| 1 normal | All sensors send | Each packet arrives one time, unchanged and in order |
| 2 burst | A machine starts, and all 40 sensors send 25 packets at the same moment | The same |
| 3 alarm | One packet after a long time with no packet for that rule | It arrives. The first packet is as safe as the others. |
| 4 new sensor | A rule is added, and one is removed | The other streams lose nothing |
| 5 machine network fails | `eth0` loses its link, or is deleted and made again | The data returns without help, soon after the network does |
| 6 crash | The MCR worker is killed | The data returns quickly. The counters show the operator that there was a hole. |
| 7 weeks | MCR runs with this traffic, and step 4 occurs each hour | Memory, open files and delay do not increase. The log does not fill the disk. |

## Questions

1. Is a hole in the record permitted in steps 5 and 6, if the operator can see that it occurred? MCR cannot keep packets for later.
2. How long must step 7 be before a release? The plan has 24 hours. Many rule changes in a short time can find a leak earlier, but cannot replace the long run.

## Which tests serve it now

- `payload_integrity.sh` compares the SHA-256 of 75,000 packets sent and received (steps 1 and 2). It does not run on GitHub.
- `the_first_packet_after_add_is_relayed` sends directly after a rule is added. It has no long quiet time (step 3).
- `supervisor_resilience` has the failures of steps 5 and 6.
- **No test says that its purpose is a source without a route back,** although this is the purpose of MCR. Some tests have it by accident: in `supervisor_resilience`, the input interface has no address.
- **No test looks at memory or open files over a long time** (step 7). `test_worker_restarts_do_not_leak_supervisor_sockets` counts sockets after restarts.

## Not in the scenario

- Commands from the office to the machines. The separation must stay.
- Encrypted data
