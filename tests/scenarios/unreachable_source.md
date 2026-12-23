# Scenario B: Unreachable Source

**The figures are assumptions.** Steps 1 to 6 are measured, and a short form of step 7.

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

## Agreed for 0.2.0

- **A hole in the record is permitted in steps 5 and 6, if the operator can see that it occurred.** MCR keeps no copy of a packet and cannot send it later.
- **Step 7 is 24 hours, with the release candidate.** It shows a slow increase, but it does not prove that MCR runs for weeks. A run with many rule changes finds a leak in them earlier.

## Measured

`tests/performance/unreachable_source/measure.py` plays the steps with three network namespaces: machines, MCR and office. None has a route to the next. A program at the office compares each packet with the one sent. `mcrd` of #126 on 2026-12-23, three runs or more for each step, load 11 to 16.

**The scenario is real:** a program on the MCR host that joins the same group on `eth0` gets 0 packets, because the kernel's reverse path check drops them. With the check off (`rp_filter=0`) it gets all of them.

| Step | Result at the office |
| --- | --- |
| 1 normal | Nothing lost, changed or received twice. Delay in MCR 0.02 ms (median). With the rules in a file, **a few packets out of order** in 4 of 8 runs. |
| 2 burst of 1,000 packets | Nothing lost, changed or out of order |
| 3 alarm after 5 to 30 s of silence | All 12 arrived, in less than 0.4 ms |
| 4 a rule added or removed 4 times each second | The other streams lost nothing |
| 5 link of `eth0` down for 5 s | The data returned less than 0.03 s after the link. **The log says nothing about it.** |
| 5 `eth0` deleted, and made again after 5 s | The data returned **3.7 to 3.9 s** after `eth0` |
| 5 the same after 20 s | The data returned **13.2 to 13.5 s** after `eth0` |
| 6 crash | The data returned in 0.04 to 0.07 s; 73 to 95 vibration packets lost. The log has a warning. `mcrctl worker-stats` starts again from 0 and does not say why. |
| 7, short form: 1,000 rule changes | No more open files. Memory increased by less than 0.2 MB in the first 200 changes, then by 0.1 MB or less. |

### Step 1: packets out of order

An interface that the configuration file names gets one worker for each CPU. The kernel gives a packet to the worker of the CPU that received it. When the sender moves to a different CPU, two workers send packets of one stream at the same time, and a later packet can go first: at most 37 of 40,000. A rule that `mcrctl` adds has one worker, and no packet was out of order.

A network card usually receives all packets of one stream on one CPU, so this is less likely there. That is not measured.

### Step 5: the wait after the interface returns

MCR tries to start the worker again after 0.25 s, 0.5 s, 1 s and so on, up to 16 s. The kernel tells MCR when an interface appears, but this did not reach a retry that already waited. So the wait increased with the time that the interface was away, to 16 s.

With the correction on the branch `netlink-restart`, the data returned 0.01 to 0.03 s after `eth0`, after 5 s and after 20 s away (three runs each).

### Step 7: size of the log

With the usual settings, the log increases by 5 MB a day with one worker, and by 28 MB a day with one worker for each of 20 CPUs (runs of 100 s).

### Run it

```bash
cargo build --release --bins
sudo python3 tests/performance/unreachable_source/measure.py target/release
```

## Which tests serve it now

- `payload_integrity.sh` compares the SHA-256 of 75,000 packets sent and received (steps 1 and 2). It does not run on GitHub.
- `the_first_packet_after_add_is_relayed` sends directly after a rule is added. It has no long quiet time (step 3).
- `supervisor_resilience` has the failures of steps 5 and 6.
- **No test says that its purpose is a source without a route back,** although this is the purpose of MCR. Some tests have it by accident: in `supervisor_resilience`, the input interface has no address.
- **No test looks at memory or open files over a long time** (step 7). `test_worker_restarts_do_not_leak_supervisor_sockets` counts sockets after restarts.

## Not in the scenario

- Commands from the office to the machines. The separation must stay.
- Encrypted data
