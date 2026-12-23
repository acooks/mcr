# Workers, Fanout and CPUs

This document tells how MCR assigns workers to interfaces and CPUs, how the kernel divides the frames of an interface between its workers, and how to set up the host so that the load spreads.

- For the data plane of one worker, see [ARCHITECTURE.md](./ARCHITECTURE.md#4-the-data-plane).
- For `--num-workers` and the `pinning` field, see [REFERENCE.md](../user_docs/REFERENCE.md#workers).
- For RSS, RPS and IRQ affinity in general, see the kernel document [Scaling in the Linux Networking Stack](https://docs.kernel.org/networking/scaling.html).

## Interfaces and Workers

- Each worker captures on one interface. Each interface has its own workers.
- The supervisor opens the capture socket of each worker. It binds the socket to the interface, adds it to the fanout group of the interface, and sends it to the worker (`create_af_packet_socket` in `src/supervisor/socket_helpers.rs`).
- The supervisor sends a worker only the rules whose `input_interface` is the interface of that worker. All workers of one interface hold the same rules.
- The `--interface` option of `mcrd supervisor` has no effect.

```mermaid
flowchart LR
    S[Supervisor]
    E0[eth0] --> G0["Fanout group A"]
    E1[eth1] --> G1["Fanout group B"]
    G0 --> W0["Worker: eth0, core 0"]
    G0 --> W1["Worker: eth0, core 1"]
    G1 --> W2["Worker: eth1, core 0"]
    S -. "rules of eth0" .-> W0
    S -. "rules of eth0" .-> W1
    S -. "rules of eth1" .-> W2
```

## Number of Workers

The table in [ARCHITECTURE.md](./ARCHITECTURE.md#workers-and-cores) gives the number of workers for each interface. The code is in `WorkerManager::get_or_create_interface` (`src/supervisor/worker_manager.rs`). These facts follow from it:

- At startup, the supervisor starts workers for each interface in `Config::get_interfaces` (`src/config.rs`). This list has the input and output interfaces of all rules, and the interfaces of the `pinning` section. Thus an interface that is only an output also gets `--num-workers` capture workers.
- The default of `--num-workers` is the CPU count from `std::thread::available_parallelism`.
- The total number of workers is the sum over all interfaces. For example, a configuration file with 3 interfaces on a host with 16 CPUs and no `pinning` section starts 48 workers.
- Each worker maps a receive ring of 2 MB (`src/worker/rx_ring.rs`).
- The workers of an interface run until the supervisor stops. They do not stop when the last rule of the interface is removed.

To keep the number of workers low on a host with many interfaces, give each interface a `pinning` entry with few cores. An interface that only runtime rules name gets one worker.

## Fanout Groups

- **Each interface has a group:** Every capture socket joins a fanout group, also when the interface has only one worker. The workers of one interface share one group. Different interfaces, and different supervisors, have different groups.
- **Group ID:** The kernel selects the ID. The first socket of an interface joins with `PACKET_FANOUT_FLAG_UNIQUEID`. The kernel then makes a group with an ID that no other group in the network namespace has. The supervisor reads the ID with `getsockopt(PACKET_FANOUT)`, and the next sockets of the interface join with that ID (`WorkerManager::open_capture_socket` in `src/supervisor/worker_manager.rs`). The ID can be any 16-bit value, 0 included.
- **Group lifetime:** The kernel keeps a group while one of its sockets is open. The supervisor keeps its copy of each capture socket until it reaps the worker. Thus the group of an interface stays open while the supervisor knows of one of its workers, and a restarted worker joins it. When the supervisor has reaped all the workers of an interface, the group is closed, and the next worker makes a new group with a new ID. The supervisor opens the sockets of an interface one at a time, so two workers that start together cannot make two groups.
- **Mode:** `PACKET_FANOUT_CBPF` with `PACKET_FANOUT_FLAG_IGNORE_OUTGOING`. The program is `fanout_program` in `src/worker/tap_filter.rs`. For a whole packet it returns the CPU, as `PACKET_FANOUT_CPU` does. MCR does not set `PACKET_FANOUT_FLAG_ROLLOVER`. Thus a worker with a full ring drops frames, also when the other workers of the interface are idle. The worker counts these frames in `capture_dropped`.
- **Selection:** The kernel gives frames from CPU c to member c mod n, for n members numbered in the order that they joined. If the receiving CPUs do not give all values from 0 to n−1, some workers get no frames. For example, with 4 workers and frames on CPUs 0 and 1 only, two workers stay idle.
- **Fragments:** The sum of the source and destination address selects the member, not the CPU. The fragments of one datagram can arrive on two CPUs (WireGuard does this at times), but one worker must get them all. As a result, the fragmented and the whole packets of one feed can go to different workers and leave in a different order. One worker for the interface prevents this.
- **Worker exit:** When the supervisor reaps a worker that exited, the kernel removes its socket from the group. The other workers of the interface then receive all frames until the replacement joins. The supervisor reaps a worker when `SIGCHLD` reports its exit. Until then the socket stays in the group, and the frames that the kernel gives it are lost.

## Path of a Frame

```mermaid
flowchart TD
    NIC["NIC: RSS hash selects an RX queue"] --> IRQ["Interrupt of the queue on CPU A"]
    IRQ -- "RPS off" --> CPU["Kernel processes the frame on CPU c"]
    IRQ -- "RPS on: RPS hash selects CPU c" --> CPU
    CPU --> F["Fanout group: member c mod n<br/>(a fragment: by its addresses)"]
    F --> W["Receive ring of that worker"]
```

With RPS off, c is A. The kernel copies the frame into the ring on CPU c, before IP processing.

## Load and Cache Locality

- **One flow, one worker:** RSS and RPS hash the addresses, and optionally the ports, of a packet. All packets of one flow get the same hash, so they go to one CPU and one worker. Thus the rate of one flow cannot be more than one worker can relay. More workers help only when there are many flows.
- **Cache locality:** A worker gets the frame in the cache of its CPU only if it runs on the receiving CPU. Workers without a `pinning` entry are not pinned, so the scheduler decides. For locality, do these steps:
  1. Give the interface a `pinning` entry such as `eth0: [0, 1, 2, 3]`. The supervisor starts the workers, and they join the group, in the order of the list.
  2. Make sure that each core at position i of the list has a number c with c mod n = i. The list `[4, 5, 6, 7]` also meets this rule.
  3. Send the frames of the interface to the cores of the list only, with RSS, IRQ affinity or RPS.
- **After a restart:** When a worker exits, the kernel moves the last member of the group into its position. The replacement joins at the end. The CPU-to-worker map then no longer agrees with the `pinning` list. A restart of `mcrd` makes them agree again.

## Configure the Host

Do these steps for each input interface. Replace `eth0` and the values with your own. Use the kernel document for the details of each step.

1. Show the RSS queues, then set the number of queues:

   ```bash
   ethtool -l eth0
   sudo ethtool -L eth0 combined 4
   ```

2. Show the fields that RSS hashes for UDP. To add the ports, set `sdfn` (source and destination address, source and destination port). Not all NICs accept this.

   ```bash
   ethtool -n eth0 rx-flow-hash udp4
   sudo ethtool -N eth0 rx-flow-hash udp4 sdfn
   ```

3. Set the CPU of each queue interrupt. Find the IRQ numbers in `/proc/interrupts`. `irqbalance` can change these values, so stop it or configure it. See [SMP IRQ affinity](https://docs.kernel.org/core-api/irq/irq-affinity.html).

   ```bash
   echo 0 | sudo tee /proc/irq/<IRQ>/smp_affinity_list
   ```

4. Use RPS when the NIC has no RSS or has fewer queues than workers. Virtual NICs often have one queue. The value is a hexadecimal CPU mask, here CPUs 0 to 3:

   ```bash
   echo f | sudo tee /sys/class/net/eth0/queues/rx-0/rps_cpus
   ```

For the worker count and the `pinning` entry, see [REFERENCE.md](../user_docs/REFERENCE.md#workers).

## Verify

| Check | Command | Expected result |
| --- | --- | --- |
| Frames on each RX queue | `ethtool -S eth0` (counter names depend on the driver) | Each queue increases. |
| Receive processing on each CPU | `grep NET_RX /proc/softirqs` | The selected CPUs increase. |
| Frames for each worker | `mcrctl worker-stats` | `packets_received` increases on each worker of the interface. `capture_dropped` stays at 0. |
| CPU of each worker | `mcrctl list-workers`, then `taskset -pc <PID>` | A pinned worker shows its one core. |

## Problems

| Symptom | Cause | Action |
| --- | --- | --- |
| One worker receives all frames. | One CPU receives all frames: no RSS or RPS, or only one flow. | Set up RSS or RPS. One flow always goes to one worker. |
| Some workers receive no frames. | The receiving CPU numbers modulo n do not give all members. | Spread frames over more CPUs, or change the number of workers. |
| One worker counts `capture_dropped` while others are idle. | The hash puts too many flows on one CPU. | Add the ports to the hash (step 2), or use more queues. |
| Locality is lost after a worker restart. | The order of the group members changed. | Restart `mcrd`. |

## Interface Re-create

When an interface is deleted and created again, the supervisor stops its workers and starts new ones on the new interface. When the supervisor has reaped all the old workers, their group is closed. The new workers make a new group, with a new ID. For the checks and the order of events, see [ARCHITECTURE.md](./ARCHITECTURE.md#interface-re-create).

## Limits

- The design (D21, D23) has one worker for each CPU core and assigns rules to cores. The code does not assign rules to cores.
- A worker captures on only one interface. No worker serves more than one interface.
- **Other programs:** The kernel selects a free ID when MCR makes a group. A different program that joins groups with IDs that it selects itself can select the ID of an MCR group. If it uses the same fanout mode on the same interface, it then shares the frames of that group.

## References

- [Scaling in the Linux Networking Stack](https://docs.kernel.org/networking/scaling.html): RSS, RPS, RFS and XPS.
- [packet(7)](https://man7.org/linux/man-pages/man7/packet.7.html): `PACKET_FANOUT`.
- [ethtool(8)](https://man7.org/linux/man-pages/man8/ethtool.8.html).
