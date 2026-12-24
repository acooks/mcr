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
- The default of `--num-workers` is 1. For the reasons, see [ADR 002](./decisions/002_one_worker_per_interface.md).
- The total number of workers is the sum over all interfaces. For example, a configuration file with 3 interfaces and no `pinning` section starts 3 workers.
- Each worker maps a receive ring of 2 MB (`src/worker/rx_ring.rs`).
- The workers of an interface run until the supervisor stops. They do not stop when the last rule of the interface is removed.

If one worker is not sufficient for an interface, set `--num-workers`, or give the interface a `pinning` entry with more cores. An interface that only runtime rules name gets one worker.

## Fanout Groups

- **Each interface has a group:** Every capture socket joins a fanout group, also when the interface has only one worker. The workers of one interface share one group. Different interfaces, and different supervisors, have different groups.
- **Group ID:** The kernel selects the ID. The first socket of an interface joins with `PACKET_FANOUT_FLAG_UNIQUEID`. The kernel then makes a group with an ID that no other group in the network namespace has. The supervisor reads the ID with `getsockopt(PACKET_FANOUT)`, and the next sockets of the interface join with that ID (`WorkerManager::open_capture_socket` in `src/supervisor/worker_manager.rs`). The ID can be any 16-bit value, 0 included.
- **Group lifetime:** The kernel keeps a group while one of its sockets is open. The supervisor keeps its copy of each capture socket until it reaps the worker. Thus the group of an interface stays open while the supervisor knows of one of its workers, and a restarted worker joins it. When the supervisor has reaped all the workers of an interface, the group is closed, and the next worker makes a new group with a new ID. The supervisor opens the sockets of an interface one at a time, so two workers that start together cannot make two groups.
- **Mode:** `PACKET_FANOUT_CBPF` with `PACKET_FANOUT_FLAG_IGNORE_OUTGOING`. The program is `fanout_program` in `src/worker/tap_filter.rs`. It returns a hash of the source and destination address. MCR does not set `PACKET_FANOUT_FLAG_ROLLOVER`. Thus a worker with a full ring drops frames, also when the other workers of the interface are idle. The worker counts these frames in `capture_dropped`.
- **Selection:** The kernel gives a frame to member h mod n, for a hash h and n members. Thus one worker gets all packets of a feed (one source to one group), whole or in fragments, and relays them in the order that they arrived. Different feeds can get different workers.
- **Worker exit:** When the supervisor reaps a worker that exited, the kernel removes its socket from the group. The other workers of the interface then receive all frames until the replacement joins. The supervisor reaps a worker when `SIGCHLD` reports its exit. Until then the socket stays in the group, and the frames that the kernel gives it are lost.

## Path of a Frame

```mermaid
flowchart TD
    NIC["NIC: RSS hash selects an RX queue"] --> IRQ["Interrupt of the queue on CPU A"]
    IRQ -- "RPS off" --> CPU["Kernel processes the frame on CPU c"]
    IRQ -- "RPS on: RPS hash selects CPU c" --> CPU
    CPU --> F["Fanout group: member h mod n<br/>(h: hash of the addresses)"]
    F --> W["Receive ring of that worker"]
```

With RPS off, c is A. The kernel copies the frame into the ring on CPU c, before IP processing.

## Load and Cache Locality

- **One feed, one worker:** The rate of one feed cannot be more than one worker can relay. More workers help only when there are many feeds.
- **Uneven load:** The hash does not know the rate of a feed. Two busy feeds can get the same worker while a different worker is idle.
- **Receiving CPU:** The CPU that receives a frame has no effect on the selection of the worker. RSS and RPS spread the work of the kernel, not the work of the workers.
- **Order:** RSS and RPS keep the packets of one flow on one CPU, so they arrive in order. MCR keeps the order in which the kernel gives it the packets.
- **Cache locality:** With one worker for an interface, pin it to a core near the CPU that receives the frames (the same L2 or L3 cache). With several workers, a worker usually gets frames from other CPUs.
- **After a restart:** When a worker exits, the kernel moves the last member of the group into its position. The replacement joins at the end. Some feeds then go to a different worker, and packets can leave in the wrong order at that moment.

## Configure the Host

These steps spread the work of the kernel over several CPUs. Do them for an input interface when one CPU cannot receive all its frames. Replace `eth0` and the values with your own. Use the kernel document for the details of each step.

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

4. Use RPS when the NIC has no RSS or has too few queues. Virtual NICs often have one queue. The value is a hexadecimal CPU mask, here CPUs 0 to 3:

   ```bash
   echo f | sudo tee /sys/class/net/eth0/queues/rx-0/rps_cpus
   ```

For the worker count and the `pinning` entry, see [REFERENCE.md](../user_docs/REFERENCE.md#workers).

## Verify

| Check | Command | Expected result |
| --- | --- | --- |
| Frames on each RX queue | `ethtool -S eth0` (counter names depend on the driver) | Each queue increases. |
| Receive processing on each CPU | `grep NET_RX /proc/softirqs` | The selected CPUs increase. |
| Frames for each worker | `mcrctl worker-stats` | With many feeds, `packets_received` increases on each worker of the interface. `capture_dropped` stays at 0. |
| CPU of each worker | `mcrctl list-workers`, then `taskset -pc <PID>` | A pinned worker shows its one core. |

## Problems

| Symptom | Cause | Action |
| --- | --- | --- |
| One worker receives all frames. | There is only one feed, or the hash gives all feeds to one worker. | One feed always goes to one worker. For a few feeds, change the number of workers. |
| One worker counts `capture_dropped` while others are idle. | The hash gives too many busy feeds to one worker. | Change the number of workers. |

## Interface Re-create

When an interface is deleted and created again, the supervisor stops its workers and starts new ones on the new interface. When the supervisor has reaped all the old workers, their group is closed. The new workers make a new group, with a new ID. For the checks and the order of events, see [ARCHITECTURE.md](./ARCHITECTURE.md#interface-re-create).

## Limits

- An operator cannot assign a feed to a worker.
- A worker captures on only one interface. No worker serves more than one interface.
- **Other programs:** The kernel selects a free ID when MCR makes a group. A different program that joins groups with IDs that it selects itself can select the ID of an MCR group. If it uses the same fanout mode on the same interface, it then shares the frames of that group.

## References

- [Scaling in the Linux Networking Stack](https://docs.kernel.org/networking/scaling.html): RSS, RPS, RFS and XPS.
- [packet(7)](https://man7.org/linux/man-pages/man7/packet.7.html): `PACKET_FANOUT`.
- [ethtool(8)](https://man7.org/linux/man-pages/man8/ethtool.8.html).
