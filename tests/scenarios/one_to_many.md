# Scenario D: One to Many

**The figures are assumptions.**

An organisation has 50 sites. Each site has a network of its own, a VLAN on one gigabit port of the MCR host. The main office sends a live video feed, and sometimes a spoken announcement. MCR makes one copy for each site.

One multicast copy is sufficient for all receivers in one network. Thus MCR makes 50 copies only because there are 50 networks.

| Stream | Marking | Traffic | Copies |
| --- | --- | --- | --- |
| Video | AF41 | 8 Mbit/s, 30 frames/s, a key frame of 150 KB every 2 s: about 714 packets/s | 35,700/s |
| Announcement | EF | 50 packets/s of 172 bytes | 2,500/s |
| Total | | 764 packets/s | 38,200/s, about 420 Mbit/s on the port |

| Step | What happens | What people need |
| --- | --- | --- |
| 1 normal | Video, then an announcement with it | Each site gets each frame complete. Speech has no gap. |
| 2 key frame | A key frame arrives during the announcement | The same |
| 3 site down | The link of one site goes down, and returns | The other 49 sites notice nothing. The site gets the feed again without help. |
| 4 new site | A site is added, and one is removed | The other sites notice nothing |
| 5 crash | The MCR worker is killed | All sites get the feed again quickly |

## What it says about the minimum rate

One feed with its announcement is 38,200 copies/s, so a minimum rate is a number of feeds:

| Minimum rate | Feeds to 50 sites |
| --- | --- |
| 100,000 copies/s | 2 |
| 300,000 copies/s, about what `high_fanout_50` needs now | 7 |

The gigabit port itself has room for 2 such feeds. More feeds need more ports.

The average rate is not the whole need. A key frame is 108 packets, thus 5,400 copies. The next frame comes after 33 ms.

| What limits the copies | Time for one key frame |
| --- | --- |
| MCR at 326,000 copies/s, as on a typical GitHub machine | 17 ms |
| MCR at 100,000 copies/s | 54 ms |
| The gigabit port | 63 ms |

An announcement packet that arrives behind the key frame can wait for about this time. On this gigabit port, the port is slower than MCR in each case. So here a faster MCR moves the wait to the queue of the port, and does not remove it.

## Which tests serve it now

- `high_fanout_50` serves the rate only. It sends to 50 groups on `lo`, not to 50 networks.
- `tree_fanout` sends to 3 outputs.
- `supervisor_resilience` takes the only output down, and deletes it and makes it again. No test does this to one of many outputs and examines the others.

## Measured

`tests/performance/one_to_many/measure.py` plays the feed to 50 VLAN interfaces, on 2026-12-23, with `mcrd` of #120. All interfaces are virtual. The computer was busy with other work, so losses are reliable and the delays are only a guide.

| Step | Result |
| --- | --- |
| 1 normal, 2 key frame | Each site got each packet, in 20 of 20 runs. The queue of the port must be large enough, see below. |
| 3 site down | The other 49 sites lost nothing, in 10 of 10 runs. The site got the feed again 0.1 s to 0.3 s after its interface was back. |
| 4 new site | The other sites lost nothing, also with 300 changes at 5 each second. The new site got the feed in less than 0.1 s. |
| 5 crash | **All sites lost the feed for 0.4 s to 1.1 s.** "Quickly" is not defined yet. |

### Before #120, a deleted interface interrupted all sites

A send to a deleted interface made the worker exit, and one worker serves all 50 sites. All other 49 sites lost the feed for 0.4 s to 0.9 s, in 8 of 8 runs.

### The queue of the port must hold one complete key frame

A normal frame is 22 packets, thus 1,100 copies at the same moment. A key frame is 5,350 copies. MCR sends them faster than a gigabit port can, so they wait in the queue that Linux keeps for the port.

The size of this queue decides if copies are lost. The type of queue decides how long speech waits. Three runs of 10 s for each queue and each mode, thus 6 runs in each row, with 5 key frames in each run:

| Queue at 1 Gbit/s | Key frames incomplete at a site | Speech lost | Speech delay, 99% |
| --- | --- | --- | --- |
| `pfifo`, 1,000 packets | All | 0.6% to 0.9% | 12 ms to 15 ms |
| `pfifo_fast`, 1,000 packets | All | Republish: none. Forward: 0.9% to 5.8% | Republish: 5 ms to 6 ms. Forward: 12 ms to 13 ms |
| `fq_codel`, 1,000 packets | All | 0.1% or less | 5 ms to 12 ms |
| `pfifo`, 10,000 packets | None | None | 42 ms |
| `pfifo_fast`, 10,000 packets | None | None | Republish: 6 ms to 7 ms. Forward: 42 ms |
| `fq_codel`, 10,240 packets (its default) | None | None | 5 ms to 12 ms |
| `fq`, default | None in 5 of 6 runs, 8% in one | None | 4 ms to 10 ms, 596 ms in one run |
| `cake`, default | 12% to 62%, in each run | None | 4 ms to 8 ms |

- **Size:** `fq_codel` with 1,000 packets loses each key frame too. So its type is not the reason that its default loses nothing.
- **Delay of a key frame:** about 60 ms with each queue that is large enough. This is the speed of the port.
- **Priority of speech:** `pfifo_fast` puts marked speech in front in Republish mode only. A probable cause is that the kernel does not set the priority of a Forward frame from its marking.
- **`fq`:** the cause of its two bad runs is not known. In one of them, 14,378 copies were dropped and speech was 667 ms late.
- **Check of the method:** in each run, the copies that did not arrive were as many as the drops that the queue itself counted. Without a limit, no copy was lost.

**How:** `htb` limits a veth to 1 Gbit/s and has the tested queue in it. The delay is from the input of MCR to the far side of the port. The generator and MCR ran with real-time priority, because the computer was busy (load 30 to 40).

**Not measured:** a real network card. It has a queue in its hardware, and Linux often gives it several queues.

In Forward mode, `egress_full` counts the copies that this queue drops. In Republish mode the kernel does not report them to MCR, so MCR counts them as sent. The drops are visible with `tc -s qdisc show`.

### Run it

```bash
cargo build --release --bins
sudo python3 tests/performance/one_to_many/measure.py target/release fault 3
sudo python3 tests/performance/one_to_many/measure.py target/release steps 1
sudo python3 tests/performance/one_to_many/measure.py target/release queues 3
```

## Not in the scenario

- Unicast copies to 50 single receivers
- Feeds that only some of the sites want
