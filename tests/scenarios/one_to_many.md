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
| 1 normal, 2 key frame | Each site got each packet, in 20 of 20 runs. This needs a good queue at the port, see below. |
| 3 site down | The other 49 sites lost nothing, in 10 of 10 runs. The site got the feed again 0.1 s to 0.3 s after its interface was back. |
| 4 new site | The other sites lost nothing, also with 300 changes at 5 each second. The new site got the feed in less than 0.1 s. |
| 5 crash | **All sites lost the feed for 0.4 s to 1.1 s.** "Quickly" is not defined yet. |

### Before #120, a deleted interface interrupted all sites

A send to a deleted interface made the worker exit, and one worker serves all 50 sites. All other 49 sites lost the feed for 0.4 s to 0.9 s, in 8 of 8 runs.

### The queue of the port decides if the video is complete

A normal frame is 22 packets, thus 1,100 copies at the same moment. A key frame is 5,350 copies. MCR sends them faster than a gigabit port can, so they wait in the queue that Linux keeps for the port.

| Queue of a 1 Gbit/s port | Result, in 10 runs each |
| --- | --- |
| `fq_codel`, the default with systemd | Nothing lost. A key frame is complete after about 65 ms to 90 ms. |
| `pfifo` with 1,000 packets, about the default of Linux without systemd | **Frames were incomplete and speech was lost in 10 of 10 runs**, also without a key frame |

A real port has a queue in its hardware too, and can have several queues. This was not measured.

With `fq_codel`, speech goes in front of the video for most sites. On a quiet computer, 2 to 6 of the 50 sites had speech that was 40 ms late or more after a key frame. A probable cause is that `fq_codel` puts some speech in the same internal queue as video.

In Forward mode, `egress_full` counts the copies that this queue drops. In Republish mode the kernel does not report them to MCR, so MCR counts them as sent. The drops are visible with `tc -s qdisc show`.

### Run it

```bash
cargo build --release --bins
sudo python3 tests/performance/one_to_many/measure.py target/release fault 3
sudo python3 tests/performance/one_to_many/measure.py target/release steps 1
```

## Not in the scenario

- Unicast copies to 50 single receivers
- Feeds that only some of the sites want
