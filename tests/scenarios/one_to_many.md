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

The second case matters here. When a Forward or an encap output is deleted and made again, the tests expect MCR to restart the worker one time. One worker serves all 50 sites, so all sites can lose packets. A link that only goes down and up does not restart the worker. Nobody has measured this with many outputs.

## Not in the scenario

- Unicast copies to 50 single receivers
- Feeds that only some of the sites want
