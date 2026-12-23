# Scenarios

A scenario says who depends on MCR, what happens to them, and what they need. The measurements and the tests follow from the needs.

**The figures in the scenarios are assumptions.** No real system gave them. Change them when we know better.

| Scenario | Who depends on it | What is hard | State |
| --- | --- | --- | --- |
| A. [Remote driving](../performance/remote_driving/README.md) | Drivers and observers | Delay, complete video frames, recovery | Written and measured |
| B. [Unreachable source](unreachable_source.md) | An operator who watches sensor data | Each packet arrives unchanged, for weeks | Written; measured but for the 24 hours |
| C. [Remote site over a VPN](remote_site.md) | Staff at a branch office | Packet size limits, a tunnel that stops and returns | Written and measured |
| D. [One to many](one_to_many.md) | People at 50 sites | Rate, and one failed site must not harm the others | Written and measured |
| E. Routed network | A network administrator | Receivers join and leave through IGMP, PIM and MSDP | Not written |

Each scenario has the same kinds of event where they apply: normal running, a burst, a rule change, an interface that goes down, and a worker crash.
