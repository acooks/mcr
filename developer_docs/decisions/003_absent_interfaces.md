# ADR 003: Start and Warn When an Interface Is Absent

- **Status:** Accepted
- **Date:** 2026-12-25
- **Subject:** What `mcrd` does when a rule or a `pinning` entry names an interface that does not exist

## Context

An early design decision of November 2025 (D19) said that a rule with an absent interface is "unresolved", that the supervisor activates it when the interface appears, and that the status is observable.
A cleanup of the documents removed this decision in the same month.
The multi-interface design of 2025-12-04 had it as an open question: "Require interfaces exist at startup, or allow forward references?"

The code did both.
A rule that `mcrctl` added waited for its interface.
An absent interface in the startup configuration file stopped `mcrd`.
No commit gives a reason for the difference.

## Reasons

- **Same result for the same fault:** If a link goes away while `mcrd` runs, the other feeds continue. If `mcrd` then restarted, all feeds stopped.
- **Fault isolation:** The feeds of one interface do not depend on a different interface.
- **Boot order:** An interface such as a VPN tunnel can appear after `mcrd` starts.

## Measurement

2026-12-25, one run of each version.
Two feeds with 100 packets/s each. The input of the second feed was absent for the first 20 s of 32 s.
A failed `mcrd` was started again after 5 s, as `packaging/systemd/mcrd.service` does.

| | Refuse to start | Start and warn |
| --- | --- | --- |
| Packets of the first feed that were relayed, of 3,202 | 1,174 | 3,191 |
| First packet of the first feed | 20.3 s | 0.1 s |

## Decision

1. `mcrd` starts when an interface is absent, and relays all feeds whose interfaces exist.
2. It logs a warning for each absent interface at the start.
3. While the interface is absent, `mcrctl list-workers` shows `waiting_for_interface` for its workers.
4. When the interface appears, its workers start and get their rules.
5. `mcrd` does not start for a fault that waiting cannot correct, for example a missing capability or an incorrect configuration file.

## Consequences

- A wrong interface name does not stop `mcrd`. An operator must look at the log or at `mcrctl list-workers` to find it. A monitor that looks only at the service does not see it.
- While an interface is absent, the log also has a warning for each try to start a worker, at most 16 s apart.

## PIM and IGMP

Added 2026-12-30. This applies to the interfaces in the `pim` and `igmp` sections of the configuration file, and to those from `mcrctl pim enable` and `mcrctl igmp enable-querier`.

Before this, `mcrd` looked at such an interface one time only.
A measurement with a second PIM router and a host on the link showed these faults (one run of each case, 12 s after the change):

| Case | Result before |
| --- | --- |
| The interface is absent at the start and appears later | PIM and IGMP do not start |
| The interface has no IPv4 address at the start and gets one later | PIM and IGMP do not start |
| The interface is deleted and created again | `mcrd` sends Hellos, but receives none, because the new interface does not have the group memberships. The neighbor still lists `mcrd`. |
| The interface gets another address | `mcrd` sends from the old address, which the host does not have |

`mcrd` now keeps a list of the interfaces that must run each protocol, and compares it with the interfaces after each link or IPv4 address change (`src/supervisor/protocol_interfaces.rs`).

1. A protocol waits while its interface is absent or has no IPv4 address. It sends nothing. The log has one warning for each wait.
2. It starts, or starts again, when the interface has an address. It joins its groups if the ifindex is new, and sends a Hello or a General Query at once.
3. The learned neighbors and groups stay during the wait, and their own timers remove them. If `mcrd` removed them at once, a short failure would stop the feeds until each neighbor sends its Join again, which can take 60 s.
4. PIM uses a new generation ID at each start, so that the neighbors know that Joins can be lost (RFC 7761 §4.3.1).
5. The address in use stays while the interface has it. A second address does not disturb the protocols.
6. `mcrctl pim enable` and `mcrctl igmp enable-querier` refuse an interface that is absent or has no address. A person who types a wrong name gets the error at once.

**Trade-off:** While the interface is absent, the relay can still use a neighbor or a group that is gone. This ends when their timers expire: with the default times after 105 s for a neighbor, 210 s for a PIM Join and 260 s for a group.
