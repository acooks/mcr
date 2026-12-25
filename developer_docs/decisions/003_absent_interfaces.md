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

**Not covered:** PIM and IGMP. If one of their interfaces is absent at the start, `mcrd` logs a warning, but does not enable the protocol when the interface appears.
