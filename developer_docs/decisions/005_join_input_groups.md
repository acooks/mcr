# ADR 005: Join the Input Groups of the Rules

- **Status:** Accepted
- **Date:** 2026-12-30
- **Subject:** How `mcrd` gets the network to send it the input groups of its rules

## Context

The design of November 2025 (D6) had a helper socket that joined the group of each rule, so that the kernel sends IGMP reports and opens the address filter of the interface.
The rewrite to one event loop (`324a611`, `2159e2e`) removed it. The commit messages do not mention this.

Since then, `mcrd` received a group only if something else asked for it, or if the network sent it without a request.

## Options

1. **Kernel join:** idle UDP sockets hold ordinary memberships.
2. **Own IGMP:** `mcrd` opens the address filter with a packet socket, and sends and answers IGMP itself.
3. **Document it only:** the operator runs `ip addr add GROUP/32 dev IF autojoin` for each group. This is also a kernel join.

## Measurement

2026-12-30, Linux 7.3.5, prototypes of options 1 and 2 (branch `group-join-experiment`).
The switch was a Linux bridge with IGMP snooping and a querier. One run of each case.

| | No join | Kernel join | Own IGMP |
| --- | --- | --- | --- |
| Packets relayed, of 50, with IGMPv2 and with IGMPv3 | 0 | 50 | 50 |
| Relayed, of 2,000, while a different host leaves the group | 0 | 2,000 | 2,000 |
| Relayed, of 2,000, while a program on this host leaves the group, and the switch has fast leave | 0 | 2,000 | 640 |
| Relayed, of 50, on an interface with an address filter (macvlan) | 0 | 50 | 50 |
| The switch sends the group 3 s after `mcrd` is killed | No | No | Yes |
| Packets, of 50, to a program on `0.0.0.0` and the same port that did not join | 0 | 50 | 0 |
| Added kernel instructions for each packet | 0 | about 1,200 | about 750 |

`allmulticast` and a packet-socket membership alone open the address filter, but a snooping switch then still sends nothing.

The whole added cost of option 2 is the packet socket that receives the queries.

## Decision

1. `mcrd` joins the input group of each static rule with the kernel, and leaves it when no rule needs it.
2. It joins for the sources of the rules if each rule of the group names one.
3. `join_groups: false` in the configuration file stops this.
4. A join that fails gives a warning, and the rule stays active.

## Reasons

- **Shared memberships:** The kernel counts the memberships of all programs on the host. With option 2, a different program that leaves the group can stop the feed until the next query of the switch, 125 s by default.
- **No state after a crash:** The kernel leaves the groups when the process ends.
- **Less code:** Option 2 needs the host side of three IGMP versions.

## Consequences

- A rule that received nothing behind a snooping switch can start to relay after an upgrade.
- The kernel processes each packet of a joined group itself, and a program that uses the same port on all addresses can receive it. Option 2 is worth another look if one of these becomes a problem. The workers could then pass on the queries that their capture sockets already see.
- One socket holds up to 20 groups (`igmp_max_memberships`), so 10,000 groups on one interface need 500 open files.

**Not covered:** Rules that PIM makes. They do not need a join on the Linux bridge: it sent the relay 0 of 50 packets before PIM was on, and 50 of 50 after the first PIM Hello.
**Not tested:** a hardware switch, a hardware interface, and a multicast router of a different vendor.
