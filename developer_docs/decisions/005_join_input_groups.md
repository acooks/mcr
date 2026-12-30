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

## Decision

1. `mcrd` joins the input group of each static rule with the kernel, and leaves it when no rule needs it.
2. It joins for the sources of the rules if each rule of the group names one.
3. `join_groups: false` in the configuration file stops this.
4. A join that fails gives a warning, and the rule stays active.

## Trade-off

Own IGMP is better in three points: no other program receives the packets, the added cost is about 40 % less, and it needs one socket for each interface, not one for each 20 groups.
The kernel join is better in these points:

- **Shared memberships:** The kernel counts the memberships of all programs on the host. With own IGMP, a different program that leaves the group can stop the feed until the next query of the switch, 125 s by default.
- **No state after a crash:** The kernel leaves the groups when the process ends.
- **Less code:** Own IGMP needs the host side of three IGMP versions. The prototypes had about 100 and 300 lines.

We accept the disadvantages of the kernel join for these reasons:

- **Packets to other programs:** The operator can see the cause and correct it, in the program or with `join_groups: false`. A feed that stops because a different program ended is harder to find, and MCR has no setting that prevents it.
- **Cost:** It is the usual cost of a multicast receiver on Linux. An operator whose network sends the groups without a request can avoid it with `join_groups: false`.

The join is on by default, because a rule that receives nothing gives no error. An operator who does not know about the setting gets a relay that works.

Documentation only (option 3) has the same disadvantages as the kernel join. The operator must also repeat the command for each group and after each restart of the host.

## Consequences

- A rule that received nothing behind a snooping switch can start to relay after an upgrade.
- The kernel processes each packet of a joined group itself, and a program that uses the same port on all addresses can receive it.
- 10,000 groups on one interface need 500 open files, because one socket holds up to 20 groups (`igmp_max_memberships`).

**When to look at this again:** if the cost or the packets to other programs become a problem that `join_groups: false` does not solve. Own IGMP could then be almost free: its whole added cost is the socket for the queries, and the capture sockets of the workers already see those.

**Not covered:** Rules that PIM makes. They do not need a join on the Linux bridge: it sent the relay 0 of 50 packets before PIM was on, and 50 of 50 after the first PIM Hello.
**Not tested:** a hardware switch, a hardware interface, and a multicast router of a different vendor.
