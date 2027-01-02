# ADR 006: Drop the Copies That Come Back to the RP

- **Status:** Proposed
- **Date:** 2027-01-02
- **Subject:** How an RP keeps a packet from going round without end

## Context

An RP takes a group from each PIM interface (`0871073`, January 2026).
A protocol-learned rule uses Republish: a copy has the address of MCR and a new TTL.
Thus an RP cannot tell a copy that comes back from the packet of one more sender, and it relayed the copy again, without end.

This occurred when two interfaces of the RP were in one network, and when a different router connected two networks of the RP.

## Options

1. **Forward mode and an RPF check.** This is what a standard router does. A copy keeps the address of the sender, the TTL decreases, and the RP takes a sender only from the interface of the route to it.
2. **Republish and an RPF check.** The copy of a different router passes the check, because the address of that router is in the network where the copy arrives.
3. **Republish, and drop what a relay sent.** The RP knows its own addresses and its PIM neighbors.
4. **Document it only.**

## Measurement

2027-01-02, Linux 7.3.5, network namespaces. One run of each case. A sender sent 41 packets with TTL 16. The table gives the packets that one host received.

| Case | Before | Forward only | Option 1 | Option 2 | Option 3 |
| --- | --- | --- | --- | --- | --- |
| RP with two interfaces in the network of the host | 1,952,060 | 1,230 | 82 | 82 | 82 |
| A second router between the same two networks | 1,381,713 | 369 | 82 | 1,932,897 | 82 |
| A ring of three routers | 981,497 | | | | 82 |
| A host that has no route to the sender | | | 0 | | 82 |
| A sender that uses TTL 1 | | | 0 | | 82 |

82 packets are two copies of each packet, one for each path to the host.

A program sends with TTL 1 if it does not set a different value.
With option 1, five of the eight protocol scripts in `tests/topologies` failed.

## Decision

Option 3. For each group that it is the RP of, MCR drops these packets:

1. Packets from its own addresses on the interfaces where it sends the group.
2. Packets from a PIM neighbor on an interface where MCR has hosts in the group, if a Join came from a different interface, none came from this one, and the RP address is not on this interface.

The supervisor puts the addresses in the rule (`src/supervisor/relay_loops.rs`). The worker compares the sender of a packet with them.

## Trade-off

Option 1 stops all loops, and hosts see the sender. But [the purpose of MCR](../../user_docs/WHY_USE_MCR.md) is to relay from a sender that the hosts have no route to. Option 1 stops exactly these, and all senders with TTL 1.

Option 3 changes nothing for hosts and senders, but it is not complete:

- **Loops that it does not find:** The relay does not run PIM on the network that it shares with the RP, or it sends to that network because a third router there joined through it. In the tests of these two cases, the host got 2,721,539 and 1,111,576 packets. MCR does not support these networks ([PIM Limits](../../user_docs/PROTOCOL_CAPABILITIES.md#pim-limits)).
- **Packets that it drops and should not:** A PIM neighbor brings a sender to the RP with a static rule, and all conditions of point 2 are true. In the test of this case, the other hosts of the RP got 0 of 41 packets. With the RP address on that link, they got all 41.

The conditions of point 2 make this case rare. Without them, each relay that brings a sender to the RP and runs PIM would stop.

A later setting could select Forward mode for protocol-learned rules, for networks where all hosts have a route to the senders.
