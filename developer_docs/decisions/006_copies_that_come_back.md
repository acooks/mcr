# ADR 006: Mark the Copies for PIM in Their TTL

- **Status:** Proposed
- **Date:** 2027-01-02
- **Subject:** How routers that run MCR with PIM keep a packet from going round without end

## Context

An RP takes a group from each PIM interface (`0871073`, January 2026).
A protocol-learned rule uses Republish: a copy has the address of its relay and a new TTL.
Thus a router cannot tell a copy that comes back from the packet of one more sender, and it relayed the copy again, without end.

This occurred when two interfaces of the RP were in one network, and when a second router connected two networks of the RP.

## Options

1. **Forward mode and an RPF check.** This is what a standard router does. A copy keeps the address of the sender, the TTL decreases, and the RP takes a sender only from the interface of the route to it.
2. **Republish and an RPF check.** The RP takes a copy only from the interface of the route to its relay.
3. **Republish, and drop the packets of known relays.** The RP knows its own addresses and its PIM neighbors, and finds from Joins and timers which neighbors send copies.
4. **Republish, and count the relays in the TTL.** Each relay sends a copy with one less, and the last one is not relayed.
5. **Option 4, and the RP relays no copy.** Copies go away from the RP. The TTL shows that a packet is a copy, so the RP knows that it came back. Also, no router relays a copy that it sent itself.

## Measurement

2027-01-02, Linux 7.3.5, network namespaces. One run of each case. A sender sent 41 packets, with TTL 16 if the table does not give a different one. The table gives the packets that one host received.

| Case | Before | 1 | 2 | 3 | 4 | 5 |
| --- | --- | --- | --- | --- | --- | --- |
| The RP has two interfaces in the network of the host | 1,473,611 | 82 | 82 | 82 | 82 | 82 |
| A second router connects the same two networks | 735,340 | 82 | 1,932,897 | 82 | 205 | 82 |
| The same, and the sender uses TTL 1 | 931,283 | 0 | | 82 | 205 | 82 |
| The same, and the host has no route to the sender | 853,007 | 0 | | 82 | 205 | 82 |
| A second router, and the RP has two interfaces in the network of the host | 1,699,277 | | | 1,259,979 | 1,927 | 123 |
| Two routers connect the same six networks (21 packets sent) | 761,763 | | | 42 | 16,401 | 42 |
| A ring of three routers | 939,395 | | | 82 | 164 | 82 |
| Three routers connect three networks, and have different routes to the RP (21 packets sent) | 1,025,624 | | | | | 357 |
| A relay brings the sender to the RP with a static rule | 41 | | | 0 | 41 | 41 |
| A static rule without `ttl` from one PIM domain to the RP of another | 41 | | | | | 0 |
| The same, with `ttl` on the output | 41 | | | | | 41 |
| Two RPs on a link that has IGMP members: a host behind the second RP | 41 | | | 0 | 41 | 0 |
| The same, with a static rule on the first RP | | | | | | 41 |
| A host behind nine routers in a row (21 packets sent) | 21 | | | | 0 | 0 |
| A second router: packets in the network of the host in the 5 s after its membership ended | | | | 610,853 | 198 | 50 |

An empty field was not measured.

A program sends with TTL 1 if it does not set a different value.
With option 1, five of the eight protocol scripts in `tests/topologies` failed.

With option 4, the copies multiply. Two routers between the same L networks give each host 1 + (L-1) + (L-1)² + (L-1)³ + (L-1)⁴ copies of each packet, which is 781 for six networks.

Cost of option 5, for a static rule and a packet of a sender: user-space instructions of the worker for each packet, median of five runs. With 50 outputs, one run of each is left out, because the host was busy and packets were lost.

| Outputs | Before | Option 5 |
| --- | --- | --- |
| 1 | 1,668 | 1,728 |
| 50 | 34,187 | 35,410 |

## Decision

Option 5.

1. The first router sends the copies for the packet of a sender with TTL 207 or 208. Each next router sends one less, and does not relay a copy with 200 or less. So a copy goes through eight routers.
2. A packet with a TTL from 193 to 208 is a copy. The range goes below 200, because a router that is not MCR also decreases the TTL.
3. The RP relays no copy. The supervisor gives the worker TTL 208 for its outputs, and 207 for the outputs of a different router.
4. No router relays a copy that has the address of one of the output interfaces of the rule as its source.
5. This applies to the outputs of protocol-learned rules, and to the outputs that MCR adds to a static rule for a group with a PIM route.
6. An output of a static rule to a group continues the count, if it has no `ttl` of its own. If not, a static rule in a loop would remove the mark.
7. A copy to a unicast address has no mark. Each IP router on the way decreases the TTL, so with a count, a far end behind six or more routers got nothing.
8. A Forward rule that decreases the TTL has the same limit, so that it does not count a copy out of the range.
9. The configuration and the control socket refuse a TTL from 193 to 208. With such a TTL, the next MCR takes the packets for copies.

## Trade-off

Option 1 stops all loops, and hosts see the address of the sender. But [the purpose of MCR](../../user_docs/WHY_USE_MCR.md) is to relay from a sender that the hosts have no route to. Option 1 stops exactly these, and all senders with TTL 1.

Option 3 guesses which router is a relay. The loops came back after the last host left the group, and with a second path. It also dropped the packets of a relay that brought a sender to the RP.

With option 4, the copies multiply, because the RP relays each copy that comes back.

An RP could also relay a copy, except from a network that it sends the group to. This was built and measured:

- It needs no `ttl` between two PIM domains. But when a host on the link between them joined the group, the second domain got nothing for the time of the membership. So the setting was necessary, but this was not visible at first.
- After the hosts of four of six networks left, the last host got 426 copies of each packet, and not 2. The second router still sent to these networks, and the RP no longer did.

With option 5, the result does not depend on the members of other networks.

Option 5 needs no state and no message between routers. What it costs:

- **The RP also drops copies that did not come back.** A static rule from one PIM domain to the RP of another one needs its own `ttl`. With two RPs on one link, a static rule on the first RP is necessary.
- **Hosts get more than one copy** if more than one router sends to their network. If these routers have different routes to the RP, the copies multiply until the count ends. To prevent both, the routers must select one of them for each network, as the DR and the Assert of PIM do.
- **Eight routers.** Hosts behind the ninth router in a row get nothing.
- **The TTL of the copies is high.** `multicast_ttl` does not keep the copies of PIM in one network. A multicast router that is not MCR can forward them.
- **The TTLs 193 to 208 have a meaning.** MCR takes the packets of a sender with such a TTL for copies, also if it has only static rules. The usual start values are 1, 32, 64, 128 and 255.
- **Loops of static rules are not stopped.** Static rules mark nothing, and remove the mark if they send to a unicast address or with their own `ttl`. The [limits](../../user_docs/PROTOCOL_CAPABILITIES.md#pim-limits) name the loops that still have no end.
- **All routers in the loop need this version.** A router without it sends the copies without a mark.
