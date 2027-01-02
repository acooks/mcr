# MCR Protocol Capabilities

This document tells you what MCR implements of IGMP, PIM-SM and MSDP. It also tells you how protocol state becomes rules.

The supervisor runs the three protocols. They use IPv4 only. For static rules and all config fields, see the [Reference Manual](./REFERENCE.md).

## Summary

| Protocol | Works | Does not work |
| --- | --- | --- |
| IGMP | Querier, querier election, group membership from IGMPv1, IGMPv2 and IGMPv3 hosts | Per-source state |
| PIM-SM | Hello, DR election, static RP, rules from received Joins, (\*,G) and (S,G) Join and Prune send | Register send, Register-Stop, Join suppression, Prune override, Assert, BSR, SPT switchover |
| MSDP | TCP sessions, keepalive, SA send, SA cache, SA flood | Effect on rules, peer-RPF check, mesh groups, periodic SA |

IGMP membership alone does not make a rule. A rule comes from a PIM route or from a static rule. An interface with IGMP members can become an output of such a rule.

PIM-SM works for these router roles:

| Role | Status |
| --- | --- |
| Last-hop router | Works. An IGMP join makes a (\*,G) route and a Join to the RP. |
| RP | Works for a source whose packets arrive on a PIM interface of the RP. |
| Router between the last-hop router and the RP (transit router) | Works for (\*,G) and (S,G) on point-to-point links. MCR sends a Join upstream for a Join that it receives, and a Prune when the last downstream goes. See [Join/Prune](#joinprune). |
| First-hop router | Does not work. MCR does not send Register messages. |

The topology tests `protocol_forward.sh`, `pim_join.sh`, `pim_transit.sh` and `msdp_sa.sh` in `tests/topologies/` test the three roles that work. No test uses a PIM or MSDP router that is not MCR.

## From Protocol State to Rules

The supervisor reads protocol events each 100 ms. After an event, it makes rules from the PIM routes and sends all rules to the workers.

A (\*,G) or (S,G) route makes a rule only when it has an upstream interface and one or more outputs. MCR finds the upstream interface in the kernel routing table: the interface of the route to the RP for (\*,G), or to the source for (S,G). The gateway of that route is the upstream neighbor for Joins (see [Join/Prune](#joinprune)).

A protocol-learned rule has these properties:

| Property | Value |
| --- | --- |
| Input interface | The upstream interface. When MCR is the RP, a (\*,G) route makes one rule for each PIM interface. |
| Input group | G |
| Input source | S for an (S,G) route. Any source for a (\*,G) route. |
| Input protocol and port | UDP, any port |
| Outputs | The downstream interfaces of the route and the interfaces with IGMP members of G. The rule of an (S,G) route also has the outputs of the (\*,G) rule for the same input interface. The input interface is not an output. |
| Output group and port | The group and the port of the packet |
| Egress mode | Republish. The source address of a copy is the address of the MCR interface. |
| TTL | 200 to 208. See [The TTL of a Copy](#the-ttl-of-a-copy). |

An (S,G) route makes no rule when the (\*,G) rule for the same input interface has all its outputs, because that rule relays each sender.

If the input interface has no worker, the supervisor starts one.

### Static Rules and Protocol-Learned Rules

Static rules and protocol-learned rules are different rules. MCR adds protocol-learned outputs to a static rule for group G:

- Each interface with IGMP members of G.
- Each downstream interface of the PIM (\*,G) route.

MCR does not add the input interface of the rule as an output. It does not add outputs to an Encap or Decap rule, because the outputs of these rules are tunnel endpoints. `mcrctl list` shows the static rule as you configured it, without the added outputs.

A worker uses one rule for each packet. On one input interface, a static rule for the group and port of the packet has priority over a protocol-learned rule for the group.

Each full rule sync sends the same rule set: the static rules with the added outputs, and the protocol-learned rules. These syncs are the sync after a protocol event, the periodic sync (each 300 s), the sync after `mcrctl config load`, and the sync to a worker that starts or restarts. `mcrctl add` sends the new static rule with the added outputs.

### Commands That Show State

`mcrctl` prints JSON.

| Command | Shows |
| --- | --- |
| `mcrctl list` | Static rules only |
| `mcrctl mroute` | The (\*,G) and (S,G) state of PIM: source, group, input interface, output interfaces, age |
| `mcrctl igmp groups` | Groups for each interface: last reporter, seconds to expiry, querier status |
| `mcrctl pim neighbors` | PIM neighbors: interface, address, DR priority, DR status, seconds to expiry |
| `mcrctl msdp peers` | MSDP peers: address, state, uptime, SA counts |
| `mcrctl msdp sa-cache` | SA cache: source, group, origin RP, peer, age, seconds to expiry |
| `mcrctl subscribe` | A stream of events. `--events` selects from `igmp`, `pim-neighbor`, `pim-route`, `msdp`. |

`mcrctl mroute` shows static rules with the entry type `Static` and their configured outputs. A PIM entry can stay in `mcrctl mroute` after its rule is removed.

## IGMP

MCR is an IGMP querier on the interfaces in `querier_interfaces`. It tracks group membership for each interface. It does not track sources.

| Feature | Status | RFC section |
| --- | --- | --- |
| General Query in IGMPv3 format, no source list | Yes | RFC 3376 §4.1 |
| Startup queries | Yes | RFC 3376 §8.6, §8.7 |
| Querier election, lowest address wins | Yes | RFC 3376 §6.6.2 |
| A query from 0.0.0.0 does not win the election | Yes | RFC 4541 §2.1.1 |
| IGMPv1 and IGMPv2 reports | Yes | RFC 3376 §7.3.2 |
| IGMPv2 Leave and Group-Specific Query | Yes | RFC 3376 §6.6.3.1 |
| IGMPv3 reports | Group membership only | RFC 3376 §4.2, §7.3.2 |
| Older Host Present timer for IGMPv1 | Yes | RFC 2236 §4, RFC 3376 §8.13 |
| Per-source state, Group-and-Source-Specific Query | No | RFC 3376 §6.4, §6.6.3.2 |
| IGMPv1 or IGMPv2 query format when an older querier is present | No | RFC 3376 §7.3.1 |
| Checksum check on received messages | Yes | RFC 2236 §2.3, RFC 3376 §4.1.2, §4.2.2 |

### IGMP Configuration

```json5
{
  igmp: {
    querier_interfaces: ["eth1", "eth2"],
    query_interval: 125,           // seconds
    query_response_interval: 10,   // seconds
    robustness: 2
  }
}
```

IGMP starts when `querier_interfaces` is not empty. There is no `enabled` field. Each interface must have an IPv4 address. See [Interfaces That Change](#interfaces-that-change).

MCR sets `IFF_ALLMULTI` on each querier interface and joins 224.0.0.22 there.

To change querier interfaces while `mcrd` runs:

```bash
mcrctl igmp enable-querier --interface eth1
mcrctl igmp disable-querier --interface eth1
```

A querier that you enable with `mcrctl` uses the default timer values, not the values in the config file.

### IGMP Timers

| Timer | Default | Source |
| --- | --- | --- |
| Query Interval | 125 s | `query_interval` |
| Query Response Interval | 10 s | `query_response_interval`. It must be less than `query_interval`. |
| Robustness Variable | 2 | `robustness` |
| Group Membership Interval | 260 s | Robustness Variable × Query Interval + Query Response Interval |
| Other Querier Present Interval | 255 s | Robustness Variable × Query Interval + Query Response Interval / 2 |
| Startup Query Interval | 31.25 s | Query Interval / 4 |
| Startup Query Count | 2 | Robustness Variable |
| Last Member Query Interval | 1 s | Fixed |
| Last Member Query Count | 2 | Robustness Variable |
| Last Member Query Time | 2 s | Last Member Query Interval × Last Member Query Count |
| Older Host Present Interval | 260 s | Group Membership Interval |

### Queries and Querier Election

MCR sends each General Query to 224.0.0.1 in IGMPv3 format without a source list. A host that receives an IGMPv2 query stops IGMPv3 reports (RFC 3376 §7.2.1), thus MCR does not send IGMPv2 queries. The query contains the Robustness Variable (QRV) and the Query Interval (QQIC).

When a querier starts, it sends Startup Query Count queries with Startup Query Interval between them. Then it sends one query each Query Interval.

The router with the lowest address is the querier. MCR stops its queries when it receives a query from a lower address. It starts again when the Other Querier Present Interval expires. Then it sends one query immediately and does not repeat the startup queries.

MCR ignores a query from its own address and a query from 0.0.0.0 in the election. A query from 0.0.0.0 comes from a snooping switch, not from a router.

### Received IGMP Messages

MCR verifies the checksum of each IGMP message that it receives. The checksum covers the IP payload, as the IP Total Length gives it. MCR drops a message with a bad checksum and logs a warning (`IGMP parse: bad checksum`).

### Reports and Leaves

An IGMPv1 report (0x12) or an IGMPv2 report (0x16) is a join. A join starts or restarts the Group Membership Interval for the group. MCR ignores reports for 224.0.0.1 and 224.0.0.2.

MCR reads each group record of an IGMPv3 report (0x22):

| Record type | Source list | Effect |
| --- | --- | --- |
| `MODE_IS_EXCLUDE` (2), `CHANGE_TO_EXCLUDE_MODE` (4) | Any | Join |
| `MODE_IS_INCLUDE` (1), `CHANGE_TO_INCLUDE_MODE` (3), `ALLOW_NEW_SOURCES` (5) | Not empty | Join |
| `CHANGE_TO_INCLUDE_MODE` (3) | Empty | Leave |
| `BLOCK_OLD_SOURCES` (6) | Any | Ignored |
| `MODE_IS_INCLUDE` (1), `ALLOW_NEW_SOURCES` (5) | Empty | Ignored |
| Other types | Any | Ignored |

MCR ignores the source addresses in a record. A host that stops a source-specific membership sends `BLOCK_OLD_SOURCES`. Thus its group stays until the Group Membership Interval expires.

When the querier receives a leave (IGMPv2 Leave, 0x17, or the IGMPv3 leave record), it does these steps:

1. It decreases the group timer to the Last Member Query Time.
2. It sends a Group-Specific Query to the group immediately.
3. It sends more queries, one each Last Member Query Interval, until it has sent Last Member Query Count queries.
4. It removes the group when the group timer expires. A report in that time keeps the group. MCR still sends the remaining queries, with the S flag set, because the group timer is then above the Last Member Query Time (RFC 3376 §6.6.3.1).

When MCR is not the querier, it ignores leaves. The group stays until the Group Membership Interval expires.

An IGMPv1 report also starts the Older Host Present timer for the group. Until that timer expires, MCR ignores leaves for the group, because an IGMPv1 host does not answer a Group-Specific Query.

### Reports on Other Interfaces

MCR also accepts a report on an interface that is not in `querier_interfaces`. This occurs only when IGMP or PIM is on, because only then does the supervisor have the IGMP receive socket.

On such an interface MCR tracks membership with the default timers and does not send queries. It ignores leaves there. It does not set `IFF_ALLMULTI` there. If no other querier is on the link, the group expires after the Group Membership Interval.

### IGMP and Rules

IGMP membership has an effect on rules only together with PIM or a static rule:

- A new membership makes a (\*,G) route when PIM is on and a static RP exists for the group. See [PIM-SM](#pim-sm).
- An interface with members of G is an output of each protocol-learned rule for G.
- An interface with members of G is an output of each static rule for G, except Encap and Decap rules. See [Static Rules and Protocol-Learned Rules](#static-rules-and-protocol-learned-rules).
- When the group expires on an interface (after a leave, or at the end of the Group Membership Interval), the interface stops being an output of the (\*,G) and (S,G) routes for G. MCR removes a (\*,G) route that has no output left and sends a Prune(\*,G) upstream. An (S,G) route stays. MCR sends the changed rules to the workers.
- An interface that a received PIM Join also holds stays an output when its IGMP membership ends. A (\*,G) Join holds the interface in each (S,G) route for G too.

## PIM-SM

| Feature | Status | RFC 7761 section |
| --- | --- | --- |
| Hello send and receive, with Holdtime, DR Priority and Generation ID options | Yes | §4.3.1, §4.9.2 |
| Neighbor expiry at the Holdtime | Yes | §4.3.1 |
| LAN Prune Delay and Address List options | No. MCR ignores them. | §4.3.3, §4.3.4 |
| DR election: highest priority, then highest address | Yes. MCR uses the result only to detect direct sources at the RP. | §4.3.2 |
| Static RP | Partial. See [Static RP](#static-rp). | §4.7.1 |
| BSR | No | RFC 5059 |
| Receive (\*,G) and (S,G) Join/Prune | Partial. A Join/Prune for this router changes PIM state and rules. Each Join expires at its Holdtime. A Prune takes effect at once, with no Prune-Pending state. | §4.5.1, §4.5.2 |
| Receive (S,G,rpt) Join/Prune | No. MCR ignores the entry (WC bit clear, RPT bit set). | §4.5.3 |
| Send (\*,G) Join and Prune | Partial. For received Joins and local IGMP members. No Join suppression, no Prune override, no GenID or Assert events. | §4.5.4 |
| Send (S,G) Join and Prune | Partial. For received (S,G) Joins. As for (\*,G). JoinDesired(S,G) does not use the Keepalive Timer. | §4.5.5 |
| Send (S,G,rpt) Join/Prune | No | §4.5.6, §4.5.7 |
| Send Register | No | §4.4.1 |
| Receive Register at the RP | Partial. MCR makes (S,G) state and tells MSDP. It does not relay the packet in the Register and does not send Register-Stop. | §4.4.2 |
| SPT switchover | No | §4.2.1 |
| Assert | No. MCR ignores Assert messages. | §4.6 |
| RPF check on data packets | No. See [The TTL of a Copy](#the-ttl-of-a-copy). | §4.2 |
| SSM | No | §4.8 |
| Checksum check on received messages | Yes. For a Register, MCR accepts a checksum over the first 8 bytes or over the whole message. | §4.9, §4.9.3 |

### PIM Configuration

```json5
{
  pim: {
    enabled: true,
    rp_address: "10.0.0.1",        // only when this MCR is an RP
    interfaces: [
      { name: "eth0", dr_priority: 100, hello_period: 30 },
      { name: "eth1" }             // dr_priority 1, hello_period 30 s
    ],
    static_rp: [
      { group: "239.0.0.0/8", rp: "10.0.0.1" }
    ]
  }
}
```

PIM starts when `enabled` is `true` and `interfaces` is not empty. Each interface must have an IPv4 address. See [Interfaces That Change](#interfaces-that-change). `router_id` is optional and has no effect on protocol messages.

To change PIM while `mcrd` runs:

```bash
mcrctl pim enable --interface eth0 --dr-priority 100
mcrctl pim disable --interface eth0
mcrctl pim set-rp --group 239.0.0.0/8 --rp 10.0.0.1
mcrctl pim set-rp-address --address 10.0.0.1
```

An interface that you enable with `mcrctl` uses a Hello period of 30 s.

### Received PIM Messages

MCR verifies the checksum of each PIM message that it receives. It drops a message with a bad checksum and logs a warning (`PIM parse: bad checksum`).

### Hello and DR Election

MCR sends a Hello to 224.0.0.13 when PIM starts on an interface and then each `hello_period`. The Holdtime in the Hello is 3.5 × `hello_period`. MCR removes a neighbor when the Holdtime of its last Hello expires.

The router with the highest DR priority is the DR. If priorities are equal, the highest address wins.

`mcrctl pim add-neighbor` adds a neighbor that sends no Hello. Such a neighbor does not expire and is a candidate in the DR election. `mcrctl pim external-neighbors`, `remove-neighbor` and `clear-neighbors` show and remove these neighbors.

### Static RP

Each `static_rp` entry is a group prefix, for example `239.1.0.0/16`. A group address without a prefix length, for example `239.1.1.1`, is a /32 prefix. MCR clears the host bits of the prefix.

To find the RP for a group, MCR uses the longest prefix that contains the group. Thus with `239.0.0.0/8` and `239.1.0.0/16`, group 239.1.1.1 uses the RP of `239.1.0.0/16`, and group 239.2.1.1 uses the RP of `239.0.0.0/8`. If no prefix contains the group, the group has no RP. A new entry for the same prefix replaces the old entry.

MCR is the RP for a group when `rp_address` is the same as the static RP address for the group.

### Join/Prune

When an interface gets its first IGMP member of G, MCR adds the interface to the (\*,G) route. A static RP for G must exist. If there is no route, MCR makes it.

A Join that MCR receives adds the receiving interface to the downstream interfaces of the route. MCR ignores a (\*,G) Join for a group that has no static RP. A route that gets no Join for the Holdtime in the last Join loses its rule.

Each Join holds its interface for the Holdtime in the Join (the Expiry Timer, RFC 7761 §4.5.1 and §4.5.2). A new Join sets the Expiry Timer to the larger of its current value and the new Holdtime. When the Expiry Timer expires, the Join ends. A Holdtime of 0xffff is 65535 s; MCR does not keep that Join without limit.

A Prune ends the Join at once. MCR does not wait the J/P_Override_Interval for another neighbor to override the Prune (the Prune-Pending state).

When a Join ends, the interface stops being an output of the route, and MCR sends the changed rules to the workers. When a (\*,G) Join ends, the interface also stops being an output of the (S,G) routes for G that got it from the (\*,G) route. These interfaces stay outputs:

- An interface with IGMP members of G.
- An interface that another Join holds. A (\*,G) Join holds the interface in each (S,G) route for G too.

MCR removes a (\*,G) route that has no output left. It removes an (S,G) route that has no output left only when an (S,G) Join for that route ends.

The upstream interface of a route is never an output, also when a Join arrives on it (RFC 7761 §4.2).

MCR acts on a received Join/Prune only when its upstream neighbor address is the address of MCR on the receiving interface (the address that MCR sends its Hellos from). MCR ignores a Join/Prune for another router and a Join/Prune on an interface without PIM. It does not use a Join or Prune for another router to suppress or override its own Joins.

#### Joins and Prunes That MCR Sends

Each (\*,G) and (S,G) route has the upstream state machine of RFC 7761 §4.5.4 and §4.5.5, with the states NotJoined and Joined. JoinDesired is true when the route has an output: a downstream interface with a received Join or with IGMP members, other than the upstream interface.

| Event | Action |
| --- | --- |
| JoinDesired becomes true | Send a Join upstream. Set the Join Timer to 60 s. |
| The Join Timer expires | Send the Join again. Set the Join Timer to 60 s. |
| JoinDesired becomes false, or the route goes | Send a Prune upstream. Stop the Join Timer. |
| The upstream neighbor changes | Send a Prune to the old neighbor and a Join to the new neighbor. MCR finds the change when the route changes, when a new PIM neighbor sends its first Hello, or when the Join Timer expires. |

A (\*,G) Join goes towards the RP, and an (S,G) Join goes towards the source. MCR sends no Join in these cases:

- MCR is the RP for G (`rp_address` is the RP of G). This applies to (\*,G) only.
- The source of an (S,G) route is on the subnet of the upstream interface.
- The route has no upstream interface, because the kernel has no route to the RP or the source. MCR looks for the upstream interface again only when it receives a Join for the route.
- PIM is off on the upstream interface.
- The kernel route to the RP or the source has no gateway, and the RP or the source is not a PIM neighbor on the upstream interface. MCR writes one debug message for the route. When the RP or the source sends its first Hello, MCR sends the Join.

MCR sends each Join and Prune to 224.0.0.13 on the upstream interface with a Holdtime of 210 s. The upstream neighbor in the message is the gateway of the kernel route to the RP or the source (RFC 7761 §4.1.6, `MRIB.next_hop`). If the route has no gateway, the upstream neighbor is the RP or the source itself. MCR reads the route when it makes the (\*,G) or (S,G) route. It does not read the route again later.

MCR does not do these parts of §4.5.4 and §4.5.5:

- Join suppression and Prune override: MCR does not examine the Joins and Prunes that other routers send on its upstream interface.
- A new Generation ID of the upstream neighbor, and Assert. MCR sends the next Join when the Join Timer expires.
- The Keepalive Timer term of JoinDesired(S,G), and (S,G,rpt) state.

### Sources at the RP

The RP makes (S,G) state for a source when all of these conditions are true:

- A UDP packet to a group outside 224.0.0.0/24 arrives on a PIM interface.
- MCR is the DR on that interface.
- MCR is the RP for the group.

The (S,G) route gets the downstream interfaces that the (\*,G) route has at that time. It is removed after 210 s. The (\*,G) rules relay the group, before and after that.

### The TTL of a Copy

The source address of a copy is the address of its relay. By this address, a router cannot tell a copy from the packet of one more sender. This is important when a copy comes back, because two interfaces of a router are in one network, or because two routers connect the same networks. Without a mark, the copy then goes round without end.

For this reason, the TTL of a copy marks it and counts its relays. The outputs of protocol-learned rules work as follows:

| TTL of the packet that arrives | The RP of the group | A different PIM router |
| --- | --- | --- |
| 1 to 192, or 209 to 255: the packet of a sender | Sends the copies with TTL 208 | Sends the copies with TTL 207 |
| 201 to 208: a copy | Does not relay it | Sends the next copies with a TTL that is one lower |
| 193 to 200: a copy after the maximum number of relays | Does not relay it | Does not relay it |

The RP relays no copy, because copies go away from the RP. A router that is not the RP also does not relay a copy that it sent itself.

`ttl_expired_dropped` in `mcrctl worker-stats` counts each copy that MCR did not send for one of these reasons.

The outputs that MCR adds to a static rule work in the same way, if PIM has a (\*,G) route for the group. Without such a route, they have the TTL `multicast_ttl`.

The outputs that you configure mark nothing. What they do with a packet that is already a copy depends on the output:

| Output of a static rule | The mark of a copy |
| --- | --- |
| Republish to a group, without `ttl` | Stays. The TTL is one lower. |
| Republish to a group, with its own `ttl` | Is removed |
| Republish to a unicast address | Is removed |
| Forward with the policy `decrement` or `preserve` | Stays |
| Forward with the policy `reset` | Is removed |

The next router takes a copy without a mark for the packet of a sender.

[ADR 006](../developer_docs/decisions/006_copies_that_come_back.md) has the reasons.

### PIM Limits

- Receivers must be on the RP or on a chain of MCR routers to the RP. The routers in the chain must use point-to-point links, or links with one PIM router on each side, because MCR does no Join suppression or Prune override.
- A group can go through eight MCR routers, one after the other. Do not use more. A different multicast router between them also decreases the TTL, and counts as one.
- If more than one router sends a group to a network, its hosts get more than one copy of each packet, because MCR does no Assert. With two routers between the same networks, hosts get each packet two times.
- Make sure that all routers that connect the same networks have their route to the RP through the same network. If not, they relay the copies of each other until the count ends. With five such routers and three networks, hosts got about 1,000 copies of each packet in our tests.
- These loops have no end. Do not configure them:
  - A static rule in the loop removes the mark of the copies.
  - Static rules alone make the loop, for example one rule from network A to network B and one from B to A. PIM does not have to be part of it.
  - A static rule has one network as its input and its output. This also occurs when MCR adds an output for IGMP members on a second interface in the input network.
  - One of the routers has a version of MCR without this function.
- A source must send to a PIM interface of the RP. For other sources, use a static rule to relay the group to the RP. Configure the link to the RP as an output of that rule. If the link is an output only because MCR adds it for IGMP members, the RP does not relay the copies.
- To take a group from one PIM domain to the RP of another one, or back to the same RP as a different group, use a static rule that removes the mark of the copies. For Republish to a group, set `ttl` on the output. Without this, the RP does not relay the copies.
- If two RPs are on one link, the second RP does not relay the copies of the first one. Add a static rule to the first RP, with the link as its output.
- If you move an RP with `mcrctl pim set-rp` and `set-rp-address`, the (\*,G) routes that exist keep the old RP. Set a different address on the old RP with `set-rp-address`, or it does not relay the copies of the new one.
- A sender must not use a TTL from 193 to 208, also if MCR does not use PIM. MCR takes its packets for copies. `mcrd` does not start with a configuration file that has one of these values, and `mcrctl` refuses them.
- The copies have a high TTL. Thus a multicast router that is not MCR can forward them to more networks. To keep a group in a network, use a static rule without PIM, or a multicast boundary on that router.
- A downstream router sees the address of MCR as the source address, because protocol-learned rules use Republish.
- The RPF provider (`control_plane.rpf_provider`, `mcrctl pim set-rpf`) and the static RPF routes (`mcrctl pim add-rpf-route`) are stored. `mcrctl pim query-rpf` shows them. MCR does not use them to make routes or to examine packets. The provider is `disabled` or `static`. MCR has no external RPF provider, and it rejects a socket path.

## MSDP

| Feature | Status | RFC 3618 section |
| --- | --- | --- |
| TCP session on port 639 | Yes. MCR accepts a connection only from a configured peer. | §11 |
| KeepAlive and hold timers | Yes | §5.4, §5.5 |
| ConnectRetry timer | Yes, 30 s, fixed | §5.6 |
| Send SA for a local source | Partial. MCR sends the SA one time. | §5.1, §12.2.1 |
| Receive SA and keep it in the SA cache | Yes. An entry expires 60 s after the last SA. | §4, §5.3 |
| Flood a new SA to the other peers | Yes | §10 |
| Peer-RPF check | No. MCR accepts all SA messages. | §10.1.3 |
| Mesh groups | No. `mesh_group` is stored and has no effect. | §10.2 |
| Default peer | No. `default_peer` is stored and has no effect. | Not applicable |
| Data packet in an SA | No | §8 |
| Rule or (S,G) Join from a received SA | No | Not applicable |

### MSDP Configuration

```json5
{
  pim: {
    enabled: true,
    rp_address: "10.0.0.1",
    interfaces: [{ name: "eth0" }],
    static_rp: [{ group: "239.0.0.0/8", rp: "10.0.0.1" }]
  },
  msdp: {
    enabled: true,
    local_address: "10.0.0.1",
    peers: [
      { address: "10.1.0.1", description: "RP of domain 2" }
    ],
    keepalive_interval: 60,   // seconds
    hold_time: 75             // seconds, more than keepalive_interval
  }
}
```

Set `local_address`. MCR listens on that address and connects from it. Without it, MCR uses the first address of `lo` that is not a loopback address. If `lo` has none, MCR uses 127.0.0.1 and peers cannot connect.

To change peers while `mcrd` runs:

```bash
mcrctl msdp add-peer --address 10.1.0.1 --description "RP of domain 2"
mcrctl msdp remove-peer --address 10.1.0.1
mcrctl msdp clear-sa-cache
```

`remove-peer` closes the session with the peer. MCR then sends no SA to the peer, does not connect to it again, and closes each new connection from it. MCR also removes the SA cache entries learned from the peer.

### MSDP Sessions

Each MCR listens on TCP port 639. As RFC 3618 §11 specifies, the peer with the lower address connects and the peer with the higher address listens. MCR closes each incoming connection from an address that is not a configured peer. It also closes each incoming connection from an address that is higher than its own MSDP address, because that peer must listen.

The side with the lower address tries to connect again each 30 s. Thus, if that side starts first, the session can start up to 30 s after the other side starts. MCR sends a KeepAlive each `keepalive_interval`. It closes the session when it receives nothing for `hold_time`.

### SA Messages

MCR sends an SA only when it is an RP (`rp_address` is set) and MSDP is on. It sends one SA to all connected peers in two cases: it makes (S,G) state for a source at the RP, or it receives a Register for a new source. It does not send the SA again each 60 s as RFC 3618 §5.1 specifies. Thus the entry in the SA cache of an MCR peer expires after 60 s.

MCR puts each SA that it receives in the SA cache. It sends a new entry to all other connected peers.

A received SA does not make a rule and does not make MCR send a Join. Thus MSDP has no effect on the packets that MCR relays. In the `msdp_sa.sh` test, the two RPs relay the group because of a PIM (\*,G) Join between them, not because of the SA.

## Interfaces Without Multicast

When IGMP or PIM starts on an interface, MCR examines the interface flags. It writes a warning in these cases and then starts the protocol:

- The interface is down.
- The interface does not have the `IFF_MULTICAST` flag.

MCR does not start a protocol on an interface that has no IPv4 address. See [Interfaces That Change](#interfaces-that-change).

Example of the warning text:

```text
IGMP on gre0: Interface gre0 does not support multicast: point-to-point interface without multicast support
```

To see the flag:

```bash
ip link show eth0 | grep -o MULTICAST
```

## Interfaces That Change

PIM and the IGMP querier follow a change of their interface. No restart is necessary.

- **The interface is absent, or has no IPv4 address:** The protocol waits. The log has one warning. The protocol starts when the interface has an IPv4 address.
- **The interface is deleted and created again:** The protocol starts again on the new interface. The neighbors and groups that MCR learned before stay until they expire.
- **The address changes:** The protocol uses the new address. PIM neighbors see a new neighbor, and the old one expires.
- **The interface has more than one address:** The protocol uses the first one for as long as the interface has it.

```text
PIM does not run on eth1: the interface has no IPv4 address. It starts when the interface has an IPv4 address
PIM enabled on interface eth1 (IP: 10.1.0.1, DR priority: 1)
```

`mcrctl pim enable` and `mcrctl igmp enable-querier` give an error if the interface is absent or has no IPv4 address.

## Example: Last-Hop Router and RP

The RP has the source on `eth0` and the last-hop router on `eth1`. Its address on `eth1` is 10.1.0.1:

```json5
{
  pim: {
    enabled: true,
    rp_address: "10.1.0.1",
    interfaces: [{ name: "eth0" }, { name: "eth1" }],
    static_rp: [{ group: "239.0.0.0/8", rp: "10.1.0.1" }]
  }
}
```

The last-hop router has the RP on `eth0` and the receivers on `eth1`:

```json5
{
  pim: {
    enabled: true,
    interfaces: [{ name: "eth0" }],
    static_rp: [{ group: "239.0.0.0/8", rp: "10.1.0.1" }]
  },
  igmp: {
    querier_interfaces: ["eth1"]
  }
}
```

When a host on `eth1` joins a group in 239.0.0.0/8, the last-hop router sends a (\*,G) Join to the RP. The RP then relays the group from `eth0` to `eth1`, and the last-hop router relays it from `eth0` to `eth1`.
