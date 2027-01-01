# ADR 006: MCR Is the RP When It Has the RP Address

- **Status:** Accepted
- **Date:** 2027-01-02
- **Subject:** When `mcrd` acts as the PIM rendezvous point (RP) of a group

## Context

The configuration has two settings for the RP: `static_rp` gives the RP address of each group range, and `rp_address` says that this router is an RP.
An operator who set `static_rp` to an address of this machine, without `rp_address`, got an RP that worked only by chance.
MCR took packets from the interface with the RP address, and from no other interface:

| The RP address is on | Packets relayed, of 100 |
| --- | --- |
| The interface of the sender | 100 |
| `lo` (`f5f08e6` made this case work) | 100 |
| The interface of the host | 0, without a warning |

## Options

1. **Recognise the address:** MCR is the RP when the RP address is on one of its interfaces.
2. **Warn:** log that `rp_address` is missing.
3. **Document it only.**

## Decision

MCR is the RP of a group when the static RP address of the group is an address of this machine, or is the `rp_address`.

- Other routers send their Registers to the RP address. If this machine has the address, they arrive here, and no other router can answer them.
- MCR follows address changes, as in ADR 003. So the RP address can move between two routers.
- `rp_address` stays for an RP address that is not on this machine.

## Consequences

- A configuration that worked without `rp_address` now accepts the group from each PIM interface, not only from the interface with the RP address. With MSDP on, MCR also announces its sources.
- The interface with the RP address stays an input when PIM is off on it, because it was one before. This is now also so with `rp_address`.
- We assume that the RP address on an interface of this machine is there for MCR, and not for a different PIM daemon on the same machine.
