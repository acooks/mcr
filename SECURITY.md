# Security Policy

## Report a Vulnerability

Report a vulnerability in MCR privately to the maintainers. Do not open a
public issue for a vulnerability. Give the maintainers time to make a fix
before you publish the details.

## Security Model

[user_docs/SECURITY.md](user_docs/SECURITY.md) describes the privilege model,
the capabilities, the control socket and the limits of the worker privilege
drop.

## Known Limits

### Input Validation

The supervisor examines each rule that it gets:

- An interface name has 1 to 15 characters: letters, digits, `-`, `_` and
  `.`. It cannot start with a digit, `-` or `.`.
- A UDP port is 1 to 65535.
- A group in `224.0.0.0/24` is refused (RFC 5771).
- An input interface cannot also be an output of the same rule.

The supervisor does not examine these things:

- An IP address must have a correct format. The supervisor does not examine
  if it is reachable or if it is a multicast address.
- An interface does not have to exist when `mcrctl add` adds a rule. The
  supervisor tries to start the worker again later.

### Packets

- MCR relays the payload of a packet and does not examine it.
- MCR does not authenticate or encrypt the packets that it relays.
- MCR has no rate limit. It relays a flow at the rate that the flow arrives,
  thus one flow can fill an output interface.

### Denial of Service

- The supervisor has no limit on the number of rules. A client of the
  control socket can use up memory with many rules. A worker accepts a
  maximum of 10000 rules.
- The control socket has no authentication.

### Logs and Statistics

- If a worker cannot deliver a statistics report to the supervisor, it counts
  the failure in `stats_pipe_errors` and continues to relay.
- Most log messages have no rate limit. A fault that occurs for each packet
  can write one line for each packet.

## Recommendations

1. Limit access to the control socket. See
   [user_docs/SECURITY.md](user_docs/SECURITY.md#control-socket).
2. Put MCR on a network segment that is only for multicast, behind a
   firewall.
3. Monitor the packet rates and the drop counters with `mcrctl stats` and
   `mcrctl worker-stats`.
