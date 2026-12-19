# MCR Security Model

This document describes the privilege model of MCR and the capabilities that
MCR needs. To report a vulnerability, see the
[security policy](../SECURITY.md). For the deployment steps, see
[GUIDE.md](./GUIDE.md).

## Processes

| Process | Privileges | Function |
| --- | --- | --- |
| Supervisor (`mcrd supervisor`) | Root, or the capabilities below | Creates the capture sockets, starts the workers, holds the rules, serves the control socket. |
| Worker (`mcrd worker`) | User `nobody` with `CAP_NET_RAW` | Relays packets. |
| `mcrctl` | Access to the control socket | Sends commands to the supervisor. |

The supervisor does not relay packets. But with IGMP, PIM-SM or MSDP
enabled, the supervisor receives protocol packets and parses them with its
full privileges.

## How a Worker Starts

1. The supervisor creates the capture socket and binds it to the input
   interface. This needs `CAP_NET_RAW`.
2. The supervisor starts the worker process. The worker gets a socket pair as
   file descriptor 3, a pipe for its log and a pipe for its statistics.
3. The worker changes to UID 65534 and GID 65534 (`nobody`). This needs
   `CAP_SETUID` and `CAP_SETGID`.
4. The worker keeps `CAP_NET_RAW` and drops all other capabilities. It does
   this before it starts other threads, because a thread keeps the
   capabilities that it had when it started.
5. The worker receives the command socket and the capture socket from the
   supervisor with `SCM_RIGHTS`.

The supervisor also opens the UDP listener of each decap rule. It binds the
listener to the input interface and the port, and sends it to the workers of
the interface on the command socket with `SCM_RIGHTS`. Thus a decap rule can
use a port below 1024, which needs `CAP_NET_BIND_SERVICE`.

The channels between the supervisor and a worker are socket pairs and pipes.
They have no path in the filesystem, thus other processes cannot open them.

If the supervisor runs as UID 65534 and GID 65534, the worker does not change
its user and does not change its capabilities.

## What a Worker Can Do

After the privilege drop, the worker creates its egress sockets. A Forward
output and an ESP output need `CAP_NET_RAW`. This is why the worker keeps it.

MCR does not put a worker in a sandbox. An attacker who controls a worker
can do these things:

- Use `CAP_NET_RAW` to read and send frames on all interfaces of the host,
  not only on the interfaces in its rules.
- Read all files that the user `nobody` can read.

The worker does not have `CAP_SETUID`, `CAP_SETGID`, `CAP_NET_ADMIN` or
`CAP_NET_BIND_SERVICE`.

## Capabilities

| Capability | Necessary | Used for |
| --- | --- | --- |
| `CAP_NET_RAW` | Yes | The supervisor creates capture sockets, and the raw sockets for IGMP and PIM-SM. The worker creates Forward and ESP egress sockets. |
| `CAP_SETUID`, `CAP_SETGID` | Yes | The worker changes to the user `nobody`. |
| `CAP_NET_BIND_SERVICE` | No | The supervisor needs it for MSDP, which listens on TCP port 639, and for a decap rule on a UDP port below 1024. |
| `CAP_NET_ADMIN` | No | The supervisor sets the queue of a capture socket above `net.core.rmem_max`. The IGMP querier sets its interface to receive all multicast. |

A worker can keep only a capability that the supervisor has. If the
supervisor does not have `CAP_NET_RAW`, `CAP_SETUID` and `CAP_SETGID`, the
worker stops when it drops its privileges.

Without `CAP_NET_ADMIN`, the kernel limits the queue of a capture socket to
`net.core.rmem_max`. See [TROUBLESHOOTING.md](./TROUBLESHOOTING.md).

The host must have a user with UID 65534.

### How to Give the Capabilities

There are three methods:

- Run the supervisor as root. The supervisor then has all capabilities, and
  the workers still drop to `nobody`.
- Use the systemd unit `packaging/systemd/mcrd.service`. It runs the
  supervisor as the user `mcr` with ambient capabilities.
- Set file capabilities on `mcrd` with `setcap`, or with `just set-caps` in
  the source tree.

The unit file and `just set-caps` give the necessary capabilities:
`CAP_NET_RAW`, `CAP_SETUID` and `CAP_SETGID`. Add the other capabilities
from the table if you use their functions. `just test-caps` starts the
supervisor without root and examines the workers.

In a container, give the container the same capabilities.

## Control Socket

`mcrctl` and other clients send commands to the supervisor on a Unix socket.

- The default path is `/tmp/mcrd_control.sock`. The systemd unit uses
  `/run/mcr/mcrd.sock`.
- The control socket has no authentication. A process that can write to the
  socket file can send all commands.
- The supervisor does not set the owner or the mode of the socket file. The
  umask of the supervisor sets the mode.
- A client can make the supervisor write the running configuration to a path
  that the client gives (`mcrctl config save --file`).

Thus access to the control socket is equal to the privileges of the
supervisor. Put the socket in a directory that only trusted users can use:

```bash
sudo install -d -m 0750 /run/mcr
sudo mcrd supervisor --control-socket-path /run/mcr/mcrd.sock
```

## The systemd Unit

`packaging/systemd/mcrd.service` adds these limits to the capabilities:

- `CapabilityBoundingSet` has the same capabilities as `AmbientCapabilities`,
  thus the service cannot get other capabilities.
- `ProtectSystem=strict` and `ProtectHome=yes` make the filesystem read-only
  or hidden, apart from the runtime and state directories of the service.
- `PrivateTmp=yes` and `PrivateDevices=yes` give the service its own `/tmp`
  and a minimum `/dev`.
- `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectControlGroups`,
  `RestrictNamespaces`, `RestrictRealtime`, `RestrictSUIDSGID`,
  `MemoryDenyWriteExecute` and `LockPersonality` are on.

`packaging/systemd/mcrd.sysusers` creates the user `mcr`.

The unit gives only the necessary capabilities. MSDP, a decap rule on a port
below 1024, and the other uses of `CAP_NET_ADMIN` in [Capabilities](#capabilities)
need more. Add them with a drop-in, in both lines:

```bash
sudo systemctl edit mcrd
```

```ini
[Service]
AmbientCapabilities=CAP_NET_RAW CAP_SETUID CAP_SETGID CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_RAW CAP_SETUID CAP_SETGID CAP_NET_BIND_SERVICE
```

The workers do not get the added capabilities.

## Scope

MCR has these protections:

- A worker has no root privileges. See
  [What a Worker Can Do](#what-a-worker-can-do) for the limits.
- A worker examines the headers of each packet before it uses them. It
  counts a packet that it cannot parse in `filtered`.
- A worker has limits: 10000 rules, 100000 flow counters and 10000 egress
  sockets. When a queue is full, packets are dropped and counted.

MCR does not protect against these things:

- Bad packet content. MCR relays the payload and does not examine it.
- A flood of traffic. MCR has no rate limit.
- A local user who can write to the control socket.
- An attacker who has root or physical access to the host.

The [security policy](../SECURITY.md) lists the known limits.
