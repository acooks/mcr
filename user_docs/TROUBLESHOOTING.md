# MCR Troubleshooting Guide

Each entry gives a symptom, its cause and its fix. The counters in this guide
are the fields of the `[STATS]` and `[STATS:DROP]` log lines.
[OPERATIONAL_GUIDE.md](./OPERATIONAL_GUIDE.md) explains each field.

To see the counters, read the log or use `mcrctl worker-stats`. `mcrctl
worker-stats` uses longer names: `rx` is `packets_received`, and so on.

## Start and Control Socket

### The supervisor stops at start with an OS error

**Symptom:** `mcrd supervisor` stops with one of these lines:

```text
[Supervisor] Error: Permission denied (os error 13)
[Supervisor] Error: No such file or directory (os error 2)
[Supervisor] Error: Operation not permitted (os error 1)
```

**Cause:** The supervisor cannot create the control socket. The directory
does not exist, or the user cannot write to it. `Operation not permitted`
means that an old socket file of a different user is at the path.

**Fix:** Give `--control-socket-path` a path in a directory that the user can
write to. Remove an old socket file of a different user. The default path is
`/tmp/mcrd_control.sock`.

### The supervisor cannot create a capture socket

**Symptom:** The supervisor stops at start with the first line, or logs the
second line after `mcrctl add`:

```text
[Supervisor] Error: Failed to create AF_PACKET socket
Failed to spawn worker for 'eth0' core 0: Failed to create AF_PACKET socket (will retry in 250ms)
```

**Cause:** The supervisor does not have `CAP_NET_RAW`.

**Fix:** Run the supervisor as root, or give it the capabilities. See
[SECURITY.md](./SECURITY.md) for the capabilities and
[GUIDE.md](./GUIDE.md) for the deployment steps.

### An interface is not found

**Symptom:** The log has `Interface 'eth0' does not exist; its workers start when it appears`, or `Interface not found: eth0`.

**Cause:** A rule or a `pinning` entry names an interface that does not
exist.

- At start, the supervisor starts a worker for each interface in the
  configuration file. If an interface does not exist, the supervisor logs a
  warning and continues. The rules of the other interfaces work.
- After start, `mcrctl add` stores the rule, and its reply says that the rule
  is not active. The supervisor logs
  `Failed to spawn worker for 'eth0' core 0: Interface not found: eth0`.

In both cases, the supervisor tries again, and at once when the interface
appears. Until then, `mcrctl list-workers` shows `waiting_for_interface` for
the workers of the interface.

**Fix:** If the interface comes later, do nothing. If the name is wrong, list
the interfaces with `ip link show`, and use the correct name in the rule.

### `mcrctl` cannot connect

**Symptom:** `mcrctl` prints one of these lines:

```text
Error: Connection refused (os error 111)
Error: No such file or directory (os error 2)
Error: Permission denied (os error 13)
```

**Cause:** The supervisor is not running, or `mcrctl` uses a different socket
path. `Permission denied` means that the user cannot write to the socket.
The supervisor does not set the owner or the mode of the socket.

**Fix:**

1. Make sure that the supervisor runs: `pgrep -a mcrd`.

2. Give `mcrctl` the socket path of the supervisor. The default of the two
   programs is `/tmp/mcrd_control.sock`. The systemd service uses
   `/run/mcr/mcrd.sock`:

   ```bash
   mcrctl --socket-path /run/mcr/mcrd.sock ping
   ```

3. For `Permission denied`, run `mcrctl` as the user of the supervisor, or as
   root.

### `mcrctl list` shows no rules, but MCR relays packets

**Cause:** Two supervisors use the same control socket path. A supervisor
removes an existing socket file at start. The first supervisor continues to
run, but `mcrctl` connects to the second.

**Fix:** Find the supervisors with `pgrep -a mcrd`. Stop the one that you do
not want. Give each supervisor its own `--control-socket-path`.

## Rules

### `mcrctl add` returns an error

| Message starts with | Cause | Fix |
| --- | --- | --- |
| `Rule rejected: input_interface 'eth0' and output_interface 'eth0' cannot be the same` | An output uses the input interface. This makes a packet loop. | Use a different output interface. |
| `Rule rejected:` ... `is in the 224.0.0.0/24 Local Network Control Block` | MCR does not relay groups in `224.0.0.0/24` (RFC 5771). | Use a different group. |
| `Invalid input_interface:` or `Invalid output_interface in output[0]:` | The name is empty, is longer than 15 characters, has a character that is not permitted, or starts with a digit, `-` or `.`. | Correct the interface name. |
| `input_port cannot be 0` | A UDP port must be 1 to 65535. | Correct the port. |
| `Rule ... is stored, but not active:` | A worker of the interface did not confirm the rule within 5 seconds, or refused it. | Read the reason in the message and the log. MCR gives the stored rule to each worker that it starts again. |

### A new rule replaces an old rule

**Symptom:** After a second `mcrctl add`, the outputs of the first rule are
gone.

**Cause:** An input (interface, group, port, protocol and source) has one
rule. A new rule replaces the rule with the same input, also when
`--rule-id` gives it a different ID.

**Fix:** Put all outputs in one rule. Separate them with commas:

```bash
mcrctl add --input-interface eth0 --input-group 239.1.1.1 --input-port 5000 \
    --outputs 239.2.2.2:6000:eth1,239.3.3.3:7000:eth2
```

## Packets Are Not Relayed

Find the counter that increases, then go to its entry.

### The log says that an interface is down

MCR relays nothing from or to an interface that is down.
See [Link Failures](./OPERATIONAL_GUIDE.md#link-failures).

### There are no `[STATS]` lines for the interface

**Cause:** A worker logs only when a counter changes. No frame got to the
capture socket, or no worker runs for the interface. The supervisor starts a
worker only for an interface that a rule or a `pinning` entry names.

**Fix:** Use `mcrctl list-workers` to see the workers. If the interface has a
worker, continue with the next entry.

### `rx` does not increase

**Cause:** No packets for the rule arrive on the input interface. Possible
causes:

- The traffic arrives on a different interface.
- The network does not send the group to this host. A switch with IGMP
  snooping sends a group only to ports that asked for it. MCR asks for the
  group of a rule, unless the configuration file has `join_groups: false`.
  It does not ask for a rule with input group `0.0.0.0`, or for a rule that
  PIM made.
- The interface drops the group in its multicast address filter.

The host firewall is not a cause. The capture socket gets a frame before the
firewall rules apply.

**Fix:**

1. Look for the traffic: `tcpdump -n -i eth0 host 239.1.1.1`.
2. Make sure that MCR joined the group: `ip maddr show dev eth0` lists it.
   The log has a warning if the join failed. If MCR joined the group and there
   is no traffic, look at the switch and at the multicast router.
3. If `tcpdump` shows the traffic only while it runs, set the interface to
   receive all multicast: `ip link set dev eth0 allmulticast on`.

### A different program receives the packets of a rule

**Cause:** MCR joins the input group of each rule. By default, Linux then gives
the packets also to a program that uses the same port on all addresses
(`0.0.0.0`), although that program did not join the group on that interface.

**Fix:** Do one of these:

- Bind the program to the address of its group, not to `0.0.0.0`.
- Set the socket option `IP_MULTICAST_ALL` to 0 in the program.
- Set `join_groups: false` in the configuration file of MCR. The network must
  then send the groups without a request, for example with a static entry in
  the switch.

### `not_matched` increases, `matched` does not

**Cause:** Packets arrive, but no rule has their group, port and source.

**Fix:** Compare the rules from `mcrctl list` with the traffic. For an ESP
packet without a rule, the worker logs `ESP not_matched:` with the packet
addresses and the rule keys. It logs the first 10.

### `fragments` increases

**Cause:** The sender sends datagrams that are larger than the MTU of a link
or a tunnel on the path, so they arrive in fragments. MCR reassembles the
datagrams that a rule names. The counter increases when no rule names the
source and destination address, or when a fragment of a datagram was lost.

**Fix:** If `matched` does not increase, compare the addresses of the rule with
the traffic. If it does, look for packet loss between the sender and MCR. When
one fragment is lost, the full datagram is lost, so datagrams that fit in the
MTU are better.

### `oversize` increases

**Cause:** Frames are too long for a receive slot (longer than 1972 bytes). This can
occur on an input link with an MTU above 1500. MCR drops these frames.

**Fix:** Make the sender use packets that fit in an MTU of 1500.

### `matched` increases, but receivers get no packets

| Check | Cause | Fix |
| --- | --- | --- |
| `tx_err` increases | Sends fail. | See [`tx_err` increases](#tx_err-increases). |
| `egress_full` increases | The output is too slow. | See [`egress_full` increases](#egress_full-increases). |
| `default_dropped` increases | The rule has no outputs. | Add outputs to the rule. |
| `ttl_expired_dropped` increases in `mcrctl worker-stats` | A Forward rule with the `decrement` policy drops a packet that arrives with TTL 1. | Increase the TTL at the sender, or use `--ttl-policy preserve` or `reset:N`. |
| `ttl_expired_dropped` increases, and hosts get the group | Copies came back, and MCR dropped them. | Nothing, if two routers connect the same networks. If not, look for two interfaces of a router in one network. See [The TTL of a Copy](./PROTOCOL_CAPABILITIES.md#the-ttl-of-a-copy). |
| `ttl_expired_dropped` increases, and hosts do not get the group | The packets arrive with a TTL from 193 to 208, and MCR takes them for copies that came back or that went through too many routers. | See [PIM Limits](./PROTOCOL_CAPABILITIES.md#pim-limits). For two PIM domains, set `ttl` on the output of the static rule between them. |
| Hosts get a packet more than one time, and the group uses PIM | More than one router sends the group to the network of the hosts. | See [PIM Limits](./PROTOCOL_CAPABILITIES.md#pim-limits). |
| `tx` increases, the output goes into a tunnel, and `fragments` increases at the far end | The packets are too large for the tunnel, and some of their parts are lost. | Send smaller packets. See [Tunnels and VPNs](./GUIDE.md#tunnels-and-vpns). |
| `tx` increases, and receivers are behind a router | Republish sends with TTL 1 by default. | Set `multicast_ttl` in the configuration file, or `ttl` on the output. See [REFERENCE.md](./REFERENCE.md). |
| `tx` increases, and `tc -s qdisc show` counts `dropped` packets on the output port | The queue of the port is too small for the copies that MCR sends together. | See [Many Outputs on One Port](./OPERATIONAL_GUIDE.md#many-outputs-on-one-port). |
| `tx` increases, and the output is Republish | The host firewall drops the copies. Forward copies do not go through the firewall. | Examine the output rules of the firewall. |

### `tx_err` increases

**Cause:** Sends fail for a reason other than a full send buffer. The worker
logs the reason:

| Log message | Cause | Fix |
| --- | --- | --- |
| `Send error: errno=N (total: M)` | The kernel refused the send. The worker logs the first failure and each 100th. | Find the meaning of errno N. Examine the output interface with `ip link show` and the routes with `ip route`. |
| `Output interface 'eth1' is gone; its copies are dropped until it is back` | The interface was deleted, or does not exist yet. The other outputs continue. | Make the interface again. The worker finds it in about 250 ms and logs `Output interface 'eth1' is back`. |
| `Dropping send on eth1: no usable source IP` | The output interface has no IPv4 address. | Give the interface an address. |
| `Dropping send on eth1 to 239.2.2.2:6000: socket setup failed` | The worker cannot create the egress socket. | Read the reason at the end of the message. |

A Forward output does not fragment. If a packet is larger than the MTU of
the output interface, the send fails.

These Forward failures are logged. The worker drops the copy and counts it
in `tx_err`:

- `Forward egress: no dst_mac for unicast 10.0.0.2 on 'eth1'`: a Forward
  output with a unicast destination has no destination MAC address.
- `Forward egress: interface 'eth1' lookup failed` and
  `Forward egress: socket for ifindex=N failed`: the worker cannot use the
  output interface.

## Dropped Packets

### `capture` increases

**Cause:** The input is faster than the worker. The kernel drops frames when
the queue of the capture socket is full.

**Fix:**

- Use fewer outputs for each packet.
- For Republish outputs, add a multicast route on each output interface, for
  example `ip route add 239.0.0.0/8 dev eth1 metric 10`. Give each interface
  a different metric. Each copy then costs less CPU time. Other programs on
  the host can also use these routes. Read
  [Get the Best Rate](../developer_docs/PERFORMANCE.md#get-the-best-rate)
  before you add one.
- Use more workers on the interface. `--num-workers` sets the number for the
  interfaces in the configuration file. A `pinning` entry sets the number for
  one interface. An interface from `mcrctl add` gets one worker. Workers on
  one interface share the feeds: all packets from one source to one group go
  to one worker, so more workers do not help one feed. See
  [WORKERS_AND_CPUS.md](../developer_docs/WORKERS_AND_CPUS.md).
- Pin the workers to CPU cores with a `pinning` entry in the configuration
  file. Without an entry, the scheduler places the workers. See
  [REFERENCE.md](./REFERENCE.md).
- Make sure that the queue has its full size (see below).

The supervisor asks for a queue of 1 MB, and the kernel doubles it to 2 MB.
With `CAP_NET_ADMIN` (for example as root), the supervisor always gets this
size. Without it, the kernel limits the request to `net.core.rmem_max`:

```bash
sysctl net.core.rmem_max
sudo sysctl -w net.core.rmem_max=1048576
```

Set the value before the supervisor starts its workers. A value above
1048576 does not make the queue larger. At log level `debug`, the supervisor
logs the size it got: `SO_RCVBUF set to 2048KB (requested 1MB)`.

### `egress_full` increases

**Cause:** One output is slower than the traffic sent to it. The send buffer
of its egress socket is full. For a Forward output, the cause can also be
that the qdisc of the output interface drops frames. The other copies of the
packet are still sent.

**Fix:** Send less traffic to that output, or use a faster link. For a
Forward output, examine the qdisc with `tc -s qdisc show dev eth1`.

Each egress socket asks for a send buffer of 212992 bytes, and the kernel
doubles it to 416 KB. An increase of `net.core.wmem_max` does not make it
larger. A `net.core.wmem_max` below 212992 makes it smaller.

## Workers

### A worker restarts again and again

**Symptom:** The supervisor logs:

```text
Data Plane worker PID 4242 (interface=eth0, core=0) failed (status: exit status: 1), restarting after 250ms
```

The first restart of a worker that ran for 10 s or more is immediate. If the
new worker fails within 10 s, the delay starts at 250 ms. It doubles for each
such failure, to a maximum of 16 s.

**Cause:** The last line of the worker in the log gives the reason. It starts
with `Data Plane worker process failed:`.

| Reason in the log | Cause | Fix |
| --- | --- | --- |
| `capture socket on 'eth0' lost its device` | The input interface was deleted, or deleted and created again. | No fix is necessary. The supervisor starts a new worker when the interface exists. |
| `Failed to set UID`, `Failed to set GID`, `Failed to initialize supplementary groups`, `capset failure` | The supervisor does not have the capabilities that the worker needs to drop its privileges. | See [SECURITY.md](./SECURITY.md). |
| `User not found for uid 65534` | The host has no user with UID 65534 (`nobody`). | Add the user. |
| An io_uring error | The kernel is too old, or io_uring is disabled. | See [REFERENCE.md](./REFERENCE.md) for the kernel version. |

If there is no reason in the log, examine the kernel log with `dmesg`. The
kernel can stop a worker when the host has no free memory.

## Get Help

1. Read the log: `journalctl -u mcrd -f`, or the `stderr` of the supervisor.

2. Set the log level to `debug`: `mcrctl log-level set --global debug`.

3. Collect this data:

   ```bash
   mcrctl version
   mcrctl list
   mcrctl list-workers
   mcrctl worker-stats
   mcrctl stats
   uname -r
   ```

4. Open an issue in the project repository and include the data. For a
   security problem, see [SECURITY.md](../SECURITY.md).
