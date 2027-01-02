# MCR Reference Manual

This document lists the commands, options, configuration fields, environment variables and kernel requirements of MCR.

For a first run, see the [User Guide](./GUIDE.md).

## Binaries

| Binary | Purpose |
| :----- | :------ |
| `mcrd` | The relay. `mcrd supervisor` is the supervisor, which starts the workers. |
| `mcrctl` | The control client. It sends one command to the supervisor on the control socket. |
| `mcrgen` | A traffic generator for tests. |

## Kernel requirements

MCR runs on Linux. The code does not check the kernel version. The minimum kernel version is not verified.

MCR cannot relay without these kernel features:

| Feature | Use |
| :------ | :-- |
| io_uring with the requests `IORING_OP_POLL_ADD`, `IORING_OP_POLL_REMOVE`, `IORING_OP_TIMEOUT` and `IORING_OP_READ` | A worker waits for packets, timers and supervisor commands. |
| `AF_PACKET` receive ring (`PACKET_RX_RING`, TPACKET_V2) | A worker reads captured packets from a ring mapped into its memory. |
| `recvmmsg` | A worker reads up to 64 packets in one call from the decap listener, and from a capture socket that cannot have a ring. |
| `AF_PACKET` sockets with a classic BPF socket filter | The capture socket, and the egress socket of Forward mode. |
| `PACKET_FANOUT` with a classic BPF program, and `PACKET_FANOUT_FLAG_UNIQUEID` (Linux 4.13) | The kernel divides the packets of one interface between the workers of that interface. The kernel selects the group ID, so the groups of different interfaces and of different supervisors do not mix. |

MCR uses these features when the kernel has them:

| Feature | Use | Without the feature |
| :------ | :-- | :------------------ |
| `PACKET_IGNORE_OUTGOING` and `PACKET_FANOUT_FLAG_IGNORE_OUTGOING` (Linux 6.2 for the flag) | The kernel does not copy frames that the host sends to the capture socket. | The kernel copies the frames and the BPF filter drops them. |
| `PACKET_VNET_HDR` | A worker completes a checksum that the sender left to checksum offload. | The worker logs a warning and relays such packets with an incomplete checksum. |
| `IORING_ENTER_NO_IOWAIT` | The kernel does not count an idle worker as waiting on IO. | An idle worker shows as IO wait in the CPU and pressure statistics. |

Use `uname -r` to show the kernel version.

## Kernel tuning

MCR sets the buffer size of each relay socket. No kernel tuning is necessary when the supervisor has `CAP_NET_ADMIN`, for example when it runs as root.

| Socket | Size that MCR requests | Limit |
| :----- | :--------------------- | :---- |
| Capture socket, decap listener | 1 MB receive queue. The kernel stores 2 MB. | With `CAP_NET_ADMIN`: none. Without it: `net.core.rmem_max`. |
| Egress socket | 212992 bytes send buffer. The kernel stores 416 KB. | `net.core.wmem_max`, if it is below 212992. |

The systemd unit and the `setcap` method do not give `CAP_NET_ADMIN`. In those deployments, set `net.core.rmem_max` to 1048576 or more:

```bash
sudo sysctl -w net.core.rmem_max=1048576
```

To keep the value after a restart, put it in a file in `/etc/sysctl.d/`. The default `rmem_max` is 212992 before Linux 6.18.

The default buffer sizes (`net.core.rmem_default`, `net.core.wmem_default`) have no effect on the relay sockets.

`scripts/setup_kernel_tuning.sh` (`just setup-kernel`) sets the four parameters to 16 MB and 4 MB until the next restart. The relay does not need the script. The script helps `mcrgen` in performance tests, because `mcrgen` uses the default send buffer.

## Fixed sizes and limits

These values are constants. No option changes them.

| Item | Value | When the limit is reached |
| :--- | :---- | :------------------------ |
| Packets in one read | 64 | The worker reads again. |
| Receive ring slot | 2048 bytes | A frame longer than 1972 bytes (1982 without a virtio-net header) does not fit. It is dropped and counted in `oversize_dropped`. |
| Egress send buffer | 416 KB on a 64-bit kernel | The copy is dropped and counted in `egress_full_dropped`. |
| Rules for one input interface | 10000 | The supervisor refuses the new rule or configuration, and the running rules stay. A start with such a configuration file fails. Rules from IGMP and PIM can also reach the limit in the worker, which counts them in `rules_rejected`. It then keeps its old rules and takes no change until the number is below the limit. |
| Size of the rules for one input interface | 8 MiB as JSON | As above. 10000 rules with one output need about 2 MiB. |
| Flows with statistics in one worker | 100000 | A new flow removes the tenth of the flows with the fewest packets. They are counted in `flow_counters_evicted`. |
| Egress sockets in one worker | 10000 | One socket is closed and counted in `egress_sockets_evicted`. |

A worker puts together the fragments of a UDP or ESP packet if a rule with outputs names its source and destination address, and relays the complete packet. It holds a maximum of 64 incomplete packets, each for 2 seconds. It drops all other fragments, and those of packets that stay incomplete, and counts them in `fragments_dropped`.

## Environment variables

Set these variables in the environment of the supervisor. The workers get the same environment.

| Variable | Default | Description |
| :------- | :------ | :---------- |
| `MCR_STATS_INTERVAL_MS` | `10000` | The time in milliseconds between the statistics reports of a worker. Use a small value, for example `100`, in tests. |
| `MCR_PERIODIC_SYNC_SECS` | `300` | The time in seconds between the full rule synchronizations that the supervisor sends to all workers. |
| `MCR_MULTICAST_TTL` | `1` | The TTL of Republish copies to a group. The config field `multicast_ttl` replaces this value. A value from 193 to 208 has no effect. |

The supervisor sets `MCR_STATS_PIPE_FD` for each worker. Do not set it.

## `mcrd`

```bash
mcrd [--log-json] supervisor [OPTIONS]
```

### Supervisor options

| Option | Default | Description |
| :----- | :------ | :---------- |
| `--config <PATH>` | None | Load a JSON5 [configuration file](#configuration-file) at startup. The supervisor stops if the file is not valid. |
| `--control-socket-path <PATH>` | `/tmp/mcrd_control.sock` | The path of the control socket. |
| `--num-workers <N>` | 1 | The number of workers for each interface that the configuration file names. |
| `--interface <NAME>` | `lo` | Accepted, but it has no effect. Workers start for the interfaces that rules name. |
| `--log-json` | Off | Write log lines to stderr as JSON. |

```bash
# Start with no rules
sudo mcrd supervisor

# Start with a configuration file and two workers for each interface
sudo mcrd supervisor --config /etc/mcr/rules.json5 --num-workers 2
```

`mcrd worker` is the command that the supervisor uses to start a worker. Do not run it.

### Workers

At startup, the supervisor starts workers for each interface that the configuration file names. At runtime, it starts workers for the input interface of a new rule, if that interface has no worker.

| Interface | Number of workers | CPU pinning |
| :-------- | :---------------- | :---------- |
| Has a `pinning` entry | One for each core in the entry | Each worker is pinned to its core. |
| Named in the startup configuration file, no `pinning` entry | `--num-workers` | None. The scheduler places the workers. |
| First named by a rule that is added at runtime, no `pinning` entry | 1 | None. |

One worker is sufficient for most systems (see [Performance](../developer_docs/PERFORMANCE.md)). With several workers, the source and destination address of a packet select its worker. Thus the packets of one feed stay in order, and more workers help only when there are many feeds.

### Signals and privileges

On `SIGTERM` or `SIGINT`, the supervisor stops the workers and then stops. It waits a maximum of 10 seconds for the workers.

The supervisor logs `SIGHUP` and ignores it. It does not read the configuration file again. To load changed rules, use `mcrctl config load`. To apply all sections of a changed file, restart the supervisor.

The supervisor needs `CAP_NET_RAW`, `CAP_SETUID` and `CAP_SETGID`, or root. See [Security](./SECURITY.md) for the privilege model and the [User Guide](./GUIDE.md) for deployment.

## `mcrctl`

```bash
mcrctl [--socket-path <PATH>] <COMMAND>
```

`--socket-path` is the path of the control socket. The default is `/tmp/mcrd_control.sock`. The systemd unit in `packaging/systemd/mcrd.service` uses `/run/mcr/mcrd.sock`.

`mcrctl` prints the response of the supervisor as JSON.

| Exit status | Meaning |
| :---------- | :------ |
| 0 | The supervisor accepted the command. |
| 1 | The command failed. Examples: the response is an `Error`, `config check` found that the file is not valid, or there is no connection to the supervisor. |
| 2 | An option or an argument of the command is not correct. |

If the supervisor refuses a command, the response with the reason is on standard output. Other errors are on standard error. The removal of a rule that does not exist is not an error.

Before each command, `mcrctl` asks the supervisor for its version. If it is not the version of `mcrctl`, there is a warning on standard error, and `mcrctl` still sends the command. The warning does not change the exit status. An `mcrd` of another version can ignore an option that it does not know. The usual cause is an `mcrd` that did not restart after an upgrade. The RPM package restarts only `mcrd.service`, not other instances. The check compares release versions, so it does not find two different builds of the same release.

| Command | Description |
| :------ | :---------- |
| `add` | Add a rule. |
| `remove` | Remove a rule. |
| `list`, `list-rules` | Show all rules. The two commands are the same. |
| `stats` | Show the statistics of each flow. |
| `worker-stats` | Show the packet counters of each worker. |
| `list-workers` | Show the workers. |
| `ping` | Do a health check. The response is `pong`. |
| `version` | Show the version of the running `mcrd` (`version`) and of the control protocol (`protocol_version`). |
| `log-level` | Show or set log levels. |
| `config` | Show, load, save or check a configuration. |
| `pim`, `igmp`, `msdp`, `mroute`, `subscribe` | Protocol commands. |

### Add a rule

```bash
mcrctl add \
    --input-interface <interface> \
    --input-group <address> \
    --input-port <port> \
    --outputs <group>:<port>:<interface>[,...] \
    [--name <name>] [--rule-id <id>] [--input-source <address>] \
    [--egress republish|forward] [--ttl-policy decrement|preserve|reset:<N>]
```

| Option | Default | Description |
| :----- | :------ | :---------- |
| `--input-interface` | Required | The interface where the packets arrive. |
| `--input-group` | Required | The destination address of the packets to relay. |
| `--input-port` | Required | The destination UDP port of the packets to relay. It cannot be 0. |
| `--outputs` | None | One or more outputs, each `group:port:interface`, with commas between them. |
| `--name` | None | A name for the rule. `mcrctl remove --name` uses it. |
| `--rule-id` | Calculated | An ID for the rule. See [Rule IDs](#rule-ids). |
| `--input-source` | None | Relay only packets from this source address. |
| `--egress` | `republish` | The egress mode: `republish` or `forward`. See [Egress modes](#egress-modes). |
| `--ttl-policy` | `decrement` | The TTL policy of Forward mode: `decrement`, `preserve` or `reset:<N>`. |

The input group and the output groups can be multicast or unicast addresses.

These conditions apply:

- An output interface cannot be the input interface. The supervisor refuses such a rule.
- A group cannot be in 224.0.0.0/24 (the Local Network Control Block, RFC 5771). The supervisor refuses such a rule.
- An interface name has a maximum of 15 characters.
- A rule without outputs drops the packets that it matches and counts them in `rules_default_dropped`.
- A rule with `--input-source` has priority over a rule without it for the same group and port.
- `mcrctl add` returns when each worker of the input interface has the rule and captures for it. Packets that arrive after that are relayed. If the interface does not exist, the rule is stored, and the reply says that it is not active.
- `mcrctl add` makes UDP rules only. For an ESP rule, use the configuration file.
- The capture socket does not receive frames that the host sends on the input interface.
- The supervisor accepts the loopback interface (`lo`) and logs a warning. Use it only for local tests.

```bash
# One output
mcrctl add --input-interface eth0 --input-group 239.1.1.1 \
    --input-port 5000 --outputs 239.2.2.2:6000:eth1

# Three copies: two groups and one unicast address
mcrctl add --name video --input-interface eth0 --input-group 239.1.1.1 \
    --input-port 5000 --outputs 239.2.2.2:6000:eth1,239.3.3.3:7000:eth2,10.0.0.100:6000:eth1

# Unicast input, group output
mcrctl add --input-interface eth0 --input-group 10.0.0.50 \
    --input-port 5000 --outputs 239.1.1.1:5000:eth1

# Forward mode for one source
mcrctl add --input-interface eth0 --input-group 239.1.1.1 --input-port 5001 \
    --input-source 10.1.0.1 --outputs 239.1.1.1:5001:eth1 --egress forward
```

### Rule IDs

Each rule has an ID. Without `--rule-id`, the supervisor calculates the ID from the input: interface, group, port, protocol and source. The calculated ID is 16 hexadecimal characters. The same input always gives the same ID.

An input has one rule. A new rule replaces the rule with the same input, also when `--rule-id` gives it a different ID. The reply then names the rule that it replaces:

```text
Rule two added. It replaces rule one, which had the same input
```

If you remove the new rule, the old rule does not come back. To give a rule a new ID, add it again with the new ID. The old ID is then not in use, and the packets do not stop.

A rule ID has one rule. If you add a rule with an ID that is in use and a different input, MCR stops the old input and relays the new one.

An encapsulation rule is an exception: it can have the same input as other rules.

### Remove a rule

```bash
mcrctl remove --rule-id <id>
mcrctl remove --name <name>
```

Use one of the two options. The command succeeds when the rule is not there.

### Statistics

```bash
mcrctl stats
mcrctl worker-stats
```

Each worker sends a report to the supervisor at the interval `MCR_STATS_INTERVAL_MS` while its counters change. The two commands show the data of the latest reports.

`stats` gives one row for each flow. A flow is one input interface, source address, group and port. The supervisor adds the values of all workers.

| Field | Description |
| :---- | :---------- |
| `input_interface` | The interface where the flow arrives. |
| `input_source` | The source address of the flow. |
| `input_group`, `input_port` | The destination address and UDP port. The port is 0 for ESP. |
| `input_protocol` | The IP protocol number: 17 for UDP, 50 for ESP. |
| `packets_relayed`, `bytes_relayed` | The packets that matched a rule with outputs, and their bytes. A packet with three copies counts one time. |
| `packets_per_second`, `bits_per_second` | The rates in the latest report interval. |

A flow has a row only after one of its packets matches a rule with outputs. Thus an empty result does not show whether packets arrived. Use `worker-stats` to find out.

`worker-stats` gives one row for each worker that has sent a report. A row has `pid`, `interface` and `counters`.

| Counter | Description |
| :------ | :---------- |
| `packets_received`, `bytes_received` | Frames that the worker read from the capture socket. |
| `packets_sent`, `bytes_sent` | Copies that the worker sent. |
| `rules_matched` | Packets that matched a rule. |
| `rules_not_matched` | UDP and ESP packets that matched no rule. |
| `packets_filtered` | Frames that are not IPv4 UDP or ESP packets. |
| `fragments_dropped` | IPv4 fragments that the worker dropped: no rule names their addresses, or the packet stayed incomplete. |
| `rules_default_dropped` | Packets that matched a rule without outputs. |
| `ttl_expired_dropped` | Forward copies that the `decrement` TTL policy dropped, and [copies of PIM](./PROTOCOL_CAPABILITIES.md#the-ttl-of-a-copy) that came back or went through too many relays. |
| `capture_dropped` | Frames that the kernel dropped because the queue of the capture socket was full. |
| `oversize_dropped` | Frames longer than the receive buffer. |
| `egress_full_dropped` | Copies dropped because the send buffer was full or, in Forward mode, the qdisc dropped the frame. |
| `recv_errors`, `send_errors` | Reads and copies that failed for other causes. |
| `stats_pipe_errors` | Reports that did not get to the supervisor. |
| `rules_rejected`, `flow_counters_evicted`, `egress_sockets_evicted` | See [Fixed sizes and limits](#fixed-sizes-and-limits). |
| `esp_not_matched_logged` | ESP packets without a rule that the worker logged. The maximum is 10. |
| `encap_packets`, `encap_mtu_dropped`, `decap_packets`, `decap_bad_shim` | See [Encapsulation and decapsulation rules](#encapsulation-and-decapsulation-rules). |

The workers also write these counters to the log. The [Operational Guide](./OPERATIONAL_GUIDE.md) tells you how to read the log lines.

### Workers and health

`mcrctl list-workers` shows `pid`, `worker_type`, `core_id`, `interface` and `status` for each worker. The status is `Running` or `Restarting`. If a worker waits for an interface that does not exist, `Restarting` also has `waiting_for_interface` with the name of the interface:

```json
"status": {
  "Restarting": {
    "backoff_ms": 16000,
    "waiting_for_interface": "eth1"
  }
}
```

The worker starts when the interface appears. If the name is wrong, correct the rule.

`mcrctl ping` gets `pong` from the supervisor. The supervisor also sends a ping to each worker.

### Log levels

```bash
mcrctl log-level get
mcrctl log-level set --global <LEVEL>
mcrctl log-level set --facility <FACILITY> --level <LEVEL>
```

The levels are `emergency`, `alert`, `critical`, `error`, `warning`, `notice`, `info` and `debug`, from most severe to least severe. The default global level is `info`. `mcrctl` does not accept `trace`.

A facility level replaces the global level for that facility. The supervisor sends each change to its workers. No restart is necessary.

Facility names are case-sensitive.

| Facility | Log lines |
| :------- | :-------- |
| `Supervisor` | The supervisor: workers, rules, control socket and protocols. |
| `DataPlane` | A worker: startup, rules, statistics and errors. |
| `Egress` | A worker: egress sockets and Forward output. |
| `RuleDispatch`, `ControlSocket`, `Ingress`, `BufferPool`, `PacketParser`, `Stats`, `Security`, `Network`, `Test` | None. `mcrctl` accepts the name, but no log line uses it. |

### Configuration commands

| Command | Description |
| :------ | :---------- |
| `mcrctl config show` | Show the running configuration: the startup configuration with all changes since the start. |
| `mcrctl config control-plane` | Show `rpf_provider`, `external_neighbors_enabled` and `event_buffer_size`. |
| `mcrctl config check --file <FILE>` | Check a file. It is not loaded. |
| `mcrctl config load --file <FILE> [--replace]` | Load the rules of a file. |
| `mcrctl config save [--file <FILE>]` | Write the running configuration to a file. |

`config load` adds the rules whose input (interface, group, port, protocol, source) is not in a current rule. With `--replace`, it removes all current rules first. It loads only the `rules` section. It starts workers for a new input interface. Then it sends each worker the full rule set for its interface: the static rules and the protocol-learned rules.

`config load` returns when each worker has its rules. If the input interface of a rule does not exist, the rule is stored, and the reply names the interface. If a worker does not confirm its rules within 5 seconds, or refuses them, the command returns an error, and the rules stay stored.

`config save` without `--file` writes to the file that `--config` named. It writes all sections: the startup configuration with the changes that `mcrctl` or another client made. Thus a temporary change becomes permanent, for example `mcrctl pim disable`. An interface that does not exist at this time stays in the file.

The previous file stays as `<FILE>.bak`. The new file has no comments, and the next save that changes the file replaces the `.bak` file. Keep your own copy of a file that has comments. If the save fails, the file does not change.

`config save` fails, and names the cause, if the running configuration has something that a file cannot hold:

- a rule with `source_ip`, with `dst_mac` or with output port 0, and an encapsulation or decapsulation rule (see [Rule fields on the control socket](#rule-fields-on-the-control-socket))
- a static RPF route

It does not save log levels, external PIM neighbors or rule IDs, and does not give an error for them.

`mcrctl` reads the file for `check` and `load`. The supervisor writes the file for `save`, so its user must be able to create files in that directory. Under the systemd unit, `/etc/mcr` is read-only: use `--file /var/lib/mcr/<name>.json5`.

### Protocol commands

These commands show and change IGMP, PIM-SM and MSDP state. [Protocol Capabilities](./PROTOCOL_CAPABILITIES.md) describes the protocols.

| Command | Description |
| :------ | :---------- |
| `mcrctl mroute` | Show the multicast routing table: source (empty for (\*,G)), group, input interface, output interfaces, entry type and age. |
| `mcrctl igmp groups` | Show group membership: interface, group, time to expiry, last reporter and querier state. |
| `mcrctl igmp enable-querier --interface <NAME>` | Start the IGMP querier on an interface. |
| `mcrctl igmp disable-querier --interface <NAME>` | Stop the IGMP querier on an interface. |
| `mcrctl pim neighbors` | Show PIM neighbors: interface, address, DR priority, DR state, time to expiry, generation ID and source. |
| `mcrctl pim enable --interface <NAME> [--dr-priority <N>]` | Start PIM on an interface. The default DR priority is 1. |
| `mcrctl pim disable --interface <NAME>` | Stop PIM on an interface. |
| `mcrctl pim set-rp --group <PREFIX> --rp <ADDRESS>` | Set a static RP for a group or prefix, for example `239.0.0.0/8`. A group without a prefix length is /32. The longest matching prefix wins. |
| `mcrctl pim set-rp-address --address <ADDRESS>` | Make this router an RP. This starts MSDP SA origination. |
| `mcrctl pim add-neighbor --address <ADDRESS> --interface <NAME> [--priority <N>] [--tag <TAG>]` | Add an external PIM neighbor. |
| `mcrctl pim remove-neighbor --address <ADDRESS> --interface <NAME>` | Remove an external PIM neighbor. |
| `mcrctl pim external-neighbors` | Show the external PIM neighbors. |
| `mcrctl pim clear-neighbors [--interface <NAME>]` | Remove all external PIM neighbors, or those of one interface. |
| `mcrctl pim set-rpf --provider <PROVIDER>` | Set the RPF provider: `disabled` or `static`. |
| `mcrctl pim get-rpf` | Show the RPF provider. |
| `mcrctl pim query-rpf --source <ADDRESS>` | Show the RPF result for a source. |
| `mcrctl pim add-rpf-route --source <ADDRESS> --interface <NAME> [--neighbor <ADDRESS>] [--metric <N>]` | Add a static RPF route. |
| `mcrctl pim remove-rpf-route --source <ADDRESS>` | Remove a static RPF route. |
| `mcrctl pim list-rpf-routes` | Show the static RPF routes. |
| `mcrctl pim clear-rpf-routes` | Remove all static RPF routes. |
| `mcrctl msdp peers` | Show the MSDP peers. |
| `mcrctl msdp sa-cache` | Show the MSDP SA cache. |
| `mcrctl msdp add-peer --address <ADDRESS> [--description <TEXT>] [--mesh-group <NAME>] [--default-peer]` | Add an MSDP peer. |
| `mcrctl msdp remove-peer --address <ADDRESS>` | Remove an MSDP peer. MCR closes the session with the peer and removes the SA cache entries learned from it. |
| `mcrctl msdp clear-sa-cache` | Remove all entries of the MSDP SA cache. |
| `mcrctl subscribe [--events <LIST>]` | Print protocol events until you stop the command. |

If the supervisor stops, `subscribe` ends with status 1.

The event types of `subscribe` are `igmp`, `pim-neighbor`, `pim-route` and `msdp`, with commas between them. The default is all four.

## Configuration file

The configuration file is JSON5: comments and trailing commas are permitted. The supervisor reads it at startup (`--config`).

```json5
{
  rules: [
    {
      name: "video-feed",
      input: { interface: "eth0", group: "239.1.1.1", port: 5000 },
      outputs: [
        { group: "239.2.2.2", port: 6000, interface: "eth1" },
        { group: "10.0.0.100", port: 6000, interface: "eth2", ttl: 8 }
      ]
    },
    {
      name: "transit",
      input: { interface: "eth0", group: "239.1.1.2", port: 5001 },
      outputs: [{ group: "239.1.1.2", port: 5001, interface: "eth1" }],
      egress: "forward",
      ttl_policy: { reset: 16 }
    },
    {
      name: "esp",
      input: { interface: "eth0", group: "239.10.0.1", port: 0, protocol: "esp" },
      outputs: [{ group: "239.10.0.1", port: 5000, interface: "eth1" }],
      egress: "forward"
    }
  ],
  pinning: { eth0: [0, 1] },
  multicast_ttl: 4
}
```

All top-level fields are optional. If the file has a field name that MCR does not know, in any section, the file is not valid: the supervisor does not start, and `mcrctl config check` and `mcrctl config load` give an error. The error names the field and the permitted names.

| Field | Default | Description |
| :---- | :------ | :---------- |
| `rules` | Empty | The list of rules. |
| `rules[].name` | None | A name for the rule. |
| `rules[].input.interface` | Required | The interface where the packets arrive. |
| `rules[].input.group` | Required | The destination address of the packets to relay. |
| `rules[].input.port` | Required | The destination UDP port. Use 0 for an ESP rule. |
| `rules[].input.protocol` | UDP | Set `"esp"` for ESP (IP protocol 50). Other values give UDP. |
| `rules[].input.source` | None | Relay only packets from this source address. A rule with a source has priority over a rule without one for the same group and port. |
| `rules[].outputs` | Required | The list of outputs. It can be empty. |
| `rules[].outputs[].group` | Required | The destination address of the copy. Forward mode does not use it. |
| `rules[].outputs[].port` | Required | The destination UDP port of the copy. It cannot be 0. Forward mode and ESP rules do not use it. |
| `rules[].outputs[].interface` | Required | The interface that sends the copy. |
| `rules[].outputs[].ttl` | `multicast_ttl` | The TTL of a Republish copy to a group. MCR refuses 193 to 208, which are for [the copies of PIM](./PROTOCOL_CAPABILITIES.md#the-ttl-of-a-copy). |
| `rules[].egress` | `"republish"` | The egress mode: `"republish"` or `"forward"`. See [Egress modes](#egress-modes). |
| `rules[].ttl_policy` | `"decrement"` | The TTL policy of Forward mode: `"decrement"`, `"preserve"` or `{ reset: N }`. |
| `pinning` | Empty | A map from an interface name to a list of CPU cores. The list cannot be empty. See [Workers](#workers). |
| `multicast_ttl` | `1` | The TTL of Republish copies to a group, except [the copies of PIM](./PROTOCOL_CAPABILITIES.md#the-ttl-of-a-copy). MCR refuses 193 to 208. The supervisor reads it only at startup. |
| `join_groups` | `true` | Join the input group of each rule on its input interface. See [Input groups](#input-groups). The supervisor reads it only at startup. |
| `pim`, `igmp`, `msdp`, `control_plane` | None | See [Protocol configuration](#protocol-configuration). |

Two rules in one file cannot have the same input interface, group, port, protocol and source. The conditions of [Add a rule](#add-a-rule) for group addresses and interface names apply.

### Input groups

The supervisor joins the input group of each rule from the configuration file or from `mcrctl`, and leaves it when no rule needs it. The kernel sends the IGMP reports. Switches with IGMP snooping and multicast routers then send the group to this host.

- If all rules for a group have a `source`, MCR joins for those sources only. For more than 10 sources, it joins for all sources.
- MCR does not join for a rule with input group `0.0.0.0`, for a rule on a loopback interface, or for a rule that PIM made.
- `ip maddr show dev eth0` shows the joined groups.

With a join, the kernel also processes each packet of the group itself, which uses more CPU time. It can also give the packets to a different program: see [TROUBLESHOOTING.md](./TROUBLESHOOTING.md#a-different-program-receives-the-packets-of-a-rule). If the network sends the groups without a request, set `join_groups: false` to prevent both.

### Protocol configuration

The protocol sections are optional. [Protocol Capabilities](./PROTOCOL_CAPABILITIES.md) describes what the protocols do.

```json5
{
  pim: {
    enabled: true,
    router_id: "10.0.0.1",
    interfaces: [
      { name: "eth0", dr_priority: 100 },
      { name: "eth1" }
    ],
    static_rp: [{ group: "239.0.0.0/8", rp: "10.0.0.1" }],
    rp_address: "10.0.0.1"
  },
  igmp: {
    querier_interfaces: ["eth0", "eth1"],
    query_interval: 125,
    robustness: 2
  },
  msdp: {
    enabled: true,
    local_address: "10.0.0.1",
    peers: [{ address: "10.0.1.1", description: "site-b", mesh_group: "core" }]
  },
  control_plane: { rpf_provider: "static", event_buffer_size: 256 }
}
```

| Field | Default | Description |
| :---- | :------ | :---------- |
| `pim.enabled` | `false` | Start PIM-SM. |
| `pim.router_id` | The highest IPv4 address of the PIM interfaces | The router ID. It must be a unicast address. |
| `pim.interfaces[].name` | Required | An interface that runs PIM. |
| `pim.interfaces[].dr_priority` | `1` | The DR priority. The highest value wins. |
| `pim.interfaces[].hello_period` | `30` | The time in seconds between Hello messages. |
| `pim.static_rp[].group` | Required | A group or a group prefix, for example `239.0.0.0/8`. A group without a prefix length is /32. The longest prefix that contains a group gives its RP. |
| `pim.static_rp[].rp` | Required | The RP address for that group. |
| `pim.rp_address` | None | The RP address of this router, if it is an RP. |
| `igmp.querier_interfaces` | Empty | The interfaces where MCR is an IGMP querier. |
| `igmp.query_interval` | `125` | The time in seconds between General Queries. |
| `igmp.robustness` | `2` | The robustness variable. |
| `igmp.query_response_interval` | `10` | The maximum response time in seconds. It must be less than `query_interval`. |
| `msdp.enabled` | `false` | Start MSDP. |
| `msdp.local_address` | None | The source address of the MSDP connections. |
| `msdp.peers[].address` | Required | The address of a peer. |
| `msdp.peers[].description` | None | A description of the peer. |
| `msdp.peers[].mesh_group` | None | The mesh group of the peer. The maximum length is 64 characters. |
| `msdp.peers[].default_peer` | `false` | Make this peer a default peer. |
| `msdp.keepalive_interval` | `60` | The time in seconds between keepalive messages. |
| `msdp.hold_time` | `75` | The hold time in seconds. It must be more than `keepalive_interval`. |
| `control_plane.rpf_provider` | `"disabled"` | The RPF provider: `"disabled"` or `"static"`. MCR has no external RPF provider. A configuration with any other value, for example a socket path, does not load. |
| `control_plane.external_neighbors_enabled` | `true` | Accepted, but it has no effect. The supervisor always accepts external neighbors. |
| `control_plane.event_buffer_size` | `256` | The number of events that the supervisor keeps for subscribers. The range is 1 to 65536. |

## Egress modes

A rule has one egress mode. The mode applies to all outputs of the rule.

| | Republish (default) | Forward |
| :-- | :-- | :-- |
| What the worker sends | The payload of the packet in a new IP packet | The IP packet as received, in a new Ethernet frame |
| Egress socket | A UDP socket, or a raw IP socket for ESP | An `AF_PACKET` socket on the output interface |
| Source address | An address of the output interface | The source address of the packet |
| Destination | The `group` and `port` of the output | The destination address and port of the packet |
| TTL | The `ttl` of the output, or `multicast_ttl`. [The copies of PIM](./PROTOCOL_CAPABILITIES.md#the-ttl-of-a-copy) have a different TTL. | The TTL of the packet, changed by `ttl_policy` |
| Output interfaces | All interfaces that have an IPv4 address | Ethernet interfaces |

### Republish

The kernel makes the IP header and finds the next hop. Thus Republish works on tunnel interfaces and with unicast destinations. The copy keeps the TOS byte of the packet.

The `ttl` and `multicast_ttl` values apply only to a copy that goes to a group. A packet that arrives with a TTL from 193 to 208 is [a copy of PIM](./PROTOCOL_CAPABILITIES.md#the-ttl-of-a-copy), also for a static rule on a host without PIM. If the output interface has no IPv4 address, the worker drops the copy and counts it in `send_errors`.

### Forward

Use Forward when the receivers must see the source address of the sender. An example is a chain of relays where the next relay has rules with a source filter.

The worker makes the Ethernet header. The source MAC address is the address of the output interface. The destination MAC address comes from one of these:

- The `dst_mac` field of the output, if the output has one.
- The RFC 1112 mapping of the destination address, if that address is a group (`01:00:5e:xx:xx:xx`).

A Forward copy to a unicast address needs `dst_mac`. Without it, the worker logs a warning, drops the copy and counts it in `send_errors`. Only the `AddRule` command on the control socket can set `dst_mac`. See [Rule fields on the control socket](#rule-fields-on-the-control-socket).

These conditions apply to Forward:

- The copy does not go through the IP stack of the host. Routing, netfilter rules and IPsec policies do not apply to it.
- The kernel does not fragment the copy. A packet that is larger than the MTU of the output interface is not sent and is counted in `send_errors`.
- The `ttl` field of an output has no effect. Use `ttl_policy`.
- The supervisor refuses a Forward rule whose output has `source_ip`.

### TTL policy

The TTL policy applies only to Forward mode.

| Policy | `mcrctl` | Configuration file | Behavior |
| :----- | :------- | :----------------- | :------- |
| Decrement (default) | `decrement` | `"decrement"` | The worker decreases the TTL by 1. It drops a packet with a TTL of 0 or 1, or of 193 to 200 ([a copy of PIM](./PROTOCOL_CAPABILITIES.md#the-ttl-of-a-copy)), and counts it in `ttl_expired_dropped`. This policy stops loops of Forward rules. |
| Preserve | `preserve` | `"preserve"` | The worker does not change the TTL. |
| Reset | `reset:<N>` | `{ reset: N }` | The worker sets the TTL to N. MCR refuses 193 to 208. |

## Control socket

The control socket is a Unix stream socket. A client connects, sends one JSON command and reads one JSON response. `mcrctl` is such a client. The supervisor closes the connection if the client does not send its complete command within 10 seconds, or does not read the response within 10 seconds. The `SupervisorCommand` and `Response` types in `src/lib.rs` define the commands and the responses.

### Rule fields on the control socket

The `AddRule` command has fields that `mcrctl add` and the configuration file do not have:

| Field | Description |
| :---- | :---------- |
| `input_protocol` | The IP protocol number: 17 (UDP, default) or 50 (ESP). |
| `outputs[].ttl` | The TTL of a Republish copy to a group. The configuration file also has this field. |
| `outputs[].source_ip` | The source address of a Republish copy. Use it when the output interface has no IPv4 address. |
| `outputs[].dst_mac` | The destination MAC address of a Forward copy, as a list of 6 numbers. |

```json
{"AddRule": {
  "input_interface": "eth0", "input_group": "10.0.1.5", "input_port": 0, "input_protocol": 50,
  "outputs": [{"group": "10.0.1.5", "port": 0, "interface": "eth1", "dst_mac": [2, 0, 0, 0, 2, 2]}],
  "egress": "forward"
}}
```

### Encapsulation and decapsulation rules

Two commands exist only on the control socket: `AddEncapRule` and `AddDecapRule`. `mcrctl` has no command for them, and the configuration file has no syntax for them. They need control protocol version 2 or later (`mcrctl version`).

`AddEncapRule` matches ESP packets by input interface, group and optional source. For each output, the worker sends the IP packet in a unicast UDP datagram, behind an 8-byte header that contains the `vni` of the rule. An output has `dst`, `port`, `interface` and an optional `source_ip`. If the datagram is larger than the MTU of the output interface, the worker drops the copy and counts it in `encap_mtu_dropped`. `encap_packets` counts the matched packets.

`AddDecapRule` has `input_interface`, `port` and a list of output interfaces. The supervisor opens a UDP listener on the port, bound to the input interface, and sends it to the workers of that interface. A port below 1024 needs `CAP_NET_BIND_SERVICE` in the supervisor. If the port does not bind, the supervisor logs `decap listener bind failed` and tries again at the next rule change. The worker removes the 8-byte header from each datagram on the listener. It then relays the inner packet with its own rules. If no rule matches, it sends the inner packet on the output interfaces of the decapsulation rule, as in Forward mode. `decap_packets` counts the datagrams, and `decap_bad_shim` counts the datagrams with a header that is not valid.

`mcrctl list` shows these rules, and `mcrctl remove` removes them. While one of them exists, `mcrctl config save` fails.

## `mcrgen`

`mcrgen` sends UDP packets to a group for tests.

```bash
mcrgen --interface <address> --group <address> --port <port> [OPTIONS]
```

| Option | Default | Description |
| :----- | :------ | :---------- |
| `--interface` | Required | The local IPv4 address to send from. It is an address, not an interface name. |
| `--group` | Required | The destination group. |
| `--port` | Required | The destination UDP port. |
| `--rate` | `1000` | The packets for each second. `burst` mode ignores it. |
| `--size` | `1024` | The UDP payload size in bytes. |
| `--count` | `0` | The number of packets to send. 0 means no limit. |
| `--payload` | None | A text for the payload. `mcrgen` pads it or cuts it to `--size`. |
| `--mode` | `async` | The rate limit mode: `async`, `spin` or `burst`. |
| `--batch` | `1` | The number of packets in one `sendmmsg` call. 1 means no batches. |
| `-q`, `--quiet` | Off | Do not print progress. |

`async` uses timers and little CPU. It is good for rates below 100000 packets for each second. `spin` and `burst` use all of one CPU. `burst` has no rate limit.
