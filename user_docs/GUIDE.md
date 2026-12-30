# MCR User Guide

This guide shows how to build MCR, relay a first group, and deploy the supervisor.
The [Reference Manual](./REFERENCE.md) lists every option, command and configuration field.

## Requirements

- Linux kernel 5.6 or later. The workers use `io_uring`.
- The Rust toolchain, to build from source. `rustup` reads the version from `rust-toolchain.toml`.
- Root, or the capabilities in [Deployment](#deployment).

## First Run

These steps run MCR as root.
The supervisor is the parent `mcrd` process, and it starts the workers.

1. Build the binaries.

   ```bash
   cargo build --release
   ```

2. Start the supervisor.

   ```bash
   sudo ./target/release/mcrd supervisor
   ```

3. In a second terminal, add a rule.

   ```bash
   sudo ./target/release/mcrctl add \
       --input-interface eth0 \
       --input-group 239.1.1.1 \
       --input-port 5000 \
       --outputs 239.2.2.2:6000:eth1
   ```

   This rule relays group `239.1.1.1`, UDP port 5000, from `eth0` to group `239.2.2.2`, port 6000, on `eth1`.
   Each output has the form `group:port:interface`.

4. Make sure that the rule is active.

   ```bash
   sudo ./target/release/mcrctl list
   sudo ./target/release/mcrctl stats
   ```

   `list` shows the rules.
   `stats` shows the packet and byte counts of each flow that has relayed a packet.

### Control Socket

`mcrctl` connects to the control socket of the supervisor.
The default path is `/tmp/mcrd_control.sock` in `mcrd` and in `mcrctl`.
To use a different path, give `--control-socket-path` to `mcrd supervisor` and `--socket-path` to `mcrctl`.

The supervisor creates the control socket as its own user and does not change the socket's permissions.
With the usual umask of 022, only that user and root can connect.
Thus, if the supervisor runs as root, run `mcrctl` as root.

## Common Operations

The examples below assume that `mcrctl` and `mcrgen` are in your `PATH`.

### Relay to Many Outputs

Separate the outputs with commas.
The worker sends one copy of each packet to each output.

```bash
mcrctl add --input-interface eth0 --input-group 239.1.1.1 \
    --input-port 5000 --outputs 239.2.2.2:6000:eth1,239.3.3.3:7000:eth2
```

### Name a Rule

Give `--name` to `mcrctl add`.

```bash
mcrctl add --name video-feed --input-interface eth0 --input-group 239.1.1.1 \
    --input-port 5000 --outputs 239.2.2.2:6000:eth1
```

### Remove a Rule

Remove a rule by its ID or by its name.
`mcrctl list` shows the ID of each rule.

```bash
mcrctl remove --rule-id <id>
mcrctl remove --name video-feed
```

### Check Health

```bash
mcrctl ping            # Is the supervisor ready?
mcrctl list-workers    # The worker processes
mcrctl worker-stats    # Each worker's packet counters
```

The [Operational Guide](./OPERATIONAL_GUIDE.md) explains the statistics lines in the log.

### Change the Log Level

```bash
mcrctl log-level get
mcrctl log-level set --global debug
```

### Keep the Configuration in a File

The supervisor loads its configuration from a JSON5 file when you start it with `--config`.
`mcrctl config save --file <path>` writes the running configuration to a file.
The [Reference Manual](./REFERENCE.md) gives the file format.

### Send Test Packets

`mcrgen` sends UDP packets to a group.
`--interface` takes the IP address of the local interface, not its name.

```bash
mcrgen --interface 10.0.0.1 --group 239.1.1.1 --port 5000 --rate 10000 --size 1400
```

For a throughput check, see the [Quick Performance Test](./QUICK_TEST.md).

## Tunnels and VPNs

In Republish mode, a worker sends each copy on a UDP socket, and the kernel routes it.
Thus an output can be a Layer 3 VPN interface, for example WireGuard or OpenVPN.

To send a group into a tunnel, use the unicast address of the remote peer as the output address.
The kernel encrypts the packet and sends it through the tunnel interface.
This example relays a group from `eth0` to the peer `10.100.0.2` through the WireGuard interface `wg0`:

```bash
mcrctl add \
    --input-interface eth0 \
    --input-group 239.1.1.1 \
    --input-port 5000 \
    --outputs 10.100.0.2:6000:wg0
```

At the far end, a second MCR can relay the feed to a group again. Its input is its own tunnel address:

```bash
mcrctl add \
    --input-interface wg0 \
    --input-group 10.100.0.2 \
    --input-port 6000 \
    --outputs 239.1.1.1:5000:eth0
```

**Packet size:** Use packets that fit in the tunnel if you can.
WireGuard usually has an MTU of 1420, so the sender can put 1392 bytes of data in a UDP packet.
If a packet is too large, the kernel at the near end splits it, and the MCR at the far end puts the parts together.
Each such packet costs two packets in the tunnel, and it is lost if one of its parts is lost.

**Tunnel restart:** With WireGuard, set `PersistentKeepalive = 25` for the peer at the far end.
Without it, a restart of the tunnel at the far end can stop the feed for about 15 seconds, until the near end notices it.

## Deployment

There are three methods to run the supervisor.
The [Security Model](./SECURITY.md) explains the privileges.

### systemd Service

Use this method for production.
The service in `packaging/systemd/` runs the supervisor as the user `mcr` with ambient capabilities.
systemd starts the service at boot and restarts it after a failure.

The service runs this command:

```text
/usr/bin/mcrd supervisor --config /etc/mcr/rules.json5 --control-socket-path /run/mcr/mcrd.sock
```

The configuration file must exist, or the supervisor does not start.
The example file in step 1 contains no active rules.
An interface that a rule names can be absent at the start. The supervisor logs a warning, and the rule works when the interface appears.

On Fedora, you can build and install a package instead of steps 1 to 3. The build needs `rpm-build`, `cargo` and network access:

```bash
packaging/rpm/build.sh
sudo dnf install ./target/rpm/mcr-*.x86_64.rpm
```

1. Install the binaries and a configuration file.

   ```bash
   sudo install -m 755 target/release/mcrd target/release/mcrctl target/release/mcrgen /usr/bin/
   sudo install -D -m 644 examples/config.json5 /etc/mcr/rules.json5
   ```

2. Install the service files.

   ```bash
   sudo cp packaging/systemd/mcrd.service /etc/systemd/system/
   sudo cp packaging/systemd/mcrd.sysusers /usr/lib/sysusers.d/mcrd.conf
   sudo cp packaging/systemd/mcrd.tmpfiles /usr/lib/tmpfiles.d/mcrd.conf
   ```

3. Create the user `mcr` and the directories `/run/mcr` and `/var/lib/mcr`.

   ```bash
   sudo systemd-sysusers
   sudo systemd-tmpfiles --create
   ```

4. Enable and start the service.

   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now mcrd
   ```

5. Connect `mcrctl` to the control socket of the service.

   ```bash
   sudo mcrctl --socket-path /run/mcr/mcrd.sock list
   ```

To read the log, use `journalctl -u mcrd -f`.

The service has no reload action. After you change `/etc/mcr/rules.json5`, restart the service with `sudo systemctl restart mcrd`.
To load only changed rules without a restart, use `mcrctl config load`. See [REFERENCE.md](./REFERENCE.md#configuration-commands).

### File Capabilities

Use this method to run `mcrd` by hand as a user that is not root.
The supervisor needs three capabilities:

- `CAP_NET_RAW` lets the supervisor open `AF_PACKET` sockets and raw sockets.
- `CAP_SETUID` and `CAP_SETGID` let each worker change to the user `nobody`.

1. Set the capabilities on the binary. This step needs root.

   ```bash
   sudo setcap 'cap_net_raw,cap_setuid,cap_setgid=eip' /usr/local/bin/mcrd
   getcap /usr/local/bin/mcrd
   ```

2. Start the supervisor without `sudo`.

   ```bash
   mcrd supervisor --config /etc/mcr/rules.json5
   ```

Set the capabilities again after each update of the binary.
In the source tree, `just set-caps` sets them on `target/release/mcrd`.

Without `CAP_NET_ADMIN`, the kernel limits the capture socket's receive queue to `net.core.rmem_max`. MCR requests 1 MB.
This limit applies to the systemd service too.

### Root

Use this method only for tests, or in a container that you discard after use.

```bash
sudo mcrd supervisor --config /etc/mcr/rules.json5
```

The supervisor keeps all root privileges.
The workers change to the user `nobody`.

## Known Limits

MCR relays IPv4 only. IPv6 is not supported.

MCR does not detect a change of an interface's IP address for the source address of relayed copies.
After such a change, restart the supervisor or the affected worker.
PIM and the IGMP querier [follow the change](./PROTOCOL_CAPABILITIES.md#interfaces-that-change).

### Interface Changes

MCR recovers from these interface changes without a change to the rules:

- Admin-down. No action is necessary. Capture and relay start again when the interface is up.
- Delete and create again with the same name. The interface gets a new ifindex, and MCR restarts the affected worker on the new interface with its rules.

Examples of the second change are a USB modem that you connect again and a WireGuard interface that you create again.
The recovery applies to input interfaces and to the outputs of Forward, Republish and Encap rules.
A rule can name an interface by its primary name or by an altname.

The log shows when the interface went down and for how long. See [Link Failures](./OPERATIONAL_GUIDE.md#link-failures).

Some packets are lost during the recovery:

- **Output:** Copies to that output are lost until the interface is back, and for up to about 0.3 s more. The other outputs lose nothing.
- **Input:** The worker of the interface restarts, so all its outputs have a gap.

The kernel tells the supervisor when an absent input interface returns, and the worker starts at once.
Packets flow again in less than one second, however long the interface was absent.

## More Information

- [Reference Manual](./REFERENCE.md): every option, command and configuration field.
- [Operational Guide](./OPERATIONAL_GUIDE.md): how to read the statistics lines.
- [Troubleshooting Guide](./TROUBLESHOOTING.md): symptoms, causes and fixes.
- [Security Model](./SECURITY.md): privileges and capabilities.
- [Protocol Capabilities](./PROTOCOL_CAPABILITIES.md): IGMP, PIM-SM and MSDP.
- [Why Use MCR](./WHY_USE_MCR.md): the problem that MCR solves.
