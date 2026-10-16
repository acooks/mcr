# MCR Troubleshooting Guide

This guide helps diagnose and resolve common issues with MCR (Multicast Relay).

## Table of Contents

- [Permission Errors](#permission-errors)
- [Dropped Packets](#dropped-packets)
- [Performance Tuning](#performance-tuning)
- [Connection Issues](#connection-issues)
- [Common Error Messages](#common-error-messages)

---

## Permission Errors

### "Permission denied" when starting mcrd

**Symptom:**

```text
Error: Permission denied (os error 13)
```

or

```text
Error: Operation not permitted (os error 1)
```

**Cause:** MCR requires `CAP_NET_RAW` capability to create AF_PACKET sockets for raw packet capture.

**Solutions:**

#### Option 1: Run with sudo (testing only)

```bash
sudo mcrd supervisor
```

#### Option 2: Set file capabilities (recommended for development)

```bash
# Grant capabilities to the binary (one-time setup)
sudo setcap 'cap_net_raw,cap_setuid,cap_setgid=eip' /path/to/mcrd

# Verify capabilities were set
getcap /path/to/mcrd
# Expected output: /path/to/mcrd cap_net_raw,cap_setgid,cap_setuid=eip
```

#### Option 3: Use systemd with ambient capabilities (recommended for production)

The provided systemd service file (`packaging/systemd/mcrd.service`) configures ambient capabilities automatically:

```bash
sudo cp packaging/systemd/mcrd.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl start mcrd
```

### "Cannot create control socket"

**Symptom:**

```text
Error: Failed to bind to /run/mcr/control.sock
```

**Cause:** The runtime directory doesn't exist or has incorrect permissions.

**Solution:**

```bash
# Create the runtime directory
sudo mkdir -p /run/mcr
sudo chown mcr:mcr /run/mcr
sudo chmod 750 /run/mcr
```

Or use the tmpfiles.d configuration:

```bash
sudo cp packaging/systemd/mcrd.tmpfiles /usr/lib/tmpfiles.d/mcrd.conf
sudo systemd-tmpfiles --create
```

### mcrctl "Connection refused"

**Symptom:**

```text
Error: Connection refused (os error 111)
```

**Cause:** The supervisor is not running, or the control socket path is incorrect.

**Solution:**

1. Check if mcrd is running: `pgrep -a mcrd`
2. Check the socket exists: `ls -la /run/mcr/control.sock`
3. Verify the socket path matches (default: `/run/mcr/control.sock`)

---

## Dropped Packets

Every drop is counted. The worker logs them in `[STATS:DROP]`:

```text
[STATS:DROP] if=eth0 t_ms=5000 fragments=0 capture=1200 oversize=0 egress_full=35
```

- **`capture`**: frames the kernel dropped because the capture socket's queue
  (1 MB requested, 2 MB as the kernel doubles it) was full: the worker could not keep up with the input. This is
  where overload shows. Fewer outputs per packet, or more workers on the
  interface (`--num-workers`), raise the rate it can take.
- **`egress_full`**: copies dropped because an output's socket send buffer
  was full, or, for a Forward output, because its qdisc dropped the frame:
  that output's interface (or its qdisc) is slower than the traffic sent to
  it. The packet's other copies still go. A persistent count
  on one output points at that link.
- **`oversize`**: frames longer than a receive buffer (2048 bytes), dropped
  rather than relayed short. Input links with an MTU above 1500 carry frames
  MCR cannot relay.
- **`fragments`**: IPv4 fragments that are not part of an ESP datagram an
  ESP rule matches.

---

## Performance Tuning

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `MCR_STATS_INTERVAL_MS` | 10000 | Stats reporting interval in milliseconds |

Buffer sizes are fixed: 64 receive buffers per worker, a 2 MB capture queue
and a 416 KB send buffer per output socket (on a 64-bit kernel; a 32-bit
kernel before Linux 6.18 can clamp it lower).

### System-Level Tuning

#### Increase kernel socket buffer limits

```bash
# Check current limits
sysctl net.core.rmem_max
sysctl net.core.wmem_max

# Increase limits (add to /etc/sysctl.conf for persistence)
sudo sysctl -w net.core.rmem_max=16777216
sudo sysctl -w net.core.wmem_max=16777216
```

#### CPU affinity (optional)

For consistent latency, pin MCR to specific CPU cores using taskset or the systemd `CPUAffinity=` directive.

---

## Connection Issues

### No packets being forwarded

**Symptom:** `matched=0` and `no_match` is increasing

**Diagnosis:**

```bash
# Check active rules
mcrctl list

# Check if traffic is arriving, and whether it matched a rule
mcrctl worker-stats
```

`packets_received` 0 means nothing arrived on the input interface. `rules_not_matched` rising means it arrived and matched no rule. `fragments_dropped` rising means the datagrams are larger than the input link's MTU; MCR does not relay fragments, and reassembles only ESP that an ESP rule matches.

**Common causes:**

1. **Wrong multicast group or port** - Verify the rule matches the source traffic
2. **Wrong input interface** - Traffic may arrive on a different interface
3. **Firewall blocking** - Check iptables/nftables rules
4. **IGMP snooping** - Switch may not be forwarding multicast to MCR's port

### Packets received but not sent

**Symptom:** `recv` and `matched` increasing, but `sent=0`

**Diagnosis:**

```bash
mcrctl stats
# Look for errors > 0 in egress stats
```

**Common causes:**

1. **Output interface down** - Check `ip link show <interface>`
2. **Routing issue** - Check `ip route` for the output destination
3. **ARP failure** - Check `ip neigh` for the next hop

### High send errors

**Symptom:** `errors > 0` in egress stats

**Common causes:**

1. **Network congestion** - Downstream switch or host is overwhelmed
2. **Interface down** - Output interface went down
3. **MTU mismatch** - Packet too large for output interface

---

## Common Error Messages

### "AF_PACKET socket creation failed"

**Cause:** Missing `CAP_NET_RAW` capability or interface doesn't exist.

**Solution:** See [Permission Errors](#permission-errors) section.

### "Interface not found: eth0"

**Cause:** The specified interface doesn't exist on the system.

**Solution:**

```bash
# List available interfaces
ip link show

# Use the correct interface name (e.g., enp0s3, ens192)
mcrctl add --input-interface enp0s3 ...
```

### "Address already in use"

**Cause:** Another instance of mcrd is already running, or the control socket wasn't cleaned up.

**Solution:**

```bash
# Check for running instances
pgrep -a mcrd

# If stale socket exists, remove it
sudo rm /run/mcr/control.sock
```

### "Rule already exists"

**Cause:** Attempting to add a rule that duplicates an existing rule's input tuple (interface + group + port).

**Solution:**

```bash
# List existing rules
mcrctl list

# Remove the existing rule first, or modify outputs
mcrctl remove --rule-id <existing-id>
```

### "Worker process exited unexpectedly"

**Cause:** A data plane worker crashed. The supervisor will automatically restart it.

**Diagnosis:**

```bash
# Check system logs for crash details
journalctl -u mcrd -n 100

# Check for kernel messages (OOM, segfault)
dmesg | tail -50
```

**Common causes:**

1. **Out of memory** - Increase system RAM, or run fewer workers (each holds a 2 MB capture queue)
2. **io_uring issue** - Ensure kernel version is 5.10+ LTS
3. **Bug** - Report with reproduction steps

---

## Getting Help

If you can't resolve an issue:

1. **Check logs:** `journalctl -u mcrd -f` or stderr output
2. **Enable debug logging:** `mcrctl log-level set --global debug`
3. **Gather diagnostics:**

   ```bash
   mcrctl list
   mcrctl list-workers
   mcrctl stats
   uname -r  # kernel version
   ```

4. **Report issues:** Open an issue at the project repository with diagnostics
