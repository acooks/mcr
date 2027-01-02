# Integration Tests

The integration tests start the release binaries and examine their behaviour, usually in a new network namespace.
Cargo builds one test binary, `integration`, from `tests/integration.rs` and the modules in this directory.

## Requirements

- Root. Each test calls `require_root!()`. Without root, the macro writes a `SKIPPED <test>` line to stderr and the test passes without running. The harness does not capture this line.
- The release binaries in `target/release/`. Build them as your own user.
- One test thread (`--test-threads=1`).

## Run the tests

Run all integration tests. The recipe builds as your user and calls `sudo` for the test binary.

```bash
just test-integration
```

Run some of the tests. Give a filter to the test binary.

```bash
just build-release
cargo test --test integration --no-run --release
sudo -E target/release/deps/integration-<hash> --test-threads=1 --nocapture test_basic
```

`cargo test --no-run` prints the path of the test binary.

## Test modules

The list agrees with the `mod` lines in `tests/integration.rs`.

| Module | Subject |
| ------ | ------- |
| `cli` | `mcrd supervisor` and `mcrd worker` start. |
| `log_level_control` | Log level commands through the control socket. |
| `worker_cpu` | Only a `pinning` entry in the configuration file pins a worker to a core. |
| `version_warning` | `mcrctl` warns about an `mcrd` of another version, and the command, its output and its exit status stay the same. |
| `subscribe` | An open event subscription does not block the control socket. |
| `partial_checksum` | A copy has a complete checksum when the sender uses checksum offload. |
| `malformed_ipv4` | A wrong IPv4 total length does not stop the worker. |
| `decap_paths` | Which wrapped datagrams a decap rule unwraps. A rule that gets a new port leaves the old one. |
| `sync_ack` | The supervisor reads each `SyncRules` reply, so the reply socket of the worker does not fill. |
| `on_the_wire` | What a neighbour of a running `mcrd` sees: a removed rule stops, a rule for one sender stays so after save and load, the marking and the TTL of a copy, each of 50 outputs gets each packet, MSDP keepalives, the expiry of a PIM neighbour, a host gets each sender of its group from the RP. |
| `tunnel` | Each packet of a feed crosses a real WireGuard tunnel between two instances, also when the packets are too large for the tunnel. Needs `wg`. |
| `group_join` | The input group of a rule is joined while a rule needs it, so that a switch with IGMP snooping sends its packets. `join_groups: false` stops this. A source filter, an interface that is made again, and a relay in two directions. |
| `rule_management` | Rule add and remove from the control socket to the workers. The removal of one rule does not disturb the traffic of another. The largest rule set works, and a larger one is refused. |
| `rule_replacement` | A rule replaces the rule with the same input, also with a different ID. The old ID is gone, and the new rule stays in use after worker restarts. A rule that gets a new input leaves the old one. |
| `rule_lookup` | (S,G) and (*,G) rules on one input: one rule applies to each packet. |
| `test_basic` | Relay on one veth pair: packet counts, drop counters, worker statistics, capture filter. |
| `test_scaling` | Relay of 1000, 10000 and 1000000 packets. |
| `test_topologies` | Chains of two and three instances, 1:3 fan-out, 3:1 convergence, Forward mode source address and TTL. |
| `multi_interface` | Workers for each input interface, rule names, removal of a rule by name. |
| `layerless_capture` | Capture on an interface without a link-layer header (`ARPHRD_NONE`, a TUN interface). |
| `cli_functional` | `mcrctl` commands with a supervisor that runs. |
| `supervisor_resilience` | Worker restart after a kill. The supervisor keeps running after SIGHUP. Recovery after an interface is deleted, made again, renamed or set down. An output that is deleted does not disturb the other outputs. |
| `supervisor_death` | The workers exit when the supervisor dies. SIGTERM ends a supervisor that is about to restart a worker. |
| `control_socket_responsiveness` | The control socket answers during worker restarts, and while a client or a worker does not. A silent client does not hold off a worker restart or the shutdown. |
| `protocol_interfaces` | PIM and the IGMP querier on an interface that appears late, gets its address late, is made again or gets another address. |
| `relay_loops` | A copy that comes back is not relayed without end: the TTL of the copies of an RP, of another router and of static rules, two interfaces of the RP in one network, and a second router between the networks of the RP. |
| `protocol_igmp` | IGMP reports, leaves and the querier. |
| `protocol_pim` | PIM-SM neighbors, static RP and configuration through the control socket. |
| `protocol_msdp` | MSDP peers, SA cache and configuration through the control socket. |
| `protocol_cli` | Protocols that `mcrctl` enables without a configuration file. |
| `topology` | Two or more instances: PIM Hello exchange, the IGMP querier election and the takeover when the querier stops, MSDP TCP session. |

## Helper code

The directory `common/` holds the code that the tests share.

| File | Content |
| ---- | ------- |
| `mod.rs` | `require_root!()`, `binary_path()`, `is_process_running()`. |
| `mcr.rs` | `McrInstance`: starts and stops one `mcrd` supervisor. |
| `network.rs` | `NetworkNamespace` and `VethPair`. |
| `stats.rs` | `Stats`: reads the final counters from a log file. |
| `traffic.rs` | `send_packets()`: sends packets with `mcrgen`. |
| `packet.rs` | Builds and injects raw frames. `Capture` collects the datagrams that arrive on an interface. |
| `control_client.rs` | `ControlClient`: sends commands to the control socket. |

### McrInstance

```rust
let mut mcr = McrInstance::builder().interface("veth0p").core(0).start()?;
mcr.add_rule("239.1.1.1:5001", vec!["239.2.2.2:5002:lo"])?;
let stats = mcr.shutdown_and_get_stats()?;
```

The builder has these options:

| Method | Function |
| ------ | -------- |
| `interface(name)` | Gives `--interface` to `mcrd`. `add_rule()` uses it as the input interface. |
| `config_content(text)` | Writes the text to a temporary file and gives it as `--config`. |
| `num_workers(n)` | Gives `--num-workers`. Without it, `mcrd` uses its default. |
| `core(id)` | Starts `mcrd` with `taskset -c id`. |
| `env(key, value)` | Sets an environment variable for `mcrd`. |

`start()` waits a maximum of 5 seconds for the control socket.
The instance writes the standard output and standard error of `mcrd` to `/tmp/test_mcr_<pid>_<n>.log`.
`log_path()` returns that path.
The test process removes its log files when it exits, if all its tests passed.
If a test failed, it keeps all of them.
When the instance goes out of scope, it kills `mcrd` and removes the control socket.

`shutdown_and_get_stats()` does these steps:

1. It sends `SIGTERM`.
2. It waits a maximum of 5 seconds for the exit, then kills the process.
3. It waits 500 ms.
4. It reads the counters from the log file.

### NetworkNamespace and VethPair

```rust
let _ns = NetworkNamespace::enter()?;
_ns.enable_loopback().await?;

let _veth = VethPair::create("veth0", "veth0p")
    .await?
    .set_addr("veth0", "10.0.0.1/24")
    .await?
    .set_addr("veth0p", "10.0.0.2/24")
    .await?
    .up()
    .await?;
```

`NetworkNamespace::enter()` calls `unshare(CLONE_NEWNET)`.
The kernel removes the namespace and its interfaces when no thread and no process uses it.

### Stats

```rust
let stats = Stats::from_log_file(mcr.log_path())?;
println!("matched: {}", stats.ingress.matched);
println!("sent: {}", stats.egress.sent);
```

`Stats` reads the last `[STATS:Ingress FINAL]` line and the last `[STATS:Egress FINAL]` line in the log file.
A worker writes these lines when it stops.
If a line is absent, the related counters are 0.

## Write a new test

1. Add the test function to a module, or add a module and its `mod` line in `tests/integration.rs`.
2. Call `require_root!()` first in the test function.
3. Use `#[tokio::test]` if the test calls `async` helper functions.
4. Do not add `#[ignore]`.

```rust
#[tokio::test]
async fn test_my_feature() -> Result<()> {
    require_root!();

    let _ns = NetworkNamespace::enter()?;
    _ns.enable_loopback().await?;
    let _veth = VethPair::create("veth0", "veth0p")
        .await?
        .set_addr("veth0", "10.0.0.1/24")
        .await?
        .set_addr("veth0p", "10.0.0.2/24")
        .await?
        .up()
        .await?;

    let mut mcr = McrInstance::builder().interface("veth0p").start()?;
    mcr.add_rule("239.1.1.1:5001", vec!["239.2.2.2:5002:lo"])?;

    crate::common::traffic::send_packets("10.0.0.1", "239.1.1.1", 5001, 1000)?;
    std::thread::sleep(std::time::Duration::from_secs(3));

    let stats = mcr.shutdown_and_get_stats()?;
    assert!(stats.ingress.matched >= 900);
    Ok(())
}
```

## Debug a failed test

1. Read the log file `/tmp/test_mcr_<pid>_<n>.log`. Run only the failed test to get only its log files.
2. Make sure that `target/release/` holds current binaries. Run `just build-release`.
3. Make sure that the test runs as root with `--test-threads=1`.
4. Add `--nocapture` to see the output of the test.
5. If the final counters are 0, look for the `FINAL` lines in the log file. A worker that did not stop cleanly does not write them.
