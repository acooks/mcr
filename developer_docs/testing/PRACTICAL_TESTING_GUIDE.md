# A Practical Guide to Testing MCR

This guide tells you which tests MCR has, how to run them, and which tests CI runs.

## 1. Rule: build as a user, test as root

Build as your own user. Run only the tests as root.
The `just` recipes do this: a recipe builds first, then calls `sudo` for the test.
A build with `sudo` leaves files in `target/` that your user cannot change.

## 2. Test types

| Type | Location | Recipe | Root |
| ---- | -------- | ------ | ---- |
| Unit tests | `#[cfg(test)]` modules in `src/` | `just test-unit` | No |
| Integration tests | `tests/integration.rs`, `tests/integration/` | `just test-integration` | Yes |
| Topology tests | `tests/topologies/*.sh` | `just test-topologies` | Yes |
| Baseline throughput test | `tests/topologies/baseline_test.sh` | `just test-performance` | Yes |
| Relay cost measurement | `tests/performance/relay_cost/` | none | Yes |

`just test-root` runs the integration tests, then the topology tests.
`just test` runs the unit, integration and topology tests and writes a coverage report.
[JUSTFILE_QUICK_REFERENCE.md](../JUSTFILE_QUICK_REFERENCE.md) lists each recipe.

## 3. Unit tests

```bash
just test-unit
```

The recipe runs `cargo test --lib --bins --features integration_test`. It does not need root.

Some unit tests in `src/` need `CAP_NET_RAW`, `CAP_NET_ADMIN` or root. They have the `#[ignore]` attribute.
No recipe and no CI workflow runs the ignored tests.
To run them, build the test binary as your user, then run it as root with `--ignored`.

```bash
cargo test --lib --features integration_test --no-run
sudo target/debug/deps/multicast_relay-<hash> --ignored
```

`cargo test --no-run` prints the path of the test binary.

## 4. Integration tests

```bash
just test-integration
```

Cargo builds one test binary, `integration`, from `tests/integration.rs` and the modules in `tests/integration/`.
The tests start the release binaries in `target/release/`, so the recipe runs `just build-release` first.

Each test calls the `require_root!()` macro from `tests/integration/common/mod.rs`.
Without root, the macro panics and the test fails. The tests do not skip.

Many tests move into a new network namespace and make veth interfaces there.
The recipe runs the binary with `--test-threads=1`, so one test runs at a time.

The recipe sets `MCR_STATS_INTERVAL_MS=100`. A worker then logs its statistics each 100 ms.
The default interval is 10000 ms.

To run some of the tests, build as your user and give a filter to the test binary.

```bash
just build-release
cargo test --test integration --no-run --release
sudo -E target/release/deps/integration-<hash> --test-threads=1 --nocapture test_basic
```

[tests/integration/README.md](../../tests/integration/README.md) lists the test modules and the helper types.

## 5. Topology tests

```bash
just test-topologies               # all scripts
just test-topology chain_3hop      # one script, name without .sh
```

A topology test is a shell script in `tests/topologies/`.
Each script uses the functions in `tests/topologies/common.sh`.
A script makes its own network namespaces, starts one or more `mcrd` instances, sends packets with `mcrgen`, and examines the results.

The scripts need root and the release binaries. Some scripts also need `socat`.

`just test-topology-pim`, `just test-topology-msdp` and `just test-topology-protocol` run the PIM-SM and MSDP scripts.

[tests/topologies/README.md](../../tests/topologies/README.md) describes the scripts.

## 6. Performance tests

```bash
just test-performance
```

The recipe runs `tests/topologies/baseline_test.sh` with `sudo`.
The script sends 100000 packets at 100000 packets each second through two `mcrd` instances.
It fails if the relayed fraction is below a threshold.

| Option | Function |
| ------ | -------- |
| `--rate RATE` | Packets each second. |
| `--packets COUNT` | Number of packets. |
| `--profiling` | Records a `perf` profile in `/tmp/mcr.perf.data`. |

The harness in `tests/performance/relay_cost/` measures the CPU cost of one relayed packet.
No recipe runs it. See its [README](../../tests/performance/relay_cost/README.md).

Run `just setup-kernel` before a performance test. It raises the kernel socket buffer limits.

## 7. Coverage

| Recipe | Tests | Root |
| ------ | ----- | ---- |
| `just test` or `just coverage` | Unit, integration and topology tests | Yes |
| `just coverage-quick` | Library unit tests | No |

Both recipes need `cargo-llvm-cov`. The report is `target/coverage/html/index.html`.

## 8. Tests that no recipe runs

| Test | Command |
| ---- | ------- |
| Ignored unit tests | See section 3. |
| Property tests in `tests/proptests/packet_parser.rs` | `cargo test --test proptests` |
| `tests/data_plane_e2e.sh` | `sudo -E bash tests/data_plane_e2e.sh` (CI runs it; it needs `socat`) |
| Relay cost measurement | See section 6. |

## 9. CI workflows

The workflows are in `.github/workflows/`.

| Workflow | Trigger | Tests |
| -------- | ------- | ----- |
| `rust.yml`, job `test` | Push to `main`, pull request to `main` | `just test` |
| `rust.yml`, job `lint` | Push to `main`, pull request to `main` | Format check, Markdown lint, Clippy, `cargo audit`, `cargo outdated` |
| `performance.yml`, job `quick-perf` | Push to `main` | `tests/data_plane_e2e.sh` |
| `performance.yml`, job `full-perf` | Push to `main` | `tests/topologies/chain_3hop.sh` |
| `nightly.yml`, job `topology-tests` | 02:00 UTC each day | Nine topology scripts (see below) |
| `nightly.yml`, job `integration-stress` | 02:00 UTC each day | The `integration` test binary |
| `nightly.yml`, job `sustained-performance` | 02:00 UTC each day | `baseline_test.sh --rate 50000 --packets 3000000` |

You can also start each workflow manually.

The job `topology-tests` runs `baseline_test.sh --rate 50000 --packets 50000` and these scripts:
`chain_3hop.sh`, `tree_fanout.sh`, `high_fanout_50.sh`, `tree_converge.sh`, `multi_worker.sh`, `fault_tolerance.sh`, `edge_cases.sh`, `dynamic_rules.sh`.

## 10. Debug a failed test

- Integration tests: each `mcrd` instance writes its log to `/tmp/test_mcr_<pid>_<n>.log`. Run the test binary with `--nocapture` to see the test output.
- Topology tests: run the script directly, for example `sudo -E tests/topologies/chain_3hop.sh`. An `mcrd` instance that `start_mcr` starts writes its log to `/tmp/<name>.log`, for example `/tmp/mcr1.log`.
