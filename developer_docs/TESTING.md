# Testing

This document tells you which tests MCR has, how to run them, and which tests CI runs.
The file `justfile` is the source of each recipe. Run `just --list` to see the recipes.

## 1. Rules

- Build as your own user. Run only the tests as root. A build with `sudo` leaves files in `target/` that your user cannot change.
- Do not run `just` with `sudo`. A recipe that needs root builds first, then calls `sudo` for the test.
- The recipes that run `mcrd` set `MCR_STATS_INTERVAL_MS=100`. A worker then logs its statistics each 100 ms. The default is 10000 ms.

## 2. Test types

| Type | Location | Command | Root | CI |
| ---- | -------- | ------- | ---- | -- |
| Unit tests | `#[cfg(test)]` modules in `src/` | `just test-unit` | No | Yes |
| Ignored unit tests | `#[ignore]` tests in `src/` | [Section 3](#3-unit-tests) | Yes, or a namespace | Yes |
| Property tests | `tests/proptests/packet_parser.rs` | `cargo test --test proptests` | No | Yes |
| Integration tests | `tests/integration.rs`, `tests/integration/` | `just test-integration` | Yes | Yes |
| Topology tests | `tests/topologies/*.sh` | `just test-topologies` | Yes | Yes |
| Baseline throughput test | `tests/topologies/baseline_test.sh` | `just test-performance` | Yes | Yes |
| Relay cost harness | `tests/performance/relay_cost/` | [Its README](../tests/performance/relay_cost/README.md) | Yes | No |

## 3. Unit tests

```bash
just test-unit
```

The recipe runs `cargo test --lib --bins`. It does not need root.

Some unit tests need a network namespace, root, `CAP_NET_RAW` or `CAP_NET_ADMIN`. They have the `#[ignore]` attribute.
No recipe runs them. Build the test binary as your user, and ask Cargo for its path.

```bash
TEST_BINARY=$(cargo test --lib --no-run --message-format=json 2>/dev/null \
    | jq -r 'select(.target.kind[0] == "lib" and .executable != null) | .executable')
```

Most ignored tests need only a network namespace. Run them in a new user and network namespace. They do not need root.

```bash
unshare -Urn sh -c 'ip link set lo up && exec "$0" --ignored' "$TEST_BINARY"
```

Two tests need root in the initial user namespace, and fail in this command:
`a_privileged_recv_buffer_is_sized_past_rmem_max` (`SO_RCVBUFFORCE`) and `an_idle_wait_is_not_counted_as_blocked_on_io` (it writes the `kernel.task_delayacct` sysctl).
To run all the ignored tests, run them as root in a new network namespace. The CI `test` job does this.

```bash
sudo unshare --net sh -c 'ip link set lo up && exec "$0" --ignored --test-threads=1' "$TEST_BINARY"
```

The test `worker_drops_privileges_as_the_unit_user` changes to UID 65534. That UID must exist in the namespace, so map the subordinate UIDs too:

```bash
unshare --map-auto --map-root-user "$TEST_BINARY" --ignored worker_drops_privileges_as_the_unit_user
```

## 4. Property tests

```bash
cargo test --test proptests
```

The `proptest` crate makes many random inputs for the packet parser, the MSDP SA parser and ESP reassembly. More property tests, for the IGMP and PIM parsers, are in the unit tests. `PROPTEST_CASES` sets the number of inputs. The nightly job `parser-properties` uses 100000. The CI `test` job runs the tests of this section with 256 inputs. No recipe runs them.

## 5. Integration tests

```bash
just test-integration
```

The recipe runs `just build-release`, builds the `integration` test binary, and runs it with `sudo -E`, `--test-threads=1` and `--nocapture`.
The tests start the binaries in `target/release/`. Many tests make a network namespace and veth interfaces.
Each test calls the `require_root!()` macro. Without root, the test writes a `SKIPPED <test>` line to stderr and passes without running.

To run some tests, give a filter to the test binary.

```bash
just build-release
cargo test --test integration --no-run --release
sudo -E target/release/deps/integration-<hash> --test-threads=1 --nocapture test_basic
```

[tests/integration/README.md](../tests/integration/README.md) lists the test modules and the helper types.

## 6. Topology tests

```bash
just test-topologies               # all scripts
just test-topology chain_3hop      # one script, name without .sh
```

A topology test is a shell script in `tests/topologies/`. It uses the functions in `tests/topologies/common.sh`.
A script makes network namespaces, starts one or more `mcrd` instances, sends packets with `mcrgen`, and examines the results.
The scripts need root and the release binaries. Some scripts also need `socat`.
`just test-topologies` stops at the first failure.

[tests/topologies/README.md](../tests/topologies/README.md) describes each script.

## 7. Performance tests

Run `just setup-kernel` first. It raises the kernel socket buffer limits until the next boot.

`just test-performance` runs `tests/topologies/baseline_test.sh`.
The script sends 100000 packets at 100000 packets each second through two `mcrd` instances.
It fails if the relayed fraction is below a threshold. To change the load, run the script directly.

| Option | Function |
| ------ | -------- |
| `--rate RATE` | Packets each second. |
| `--packets COUNT` | Number of packets. |
| `--profiling` | Records a `perf` profile in `/tmp/mcr.perf.data`. |

The relay cost harness measures the CPU cost and the delay of one relayed packet.
It also compares two commits. See [tests/performance/relay_cost/README.md](../tests/performance/relay_cost/README.md).

## 8. Coverage

| Recipe | Tests | Root |
| ------ | ----- | ---- |
| `just test` or `just coverage` | Unit, integration and topology tests | Yes |
| `just coverage-quick` | Library unit tests | No |

Both recipes need `cargo-llvm-cov`. The report is `target/coverage/html/index.html`.
`just coverage` builds instrumented binaries in `target/release/`.
[DEVELOPER_GUIDE.md](DEVELOPER_GUIDE.md#6-when-cargo-compiles-again) tells you why the next release build compiles all crates again.

## 9. CI

The workflows are in `.github/workflows/`. You can also start each workflow manually.

| Workflow and job | Trigger | Runs |
| ---------------- | ------- | ---- |
| `rust.yml`, `test` | Push and pull request to `main` | The ignored unit tests as root in a new network namespace, then `just test`, then uploads the coverage to Codecov |
| `rust.yml`, `lint` | Push and pull request to `main` | `just lint`, `just audit` |
| `performance.yml`, `quick-perf` | Push to `main` | `tests/data_plane_e2e.sh` |
| `performance.yml`, `full-perf` | After `quick-perf` | `setup_kernel_tuning.sh`, then `tests/topologies/chain_3hop.sh` |
| `nightly.yml`, `newest-tools` | 02:00 UTC each day | `just lint` and `just audit` with the newest stable Rust |
| `nightly.yml`, `parser-properties` | 02:00 UTC each day | The property tests with 100000 inputs each |
| `nightly.yml`, `topology-tests` | 02:00 UTC each day | Nine scripts, one job each (see below) |
| `nightly.yml`, `baseline-analysis` | After `topology-tests` | Collects the metrics. Fails if a topology test failed. |
| `nightly.yml`, `integration-stress` | 02:00 UTC each day | The `integration` test binary |
| `nightly.yml`, `sustained-performance` | 02:00 UTC each day | `baseline_test.sh --rate 50000 --packets 3000000` |
| `package.yml`, `rpm` | Pull request that changes the packaging, and 02:30 UTC each day | `packaging/rpm/build.sh` in Fedora, then `packaging/rpm/test_install.sh` in a container with systemd |

The `topology-tests` job runs `baseline_test.sh --rate 50000 --packets 50000` and these scripts:
`chain_3hop`, `tree_fanout`, `high_fanout_50`, `tree_converge`, `multi_worker`, `fault_tolerance`, `edge_cases`, `dynamic_rules`.

## 10. `just` recipes

| Recipe | Action | Root |
| ------ | ------ | ---- |
| `just` or `just dev` | `fmt`, `clippy`, `build-release`, `test-unit`. | No |
| `just lint` | `fmt`, `clippy`, `lint-docs`, `unsafe-check`, `lint-workflows`, `lint-scripts`. | No |
| `just check` | `lint`, `build-release`, `test-unit`. | No |
| `just fmt` | `cargo fmt --all -- --check`. It does not change files. | No |
| `just clippy` | Clippy on all targets with `-D warnings`, without and with the feature `testing`. | No |
| `just lint-docs` / `just fix-docs` | `rumdl check` / `rumdl fmt` with `.markdownlint.json`. | No |
| `just lint-scripts` | `shellcheck` on the shell scripts. | No |
| `just lint-workflows` | `actionlint` on the GitHub workflows. | No |
| `just build` | Debug build of all targets. | No |
| `just build-release` | `scripts/build_all.sh`: `cargo build --release --bins`. | No |
| `just test-unit` | Unit tests. See section 3. | No |
| `just test-integration` | Integration tests. See section 5. | Yes |
| `just test-topologies` | Each script in `tests/topologies/`, but not `common.sh`. | Yes |
| `just test-topology NAME` | `tests/topologies/NAME.sh`. | Yes |
| `just test-topology-pim` | `pim_neighbor.sh`, `pim_join.sh`, `pim_transit.sh`. | Yes |
| `just test-topology-msdp` | `msdp_peer.sh`, `msdp_sa.sh`. | Yes |
| `just test-topology-protocol` | `pim_neighbor.sh`, `msdp_peer.sh`, `pim_join.sh`, `pim_transit.sh`, `msdp_sa.sh`, `protocol_e2e.sh`. | Yes |
| `just test-root` | `test-integration`, then `test-topologies`. | Yes |
| `just test-performance` | `tests/topologies/baseline_test.sh`. | Yes |
| `just test` or `just coverage` | All tests with a coverage report. See section 8. | Yes |
| `just coverage-quick` | `cargo llvm-cov --lib` with a report. | No |
| `just audit` | `cargo deny check`: advisories, licences and sources of the dependencies. The rules are in `deny.toml`. | No |
| `just outdated` | `cargo outdated`. | No |
| `just unsafe-check` | `scripts/check_unsafe.sh`. See the [Unsafe Code Policy](UNSAFE_CODE_POLICY.md). | No |
| `just unsafe-report` | `cargo geiger`, output in `target/geiger-report.txt`. | No |
| `just clean` | `cargo clean`. | No |
| `just setup-hooks` | Copies `scripts/pre-commit` to `.git/hooks/pre-commit`. | No |
| `just setup-kernel` | `scripts/setup_kernel_tuning.sh`. | Yes |
| `just set-caps` / `just clear-caps` | Sets or removes `cap_net_raw,cap_setuid,cap_setgid=eip` on `target/release/mcrd`. | Yes |
| `just build-with-caps` | `build-release`, then `set-caps`. | Yes |
| `just run-caps ARGS` | `target/release/mcrd supervisor ARGS`, without `sudo`. | No |
| `just test-caps` | `tests/capabilities_test.sh`: starts the supervisor without root and checks that each worker runs as `nobody` with `CAP_NET_RAW` only. Run `set-caps` first. | No |

Each recipe from `test-integration` to `test-performance` and `set-caps` runs `build-release` first.

## 11. Debug a failed test

- Integration tests: each `mcrd` instance writes its log to `/tmp/test_mcr_<pid>_<n>.log`. Run the test binary with `--nocapture`.
- Topology tests: run the script directly, for example `sudo -E tests/topologies/chain_3hop.sh`. Each `mcrd` instance writes its log to `/tmp/<name>.log`, for example `/tmp/mcr1.log`.
- The recipes ask Cargo for the path of the integration test binary (`--message-format=json`, read with `jq`). Since Rust 1.100, test binaries are not in `target/release/deps`.
