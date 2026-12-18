# Justfile Quick Reference

Run `just --list` to see each recipe. The file `justfile` is the source of each recipe.

A recipe that needs root calls `sudo`. Do not run `just` with `sudo`.

## Main recipes

| Recipe | Action | Root |
| ------ | ------ | ---- |
| `just` or `just dev` | Runs `fmt`, `clippy`, `build-release` and `test-unit`. | No |
| `just check` | Runs `fmt`, `clippy`, `lint-docs`, `build-release` and `test-unit`. | No |
| `just test-root` | Runs `test-integration`, then `test-topologies`. | Yes |
| `just test` | Runs `coverage`: all tests, with a coverage report. | Yes |

## Code quality

| Recipe | Action |
| ------ | ------ |
| `just fmt` | Checks the format with `cargo fmt --all -- --check`. It does not change files. |
| `just clippy` | Runs Clippy on all targets with the features `integration_test` and `testing`, and `-D warnings`. |
| `just lint-docs` | Lints the Markdown files with `rumdl check --config .markdownlint.json`. |
| `just fix-docs` | Corrects the Markdown format with `rumdl fmt`. |

## Build

| Recipe | Action |
| ------ | ------ |
| `just build` | Debug build of all targets with the feature `integration_test`. |
| `just build-release` | Runs `scripts/build_all.sh`: `cargo build --release --bins`. |

## Tests

Each recipe in this table, but not `test-unit`, runs `build-release` first.
The recipes that need root set `MCR_STATS_INTERVAL_MS=100`.

| Recipe | Action | Root |
| ------ | ------ | ---- |
| `just test-unit` | Runs `cargo test --lib --bins --features integration_test`. | No |
| `just test-integration` | Builds the `integration` test binary and runs it with `--test-threads=1 --nocapture`. | Yes |
| `just test-topologies` | Runs each script in `tests/topologies/`, but not `common.sh`. Stops at the first failure. | Yes |
| `just test-topology NAME` | Runs `tests/topologies/NAME.sh`. | Yes |
| `just test-topology-pim` | Runs `pim_neighbor.sh` and `pim_join.sh`. | Yes |
| `just test-topology-msdp` | Runs `msdp_peer.sh` and `msdp_sa.sh`. | Yes |
| `just test-topology-protocol` | Runs `pim_neighbor.sh`, `msdp_peer.sh`, `pim_join.sh`, `msdp_sa.sh` and `protocol_e2e.sh`. | Yes |
| `just test-root` | Runs `test-integration`, then `test-topologies`. | Yes |
| `just test-performance` | Runs `tests/topologies/baseline_test.sh`, the baseline throughput test. | Yes |

Example: `just test-topology baseline_test` runs `tests/topologies/baseline_test.sh`.

## Coverage

Both recipes need `cargo-llvm-cov`. The report is `target/coverage/html/index.html`.

| Recipe | Action | Root |
| ------ | ------ | ---- |
| `just coverage` | Builds instrumented release binaries. Runs the unit tests, the integration tests and the topology tests. Writes the report. | Yes |
| `just coverage-quick` | Runs the library unit tests with `cargo llvm-cov --lib` and writes the report. | No |

## Security and maintenance

| Recipe | Action |
| ------ | ------ |
| `just audit` | Runs `cargo audit`. Installs `cargo-audit` if it is absent. |
| `just outdated` | Runs `cargo outdated`. This needs `cargo-outdated`. |
| `just unsafe-check` | Runs `scripts/check_unsafe.sh`. See the [Unsafe Code Policy](policies/UNSAFE_CODE_POLICY.md). |
| `just unsafe-report` | Runs `cargo geiger` and writes `target/geiger-report.txt`. Installs `cargo-geiger` if it is absent. |
| `just clean` | Runs `cargo clean`. |

## Setup

| Recipe | Action | Root |
| ------ | ------ | ---- |
| `just setup-hooks` | Copies `scripts/pre-commit` to `.git/hooks/pre-commit`. | No |
| `just setup-kernel` | Runs `scripts/setup_kernel_tuning.sh`, which raises the socket buffer limits. | Yes |

## Capabilities

These recipes let `mcrd` run without root.

| Recipe | Action | Root |
| ------ | ------ | ---- |
| `just set-caps` | Runs `build-release`, then sets `cap_net_raw,cap_setuid,cap_setgid=eip` on `target/release/mcrd`. | Yes |
| `just clear-caps` | Removes the capabilities from `target/release/mcrd`. | Yes |
| `just build-with-caps` | Runs `build-release`, then `set-caps`. | Yes |
| `just run-caps ARGS` | Runs `target/release/mcrd supervisor ARGS`. | No |
| `just test-caps` | Runs `tests/capabilities_test.sh`. Run `set-caps` first. | No |

## More information

- [CONTRIBUTING.md](CONTRIBUTING.md): the rules for a change.
- [testing/PRACTICAL_TESTING_GUIDE.md](testing/PRACTICAL_TESTING_GUIDE.md): the test types and what CI runs.
