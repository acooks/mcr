# Contributing to Multicast Relay

This document gives the rules for a change to MCR.
[DEVELOPER_GUIDE.md](DEVELOPER_GUIDE.md) tells you how to set up the tools and run the tests.

## Principles

1. Keep the packet path simple. Code that handles a packet does not block and avoids memory allocation. On a transient error, it drops the packet and counts the drop (D26).
2. Keep the supervisor and the worker apart. The supervisor does the privileged operations, starts and stops workers, and serves the control socket. A worker only relays packets.
3. Keep the configuration in the supervisor (D18). A worker uses the rules that the supervisor sends. A worker does not change its rules because of the packets it reads.
4. Count each drop (D27). A packet that is not relayed adds to a named counter, and the statistics show that counter.
5. Do not panic in a worker. Handle each input and each error. A release build stops the process on a panic (`panic = "abort"` in `Cargo.toml`).
6. Write comments that give the reason. The code shows what it does. A comment gives the cause, the trade-off, or the kernel behaviour.

## Code structure

The source modules follow the process model.

| Path | Content |
| ---- | ------- |
| `src/main.rs` | The `mcrd` binary. It reads the arguments and starts the supervisor or a worker. |
| `src/supervisor/` | The supervisor: worker management, control socket commands, privileged sockets, interface events, protocol state. |
| `src/worker/` | The worker. `unified_loop.rs` holds the packet path. Its submodules in `unified_loop/` hold egress, Forward mode, encap and decap, and the statistics. |
| `src/protocols/` | IGMP, PIM-SM and MSDP. |
| `src/logging/` | The logging system. |
| `src/lib.rs` | Types that the processes share, for example `ForwardingRule`, `SupervisorCommand`, `RelayCommand` and `Response`. |
| `src/config.rs`, `src/validation.rs` | The configuration file types and the validation checks. |
| `src/control_client.rs` | The `mcrctl` binary. |
| `src/traffic_generator.rs` | The `mcrgen` binary. |

## Code style

### Format

Format the code with `rustfmt` before each commit.

```bash
cargo fmt
```

`just fmt` checks the format and does not change files.

### Lint

Clippy must report no warnings. The recipe uses `-D warnings`, so a warning is an error.

```bash
just clippy
```

### Names

Use the names from the [Rust API Guidelines](https://rust-lang.github.io/api-guidelines/naming.html).

| Item | Style |
| ---- | ----- |
| Modules, crates, variables | `snake_case` |
| Types (structs, enums, traits) | `PascalCase` |
| Constants | `UPPER_SNAKE_CASE` |

### Errors

Use `anyhow::Result<T>` and the `?` operator where many types of error can occur, for example in `main.rs` or at I/O boundaries.
Define an error enum for the specific errors of one component.

### Unsafe code

Obey the [Unsafe Code Policy](UNSAFE_CODE_POLICY.md).

### Dependencies

Add a dependency only when it is necessary. Examine its performance, its security record and its maintenance status first.
`just audit` rejects a dependency with a known vulnerability, with a licence that `deny.toml` does not list, or from a source other than crates.io.

## Environment

The project pins the Rust toolchain in `rust-toolchain.toml` and the dependency versions in `Cargo.lock`.
It does not prescribe other parts of your environment.
Report a problem that comes from a difference in environment. The fix is a code change or a documented requirement.

## Checks before a commit

1. Run `just dev` after each change. It checks the format, runs Clippy, builds, and runs the unit tests. It does not need root.
2. Run `just test` before a commit. It runs the unit, integration and topology tests and writes a coverage report to `target/coverage/html/index.html`. The recipe calls `sudo`.
3. If you changed a Markdown file, run `just lint-docs`.

[TESTING.md](TESTING.md#10-just-recipes) lists each recipe.

## Enforcement

GitHub Actions runs two jobs on each pull request to `main` (`.github/workflows/rust.yml`).
A pull request must pass both jobs before the merge.

| Job | Checks |
| --- | ------ |
| `test` | `just test` |
| `lint` | `just lint` and `just audit` |

The `justfile` defines each check. The `lint` job, the pre-commit hook and the nightly run call the same recipes.

The lint tools are always the newest version. Thus a new rule can fail a pull request that did not cause it. Correct what the rule finds.
Each night, `nightly.yml` runs the same checks with the newest stable Rust. If only that run fails, correct what it finds and raise the version in `rust-toolchain.toml`.

Install the pre-commit hook with `just setup-hooks`.
Before each commit, the hook checks the format, runs Clippy, and runs the library unit tests.
If a Markdown file is staged, the hook also runs `just lint-docs`.
