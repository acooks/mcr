# Developer Guide

This guide tells you how to set up the tools, build MCR, and run the tests.
MCR builds and runs on Linux.

## 1. Set up the tools

### Build tools

Install a C compiler and the standard development libraries.

| Distribution | Command |
| ------------ | ------- |
| Fedora, RHEL, CentOS | `sudo dnf group install "Development Tools"` |
| openSUSE | `sudo zypper install -t pattern devel_basis` |
| Ubuntu, Debian | `sudo apt update && sudo apt install build-essential` |
| Gentoo | `sudo emerge --ask --oneshot dev-util/pkgconf dev-util/ccache` |
| Arch Linux | `sudo pacman -S base-devel` |

### Rust toolchain

Install Rust with `rustup`. Do not use the Rust package of your distribution.

The file `rust-toolchain.toml` pins the compiler version and adds `rustfmt` and `clippy`.
`rustup` reads this file and installs that version, so each developer uses the same compiler.

1. Install `rustup`. Select the default installation.

   ```bash
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   ```

2. Add Cargo to the `PATH` of the current shell.

   ```bash
   source "${HOME}/.cargo/env"
   ```

3. Open a new terminal and run `which cargo`. The result is a path that ends in `.cargo/bin/cargo`.

If the shell does not find `cargo`, add the `source` line to the startup file of your shell.

### Project tools

| Tool | Used by | Install |
| ---- | ------- | ------- |
| `just` | all recipes | `cargo install just` |
| `rumdl` | `just lint-docs`, `just check`, the pre-commit hook | `cargo install rumdl --locked`. CI uses the newest version: if CI and your computer disagree, run this again |
| `shellcheck` | `just lint-scripts`, `just lint-workflows`, `just check` | `pipx install shellcheck-py` |
| `actionlint` | `just lint-workflows`, `just check` | `pipx install actionlint-py` |
| `cargo-deny` | `just audit` | `cargo install cargo-deny --locked` |
| `cargo-llvm-cov` | `just test`, `just coverage`, `just coverage-quick` | `cargo install cargo-llvm-cov` and `rustup component add llvm-tools-preview` |
| `socat` | some topology tests | the package of your distribution |
| `wg` | the integration test `tunnel` | the package `wireguard-tools` |
| `bc` | `just unsafe-check` | the package of your distribution |

The tests that need root also need `sudo` and the `ip` command.

## 2. Build

Build as your own user. Do not build with `sudo`.

| Command | Result |
| ------- | ------ |
| `just build` | Debug build of all targets. |
| `just build-release` | Release build of `mcrd`, `mcrctl` and `mcrgen` in `target/release/`. |

## 3. Work on the code

Run `just` after each change.

```bash
just
```

`just` is the same as `just dev`.
It checks the format, runs Clippy, builds the release binaries, and runs the unit tests.
It does not need root.

## 4. Before a commit

1. Run the checks that do not need root. This adds the Markdown lint to `just dev`.

   ```bash
   just check
   ```

2. Run the tests that need root. The recipe calls `sudo`.

   ```bash
   just test-root
   ```

As an alternative to step 2, `just test` runs all tests and writes a coverage report.

Install the pre-commit hook with `just setup-hooks`.
[CONTRIBUTING.md](CONTRIBUTING.md) tells you what the hook and CI check.

## 5. Performance tests

Set the kernel socket buffer limits before a performance test.

```bash
just setup-kernel
```

The recipe runs `scripts/setup_kernel_tuning.sh` with `sudo`.
If `net.core.wmem_max` is less than 16 MB, the script sets these values:

| Setting | Value |
| ------- | ----- |
| `net.core.wmem_max`, `net.core.rmem_max` | 16777216 |
| `net.core.wmem_default`, `net.core.rmem_default` | 4194304 |

The values stay until the next boot.

Then run the baseline throughput test.

```bash
just test-performance
```

## 6. When Cargo compiles again

Cargo keeps one compiled copy of a crate for each set of build settings.
The test scripts do not start their own builds with different settings. Two recipes use settings that differ from `just build-release`:

| Recipe | Different setting | Effect |
| ------ | ----------------- | ------ |
| `just test-integration`, `just test-root` | `cargo test --release`. The release profile sets `panic = "abort"`, but a test needs `unwind`. Cargo compiles the library and all its dependencies again with `unwind`. | After each source change, the first integration test run does a second full release compile. Cargo keeps both copies, so the next runs do not compile again. |
| `just test`, `just coverage` | `cargo llvm-cov show-env` adds coverage instrumentation to `RUSTFLAGS`. The recipe builds into the same `target/release/`. | The next release recipe compiles all crates again. The next `just test` also compiles all crates again. |

What to do:

- For fast work, use `just dev`. It does not compile a second time.
- Run `just test-root` or `just test` when the change is ready, not after each edit.
- After `just test`, the binaries in `target/release/` have coverage instrumentation. Run `just build-release` before you run a test script directly or measure performance.

## 7. More information

- [TESTING.md](TESTING.md): the test types, how to run them, what CI runs, and each `just` recipe.
- [ARCHITECTURE.md](ARCHITECTURE.md): how the code works.
