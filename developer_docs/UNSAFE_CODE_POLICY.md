# Unsafe Code Policy

This document gives the rules for `unsafe` code in MCR and describes the checks.

## Policy

### Principles

1. Use as little unsafe code as possible. Use it only when it is necessary.
2. Give a reason for each use. The reason must be one of the permitted reasons below.
3. Document safety. Each `unsafe fn` has a `# Safety` section that gives the invariants.
4. Keep unsafe code apart. Put it in small modules that have tests.
5. Record the quantity. The quantity of unsafe code must stay in the limits below.

### Permitted reasons

| Reason | Examples |
| ------ | -------- |
| FFI | Calls to libc and to kernel interfaces. |
| Performance | Zero-copy operations, io_uring, batch socket calls. |
| Security | Privilege separation, capability drop, raw socket operations. |
| Low-level operations | File descriptor transfer, raw memory operations. |

### Limits

The script `scripts/check_unsafe.sh` holds the limits.
The block limit is the current block count. Thus a new unsafe block makes the check fail.

| Limit | Value |
| ----- | ----- |
| Maximum unsafe blocks in `src/` | 151 |
| Maximum fraction of lines in `src/` that contain `unsafe` | 0.5% |

## Checks

### `just unsafe-check`

The recipe runs `scripts/check_unsafe.sh`.

```bash
just unsafe-check
```

The script counts lines in the `.rs` files below `src/`. The count includes test modules and comments.

- Unsafe blocks: the lines that contain `unsafe {`.
- Unsafe lines: the lines that contain `unsafe`.
- Unsafe percentage: the unsafe lines divided by all lines.

The script fails if the unsafe blocks or the unsafe percentage are more than the limit.

The script also gives these warnings. A warning does not cause a failure.

- A block count that is less than the limit. Then lower the limit to the count.
- A use of `transmute`.
- More than five lines with a raw pointer type (`*const`, `*mut`).

The `lint` job in `.github/workflows/rust.yml` runs the script on each push and pull request.

### Clippy

`just clippy` runs Clippy with `-D warnings`.
The default Clippy lint `missing_safety_doc` rejects a public `unsafe fn` without a `# Safety` section.
The lint `undocumented_unsafe_blocks`, which `Cargo.toml` turns on, rejects an unsafe block without a `// SAFETY:` comment directly before it.
The comment says why the block is safe, not what it does. If you cannot say why, change the code.

### `just unsafe-report`

The recipe runs `cargo geiger --all-features`, which reports the unsafe code in MCR and in each dependency.
It writes the report to `target/geiger-report.txt`.

```bash
just unsafe-report
```

## Inventory

The table gives the unsafe blocks in `src/`, counted as the script counts them.

| File | Blocks | Purpose |
| ---- | ------ | ------- |
| `worker/unified_loop.rs` | 31 | io_uring submission, socket system calls (`recvmmsg`, `getsockname`, `getsockopt`, `setsockopt`, `write`), file descriptor ownership. The test module holds 13 of the blocks. |
| `worker/unified_loop/egress.rs` | 13 | `send`, and `sendmsg` with its IP_TOS control message. The test module holds 8 of the blocks. |
| `worker/unified_loop/forward.rs` | 9 | The Forward AF_PACKET socket: `socket`, `bind`, `setsockopt`, file descriptor ownership. `ioctl(SIOCGIFHWADDR)`. |
| `worker/unified_loop/stats.rs` | 5 | io_uring submission, `getsockopt(PACKET_STATISTICS)`. The test module holds 3 of the blocks. |
| `worker/unified_loop/encap.rs` | 4 | `ioctl(SIOCGIFMTU)`. |
| `worker/rx_ring.rs` | 14 | The capture receive ring: `setsockopt`, `mmap` and `munmap`, reads and writes of the slot headers the kernel shares, `unsafe impl Send`. The test module holds 5 of the blocks. |
| `supervisor/socket_helpers.rs` | 22 | Socket creation, `setsockopt` and `getsockopt` (including `PACKET_FANOUT`), file descriptor ownership. One of the lines is a documentation comment. |
| `supervisor/protocol_state.rs` | 10 | `ioctl` for interface flags, `sendto`, `recvfrom`, `AsyncFd::register`. The test module holds 1 of the blocks (`unshare`). |
| `logging/ringbuffer.rs` | 6 | Access to ring buffer slots through `UnsafeCell`. The file also has one `unsafe impl Sync`. |
| `supervisor/netlink_monitor.rs` | 7 | Netlink socket: `socket`, `bind`, `recv`, `close`, `AsyncFd::register`. |
| `worker/mod.rs` | 9 | `prctl(PR_SET_KEEPCAPS)` for the privilege drop, file descriptor ownership. The test module holds 4 of the blocks (`fork`, `prctl`, `_exit`). |
| `traffic_generator.rs` | 4 | `sendmmsg` and its message headers. |
| `worker/tap_filter.rs` | 3 | `setsockopt(SO_ATTACH_FILTER)`. The test module holds 2 of the blocks. |
| `logging/entry.rs` | 2 | A slice from a raw pointer, `gettid`. |
| `logging/timestamp.rs` | 2 | `localtime_r`. |
| `main.rs` | 1 | `mallopt`. |
| `supervisor/mod.rs` | 1 | `if_nameindex`. |
| `supervisor/worker_manager.rs` | 7 | `Command::pre_exec`. The test module holds 6 of the blocks (`unshare`, `sched_setaffinity`, `send`, `recv`). |

| Measure | Value |
| ------- | ----- |
| Unsafe blocks | 151 |
| Unsafe lines | 158 |
| All lines in `src/` | 46079 |
| Unsafe percentage | 0.34% |

The block count is equal to the limit.
There is no `unsafe fn` in `src/`.

To count again, run these commands:

```bash
grep -rc "unsafe {" src/ --include="*.rs" | grep -v ":0$"
grep -r "unsafe {" src/ --include="*.rs" | wc -l
```

The dependencies `io-uring`, `tokio`, `socket2` and `libc` contain unsafe code.
Run `just unsafe-report` for the quantities.

## When you add unsafe code

1. Give the reason. Write why safe code cannot do the task.
2. Add a `# Safety` section to each `unsafe fn`.
3. Make the unsafe block as small as possible.
4. Add tests for the code path.
5. Run `just unsafe-check`. It fails because the count is more than the limit. Raise `MAX_UNSAFE_BLOCKS` in `scripts/check_unsafe.sh` and the limit in this document to the new count. Update the inventory. Do these in the same commit, and give the reason in the commit message.

### Safety documentation template

````rust
/// Brief description of what this does
///
/// # Safety
///
/// This function is unsafe because [explain invariant that must be upheld].
/// Caller must ensure that:
/// - [specific requirement 1]
/// - [specific requirement 2]
///
/// # Examples
///
/// ```rust,no_run
/// // Safe usage example
/// ```
pub unsafe fn dangerous_operation() {
    // ...
}
````

## Review checklist

Use this list when you review a change that has unsafe code.

- [ ] The unsafe code is necessary. Safe code cannot do the task.
- [ ] A `# Safety` section gives the invariants of an `unsafe fn`, and a `// SAFETY:` comment says why each unsafe block is safe.
- [ ] The unsafe block is as small as possible.
- [ ] The code obeys each invariant.
- [ ] Tests run the unsafe code path.
- [ ] `just unsafe-check` passes.

## Related recipes

- `just unsafe-report`: unsafe code in the dependency tree (`cargo-geiger`).
- `just audit`: known vulnerabilities in the dependencies (`cargo-deny`).

## References

- [Rust Unsafe Code Guidelines](https://rust-lang.github.io/unsafe-code-guidelines/)
- [Rustonomicon](https://doc.rust-lang.org/nomicon/)
- [cargo-geiger](https://github.com/geiger-rs/cargo-geiger)
