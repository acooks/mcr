# ADR 004: `config save` Writes the Running Configuration, or Nothing

- **Status:** Accepted
- **Date:** 2026-12-26
- **Subject:** What `mcrctl config save` writes, and what it does with a setting that a file cannot hold

## Context

The multi-interface design of 2025-12-04 has two configurations, as many routers do.
The running configuration is in memory, and the startup configuration is a file.
"`mcrctl save` writes running config back to startup config."

The code wrote only the rules.
A save to the startup file removed the `pinning`, `multicast_ttl`, `pim`, `igmp`, `msdp` and `control_plane` sections.
It also saved rules that the file format does not support, and reported success:

| Rule | After a restart from the saved file |
| --- | --- |
| Decapsulation rule, or ESP rule with output port 0 | `mcrd` did not start: `invalid port 0` |
| Output with `source_ip` or `dst_mac` | The setting was gone |

`mcrctl config show` showed the PIM, IGMP and MSDP settings of the startup file, not the changes after it.

## Decision

1. The supervisor keeps the running configuration. It starts as the startup file, and each successful command changes it. `config show` and `config save` use it.
2. If a file cannot hold a part of the running configuration, `config save` fails, names the part and does not change the file.
3. A save checks the new content as the start of `mcrd` does. It writes a new file and renames it, and keeps the previous file as `.bak`.

## Reasons

- **Commands, not protocol state:** An interface that is absent has no PIM or IGMP state ([ADR 003](./003_absent_interfaces.md)). If the save used the state, it would remove the interface from the file.
- **An error, not a warning:** The loss becomes visible at the next restart, which can be months later. The operator who saves can act on an error at once.
- **Rename:** If the power fails during a save, the file is complete: the old one or the new one.

## Consequences

- A temporary change becomes permanent when an operator saves.
- An operator who uses a rule that a file cannot hold cannot use `config save`. More fields in the file format would correct this.
- The new file has no comments. The `.bak` file has them until the next save that changes the file.
- The supervisor must be able to create files in the directory of the file.
- A new command that changes the configuration must also change `RunningConfig::apply` (`src/supervisor/running_config.rs`).

**Not covered:** `mcrctl igmp enable-querier` uses the default IGMP timers, not the timers of the `igmp` section. Thus an interface that this command enabled can have different timers after a save and a restart.
