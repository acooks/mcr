# Developer Documentation

This directory holds the documents for developers of MCR. The documents for operators are in [user_docs/](../user_docs/).

## Start Here

- [DEVELOPER_GUIDE.md](./DEVELOPER_GUIDE.md): set up the tools, build, and avoid rebuilds.
- [CONTRIBUTING.md](./CONTRIBUTING.md): the rules for a change.
- [TESTING.md](./TESTING.md): the test types, how to run them, what CI runs, and each `just` recipe.

## Design

- [ARCHITECTURE.md](./ARCHITECTURE.md): how the code works.
- [WORKERS_AND_CPUS.md](./WORKERS_AND_CPUS.md): workers, fanout groups, CPUs, and RSS and RPS setup.
- [PERFORMANCE.md](./PERFORMANCE.md): the packet rate and delay of one worker, and how to get the best rate.
- [PERFORMANCE_HISTORY.md](./PERFORMANCE_HISTORY.md): the measurements that chose the data plane design.
- [decisions/](./decisions/): decision records.
- [UNSAFE_CODE_POLICY.md](./UNSAFE_CODE_POLICY.md): rules for `unsafe` code, and where it is.
- [design/LOGGING_DESIGN.md](../design/LOGGING_DESIGN.md): the logging system.

## Open Work

- [ROADMAP.md](./ROADMAP.md): open work and known defects.
