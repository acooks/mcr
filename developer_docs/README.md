# Developer Documentation

This directory holds the documents for developers of MCR.

## Start here

- [DEVELOPER_GUIDE.md](./DEVELOPER_GUIDE.md): set up the tools, build, and run the tests.
- [CONTRIBUTING.md](./CONTRIBUTING.md): the rules for a change.
- [JUSTFILE_QUICK_REFERENCE.md](./JUSTFILE_QUICK_REFERENCE.md): each `just` recipe.

## Architecture

- [ARCHITECTURE.md](./ARCHITECTURE.md): how the code works.
- [PERFORMANCE.md](./PERFORMANCE.md): measured performance, method and raw data.
- [MULTI_INTERFACE_ARCHITECTURE.md](./MULTI_INTERFACE_ARCHITECTURE.md): interfaces, workers and scaling.
- [RSS_CONFIGURATION.md](./RSS_CONFIGURATION.md): RSS and RPS configuration for worker placement.
- [NAMESPACE_DEPLOYMENT.md](./NAMESPACE_DEPLOYMENT.md): MCR in Linux network namespaces.
- [decisions/001_buffer_management_strategy.md](./decisions/001_buffer_management_strategy.md): decision record for data plane buffer management.
- [design/](../design/): design specifications, and older research in `design/archive/`.

## Build and test

- [BUILD_CONSISTENCY.md](./BUILD_CONSISTENCY.md): why Cargo rebuilds between a build and a test run, and how to prevent it.
- [testing/README.md](./testing/README.md): index of the test documents.
- [testing/PRACTICAL_TESTING_GUIDE.md](./testing/PRACTICAL_TESTING_GUIDE.md): the test types, how to run them, and what CI runs.

## Policies

- [policies/README.md](./policies/README.md): index of the policies.
- [policies/UNSAFE_CODE_POLICY.md](./policies/UNSAFE_CODE_POLICY.md): rules for `unsafe` code.

## Comparisons

- [comparisons/README.md](./comparisons/README.md): index of the comparisons.
- [comparisons/MCR_vs_socat.md](./comparisons/MCR_vs_socat.md): MCR compared with `socat`.

## Plans

- [IMPROVEMENT_PLAN.md](./IMPROVEMENT_PLAN.md): the list of planned work.
- [PIM_SM_IMPLEMENTATION_PLAN.md](./PIM_SM_IMPLEMENTATION_PLAN.md): the plan for PIM-SM.
- [future_work/HEAD_END_REPLICATION.md](./future_work/HEAD_END_REPLICATION.md): plan for multicast-to-unicast relay.
- [future_work/INTERACTIVE_CLI_DESIGN.md](./future_work/INTERACTIVE_CLI_DESIGN.md): design for runtime log control and an interactive interface.
