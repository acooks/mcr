# CI Noise Experiment

**Purpose:** find out which pass limits a performance test on GitHub's machines can have. It is an experiment. It has no pass mark and cannot block a merge.

It compares one `mcrd` binary with a copy of itself. Each difference that it finds is noise, thus a false alarm. It answers these questions:

- **Minimum rate:** how low does a run go that is only disturbed, and how much does the best of three runs help?
- **Comparison with `main`:** how small a slowdown can a comparison find, and how many runs does it need?
- **Work per packet:** is the number of system calls for each copy the same in each run and on each machine?

The workflow `.github/workflows/ci-noise.yml` runs it on four machines and puts the report in the summary of the run. Start it by hand. It also runs on a pull request that changes the experiment.

To run it on your own machine:

```bash
cargo build --release --bins
mkdir -p target/A target/B
cp target/release/mcrd target/release/mcrgen target/A/
cp target/release/mcrd target/B/
sudo python3 tests/performance/ci_noise/measure.py target/A target/B 10 target/local.csv
python3 tests/performance/ci_noise/report.py target/local.csv
```

`measure.py` describes the method and what it does not check. For exact figures, use [relay_cost](../relay_cost/README.md) on reserved CPUs.
