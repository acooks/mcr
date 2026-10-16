# Quick Performance Test

## Run a Performance Test

```bash
# Setup kernel tuning (once per boot)
sudo ./scripts/setup_kernel_tuning.sh

# Run the veth pipeline test
sudo ./tests/data_plane_pipeline_veth.sh
```

## Expected Results

**Healthy system:**

- Egress throughput: 400k+ pps
- Buffer exhaustion: 0%
- No errors

## Interpreting Output

Look for these lines in the output:

```text
[STATS:Ingress FINAL] total: recv=X matched=X egr_sent=X ... oversize=X
[STATS:Egress FINAL] total: sent=X submitted=X ch_recv=X errors=X bytes=X
```

Key metrics:

- `recv` - packets received
- `matched` - packets matching rules
- `sent` - packets successfully forwarded
- `oversize` - should be 0 (frames longer than 2048 bytes)
- `errors` - should be 0

## Troubleshooting

### Binary not found

```bash
cargo build --release
```

### Permission denied

```bash
sudo ./tests/data_plane_pipeline_veth.sh
```

### Cannot set SO_SNDBUF

```bash
sudo ./scripts/setup_kernel_tuning.sh
```

### Low performance

Check `[STATS:DROP]`: `capture` counts input the worker could not keep up
with, `egress_full` copies an output was too slow to take.
