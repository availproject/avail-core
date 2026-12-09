# FRI security/performance matrix

Run from the repository root:

```sh
cargo bench -p avail-fri --features bench --bench security_matrix
```

The default matrix uses a 2 MiB blob, `log_inv_rate=1,2,3`,
`num_test_queries=128,193,256,309`, and `arity=2,4` (24 configurations).
Each configuration has one untimed warmup followed by five measured iterations.
Every iteration generates and verifies an evaluation bundle and a sampling proof;
verification failures stop the run. Production parameters are not changed.

Outputs (overwritten on each run):

- `target/fri-security-matrix/report.md`: comparison table with median timings.
- `target/fri-security-matrix/samples.csv`: all measured samples and size fields,
  suitable for plotting and calculating variability or percentiles.

Customize with environment variables:

| Variable | Default | Meaning |
|---|---|---|
| `FRI_SIZES_BYTES` | `2097152` | Comma-separated input sizes in bytes |
| `FRI_LOG_INV_RATES` | `1,2,3` | Log inverse rates; code rate is `2^-r` |
| `FRI_QUERIES` | `128,193,256,309` | Query counts |
| `FRI_ARITIES` | `2,4` | Values passed to Binius `ConstantArityStrategy` |
| `FRI_SAMPLES` | `5` | Measured iterations per configuration, positive |
| `FRI_WARMUPS` | `1` | Excluded warmup iterations per configuration |
| `FRI_OUTPUT_DIR` | `target/fri-security-matrix` | Output directory |

Quick validation of the matrix, not a performance result:

```sh
FRI_SIZES_BYTES=4096 FRI_LOG_INV_RATES=1,2,3 \
FRI_QUERIES=128,193 FRI_ARITIES=2,4 FRI_SAMPLES=2 FRI_WARMUPS=1 \
FRI_OUTPUT_DIR=target/fri-security-smoke \
cargo bench -p avail-fri --features bench --bench security_matrix
```

Representative larger run, with fixed worker count and parallel feature:

```sh
RAYON_NUM_THREADS=8 \
FRI_SIZES_BYTES=2097152,8388608,33554432 \
FRI_SAMPLES=10 FRI_OUTPUT_DIR=target/fri-security-parallel \
cargo bench -p avail-fri --features bench,parallel --bench security_matrix
```

Keep compiler flags, feature set, CPU, worker count and machine load constant
when comparing results. Warmups do not remove thermal drift or configuration
order bias; repeat whole runs for decisions based on small timing differences.
The default matrix runs sequentially in a fixed order. Large matrices can take
substantial time and memory. The benchmark rejects log inverse rates above 8
to limit accidental codeword expansion; input sizes remain user-controlled.

## What is measured

All durations use wall-clock `Instant` in release/bench builds. Data generation
(seed 42) and evaluation-point generation (seed 9) are outside the timers.
The same blob and point are reused across configurations. Output records the
OS, architecture, available CPUs, parallel feature, requested Rayon threads,
compiler version and git revision. Record working-tree changes and build flags
alongside a published run. Relative output paths are resolved from the workspace root.

- `encode_ms`: bytes to the padded MLE, including allocation.
- `context_ms`: FRI/NTT context initialization; PCS construction is outside it.
- `commit_ms`: commit with an initialized context, including codeword generation.
- `claim_ms`: compute the evaluation claim.
- `prove_bundle_ms`: evaluation proof plus one extra query and bundle construction.
  Includes cloning the owned MLE, as in the existing FRI benchmark; excludes
  commitment, context initialization and SCALE encoding.
- `verify_bundle_ms`: verify the in-memory bundle, including internal parsing and
  allocations; excludes outer SCALE decoding and context initialization.
- `sampling_prove_ms`: generate one Merkle inclusion proof at the middle leaf.
- `sampling_verify_ms`: verify that proof with already extracted cells and context.

The component times can be added to compare a cold generation path
(encode + context + commit + claim + prove) or a path reusing a context.
These sums exclude data/point generation, output serialization and teardown.
The APIs return owned results; their final drop costs are outside timers.

Size columns distinguish:

- Original blob and padded MLE bytes, MLE dimension and expanded variable count.
- Actual codeword element count and its canonical B128 payload (`elements * 16`).
  This is not peak RAM: Merkle trees, layers, NTT tables, clones and allocator
  overhead consume additional memory. No peak-memory claim is made.
- Commitment digest, raw evaluation transcript, SCALE-encoded extra query,
  and the complete SCALE-encoded bundle (`encoded_size()`, including length prefixes).
- Terminal codeword and raw layer hashes (components already inside the bundle).
- Sampling cell payload and raw inclusion-proof transcript, reported separately;
  the inclusion-proof size excludes cells, index and application/network framing.
- Actual log batch size, number of folding rounds and semicolon-separated fold
  schedule selected by Binius.

## Interpreting security

`query_phase_bits = -q * log2((1 + 2^-r) / 2)` mirrors the pinned Binius
`calculate_n_test_queries` estimator in `crates/iop/src/fri/common.rs`.
The CSV also calls that upstream helper for the query counts needed for 80 and
128 **query-phase** bits. Current rate 1/2 and 128 queries give about 53.1 bits
under this bound; rate 1/2 and 193 queries give about 80.1 bits.

This bound excludes folding errors, PCS reductions, Fiat–Shamir losses and hash
assumptions. It is not an end-to-end security estimate or evidence of an attack.
Arity is varied to measure its performance and size effects; the query-phase
formula alone cannot establish its security effect. `log_num_shares` is held at
the current V0 value and recorded; it controls NTT work splitting, not security.

Useful comparisons are the production baseline `(r=1,q=128,arity=2)`, increasing
only queries, increasing only redundancy, and configurations reaching the same
query-phase target through different rate/query combinations. Review folding
and full-protocol bounds before adopting any resulting configuration. Changing
production parameters also requires addressing parameter versioning and callers.
