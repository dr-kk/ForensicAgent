# ForensicAgent-DARC v0.1.0

## Release Status

Research reproducibility snapshot accompanying
the ForensicAgent-DARC IEEE TIFS working manuscript.

This release does not imply journal acceptance
or independent operational validation.

## Release Highlights

- Dependency-aware evidence aggregation
- Evidence canonicalization
- Scope-constrained verification
- Adaptive dependency-discount calibration
- Deterministic-LLM hybrid verification
- Selective risk and coverage analysis
- Replication stress testing
- Mathematical property analysis

## Experimental Assets

| Component | Count |
|---|---:|
| Original Python scripts | 40 |
| SHA-256 verified source copies | 40 |
| Synthetic calibration trials | 6000 |
| Synthetic test trials | 15000 |
| Structured forensic records | 385622 |
| Retained forensic artifacts | 1612 |
| V1 diagnostic claims | 100 |
| V2 diagnostic claims | 140 |
| V2 claim-record pairs | 847 |
| Full diagnostic LLM judgments | 2781 |
| Evaluated language models | 3 |
| Publication figures | 9 |
| Publication tables | 9 |

## Principal Results

Adaptive dependency discounting achieves 65.56%
accuracy on controlled synthetic test trials,
compared with 61.91% for raw weighted aggregation
and 64.44% for group balancing.

Across three language models, V2 mean accuracy
increases from 30.00% with raw voting to 60.71%
with scope-constrained admission and 81.90%
with deterministic scope matching and LLM stance.

Qwen2.5-7B achieves 94.29% hybrid diagnostic
accuracy.

## Limitations

- Graph-derived diagnostic references are not
  independent analyst-validated ground truth.
- V2 contains single-group evidence packets.
- Dependency discounting has no incremental
  effect within a single dependency group.
- Fully typed verification achieves exact
  agreement on the constructed V2 benchmark.
- Clean-environment reproduction remains pending.
- Independent forensic validation remains pending.

## Citation

See CITATION.cff.

## Data Availability

See DATA_AVAILABILITY.md.

## Reproducibility

See README.md and REPRODUCIBILITY.md.
