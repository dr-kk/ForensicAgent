# ForensicAgent-DARC: Reproducibility Package

## Manuscript

ForensicAgent-DARC: Dependency-Aware and
Scope-Constrained Evidence Verification for
Reliable LLM-Assisted Digital Forensics.

Target journal: IEEE Transactions on Information
Forensics and Security (TIFS).

Status: Research working draft.

## Package Contents

- 40 original experimental Python scripts
- SHA-256 script integrity manifest
- Python environment snapshot
- External forensic tool versions
- Ollama model metadata
- Experimental methodology and publication assets

## Experimental Components

- E1-E5: Earlier verification and robustness experiments
- E6: Synthetic dependency calibration and evaluation
- E7: Development forensic evaluation
- E8: Forensic evidence graph construction
- E8-S V1: Graph-derived verification diagnostics
- E8-S V2: Multi-record scope diagnostics
- Hybrid deterministic-LLM verification
- Parameter sensitivity and replication stress testing
- Publication table and figure generation

## Integrity

All 40 selected Python scripts were copied without
modification and verified against their source files
using SHA-256.

## Environment

The requirements.txt file records the observed WSL
Python environment. It is an environment snapshot,
not a validated cross-platform installation lockfile.

Some scripts require Windows PowerShell, WSL,
Ollama, forensic utilities and local dataset paths.

Review script configuration before execution.
Some legacy scripts execute directly when imported.

## Experimental Configuration

- Synthetic calibration trials: 6000
- Synthetic test trials: 15000
- Decision threshold: 0.5
- V1 diagnostic claims: 100
- V2 diagnostic claims: 140
- V2 claim-record pairs: 847
- Full diagnostic LLM judgments: 2781
- Models: Qwen2.5-7B, Qwen2.5-3B, Llama3.1-8B
- LLM temperature: 0
- LLM seed: 42
- Context size: 8192
- Diagnostic inference: CPU

## Limitations

The graph-derived diagnostic benchmarks do not
constitute independent analyst-validated forensic
ground truth.

V2 uses single-group evidence packets and therefore
does not establish an incremental benefit from
dependency discounting.

The typed verifier is the appropriate reference
for exact structured predicates.

Independent forensic validation remains pending.

## Data Availability

Raw forensic disk images, confidential artifacts,
private analyst references and credentials are
not intended for inclusion in this public package.

Public forensic datasets must be acquired separately
from their original providers.

## Reproducibility Status

Source-code integrity: verified.
Full clean-environment reproduction: pending.
Independent forensic validation: pending.

No additional experiments were performed during
preparation of this package.
