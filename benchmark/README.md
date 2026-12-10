# WIMSE HTTP Signature Authorization Verification Benchmark

Version 1.0-first-cut, 2026-12-10. Author: Jiahui Miao.

This package turns the published WIMSE HTTP Signature vector set into a scored public benchmark without changing any vector bytes. The normative messages and constructions remain in `draft-miao-wimse-http-signature-test-vectors-01`; the v4 vector set is DOI 10.5281/zenodo.24203971. Failure labels use *Authorization Failure Modes*, First Edition, DOI 10.5281/zenodo.24706260.

## Contents

- `benchmark.json` — 29 decision vectors (6 positive controls, 23 negative or behavior cases), 3 unscored observations, expected outcomes, failure surfaces, taxonomy relations, and the scoring ruling.
- `run-report.schema.json` — the report an independent implementer returns.
- `validate_benchmark.py` — mechanical validation. With no arguments it checks the
  benchmark on its own terms (counts, labels, the N-09 and N-09b rulings, the
  run-report floor); pass a copy of the posted -01 text as the one argument to
  check all 32 IDs against it as well.
- `validation-2026-12-10.json` — the validator's output against the posted -01
  text on the day this version was cut.

## Scoring ruling

The benchmark is outcome-scored. Short-circuiting at the first failure and collecting several failures are both conformant when the final outcome and required error surface match. Stage attribution is scored only for isolated vectors. N-09 is explicitly confounded because the WIT has also expired; N-09b is the isolated boundary case. N-02 and N-21 score the CONNECT-branch outcome, with internal stage attribution informational. N-20 preserves the one security ordering rule: no protected processing before WIT validation.

Behavior vectors are not wire rejections. They judge sender, server, or verifier conduct and must be reported that way.

Taxonomy labels do not force every profile error into a system-level class. `direct` means the taxonomy criterion is met; `adjacent` means the same failure surface without claiming the full criterion; positive controls have no failure class.

## Reporting a run

Report every vector ID, the observed outcome, and whether it conformed. Do not omit behavior cases or collapse N-09b into one evaluation: T0+300 must accept and T0+301 must reject. Name the implementation commit, environment, benchmark version, and vector source. A count without per-vector results is not a benchmark run.

## Citation

Miao, J. (2026). *WIMSE HTTP Signature Authorization Verification Benchmark*, version 1.0-first-cut. Vector set v4, DOI 10.5281/zenodo.24203971; `draft-miao-wimse-http-signature-test-vectors-01`.
