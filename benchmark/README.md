# WIMSE HTTP Signature Authorization Verification Benchmark

Version 1.1, 2026-12-11. Author: Jiahui Miao.

This package turns the published WIMSE HTTP Signature vector set into a scored public benchmark without changing any vector bytes. The normative messages and constructions remain in `draft-miao-wimse-http-signature-test-vectors-02` (submission 174012, posted 2026-12-10); the current archived vector set is v6, DOI 10.5281/zenodo.25077701. Revision -02 and v6 are errata only: the Section 2 Workload Identity Token placeholder is presentational only and was never part of the signed material; in N-04 the HTTP message signature remains cryptographically valid and the digest comparison is the sole failing check; and observation O-4 records the unsettled `expires` boundary. No vector construction, key material, Signature value, or expected outcome changed. v4, DOI 10.5281/zenodo.24203971, remains the historical reference. Failure labels use *Authorization Failure Modes*, First Edition, DOI 10.5281/zenodo.24706260.

## Contents

- `benchmark.json` — 29 decision vectors (6 positive controls, 23 negative or behavior cases), 4 unscored observations, expected outcomes, failure surfaces, taxonomy relations, and the scoring ruling.
- `run-report.schema.json` — the report an independent implementer returns. It belongs to this benchmark package and is not claimed to be included in the Zenodo v6 deposit. A fillable run-report template is archived separately at DOI 10.5281/zenodo.25251732.
- `validate_benchmark.py` — mechanical validation against the posted -02 text (pass the draft text path as the first argument).
- `score_run.py` — scores a run report against `benchmark.json`. Omitted, duplicated, or extra vectors make the run invalid; there is no partial credit for a partial report.

## Scoring ruling

The benchmark is outcome-scored. Short-circuiting at the first failure and collecting several failures are both conformant when the final outcome and required error surface match. Stage attribution is scored only for isolated vectors. N-09 is explicitly confounded because the WIT has also expired; N-09b is the isolated boundary case. N-02 and N-21 score the CONNECT-branch outcome, with internal stage attribution informational. N-20 preserves the one security ordering rule: no protected processing before WIT validation.

One boundary is scored with its uncertainty on the record. `draft-ietf-wimse-http-signature-09` does not explicitly state whether the `expires` instant itself is inside the validity window (observation O-4). N-09b keeps this set's closed-interval reading, [created, expires]: accept at T0+300, reject at T0+301. A deployed implementation rejects when `now == expires`, so the readings diverge in practice. If your implementation uses the exclusive reading, report N-09b as it actually behaved and say which reading you use in the notes. Do not quietly redefine the vector to make the count come out even.

Behavior vectors are not wire rejections. They judge sender, server, or verifier conduct and must be reported that way.

Taxonomy labels do not force every profile error into a system-level class. `direct` means the taxonomy criterion is met; `adjacent` means the same failure surface without claiming the full criterion; positive controls have no failure class.

## Reporting a run

Report every vector ID, the observed outcome, and whether it conformed. Do not omit behavior cases or collapse N-09b into one evaluation. Name the implementation commit, environment, benchmark version, and vector source. A count without per-vector results is not a benchmark run.

Runs are welcome from anyone, including runs that fail. A failing run with per-vector results is worth more than a passing claim without them, and disagreements about what the base specification requires are exactly what the observations are for.

## Known runs

Runs register themselves. To add yours, open a pull request that adds:

1. your run report as `benchmark/runs/<short-name>.json`, valid against `run-report.schema.json`, with `benchmark_version` `1.1` and all 29 vector results;
2. one entry in the `runs` array of `benchmark/known-runs.json`:

```json
{
  "id": "<short-name>",
  "implementer": "<person or team>",
  "implementation": "<name>",
  "version_or_commit": "<tag or commit>",
  "report": "runs/<short-name>.json",
  "claimed_score": "NN/29",
  "submitted": "YYYY-MM-DD",
  "link": "<optional: issue, mailing-list post or repository>"
}
```

Add a matching row to the table below in the same pull request (run id and score must equal the registry entry). CI (`benchmark/ci/check_known_runs.py`) re-scores every registered report with `score_run.py`, and the check fails if a report does not validate against the schema, is incomplete or has duplicated vector results, is registered twice, is marked synthetic or self-test (or reuses the published self-test results), if `claimed_score` differs from what the scorer reads, or if this table does not mirror `known-runs.json`. The synthetic check is a tripwire, not proof that a run is independent; review of the registering pull request is the control for that. Failing runs are accepted and listed as they are; the registry records what was run, not who passed.

| Run | Implementation | Commit | Score | Submitted |
|-----|----------------|--------|-------|-----------|
| — | No independent run of benchmark 1.1 is registered yet. | | | |

## Continuous integration

`.github/workflows/benchmark-ci.yml` runs on every pull request, on pushes to `主要` and `claude/**` branches, and on manual dispatch. Its checks report status on each commit and pull request; they block a merge only if `主要` is configured to require them, which it currently is not.

- **validation** — `validate_benchmark.py` offline, then against the posted `-02` text fetched from the IETF archive (MD5 pinned to `066afd3f54ea5ab3a1677d7f4cbba5fd`); the result must equal the committed `validation-2026-12-11.json` (PASS, 33 IDs).
- **self-test** — `ci/selftest.py` feeds synthetic runs to `score_run.py`, mutated packages to `validate_benchmark.py`, and fixture registries to the known-runs check, each with a reading fixed in advance (for example: the published self-test input must reproduce `scorer-selftest-2026-12-11.json` exactly, 28/29 with N-17 failed; an omitted N-09b must make the run invalid). All inputs are synthetic; none is an implementation run.
- **known runs** — re-scores every entry in `known-runs.json`.

## Citation

Miao, J. (2026). *WIMSE HTTP Signature Authorization Verification Benchmark*, version 1.1. Vector set v6, DOI 10.5281/zenodo.25077701; `draft-miao-wimse-http-signature-test-vectors-02`.
