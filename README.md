# wimse-http-signature-test-vectors

HTTP Message Signatures (RFC 9421) test vectors for the WIMSE workload-to-workload
signature profile, [draft-ietf-wimse-http-signature-08](https://datatracker.ietf.org/doc/draft-ietf-wimse-http-signature/).
The set has positive and negative cases, an extraction log and a schema validator.

**Archival copy:** the current Zenodo record is v6, DOI
[10.5281/zenodo.25077701](https://doi.org/10.5281/zenodo.25077701) — an errata
release over v5: token placeholders are presentational only (signatures were computed
over the expanded full token text), and N-04 is a single-failure vector (the signature
stays valid; the digest comparison is the sole failing check). No vector, key, signature
value, or expected outcome changed. This repository is the machine-readable working form
of that same set. Earlier records stay as history: v5 is DOI
[10.5281/zenodo.25073165](https://doi.org/10.5281/zenodo.25073165); the v4 record
itself (the version carried by `draft-miao-wimse-http-signature-test-vectors-01`) is
DOI [10.5281/zenodo.24203971](https://doi.org/10.5281/zenodo.24203971); v3 (28
vectors) is DOI [10.5281/zenodo.24184599](https://doi.org/10.5281/zenodo.24184599).

## Taxonomy

The naming layer of this work is *Authorization Failure Modes: A Taxonomy for
Agent Authorization Systems* (First Edition, 2026-12-01), archived on Zenodo,
DOI [10.5281/zenodo.24706260](https://doi.org/10.5281/zenodo.24706260). The full
text is in [`taxonomy/`](taxonomy/). It fixes ten class names:

1. Class 1 — Scope Transgression
2. Class 2 — Missing Approval Evidence
3. Class 3 — Validity-Window Failure
4. Class 4 — Revocation Non-Delivery
5. Class 5 — Binding Failure
6. Class 6 — Replay and Repeated Consumption
7. Class 7 — Profile Confusion
8. Class 8 — Attribution Absence
9. Class 9 — Limit-Counting Failure
10. Class 10 — Approval-Channel Exhaustion

## Benchmark

[`benchmark/`](benchmark/) holds the scored public form of this set: the
*WIMSE HTTP Signature Authorization Verification Benchmark*, version
1.1 (2026-12-11). It changes no vector bytes. The normative
messages and constructions remain in
`draft-miao-wimse-http-signature-test-vectors-02` (errata only over -01;
archived dataset v6, DOI 10.5281/zenodo.25077701); what the benchmark adds is
the scoring ruling — outcome-scored, stage attribution only where a vector
isolates one stage, N-09 explicitly confounded with N-09b as the isolated
boundary case, behaviour vectors reported as conduct rather than wire
rejections, and taxonomy labels marked direct or adjacent. Version 1.1 also
carries observation O-4: the base specification does not explicitly state
whether the `expires` instant is inside the validity window, so N-09b keeps
this set's closed-interval reading with the uncertainty on the record, and a
run using the exclusive reading should say so rather than redefine the vector.
`benchmark/score_run.py` scores a returned run report; omitted, duplicated or
extra vectors make the run invalid.

To report a run, return every vector ID with the observed outcome and whether
it conformed, in the shape of
[`benchmark/run-report.schema.json`](benchmark/run-report.schema.json): name
the implementation commit, environment, benchmark version and vector source,
do not omit the behaviour cases, and do not collapse N-09b into one
evaluation — `T0+300` must accept and `T0+301` must reject. A count without
per-vector results is not a benchmark run. The full ruling is in
[`benchmark/README.md`](benchmark/README.md), and
`python3 benchmark/validate_benchmark.py` checks the package on its own terms
(pass the posted -02 text as an argument to check all 33 IDs against it).

## What this is

A conformance vector set for implementers of the WIMSE HTTP signature profile:

- **29 judged vectors**: 6 positive (`P-01`…`P-06`) and 23 negative.
  - 17 message-level negatives (`N-01`…`N-15`, `N-09b`, `N-21`). Each applies a single
    mutation to a positive vector and states its expected outcome, primary failing stage
    and any cascades.
  - 6 behaviour-level negatives (`N-16`…`N-20`, `N-22`). These are probes of sender,
    server or verifier behaviour, not single-message checks.
- **3 observation items** (`O-1`…`O-3`) in the archived set, plus **O-4**
  (whether the `expires` instant is inside the validity window) recorded in
  revision -02. They are recorded but never judged.
- Fixed clock: `T0 = 1795000000`. The default verification time is `T0+60`, and
  `expires` is always `created+300`. `N-09b` is a two-evaluation contrast vector
  (`T0+300` accept / `T0+301` reject) that pins the closed upper bound of the validity
  window.

The set was published for review on the WIMSE draft's GitHub issue #419 and the WIMSE
mailing list. It was revised after review by a draft co-author. An earlier revision was independently reproduced by one implementer, whose
findings led to four corrections in the set; the corrected revision was then
reproduced by a second independent implementer with complete agreement on all
results. v4 adds only the `N-09b`
boundary vector on top of v3. The revision history is in
`vectors/v4/source.md` §0.

This repository contains the canonical JSON form of the set, the extraction log, the
validator and the scored benchmark package. GitHub Actions (`benchmark-ci`) checks the
benchmark package on every pull request: schema/count validation against the posted -02
text, a scorer and validator self-test on synthetic runs, and re-scoring of
self-registered runs (see `benchmark/README.md`, *Known runs* and *Continuous
integration*). The checks report status; `主要` does not currently require them to pass
before a merge. A reference runner that executes each vector's
decision rule will follow in a later wave.

## ⚠ Test keys only

Every key in this repository, private keys included, is **test-only**, fully published
and deterministically derived from a public seed string. Never use these keys for
anything other than reproducing these vectors.

## Layout

```
README.md
CITATION.cff
.github/workflows/benchmark-ci.yml  # CI checks for the benchmark package (not a required status on 主要)
benchmark/
  README.md                  # scoring ruling and how to report a run
  benchmark.json             # 29 decision vectors + 4 observations, expected outcomes and labels
  run-report.schema.json     # the report an independent implementer returns
  validate_benchmark.py      # mechanical validation, optionally against the posted -02 text
  score_run.py               # scores a run report; no credit for a partial report
  validation-2026-12-11.json # validator output for 1.1, 33 IDs against the posted -02
  run-log-2026-12-11.md      # what was run, what is synthetic, and the honest limits
  scorer-selftest-input.json # synthetic scorer self-test, not an implementation
  scorer-selftest-2026-12-11.json
  known-runs.json            # self-registered independent runs, re-scored by CI
  runs/                      # run reports referenced from known-runs.json
  ci/selftest.py             # CI self-test: synthetic runs with readings fixed in advance
  ci/check_known_runs.py     # CI: re-score every registered run against its claimed score
schema/
  vectors.schema.json      # JSON Schema (2020-12) for vectors.json
taxonomy/
  taxonomy-first-edition-2026-12-01.md  # Authorization Failure Modes taxonomy, First Edition (DOI 10.5281/zenodo.24706260)
tools/
  extract_v4.py            # source.md -> vectors.json + extraction-log.md (deterministic)
  validate.py              # schema + set-level + source-fidelity validator
vectors/
  v4/
    source.md              # verbatim copy of the archived v4 set (MD5 5df4f19a8a4a7f0ddd0ff792d0f09bc4)
    vectors.json           # canonical machine-readable vectors + shared materials
    extraction-log.md      # per-vector trace back to source lines, plus reconciliation results
```

`vectors.json` holds:

- `materials`: keys, WITs, trusted configuration and clock.
- `vectors`: the 29 judged entries.
- `observations`: the 3 unjudged items.

Every entry carries a `source_anchor`: the source MD5 plus line range. This lets you
trace each field back to the archived text.

## Run the validator

Requires Python 3.8+ and nothing else. If the `jsonschema` package happens to be
installed, it is used as a second, independent schema check.

```sh
python3 tools/validate.py
```

Expected last line:

```
RESULT: PASS — vectors.json set v4: 29 vectors (6 positive / 23 negative), 3 observations
```

To regenerate `vectors.json` from the source and confirm the output is byte-identical:

```sh
python3 tools/extract_v4.py vectors/v4/source.md --out vectors/v4
git diff --exit-code vectors/v4/vectors.json
```

The extraction log in the repository was produced with two optional extra checks:
`--supplement` (the A-11 quote supplement) and `--draft` (the draft-08 text).
Regenerating without those flags gives the same `vectors.json`, but the log omits those
two result lines.

## Citation

Cite the current record (v6):

Miao, J. (2026). Test Vectors for the WIMSE S2S Protocol HTTP Signature Scheme — v6 (errata over v5: placeholder semantics and N-04 single failure). Zenodo. https://doi.org/10.5281/zenodo.25077701

```bibtex
@dataset{miao2026wimse,
  author    = {Miao, Jiahui},
  title     = {Test Vectors for the WIMSE S2S Protocol HTTP Signature Scheme — v6 (errata over v5: placeholder semantics and N-04 single failure)},
  year      = {2026},
  publisher = {Zenodo},
  doi       = {10.5281/zenodo.25077701},
  url       = {https://doi.org/10.5281/zenodo.25077701},
  note      = {29 test vectors for the WIMSE S2S HTTP Signature scheme (set v4, unchanged); errata release: placeholder semantics and N-04 single failure}
}
```

The vector set inside v6 is set v4, unchanged; v5 (DOI
[10.5281/zenodo.25073165](https://doi.org/10.5281/zenodo.25073165)) is the
pre-errata record. For the set exactly as carried by
`draft-miao-wimse-http-signature-test-vectors-01`, or for citations made before
2026-12-10, the v4 record is DOI
[10.5281/zenodo.24203971](https://doi.org/10.5281/zenodo.24203971) (29 vectors);
v3 is DOI [10.5281/zenodo.24184599](https://doi.org/10.5281/zenodo.24184599)
(28 vectors). Do not cross-cite version DOIs and vector counts.

Machine-readable metadata is in [`CITATION.cff`](CITATION.cff).

The vector data is licensed CC-BY-4.0, the same as the archived set. The code in this repository (tools/) is licensed under the MIT License - see [`LICENSE`](LICENSE).

## Versioning and maintenance

Each vector set version maps to exactly one draft version (v4 ↔ draft-08). When the
draft is revised (for example to -09), the vector set is revised first. This repository
follows: new source, new MD5, re-extraction, and a reconciled count. Earlier versions
stay in place under `vectors/<version>/`. Corrections are tracked on issue #419 of the
draft's repository.

---

[Jiahui Miao](https://vertciti.com/en/answers/jiahui-miao/) — Participates in 3GPP working on 6G core network standards; founder of vertciti, building N=1 personal AI infrastructure.
