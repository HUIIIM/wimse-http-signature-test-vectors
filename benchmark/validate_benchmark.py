#!/usr/bin/env python3
"""Mechanical validation of the benchmark package.

With no arguments this checks the benchmark on its own terms: the counts,
the failure labels, the N-09 and N-09b rulings, the unscored O-4 expires-
boundary observation, the v6 DOI, and the run-report floor.
Pass a copy of draft-miao-wimse-http-signature-test-vectors-02 to check
that every decision vector and observation ID also appears in the posted
text:

    python3 validate_benchmark.py [path/to/draft-...-02.txt]
"""

import argparse
import json
import pathlib
import re
import sys

root = pathlib.Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(
        description="Validate benchmark.json, optionally against the posted -02 text."
    )
    parser.add_argument(
        "draft",
        nargs="?",
        type=pathlib.Path,
        help="optional path to draft-miao-wimse-http-signature-test-vectors-02",
    )
    args = parser.parse_args()

    benchmark = json.loads((root / "benchmark.json").read_text())
    schema = json.loads((root / "run-report.schema.json").read_text())
    ids = [v["id"] for v in benchmark["vectors"]]
    errors = []

    if len(ids) != 29 or len(set(ids)) != 29:
        errors.append(f"vector count/unique {len(ids)}/{len(set(ids))}")
    if sum(v["kind"] == "positive" for v in benchmark["vectors"]) != 6:
        errors.append("positive count")
    if len(benchmark["observations"]) != 4:
        errors.append("observation count")

    ids_checked = 0
    if args.draft is not None:
        text = args.draft.read_text()
        all_ids = ids + [o["id"] for o in benchmark["observations"]]
        missing = [
            i
            for i in all_ids
            if not re.search(rf"(?<![A-Z0-9-]){re.escape(i)}(?![0-9b])", text)
        ]
        if missing:
            errors.append(f"IDs absent from -02: {missing}")
        ids_checked = len(all_ids)

    for vector in benchmark["vectors"]:
        if vector["kind"] == "positive" and vector["afm"] is not None:
            errors.append(vector["id"] + " positive has failure class")
        if vector["kind"] != "positive" and not vector["afm"]:
            errors.append(vector["id"] + " lacks label")

    n09 = next(v for v in benchmark["vectors"] if v["id"] == "N-09")
    n09b = next(v for v in benchmark["vectors"] if v["id"] == "N-09b")
    if "confounded" not in n09["afm_relation"] or "attribution not scored" not in n09["scoring"]:
        errors.append("N-09 confound ruling")
    if "T0+300" not in n09b["expected"] or "T0+301" not in n09b["expected"]:
        errors.append("N-09b contrast")
    o4 = [o for o in benchmark["observations"] if o["id"] == "O-4"]
    if len(o4) != 1 or o4[0]["scored"] is not False:
        errors.append("O-4 observation")
    if benchmark["normative_vector_source"]["doi"] != "10.5281/zenodo.25077701":
        errors.append("v6 DOI")
    if schema["properties"]["results"]["minItems"] != 29:
        errors.append("run report minItems")
    # Mandatory three provenance fields (SOTA steal-list item 3, 2026-12-19):
    # implementation identity, version fingerprint, runtime environment.
    for field in ("implementation", "vector_source_md5", "runner", "environment"):
        if field not in schema["required"]:
            errors.append(f"run report mandatory field missing: {field}")
    if schema["properties"]["runner"]["required"] != ["name", "version"]:
        errors.append("runner name/version not both required")
    # Version registry (SOTA steal-list item 6, 2026-12-19): present, and
    # exactly one current entry per surface.
    registry = benchmark.get("registry")
    if not registry or not registry.get("surfaces"):
        errors.append("registry section missing")
    else:
        for surface in registry["surfaces"]:
            currents = [e for e in surface["entries"] if e["status"] == "current"]
            if len(currents) != 1:
                errors.append(f"registry surface {surface['surface']}: {len(currents)} current")

    print(
        json.dumps(
            {
                "result": "PASS" if not errors else "FAIL",
                "decision_vectors": len(ids),
                "positive": 6,
                "negative_or_behavior": 23,
                "observations": len(benchmark["observations"]),
                "ids_checked_against_posted_02": ids_checked,
                "errors": errors,
            },
            indent=2,
        )
    )
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
