#!/usr/bin/env python3
"""Re-score every self-registered run in known-runs.json.

For each entry: the report file must exist under benchmark/runs/, validate
against run-report.schema.json, name benchmark version 1.1, not be a
synthetic self-test, and score_run.py must give a valid run whose score
equals the entry's claimed_score. An empty registry passes (zero runs is a
true statement, not an error).

    python3 benchmark/ci/check_known_runs.py [path/to/known-runs.json]
"""
import json
import pathlib
import subprocess
import sys

import jsonschema

BENCH = pathlib.Path(__file__).resolve().parent.parent
REQUIRED = ("id", "implementer", "implementation", "version_or_commit", "report", "claimed_score", "submitted")


def check(registry_path):
    registry = json.loads(registry_path.read_text())
    bench = json.loads((BENCH / "benchmark.json").read_text())
    schema = json.loads((BENCH / "run-report.schema.json").read_text())
    validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
    errors, rows, seen = [], [], set()

    if registry.get("benchmark_version") != bench["version"]:
        errors.append(f"registry benchmark_version {registry.get('benchmark_version')!r} != {bench['version']!r}")

    for n, entry in enumerate(registry.get("runs", [])):
        tag = entry.get("id", f"#{n}")
        missing = [k for k in REQUIRED if k not in entry]
        if missing:
            errors.append(f"{tag}: entry lacks {missing}")
            continue
        if tag in seen:
            errors.append(f"{tag}: duplicate entry id")
        seen.add(tag)
        report_path = (registry_path.parent / entry["report"]).resolve()
        runs_dir = (registry_path.parent / "runs").resolve()
        if runs_dir not in report_path.parents or not report_path.is_file():
            errors.append(f"{tag}: report {entry['report']!r} not a file under runs/")
            continue
        report = json.loads(report_path.read_text())
        for e in validator.iter_errors(report):
            errors.append(f"{tag}: schema: {'/'.join(map(str, e.path)) or '<root>'}: {e.message}")
        if report.get("benchmark_version") != bench["version"]:
            errors.append(f"{tag}: report benchmark_version {report.get('benchmark_version')!r}")
        if "SELF-TEST" in report.get("implementer", "").upper():
            errors.append(f"{tag}: synthetic self-test report cannot be registered as a run")
        proc = subprocess.run(
            [sys.executable, str(BENCH / "score_run.py"), str(report_path)],
            capture_output=True, text=True,
        )
        try:
            scored = json.loads(proc.stdout)
        except json.JSONDecodeError:
            errors.append(f"{tag}: scorer crashed: {proc.stderr.strip()[-300:]}")
            continue
        if not scored["valid_run"]:
            errors.append(f"{tag}: invalid run (missing {scored['missing']}, extra {scored['extra']}, {scored['errors']})")
        if scored["score"] != entry["claimed_score"]:
            errors.append(f"{tag}: claimed {entry['claimed_score']} but scorer reads {scored['score']}")
        rows.append({"id": tag, "claimed": entry["claimed_score"], "scored": scored["score"],
                     "valid_run": scored["valid_run"], "failed": scored["failed"]})

    out = {"result": "PASS" if not errors else "FAIL", "registered_runs": len(registry.get("runs", [])),
           "runs": rows, "errors": errors}
    return out


def main():
    path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else BENCH / "known-runs.json"
    out = check(path.resolve())
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0 if out["result"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
