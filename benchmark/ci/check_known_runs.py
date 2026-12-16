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
import re
import subprocess
import sys

import jsonschema

BENCH = pathlib.Path(__file__).resolve().parent.parent
REQUIRED = ("id", "implementer", "implementation", "version_or_commit", "report", "claimed_score", "submitted")


def check_readme_table(readme_path, registry):
    """The README Known runs table must mirror the registry: one row per run, same id and score."""
    text = readme_path.read_text()
    m = re.search(r"^## Known runs\n(.*?)(?=^## )", text, re.S | re.M)
    if not m:
        return [f"{readme_path.name}: no '## Known runs' section"]
    rows = [r for r in m.group(1).splitlines() if r.startswith("|")][2:]
    # Split on unescaped pipes only; `\|` stays inside a cell.
    cells = [[c.replace("\\|", "|").strip() for c in re.split(r"(?<!\\)\|", r.strip().strip("|"))] for r in rows]
    norm = lambda s: s.strip().strip("`*_ ").strip()
    runs = registry.get("runs", [])
    if not runs:
        ok = len(cells) == 1 and cells[0][0] == "—"
        return [] if ok else [f"{readme_path.name}: registry is empty but Known runs table lists unregistered row(s) {[c[0] for c in cells]}"]
    want = {(norm(str(r.get("id"))), norm(str(r.get("claimed_score")))) for r in runs}
    listed = [(norm(c[0]), norm(c[3])) for c in cells if len(c) >= 5]
    have = set(listed)
    errs = []
    dups = sorted({x for x in listed if listed.count(x) > 1})
    if dups:
        errs.append(f"{readme_path.name}: Known runs table repeats {dups}")
    if len(listed) != len(cells):
        errs.append(f"{readme_path.name}: Known runs table has row(s) with fewer than 5 columns")
    if want - have:
        errs.append(f"{readme_path.name}: Known runs table lacks {sorted(want - have)}")
    if have - want:
        errs.append(f"{readme_path.name}: Known runs table lists unregistered {sorted(have - want)}")
    return errs


def check(registry_path, readme=None):
    registry = json.loads(registry_path.read_text())
    bench = json.loads((BENCH / "benchmark.json").read_text())
    schema = json.loads((BENCH / "run-report.schema.json").read_text())
    validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
    selftest_results = json.loads((BENCH / "scorer-selftest-input.json").read_text())["results"]
    errors, rows, seen, seen_reports = [], [], set(), {}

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
        # Same file, or the same report content under another file name, counts as registered twice.
        fingerprint = json.dumps(report, sort_keys=True)
        for key in (report_path, fingerprint):
            if key in seen_reports:
                errors.append(f"{tag}: report {entry['report']!r} already registered as {seen_reports[key]}")
                break
        seen_reports.setdefault(report_path, tag)
        seen_reports.setdefault(fingerprint, tag)
        for e in validator.iter_errors(report):
            errors.append(f"{tag}: schema: {'/'.join(map(str, e.path)) or '<root>'}: {e.message}")
        if report.get("benchmark_version") != bench["version"]:
            errors.append(f"{tag}: report benchmark_version {report.get('benchmark_version')!r}")
        impl = report.get("implementation") if isinstance(report.get("implementation"), dict) else {}
        # Match the markers the published self-test uses, not any name that contains the word:
        # "SCORER SELF-TEST" in implementer, or a bare "synthetic" / "self-test" field value.
        marks = {str(x).strip().lower() for x in (impl.get("name", ""), impl.get("version_or_commit", ""))}
        if (re.search(r"\bscorer self-?test\b", str(report.get("implementer", "")), re.I)
                or marks & {"synthetic", "self-test", "selftest"}):
            errors.append(f"{tag}: report is marked synthetic/self-test and cannot be registered as a run")
        if report.get("results") == selftest_results:
            errors.append(f"{tag}: results are identical to the published scorer self-test input")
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

    if readme is not None:
        errors.extend(check_readme_table(readme, registry))

    out = {"result": "PASS" if not errors else "FAIL", "registered_runs": len(registry.get("runs", [])),
           "runs": rows, "errors": errors}
    return out


def main():
    if len(sys.argv) > 1:
        out = check(pathlib.Path(sys.argv[1]).resolve())
    else:
        out = check(BENCH / "known-runs.json", readme=BENCH / "README.md")
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0 if out["result"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
