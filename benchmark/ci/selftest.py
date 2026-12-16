#!/usr/bin/env python3
"""CI self-test for the benchmark validator, the scorer and the known-runs check.

Every case is synthetic and has a reading fixed in advance; the test fails
if any tool gives a different reading. Nothing here is an implementation run.

    python3 benchmark/ci/selftest.py
"""
import copy
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile

import jsonschema

BENCH = pathlib.Path(__file__).resolve().parent.parent
PY = sys.executable
benchmark = json.loads((BENCH / "benchmark.json").read_text())
schema = json.loads((BENCH / "run-report.schema.json").read_text())
base_input = json.loads((BENCH / "scorer-selftest-input.json").read_text())
schema_ok = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
ALL_IDS = [v["id"] for v in benchmark["vectors"]]

results = []


def record(name, ok, detail=""):
    results.append({"case": name, "ok": bool(ok), "detail": detail})
    print(("PASS " if ok else "FAIL ") + name + (f"  -- {detail}" if detail and not ok else ""))


def run(args, cwd=None):
    p = subprocess.run([PY, *map(str, args)], capture_output=True, text=True, cwd=cwd)
    try:
        return p.returncode, json.loads(p.stdout)
    except json.JSONDecodeError:
        return p.returncode, {"_stdout": p.stdout, "_stderr": p.stderr}


def score(report, tmp, name):
    path = tmp / f"{name}.json"
    path.write_text(json.dumps(report))
    return run([BENCH / "score_run.py", path])


def synth(conformant=True):
    r = copy.deepcopy(base_input)
    for x in r["results"]:
        x["conformant"] = conformant
    return r


def scorer_cases(tmp):
    # S1: the published self-test input must reproduce the pinned output exactly.
    pinned = json.loads((BENCH / "scorer-selftest-2026-12-11.json").read_text())
    rc, out = score(base_input, tmp, "s1")
    record("S1 published self-test reproduces pinned 28/29 output exactly", rc == 0 and out == pinned,
           f"rc={rc} score={out.get('score')}")
    record("S1 schema-valid", not list(schema_ok.iter_errors(base_input)))

    # S2: all conformant -> 29/29.
    r = synth(True)
    rc, out = score(r, tmp, "s2")
    record("S2 all conformant -> 29/29 valid", rc == 0 and out["score"] == "29/29" and out["failed"] == [] and out["valid_run"])

    # S3: none conformant -> 0/29 but still a valid (complete) run.
    r = synth(False)
    rc, out = score(r, tmp, "s3")
    record("S3 none conformant -> 0/29 valid", rc == 0 and out["score"] == "0/29" and out["failed"] == ALL_IDS and out["valid_run"])

    # S4: N-09b omitted -> invalid run, no partial credit, exit 2; schema minItems also rejects it.
    r = synth(True)
    r["results"] = [x for x in r["results"] if x["id"] != "N-09b"]
    rc, out = score(r, tmp, "s4")
    record("S4 omitted N-09b -> invalid, missing [N-09b], exit 2",
           rc == 2 and out["missing"] == ["N-09b"] and not out["valid_run"] and out["score"] == "28/29")
    record("S4 schema rejects 28 results (minItems 29)", any(e.validator == "minItems" for e in schema_ok.iter_errors(r)))

    # S5: duplicated P-01 -> invalid, exit 2.
    r = synth(True)
    r["results"].append(dict(r["results"][0]))
    rc, out = score(r, tmp, "s5")
    record("S5 duplicate P-01 -> invalid, exit 2", rc == 2 and out["errors"] == ["duplicate P-01"] and not out["valid_run"])

    # S6: extra unknown vector -> invalid, exit 2.
    r = synth(True)
    r["results"].append({"id": "N-99", "outcome": "reject", "conformant": True})
    rc, out = score(r, tmp, "s6")
    record("S6 extra N-99 -> invalid, exit 2", rc == 2 and out["extra"] == ["N-99"] and not out["valid_run"] and out["score"] == "29/29")

    # S7: conformant must be literally true; a truthy string does not count.
    r = synth(True)
    next(x for x in r["results"] if x["id"] == "N-20")["conformant"] = "true"
    rc, out = score(r, tmp, "s7")
    record("S7 conformant=\"true\" (string) not credited -> 28/29, failed [N-20]",
           rc == 0 and out["score"] == "28/29" and out["failed"] == ["N-20"])
    record("S7 schema rejects string conformant", any(e.validator == "type" for e in schema_ok.iter_errors(r)))


def validator_cases(tmp):
    rc, out = run([BENCH / "validate_benchmark.py"])
    record("V0 package validates PASS offline", rc == 0 and out.get("result") == "PASS" and out.get("errors") == [])

    def mutated(name, mutate, expect_err):
        d = tmp / name
        d.mkdir()
        for f in ("validate_benchmark.py", "run-report.schema.json"):
            shutil.copy(BENCH / f, d / f)
        b = copy.deepcopy(benchmark)
        s = copy.deepcopy(schema)
        mutate(b, s)
        (d / "benchmark.json").write_text(json.dumps(b))
        (d / "run-report.schema.json").write_text(json.dumps(s))
        rc, out = run([d / "validate_benchmark.py"])
        record(f"{name} -> FAIL with {expect_err!r}",
               rc == 1 and out.get("result") == "FAIL" and any(expect_err in e for e in out.get("errors", [])),
               f"rc={rc} errors={out.get('errors')}")

    mutated("V1 dropped vector", lambda b, s: b["vectors"].pop(), "vector count")
    mutated("V2 wrong DOI", lambda b, s: b["normative_vector_source"].__setitem__("doi", "10.5281/zenodo.25073165"), "v6 DOI")
    mutated("V3 O-4 scored", lambda b, s: next(o for o in b["observations"] if o["id"] == "O-4").__setitem__("scored", True), "O-4")
    mutated("V4 positive with label", lambda b, s: next(v for v in b["vectors"] if v["kind"] == "positive").__setitem__("afm", "X"), "positive has failure class")
    mutated("V5 schema minItems lowered", lambda b, s: s["properties"]["results"].__setitem__("minItems", 28), "minItems")

    # Draft-text check without the real draft: a text lacking N-09b must be caught.
    ids = ALL_IDS + [o["id"] for o in benchmark["observations"]]
    good = tmp / "draft-all.txt"
    good.write_text("\n".join(ids) + "\n")
    rc, out = run([BENCH / "validate_benchmark.py", good])
    record("V6 synthetic text with all 33 IDs -> PASS, 33 checked", rc == 0 and out.get("ids_checked_against_posted_02") == 33)
    bad = tmp / "draft-no-n09b.txt"
    bad.write_text("\n".join(i for i in ids if i != "N-09b") + "\n")
    rc, out = run([BENCH / "validate_benchmark.py", bad])
    record("V7 text lacking N-09b -> FAIL naming N-09b", rc == 1 and any("N-09b" in e for e in out.get("errors", [])))
    only_b = tmp / "draft-no-n09.txt"
    only_b.write_text("\n".join(i for i in ids if i != "N-09") + "\n")
    rc, out = run([BENCH / "validate_benchmark.py", only_b])
    record("V8 text with N-09b but no bare N-09 -> FAIL naming N-09",
           rc == 1 and any("'N-09'" in e for e in out.get("errors", [])), json.dumps(out.get("errors")))


def known_runs_cases(tmp):
    rc, out = run([BENCH / "ci" / "check_known_runs.py"])
    record("K0 committed registry checks PASS", rc == 0 and out.get("result") == "PASS", json.dumps(out.get("errors")))

    reg_dir = tmp / "reg"
    (reg_dir / "runs").mkdir(parents=True)
    rep = synth(True)
    rep["implementer"] = "CI fixture"
    rep["implementation"] = {"name": "ci-fixture", "version_or_commit": "ci"}
    next(x for x in rep["results"] if x["id"] == "N-17")["conformant"] = False
    for x in rep["results"]:
        x["notes"] = "CI fixture"  # differs from the published self-test results, same 28/29 reading
    (reg_dir / "runs" / "fixture.json").write_text(json.dumps(rep))

    def reg(entries, name):
        p = reg_dir / f"{name}.json"
        p.write_text(json.dumps({"benchmark_version": benchmark["version"], "runs": entries}))
        return run([BENCH / "ci" / "check_known_runs.py", p])

    entry = {"id": "fixture", "implementer": "CI fixture", "implementation": "synthetic", "version_or_commit": "ci",
             "report": "runs/fixture.json", "claimed_score": "28/29", "submitted": "2026-12-16"}
    rc, out = reg([entry], "k1")
    record("K1 registered run with matching claim -> PASS 28/29", rc == 0 and out["runs"][0]["scored"] == "28/29")
    rc, out = reg([dict(entry, claimed_score="29/29")], "k2")
    record("K2 overclaimed score -> FAIL", rc == 1 and any("claimed 29/29 but scorer reads 28/29" in e for e in out["errors"]))
    shutil.copy(BENCH / "scorer-selftest-input.json", reg_dir / "runs" / "selftest.json")
    rc, out = reg([dict(entry, id="st", report="runs/selftest.json")], "k3")
    record("K3 synthetic self-test registered as a run -> FAIL", rc == 1 and any("self-test" in e for e in out["errors"]))
    rc, out = reg([dict(entry, report="../../etc/passwd")], "k4")
    record("K4 report outside runs/ -> FAIL", rc == 1 and any("not a file under runs/" in e for e in out["errors"]))

    disguised = copy.deepcopy(base_input)
    disguised["implementer"] = "Totally Real Vendor"
    (reg_dir / "runs" / "disguised.json").write_text(json.dumps(disguised))
    rc, out = reg([dict(entry, id="d", report="runs/disguised.json")], "k5")
    record("K5 self-test input under a new implementer name -> FAIL", rc == 1 and any("self-test" in e for e in out["errors"]),
           json.dumps(out["errors"]))
    renamed = copy.deepcopy(rep)
    renamed["implementation"] = {"name": "synthetic", "version_or_commit": "x"}
    (reg_dir / "runs" / "renamed.json").write_text(json.dumps(renamed))
    rc, out = reg([dict(entry, id="r", report="runs/renamed.json")], "k6")
    record("K6 implementation named 'synthetic' -> FAIL", rc == 1 and any("synthetic" in e for e in out["errors"]))
    rc, out = reg([entry, dict(entry, id="fixture-again")], "k7")
    record("K7 same report registered under two ids -> FAIL", rc == 1 and any("already registered" in e for e in out["errors"]))

    # README table must mirror the registry.
    sys.path.insert(0, str(BENCH / "ci"))
    import check_known_runs as ckr
    readme = tmp / "README.md"
    head = "## Known runs\n\n| Run | Implementation | Commit | Score | Submitted |\n|-----|-----|-----|-----|-----|\n"
    tail = "\n## Citation\n"
    readme.write_text(head + "| — | No independent run of benchmark 1.1 is registered yet. | | | |\n" + tail)
    record("K8 empty registry + placeholder table -> no table errors", ckr.check_readme_table(readme, {"runs": []}) == [])
    record("K9 registered run missing from table -> table error",
           any("lacks" in e for e in ckr.check_readme_table(readme, {"runs": [entry]})))
    readme.write_text(head + "| fixture | synthetic | ci | 28/29 | 2026-12-16 |\n" + tail)
    record("K10 table row matches registry -> no table errors", ckr.check_readme_table(readme, {"runs": [entry]}) == [])
    record("K11 table lists a run the registry lacks -> table error",
           any("unregistered" in e for e in ckr.check_readme_table(readme, {"runs": []})))
    readme.write_text(head + "| fixture | synthetic | ci | 28/29 | 2026-12-16 |\n" * 2 + tail)
    record("K12 duplicated table row -> table error",
           any("repeats" in e for e in ckr.check_readme_table(readme, {"runs": [entry]})))
    readme.write_text(head + "| `fixture` | acme \\| verifier | `ci` | **28/29** | 2026-12-16 |\n" + tail)
    record("K13 escaped pipe and formatted score in a correct row -> no table errors",
           ckr.check_readme_table(readme, {"runs": [entry]}) == [], json.dumps(ckr.check_readme_table(readme, {"runs": [entry]})))
    named = copy.deepcopy(rep)
    named["implementer"] = "Synthetic Systems GmbH"
    named["implementation"] = {"name": "selftest-free-verifier", "version_or_commit": "v1.0"}
    (reg_dir / "runs" / "named.json").write_text(json.dumps(named))
    rc, out = reg([dict(entry, id="n", report="runs/named.json")], "k14")
    record("K14 real names merely containing 'synthetic'/'selftest' -> accepted", rc == 0, json.dumps(out.get("errors")))
    shutil.copy(reg_dir / "runs" / "fixture.json", reg_dir / "runs" / "copy.json")
    rc, out = reg([entry, dict(entry, id="copy", report="runs/copy.json")], "k15")
    record("K15 byte-identical copy under another file name -> FAIL", rc == 1 and any("already registered" in e for e in out["errors"]))
    readme.write_text(head + "| acme_ | x | y | 28/29 | 2026-12-16 |\n" + tail)
    record("K16 run id ending in '_' with a correct row -> no table errors",
           ckr.check_readme_table(readme, {"runs": [dict(entry, id="acme_")]}) == [])


def main():
    with tempfile.TemporaryDirectory() as t:
        tmp = pathlib.Path(t)
        scorer_cases(tmp)
        validator_cases(tmp)
        known_runs_cases(tmp)
    failed = [r["case"] for r in results if not r["ok"]]
    summary = {"result": "PASS" if not failed else "FAIL", "cases": len(results),
               "passed": len(results) - len(failed), "failed": failed}
    print(json.dumps(summary, indent=2))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
