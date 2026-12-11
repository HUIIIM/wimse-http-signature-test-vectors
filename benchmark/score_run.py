#!/usr/bin/env python3
"""Score an independent run report against benchmark.json. No partial credit for omitted vectors."""
import json, pathlib, sys
root=pathlib.Path(__file__).resolve().parent
b=json.loads((root/"benchmark.json").read_text()); expected={v["id"]:v for v in b["vectors"]}
report=json.loads(pathlib.Path(sys.argv[1]).read_text()); seen={}
errors=[]
for r in report.get("results",[]):
    if r["id"] in seen: errors.append(f"duplicate {r['id']}")
    seen[r["id"]]=r
missing=sorted(set(expected)-set(seen)); extra=sorted(set(seen)-set(expected))
passed=[i for i in expected if seen.get(i,{}).get("conformant") is True]
failed=[i for i in expected if i in seen and seen[i].get("conformant") is not True]
by_surface={}
for i,v in expected.items():
    x=by_surface.setdefault(v["surface"],{"passed":0,"total":0}); x["total"]+=1; x["passed"]+= i in passed
out={"benchmark_version":b["version"],"implementation":report.get("implementation"),"score":f"{len(passed)}/29","passed":passed,"failed":failed,"missing":missing,"extra":extra,"by_surface":by_surface,"valid_run":not missing and not extra and not errors,"errors":errors}
print(json.dumps(out,indent=2,ensure_ascii=False)); sys.exit(0 if out["valid_run"] else 2)
