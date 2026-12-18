"""Stage-3 export -> stage-4 import. python3 s3_import.py record out.json (against STAGE-3 svc) | check out.json (against STAGE-4 svc)"""
import sys, json
sys.path.insert(0, "../stage-3")
import test_s3
from lib3 import *
IGN = ("accepted_until", "amended_day", "withdrawn_day")
def strip(x):
    if isinstance(x, dict): return {k: strip(v) for k, v in x.items() if k not in IGN}
    if isinstance(x, list): return [strip(v) for v in x]
    return x
def reads(days, deps):
    return {a: [call("GET", "/exposures?limit=500&as_of=%d" % a, OPS), call("GET", "/summary?as_of=%d" % a, OPS)] + [call("GET", "/deployments/%s?as_of=%d" % (d, a), OPS) for d in deps] for a in days}
mode, path = sys.argv[1], sys.argv[2]
if mode == "record":
    D = test_s3.build_history(21, 20, 6); hi = call("GET", "/summary", OPS)[1]["day"]; days = list(range(hi + 1)); ds = [d["deployment_id"] for d in D.deps]
    code, doc = call("GET", "/_test/export", timeout=30)
    json.dump({"doc": doc, "deps": D.deps, "hi": hi, "reads": {str(k): v for k, v in reads(days, ds).items()}}, open(path, "w"))
    print("recorded hi", hi)
else:
    R = json.load(open(path)); hi = R["hi"]; res = []; ds = [d["deployment_id"] for d in R["deps"]]
    st(reset(deployments=R["deps"]), 204)
    r = call("POST", "/_test/import", body=R["doc"], timeout=30); res.append(("import 204", r[0] == 204, str(r)[:200]))
    now = reads(range(hi + 1), ds); old = R["reads"]
    res.append(("all as_of reads equal modulo new fields", all(strip(json.loads(json.dumps(now[a]))) == strip(old[str(a)]) for a in range(hi + 1)), ""))
    res.append(("day preserved", call("GET", "/summary", OPS)[1]["day"] == hi, ""))
    r = call("POST", "/deployments/d1/scans", SCAN, body={"day": max(0, hi - 1), "packages": []}, key="s3i1"); res.append(("scan below imported highest day -> 409 stale_time", r[0] == 409 and r[1]["error"]["code"] == "stale_time", str(r)[:150]))
    r = call("POST", "/deployments/d1/scans", SCAN, body={"day": hi, "packages": []}, key="s3i2"); res.append(("scan at highest day ok", r[0] == 200, str(r)[:150]))
    r = call("GET", "/exposures?as_of=%d&known=%d" % (hi, max(0, hi - 1)), OPS); res.append(("known below floor -> 422", r[0] == 422, str(r)[:150]))
    r = call("GET", "/exposures?as_of=%d&known=%d" % (hi, hi), OPS); res.append(("known == floor ok", r[0] == 200, str(r)[:150]))
    r = call("POST", "/deployments/d1/scans", SCAN, body={"day": hi + 3, "packages": []}, key="s3i3"); res.append(("new scan after import", r[0] == 200, ""))
    r = call("POST", "/deployments/d1/scans", SCAN, body={"day": hi + 1, "packages": []}, key="s3i4"); res.append(("late scan after new day ok", r[0] == 200, str(r)[:150]))
    for n, p, d in res: print("PASS" if p else "FAIL", n, d)
    sys.exit(0 if all(p for _, p, _ in res) else 1)
