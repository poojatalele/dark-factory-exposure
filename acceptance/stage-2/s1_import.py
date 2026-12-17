"""Stage-1 export -> stage-2 import (row 121).
 phase A (against a running STAGE-1 service at PORT): python3 s1_import.py record out.json
 phase B (against a running STAGE-2 service at PORT): python3 s1_import.py check out.json"""
import sys, json, random
from lib2 import *

def strip(x):
    if isinstance(x, dict): return {k: strip(v) for k, v in x.items() if k not in ("ecosystem", "via", "requires")}
    if isinstance(x, list): return [strip(v) for v in x]
    return x

def record(path):
    log = []
    def P(p, tok, body, key):
        r = call("POST", p, tok, body, key=key); log.append({"path": p, "tok": tok, "body": body, "key": key, "resp": list(r)}); return r
    rnd = random.Random(5)
    deps = [{"deployment_id": "d%02d" % i, "team_id": "t%d" % (i % 3), "criticality": 1 + i % 5, "windows": [i % 7, (i + 3) % 7]} for i in range(12)]
    st(reset([{"team_id": "t%d" % i, "token": "tt%d" % i} for i in range(3)], deps), 204)
    n = 0
    def key(): 
        nonlocal n; n += 1; return "S1K%d" % n
    for p in ["libz", "libq", "libm"]:
        for v in ["1.0.0", "1.1.0", "1.2.0", "1.10.0", "2.0.0"]: P("/releases", FEED, {"package": p, "version": v, "day": 0}, key())
    for i in range(10):
        p = rnd.choice(["libz", "libq", "libm"]); lo = rnd.choice(["1.0.0", "1.1.0", None]); hi = rnd.choice(["1.2.0", "1.10.0", "2.0.0"])
        P("/advisories", FEED, {"advisory_id": "A%02d" % i, "package": p, "ranges": [{"introduced": lo, "fixed": hi}], "severity": rnd.choice([20, 45, 75, 95]), "likelihood": 100, "day": 1}, key())
    P("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 1}, "DUPREL")      # refusal recorded
    for d in deps:
        P("/deployments/%s/scans" % d["deployment_id"], SCAN, {"day": 2, "packages": [{"package": p, "version": rnd.choice(["1.0.0", "1.1.0", "1.2.0"])} for p in ["libz", "libq", "libm"] if rnd.random() < 0.8]}, key())
    P("/advisories/A03/exploited", FEED, {"day": 4}, key())
    P("/deployments/d01/changes", OPS, {"day": 5, "criticality": 5, "windows": [1, 2]}, key())
    P("/tokens", OPS, {"role": "feed", "token": "feed-new", "day": 5}, key())
    P("/tokens", OPS, {"team_id": "t1", "token": "tt1-new", "day": 5}, key())
    for day in [7, 8, 9]: P("/plans", OPS, {"day": day, "slots": 4}, "PLAN%d" % day)
    for d in deps[:5]:   # teams carry out the plan: scan newest
        pass
    P("/deployments/d02/scans", SCAN, {"day": 10, "packages": [{"package": "libz", "version": "2.0.0"}]}, "SCAN-LAST")
    P("/plans", OPS, {"day": 7, "slots": 2}, "PLAN7B")      # already_planned/stale refusal recorded
    gets = {}
    for p, tok in [("/exposures?limit=500", OPS), ("/summary", OPS), ("/deployments/d01", OPS), ("/deployments/d02", OPS), ("/advisories/A03", OPS), ("/advisories/A00", OPS)]:
        gets[p] = list(call("GET", p, tok))
    code, doc = call("GET", "/_test/export"); eq(code, 200)
    json.dump({"log": log, "gets": gets, "export": doc}, open(path, "w"))
    print("recorded", len(log), "requests;", sum(1 for l in log if l["resp"][0] == 201), "created; plans:", [l["resp"][0] for l in log if l["path"] == "/plans"])

CUR = {FEED: "feed-new", "tt1": "tt1-new"}
def cur(t): return CUR.get(t, t)

def check(path):
    d = json.load(open(path)); bad = []
    st(reset([{"team_id": "zz", "token": "zzt"}], [{"deployment_id": "zzd", "team_id": "zz", "criticality": 1, "windows": [0]}], "f", "s", "o"), 204)
    # foreign / tampered documents change nothing
    for junk in [{}, {"format": "nope"}, [], "x", {"format": d["export"].get("format"), "config": 5}]:
        r = call("POST", "/_test/import", body=junk)
        if r[0] != 422: bad.append(("foreign doc not 422", junk, r[0]))
    if call("GET", "/deployments/zzd", "o")[0] != 200: bad.append("state changed by invalid import")
    r = call("POST", "/_test/import", body=d["export"])
    if r[0] != 204: print("FAIL import status", r); sys.exit(1)
    # exact replays
    for l in d["log"]:
        r = call("POST", l["path"], cur(l["tok"]), l["body"], key=l["key"])
        if list(r) != l["resp"]:
            # the old feed/team token rotated by a recorded request may now be 401? replays are recognised per caller: caller keeps keys across token
            bad.append(("replay differs", l["path"], l["key"], l["resp"], list(r)))
    # reads: equal after stripping ecosystem; ecosystem == plain wherever present
    for p, old in d["gets"].items():
        tok = OPS; r = list(call("GET", p, tok))
        if strip(r) != strip(old): bad.append(("GET differs", p, str(old)[:200], str(r)[:200]))
        if "ecosystem" not in json.dumps(r) and old[0] == 200 and ("package" in json.dumps(r)): bad.append(("no ecosystem field", p))
    for e in call("GET", "/exposures?limit=500", OPS)[1]["exposures"]:
        if e["ecosystem"] != "plain": bad.append(("not plain", e))
    # old tokens dead, new tokens work, token history kept
    if call("GET", "/summary", OPS)[0] != 200: bad.append("ops token lost")
    if post("/releases", FEED, {"package": "libz", "version": "9.0.0", "day": 20})[0] != 401: bad.append("old feed token should be dead")
    r = post("/releases", "feed-new", {"package": "libz", "version": "9.0.0", "day": 20}); 
    if r[0] != 201 or r[1]["release"]["ecosystem"] != "plain": bad.append(("new feed token", r))
    r = post("/tokens", OPS, {"role": "scanner", "token": FEED, "day": 20})
    if r[0] != 409: bad.append(("token history", r))
    # highest day kept (10 + new 20); stale
    r = post("/releases", "feed-new", {"package": "libz", "version": "9.1.0", "day": 12})
    if r[1].get("error", {}).get("code") != "stale_time": bad.append(("highest day", r))
    # quarter continues: exposures keep opened_day / fix_by; new plan works, stage-1 plan days still planned
    r = post("/plans", OPS, {"day": 8, "slots": 1})
    if r[1].get("error", {}).get("code") != "stale_time": bad.append(("plan day 8", r))
    r = post("/plans", OPS, {"day": 21, "slots": 5})
    if r[0] != 201: bad.append(("new plan", r))
    else:
        for u in r[1]["plan"]["upgrades"]:
            if u["ecosystem"] != "plain": bad.append(("plan eco", u))
    # exposure arithmetic continues: summary risk matches recomputation from exposures
    ex = call("GET", "/exposures?limit=500", OPS)[1]["exposures"]; s = call("GET", "/summary", OPS)[1]
    if s["open_exposures"] != len(ex): bad.append(("summary count", s, len(ex)))
    # second-generation: export of stage-2 and import again keeps replays
    code, doc2 = call("GET", "/_test/export")
    st(reset([{"team_id": "zz", "token": "zzt"}], [{"deployment_id": "zzd", "team_id": "zz", "criticality": 1, "windows": [0]}], "f", "s", "o"), 204)
    if call("POST", "/_test/import", body=doc2)[0] != 204: bad.append("re-import of stage-2 export failed")
    for l in d["log"]:
        r = call("POST", l["path"], cur(l["tok"]), l["body"], key=l["key"])
        if list(r) != l["resp"]: bad.append(("2nd-gen replay differs", l["path"], l["key"], l["resp"], list(r))); break
    print("S1->S2 IMPORT", "PASS" if not bad else "FAIL")
    for b in bad[:12]: print("  ", str(b)[:400])
    sys.exit(1 if bad else 0)

if sys.argv[1] == "record": record(sys.argv[2])
else: check(sys.argv[2])
