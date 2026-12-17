"""Stage-2 export -> stage-3 import (rows 216, 217).
 record: against a running STAGE-2 service: python3 s2_import.py record out.json
 check : against a running STAGE-3 service: python3 s2_import.py check out.json"""
import sys, json, random
from lib3 import *

def strip(x, drop=("requires", "via")):
    if isinstance(x, dict): return {k: strip(v, drop) for k, v in x.items() if k not in drop}
    if isinstance(x, list): return [strip(v, drop) for v in x]
    return x

def record(path):
    log = []
    def P(p, tok, body, key):
        r = call("POST", p, tok, body, key=key); log.append({"path": p, "tok": tok, "body": body, "key": key, "resp": list(r)}); return r
    rnd = random.Random(11)
    deps = [{"deployment_id": "d%02d" % i, "team_id": "t%d" % (i % 3), "criticality": 1 + i % 5, "windows": [i % 7, (i + 2) % 7]} for i in range(10)]
    st(reset([{"team_id": "t%d" % i, "token": "tt%d" % i} for i in range(3)], deps), 204); n = [0]
    def key(): n[0] += 1; return "S2K%d" % n[0]
    vt = {"plain": lambda k: "1.%d.0" % k, "wren": lambda k: "1.%d.0" % k, "heron": lambda k: "1.%d" % k, "crane": lambda k: "1.%d-1" % k}
    pk = [(e, "lib%d" % i) for i, e in enumerate(["plain", "wren", "heron", "crane", "wren", "heron"])]
    for e, p in pk:
        for k in range(5): P("/releases", FEED, {"package": p, "version": vt[e](k), "day": 0, "ecosystem": e}, key())
    for i in range(10):
        e, p = rnd.choice(pk); lo = rnd.choice([0, 1, None]); hi = rnd.randint(2, 4)
        P("/advisories", FEED, {"advisory_id": "A%02d" % i, "ecosystem": e, "package": p, "ranges": [{"introduced": vt[e](lo) if lo is not None else None, "fixed": vt[e](hi)}], "severity": rnd.choice([20, 45, 75, 95]), "likelihood": 100, "day": 1}, key())
    for d in deps:
        P("/deployments/%s/scans" % d["deployment_id"], SCAN, {"day": 2, "packages": [{"ecosystem": e, "package": p, "version": vt[e](rnd.randint(0, 2))} for e, p in pk if rnd.random() < 0.7]}, key())
    P("/advisories/A03/exploited", FEED, {"day": 4}, key()); P("/deployments/d01/changes", OPS, {"day": 5, "criticality": 5}, key())
    P("/yanks", FEED, {"ecosystem": "wren", "package": "lib1", "version": "1.4.0", "day": 5}, key()); P("/freezes", OPS, {"deployment_id": "d02", "from": 7, "until": 9, "day": 5}, key())
    P("/tokens", OPS, {"role": "feed", "token": "feed-new", "day": 5}, key())
    for day in [7, 8, 9]: P("/plans", OPS, {"day": day, "slots": 4}, "PLAN%d" % day)
    P("/deployments/d02/scans", SCAN, {"day": 10, "packages": [{"ecosystem": "wren", "package": "lib1", "version": "1.3.0"}]}, "SCAN-LAST")
    P("/plans", OPS, {"day": 7, "slots": 2}, "PLAN7B")
    gets = {p: list(call("GET", p, OPS)) for p in ["/exposures?limit=500", "/summary", "/deployments/d01", "/deployments/d02", "/advisories/A03"]}
    code, doc = call("GET", "/_test/export"); eq(code, 200)
    json.dump({"log": log, "gets": gets, "export": doc, "highest": 10}, open(path, "w"))
    print("recorded", len(log), "requests; plans", [l["resp"][0] for l in log if l["path"] == "/plans"])

CUR = {FEED: "feed-new"}
def cur(t): return CUR.get(t, t)

def check(path):
    d = json.load(open(path)); bad = []; hi = d["highest"]
    st(reset([{"team_id": "zz", "token": "zzt"}], [{"deployment_id": "zzd", "team_id": "zz", "criticality": 1, "windows": [0]}], "f", "s", "o"), 204)
    for junk in [{}, {"format": "x"}, [], {"format": d["export"].get("format"), "config": 5}]:
        if call("POST", "/_test/import", body=junk)[0] != 422: bad.append(("foreign doc not 422", junk))
    if call("GET", "/deployments/zzd", "o")[0] != 200: bad.append("state changed by invalid import")
    r = call("POST", "/_test/import", body=d["export"])
    if r[0] != 204: print("FAIL import", r); sys.exit(1)
    for l in d["log"]:
        r = call("POST", l["path"], cur(l["tok"]), l["body"], key=l["key"])
        if list(r) != l["resp"]: bad.append(("replay differs", l["path"], l["key"], l["resp"], list(r)))
    for p, old in d["gets"].items():
        r = list(call("GET", p, OPS))
        if strip(r) != strip(old): bad.append(("GET differs", p, str(old)[:150], str(r)[:150]))
    ex = call("GET", "/exposures?limit=500", OPS)[1]["exposures"]
    for e in ex:
        if e["via"] != [e["package"]]: bad.append(("via should be [own package]", e))
        if "ecosystem" not in e: bad.append("ecosystem lost")
    # as_of floor
    for a in range(0, hi):
        for p in ["/summary?as_of=%d" % a, "/exposures?as_of=%d" % a, "/deployments/d01?as_of=%d" % a]:
            r = call("GET", p, OPS)
            if r[0] != 422: bad.append(("as_of below floor not 422", p, r[0])); break
    for p in ["/summary", "/exposures", "/deployments/d01", "/deployments/d02"]:
        a = call("GET", p + "?as_of=%d" % hi, OPS); b = call("GET", p, OPS)
        if a != b: bad.append(("as_of=floor differs from current", p))
    if call("GET", "/summary?as_of=%d" % (hi + 1), OPS)[0] != 422: bad.append("as_of above highest")
    # release of an imported version again -> already_released (even with requires); new release has requires
    r = post("/releases", "feed-new", {"package": "lib0", "version": "1.0.0", "day": 12, "requires": [req("lib9")]})
    if r[1].get("error", {}).get("code") != "already_released": bad.append(("already_released", r))
    r = post("/releases", "feed-new", {"package": "newlib", "version": "1.0.0", "day": 12}); 
    if r[0] != 201 or r[1]["release"].get("requires") != []: bad.append(("new release", r))
    # quarter continues; as_of beyond now works
    r = post("/plans", OPS, {"day": 14, "slots": 5})
    if r[0] != 201: bad.append(("new plan", r))
    for a in [hi, 12, 14]:
        if call("GET", "/summary?as_of=%d" % a, OPS)[0] != 200: bad.append(("as_of %d" % a))
    # exposures opened before the import keep opened_day/fix_by in as_of=hi
    old = {(e["deployment_id"], e["advisory_id"]): (e["opened_day"], e["fix_by"]) for e in d["gets"]["/exposures?limit=500"][1]["exposures"]}
    now = {(e["deployment_id"], e["advisory_id"]): (e["opened_day"], e["fix_by"]) for e in call("GET", "/exposures?limit=500&as_of=%d" % hi, OPS)[1]["exposures"]}
    if old != now: bad.append("opened_day/fix_by changed")
    # stage-3 own export of an imported state round-trips (floor retained)
    code, doc2 = call("GET", "/_test/export")
    st(reset([{"team_id": "zz", "token": "zzt"}], [{"deployment_id": "zzd", "team_id": "zz", "criticality": 1, "windows": [0]}], "f", "s", "o"), 204)
    if call("POST", "/_test/import", body=doc2)[0] != 204: bad.append("re-import failed")
    if call("GET", "/summary?as_of=%d" % (hi - 1), OPS)[0] != 422: bad.append("floor lost after re-import")
    for l in d["log"]:
        r = call("POST", l["path"], cur(l["tok"]), l["body"], key=l["key"])
        if list(r) != l["resp"]: bad.append(("2nd-gen replay differs", l["path"], l["key"])); break
    print("S2->S3 IMPORT", "PASS" if not bad else "FAIL")
    for b in bad[:10]: print("  ", str(b)[:400])
    sys.exit(1 if bad else 0)

if sys.argv[1] == "record": record(sys.argv[2])
else: check(sys.argv[2])
