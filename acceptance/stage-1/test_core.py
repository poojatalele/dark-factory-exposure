import json, threading, sys
from lib import *

def fresh():
    st(reset(), 204, "reset")

@test("2,20")
def t_health_noauth():
    st(call("GET", "/health"), 200)

@test("19")
def t_reset_validation():
    fresh()
    rel("libz", "1.0.0")
    bad = [
        {"teams": [], "deployments": [], "feed_token": "a", "scanner_token": "b"},
        {"teams": [], "deployments": [], "feed_token": "a", "scanner_token": "b", "ops_token": "c", "x": 1},
        {"teams": [{"team_id": "t", "token": "a"}], "deployments": [], "feed_token": "a", "scanner_token": "b", "ops_token": "c"},
        {"teams": [{"team_id": "t", "token": "x"}, {"team_id": "t", "token": "y"}], "deployments": [], "feed_token": "a", "scanner_token": "b", "ops_token": "c"},
        {"teams": [{"team_id": "t", "token": "x", "z": 1}], "deployments": [], "feed_token": "a", "scanner_token": "b", "ops_token": "c"},
        {"teams": [{"team_id": "t", "token": ""}], "deployments": [], "feed_token": "a", "scanner_token": "b", "ops_token": "c"},
        {"teams": [{"team_id": "t", "token": "x"}], "deployments": [{"deployment_id": "d", "team_id": "nope", "criticality": 1, "windows": [0]}], "feed_token": "a", "scanner_token": "b", "ops_token": "c"},
    ]
    for crit, win in [(0, [0]), (6, [0]), (True, [0]), (1, []), (1, [7]), (1, [0, 0]), (1, [-1]), (1, "0")]:
        bad.append({"teams": [{"team_id": "t", "token": "x"}], "deployments": [{"deployment_id": "d", "team_id": "t", "criticality": crit, "windows": win}], "feed_token": "a", "scanner_token": "b", "ops_token": "c"})
    bad.append({"teams": [{"team_id": "t", "token": "x"}], "deployments": [{"deployment_id": "d", "team_id": "t", "criticality": 1, "windows": [0], "extra": 1}], "feed_token": "a", "scanner_token": "b", "ops_token": "c"})
    for b in bad:
        err(call("POST", "/_test/reset", body=b), "validation_failed", 422, json.dumps(b)[:120])
    # nothing changed
    st(call("GET", "/deployments/d1", OPS), 200, "state kept after invalid resets")
    ok(call("GET", "/deployments/d1", OPS)[1]["deployment"]["team_id"] == "t1")
    err(call("POST", "/_test/reset", raw="not json"), "validation_failed", 422)
    err(call("POST", "/_test/reset", raw="[]"), "validation_failed", 422)

@test("19")
def t_reset_clears_everything():
    fresh(); rel("libz", "1.0.0"); adv("A1", "libz", [R(None, None)])
    scan("d1", [("libz", "1.0.0")], 1)
    st(post("/plans", OPS, {"day": 3, "slots": 1}), 201)
    fresh()
    eq(exps()[1], {"exposures": [], "has_more": False})
    eq(call("GET", "/summary", OPS)[1]["day"], 0)
    err(call("GET", "/advisories/A1", OPS), "not_found", 404)
    err(scan("d1", [("libz", "1.0.0")], 0), "unknown_release", 409)
    st(post("/plans", OPS, {"day": 3, "slots": 1}), 201, "plan day free after reset")
    ok(call("GET", "/deployments/d1", OPS)[1]["deployment"]["last_scan_day"] is None)

@test("21,22")
def t_auth_401():
    fresh()
    for m, p in [("GET", "/deployments/d1"), ("GET", "/exposures"), ("GET", "/summary"), ("GET", "/advisories/A1"),
                 ("POST", "/releases"), ("POST", "/plans")]:
        for h in [None, "", "nope"]:
            r = call(m, p, h, body={} if m == "POST" else None, key=k() if m == "POST" else None)
            err(r, "unauthenticated", 401, m + p + repr(h))
    r = call("GET", "/summary", headers={"Authorization": "Basic abc"})
    err(r, "unauthenticated", 401, "basic scheme")

@test("22,23")
def t_permission_matrix():
    fresh(); rel("libz", "1.0.0"); adv("A1", "libz", [R(None, None)])
    T1, T2 = "tt1", "tt2"
    body = {"day": 1}
    cases = {
        # endpoint: (method, path, body, allowed token list)
        "rel": ("POST", "/releases", {"package": "p", "version": "1.0.0", "day": 1}, [FEED]),
        "adv": ("POST", "/advisories", {"advisory_id": "Z", "package": "p", "ranges": [R(None, None)], "severity": 1, "likelihood": 1, "day": 1}, [FEED]),
        "expl": ("POST", "/advisories/A1/exploited", {"day": 1}, [FEED]),
        "scan": ("POST", "/deployments/d1/scans", {"day": 1, "packages": []}, [SCAN]),
        "chg": ("POST", "/deployments/d1/changes", {"day": 1, "criticality": 2}, [OPS]),
        "tok": ("POST", "/tokens", {"role": "feed", "token": "feed-new", "day": 1}, [OPS]),
        "plan": ("POST", "/plans", {"day": 1, "slots": 1}, [OPS]),
        "gdep": ("GET", "/deployments/d1", None, [OPS, T1]),
        "gexp": ("GET", "/exposures", None, [OPS, T1, T2]),
        "gadv": ("GET", "/advisories/A1", None, [OPS]),
        "gsum": ("GET", "/summary", None, [OPS]),
    }
    allt = [FEED, SCAN, OPS, T1, T2]
    for name, (m, p, b, allowed) in cases.items():
        for t in allt:
            if t in allowed or (name == "gdep" and t in (T1, T2)): continue
            r = call(m, p, t, body=b, key=k() if m == "POST" else None)
            err(r, "forbidden", 403, "%s with %s" % (name, t))
    # team2 to team1's deployment: 404 not 403; precedes 422 body
    err(call("GET", "/deployments/d1", T2), "not_found", 404)
    err(call("GET", "/exposures?deployment_id=d1", T2), "not_found", 404)
    err(call("GET", "/exposures?deployment_id=nope", T1), "not_found", 404)
    # permission precedes path-404 and body-422
    err(call("POST", "/deployments/nope/scans", FEED, body={"bad": 1}, key=k()), "forbidden", 403)
    err(call("POST", "/advisories/nope/exploited", SCAN, body={}, key=k()), "forbidden", 403)
    # path 404 precedes body 422
    err(call("POST", "/deployments/nope/scans", SCAN, body={"bad": 1}, key=k()), "not_found", 404)
    err(call("POST", "/advisories/nope/exploited", FEED, body={"bad": 1}, key=k()), "not_found", 404)
    err(call("GET", "/deployments/nope", OPS), "not_found", 404)
    err(call("GET", "/advisories/nope", OPS), "not_found", 404)
    # team sees only own exposures
    scan("d1", [("libz", "1.0.0")], 1); scan("d2", [("libz", "1.0.0")], 1)
    eq([e["deployment_id"] for e in exps(T1)[1]["exposures"]], ["d1"])
    eq([e["deployment_id"] for e in exps(T2)[1]["exposures"]], ["d2"])
    eq([e["deployment_id"] for e in exps()[1]["exposures"]], ["d1", "d2"])

@test("7,8,9")
def t_day_validation_and_stale():
    fresh()
    for d in [-1, 1.5, "3", None, True]:
        err(post("/releases", FEED, {"package": "p", "version": "1.0.0", "day": d}), "validation_failed", 422, repr(d))
    err(post("/releases", FEED, {"package": "p", "version": "1.0.0"}), "validation_failed", 422)
    st(rel("p", "1.0.0", 10), 201)
    err(rel("p", "1.1.0", 9), "stale_time", 409)
    st(rel("p", "1.1.0", 10), 201, "equal day ok")
    # refusal does not raise day: already_released at day 50 must not raise highest day
    err(rel("p", "1.1.0", 50), "already_released", 409)
    st(rel("p", "1.2.0", 11), 201, "day 50 refusal did not raise highest")
    # stale before state errors
    err(rel("p", "1.1.0", 5), "stale_time", 409, "stale precedes already_released")
    eq(call("GET", "/summary", OPS)[1]["day"], 11)
    # validation refusal doesn't raise
    err(post("/releases", FEED, {"package": "BAD", "version": "1.0.0", "day": 99}), "validation_failed", 422)
    eq(call("GET", "/summary", OPS)[1]["day"], 11)
    # 422 precedes stale
    err(post("/releases", FEED, {"package": "BAD", "version": "1.0.0", "day": 1}), "validation_failed", 422)

@test("11,12,14")
def t_versions_names():
    fresh()
    for v in ["1.0", "1.0.0.0", "01.0.0", "1.00.0", "1.0.-1", "a.b.c", "1.0.0-rc", "1.0.0 ", "1234567890.0.0", "", "v1.0.0", "1..0", 1, None]:
        err(rel("p", v), "validation_failed", 422, repr(v))
    st(rel("p", "0.0.0"), 201); st(rel("p", "999999999.999999999.999999999"), 201)
    for p in ["", "A", "-a", "a_b", "a" * 65, "a b", None, 5]:
        err(rel(p, "1.0.0"), "validation_failed", 422, repr(p))
    st(rel("a" * 64, "1.0.0"), 201); st(rel("0a-b", "1.0.0"), 201)
    # numeric comparison: 1.10.0 newer than 1.9.0
    st(rel("q", "1.9.0"), 201); st(rel("q", "1.10.0"), 201)
    st(adv("A", "q", [R("1.9.0", "1.10.0")]), 201)
    scan("d1", [("q", "1.9.0")], 0)
    eq(len(exps()[1]["exposures"]), 1, "1.9.0 inside [1.9.0,1.10.0)")
    scan("d1", [("q", "1.10.0")], 0)
    eq(len(exps()[1]["exposures"]), 0, "1.10.0 not inside")

@test("13,26")
def t_advisory_validation():
    fresh()
    good = {"advisory_id": "A1", "package": "libz", "ranges": [R("1.0.0", "1.2.0")], "severity": 75, "likelihood": 120, "day": 3}
    def mod(**kw):
        b = dict(good); b.update(kw); return b
    cases = [mod(ranges=[]), mod(ranges=[R(None, None)] * 11), mod(ranges=[R("1.2.0", "1.0.0")]), mod(ranges=[R("1.0.0", "1.0.0")]),
             mod(ranges=[{"introduced": "1.0.0"}]), mod(ranges=[{"introduced": "1.0.0", "fixed": None, "x": 1}]),
             mod(ranges=[R("1.0", None)]), mod(ranges="x"), mod(severity=101), mod(severity=-1), mod(severity=1.5), mod(severity=True),
             mod(likelihood=1001), mod(likelihood=-1), mod(advisory_id="a b"), mod(advisory_id=""), mod(advisory_id="x" * 65), mod(package="Bad"),
             mod(extra=1)]
    for b in cases: err(post("/advisories", FEED, b), "validation_failed", 422, json.dumps(b)[:140])
    eq(call("GET", "/advisories/A1", OPS)[0], 404, "none created")
    r = st(post("/advisories", FEED, good), 201)
    eq(r, {"advisory": {"advisory_id": "A1", "package": "libz", "ranges": [R("1.0.0", "1.2.0")], "severity": 75, "likelihood": 120, "published_day": 3, "exploited_day": None}})
    err(post("/advisories", FEED, good), "already_exists", 409)
    st(post("/advisories", FEED, mod(advisory_id="A2", ranges=[R(None, None)] * 10)), 201, "10 ranges ok; unreleased package ok")
    st(post("/advisories", FEED, mod(advisory_id="A3", ranges=[R(None, "1.0.0"), R("2.0.0", None)], severity=0, likelihood=0)), 201)
    eq(st(call("GET", "/advisories/A1", OPS), 200)["advisory"]["published_day"], 3)

@test("25")
def t_releases():
    fresh()
    r = st(rel("libz", "1.2.0", 0), 201)
    eq(r, {"release": {"package": "libz", "version": "1.2.0", "day": 0}})
    err(rel("libz", "1.2.0", 1), "already_released", 409)
    st(rel("libz", "1.2.1", 1), 201)
    err(post("/releases", FEED, {"package": "libz", "version": "1.3.0", "day": 1, "x": 1}), "validation_failed", 422)
    err(call("POST", "/releases", FEED, raw="{bad", key=k()), "validation_failed", 422)
    err(call("POST", "/releases", FEED, raw="[1]", key=k()), "validation_failed", 422)

@test("27")
def t_exploited():
    fresh()
    adv("A1", "libz", [R(None, None)], day=2)
    r = st(post("/advisories/A1/exploited", FEED, {"day": 9}), 200)
    eq(r["advisory"]["exploited_day"], 9)
    err(post("/advisories/A1/exploited", FEED, {"day": 10}), "already_exploited", 409)
    err(post("/advisories/Q/exploited", FEED, {"day": 10}), "not_found", 404)
    err(post("/advisories/A1/exploited", FEED, {"day": 10, "x": 1}), "validation_failed", 422)
    eq(call("GET", "/advisories/A1", OPS)[1]["advisory"]["exploited_day"], 9)

@test("29,30")
def t_scans():
    fresh(); rel("a", "1.0.0"); rel("b", "2.0.0"); rel("a", "1.1.0")
    d = st(call("GET", "/deployments/d1", OPS), 200)["deployment"]
    eq(d, {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3], "packages": [], "last_scan_day": None})
    r = st(scan("d1", [("b", "2.0.0"), ("a", "1.0.0")], 4), 200)["deployment"]
    eq(r["packages"], [{"package": "a", "version": "1.0.0"}, {"package": "b", "version": "2.0.0"}])
    eq(r["last_scan_day"], 4)
    eq(call("GET", "/deployments/d1", "tt1")[1]["deployment"], r)
    err(scan("d1", [("a", "1.0.0"), ("a", "1.1.0")], 5), "validation_failed", 422, "duplicate pkg")
    err(scan("d1", [("a", "9.9.9")], 5), "unknown_release", 409)
    err(scan("d1", [("zz", "1.0.0")], 5), "unknown_release", 409)
    err(post("/deployments/d1/scans", SCAN, {"day": 5, "packages": [{"package": "a", "version": "1.0.0", "x": 1}]}), "validation_failed", 422)
    err(post("/deployments/d1/scans", SCAN, {"day": 5, "packages": [{"package": "a"}]}), "validation_failed", 422)
    err(post("/deployments/d1/scans", SCAN, {"day": 5}), "validation_failed", 422)
    err(post("/deployments/d1/scans", SCAN, {"day": 5, "packages": "x"}), "validation_failed", 422)
    eq(call("GET", "/deployments/d1", OPS)[1]["deployment"]["last_scan_day"], 4, "failed scans changed nothing")
    err(scan("d1", [], 2), "stale_time", 409)
    err(scan("d1", [("a", "9.9.9")], 2), "stale_time", 409, "stale before unknown_release")
    r = st(scan("d1", [], 6), 200)["deployment"]
    eq((r["packages"], r["last_scan_day"]), ([], 6))

@test("31")
def t_changes():
    fresh()
    r = st(post("/deployments/d1/changes", OPS, {"day": 2, "criticality": 5, "windows": [1, 4]}), 200)["deployment"]
    eq((r["criticality"], r["windows"]), (5, [1, 4]))
    r = st(post("/deployments/d1/changes", OPS, {"day": 3, "windows": [6]}), 200)["deployment"]
    eq((r["criticality"], r["windows"]), (5, [6]))
    for b in [{"day": 3}, {"day": 3, "criticality": 0}, {"day": 3, "criticality": 6}, {"day": 3, "windows": []}, {"day": 3, "windows": [1, 1]},
              {"day": 3, "windows": [7]}, {"day": 3, "criticality": 2, "x": 1}, {"criticality": 2}, {"day": 3, "criticality": "2"}]:
        err(post("/deployments/d1/changes", OPS, b), "validation_failed", 422, json.dumps(b))
    err(post("/deployments/d1/changes", OPS, {"day": 1, "criticality": 2}), "stale_time", 409)
    err(post("/deployments/nope/changes", OPS, {"day": 9, "criticality": 2}), "not_found", 404)
    eq(call("GET", "/deployments/d1", "tt1")[1]["deployment"]["criticality"], 5)

def expo_setup():
    fresh(); rel("libz", "1.0.0"); rel("libz", "1.2.0"); rel("libz", "1.3.0")

@test("32,33,34,35")
def t_exposure_lifecycle():
    expo_setup()
    scan("d1", [("libz", "1.0.0")], 4)
    st(adv("A1", "libz", [R("1.0.0", "1.2.0")], sev=75, day=5), 201)
    e = exps()[1]["exposures"]
    eq(e, [{"deployment_id": "d1", "advisory_id": "A1", "package": "libz", "version": "1.0.0", "opened_day": 5, "fix_by": 35, "exploited": False, "overdue": False}], "opened by publication")
    # a scan staying exposed keeps same exposure, version updates
    st(adv("A2", "libz", [R(None, None)], sev=95, day=6), 201)
    rel("libz", "1.1.0", 7)
    scan("d1", [("libz", "1.1.0")], 8)
    e = {x["advisory_id"]: x for x in exps()[1]["exposures"]}
    eq(e["A1"]["opened_day"], 5); eq(e["A1"]["version"], "1.1.0"); eq(e["A1"]["fix_by"], 35)
    eq(e["A2"]["opened_day"], 6); eq(e["A2"]["fix_by"], 13)
    # fixed: closes
    scan("d1", [("libz", "1.2.0")], 9)
    eq([x["advisory_id"] for x in exps()[1]["exposures"]], ["A2"])
    # re-enter: new exposure with new opened_day
    scan("d1", [("libz", "1.0.0")], 20)
    e = {x["advisory_id"]: x for x in exps()[1]["exposures"]}
    eq(e["A1"]["opened_day"], 20); eq(e["A1"]["fix_by"], 50)
    eq(e["A2"]["opened_day"], 6, "A2 stayed open across scans")
    # empty scan closes all
    scan("d1", [], 21)
    eq(exps()[1]["exposures"], [])
    eq(call("GET", "/summary", OPS)[1], {"day": 21, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})

@test("34")
def t_fix_by_buckets():
    expo_setup(); scan("d1", [("libz", "1.0.0")], 10)
    for i, (sev, add) in enumerate([(100, 7), (90, 7), (89, 30), (70, 30), (69, 90), (40, 90), (39, 180), (0, 180)]):
        adv("S%d" % i, "libz", [R(None, None)], sev=sev, day=10)
    e = {x["advisory_id"]: x["fix_by"] for x in exps()[1]["exposures"]}
    for i, (sev, add) in enumerate([(100, 7), (90, 7), (89, 30), (70, 30), (69, 90), (40, 90), (39, 180), (0, 180)]):
        eq(e["S%d" % i], 10 + add, "sev %d" % sev)

@test("34,35,42,43")
def t_overdue_exploited_risk():
    expo_setup(); scan("d1", [("libz", "1.0.0")], 0)
    adv("A1", "libz", [R(None, None)], sev=95, day=0)    # fix_by 7
    adv("A2", "libz", [R(None, None)], sev=50, day=0)    # fix_by 90
    s = call("GET", "/summary", OPS)[1]
    eq(s, {"day": 0, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": 3 * 95 + 3 * 50})
    st(post("/advisories/A2/exploited", FEED, {"day": 5}), 200)
    s = call("GET", "/summary", OPS)[1]
    eq(s["exploited_open"], 1); eq(s["risk"], 3 * 95 + 3 * 50 * 10, "risk day 5")
    # move day to 7: not overdue yet (7 > 7 false)
    st(post("/deployments/d1/changes", OPS, {"day": 7, "criticality": 4}), 200)
    s = call("GET", "/summary", OPS)[1]
    eq((s["day"], s["overdue"]), (7, 0)); eq(s["risk"], 4 * 95 + 4 * 50 * 10, "crit change applies")
    st(post("/deployments/d1/changes", OPS, {"day": 8, "criticality": 4}), 200)
    s = call("GET", "/summary", OPS)[1]
    eq(s["overdue"], 1); eq(s["risk"], 4 * 95 * 5 + 4 * 50 * 10)
    e = {x["advisory_id"]: x for x in exps()[1]["exposures"]}
    eq((e["A1"]["overdue"], e["A1"]["exploited"], e["A2"]["overdue"], e["A2"]["exploited"]), (True, False, False, True))
    # exploit flagged before open: exploited true at open
    adv("A3", "libz", [R(None, None)], sev=10, day=9)
    st(post("/advisories/A3/exploited", FEED, {"day": 9}), 200)
    e = {x["advisory_id"]: x for x in exps()[1]["exposures"]}
    eq(e["A3"]["exploited"], True)
    # window plan day used by weights: future-dated exploited not applicable (flagged day == request day)
    # exploited_day <= d : flag at 9, still day 9 => x10
    s = call("GET", "/summary", OPS)[1]
    eq(s["risk"], 4 * 95 * 5 + 4 * 50 * 10 + 4 * 10 * 10)

@test("36,37")
def t_exposure_paging():
    deps = [{"deployment_id": "d%02d" % i, "team_id": "t1", "criticality": 1, "windows": [0]} for i in range(6)]
    fresh_d = reset(deployments=deps); st(fresh_d, 204)
    rel("p", "1.0.0")
    for a in ["B", "A", "C"]: adv(a, "p", [R(None, None)])
    for d in deps: scan(d["deployment_id"], [("p", "1.0.0")], 1)
    allx = [(e["deployment_id"], e["advisory_id"]) for e in exps()[1]["exposures"]]
    eq(len(allx), 18); eq(allx, sorted(allx), "sorted")
    seen = []; after = None
    while True:
        q = "?limit=4" + ("&after=" + after if after else "")
        r = st(exps("tt1", q), 200)
        seen += [(e["deployment_id"], e["advisory_id"]) for e in r["exposures"]]
        if not r["has_more"]: break
        after = "%s/%s" % seen[-1]
    eq(seen, allx, "paging gives each once")
    r = st(exps(q="?limit=18"), 200); eq(r["has_more"], False)
    r = st(exps(q="?limit=17"), 200); eq(r["has_more"], True)
    eq(len(st(exps(q="?deployment_id=d03"), 200)["exposures"]), 3)
    r = st(exps(q="?after=d02/B"), 200)
    eq((r["exposures"][0]["deployment_id"], r["exposures"][0]["advisory_id"]), ("d02", "C"))
    r = st(exps(q="?after=d02/BB"), 200); eq(r["exposures"][0]["advisory_id"], "C", "after need not exist")
    for q in ["?limit=0", "?limit=501", "?limit=x", "?after=abc", "?after=a/b/c", "?after=/b", "?after=a/", "?limit="]:
        err(exps(q=q), "validation_failed", 422, q)
    eq(len(st(exps(q="?limit=500"), 200)["exposures"]), 18)
    err(exps(q="?deployment_id=zz&limit=0"), "not_found", 404, "404 before 422")
    err(call("GET", "/exposures", FEED), "forbidden", 403); err(call("GET", "/exposures", SCAN), "forbidden", 403)
    st(call("GET", "/exposures?limit=2", OPS), 200)
    # default limit 100
    # string ordering: "d10" vs "d2"
    
@test("14,36")
def t_string_order():
    deps = [{"deployment_id": i, "team_id": "t1", "criticality": 1, "windows": [0]} for i in ["d10", "d2", "D1", "d-1", "d_1"]]
    st(reset(deployments=deps), 204); rel("p", "1.0.0"); adv("a2", "p", [R(None, None)]); adv("A3", "p", [R(None, None)])
    for d in deps: scan(d["deployment_id"], [("p", "1.0.0")], 0)
    got = [(e["deployment_id"], e["advisory_id"]) for e in exps()[1]["exposures"]]
    want = sorted((d["deployment_id"], a) for d in deps for a in ["a2", "A3"])
    eq(got, want)

@test("39,40,38")
def t_plan_rules():
    deps = [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 5, "windows": [1]},
            {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": [0]}]
    st(reset(deployments=deps), 204)
    for v in ["1.0.0", "1.1.0", "1.2.0", "2.0.0"]: rel("libz", v)
    rel("other", "1.0.0"); rel("other", "1.1.0")
    adv("A1", "libz", [R(None, "1.2.0")], sev=80)
    adv("A2", "libz", [R("1.1.0", "2.0.0")], sev=60)   # 1.2.0 still in A2
    adv("A3", "other", [R(None, "1.1.0")], sev=30)
    scan("d1", [("libz", "1.0.0"), ("other", "1.0.0")], 1)
    scan("d2", [("libz", "1.0.0")], 1)
    scan("d3", [("libz", "1.1.0")], 1)
    # day 7: 7 mod 7 = 0 -> d1, d3 only
    r = st(post("/plans", OPS, {"day": 7, "slots": 10}), 201)["plan"]
    eq((r["day"], r["slots"]), (7, 10))
    ups = r["upgrades"]
    keys = [(u["deployment_id"], u["package"]) for u in ups]
    eq(len(keys), len(set(keys)), "<=1 per dep+pkg")
    ok(all(u["deployment_id"] in ("d1", "d3") for u in ups), "windows")
    byk = {(u["deployment_id"], u["package"]): u["version"] for u in ups}
    # d1 libz: needs version outside A1 and not worse; 2.0.0 closes both (A1,A2). 1.2.0 closes A1 only (A2 [1.1.0,2.0.0) contains it) but A2 for 1.0.0 not open
    ok(("d1", "libz") in byk and byk[("d1", "libz")] in ("1.2.0", "2.0.0"), "d1 libz upgrade %r" % byk)
    ok(("d1", "other") in byk and byk[("d1", "other")] == "1.1.0", "d1 other")
    ok(("d3", "libz") in byk and byk[("d3", "libz")] in ("1.2.0", "2.0.0"), "d3 libz closing upgrade")
    eq(len(ups), 3, "rule 4: all closable closed with slots 10")
    # idempotent replay vs second plan same day
    err(post("/plans", OPS, {"day": 7, "slots": 3}), "already_planned", 409)
    # plan changes nothing runs
    eq(call("GET", "/deployments/d1", OPS)[1]["deployment"]["packages"], [{"package": "libz", "version": "1.0.0"}, {"package": "other", "version": "1.0.0"}])
    # slots limit
    r = st(post("/plans", OPS, {"day": 14, "slots": 1}), 201)["plan"]; eq(len(r["upgrades"]), 1, "slots=1 fills with 1 (rule 4)")
    r = st(post("/plans", OPS, {"day": 21, "slots": 0}), 201)["plan"]; eq(r["upgrades"], [])
    for b in [{"day": 30, "slots": -1}, {"day": 30, "slots": 1001}, {"day": 30, "slots": 1.0}, {"day": 30}, {"slots": 1}, {"day": 30, "slots": 1, "x": 1}, {"day": 30, "slots": True}]:
        err(post("/plans", OPS, b), "validation_failed", 422, json.dumps(b))
    st(post("/plans", OPS, {"day": 30, "slots": 1000}), 201)
    err(post("/plans", OPS, {"day": 29, "slots": 1}), "stale_time", 409)
    # after a plan with day 30, highest day is 30
    eq(call("GET", "/summary", OPS)[1]["day"], 30)

@test("39,40")
def t_plan_no_useless_upgrades():
    st(reset(), 204)
    rel("p", "1.0.0"); rel("p", "1.1.0"); rel("q", "1.0.0")
    adv("A", "p", [R(None, "1.1.0")])
    scan("d1", [("p", "1.1.0"), ("q", "1.0.0")], 0)  # not exposed to anything
    r = st(post("/plans", OPS, {"day": 0, "slots": 5}), 201)["plan"]
    eq(r["upgrades"], [], "no exposure closed -> no upgrade (nothing to close)")
    # exposed but no newer version closes it
    scan("d1", [("p", "1.0.0")], 1)
    rel("p", "1.0.5", 1)  # still in A range
    r = st(post("/plans", OPS, {"day": 7, "slots": 5}), 201)["plan"]
    eq([u["version"] for u in r["upgrades"]], ["1.1.0"], "must pick closing version, not 1.0.5")

@test("38")
def t_plan_range_open_ended():
    st(reset(), 204); rel("p", "1.0.0"); rel("p", "2.0.0")
    adv("A", "p", [R(None, None)])
    scan("d1", [("p", "1.0.0")], 0)
    r = st(post("/plans", OPS, {"day": 0, "slots": 5}), 201)["plan"]
    eq(r["upgrades"], [], "range covers everything: nothing closes")
    scan("d1", [("p", "1.0.0")], 1)
    r = st(call("GET", "/exposures", OPS), 200); eq(len(r["exposures"]), 1)

@test("44,45,46,47")
def t_idempotency():
    fresh()
    err(call("POST", "/releases", FEED, body={"package": "p", "version": "1.0.0", "day": 0}), "validation_failed", 422, "no key")
    err(call("POST", "/releases", FEED, body={"package": "p", "version": "1.0.0", "day": 0}, key=""), "validation_failed", 422, "empty key")
    err(post("/releases", FEED, {"package": "p", "version": "1.0.0", "day": 0}, key="x" * 201), "validation_failed", 422, "201 key")
    st(post("/releases", FEED, {"package": "p", "version": "1.0.0", "day": 0}, key="y" * 200), 201, "200 ok")
    b = {"package": "p", "version": "1.1.0", "day": 5}
    r1 = post("/releases", FEED, b, key="K1"); st(r1, 201)
    r2 = post("/releases", FEED, dict(reversed(list(b.items()))), key="K1"); eq(r2, r1, "replay same")
    err(post("/releases", FEED, dict(b, version="1.2.0"), key="K1"), "idempotency_key_reuse", 409)
    err(post("/advisories", FEED, {"advisory_id": "A", "package": "p", "ranges": [R(None, None)], "severity": 1, "likelihood": 1, "day": 5}, key="K1"), "idempotency_key_reuse", 409, "diff path")
    # replay of a request now stale
    st(rel("p", "1.3.0", 20), 201)
    eq(post("/releases", FEED, b, key="K1"), r1, "stale replay returns first response")
    # replay of refusal
    ref1 = post("/releases", FEED, {"package": "p", "version": "1.3.0", "day": 20}, key="K2"); err(ref1, "already_released", 409)
    rel("p", "1.4.0", 21)
    eq(post("/releases", FEED, {"package": "p", "version": "1.3.0", "day": 20}, key="K2"), ref1, "refusal replay (also stale)")
    s1 = post("/releases", FEED, {"package": "p", "version": "1.5.0", "day": 2}, key="K3"); err(s1, "stale_time", 409)
    eq(post("/releases", FEED, {"package": "p", "version": "1.5.0", "day": 2}, key="K3"), s1)
    # not stored: 422 decided before key
    err(post("/releases", FEED, {"package": "BAD", "version": "1.0.0", "day": 30}, key="K4"), "validation_failed", 422)
    st(post("/releases", FEED, {"package": "p", "version": "1.6.0", "day": 30}, key="K4"), 201, "key K4 reusable after 422")
    # keys scoped to caller: same key by scanner independent
    st(scan("d1", [], 30) if False else post("/deployments/d1/scans", SCAN, {"day": 30, "packages": []}, key="K1"), 200, "other caller same key independent")
    # scan replay doesn't reapply
    st(post("/releases", FEED, {"package": "q", "version": "1.0.0", "day": 31}, key="K5"), 201)
    sc = post("/deployments/d1/scans", SCAN, {"day": 31, "packages": [{"package": "q", "version": "1.0.0"}]}, key="K6"); st(sc, 200)
    scan("d1", [], 32)
    eq(post("/deployments/d1/scans", SCAN, {"day": 31, "packages": [{"package": "q", "version": "1.0.0"}]}, key="K6"), sc)
    eq(call("GET", "/deployments/d1", OPS)[1]["deployment"]["packages"], [], "replayed scan not re-applied")
    # plans replay
    p1 = post("/plans", OPS, {"day": 40, "slots": 2}, key="KP"); st(p1, 201)
    eq(post("/plans", OPS, {"day": 40, "slots": 2}, key="KP"), p1)
    err(post("/plans", OPS, {"day": 40, "slots": 3}, key="KP2"), "already_planned", 409)
    err(post("/plans", OPS, {"day": 40, "slots": 3}, key="KP"), "idempotency_key_reuse", 409)
    # exploited / advisories / changes replays
    adv("AX", "p", [R(None, None)], day=40)
    e1 = post("/advisories/AX/exploited", FEED, {"day": 41}, key="KE"); st(e1, 200)
    eq(post("/advisories/AX/exploited", FEED, {"day": 41}, key="KE"), e1)
    c1 = post("/deployments/d1/changes", OPS, {"day": 42, "criticality": 4}, key="KC"); st(c1, 200)
    post("/deployments/d1/changes", OPS, {"day": 43, "criticality": 2})
    eq(post("/deployments/d1/changes", OPS, {"day": 42, "criticality": 4}, key="KC"), c1)
    eq(call("GET", "/deployments/d1", OPS)[1]["deployment"]["criticality"], 2)
    err(post("/deployments/d2/changes", OPS, {"day": 42, "criticality": 4}, key="KC"), "idempotency_key_reuse", 409, "diff path param")

@test("24,47")
def t_tokens():
    fresh()
    r = st(post("/tokens", OPS, {"role": "feed", "token": "feed-2", "day": 0}), 200)
    eq(r, {"token": {"role": "feed", "day": 0}})
    err(call("POST", "/releases", FEED, body={"package": "p", "version": "1.0.0", "day": 0}, key=k()), "unauthenticated", 401, "old token")
    st(post("/releases", "feed-2", {"package": "p", "version": "1.0.0", "day": 0}), 201)
    r = st(post("/tokens", OPS, {"team_id": "t1", "token": "tt1b", "day": 3}), 200)
    eq(r, {"token": {"team_id": "t1", "day": 3}})
    err(call("GET", "/deployments/d1", "tt1"), "unauthenticated", 401)
    st(call("GET", "/deployments/d1", "tt1b"), 200)
    for t in [FEED, "feed-2", SCAN, OPS, "tt1", "tt1b", "tt2"]:
        err(post("/tokens", OPS, {"role": "scanner", "token": t, "day": 3}), "token_taken", 409, t)
    for b in [{"token": "z", "day": 3}, {"role": "feed", "team_id": "t1", "token": "z", "day": 3}, {"role": "ops", "token": "z", "day": 3},
              {"role": "feed", "day": 3}, {"role": "feed", "token": "", "day": 3}, {"role": "feed", "token": "z"}, {"role": "feed", "token": "z", "day": 3, "x": 1}]:
        err(post("/tokens", OPS, b), "validation_failed", 422, json.dumps(b))
    err(post("/tokens", OPS, {"team_id": "nope", "token": "zz", "day": 3}), "not_found", 404)
    err(post("/tokens", OPS, {"team_id": "t1", "token": "zz", "day": 1}), "stale_time", 409)
    # key survives rotation; replay returns first response
    k1 = post("/tokens", OPS, {"role": "scanner", "token": "scan-2", "day": 4}, key="KT"); st(k1, 200)
    eq(post("/tokens", OPS, {"role": "scanner", "token": "scan-2", "day": 4}, key="KT"), k1, "replay (not token_taken)")
    st(post("/releases", "feed-2", {"package": "r", "version": "1.0.0", "day": 5}, key="KF"), 201)
    post("/tokens", OPS, {"role": "feed", "token": "feed-3", "day": 5})
    r = post("/releases", "feed-3", {"package": "r", "version": "1.0.0", "day": 5}, key="KF"); st(r, 201, "key kept after token rotation")
    # rotated-out tokens remain taken
    err(post("/tokens", OPS, {"role": "feed", "token": "feed-2", "day": 6}), "token_taken", 409)

@test("16")
def t_malformed_bodies():
    fresh()
    for raw in ["", "{", "null", "1", "\"x\"", "[]"]:
        err(call("POST", "/releases", FEED, raw=raw, key=k()), "validation_failed", 422, repr(raw))
    err(call("POST", "/plans", OPS, raw="{}", key=k()), "validation_failed", 422)

@test("18")
def t_check_order():
    fresh(); rel("p", "1.0.0", 10)
    # 401 before everything
    err(call("POST", "/releases", None, raw="{", key=None), "unauthenticated", 401)
    # 403 before 422 (bad key header and body)
    err(call("POST", "/releases", SCAN, raw="{", key=None), "forbidden", 403)
    # 422 (body) before stale
    err(post("/releases", FEED, {"package": "p", "version": "1.1.0", "day": 1, "x": 1}), "validation_failed", 422)
    # 422 missing key before stale
    err(call("POST", "/releases", FEED, body={"package": "p", "version": "1.1.0", "day": 1}), "validation_failed", 422)
    # stale before state error (already_released)
    err(post("/releases", FEED, {"package": "p", "version": "1.0.0", "day": 1}), "stale_time", 409)
    # exploited: unknown id 404 before stale
    err(post("/advisories/q/exploited", FEED, {"day": 1}), "not_found", 404)
    adv("A", "p", [R(None, None)], day=10)
    st(post("/advisories/A/exploited", FEED, {"day": 11}), 200)
    err(post("/advisories/A/exploited", FEED, {"day": 10}), "stale_time", 409, "stale before already_exploited")
    err(post("/advisories", FEED, {"advisory_id": "A", "package": "p", "ranges": [R(None, None)], "severity": 1, "likelihood": 1, "day": 3}), "stale_time", 409, "stale before already_exists")

@test("49")
def t_export_import():
    fresh(); rel("libz", "1.0.0"); rel("libz", "1.2.0"); adv("A1", "libz", [R(None, "1.2.0")], sev=95)
    scan("d1", [("libz", "1.0.0")], 2)
    post("/tokens", OPS, {"role": "feed", "token": "feed-2", "day": 3}, key="KT")
    st(post("/plans", OPS, {"day": 7, "slots": 3}, key="KP"), 201)
    post("/deployments/d2/changes", OPS, {"day": 8, "criticality": 5}, key="KC")
    def snap():
        return [call("GET", "/exposures", OPS), call("GET", "/summary", OPS), call("GET", "/deployments/d1", OPS), call("GET", "/deployments/d2", "tt2"),
                call("GET", "/advisories/A1", OPS)]
    before = snap()
    st(call("GET", "/_test/export"), 200)
    code, doc = call("GET", "/_test/export"); eq(code, 200)
    ok(isinstance(doc, dict), "export is json object")
    fresh()
    eq(call("GET", "/summary", OPS)[1]["day"], 0)
    r = call("POST", "/_test/import", body=doc); eq(r[0], 204, "import")
    eq(snap(), before, "behaviour identical after import")
    eq(post("/plans", OPS, {"day": 7, "slots": 3}, key="KP")[0], 201, "plan replay after import")
    err(post("/plans", OPS, {"day": 7, "slots": 3}, key="other"), "stale_time", 409, "day 7 now stale (stale precedes already_planned)")
    err(post("/releases", "feed-tok", {"package": "z", "version": "1.0.0", "day": 9}, key=k()), "unauthenticated", 401, "rotated token history imported")
    st(post("/releases", "feed-2", {"package": "z", "version": "1.0.0", "day": 9}), 201)
    err(post("/tokens", OPS, {"role": "scanner", "token": "feed-tok", "day": 9}), "token_taken", 409)
    # invalid imports change nothing
    for bad in [{}, {"x": 1}, [], "str", None, {"teams": 1}]:
        r = call("POST", "/_test/import", body=bad)
        err(r, "validation_failed", 422, repr(bad))
    r = call("POST", "/_test/import", raw="{nope"); err(r, "validation_failed", 422)
    eq(call("GET", "/summary", OPS)[1]["day"], 9)
    # truncated / tampered document
    d2 = json.loads(json.dumps(doc)); 
    if isinstance(d2, dict) and d2:
        key0 = sorted(d2)[0]; d2[key0] = "garbage"
        r = call("POST", "/_test/import", body=d2)
        ok(r[0] == 422, "tampered doc should be 422, got %s" % r[0])
        eq(call("GET", "/summary", OPS)[1]["day"], 9, "nothing changed")

@test("50")
def t_combinations():
    fresh(); rel("p", "1.0.0"); rel("p", "2.0.0"); rel("p", "3.0.0")
    # multi-range advisory
    adv("M", "p", [R("1.0.0", "1.5.0"), R("2.5.0", None)], sev=50, day=0)
    adv("N", "p", [R("1.0.0", "2.0.0")], sev=95, day=0)
    scan("d1", [("p", "1.0.0")], 1)
    eq(sorted(e["advisory_id"] for e in exps()[1]["exposures"]), ["M", "N"])
    scan("d1", [("p", "2.0.0")], 2)
    eq(sorted(e["advisory_id"] for e in exps()[1]["exposures"]), [], "2.0.0 outside gaps")
    scan("d1", [("p", "3.0.0")], 3)
    eq(sorted(e["advisory_id"] for e in exps()[1]["exposures"]), ["M"], "3.0.0 in 2.5.0+")
    # scan before publication then after
    adv("L", "p", [R(None, None)], day=4)
    e = {x["advisory_id"]: x for x in exps()[1]["exposures"]}; eq(e["L"]["opened_day"], 4); eq(e["M"]["opened_day"], 3, "M opened by scan day 3? (3.0.0 entered range)")
    # advisory for unreleased package, released later, scan after
    adv("U", "newpkg", [R(None, None)], day=5)
    rel("newpkg", "1.0.0", 5); scan("d2", [("newpkg", "1.0.0")], 6)
    ok(any(x["advisory_id"] == "U" and x["opened_day"] == 6 for x in exps()[1]["exposures"]))
    # zero-slot plan changes nothing
    s0 = call("GET", "/summary", OPS)[1]
    eq(st(post("/plans", OPS, {"day": 7, "slots": 0}), 201)["plan"]["upgrades"], [])
    s1 = call("GET", "/summary", OPS)[1]; s0["day"] = s1["day"]; eq(s0, s1)

def conc(n, fn):
    out = [None] * n
    def w(i): out[i] = fn(i)
    ts = [threading.Thread(target=w, args=(i,)) for i in range(n)]
    [t.start() for t in ts]; [t.join() for t in ts]
    return out

@test("6")
def t_concurrency():
    fresh()
    # 50 racing same release with different keys -> exactly one 201
    out = conc(50, lambda i: rel("p", "1.0.0", 0))
    eq(sorted(o[0] for o in out), [201] + [409] * 49, "one release wins")
    # 50 same key same body -> all equal
    out = conc(50, lambda i: post("/releases", FEED, {"package": "p", "version": "1.1.0", "day": 0}, key="SAME"))
    ok(all(o == out[0] for o in out) and out[0][0] == 201, "all replays identical %r" % [o[0] for o in out][:5])
    # 50 distinct releases, then plan once under concurrency
    out = conc(50, lambda i: rel("q", "1.%d.0" % i, 0)); eq([o[0] for o in out], [201] * 50)
    out = conc(30, lambda i: post("/plans", OPS, {"day": 1, "slots": 5}))
    eq(sorted(o[0] for o in out), [201] + [409] * 29, "one plan per day")
    # concurrent exploits: single winner
    adv("A", "p", [R(None, None)], day=1)
    out = conc(20, lambda i: post("/advisories/A/exploited", FEED, {"day": 2}))
    eq(sorted(o[0] for o in out), [200] + [409] * 19)
    # concurrent scans + reads don't error
    out = conc(50, lambda i: scan("d1", [("p", "1.0.0")], 3) if i % 2 else exps())
    ok(all(o[0] == 200 for o in out), "mixed ok")

@test("19")
def t_reset_id_regex():
    for tid, did in [("a/b", "d"), ("a b", "d"), ("", "d"), ("t", "d/1"), ("t", "x" * 65), ("t\n", "d")]:
        b = {"teams": [{"team_id": tid, "token": "x"}], "deployments": [{"deployment_id": did, "team_id": tid, "criticality": 1, "windows": [0]}],
             "feed_token": "a", "scanner_token": "b", "ops_token": "c"}
        err(call("POST", "/_test/reset", body=b), "validation_failed", 422, repr((tid, did)))
    fresh()

@test("31")
def t_changes_null_fields():
    fresh()
    for b in [{"day": 3, "criticality": None, "windows": [1]}, {"day": 3, "criticality": 2, "windows": None}, {"day": 3, "criticality": None}]:
        err(post("/deployments/d1/changes", OPS, b), "validation_failed", 422, json.dumps(b))

@test("18,24")
def t_tokens_unknown_team_is_state_check():
    fresh()
    st(post("/tokens", OPS, {"role": "feed", "token": "f2", "day": 10}), 200)
    # stale beats 404 for body team_id
    err(post("/tokens", OPS, {"team_id": "nope", "token": "zz", "day": 1}), "stale_time", 409)
    # replay of an earlier 404 returns the 404 even though now stale
    r1 = post("/tokens", OPS, {"team_id": "nope", "token": "zz", "day": 10}, key="KN"); err(r1, "not_found", 404)
    st(post("/tokens", OPS, {"role": "feed", "token": "f3", "day": 20}), 200)
    eq(post("/tokens", OPS, {"team_id": "nope", "token": "zz", "day": 10}, key="KN"), r1)

@test("16,26")
def t_json_traps():
    fresh()
    for raw in ['{"package":"p","version":"1.0.0","day":NaN}', '{"package":"p","version":"1.0.0","day":Infinity}', '{"package":"p","version":"1.0.0","day":1.0}']:
        err(call("POST", "/releases", FEED, raw=raw, key=k()), "validation_failed", 422, raw)
    err(post("/releases", FEED, {"package": "p\n", "version": "1.0.0", "day": 0}), "validation_failed", 422, "trailing newline name")
    err(post("/releases", FEED, {"package": "p", "version": "1.0.0\n", "day": 0}), "validation_failed", 422, "trailing newline version")
    # idempotency: 1 vs 1.0 vs true are different bodies
    st(rel("p", "1.0.0", 1), 201) if False else None
    st(post("/plans", OPS, {"day": 1, "slots": 1}, key="KJ"), 201)
    err(post("/plans", OPS, {"day": 1, "slots": 1.0}, key="KJ"), "validation_failed", 422)

@test("14,16")
def t_tokens_team_id_regex():
    fresh()
    for t in ["", "a/b", "x" * 65, "a b", 5, None]:
        err(post("/tokens", OPS, {"team_id": t, "token": "zz", "day": 0}), "validation_failed", 422, repr(t))

@test("49")
def t_import_strictness():
    fresh(); rel("p", "1.0.0"); adv("A", "p", [R(None, None)])
    st(post("/plans", OPS, {"day": 7, "slots": 1}, key="K"), 201)
    code, doc = call("GET", "/_test/export"); eq(code, 200)
    def tryimp(d, what):
        err(call("POST", "/_test/import", body=d), "validation_failed", 422, what)
    for bad in [False, float(doc["highest_day"]), str(doc["highest_day"]), -1]:
        d = json.loads(json.dumps(doc)); d["highest_day"] = bad; tryimp(d, "highest_day=%r" % (bad,))
    eq(call("GET", "/summary", OPS)[1]["day"], 7, "nothing changed")
    # forged recorded plan response / key length: mutate strings inside the journal blindly
    s = json.dumps(doc)
    for old, new in [('"slots": 1}', '"slots": 0}')]:
        pass
    d = json.loads(s)
    txt = json.dumps(d["journal"])
    ok("K" in txt, "journal mentions key")
    d2 = json.loads(s); d2["journal"] = json.loads(txt.replace('"K"', '"' + "k" * 201 + '"'))
    tryimp(d2, "201-char key")
    d3 = json.loads(s); d3["journal"] = json.loads(txt.replace('"K"', '""'))
    tryimp(d3, "empty key")
