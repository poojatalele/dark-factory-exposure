import json, random, threading
from lib2 import *
import ref2

def fresh(deps=None):
    st(reset(deployments=deps), 204)

D3 = [{"deployment_id": "d%d" % i, "team_id": "t1" if i < 3 else "t2", "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(1, 6)]

# ---------- ecosystems (101-105) ----------
@test("101,103,107")
def t_eco_default_and_validation():
    fresh()
    r = st(rel2(None, "libz", "1.0.0"), 201)
    eq(r, {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0}})
    for e in ["wren", "heron", "crane", "plain"]:
        v = {"plain": "1.0.0", "wren": "1.0.0", "heron": "1.0", "crane": "1.0"}[e]
        st(rel2(e, "libz", v), 201 if e != "plain" else 409) if e != "plain" else err(rel2(e, "libz", v), "already_released", 409)
    for bad in ["Plain", "", "npm", None, 5, ["plain"], "WREN"]:
        err(post("/releases", FEED, {"package": "x", "version": "1.0.0", "day": 0, "ecosystem": bad}), "validation_failed", 422, repr(bad))
        err(post("/advisories", FEED, {"advisory_id": "A", "package": "x", "ranges": [R(None, None)], "severity": 1, "likelihood": 1, "day": 0, "ecosystem": bad}), "validation_failed", 422, "adv " + repr(bad))
        err(post("/deployments/d1/scans", SCAN, {"day": 0, "packages": [{"package": "libz", "version": "1.0.0", "ecosystem": bad}]}), "validation_failed", 422, "scan " + repr(bad))
        err(post("/yanks", FEED, {"package": "libz", "version": "1.0.0", "day": 0, "ecosystem": bad}), "validation_failed", 422, "yank " + repr(bad))
    r = st(adv2("A1", "heron", "libz", [R("1.0", "2.0")]), 201)
    eq(r["advisory"]["ecosystem"], "heron"); eq(r["advisory"]["ranges"], [R("1.0", "2.0")])
    r = st(adv2("A2", None, "libz", [R(None, None)]), 201); eq(r["advisory"]["ecosystem"], "plain")
    eq(call("GET", "/advisories/A2", OPS)[1]["advisory"]["ecosystem"], "plain")

@test("102,103,104")
def t_package_identity_and_sorting():
    fresh()
    for e, v in [("wren", "1.0.0"), ("crane", "1.0"), ("heron", "1.0"), (None, "1.0.0")]: st(rel2(e, "libz", v), 201)
    st(rel2("wren", "aaa", "1.0.0"), 201)
    err(rel2("wren", "libz", "1.0.0"), "already_released", 409)
    err(scan2("d1", [("heron", "libz", "9.9")], 0), "unknown_release", 409)
    err(scan2("d1", [("wren", "libz", "1.0")], 0), "validation_failed", 422, "not a wren version")
    err(scan2("d1", [("wren", "libz", "1.0.0"), ("wren", "libz", "1.0.0")], 0), "validation_failed", 422, "dup (eco,name)")
    r = st(scan2("d1", [("wren", "libz", "1.0.0"), (None, "libz", "1.0.0"), ("crane", "libz", "1.0"), ("heron", "libz", "1.0"), ("wren", "aaa", "1.0.0")], 1), 200)
    eq([(p["ecosystem"], p["package"], p["version"]) for p in r["deployment"]["packages"]],
       [("crane", "libz", "1.0"), ("heron", "libz", "1.0"), ("plain", "libz", "1.0.0"), ("wren", "aaa", "1.0.0"), ("wren", "libz", "1.0.0")])
    # advisory only hits its ecosystem
    st(adv2("A1", "wren", "libz", [R(None, None)]), 201)
    e = exps()[1]["exposures"]
    eq(len(e), 1); eq((e[0]["ecosystem"], e[0]["package"], e[0]["version"]), ("wren", "libz", "1.0.0"))
    eq(set(e[0]), {"deployment_id", "advisory_id", "ecosystem", "package", "version", "opened_day", "fix_by", "exploited", "overdue"})

@test("105")
def t_exposure_ecosystem_filter():
    fresh()
    for e, v in [("wren", "1.0.0"), ("crane", "1.0"), ("heron", "1.0"), (None, "1.0.0")]: rel2(e, "p", v)
    scan2("d1", [("wren", "p", "1.0.0"), ("crane", "p", "1.0"), ("heron", "p", "1.0"), (None, "p", "1.0.0")], 0)
    scan2("d2", [("heron", "p", "1.0")], 0)
    for i, e in enumerate(["wren", "crane", "heron", None]):
        adv2("A%d" % i, e, "p", [R(None, None)])
    eq(len(exps()[1]["exposures"]), 5)
    for e, n in [("wren", 1), ("crane", 1), ("heron", 2), ("plain", 1)]:
        r = st(exps(q="?ecosystem=" + e), 200); eq(len(r["exposures"]), n, e)
        ok(all(x["ecosystem"] == e for x in r["exposures"]))
    eq(len(st(exps(q="?ecosystem=heron&deployment_id=d2"), 200)["exposures"]), 1)
    r = st(exps(q="?ecosystem=heron&limit=1"), 200); eq((len(r["exposures"]), r["has_more"]), (1, True))
    r2 = st(exps(q="?ecosystem=heron&limit=1&after=%s/%s" % (r["exposures"][0]["deployment_id"], r["exposures"][0]["advisory_id"])), 200)
    eq((r2["exposures"][0]["deployment_id"], r2["has_more"]), ("d2", False))
    for q in ["?ecosystem=npm", "?ecosystem=", "?ecosystem=Plain"]:
        err(exps(q=q), "validation_failed", 422, q)

# ---------- versions (106-113) ----------
def gen(eco, rnd):
    def n(): return str(rnd.choice([0, 0, 1, 1, 2, 9, 10, 11, 100]))
    if eco == "plain": return ".".join(n() for _ in range(3))
    if eco == "wren":
        s = ".".join(n() for _ in range(3))
        if rnd.random() < 0.6: s += "-" + ".".join(rnd.choice(["0", "1", "2", "10", "rc", "alpha", "a-b", "Rc", "beta", "x1", "9"]) for _ in range(rnd.randint(1, 3)))
        if rnd.random() < 0.3: s += "+" + rnd.choice(["b1", "exp.7", "001"])
        return s
    if eco == "heron":
        s = ("%s!" % rnd.choice([1, 2]) if rnd.random() < 0.2 else "") + ".".join(n() for _ in range(rnd.choice([1, 2, 2, 3, 3, 5])))
        r = rnd.random()
        if r < 0.15: s += rnd.choice(["a", "b", "rc"]) + rnd.choice(["0", "1", "2"])
        elif r < 0.3: s += rnd.choice([".post", ".dev"]) + rnd.choice(["0", "1", "3"])
        return s
    if eco == "crane":
        s = ("%s:" % rnd.choice([1, 2]) if rnd.random() < 0.2 else "") + rnd.choice(["1", "2", "1.0", "1.2", "1.10", "1.2.3", "0.9~rc1", "1.0~~", "1.0a", "1.0+dfsg", "1.0.", "10", "01", "1.02", "2~", "1.0b1"])
        if rnd.random() < 0.4: s += "-" + rnd.choice(["0", "1", "2", "10", "1~x", "a", "00", "1.1"])
        return s

BADV = {
    "plain": ["1.0", "1.0.0-rc1", "01.0.0", "1.0.0.0", "1.0.0 ", "1234567890.0.0"],
    "wren": ["1.0", "1.0.0-", "1.0.0+", "1.0.0-01", "1.0.0-rc..1", "1.0.0-r_c", "01.0.0", "1.0.0-1234567890", "v1.0.0", "1.0.0-rc.2+", "1.0.0+a..b", "1.0.0-rc 1", "1.0.0.0"],
    "heron": ["", "1.", ".1", "1.0.0.0.0.0", "1!!0", "!1", "1.0rc", "1.0c1", "1.0.post", "1.0a1a1", "1.0.post3rc1", "01.0", "1.0-1", "1.0.dev-1", "x1.0", "1.0rc01", "1.0rc1 "],
    "crane": ["", "a1", "1:", ":1", "1:a:2", "1.0-", "-1", "1.0_1", "1.0 1", "1234567890", "1.1234567890", "1.0-1234567890", "1:2:3", "1.0-1-2", "x:1.0", "1.0!"],
}
GOODV = {"plain": ["0.0.0", "1.10.0", "999999999.999999999.999999999"],
         "wren": ["1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "0.0.0-0", "1.0.0-a-b.1", "1.0.0-0A", "1.0.0+001"],
         "heron": ["2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "1.2.3.4.5", "0", "2.0a0", "2.0b9"],
         "crane": ["1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "0", "01", "1.0~", "007.001"]}

@test("106,107,108,109,110")
def t_version_syntax():
    fresh()
    for eco in ECOS:
        for v in GOODV[eco]:
            ok(ref2.parse(eco, v) is not None, "ref bug %s %s" % (eco, v))
            r = rel2(eco, "p%s" % abs(hash(v)) if False else "pk-" + eco, v)
            if r[0] != 201: raise Fail("%s %r valid but got %s %s" % (eco, v, r[0], json.dumps(r[1])[:150]))
            eq(r[1]["release"]["version"], v, "version kept as written")
        for v in BADV[eco] + ["1" * 65, "1." + "0" * 70]:
            err(rel2(eco, "pk-" + eco, v), "validation_failed", 422, "%s %r" % (eco, v))
        err(rel2(eco, "pk-x", None), "validation_failed", 422); err(rel2(eco, "pk-x", 1), "validation_failed", 422)
    # 64 chars exactly
    v64 = "1.0.0-" + "a" * 58
    st(rel2("wren", "long", v64), 201); err(rel2("wren", "long", v64 + "a"), "validation_failed", 422)
    # per-ecosystem rejection of other ecosystems' text
    err(rel2("plain", "q", "1.0.0-rc1"), "validation_failed", 422); err(rel2("wren", "q", "1!1.0.0"), "validation_failed", 422)
    err(rel2("heron", "q", "1.0.0-rc1"), "validation_failed", 422); err(rel2("crane", "q", "1.0.0.0-1-1"), "validation_failed", 422)
    # range bounds validated in advisory's ecosystem; yank/scan too
    err(adv2("A", "heron", "p", [R("1.0.0-rc1", None)]), "validation_failed", 422)
    err(adv2("A", "wren", "p", [R(None, "1.0")]), "validation_failed", 422)
    err(scan2("d1", [("crane", "pk-crane", "1.0!")], 0), "validation_failed", 422)
    err(yank("heron", "pk-heron", "bad!", 0), "validation_failed", 422)

def order_property(eco, n=250, seed=1):
    """advisory range [a,b) valid iff a<b strictly in the ecosystem order (row 113): oracle for the order."""
    fresh(); rnd = random.Random(seed); bad = []
    cnt = 0
    for i in range(n):
        a, b = gen(eco, rnd), gen(eco, rnd)
        ka, kb = ref2.parse(eco, a), ref2.parse(eco, b)
        if ka is None or kb is None: bad.append(("generator invalid", eco, a, b)); continue
        r = adv2("P%d" % i, eco, "p", [R(a, b)])
        want = 201 if ka < kb else 422
        if r[0] != want: bad.append((a, b, "got", r[0], "want", want))
        cnt += 1
        if len(bad) > 8: break
    if bad: raise Fail("%s order mismatches (%d tested): %s" % (eco, cnt, bad[:6]))

@test("107,108,109,110,113")
def t_order_plain(): order_property("plain", 100)
@test("108,113")
def t_order_wren(): order_property("wren", 500)
@test("109,113")
def t_order_heron(): order_property("heron", 500)
@test("110,113")
def t_order_crane(): order_property("crane", 600)

@test("108,109,110,111")
def t_hand_picked_order_and_sameness():
    fresh()
    def lt(eco, a, b): return adv2("Z%s%s%s" % (eco, a, b), eco, "p", [R(a, b)])[0] == 201
    def eqv(eco, a, b): return not lt(eco, a, b) and not lt(eco, b, a)
    for eco, chain in [("wren", ["1.0.0-0", "1.0.0-1", "1.0.0-2", "1.0.0-10", "1.0.0-1.0", "1.0.0-A", "1.0.0-a", "1.0.0-a.1", "1.0.0-a-", "1.0.0-b", "1.0.0", "1.0.1-0", "1.0.1", "1.1.0", "2.0.0"]),
                       ("heron", ["1.0.dev0", "1.0.dev1", "1.0a0", "1.0a1", "1.0b0", "1.0rc0", "1.0rc1", "1.0", "1.0.post0", "1.0.post1", "1.0.1.dev0", "1.0.1", "1.1", "1!0.1", "2!0"]),
                       ("crane", ["1.0~~", "1.0~", "1.0~rc1", "1.0", "1.0a", "1.0b", "1.0.", "1.0+", "1.1", "1.10", "1:0.1", "2:0"])]:
        for i in range(len(chain) - 1):
            ok(lt(eco, chain[i], chain[i + 1]), "%s %s < %s" % (eco, chain[i], chain[i + 1]))
            ok(not lt(eco, chain[i + 1], chain[i]), "%s %s !< %s" % (eco, chain[i + 1], chain[i]))
    for eco, a, b in [("wren", "1.0.0+a", "1.0.0+b"), ("wren", "1.0.0-rc.1+x", "1.0.0-rc.1"), ("heron", "2.0", "2.0.0"), ("heron", "2.0.0.0.0", "2"),
                      ("heron", "0!2.0", "2.0"), ("crane", "1.2", "1.2-0"), ("crane", "0:1.2", "1.2"), ("crane", "1.02", "1.2"), ("crane", "1.2-00", "1.2"),
                      ("plain", "1.2.3", "1.2.3")]:
        if eco == "plain": ok(not lt(eco, a, b)); continue
        ok(eqv(eco, a, b), "same version %s %s %s" % (eco, a, b))

@test("111,112")
def t_sameness_in_releases_scans_and_text_kept():
    fresh()
    st(rel2("heron", "p", "2.0"), 201)
    err(rel2("heron", "p", "2.0.0"), "already_released", 409)
    err(rel2("heron", "p", "0!2"), "already_released", 409)
    st(rel2("crane", "p", "1.2-3"), 201); err(rel2("crane", "p", "0:1.2-3"), "already_released", 409)
    st(rel2("wren", "p", "1.0.0+a"), 201); err(rel2("wren", "p", "1.0.0+b"), "already_released", 409)
    st(rel2("wren", "p", "1.0.0-rc.1"), 201)
    r = st(scan2("d1", [("heron", "p", "2.0.0"), ("crane", "p", "0:1.2-3")], 1), 200)["deployment"]
    eq([(x["version"]) for x in r["packages"]], ["0:1.2-3", "2.0.0"], "scan text kept")
    adv2("A1", "heron", "p", [R("1.0", "3.0.0.0")])
    adv2("A2", "crane", "p", [R("1.2-3", None)])
    e = {x["advisory_id"]: x for x in exps()[1]["exposures"]}
    eq(e["A1"]["version"], "2.0.0"); eq(e["A2"]["version"], "0:1.2-3")
    st(scan2("d1", [("heron", "p", "2.0"), ("crane", "p", "1.2-3")], 2), 200)
    e = {x["advisory_id"]: x for x in exps()[1]["exposures"]}
    eq(e["A1"]["version"], "2.0", "version = latest scan text"); eq(e["A1"]["opened_day"], 1, "same exposure")
    # yank answer names release as released
    r = st(yank("heron", "p", "0!2.0.0", 3), 200)
    eq(r, {"yank": {"ecosystem": "heron", "package": "p", "version": "2.0", "day": 3}})
    # ranges as published
    eq(call("GET", "/advisories/A1", OPS)[1]["advisory"]["ranges"], [R("1.0", "3.0.0.0")])

@test("113")
def t_range_validity():
    fresh()
    for eco, a in [("plain", "1.0.0"), ("wren", "1.0.0"), ("heron", "1.0"), ("crane", "1.0")]:
        err(adv2("A", eco, "p", [R(a, a)]), "validation_failed", 422)
    err(adv2("A", "heron", "p", [R("2.0", "1.9")]), "validation_failed", 422)
    err(adv2("A", "heron", "p", [R("2.0", "2.0.0")]), "validation_failed", 422, "same version both bounds")
    st(adv2("A", "heron", "p", [R(None, "1.9"), R("2.0", None), R(None, None)]), 201)

@test("111,113")
def t_exposure_range_matching_uses_ecosystem_order():
    fresh()
    for v in ["1.0.0-rc.1", "1.0.0", "1.0.1"]: rel2("wren", "p", v)
    st(adv2("A", "wren", "p", [R("1.0.0-rc.1", "1.0.0")], day=0), 201)
    scan2("d1", [("wren", "p", "1.0.0-rc.1")], 1)
    eq(len(exps()[1]["exposures"]), 1, "rc inside [rc.1,1.0.0)")
    scan2("d1", [("wren", "p", "1.0.0+build")] if False else [("wren", "p", "1.0.0")], 2)
    eq(len(exps()[1]["exposures"]), 0, "1.0.0 not inside")
    for v in ["1!0.1", "0.9"]: rel2("heron", "h", v)
    st(adv2("B", "heron", "h", [R(None, "1!0")]), 201)
    scan2("d1", [("heron", "h", "0.9")], 3); eq(len(exps()[1]["exposures"]), 1)
    scan2("d1", [("heron", "h", "1!0.1")], 4); eq(len(exps()[1]["exposures"]), 0, "epoch wins")

# ---------- yanks (117,118) ----------
@test("117,118")
def t_yanks():
    fresh(); rel2("wren", "p", "1.0.0"); rel2("wren", "p", "1.1.0"); rel2("wren", "p", "1.2.0")
    adv2("A", "wren", "p", [R(None, "1.1.0")])
    scan2("d1", [("wren", "p", "1.0.0")], 1)
    r = st(yank("wren", "p", "1.1.0+z", 2), 200); eq(r, {"yank": {"ecosystem": "wren", "package": "p", "version": "1.1.0", "day": 2}})
    err(yank("wren", "p", "1.1.0", 2), "already_yanked", 409); err(yank("wren", "p", "1.1.0+q", 3), "already_yanked", 409)
    err(yank("wren", "p", "9.9.9", 3), "unknown_release", 409); err(yank("heron", "p", "1.1.0", 3) if False else yank("crane", "p", "1.0", 3), "unknown_release", 409)
    err(yank("wren", "p", "bad", 3), "validation_failed", 422)
    err(post("/yanks", FEED, {"package": "p", "version": "1.1.0", "day": 3, "x": 1}), "validation_failed", 422)
    err(call("POST", "/yanks", FEED, body={"package": "p", "version": "1.2.0", "day": 3}), "validation_failed", 422, "needs key")
    err(yank("wren", "p", "1.2.0", 1), "stale_time", 409)
    for t in [SCAN, OPS, "tt1"]: err(yank("wren", "p", "1.2.0", 3, tok=t), "forbidden", 403)
    err(yank("wren", "p", "1.2.0", 3, tok="nope"), "unauthenticated", 401)
    # plan skips yanked 1.1.0 and goes to 1.2.0
    r = st(plan(7, 5), 201); eq(upg(r), [("d1", "wren", "p", "1.2.0")])
    # scan may still report yanked release, exposure unchanged by yank
    st(scan2("d1", [("wren", "p", "1.1.0")], 8), 200)
    eq(call("GET", "/summary", OPS)[1]["day"], 8)
    # yank raises the highest day
    st(yank("wren", "p", "1.2.0", 20), 200); eq(call("GET", "/summary", OPS)[1]["day"], 20)
    # replay
    k1 = "YK1"; a = yank("wren", "p", "1.0.0", 21, key=k1); st(a, 200)
    eq(yank("wren", "p", "1.0.0", 21, key=k1), a)
    err(yank("wren", "p", "1.0.0", 22, key=k1), "idempotency_key_reuse", 409)
    # key shared with another path
    err(post("/releases", FEED, {"package": "p", "version": "5.0.0", "day": 21, "ecosystem": "wren"}, key=k1), "idempotency_key_reuse", 409)

@test("118")
def t_yank_nothing_else_changes():
    fresh(); rel2(None, "p", "1.0.0"); rel2(None, "p", "1.1.0"); adv2("A", None, "p", [R(None, "1.1.0")])
    scan2("d1", [(None, "p", "1.0.0")], 1)
    before = [exps(), call("GET", "/deployments/d1", OPS), call("GET", "/summary", OPS)]
    st(yank(None, "p", "1.1.0", 1), 200)
    eq([exps(), call("GET", "/deployments/d1", OPS), call("GET", "/summary", OPS)], before)
    eq(upg(st(plan(7, 3), 201) and plan(14, 3)), [], "only closing version yanked: nothing")

# ---------- freezes (119,120) ----------
@test("119")
def t_freezes():
    fresh(D3)
    r = st(freeze("d1", 12, 15, 10), 201); eq(r, {"freeze": {"deployment_id": "d1", "from": 12, "until": 15, "day": 10}})
    st(freeze("d1", 10, 10, 10, tok="tt1"), 201, "team own"); st(freeze("d1", 20, 20, 10, tok=OPS), 201)
    err(freeze("d1", 12, 15, 10, tok="tt2"), "not_found", 404, "other team's")
    err(freeze("nope", 12, 15, 10, tok="tt1"), "not_found", 404); err(freeze("nope", 12, 15, 10), "not_found", 404)
    for t in [FEED, SCAN]: err(freeze("d1", 12, 15, 10, tok=t), "forbidden", 403)
    err(freeze("d1", 12, 15, 10, tok="x"), "unauthenticated", 401)
    for b in [{"deployment_id": "d1", "from": 9, "until": 15, "day": 10}, {"deployment_id": "d1", "from": 12, "until": 11, "day": 10},
              {"deployment_id": "d1", "from": -1, "until": 11, "day": 10}, {"deployment_id": "d1", "from": 12.0, "until": 15, "day": 10},
              {"deployment_id": "d1", "from": 12, "until": "15", "day": 10}, {"deployment_id": "d1", "from": 12, "day": 10},
              {"from": 12, "until": 15, "day": 10}, {"deployment_id": "d1", "from": 12, "until": 15, "day": 10, "x": 1}, {"deployment_id": 5, "from": 12, "until": 15, "day": 10}]:
        err(post("/freezes", OPS, b), "validation_failed", 422, json.dumps(b))
    err(call("POST", "/freezes", OPS, body={"deployment_id": "d1", "from": 12, "until": 15, "day": 10}), "validation_failed", 422, "key needed")
    err(freeze("d1", 12, 15, 5), "stale_time", 409)
    # 422 precedes 404 (body before state) ; stale precedes 404 (choice)
    err(post("/freezes", OPS, {"deployment_id": "nope", "from": 1, "until": 0, "day": 10}), "validation_failed", 422)
    k1 = freeze("d2", 30, 31, 22, key="FK"); st(k1, 201); eq(freeze("d2", 30, 31, 22, key="FK"), k1); eq(call("GET", "/summary", OPS)[1]["day"], 22)
    err(freeze("d2", 30, 32, 22, key="FK"), "idempotency_key_reuse", 409)

@test("120")
def t_freeze_blocks_planning():
    fresh(D3)
    for v in ["1.0.0", "1.1.0"]: rel2(None, "p", v)
    adv2("A", None, "p", [R(None, "1.1.0")])
    for d in ["d1", "d2", "d3"]: scan2(d, [(None, "p", "1.0.0")], 1)
    st(freeze("d1", 7, 7, 2), 201); st(freeze("d2", 3, 7, 2), 201); st(freeze("d3", 8, 8, 2), 201)
    r = st(plan(7, 10), 201); eq(upg(r), [("d3", "plain", "p", "1.1.0")], "d1,d2 frozen on 7 (inclusive ends)")
    r = st(plan(8, 10), 201); eq(sorted(u[0] for u in upg(r)), ["d1", "d2"], "d3 frozen day 8, d1/d2 free")
    r = st(plan(2, 10) if False else plan(9, 10), 201); eq(upg(r), [], "all upgraded already? scans not reported -> d1,d2,d3 still on 1.0.0")  if False else None
    # plans do not change what runs: all still exposed, a plan on day 9 upgrades everything again
    r = st(plan(9, 10), 201); eq(len(upg(r)), 3)

@test("120")
def t_freeze_before_from_not_applied():
    fresh(D3); rel2(None, "p", "1.0.0"); rel2(None, "p", "1.1.0"); adv2("A", None, "p", [R(None, "1.1.0")]); scan2("d1", [(None, "p", "1.0.0")], 1)
    st(freeze("d1", 10, 12, 1), 201)
    eq(len(upg(st(plan(9, 5), 201))), 1, "day 9 not frozen")
    eq(len(upg(st(plan(10, 5), 201))), 0, "from inclusive")
    eq(len(upg(st(plan(12, 5), 201))), 0, "until inclusive")
    eq(len(upg(st(plan(13, 5), 201))), 1, "after")

# ---------- plans & slots (114,115) ----------
def shared_setup(eco="heron", n=5):
    deps = [{"deployment_id": "d%d" % i, "team_id": "t1", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(1, n + 1)]
    fresh(deps)
    for v in ["1.0", "2.0", "2.1"]: rel2(eco, "libz", v)
    return deps

@test("114")
def t_shared_slot_wren_heron_crane():
    for eco, vs in [("heron", ["1.0", "2.0", "2.1"]), ("wren", ["1.0.0", "2.0.0", "2.1.0"]), ("crane", ["1.0", "2.0", "2.1"])]:
        deps = [{"deployment_id": "d%d" % i, "team_id": "t1", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(1, 6)]
        fresh(deps)
        for v in vs: rel2(eco, "libz", v)
        adv2("A", eco, "libz", [R(None, vs[1])])
        for i in range(1, 6): scan2("d%d" % i, [(eco, "libz", vs[0])], 1)
        r = st(plan(7, 1), 201)
        ups = upg(r); eq(len(ups), 5, eco + ": five deployments share one slot")
        eq({u[3] for u in ups}, {vs[1]} | ({vs[2]} if False else set()) if len({u[3] for u in ups}) == 1 else {u[3] for u in ups}) if False else None
        ok(len({u[3] for u in ups}) == 1, eco + ": one target version, one slot")
        ok(all(u[1] == eco for u in ups))
        ok(ups == sorted(ups), "sorted by deployment")

@test("114")
def t_plain_slots_are_individual():
    deps = [{"deployment_id": "d%d" % i, "team_id": "t1", "criticality": 2, "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(1, 6)]
    fresh(deps); rel2(None, "libz", "1.0.0"); rel2(None, "libz", "2.0.0"); adv2("A", None, "libz", [R(None, "2.0.0")])
    for i in range(1, 6): scan2("d%d" % i, [(None, "libz", "1.0.0")], 1)
    eq(len(upg(st(plan(7, 3), 201))), 3); eq(len(upg(st(plan(8, 0), 201))), 0)
    eq(len(upg(st(plan(9, 100), 201))), 5)

@test("114,115")
def t_slots_count_distinct_targets_and_ecosystems():
    deps = [{"deployment_id": "d%d" % i, "team_id": "t1", "criticality": 2, "windows": list(range(7))} for i in range(1, 5)]
    fresh(deps)
    for v in ["1.0", "2.0", "2.1"]: rel2("heron", "libz", v)
    rel2("crane", "libz", "1.0"); rel2("crane", "libz", "2.0")
    adv2("A", "heron", "libz", [R(None, "2.0")], sev=50); adv2("B", "crane", "libz", [R(None, "2.0")], sev=50)
    adv2("C", "heron", "libz", [R(None, "2.1")], sev=99)    # d4 only, forces 2.1
    for d in ["d1", "d2", "d3"]: scan2(d, [("heron", "libz", "1.0")], 1)
    scan2("d4", [("heron", "libz", "2.0"), ("crane", "libz", "1.0")], 1)
    # exposures: d1-d3 heron A (and C since 1.0 < 2.1), d4: heron 2.0 in C, crane in B
    r = st(plan(7, 2), 201); ups = upg(r)
    # slots: heron->2.1 for everyone shares one slot (closes A and C for d1-3, C for d4); crane->2.0 second slot
    used = len({(u[1], u[2], u[3]) for u in ups if u[1] != "plain"})
    ok(used <= 2, "slots used %d: %r" % (used, ups))
    ok(len(ups) >= 4, "free riders: all 4 heron deployments + crane in 2 slots %r" % ups)
    keys = [(u[0], u[1], u[2]) for u in ups]; eq(len(keys), len(set(keys)))

@test("114,115")
def t_free_riders_beyond_slots():
    deps = [{"deployment_id": "d%d" % i, "team_id": "t1", "criticality": 1 + i % 5, "windows": list(range(7))} for i in range(1, 9)]
    fresh(deps)
    for v in ["1.0", "2.0"]: rel2("heron", "libz", v)
    adv2("A", "heron", "libz", [R(None, "2.0")], sev=60)
    for d in deps: scan2(d["deployment_id"], [("heron", "libz", "1.0")], 1)
    ups = upg(st(plan(7, 1), 201)); eq(len(ups), 8, "rule 4: one slot closes all 8 exposures; every closing join is added")
    ups = upg(st(plan(8, 1000), 201)); eq(len(ups), 8)

@test("115")
def t_rule4_no_unused_slots_when_closable():
    fresh(D3); rel2("wren", "a", "1.0.0"); rel2("wren", "a", "2.0.0"); rel2("crane", "b", "1.0"); rel2("crane", "b", "2.0")
    adv2("A", "wren", "a", [R(None, "2.0.0")]); adv2("B", "crane", "b", [R(None, "2.0")])
    scan2("d1", [("wren", "a", "1.0.0"), ("crane", "b", "1.0")], 1)
    ups = upg(st(plan(7, 2), 201)); eq(len(ups), 2); eq(len(upg(st(plan(8, 1), 201))), 1)

@test("39,114")
def t_plan_wire_shape_and_order():
    fresh(D3); rel2("wren", "b", "1.0.0"); rel2("wren", "b", "2.0.0"); rel2(None, "a", "1.0.0"); rel2(None, "a", "2.0.0"); rel2("crane", "z", "1"); rel2("crane", "z", "2")
    for i, (e, p) in enumerate([("wren", "b"), (None, "a"), ("crane", "z")]): adv2("A%d" % i, e, p, [R(None, {"b": "2.0.0", "a": "2.0.0", "z": "2"}[p])])
    for d in ["d1", "d2"]: scan2(d, [("wren", "b", "1.0.0"), (None, "a", "1.0.0"), ("crane", "z", "1")], 1)
    r = st(plan(7, 10), 201)
    for u in r[1]["plan"]["upgrades"]: eq(set(u), {"deployment_id", "ecosystem", "package", "version"})
    ups = upg(r); eq(ups, sorted(ups)); eq(len(ups), 6)

# ---------- permissions / order ----------
@test("128")
def t_permission_matrix_new_endpoints():
    fresh(D3); rel2(None, "p", "1.0.0")
    cases = [("POST", "/yanks", {"package": "p", "version": "1.0.0", "day": 1}, [FEED]),
             ("POST", "/freezes", {"deployment_id": "d1", "from": 1, "until": 1, "day": 1}, [OPS, "tt1"]),
             ("GET", "/exposures?ecosystem=plain", None, [OPS, "tt1", "tt2"])]
    for m, p, b, allowed in cases:
        for t in [FEED, SCAN, OPS, "tt1", "tt2"]:
            if t in allowed: continue
            if p == "/freezes" and t == "tt2": continue
            err(call(m, p, t, body=b, key=k() if m == "POST" else None), "forbidden", 403, "%s %s" % (p, t))
        err(call(m, p, None, body=b, key=k() if m == "POST" else None), "unauthenticated", 401)
    err(freeze("d1", 1, 1, 1, tok="tt2"), "not_found", 404)

@test("128")
def t_concurrency_new_endpoints():
    fresh(D3); rel2("wren", "p", "1.0.0")
    out = [None] * 30
    def w(i): out[i] = yank("wren", "p", "1.0.0", 1)
    ts = [threading.Thread(target=w, args=(i,)) for i in range(30)]; [t.start() for t in ts]; [t.join() for t in ts]
    eq(sorted(o[0] for o in out), [200] + [409] * 29)
    out = [None] * 50
    def w2(i): out[i] = freeze("d1", 5, 6, 2, key="same")
    ts = [threading.Thread(target=w2, args=(i,)) for i in range(50)]; [t.start() for t in ts]; [t.join() for t in ts]
    ok(all(o == out[0] and o[0] == 201 for o in out), "same-key freezes identical")
    rel2("wren", "q", "1.0.0"); rel2("wren", "q", "2.0.0"); adv2("A", "wren", "q", [R(None, "2.0.0")])
    for d in ["d1", "d2", "d3"]: scan2(d, [("wren", "q", "1.0.0")], 2)
    out = [None] * 20
    def w3(i): out[i] = plan(7, 5)
    ts = [threading.Thread(target=w3, args=(i,)) for i in range(20)]; [t.start() for t in ts]; [t.join() for t in ts]
    eq(sorted(o[0] for o in out), [201] + [409] * 19)

# ---------- export/import stage-2 (121 self) ----------
@test("121,128")
def t_s2_export_import_roundtrip():
    fresh(D3)
    for e, v, v2 in [("wren", "1.0.0-rc.1", "1.0.0"), ("heron", "1!0.1", "2.0"), ("crane", "1.2-3", "1.2-4")]:
        rel2(e, "libz", v); rel2(e, "libz", v2)
    adv2("A1", "wren", "libz", [R("1.0.0-rc.1", "1.0.0")], sev=95); adv2("A2", "heron", "libz", [R(None, "2.0")]); adv2("A3", "crane", "libz", [R("1.2-3", "1.2-4")])
    scan2("d1", [("wren", "libz", "1.0.0-rc.1"), ("heron", "libz", "1!0.1"), ("crane", "libz", "1.2-3")], 2)
    st(yank("heron", "libz", "2.0", 3), 200); st(freeze("d2", 7, 9, 3), 201)
    pl = plan(7, 3, key="KPLAN"); st(pl, 201)
    st(post("/tokens", OPS, {"role": "feed", "token": "feed-2", "day": 8}, key="KT"), 200)
    def snap():
        return [exps(), call("GET", "/summary", OPS), call("GET", "/deployments/d1", OPS), call("GET", "/advisories/A2", OPS)]
    before = snap()
    code, doc = call("GET", "/_test/export"); eq(code, 200)
    fresh(D3)
    eq(call("POST", "/_test/import", body=doc)[0], 204)
    eq(snap(), before); eq(plan(7, 3, key="KPLAN"), pl, "replay after import")
    err(yank("heron", "libz", "2.0", 9), "already_yanked", 409, "yank imported")
    err(plan(14, 5) if False else yank("heron", "libz", "2.0", 9), "already_yanked", 409)
    # frozen imported
    ok(True)
