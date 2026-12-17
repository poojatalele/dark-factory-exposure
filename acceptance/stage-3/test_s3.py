import json, random, itertools
from lib3 import *
import ref3
from ref3 import M3, K

DEPS = [{"deployment_id": "d%d" % i, "team_id": "t1" if i <= 3 else "t2", "criticality": 1 + i % 5, "windows": list(range(7))} for i in range(1, 7)]
def fresh(deps=None): st(reset(deployments=deps if deps is not None else DEPS), 204)

# ---------------- requires (201-203) ----------------
@test("201,202")
def t_requires_validation():
    fresh()
    good = [req("libz", "1.0.0", "2.0.0"), req("other", None, None), req("third", "1.0.0", None)]
    r = st(rel3("wren", "app", "1.0.0", requires=good), 201)
    eq(r, {"release": {"ecosystem": "wren", "package": "app", "version": "1.0.0", "day": 0, "requires": good}})
    eq(st(rel3("wren", "app", "1.1.0"), 201)["release"]["requires"], [], "default []")
    eq(st(rel3("wren", "app", "1.2.0", requires=[]), 201)["release"]["requires"], [])
    st(rel3("wren", "big", "1.0.0", requires=[req("r%d" % i) for i in range(10)]), 201)
    bad = {
        "11 entries": [req("r%d" % i) for i in range(11)], "null": None, "string": "x", "dict": {"package": "a"}, "entry not object": ["libz"],
        "self": [req("big2")], "dup": [req("a"), req("a", "1.0.0", None)], "bad name": [req("Bad_Name")], "empty name": [req("")],
        "missing range": [{"package": "libz"}], "missing package": [{"range": {"introduced": None, "fixed": None}}],
        "extra entry field": [{"package": "libz", "range": {"introduced": None, "fixed": None}, "x": 1}],
        "ecosystem field": [{"ecosystem": "wren", "package": "libz", "range": {"introduced": None, "fixed": None}}],
        "range not object": [{"package": "libz", "range": "1.0.0"}], "range missing fixed": [{"package": "libz", "range": {"introduced": None}}],
        "range extra": [{"package": "libz", "range": {"introduced": None, "fixed": None, "z": 1}}],
        "bad version text": [req("libz", "1.0", None)], "bad version (heron style) in wren": [req("libz", "1!1.0.0", None)],
        "too long": [req("libz", "1.0.0-" + "a" * 60, None)], "same bounds": [req("libz", "1.0.0", "1.0.0")], "reversed": [req("libz", "2.0.0", "1.0.0")],
        "same version diff text": [req("libz", "1.0.0", "1.0.0+b")], "number bound": [{"package": "libz", "range": {"introduced": 1, "fixed": None}}],
    }
    for name, v in bad.items():
        r = post("/releases", FEED, {"package": "big2", "version": "1.0.0", "day": 0, "ecosystem": "wren", "requires": v})
        err(r, "validation_failed", 422, name)
    eq(call("POST", "/_test/reset", body=None)[0] if False else 0, 0)
    # ecosystem order for bounds
    st(rel3("heron", "h", "1.0", requires=[req("x", "0.1", "1!0.dev1")]), 201)
    err(rel3("heron", "h2", "1.0", requires=[req("x", "2.0", "1.9")]), "validation_failed", 422)
    err(rel3("heron", "h3", "1.0", requires=[req("x", "2.0", "2.0.0")]), "validation_failed", 422, "same version both bounds")
    st(rel3("crane", "c", "1.0", requires=[req("x", "1.0~rc1", "1.0")]), 201)
    # same version again, even with other requires
    err(rel3("wren", "app", "1.0.0", requires=[req("zzz")]), "already_released", 409)
    err(rel3("wren", "app", "1.0.0+b"), "already_released", 409)
    # requires may name an unreleased package and one of other ecosystem's package names
    st(rel3("plain", "app", "1.0.0", requires=[req("libz"), req("neverreleased", "1.0.0", "2.0.0")]), 201)

@test("202,44")
def t_requires_replay_and_old_style():
    fresh()
    b = {"package": "app", "version": "1.0.0", "day": 0, "ecosystem": "wren", "requires": [req("libz", "1.0.0", None)]}
    r1 = post("/releases", FEED, b, key="RQ1"); st(r1, 201)
    eq(post("/releases", FEED, b, key="RQ1"), r1)
    err(post("/releases", FEED, dict(b, requires=[]), key="RQ1"), "idempotency_key_reuse", 409)
    r2 = post("/releases", FEED, {"package": "old", "version": "1.0.0", "day": 0}, key="RQ2"); eq(r2[1]["release"]["requires"], [], "old style release shows []")
    eq(post("/releases", FEED, {"package": "old", "version": "1.0.0", "day": 0}, key="RQ2"), r2)

# ---------------- via (204-206) ----------------
class Drv:
    """drives the service and a parallel event log for the reference model"""
    def __init__(self, deps=None, resetfirst=True):
        self.deps = deps if deps is not None else DEPS; self.ev = []
        if resetfirst: fresh(self.deps)
    def rel(self, eco, p, v, day=0, requires=None):
        st(rel3(eco, p, v, day, requires), 201); self.ev.append(dict(kind="rel", day=day, eco=eco or "plain", pkg=p, ver=v, requires=requires))
    def adv(self, i, eco, p, ranges, sev=50, day=0):
        st(adv2(i, eco, p, [R(*r) for r in ranges], sev, 100, day), 201); self.ev.append(dict(kind="adv", day=day, id=i, eco=eco or "plain", pkg=p, ranges=ranges, sev=sev))
    def expl(self, i, day): st(post("/advisories/%s/exploited" % i, FEED, {"day": day}), 200); self.ev.append(dict(kind="expl", day=day, id=i))
    def scan(self, d, pk, day):
        st(scan2(d, pk, day), 200); self.ev.append(dict(kind="scan", day=day, dep=d, pk=[(e or "plain", p, v) for e, p, v in pk]))
    def chg(self, d, day, crit=None, windows=None):
        b = {"day": day}
        if crit is not None: b["criticality"] = crit
        if windows is not None: b["windows"] = windows
        st(post("/deployments/%s/changes" % d, OPS, b), 200); self.ev.append(dict(kind="chg", day=day, dep=d, crit=crit, windows=windows))
    def yank(self, eco, p, v, day): st(yank(eco, p, v, day), 200); self.ev.append(dict(kind="yank", day=day, eco=eco or "plain", pkg=p, ver=v))
    def freeze(self, d, a, b, day): st(freeze(d, a, b, day), 201); self.ev.append(dict(kind="freeze", day=day, dep=d, **{"from": a, "until": b}))
    def model(self, as_of): return ref3.replay(self.deps, self.ev, as_of)

def vias(dep="d1", q=""):
    r = st(exps(q="?deployment_id=%s%s" % (dep, q)), 200)
    return {e["advisory_id"]: e["via"] for e in r["exposures"]}

@test("203,204,205")
def t_via_graphs():
    D = Drv()
    # diamond: top -> (l, r) -> base ; chain: a2 -> b2 -> c2 ; cycle: x <-> y ; multiple tops: t1,t2 -> shared
    for p in ["top", "l", "r", "base", "a2", "b2", "c2", "x", "y", "t1", "t2", "shared", "solo"]: D.rel("wren", p, "1.0.0")
    D.rel("wren", "top", "1.1.0", requires=[req("l"), req("r")]); D.rel("wren", "l", "1.1.0", requires=[req("base")]); D.rel("wren", "r", "1.1.0", requires=[req("base", "9.0.0", None)])
    D.rel("wren", "a2", "1.1.0", requires=[req("b2")]); D.rel("wren", "b2", "1.1.0", requires=[req("c2")])
    D.rel("wren", "x", "1.1.0", requires=[req("y")]); D.rel("wren", "y", "1.1.0", requires=[req("x")])
    D.rel("wren", "t1", "1.1.0", requires=[req("shared")]); D.rel("wren", "t2", "1.1.0", requires=[req("shared"), req("notrun")])
    D.rel("wren", "solo", "1.1.0", requires=[req("solo2")])
    for p in ["base", "c2", "shared"]: D.rel("wren", p, "1.1.0")
    pk = [("wren", p, "1.1.0") for p in ["top", "l", "r", "base", "a2", "b2", "c2", "x", "y", "t1", "t2", "shared"]] + [("wren", "solo", "1.1.0")]
    D.scan("d1", pk, 1)
    for p in ["top", "l", "r", "base", "a2", "b2", "c2", "x", "y", "t1", "t2", "shared", "solo"]:
        D.adv("A-" + p, "wren", p, [(None, None)], day=1)
    got = vias()
    want = {"A-" + e["package"]: e["via"] for e in D.model(1).exposures(1) if e["deployment_id"] == "d1"}
    eq(got, want, "via vs reference")
    eq(got["A-base"], ["top"], "diamond: base reached by top via l and r (requirement doesn't hold on r, still an edge)")
    eq(got["A-top"], ["top"], "top-level includes itself"); eq(got["A-c2"], ["a2"]); eq(got["A-b2"], ["a2"]); eq(got["A-shared"], ["t1", "t2"])
    eq(got["A-x"], [], "pure cycle: nobody top-level"); eq(got["A-y"], []); eq(got["A-solo"], ["solo"], "requirer of a package that is not run")
    ok(all(v == sorted(set(v)) for v in got.values()), "sorted, no repeats")

@test("206")
def t_via_changes_with_scan_exposure_stays():
    D = Drv()
    for p, v in [("app", "1.0.0"), ("lib", "1.0.0"), ("app", "2.0.0"), ("other", "1.0.0")]: D.rel("plain", p, v)
    D.rel("plain", "app", "3.0.0", requires=[req("lib")]); D.rel("plain", "other", "2.0.0", requires=[req("lib")])
    D.scan("d1", [("plain", "app", "1.0.0"), ("plain", "lib", "1.0.0")], 1)
    D.adv("A", "plain", "lib", [(None, None)], sev=95, day=2)
    e = st(exps(q="?deployment_id=d1"), 200)["exposures"][0]; eq(e["via"], ["lib"], "lib is top-level until someone requires it")
    D.scan("d1", [("plain", "app", "3.0.0"), ("plain", "lib", "1.0.0")], 3)
    e2 = st(exps(q="?deployment_id=d1"), 200)["exposures"][0]; eq(e2["via"], ["app"]); eq((e2["opened_day"], e2["fix_by"]), (e["opened_day"], e["fix_by"]), "same exposure")
    D.scan("d1", [("plain", "app", "3.0.0"), ("plain", "lib", "1.0.0"), ("plain", "other", "2.0.0")], 4)
    eq(st(exps(q="?deployment_id=d1"), 200)["exposures"][0]["via"], ["app", "other"])
    D.scan("d1", [("plain", "app", "1.0.0"), ("plain", "lib", "1.0.0")], 5)
    eq(st(exps(q="?deployment_id=d1"), 200)["exposures"][0]["via"], ["lib"], "requirer replaced by a version that does not require")

@test("204")
def t_via_wire_shape_and_ecosystems():
    D = Drv(); D.rel("wren", "p", "1.0.0"); D.rel("crane", "p", "1.0", requires=[req("q")]); D.rel("crane", "q", "1.0"); D.rel("wren", "q", "1.0.0")
    D.scan("d1", [("wren", "p", "1.0.0"), ("crane", "p", "1.0"), ("crane", "q", "1.0"), ("wren", "q", "1.0.0")], 1)
    D.adv("A", "wren", "q", [(None, None)], day=1); D.adv("B", "crane", "q", [(None, None)], day=1)
    g = vias(); eq(g["A"], ["q"], "wren q: no wren package requires it -> top-level"); eq(g["B"], ["p"], "requirements stay inside the ecosystem")
    e = st(exps(), 200)["exposures"][0]
    eq(set(e), {"deployment_id", "advisory_id", "ecosystem", "package", "version", "via", "opened_day", "fix_by", "exploited", "overdue"})

# ---------------- plans (207-208) ----------------
def example(slots_dep_windows=None):
    D = Drv([{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": list(range(7))}])
    for p in ["libz", "api", "worker"]: D.rel("plain", p, "1.0.0", requires=[req("libz", None, "1.1.0")] if p != "libz" else None)
    D.rel("plain", "libz", "1.1.0")
    D.rel("plain", "api", "2.0.0", requires=[req("libz", "1.1.0", None)]); D.rel("plain", "worker", "2.0.0", requires=[req("libz", "1.1.0", "2.0.0")])
    D.scan("d1", [("plain", "libz", "1.0.0"), ("plain", "api", "1.0.0"), ("plain", "worker", "1.0.0")], 1)
    D.adv("A", "plain", "libz", [(None, "1.1.0")], sev=50, day=1)
    return D

def plan_check(D, day, slots, key="auto", expect_status=201):
    r = plan(day, slots, key=key); st(r, 201)
    ups = [(u["deployment_id"], (u["ecosystem"], u["package"]), K(u["ecosystem"], u["version"])) for u in r[1]["plan"]["upgrades"]]
    return r, ups, D.model(day), ref3.check_plan(D.model(day), day, slots, ups) if False else None

@test("207,208")
def t_spec_example_three_slots():
    D = example(); r = st(plan(7, 3), 201)
    eq([(u["package"], u["version"]) for u in r["plan"]["upgrades"]], [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")], "set of three closes the exposure")
    m = D.model(7); ups = [(u["deployment_id"], (u["ecosystem"], u["package"]), K(u["ecosystem"], u["version"])) for u in r["plan"]["upgrades"]]
    eq(ref3.check_plan(m, 7, 3, ups), [])

@test("207,208")
def t_spec_example_two_slots_and_one():
    D = example()
    r = st(plan(7, 2), 201); eq(r["plan"]["upgrades"], [], "no set fits two slots; exposure may stay open (and no lone upgrade is allowed: libz alone breaks requirements)")
    r = st(plan(8, 1), 201); eq(r["plan"]["upgrades"], [])
    r = st(plan(9, 0), 201); eq(r["plan"]["upgrades"], [])

@test("207")
def t_spec_example_with_libz_2_present():
    D = example(); D.rel("plain", "libz", "2.0.0", day=1)
    r = st(plan(7, 3), 201)
    m = D.model(7); ups = [(u["deployment_id"], (u["ecosystem"], u["package"]), K(u["ecosystem"], u["version"])) for u in r["plan"]["upgrades"]]
    eq(ref3.check_plan(m, 7, 3, ups), [])
    eq([(u["package"], u["version"]) for u in r["plan"]["upgrades"]], [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")], "libz 2.0.0 would break worker's requirement")

@test("207")
def t_requirement_on_not_run_package_fails_and_b_clause():
    # (b): an unchanged package requiring the upgraded one must still hold; not-run required package does not hold
    D = Drv([{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": list(range(7))}])
    D.rel("plain", "core", "1.0.0"); D.rel("plain", "core", "2.0.0"); D.rel("plain", "app", "1.0.0", requires=[req("core", None, "2.0.0")])
    D.rel("plain", "newer", "1.0.0"); D.rel("plain", "newer", "2.0.0", requires=[req("absent")])
    D.adv("A", "plain", "core", [(None, "2.0.0")], day=0); D.adv("B", "plain", "newer", [(None, "2.0.0")], day=0)
    D.scan("d1", [("plain", "core", "1.0.0"), ("plain", "app", "1.0.0"), ("plain", "newer", "1.0.0")], 1)
    r = st(plan(7, 10), 201)
    eq(r["plan"]["upgrades"], [], "core 2.0.0 breaks app's requirement (b); newer 2.0.0 requires an absent package (a)")
    # app moves to a version that allows core 2.0.0
    D.rel("plain", "app", "2.0.0", day=7, requires=[req("core", "2.0.0", None)])
    r = st(plan(14, 10), 201)
    eq(sorted((u["package"], u["version"]) for u in r["plan"]["upgrades"]), [("app", "2.0.0"), ("core", "2.0.0")], "core+app set")

@test("207")
def t_yanked_and_frozen_still_honoured_with_requires():
    D = example(); D.rel("plain", "api", "3.0.0", day=1, requires=[req("libz", "1.1.0", None)]); D.yank("plain", "api", "2.0.0", 1); D.yank("plain", "api", "3.0.0", 1)
    r = st(plan(7, 5), 201); eq(r["plan"]["upgrades"], [], "api has only yanked targets -> libz cannot move")
    D.freeze("d1", 14, 14, 7); D.rel("plain", "api", "4.0.0", day=7, requires=[req("libz", "1.1.0", None)])
    eq(st(plan(14, 5), 201)["plan"]["upgrades"], [], "frozen")
    eq(len(st(plan(15, 5), 201)["plan"]["upgrades"]), 3)

def rand_instance(rnd, eco):
    nd = rnd.choice([1, 2]); pk = ["p%d" % i for i in range(rnd.randint(2, 4))]
    vt = {"plain": lambda k: "1.%d.0" % k, "wren": lambda k: "1.%d.0" % k, "heron": lambda k: "1.%d" % k, "crane": lambda k: "1.%d" % k}[eco]
    D = Drv([{"deployment_id": "d%d" % i, "team_id": "t1", "criticality": rnd.randint(1, 5), "windows": list(range(7))} for i in range(1, nd + 1)])
    nv = rnd.randint(2, 3)
    for p in pk:
        for k in range(nv):
            reqs = []
            for q in rnd.sample([x for x in pk if x != p], rnd.randint(0, min(2, len(pk) - 1))):
                lo = rnd.choice([None, 0, 1, 2]); hi = rnd.choice([None, 1, 2, 3])
                if lo is not None and hi is not None and lo >= hi: hi = None
                reqs.append(req(q, vt(lo) if lo is not None else None, vt(hi) if hi is not None else None))
            D.rel(eco, p, vt(k), requires=reqs)
    for d in range(1, nd + 1):
        D.scan("d%d" % d, [(eco, p, vt(rnd.randrange(nv))) for p in pk if rnd.random() < 0.85], 1)
    for i in range(rnd.randint(1, 4)):
        p = rnd.choice(pk); lo = rnd.choice([None, 0, 1]); hi = rnd.randint(1, nv)
        D.adv("A%d" % i, eco, p, [(vt(lo) if lo is not None else None, vt(hi) if hi <= nv else None)] if (lo is None or lo < hi) else [(None, vt(hi))], sev=rnd.choice([20, 50, 80, 95]), day=1)
    return D

@test("207,208")
def t_random_small_graphs_rule3_rule4_bruteforce():
    rnd = random.Random(33); bad = []; n = 0; nonempty = 0; sets = 0
    for it in range(60):
        eco = rnd.choice(["plain", "wren", "heron", "crane"]); D = rand_instance(rnd, eco); slots = rnd.choice([1, 2, 3, 4, 6])
        r = st(plan(7 + 7 * 0, slots), 201)
        ups = [(u["deployment_id"], (u["ecosystem"], u["package"]), K(u["ecosystem"], u["version"])) for u in r["plan"]["upgrades"]]
        m = D.model(7); v = ref3.check_plan(m, 7, slots, ups); n += 1; nonempty += bool(ups); sets += len(ups) > 1
        if v: bad.append((it, eco, slots, v[:2]))
    if bad: raise Fail("%d/%d violations (nonempty plans %d, multi-upgrade %d): %s" % (len(bad), n, nonempty, sets, bad[:4]))
    ok(nonempty > 10, "generator too weak: %d nonempty" % nonempty)

@test("207,208")
def t_response_keys_wire():
    D = example(); r = st(plan(7, 3), 201)
    for u in r["plan"]["upgrades"]: eq(set(u), {"deployment_id", "ecosystem", "package", "version"})
    eq(r["plan"]["slots"], 3)

# ---------------- as_of (211-214) ----------------
@test("211")
def t_asof_validation():
    D = Drv(); D.rel("plain", "p", "1.0.0", day=5)
    ok(call("GET", "/summary?as_of=5", OPS)[0] == 200)
    for q in ["as_of=6", "as_of=-1", "as_of=", "as_of=1.5", "as_of=abc", "as_of=+1", "as_of=%201", "as_of=1e1", "as_of=0x1", "as_of=null", "as_of=99999999999999999999"]:
        err(call("GET", "/summary?" + q, OPS), "validation_failed", 422, "summary " + q)
        err(call("GET", "/exposures?" + q, OPS), "validation_failed", 422, "exposures " + q)
        err(call("GET", "/deployments/d1?" + q, OPS), "validation_failed", 422, "deployment " + q)
    for q in ["as_of=0", "as_of=5", "as_of=3"]:
        for p in ["/summary", "/exposures", "/deployments/d1"]: st(call("GET", p + "?" + q, OPS), 200, p + q)
    # same as no as_of at highest day
    eq(call("GET", "/summary?as_of=5", OPS), call("GET", "/summary", OPS)); eq(call("GET", "/exposures?as_of=5", OPS), call("GET", "/exposures", OPS))
    eq(call("GET", "/deployments/d1?as_of=5", OPS), call("GET", "/deployments/d1", OPS))

@test("211")
def t_asof_validation_order_and_callers():
    D = Drv(); D.rel("plain", "p", "1.0.0", day=5)
    # 404 first, then limit/after/ecosystem 422, then as_of 422
    err(call("GET", "/exposures?deployment_id=nope&as_of=abc", OPS), "not_found", 404)
    err(call("GET", "/exposures?deployment_id=d4&as_of=abc", "tt1"), "not_found", 404, "other team's")
    err(call("GET", "/exposures?limit=0&as_of=99", OPS), "validation_failed", 422); err(call("GET", "/exposures?as_of=99&limit=0", OPS), "validation_failed", 422)
    err(call("GET", "/deployments/nope?as_of=abc", OPS), "not_found", 404); err(call("GET", "/deployments/d4?as_of=abc", "tt1"), "not_found", 404)
    st(call("GET", "/exposures?as_of=2", "tt1"), 200); st(call("GET", "/deployments/d1?as_of=2", "tt1"), 200)
    for t in [FEED, SCAN]:
        for p in ["/summary?as_of=1", "/exposures?as_of=1", "/deployments/d1?as_of=1"]: err(call("GET", p, t), "forbidden", 403, p)
    err(call("GET", "/summary?as_of=1", "tt1"), "forbidden", 403); err(call("GET", "/summary?as_of=1"), "unauthenticated", 401)
    # as_of combined with filters
    st(call("GET", "/exposures?as_of=2&ecosystem=wren&limit=10&after=a/b&deployment_id=d1", OPS), 200)

def build_history(seed, ndays=14, nd=5):
    rnd = random.Random(seed)
    deps = [{"deployment_id": "d%d" % i, "team_id": "t1" if i <= 3 else "t2", "criticality": rnd.randint(1, 5), "windows": sorted(rnd.sample(range(7), rnd.randint(1, 4)))} for i in range(1, nd + 1)]
    D = Drv(deps)
    ecos = ["plain", "wren", "heron", "crane"]; vt = {"plain": lambda k: "1.%d.0" % k, "wren": lambda k: "1.%d.0" % k if k % 2 else "1.%d.0-rc.1" % k, "heron": lambda k: "1.%d" % k, "crane": lambda k: "1.%d-1" % k}
    pk = [(ecos[i % 4], "p%d" % (i // 2)) for i in range(8)]; rel = {p: 0 for p in pk}; nadv = 0; yanked = set()
    for day in range(ndays):
        for e, p in pk:
            if (day == 0 and rel[(e, p)] == 0) or rnd.random() < 0.25:
                k = rel[(e, p)]; reqs = []
                for q in rnd.sample([x for x in pk if x[0] == e and x != (e, p)], rnd.randint(0, 1) if len([x for x in pk if x[0] == e]) > 1 else 0):
                    reqs.append(req(q[1], None, vt[e](rnd.randint(1, 4))))
                D.rel(e, p, vt[e](k), day, reqs); rel[(e, p)] += 1
        for i in range(rnd.randint(0, 2)):
            e, p = rnd.choice(pk); lo = rnd.randint(0, 1); hi = rnd.randint(lo + 1, max(lo + 1, rel[(e, p)] + 1))
            D.adv("A%d" % nadv, e, p, [(vt[e](lo) if lo else None, vt[e](hi))], rnd.choice([20, 45, 75, 95]), day); nadv += 1
        if nadv and rnd.random() < 0.3:
            a = "A%d" % rnd.randrange(nadv)
            if not any(ev["kind"] == "expl" and ev["id"] == a for ev in D.ev): D.expl(a, day)
        for d in rnd.sample([x["deployment_id"] for x in deps], rnd.randint(0, 3)):
            run = [(e, p, vt[e](rnd.randrange(rel[(e, p)]))) for e, p in pk if rel[(e, p)] and rnd.random() < 0.6]
            D.scan(d, run, day)
        if rnd.random() < 0.4: D.chg(rnd.choice(deps)["deployment_id"], day, crit=rnd.randint(1, 5), windows=sorted(rnd.sample(range(7), 2)) if rnd.random() < 0.5 else None)
        if rnd.random() < 0.2:
            e, p = rnd.choice(pk)
            if rel[(e, p)] and (e, p, 0) not in yanked: D.yank(e, p, vt[e](0), day); yanked.add((e, p, 0))
        if rnd.random() < 0.2: D.freeze(rnd.choice(deps)["deployment_id"], day, day + 2, day)
    return D

def compare_asof(D, days, who="ops"):
    bad = []
    for a in days:
        m = D.model(a)
        got = call("GET", "/exposures?limit=500&as_of=%d" % a, OPS)
        want = m.exposures(a)
        if got[0] != 200 or got[1]["exposures"] != want or got[1]["has_more"]: bad.append(("exposures", a, str(got[1]["exposures"] if got[0] == 200 else got)[:200], str(want)[:200]))
        s = call("GET", "/summary?as_of=%d" % a, OPS)
        if s[1] != m.summary(a): bad.append(("summary", a, s[1], m.summary(a)))
        for d in D.deps:
            g = call("GET", "/deployments/%s?as_of=%d" % (d["deployment_id"], a), OPS)
            if g[1] != {"deployment": m.deployment(d["deployment_id"])}: bad.append(("deployment", a, d["deployment_id"], str(g[1])[:200], str(m.deployment(d["deployment_id"]))[:200]))
        if len(bad) > 5: break
    return bad

@test("205,212,213,214")
def t_asof_model_history():
    for seed in [1, 2, 3]:
        D = build_history(seed); hi = call("GET", "/summary", OPS)[1]["day"]
        bad = compare_asof(D, range(0, hi + 1))
        if bad: raise Fail("seed %d: %s" % (seed, bad[:3]))

@test("212")
def t_asof_same_day_and_open_close_within_day():
    D = Drv(); D.rel("plain", "p", "1.0.0"); D.rel("plain", "p", "2.0.0")
    D.scan("d1", [("plain", "p", "1.0.0")], 3); D.adv("A", "plain", "p", [(None, "2.0.0")], 95, 3)       # opens on day 3
    D.scan("d1", [("plain", "p", "2.0.0")], 3)                                                            # closes on day 3 (same day) -> absent at end of day 3
    D.scan("d1", [("plain", "p", "1.0.0")], 5); D.expl("A", 6)                                              # reopens day 5 (new exposure), exploited day 6
    D.scan("d1", [("plain", "p", "2.0.0")], 8)
    eq(call("GET", "/exposures?as_of=3", OPS)[1]["exposures"], [], "opened and closed within day 3")
    e = call("GET", "/exposures?as_of=5", OPS)[1]["exposures"]; eq([(x["opened_day"], x["fix_by"], x["exploited"], x["overdue"]) for x in e], [(5, 12, False, False)])
    e = call("GET", "/exposures?as_of=6", OPS)[1]["exposures"]; eq([x["exploited"] for x in e], [True])
    eq(call("GET", "/exposures?as_of=8", OPS)[1]["exposures"], [])
    eq(call("GET", "/summary?as_of=6", OPS)[1], {"day": 6, "open_exposures": 1, "overdue": 0, "exploited_open": 1, "risk": 2 * 95 * 10})
    eq(call("GET", "/summary?as_of=4", OPS)[1], {"day": 4, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
    bad = compare_asof(D, range(0, 9)); ok(not bad, str(bad[:2]))

@test("214")
def t_asof_deployment_history():
    D = Drv(); D.rel("plain", "p", "1.0.0"); D.rel("plain", "p", "1.1.0")
    D.scan("d1", [("plain", "p", "1.0.0")], 2); D.chg("d1", 4, crit=5); D.scan("d1", [("plain", "p", "1.1.0")], 6); D.chg("d1", 8, windows=[2])
    g = lambda a: call("GET", "/deployments/d1?as_of=%d" % a, OPS)[1]["deployment"]
    eq((g(0)["last_scan_day"], g(0)["packages"], g(0)["criticality"]), (None, [], 2)); eq(g(2)["last_scan_day"], 2); eq(g(4)["criticality"], 5)
    eq((g(5)["packages"][0]["version"], g(5)["last_scan_day"]), ("1.0.0", 2)); eq(g(6)["packages"][0]["version"], "1.1.0")
    eq(g(7)["windows"], list(range(7))); eq(g(8)["windows"], [2])
    err(call("GET", "/deployments/d1?as_of=9", OPS), "validation_failed", 422)
    eq(call("GET", "/deployments/d1?as_of=8", "tt1")[0], 200)

@test("212")
def t_asof_paging_filters():
    D = build_history(7, 12, 5); hi = call("GET", "/summary", OPS)[1]["day"]
    for a in [hi // 2, hi]:
        full = st(call("GET", "/exposures?limit=500&as_of=%d" % a, OPS), 200)["exposures"]
        seen = []; after = None
        while True:
            q = "/exposures?limit=3&as_of=%d" % a + ("&after=" + after if after else ""); r = st(call("GET", q, OPS), 200)
            seen += r["exposures"]
            if not r["has_more"]: break
            after = "%s/%s" % (seen[-1]["deployment_id"], seen[-1]["advisory_id"])
        eq(seen, full, "paging at as_of=%d" % a)
        for eco in ECOS: eq(st(call("GET", "/exposures?limit=500&ecosystem=%s&as_of=%d" % (eco, a), OPS), 200)["exposures"], [x for x in full if x["ecosystem"] == eco])
        eq(st(call("GET", "/exposures?limit=500&deployment_id=d2&as_of=%d" % a, OPS), 200)["exposures"], [x for x in full if x["deployment_id"] == "d2"])
        t1 = st(call("GET", "/exposures?limit=500&as_of=%d" % a, "tt1"), 200)["exposures"]; eq(t1, [x for x in full if x["deployment_id"] in ("d1", "d2", "d3")])
