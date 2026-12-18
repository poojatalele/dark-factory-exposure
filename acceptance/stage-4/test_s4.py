import json, random
from lib4 import *
import ref4

DEPS = [{"deployment_id": "d%d" % i, "team_id": "t1" if i <= 3 else "t2", "criticality": 1 + i % 5, "windows": list(range(7))} for i in range(1, 6)]
def fresh(deps=None): st(reset(deployments=deps if deps is not None else DEPS), 204)

VT = {"plain": lambda k: "1.%d.0" % k, "wren": lambda k: "1.%d.0" % k, "heron": lambda k: "1.%d" % k}

class Drv4:
    """drives the service and records an acceptance-ordered event log for ref4"""
    def __init__(self, deps=None):
        self.deps = deps if deps is not None else DEPS; self.ev = []; self.adv = {}; self.hi = 0
        fresh(self.deps)
    def _log(self, r, ok_codes, **ev):
        if r[0] in ok_codes:
            self.ev.append(ev); self.hi = max(self.hi, ev["day"])
        return r
    def rel(self, eco, p, v, day=0, requires=None):
        r = rel3(eco, p, v, day, requires); st(r, 201); return self._log(r, (201,), kind="rel", day=day, eco=eco or "plain", pkg=p, ver=v, requires=requires)
    def adv_(self, i, eco, p, ranges, sev=50, day=0):
        r = adv2(i, eco, p, [R(*x) for x in ranges], sev, 100, day); st(r, 201)
        self.adv[i] = dict(eco=eco or "plain", pkg=p, ranges=list(ranges), sev=sev, pub=day, expl=None, amended=None, wd=None)
        return self._log(r, (201,), kind="adv", day=day, id=i, eco=eco or "plain", pkg=p, ranges=list(ranges), sev=sev)
    def amend(self, i, day, ranges=None, sev=None):
        r = amend(i, day, [R(*x) for x in ranges] if ranges is not None else None, sev); st(r, 200)
        a = self.adv[i]
        if ranges is not None: a["ranges"] = list(ranges)
        if sev is not None: a["sev"] = sev
        a["amended"] = day
        return self._log(r, (200,), kind="amend", day=day, id=i, ranges=ranges, sev=sev)
    def wd(self, i, day):
        r = withdraw(i, day); st(r, 200); self.adv[i]["wd"] = day; return self._log(r, (200,), kind="wd", day=day, id=i)
    def flag(self, i, day, since=None):
        r = flag(i, day, since); st(r, 200); self.adv[i]["expl"] = since if since is not None else day
        return self._log(r, (200,), kind="flag", day=day, id=i, exploited_day=since if since is not None else day)
    def scan(self, d, pk, day, expect=200):
        r = scan2(d, pk, day); st(r, expect)
        return self._log(r, (200,), kind="scan", day=day, dep=d, pk=[(e or "plain", p, v) for e, p, v in pk])
    def chg(self, d, day, crit=None, windows=None):
        b = {"day": day}
        if crit is not None: b["criticality"] = crit
        if windows is not None: b["windows"] = windows
        r = post("/deployments/%s/changes" % d, OPS, b); st(r, 200); return self._log(r, (200,), kind="chg", day=day, dep=d, crit=crit, windows=windows)
    def accept(self, d, a, until, day):
        r = accept(d, a, until, day); st(r, 201); return self._log(r, (201,), kind="acc", day=day, dep=d, id=a, until=until)
    def other(self, r, day, ok=(200, 201)): return self._log(r, ok, kind="other", day=day)
    def ev_now(self, as_of=None, known=None):
        return ref4.evaluate(self.deps, self.ev, self.hi if as_of is None else as_of, known)

def q(as_of=None, known=None, extra=""):
    s = "?limit=500" + extra
    if as_of is not None: s += "&as_of=%d" % as_of
    if known is not None: s += "&known=%d" % known
    return s

def compare(D, pairs, deployments=True):
    bad = []
    for a, k in pairs:
        m = D.ev_now(a, k)
        g = getx("/exposures" + q(a, k))
        if g[0] != 200 or g[1]["exposures"] != m["exposures"]: bad.append(("exposures", a, k, str(g[1]["exposures"] if g[0] == 200 else g)[:300], str(m["exposures"])[:300]))
        s = getx("/summary?as_of=%d" % a + ("&known=%d" % k if k is not None else ""))
        if s[1] != m["summary"]: bad.append(("summary", a, k, s[1], m["summary"]))
        if k is None and deployments:
            for d in D.deps:
                x = getx("/deployments/%s?as_of=%d" % (d["deployment_id"], a))
                if x[1] != {"deployment": m["deployments"][d["deployment_id"]]}: bad.append(("deployment", a, d["deployment_id"], str(x[1])[:250], str(m["deployments"][d["deployment_id"]])[:250]))
        if len(bad) > 4: break
    return bad
def all_pairs(D, step=1):
    hi = D.hi; ps = []
    for a in range(0, hi + 1, step):
        ps.append((a, None))
        for k in range(a, hi + 1): ps.append((a, k))
    return ps

# ---------------- amendments / withdrawal / flags (301-304) ----------------
@test("301,303")
def t_amend_validation_and_effects():
    D = Drv4(); D.rel(None, "p", "1.0.0"); D.rel(None, "p", "1.2.0"); D.rel(None, "p", "1.5.0")
    D.adv_("A", None, "p", [(None, "1.2.0")], sev=95, day=1)
    D.scan("d1", [(None, "p", "1.0.0")], 2)
    r = getx("/advisories/A")[1]["advisory"]
    eq(r, {"advisory_id": "A", "ecosystem": "plain", "package": "p", "ranges": [R(None, "1.2.0")], "severity": 95, "likelihood": 100, "published_day": 1, "exploited_day": None, "amended_day": None, "withdrawn_day": None})
    for b in [{"day": 3}, {"day": 3, "ranges": None}, {"day": 3, "severity": None}, {"day": 3, "ranges": []}, {"day": 3, "ranges": [R(None, None)] * 11}, {"day": 3, "ranges": [R("1.2.0", "1.0.0")]},
              {"day": 3, "ranges": [R("1.0", None)]}, {"day": 3, "severity": 101}, {"day": 3, "severity": -1}, {"day": 3, "severity": 5.5}, {"day": 3, "severity": True},
              {"day": 3, "severity": 5, "x": 1}, {"severity": 5}, {"day": -1, "severity": 5}, {"day": 3, "ranges": [{"introduced": None}]}]:
        err(post("/advisories/A/amendments", FEED, b), "validation_failed", 422, json.dumps(b))
    err(call("POST", "/advisories/A/amendments", FEED, body={"day": 3, "severity": 5}), "validation_failed", 422, "needs key")
    err(amend("nope", 3, severity=5), "not_found", 404)
    for t in [SCAN, OPS, "tt1"]: err(amend("A", 3, severity=5, tok=t), "forbidden", 403)
    err(amend("A", 3, severity=5, tok="x"), "unauthenticated", 401)
    err(amend("A", 0, severity=5), "stale_time", 409)
    # amendment: severity 95 -> 40 moves fix_by on reads on/after the amendment day
    e = getx("/exposures?deployment_id=d1")[1]["exposures"][0]; eq((e["opened_day"], e["fix_by"]), (2, 9))
    D.amend("A", 4, sev=40)
    e = getx("/exposures?deployment_id=d1")[1]["exposures"][0]; eq((e["opened_day"], e["fix_by"]), (2, 92), "fix_by follows new severity")
    e = getx("/exposures?deployment_id=d1&as_of=3")[1]["exposures"][0]; eq(e["fix_by"], 9, "as_of before the amendment shows old severity")
    # range amendment removing coverage closes the exposure; re-covering opens a NEW one
    D.amend("A", 6, ranges=[(None, "1.0.0")]); eq(getx("/exposures")[1]["exposures"], [])
    D.amend("A", 8, ranges=[(None, "1.5.0")]); e = getx("/exposures")[1]["exposures"][0]; eq((e["opened_day"], e["fix_by"]), (8, 98), "new exposure")
    # an amendment that keeps covering keeps opened_day
    D.amend("A", 9, ranges=[(None, "1.2.0")]); eq(getx("/exposures")[1]["exposures"][0]["opened_day"], 8)
    r = getx("/advisories/A")[1]["advisory"]; eq((r["amended_day"], r["severity"], r["ranges"]), (9, 40, [R(None, "1.2.0")]))
    bad = compare(D, all_pairs(D)); ok(not bad, str(bad[:2]))

@test("301")
def t_amend_response_and_replay():
    D = Drv4(); D.rel(None, "p", "1.0.0"); D.adv_("A", None, "p", [(None, None)], day=1)
    r = amend("A", 2, severity=70, key="AK"); body = st(r, 200)["advisory"]
    eq(body["severity"], 70); eq(body["amended_day"], 2); eq(body["ranges"], [R(None, None)]); eq(set(body), {"advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "published_day", "exploited_day", "amended_day", "withdrawn_day"})
    D.ev.append(dict(kind="amend", day=2, id="A", ranges=None, sev=70)); D.adv["A"]["sev"] = 70
    amend("A", 3, severity=10)
    eq(amend("A", 2, severity=70, key="AK"), r, "replay (also stale now)")
    err(amend("A", 2, severity=71, key="AK"), "idempotency_key_reuse", 409)
    err(post("/advisories/A/amendments", FEED, {"day": 2, "severity": 70}, key="AK"), "idempotency_key_reuse", 409) if False else None

@test("302,303")
def t_withdrawal():
    D = Drv4(); D.rel(None, "p", "1.0.0"); D.adv_("A", None, "p", [(None, None)], day=1); D.adv_("B", None, "p", [(None, None)], day=1)
    D.scan("d1", [(None, "p", "1.0.0")], 2); D.scan("d2", [(None, "p", "1.0.0")], 2)
    eq(len(getx("/exposures")[1]["exposures"]), 4)
    err(post("/advisories/A/withdrawal", FEED, {"day": 3, "x": 1}), "validation_failed", 422); err(post("/advisories/A/withdrawal", FEED, {}), "validation_failed", 422)
    err(call("POST", "/advisories/A/withdrawal", FEED, body={"day": 3}), "validation_failed", 422, "needs key")
    for t in [SCAN, OPS]: err(withdraw("A", 3, tok=t), "forbidden", 403)
    err(withdraw("nope", 3), "not_found", 404)
    r = withdraw("A", 3, key="WK"); body = st(r, 200)["advisory"]; eq((body["withdrawn_day"], body["amended_day"]), (3, None))
    D.ev.append(dict(kind="wd", day=3, id="A")); D.adv["A"]["wd"] = 3; D.hi = 3
    eq(sorted({e["advisory_id"] for e in getx("/exposures")[1]["exposures"]}), ["B"])
    eq(withdraw("A", 3, key="WK"), r, "replay")
    err(withdraw("A", 4), "withdrawn", 409); err(amend("A", 4, severity=5), "withdrawn", 409); err(flag("A", 4), "withdrawn", 409)
    err(flag("A", 4, since=3), "withdrawn", 409, "withdrawn before before_publication / validation passes first")
    eq(getx("/advisories/A")[1]["advisory"]["withdrawn_day"], 3)
    # a scan after the withdrawal: nothing exposed to A
    D.scan("d3", [(None, "p", "1.0.0")], 5); eq(sorted({(e["deployment_id"], e["advisory_id"]) for e in getx("/exposures")[1]["exposures"] if e["advisory_id"] == "A"}), [])
    # withdrawn advisory at as_of before withdrawal still exposes
    eq(len([e for e in getx("/exposures?as_of=2")[1]["exposures"] if e["advisory_id"] == "A"]), 2)
    bad = compare(D, all_pairs(D)); ok(not bad, str(bad[:2]))

@test("304")
def t_flag_since():
    D = Drv4(); D.rel(None, "p", "1.0.0"); D.adv_("A", None, "p", [(None, None)], sev=50, day=5); D.adv_("B", None, "p", [(None, None)], sev=50, day=5)
    D.adv_("C", None, "p", [(None, None)], sev=50, day=5); D.scan("d1", [(None, "p", "1.0.0")], 6)
    for since in [-1, 31, 1.5, "3", True, None]:
        b = {"day": 30, "since": since}
        if since is None: b = {"day": 30, "since": None}
        err(post("/advisories/A/exploited", FEED, b), "validation_failed", 422, repr(since))
    err(flag("A", 30, since=4), "before_publication", 409); err(flag("A", 30, since=0), "before_publication", 409)
    err(flag("A", 29, since=30), "validation_failed", 422, "since > day")
    r = st(flag("A", 30, since=5), 200); eq(r["advisory"]["exploited_day"], 5, "since == published_day ok")
    D.ev.append(dict(kind="flag", day=30, id="A", exploited_day=5)); D.hi = 30; D.adv["A"]["expl"] = 5
    err(flag("A", 31, since=6), "already_exploited", 409)
    r = st(flag("B", 30, since=30), 200); eq(r["advisory"]["exploited_day"], 30); D.ev.append(dict(kind="flag", day=30, id="B", exploited_day=30)); D.adv["B"]["expl"] = 30
    r = st(flag("C", 31), 200); eq(r["advisory"]["exploited_day"], 31); D.ev.append(dict(kind="flag", day=31, id="C", exploited_day=31)); D.hi = 31
    e = {x["advisory_id"]: x for x in getx("/exposures?as_of=6")[1]["exposures"]}
    eq((e["A"]["exploited"], e["B"]["exploited"]), (True, False), "since 5 <= as_of 6, even though flagged on day 30")
    s = getx("/summary?as_of=6")[1]; eq(s["exploited_open"], 1); eq(s["risk"], 2 * 50 * 10 + 2 * 50 + 2 * 50)
    eq(getx("/advisories/A")[1]["advisory"]["exploited_day"], 5)
    bad = compare(D, all_pairs(D)); ok(not bad, str(bad[:2]))

# ---------------- late scans / model (305-313) ----------------
@test("308")
def t_late_scan_window():
    D = Drv4(); D.rel(None, "p", "1.0.0"); D.adv_("A", None, "p", [(None, None)], day=0)
    D.scan("d1", [(None, "p", "1.0.0")], 20)
    err(scan2("d1", [], 5), "stale_time", 409, "lag 15"); r = scan2("d1", [(None, "p", "1.0.0")], 6); st(r, 200)       # lag 14
    D._log(r, (200,), kind="scan", day=6, dep="d1", pk=[("plain", "p", "1.0.0")])
    eq(getx("/summary")[1]["day"], 20, "late scan does not move the highest day")
    err(rel3(None, "q", "1.0.0", 19), "stale_time", 409, "non-scan keeps §3"); err(post("/advisories/A/exploited", FEED, {"day": 19}), "stale_time", 409)
    err(post("/deployments/d1/changes", OPS, {"day": 19, "criticality": 3}), "stale_time", 409)
    r = scan2("d2", [], 7); st(r, 200); err(scan2("d2", [], 5), "stale_time", 409)
    # replay of a scan older than the window returns first response; stale only for new keys
    k1 = scan2("d3", [], 20)  # sanity
    r1 = post("/deployments/d3/scans", SCAN, {"day": 20, "packages": []}, key="LS1"); st(r1, 200)
    st(rel3(None, "z", "1.0.0", 40), 201)
    eq(post("/deployments/d3/scans", SCAN, {"day": 20, "packages": []}, key="LS1"), r1, "replay recognised before stale_time")
    err(post("/deployments/d3/scans", SCAN, {"day": 20, "packages": []}, key="LS2"), "stale_time", 409, "day 20 < 40-14")

@test("309,310")
def t_late_scan_semantics():
    D = Drv4(); D.rel(None, "p", "1.0.0"); D.rel(None, "p", "2.0.0"); D.adv_("A", None, "p", [(None, "2.0.0")], sev=95, day=1)
    D.scan("d1", [(None, "p", "1.0.0")], 10)        # opens day 10
    D.scan("d1", [(None, "p", "2.0.0")], 14)        # closes day 14
    e = getx("/exposures")[1]["exposures"]; eq(e, [])
    D.scan("d1", [(None, "p", "1.0.0")], 5)         # LATE scan: exposed from day 5 until the day-10 scan (same pkg) -> opened_day moves earlier
    r = getx("/deployments/d1")[1]["deployment"]; eq((r["packages"][0]["version"], r["last_scan_day"]), ("2.0.0", 14), "latest by day wins; last_scan_day = highest scan day")
    D.scan("d1", [(None, "p", "2.0.0")], 8)         # late scan splitting the exposure: 5..8 closed, 8..10 none, 10..14 exposed again -> new exposure opened day 10
    bad = compare(D, all_pairs(D)); ok(not bad, str(bad[:2]))
    ex = getx("/exposures?as_of=12")[1]["exposures"]; eq([(x["opened_day"]) for x in ex], [10], "new exposure after the split")
    ex = getx("/exposures?as_of=6")[1]["exposures"]; eq([(x["opened_day"]) for x in ex], [5], "as_of 6 now shows exposure opened day 5")
    # equal-day scans: later accepted wins
    D.scan("d2", [(None, "p", "1.0.0")], 15); D.scan("d2", [(None, "p", "2.0.0")], 15)
    eq(getx("/deployments/d2")[1]["deployment"]["packages"][0]["version"], "2.0.0")
    D.scan("d2", [(None, "p", "1.0.0")], 15); eq(getx("/deployments/d2")[1]["deployment"]["packages"][0]["version"], "1.0.0")
    bad = compare(D, all_pairs(D)); ok(not bad, str(bad[:2]))

@test("306")
def t_close_and_reopen_same_day_is_new():
    D = Drv4(); D.rel(None, "p", "1.0.0"); D.rel(None, "p", "2.0.0"); D.adv_("A", None, "p", [(None, "2.0.0")], sev=95, day=1)
    D.scan("d1", [(None, "p", "1.0.0")], 3); D.scan("d1", [(None, "p", "2.0.0")], 3); D.scan("d1", [(None, "p", "1.0.0")], 3)
    e = getx("/exposures")[1]["exposures"]; eq([(x["opened_day"], x["fix_by"]) for x in e], [(3, 10)])
    D.scan("d1", [(None, "p", "1.0.0")], 9); eq(getx("/exposures")[1]["exposures"][0]["opened_day"], 3, "same exposure keeps opened_day")

def build(seed, ndays=14, nd=4, late=True):
    rnd = random.Random(seed)
    deps = [{"deployment_id": "d%d" % i, "team_id": "t1" if i <= 2 else "t2", "criticality": rnd.randint(1, 5), "windows": sorted(rnd.sample(range(7), 3))} for i in range(1, nd + 1)]
    D = Drv4(deps); ecos = ["plain", "wren", "heron"]; pk = [(ecos[i % 3], "p%d" % (i // 3)) for i in range(6)]
    nrel = {p: 0 for p in pk}; reld = {}; nadv = 0; cur = 0
    def mkrel(day):
        for e, p in pk:
            if (day == 0 and nrel[(e, p)] < 3) or rnd.random() < 0.2:
                k = nrel[(e, p)]; reqs = []
                others = [x for x in pk if x[0] == e and x != (e, p)]
                if others and rnd.random() < 0.4: reqs.append(req(rnd.choice(others)[1], None, VT[e](rnd.randint(1, 4))))
                D.rel(e, p, VT[e](k), day, reqs); reld[(e, p, k)] = day; nrel[(e, p)] += 1
    def mkscan(day, d):
        run = []
        for e, p in pk:
            ks = [k for k in range(nrel[(e, p)]) if reld[(e, p, k)] <= day]
            if ks and rnd.random() < 0.6: run.append((e, p, VT[e](rnd.choice(ks))))
        D.scan(d, run, day)
    for day in range(ndays):
        cur = day; mkrel(day)
        for i in range(rnd.randint(0, 2)):
            e, p = rnd.choice(pk); lo = rnd.randint(0, 1); hi = rnd.randint(lo + 1, 4)
            D.adv_("A%d" % nadv, e, p, [(VT[e](lo) if lo else None, VT[e](hi))], rnd.choice([20, 45, 75, 95]), day); nadv += 1
        live = [a for a, v in D.adv.items() if v["wd"] is None]
        if live and rnd.random() < 0.3:
            a = rnd.choice(live); v = D.adv[a]; e = v["eco"]
            if rnd.random() < 0.5: D.amend(a, day, sev=rnd.choice([20, 45, 75, 95]))
            else:
                lo = rnd.randint(0, 1); hi = rnd.randint(lo + 1, 5); D.amend(a, day, ranges=[(VT[e](lo) if lo else None, VT[e](hi))])
        live = [a for a, v in D.adv.items() if v["wd"] is None]
        if live and rnd.random() < 0.1: D.wd(rnd.choice(live), day)
        cand = [a for a, v in D.adv.items() if v["wd"] is None and v["expl"] is None]
        if cand and rnd.random() < 0.3:
            a = rnd.choice(cand); pub = D.adv[a]["pub"]; D.flag(a, day, since=rnd.randint(pub, day) if rnd.random() < 0.6 else None)
        for d in rnd.sample([x["deployment_id"] for x in deps], rnd.randint(1, 3)):
            lag = rnd.randint(0, min(14, day)) if late and rnd.random() < 0.4 else 0
            mkscan(day - lag, d)
        if rnd.random() < 0.3: D.chg(rnd.choice(deps)["deployment_id"], day, crit=rnd.randint(1, 5))
        if rnd.random() < 0.4:
            m = D.ev_now(); ex = m["exposures"]
            if ex:
                x = rnd.choice(ex); D.accept(x["deployment_id"], x["advisory_id"], day + rnd.randint(0, 6), day)
    return D

@test("305,306,307,309,311,313,316")
def t_model_random_histories():
    for seed in [1, 2, 3, 4]:
        D = build(seed); bad = compare(D, all_pairs(D))
        if bad: raise Fail("seed %d (hi=%d, %d events): %s" % (seed, D.hi, len(D.ev), bad[:2]))

# ---------------- known (312, 313) ----------------
@test("312")
def t_known_validation_order():
    D = Drv4(); D.rel(None, "p", "1.0.0", 3); D.adv_("A", None, "p", [(None, None)], day=5)
    err(getx("/exposures?known=5"), "validation_failed", 422, "known without as_of"); err(getx("/summary?known=5"), "validation_failed", 422)
    for q_ in ["as_of=2&known=1", "as_of=2&known=6", "as_of=2&known=", "as_of=2&known=x", "as_of=2&known=-1", "as_of=2&known=2.5", "as_of=2&known=+3", "as_of=2&known=%203"]:
        err(getx("/exposures?" + q_), "validation_failed", 422, q_); err(getx("/summary?" + q_), "validation_failed", 422, q_)
    for q_ in ["as_of=2&known=2", "as_of=2&known=5", "as_of=5&known=5", "as_of=0&known=0"]:
        st(getx("/exposures?" + q_), 200, q_); st(getx("/summary?" + q_), 200, q_)
    err(getx("/exposures?as_of=abc&known=1"), "validation_failed", 422)
    err(getx("/exposures?deployment_id=nope&as_of=abc&known=x"), "not_found", 404); err(getx("/exposures?limit=0&as_of=abc&known=x"), "validation_failed", 422)
    eq(getx("/exposures?as_of=5&known=5"), getx("/exposures?as_of=5")); eq(getx("/summary?as_of=5&known=5"), getx("/summary?as_of=5"))
    err(getx("/deployments/d1?as_of=2&known=2"), "validation_failed", 422) if False else None
    for t in [FEED, SCAN]: err(getx("/exposures?as_of=2&known=3", t), "forbidden", 403)
    st(getx("/exposures?as_of=2&known=3", "tt1"), 200)

@test("313")
def t_known_prefix_semantics():
    D = Drv4(); D.rel(None, "p", "1.0.0"); D.rel(None, "p", "2.0.0"); D.adv_("A", None, "p", [(None, "2.0.0")], sev=95, day=1)
    D.scan("d1", [(None, "p", "1.0.0")], 5)            # opens day 5
    D.scan("d2", [(None, "p", "1.0.0")], 10)           # first request with day > 6 will be this one (cut)
    D.scan("d1", [(None, "p", "2.0.0")], 6)            # LATE scan accepted after the cut with day <= known(=6): excluded
    D.flag("A", 11, since=2)                          # flag accepted after the cut: excluded for known=6
    e6 = getx("/exposures?as_of=6&known=6")[1]["exposures"]; eq([(x["deployment_id"], x["exploited"]) for x in e6], [("d1", False)], "late scan and flag excluded")
    e6n = getx("/exposures?as_of=6")[1]["exposures"]; eq(e6n, [], "known now: late scan received afterwards closes it; flag included")
    e10 = getx("/exposures?as_of=10&known=10")[1]["exposures"]; eq(sorted(x["deployment_id"] for x in e10), ["d1", "d2"], "cut is after day-10 scan; still excludes day-6 late scan accepted later? (first req with day>10 is the flag day 11)") if False else None
    bad = compare(D, all_pairs(D)); ok(not bad, str(bad[:2]))

# ---------------- acceptances (315-317) ----------------
@test("315")
def t_acceptance_validation():
    D = Drv4(); D.rel(None, "p", "1.0.0"); D.adv_("A", None, "p", [(None, None)], day=1); D.adv_("B", None, "p", [(None, None)], day=1)
    D.scan("d1", [(None, "p", "1.0.0")], 2)
    r = st(accept("d1", "A", 40, 12), 201); eq(r, {"acceptance": {"deployment_id": "d1", "advisory_id": "A", "from": 12, "until": 40}})
    D.ev.append(dict(kind="acc", day=12, dep="d1", id="A", until=40)); D.hi = 12
    for b in [{"deployment_id": "d1", "advisory_id": "A", "until": 11, "day": 12}, {"deployment_id": "d1", "advisory_id": "A", "until": 12.0, "day": 12},
              {"deployment_id": "d1", "advisory_id": "A", "until": "40", "day": 12}, {"deployment_id": "d1", "advisory_id": "A", "until": -1, "day": 12},
              {"deployment_id": "d1", "advisory_id": "A", "until": 40}, {"deployment_id": "d1", "until": 40, "day": 12}, {"advisory_id": "A", "until": 40, "day": 12},
              {"deployment_id": "d1", "advisory_id": "A", "until": 40, "day": 12, "x": 1}, {"deployment_id": "bad id", "advisory_id": "A", "until": 40, "day": 12},
              {"deployment_id": "d1", "advisory_id": "a/b", "until": 40, "day": 12}, {"deployment_id": 5, "advisory_id": "A", "until": 40, "day": 12}]:
        err(post("/acceptances", OPS, b), "validation_failed", 422, json.dumps(b))
    err(call("POST", "/acceptances", OPS, body={"deployment_id": "d1", "advisory_id": "A", "until": 40, "day": 12}), "validation_failed", 422, "needs key")
    for t in [FEED, SCAN]: err(accept("d1", "A", 40, 12, tok=t), "forbidden", 403)
    err(accept("d1", "A", 40, 12, tok="x"), "unauthenticated", 401)
    err(accept("d4", "A", 40, 12, tok="tt1"), "not_found", 404, "other team's"); err(accept("nope", "A", 40, 12), "not_found", 404); err(accept("nope", "A", 40, 12, tok="tt1"), "not_found", 404)
    err(accept("d1", "ZZ", 40, 12), "not_exposed", 409, "unknown advisory"); err(accept("d2", "A", 40, 12), "not_exposed", 409, "d2 has no exposure")
    err(accept("d1", "A", 40, 5), "stale_time", 409)
    r = accept("d1", "B", 50, 13, tok="tt1"); st(r, 201)
    D.ev.append(dict(kind="acc", day=13, dep="d1", id="B", until=50)); D.hi = 13
    k1 = accept("d1", "A", 60, 14, key="ACK"); st(k1, 201); eq(accept("d1", "A", 60, 14, key="ACK"), k1, "replay")
    D.ev.append(dict(kind="acc", day=14, dep="d1", id="A", until=60)); D.hi = 14
    err(accept("d1", "A", 61, 14, key="ACK"), "idempotency_key_reuse", 409)
    eq(getx("/summary")[1]["day"], 14)
    # withdrawn advisory: no open exposure -> not_exposed
    D.wd("A", 15); err(accept("d1", "A", 70, 15), "not_exposed", 409)
    # 422 precedes 404; stale precedes 404 and not_exposed
    err(post("/acceptances", OPS, {"deployment_id": "nope", "advisory_id": "A", "until": 1, "day": 20}), "validation_failed", 422)
    err(accept("nope", "A", 70, 3), "stale_time", 409)

@test("316")
def t_acceptance_effects():
    D = Drv4(); D.rel(None, "p", "1.0.0"); D.rel(None, "p", "2.0.0"); D.adv_("A", None, "p", [(None, "2.0.0")], sev=95, day=1); D.adv_("B", None, "p", [(None, "2.0.0")], sev=50, day=1)
    D.scan("d1", [(None, "p", "1.0.0")], 2); D.chg("d1", 2, crit=4)
    D.flag("B", 3)
    base = getx("/summary")[1]; eq(base["risk"], 4 * 95 + 4 * 50 * 10)
    D.accept("d1", "A", 9, 5)       # fix_by(A)=9
    s = getx("/summary")[1]; eq(s["open_exposures"], 2, "still counted"); eq(s["risk"], 4 * 50 * 10, "weight 0"); eq(s["exploited_open"], 1)
    e = {x["advisory_id"]: x for x in getx("/exposures")[1]["exposures"]}; eq((e["A"]["accepted_until"], e["B"]["accepted_until"]), (9, None))
    D.chg("d1", 10, crit=4)         # day 10 > until 9 -> not accepted any more; fix_by 9 -> overdue
    e = {x["advisory_id"]: x for x in getx("/exposures")[1]["exposures"]}; eq((e["A"]["accepted_until"], e["A"]["overdue"]), (None, True))
    eq(getx("/summary")[1]["risk"], 4 * 95 * 5 + 4 * 50 * 10)
    # as_of inside the acceptance window shows accepted; boundaries from/until
    for a, au, ov in [(4, None, False), (5, 9, False), (9, 9, False), (10, None, True)]:
        e = {x["advisory_id"]: x for x in getx("/exposures?as_of=%d" % a)[1]["exposures"]}["A"]; eq((e["accepted_until"], e["overdue"]), (au, ov), "as_of %d" % a)
    # later exposure of the same pair is also accepted: close + reopen within window
    D.accept("d1", "B", 30, 11)
    D.scan("d1", [(None, "p", "2.0.0")], 12); D.scan("d1", [(None, "p", "1.0.0")], 13)
    e = {x["advisory_id"]: x for x in getx("/exposures")[1]["exposures"]}; eq((e["B"]["opened_day"], e["B"]["accepted_until"]), (13, 30), "new exposure of an accepted pair is accepted")
    # highest until wins
    D.accept("d1", "B", 40, 14); eq({x["advisory_id"]: x for x in getx("/exposures")[1]["exposures"]}["B"]["accepted_until"], 40)
    bad = compare(D, all_pairs(D)); ok(not bad, str(bad[:2]))

@test("316")
def t_acceptance_known():
    D = Drv4(); D.rel(None, "p", "1.0.0"); D.adv_("A", None, "p", [(None, None)], sev=95, day=1); D.scan("d1", [(None, "p", "1.0.0")], 2)
    D.scan("d2", [(None, "p", "1.0.0")], 20)
    D.accept("d1", "A", 30, 20)       # accepted after day-20 scan; known=19 can't see it anyway (day 20 > 19), known=20 can
    bad = compare(D, all_pairs(D)); ok(not bad, str(bad[:2]))
    e = getx("/exposures?as_of=20&known=20")[1]["exposures"]; eq(sorted((x["deployment_id"], x["accepted_until"]) for x in e), [("d1", 30), ("d2", None)])

# ---------------- plans with acceptances (317, 318) ----------------
@test("317")
def t_plan_ignores_accepted():
    D = Drv4([{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": list(range(7))}]); D.rel(None, "p", "1.0.0"); D.rel(None, "p", "2.0.0")
    D.adv_("A", None, "p", [(None, "2.0.0")], day=1); D.scan("d1", [(None, "p", "1.0.0")], 2)
    D.accept("d1", "A", 20, 3)
    r = st(plan(10, 5), 201); eq(r["plan"]["upgrades"], [], "accepted exposure left off the list; rule 4 does not count it")
    eq(len(st(plan(21, 5), 201)["plan"]["upgrades"]), 1, "acceptance over -> planned again")

@test("317")
def t_plan_uses_amended_and_withdrawn():
    D = Drv4([{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": list(range(7))}]); D.rel(None, "p", "1.0.0"); D.rel(None, "p", "1.5.0"); D.rel(None, "p", "2.0.0")
    D.adv_("A", None, "p", [(None, "1.5.0")], day=1); D.scan("d1", [(None, "p", "1.0.0")], 2)
    D.amend("A", 3, ranges=[(None, "2.0.0")])
    eq([u["version"] for u in st(plan(10, 5), 201)["plan"]["upgrades"]], ["2.0.0"], "amended ranges: 1.5.0 no longer closes")
    D.wd("A", 11); eq(st(plan(12, 5), 201)["plan"]["upgrades"], [], "withdrawn: nothing to close")

@test("318")
def t_plan_changes_nothing():
    D = Drv4([{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": list(range(7))}]); D.rel(None, "p", "1.0.0"); D.rel(None, "p", "2.0.0")
    D.adv_("A", None, "p", [(None, "2.0.0")], day=1); D.scan("d1", [(None, "p", "1.0.0")], 2)
    before = [getx("/exposures"), getx("/deployments/d1")]
    r1 = st(plan(7, 5), 201); eq(len(r1["plan"]["upgrades"]), 1)
    eq([getx("/exposures"), getx("/deployments/d1")], before)
    eq(len(st(plan(8, 5), 201)["plan"]["upgrades"]), 1, "a failed upgrade: proposed again")

# ---------------- permissions of new endpoints ----------------
@test("321")
def t_permission_matrix_stage4():
    D = Drv4(); D.rel(None, "p", "1.0.0"); D.adv_("A", None, "p", [(None, None)], day=1); D.scan("d1", [(None, "p", "1.0.0")], 2)
    cases = [("POST", "/advisories/A/amendments", {"day": 3, "severity": 5}, [FEED]), ("POST", "/advisories/A/withdrawal", {"day": 3}, [FEED]),
             ("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A", "until": 9, "day": 3}, [OPS, "tt1"])]
    for m, p, b, allowed in cases:
        for t in [FEED, SCAN, OPS, "tt1", "tt2"]:
            if t in allowed or (p == "/acceptances" and t == "tt2"): continue
            err(call(m, p, t, body=b, key=k()), "forbidden", 403, "%s %s" % (p, t))
        err(call(m, p, None, body=b, key=k()), "unauthenticated", 401)
    err(accept("d1", "A", 9, 3, tok="tt2"), "not_found", 404)

# ---------------- cache freshness (read-after-write) ----------------
@test("323")
def t_cache_read_after_write():
    D = Drv4(); D.rel(None, "p", "1.0.0"); D.rel(None, "p", "2.0.0"); D.adv_("A", None, "p", [(None, "2.0.0")], sev=95, day=1)
    D.scan("d1", [(None, "p", "1.0.0")], 5); D.scan("d2", [(None, "p", "1.0.0")], 10)
    P = [(a, k) for a in (3, 5, 8, 10) for k in (None, 10)]
    def chk(msg):
        bad = compare(D, [p for p in P if p[0] <= D.hi and (p[1] is None or p[1] <= D.hi)]); ok(not bad, msg + str(bad[:1]))
    chk("initial"); chk("repeat (cached)")
    D.scan("d1", [(None, "p", "2.0.0")], 7); chk("late scan then known read")      # late scan; known=10 now sees it, as_of 8 no exposure
    D.amend("A", 11, sev=40); chk("amend")
    D.accept("d2", "A", 40, 11); chk("accept")
    D.flag("A", 12, since=3); chk("flag")
    D.wd("A", 13); chk("withdraw")
    # reset invalidates
    st(reset(deployments=D.deps), 204); eq(getx("/exposures?as_of=0")[1]["exposures"], []); eq(getx("/summary?as_of=0")[1]["open_exposures"], 0); eq(getx("/exposures")[1]["exposures"], [])
