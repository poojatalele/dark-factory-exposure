"""Quarter loss, dependency-heavy fleets: service vs stage-3 starting-policy reference (ref3.policy).
Usage: PORT=.. python3 loss_compare3.py [seeds] [deps] [days] [slots]"""
import random, sys, os
from lib3 import *
import ref3
from ref3 import M3, K

def vt(e, k): return {"plain": "1.%d.0" % k, "wren": "1.%d.0" % k, "heron": "1.%d" % k, "crane": "1.%d-1" % k}[e]
def scenario(seed, nd, days):
    r = random.Random(seed); ecos = ["plain", "wren", "heron", "crane"]
    pk = [(ecos[i % 4], "p%d" % (i // 4)) for i in range(12)]
    deps = [{"deployment_id": "d%02d" % i, "team_id": "t1", "criticality": r.randint(1, 5), "windows": sorted(r.sample(range(7), r.randint(2, 4)))} for i in range(nd)]
    ev = {}
    for e, p in pk:
        for k in range(6):
            reqs = []
            for q in r.sample([x for x in pk if x[0] == e and x != (e, p)], r.randint(0, 2) if k else 0):
                lo = r.choice([None, 0, 1, 2]); hi = r.choice([None, 2, 3, 4, 5])
                if lo is not None and hi is not None and lo >= hi: hi = None
                reqs.append({"package": q[1], "range": {"introduced": vt(e, lo) if lo is not None else None, "fixed": vt(e, hi) if hi is not None else None}})
            ev.setdefault(0 if k < 4 else r.randint(1, days), []).append(("rel", e, p, vt(e, k), reqs))
    for a in range(nd * 2):
        e, p = r.choice(pk); lo = r.randint(0, 2); hi = r.randint(lo + 1, 5)
        ev.setdefault(r.randint(0, days), []).append(("adv", "A%03d" % a, e, p, [(vt(e, lo) if lo else None, vt(e, hi))], r.choice([20, 45, 75, 95])))
    init = {d["deployment_id"]: [(e, p, vt(e, r.randint(0, 2))) for e, p in r.sample(pk, 6)] for d in deps}
    expl = {r.randint(1, days): "A%03d" % r.randint(0, nd * 2 - 1) for _ in range(nd // 2)}
    return deps, ev, init, expl

def play(seed, nd, days, slots, svc):
    deps, ev, init, expl = scenario(seed, nd, days); m = M3(deps); loss = 0; mism = []
    if svc: st(reset(deployments=deps), 204)
    for day in range(days):
        for e in ev.get(day, []):
            if e[0] == "rel":
                m.release(e[1], e[2], e[3], e[4])
                if svc: st(rel3(e[1], e[2], e[3], day, e[4]), 201)
        if day == 0:
            for d, pk in init.items():
                m.scan(d, pk, 0)
                if svc: st(scan2(d, pk, 0), 200)
        for e in ev.get(day, []):
            if e[0] == "adv":
                m.advisory(e[1], e[2], e[3], e[4], e[5], day)
                if svc: st(adv2(e[1], e[2], e[3], [R(*x) for x in e[4]], e[5], 100, day), 201)
        if day in expl and expl[day] in m.adv and m.adv[expl[day]]["exploited_day"] is None:
            m.exploit(expl[day], day)
            if svc: st(post("/advisories/%s/exploited" % expl[day], FEED, {"day": day}), 200)
        if svc:
            r = st(plan(day, slots), 201)["plan"]["upgrades"]
            got = [(u["deployment_id"], (u["ecosystem"], u["package"]), K(u["ecosystem"], u["version"])) for u in r]
            v = ref3.check_plan(m, day, slots, got)
            if v: mism.append((day, v[:1]))
            use = got
        else: use = ref3.policy(m, day, slots)
        for dep, pk, k in use: m.dep[dep]["pk"][pk] = m.rel[pk][k]["text"]
        for dep in {u[0] for u in use}: m.sync(dep, day)
        if svc:
            for dep in sorted({u[0] for u in use}):
                st(scan2(dep, [(e, p, v) for (e, p), v in sorted(m.dep[dep]["pk"].items())], day), 200)
            g = [(e["deployment_id"], e["advisory_id"], e["opened_day"], e["fix_by"], e["via"]) for e in st(exps(q="?limit=500"), 200)["exposures"]]
            w = sorted((x["deployment_id"], x["advisory_id"], x["opened_day"], x["fix_by"], x["via"]) for x in m.exposures(day))
            if g != w: mism.append((day, "exposures/via differ"))
            s = st(call("GET", "/summary", OPS), 200)
            if s != m.summary(day): mism.append((day, "summary", s, m.summary(day)))
        loss += sum(m.weight(dep, a, day) for (dep, a) in m.open)
    return loss, mism

if __name__ == "__main__":
    seeds = int(sys.argv[1]) if len(sys.argv) > 1 else 5; nd = int(sys.argv[2]) if len(sys.argv) > 2 else 8
    days = int(sys.argv[3]) if len(sys.argv) > 3 else 60; slots = int(sys.argv[4]) if len(sys.argv) > 4 else 4
    tb = ts = worse = better = 0
    for s in range(seeds):
        lb, _ = play(s, nd, days, slots, False); ls, mm = play(s, nd, days, slots, True)
        tb += lb; ts += ls; worse += ls > lb; better += ls < lb
        print("seed %d ref_policy_loss=%d service_loss=%d diff=%+d (%.1f%%) violations/mismatches=%d %s" % (s, lb, ls, ls - lb, 100.0 * (ls - lb) / max(lb, 1), len(mm), mm[:1])); sys.stdout.flush()
    print("TOTAL ref=%d service=%d better=%d worse=%d of %d" % (tb, ts, better, worse, seeds))
