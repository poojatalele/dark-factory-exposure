"""Quarter-loss: service vs independent reference of the stage-2 starting policy (spec 'A starting policy').
Usage: PORT=.. python3 loss_compare2.py [seeds] [deps] [days] [slots]  (env SHARE=1 for shared-slot-heavy, OPEN=0.3 open-ended ranges)"""
import random, sys, os
from lib2 import *
import ref2

OPEN = float(os.environ.get("OPEN", "0")); SHARE = int(os.environ.get("SHARE", "0"))
K = ref2.parse
def fixby(s): return 7 if s >= 90 else 30 if s >= 70 else 90 if s >= 40 else 180

class M:
    def __init__(self, deps): 
        self.dep = {d["deployment_id"]: dict(d, pk={}) for d in deps}   # pk: (eco,pkg) -> text
        self.rel = {}; self.yanked = set(); self.adv = {}; self.open = {}; self.fb = {}; self.freeze = {}
    def release(self, eco, p, v): self.rel.setdefault((eco, p), {})[K(eco, v)] = v
    def inside(self, a, eco, v):
        k = K(eco, v)
        return any((i is None or k >= K(eco, i)) and (f is None or k < K(eco, f)) for i, f in a["ranges"])
    def sync(self, dep, day, advs=None):
        d = self.dep[dep]
        for a, ad in (advs or self.adv).items():
            pk = (ad["eco"], ad["package"]); now = pk in d["pk"] and self.inside(ad, ad["eco"], d["pk"][pk])
            has = (dep, a) in self.open
            if now and not has: self.open[(dep, a)] = day; self.fb[(dep, a)] = day + fixby(ad["severity"])
            if has and not now: del self.open[(dep, a)]; del self.fb[(dep, a)]
    def advisory(self, a, eco, p, ranges, sev, day):
        self.adv[a] = {"eco": eco, "package": p, "ranges": ranges, "severity": sev, "exploited_day": None}
        for d in self.dep: self.sync(d, day, {a: self.adv[a]})
    def scan(self, dep, pk, day): self.dep[dep]["pk"] = dict(pk); self.sync(dep, day)
    def w(self, key, day):
        dep, a = key; ad = self.adv[a]; x = self.dep[dep]["criticality"] * ad["severity"]
        if ad["exploited_day"] is not None and ad["exploited_day"] <= day: x *= 10
        if day > self.fb[key]: x *= 5
        return x
    def risk(self, day): return sum(self.w(k, day) for k in self.open)
    def frozen(self, dep, day): return any(a <= day <= b for a, b in self.freeze.get(dep, []))
    def policy(self, day, slots):
        c = []
        for (dep, a) in self.open:
            d = self.dep[dep]
            if day % 7 not in d["windows"] or self.frozen(dep, day): continue
            ad = self.adv[a]; pk = (ad["eco"], ad["package"]); cur = K(ad["eco"], d["pk"][pk])
            cands = [k for k in self.rel.get(pk, {}) if k > cur and (pk, k) not in self.yanked and not self.inside(ad, ad["eco"], self.rel[pk][k])]
            if cands: c.append((-self.w((dep, a), day), dep, a))
        c.sort(); plan = {}; used = set()
        for _, dep, a in c:
            ad = self.adv[a]; pk = (ad["eco"], ad["package"])
            if (dep, pk) in plan: continue
            cur = K(ad["eco"], self.dep[dep]["pk"][pk])
            for k in sorted(k for k in self.rel[pk] if k > cur and (pk, k) not in self.yanked and not self.inside(ad, ad["eco"], self.rel[pk][k])):
                slot = (pk, k) if pk[0] != "plain" else (pk, k, dep)
                cost = 0 if slot in used else 1
                if len(used) + cost <= slots:
                    plan[(dep, pk)] = k; used.add(slot); break
        return [(dep, pk, k) for (dep, pk), k in sorted(plan.items())]
    def apply(self, plan, day):
        for dep, pk, k in plan: self.dep[dep]["pk"][pk] = self.rel[pk][k]
        for dep in {p[0] for p in plan}: self.sync(dep, day)

VF = {"plain": lambda j: "1.%d.0" % j, "wren": lambda j: "1.%d.0" % j if j % 3 else "1.%d.0-rc.1" % j, "heron": lambda j: "1.%d" % j, "crane": lambda j: "1.%d-1" % j}
def scenario(seed, nd, days):
    r = random.Random(seed); pkgs = [(e, "p%d" % i) for i in range(6) for e in [ECOS[i % 4]]] if not SHARE else [(e, "p%d" % i) for i in range(4) for e in ["heron", "wren"][i % 2:i % 2 + 1]]
    deps = [{"deployment_id": "d%02d" % i, "team_id": "t1", "criticality": r.randint(1, 5), "windows": sorted(r.sample(range(7), r.randint(1, 4)))} for i in range(nd)]
    ev = {}
    for e, p in pkgs:
        for j in range(7): ev.setdefault(0 if j < 4 else r.randint(1, days), []).append(("rel", e, p, VF[e](j)))
    for a in range(nd + 6):
        e, p = r.choice(pkgs); lo = r.randint(0, 3); hi = r.randint(lo + 1, 5)
        ev.setdefault(r.randint(0, days), []).append(("adv", "A%03d" % a, e, p, [((VF[e](lo) if lo else None), None if r.random() < OPEN else VF[e](hi))], r.choice([20, 45, 75, 95])))
    init = {d["deployment_id"]: [(e, p, VF[e](r.randint(0, 2))) for e, p in (pkgs if SHARE else r.sample(pkgs, 4)) if True] for d in deps}
    yanks = {r.randint(2, days): (lambda e, p: (e, p, VF[e](r.randint(3, 5))))(*r.choice(pkgs)) for _ in range(3)}
    frz = [(r.choice(deps)["deployment_id"], r.randint(0, days - 5)) for _ in range(nd // 2)]
    expl = {r.randint(1, days): "A%03d" % r.randint(0, nd + 5) for _ in range(nd // 3)}
    return deps, ev, init, yanks, frz, expl

def play(seed, nd, days, slots, svc):
    deps, ev, init, yanks, frz, expl = scenario(seed, nd, days)
    m = M(deps); loss = 0; mism = 0
    if svc: st(reset(deployments=deps), 204)
    for day in range(days):
        for e in ev.get(day, []):
            if e[0] == "rel":
                m.release(e[1], e[2], e[3])
                if svc: st(rel2(e[1], e[2], e[3], day), 201)
        if day == 0:
            for d, pk in init.items():
                m.scan(d, [((e, p), v) for e, p, v in pk], 0)
                if svc: st(scan2(d, pk, 0), 200)
        for e in ev.get(day, []):
            if e[0] == "adv":
                m.advisory(e[1], e[2], e[3], e[4], e[5], day)
                if svc: st(adv2(e[1], e[2], e[3], [R(*x) for x in e[4]], e[5], 100, day), 201)
        if day in yanks:
            e, p, v = yanks[day]; k = K(e, v)
            if k in m.rel.get((e, p), {}) and ((e, p), k) not in m.yanked:
                m.yanked.add(((e, p), k))
                if svc: st(yank(e, p, v, day), 200)
        for dep, d0 in frz:
            if d0 == day:
                m.freeze.setdefault(dep, []).append((day + 1, day + 2))
                if svc: st(freeze(dep, day + 1, day + 2, day), 201)
        if day in expl and expl[day] in m.adv and m.adv[expl[day]]["exploited_day"] is None:
            m.adv[expl[day]]["exploited_day"] = day
            if svc: st(post("/advisories/%s/exploited" % expl[day], FEED, {"day": day}), 200)
        base = m.policy(day, slots)
        if svc:
            pl = st(plan(day, slots), 201)["plan"]["upgrades"]
            got = [(u["deployment_id"], (u["ecosystem"], u["package"]), K(u["ecosystem"], u["version"])) for u in pl]
            # rule 3
            used = set()
            for dep, pk, k in got:
                d = m.dep[dep]
                ok(day % 7 in d["windows"] and not m.frozen(dep, day), "window/freeze violation %s day %d" % (dep, day))
                ok(pk in d["pk"] and k > K(pk[0], d["pk"][pk]) and k in m.rel[pk] and (pk, k) not in m.yanked, "rule 3 violation %r day %d" % ((dep, pk, k), day))
                used.add((pk, k) if pk[0] != "plain" else (pk, k, dep))
            ok(len(used) <= slots and len({(a, b) for a, b, _ in got}) == len(got), "slots %d > %d day %d" % (len(used), slots, day))
            for u in pl:   # text as released
                ok(u["version"] == m.rel[(u["ecosystem"], u["package"])][K(u["ecosystem"], u["version"])], "version text")
            plan_m = got
        else: plan_m = base
        m.apply(plan_m, day)
        if svc:
            # rule 4 check: with slots to spare any remaining closable exposure (not same dep+pkg already upgraded) would violate it
            if len(used) < slots:
                done = {(a, b) for a, b, _ in got}
                for pk_ in []: pass
                rest = [x for x in m.policy(day, 10 ** 6) if (x[0], x[1]) not in done]
                if rest: mism += 1000
            for dep, pk, k in got:
                full = [(a, b, v) for (a, b), v in sorted(m.dep[dep]["pk"].items())]
                st(scan2(dep, full, day), 200)
            g = [(e["deployment_id"], e["advisory_id"], e["opened_day"], e["fix_by"]) for e in st(exps(q="?limit=500"), 200)["exposures"]]
            if g != sorted((d, a, o, m.fb[(d, a)]) for (d, a), o in m.open.items()): mism += 1
            s = st(call("GET", "/summary", OPS), 200)
            if s["risk"] != m.risk(day) or s["open_exposures"] != len(m.open): mism += 1
        loss += m.risk(day)
    return loss, mism

if __name__ == "__main__":
    seeds = int(sys.argv[1]) if len(sys.argv) > 1 else 6; nd = int(sys.argv[2]) if len(sys.argv) > 2 else 14
    days = int(sys.argv[3]) if len(sys.argv) > 3 else 90; slots = int(sys.argv[4]) if len(sys.argv) > 4 else 3
    tb = ts = 0; worse = 0; better = 0
    for s in range(seeds):
        lb, _ = play(s, nd, days, slots, False); ls, mm = play(s, nd, days, slots, True)
        tb += lb; ts += ls; worse += ls > lb; better += ls < lb
        print("seed %d ref_policy_loss=%d service_loss=%d diff=%+d (%.1f%%) mismatches=%d" % (s, lb, ls, ls - lb, 100.0 * (ls - lb) / max(lb, 1), mm)); sys.stdout.flush()
    print("TOTAL ref=%d service=%d  better=%d worse=%d of %d" % (tb, ts, better, worse, seeds))
