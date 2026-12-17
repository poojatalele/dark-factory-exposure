"""Independent reference model: exposures, weights, summary, baseline §14 policy."""
def V(s): return tuple(int(x) for x in s.split("."))
def S(v): return "%d.%d.%d" % v
def inside(v, rng):
    i, f = rng
    return (i is None or v >= i) and (f is None or v < f)
def exposed(v, adv): return any(inside(v, r) for r in adv["ranges"])
def fixby(sev): return 7 if sev >= 90 else 30 if sev >= 70 else 90 if sev >= 40 else 180

class Model:
    def __init__(self, deps):
        self.dep = {d["deployment_id"]: dict(d, packages={}) for d in deps}
        self.rel = {}; self.adv = {}; self.open = {}  # (dep, adv) -> opened_day
        self.fb = {}
    def release(self, p, v): self.rel.setdefault(p, set()).add(V(v))
    def _sync(self, dep, day, advs=None):
        d = self.dep[dep]
        for a, ad in (advs or self.adv).items():
            now = ad["package"] in d["packages"] and exposed(d["packages"][ad["package"]], ad)
            has = (dep, a) in self.open
            if now and not has: self.open[(dep, a)] = day; self.fb[(dep, a)] = day + fixby(ad["severity"])
            if has and not now: del self.open[(dep, a)]; del self.fb[(dep, a)]
    def advisory(self, a, p, ranges, sev, day):
        self.adv[a] = {"package": p, "ranges": [(V(i) if i else None, V(f) if f else None) for i, f in ranges], "severity": sev, "exploited_day": None}
        for dep in self.dep: self._sync(dep, day, {a: self.adv[a]})
    def exploit(self, a, day): self.adv[a]["exploited_day"] = day
    def scan(self, dep, pk, day):
        self.dep[dep]["packages"] = {p: V(v) for p, v in pk}; self._sync(dep, day)
    def weight(self, key, day):
        dep, a = key; ad = self.adv[a]
        w = self.dep[dep]["criticality"] * ad["severity"]
        if ad["exploited_day"] is not None and ad["exploited_day"] <= day: w *= 10
        if day > self.fb[key]: w *= 5
        return w
    def risk(self, day): return sum(self.weight(k, day) for k in self.open)
    def baseline_plan(self, day, slots):
        cands = []
        for (dep, a) in self.open:
            d = self.dep[dep]
            if day % 7 not in d["windows"]: continue
            ad = self.adv[a]; cur = d["packages"][ad["package"]]
            newer = sorted(v for v in self.rel.get(ad["package"], ()) if v > cur and not exposed(v, ad))
            if newer: cands.append((-self.weight((dep, a), day), dep, a, newer[0]))
        cands.sort(); plan = {}
        for _, dep, a, v in cands:
            if len(plan) >= slots: break
            p = self.adv[a]["package"]
            if (dep, p) not in plan: plan[(dep, p)] = v
        return [(d, p, S(v)) for (d, p), v in sorted(plan.items())]
    def apply(self, plan, day):
        for d, p, v in plan: self.dep[d]["packages"][p] = V(v)
        for d in {x[0] for x in plan}: self._sync(d, day)
