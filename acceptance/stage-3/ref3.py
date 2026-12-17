"""Independent stage-3 reference: state replay (as_of), via, rule 3 (a)/(b), rule 4 brute force, starting policy."""
import itertools, sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'stage-2'))
import ref2
K = ref2.parse
def fixby(s): return 7 if s >= 90 else 30 if s >= 70 else 90 if s >= 40 else 180

class M3:
    def __init__(self, deps):
        self.dep = {d["deployment_id"]: dict(d, team=d.get("team_id"), pk={}, last=None) for d in deps}
        self.rel = {}      # (eco,pkg) -> {key: {"text","req":[(pkgname,lo,hi)],"yanked":bool}}
        self.adv = {}; self.open = {}; self.freeze = {}
    # ---- events
    def release(self, eco, p, v, requires=None):
        self.rel.setdefault((eco, p), {})[K(eco, v)] = {"text": v, "req": [(r["package"], r["range"]["introduced"], r["range"]["fixed"]) for r in (requires or [])], "yanked": False}
    def yank(self, eco, p, v): self.rel[(eco, p)][K(eco, v)]["yanked"] = True
    def inside(self, ad, eco, text):
        k = K(eco, text) if isinstance(text, str) else text
        return any((i is None or k >= K(eco, i)) and (f is None or k < K(eco, f)) for i, f in ad["ranges"])
    def sync(self, dep, day, advs=None):
        d = self.dep[dep]
        for a, ad in (advs or self.adv).items():
            pk = (ad["eco"], ad["package"]); now = pk in d["pk"] and self.inside(ad, ad["eco"], d["pk"][pk])
            has = (dep, a) in self.open
            if now and not has: self.open[(dep, a)] = {"opened": day, "fb": day + fixby(ad["severity"])}
            if has and not now: del self.open[(dep, a)]
    def advisory(self, a, eco, p, ranges, sev, day):
        self.adv[a] = {"eco": eco, "package": p, "ranges": ranges, "severity": sev, "exploited_day": None}
        for d in self.dep: self.sync(d, day, {a: self.adv[a]})
    def exploit(self, a, day): self.adv[a]["exploited_day"] = day
    def scan(self, dep, pk, day):
        d = self.dep[dep]; d["pk"] = {(e, p): v for e, p, v in pk}; d["last"] = day; self.sync(dep, day)
    def change(self, dep, crit=None, windows=None):
        if crit is not None: self.dep[dep]["criticality"] = crit
        if windows is not None: self.dep[dep]["windows"] = windows
    def add_freeze(self, dep, a, b): self.freeze.setdefault(dep, []).append((a, b))
    def frozen(self, dep, day): return any(a <= day <= b for a, b in self.freeze.get(dep, []))
    # ---- queries
    def reqs(self, pk, key):
        r = self.rel.get(pk, {}).get(key)
        return r["req"] if r else []
    def via(self, dep):
        d = self.dep[dep]; run = {pk: K(pk[0], v) for pk, v in d["pk"].items()}
        edges = {pk: [(pk[0], rp) for rp, lo, hi in self.reqs(pk, k) if (pk[0], rp) in run and (pk[0], rp) != pk] for pk, k in run.items()}
        required = {t for ts in edges.values() for t in ts}
        tops = sorted(pk for pk in run if pk not in required)
        reach = {}
        for t in tops:
            seen = {t}; st = [t]
            while st:
                x = st.pop()
                for y in edges[x]:
                    if y not in seen: seen.add(y); st.append(y)
            for y in seen: reach.setdefault(y, set()).add(t[1])
        return lambda pk: sorted(reach.get(pk, set()))
    def exposures(self, as_of):
        out = []; vias = {}
        for (dep, a), o in sorted(self.open.items()):
            ad = self.adv[a]; pk = (ad["eco"], ad["package"])
            if dep not in vias: vias[dep] = self.via(dep)
            out.append({"deployment_id": dep, "advisory_id": a, "ecosystem": ad["eco"], "package": ad["package"], "version": self.dep[dep]["pk"][pk],
                        "via": vias[dep](pk), "opened_day": o["opened"], "fix_by": o["fb"],
                        "exploited": ad["exploited_day"] is not None and ad["exploited_day"] <= as_of, "overdue": as_of > o["fb"]})
        return out
    def weight(self, dep, a, as_of):
        o = self.open[(dep, a)]; ad = self.adv[a]; w = self.dep[dep]["criticality"] * ad["severity"]
        if ad["exploited_day"] is not None and ad["exploited_day"] <= as_of: w *= 10
        if as_of > o["fb"]: w *= 5
        return w
    def summary(self, as_of):
        ex = self.exposures(as_of)
        return {"day": as_of, "open_exposures": len(ex), "overdue": sum(e["overdue"] for e in ex), "exploited_open": sum(e["exploited"] for e in ex),
                "risk": sum(self.weight(e["deployment_id"], e["advisory_id"], as_of) for e in ex)}
    def deployment(self, dep):
        d = self.dep[dep]
        return {"deployment_id": dep, "team_id": d["team"], "criticality": d["criticality"], "windows": d["windows"],
                "packages": [{"ecosystem": e, "package": p, "version": v} for (e, p), v in sorted(d["pk"].items())], "last_scan_day": d["last"]}

def replay(deps, events, as_of):
    """events: list of dicts {day, kind, ...} in arrival order. Returns M3 as at end of day as_of."""
    m = M3(deps)
    for ev in events:
        if ev["day"] > as_of: continue
        k = ev["kind"]
        if k == "rel": m.release(ev["eco"], ev["pkg"], ev["ver"], ev.get("requires"))
        elif k == "adv": m.advisory(ev["id"], ev["eco"], ev["pkg"], ev["ranges"], ev["sev"], ev["day"])
        elif k == "expl": m.exploit(ev["id"], ev["day"])
        elif k == "scan": m.scan(ev["dep"], ev["pk"], ev["day"])
        elif k == "chg": m.change(ev["dep"], ev.get("crit"), ev.get("windows"))
        elif k == "yank": m.yank(ev["eco"], ev["pkg"], ev["ver"])
        elif k == "freeze": m.add_freeze(ev["dep"], ev["from"], ev["until"])
    return m

# ---------------- rule 3 / rule 4 ----------------
def run_keys(m, dep): return {pk: K(pk[0], v) for pk, v in m.dep[dep]["pk"].items()}
def holds(after, eco, rp, lo, hi):
    pk = (eco, rp)
    if pk not in after: return False
    k = after[pk]
    return (lo is None or k >= K(eco, lo)) and (hi is None or k < K(eco, hi))
def valid_set(m, dep, ups):
    """ups: {pk: key} the deployment's whole plan set. Rule 3 third sentence (a),(b)."""
    after = run_keys(m, dep); after.update(ups)
    for pk, k in ups.items():
        for rp, lo, hi in m.reqs(pk, k):
            if not holds(after, pk[0], rp, lo, hi): return False
    for pk, k in after.items():
        for rp, lo, hi in m.reqs(pk, k):
            if (pk[0], rp) in ups and not holds(after, pk[0], rp, lo, hi): return False
    return True
def exposed_after(m, dep, a, ups):
    ad = m.adv[a]; pk = (ad["eco"], ad["package"]); cur = run_keys(m, dep)[pk]
    return m.inside(ad, ad["eco"], ups.get(pk, cur))
def slot_keys(plan):
    return {(pk, k) if pk[0] != "plain" else (pk, k, dep) for dep, pk, k in plan}
def allowed_targets(m, dep, pk, day=None):
    cur = run_keys(m, dep)[pk]
    return sorted(k for k, r in m.rel.get(pk, {}).items() if k > cur and not r["yanked"])

def check_plan(m, day, slots, plan):
    """plan: list of (dep, pk, key). returns list of violation strings for rule 3 and rule 4."""
    bad = []; per = {}
    for dep, pk, k in plan:
        d = m.dep[dep]
        if day % 7 not in d["windows"]: bad.append("window %s" % dep)
        if m.frozen(dep, day): bad.append("frozen %s" % dep)
        if pk not in d["pk"]: bad.append("not run %s %s" % (dep, pk))
        elif k not in m.rel.get(pk, {}) or m.rel[pk][k]["yanked"] or not k > K(pk[0], d["pk"][pk]): bad.append("target invalid %s %s" % (dep, pk))
        if (dep, pk) in per: bad.append("dup")
        per[(dep, pk)] = k
    if len(slot_keys(plan)) > slots: bad.append("slots exceeded %d > %d" % (len(slot_keys(plan)), slots))
    bydep = {}
    for (dep, pk), k in per.items(): bydep.setdefault(dep, {})[pk] = k
    for dep, ups in bydep.items():
        if not bad and not valid_set(m, dep, ups): bad.append("requirements broken on %s %r" % (dep, ups))
    if bad: return bad
    used = slot_keys(plan)
    if len(used) >= slots: return bad
    for dep, d in sorted(m.dep.items()):
        if day % 7 not in d["windows"] or m.frozen(dep, day): continue
        opens = [a for (dd, a) in m.open if dd == dep]
        plan_d = bydep.get(dep, {})
        still = [a for a in opens if exposed_after(m, dep, a, plan_d)]
        if not still: continue
        pkgs = [pk for pk in sorted(m.dep[dep]["pk"]) if pk not in plan_d]
        cands = [[None] + allowed_targets(m, dep, pk) for pk in pkgs]
        for combo in itertools.product(*cands):
            S = {pk: k for pk, k in zip(pkgs, combo) if k is not None}
            if not S: continue
            ups = dict(plan_d); ups.update(S)
            if not valid_set(m, dep, ups): continue
            extra = {(pk, k) if pk[0] != "plain" else (pk, k, dep) for pk, k in S.items()}
            if len(used | extra) > slots: continue
            if any(not exposed_after(m, dep, a, ups) for a in still):
                bad.append("rule 4: %s could add %r (slots used %d of %d)" % (dep, {pk: k for pk, k in S.items()}, len(used), slots)); return bad
    return bad

def policy(m, day, slots, maxset=4):
    """Stage-3 starting policy (spec wording; tie-breaks of the minimum set are mine)."""
    elig = [dep for dep, d in m.dep.items() if day % 7 in d["windows"] and not m.frozen(dep, day)]
    ranked = sorted((-m.weight(dep, a, day), dep, a) for (dep, a) in m.open if dep in elig)
    plan = {}
    def fits(dep, ups_dep, cand_plan):
        return len(slot_keys(cand_plan)) <= slots
    def flat(p): return [(dep, pk, k) for (dep, pk), k in p.items()]
    def dep_ups(p, dep): return {pk: k for (d, pk), k in p.items() if d == dep}
    while True:
        added = False
        for _, dep, a in ranked:
            ad = m.adv[a]; pk = (ad["eco"], ad["package"])
            if (dep, pk) in plan or not exposed_after(m, dep, a, dep_ups(plan, dep)): continue
            for k in allowed_targets(m, dep, pk):
                if m.inside(ad, ad["eco"], k): continue
                trial = dict(plan); trial[(dep, pk)] = k
                if valid_set(m, dep, dep_ups(trial, dep)) and fits(dep, None, flat(trial)):
                    plan = trial; added = True; break
        if added: continue
        for _, dep, a in ranked:
            if not exposed_after(m, dep, a, dep_ups(plan, dep)): continue
            plan_d = dep_ups(plan, dep); pkgs = [p for p in sorted(m.dep[dep]["pk"]) if p not in plan_d]
            best = None
            for size in range(2, maxset + 1):
                for sub in itertools.combinations(pkgs, size):
                    for combo in itertools.product(*[allowed_targets(m, dep, p) for p in sub]):
                        S = dict(zip(sub, combo)); ups = dict(plan_d); ups.update(S)
                        if exposed_after(m, dep, a, ups) or not valid_set(m, dep, ups): continue
                        trial = dict(plan); trial.update({(dep, p): k for p, k in S.items()})
                        if fits(dep, None, flat(trial)): best = trial; break
                    if best: break
                if best: break
            if best: plan = best; added = True; break
        if not added: break
    return flat(plan)
