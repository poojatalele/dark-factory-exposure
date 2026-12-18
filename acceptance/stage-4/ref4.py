"""Independent reference of the stage-4 bitemporal model (written from the ledger MODEL paragraph).
events: list of dicts in ACCEPTANCE order (seq = list index), each with 'kind','day' and kind-specific fields.
kinds: rel, adv, amend, wd, flag, scan, chg, acc, other (any other accepted request: only its day matters)."""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "stage-3"))
import ref3
from ref3 import K

def fixdays(s): return 7 if s >= 90 else 30 if s >= 70 else 90 if s >= 40 else 180

def prefix(events, known):
    if known is None: return list(enumerate(events))
    cut = None
    for i, e in enumerate(events):
        if e["day"] > known: cut = i; break
    return [(i, e) for i, e in enumerate(events) if cut is None or i < cut]

def evaluate(deps, events, D, known=None):
    """returns dict with exposures/summary/deployments at the end of day D over the prefix selected by `known`."""
    pre = prefix(events, known)
    dep = {d["deployment_id"]: dict(crit=d["criticality"], win=d["windows"], team=d.get("team_id"), pk={}, scan_day=None) for d in deps}
    adv = {}; opened = {}; rels = {}; flags = {}; accs = []
    ordered = sorted([(e["day"], i, e) for i, e in pre if e["day"] <= D], key=lambda t: (t[0], t[1]))
    for i, e in pre:
        if e["kind"] == "flag": flags[e["id"]] = e["exploited_day"]
        if e["kind"] == "acc" and e["day"] <= D: accs.append(e)
    def inside(a, text):
        eco = a["eco"]; k = K(eco, text)
        return any((lo is None or k >= K(eco, lo)) and (hi is None or k < K(eco, hi)) for lo, hi in a["ranges"])
    def holds(d, aid):
        a = adv.get(aid)
        if not a or a["wd"]: return False
        pk = (a["eco"], a["pkg"]); return pk in dep[d]["pk"] and inside(a, dep[d]["pk"][pk])
    def sync(d, aid, day):
        h = holds(d, aid); has = (d, aid) in opened
        if h and not has: opened[(d, aid)] = day
        if has and not h: del opened[(d, aid)]
    for day, i, e in ordered:
        k = e["kind"]
        if k == "rel": rels.setdefault((e["eco"], e["pkg"]), {})[K(e["eco"], e["ver"])] = [(r["package"], r["range"]["introduced"], r["range"]["fixed"]) for r in (e.get("requires") or [])]
        elif k == "adv":
            adv[e["id"]] = dict(eco=e["eco"], pkg=e["pkg"], ranges=list(e["ranges"]), sev=e["sev"], wd=False)
            for d in dep: sync(d, e["id"], day)
        elif k == "amend":
            a = adv[e["id"]]
            if e.get("ranges") is not None: a["ranges"] = list(e["ranges"])
            if e.get("sev") is not None: a["sev"] = e["sev"]
            for d in dep: sync(d, e["id"], day)
        elif k == "wd":
            adv[e["id"]]["wd"] = True
            for d in dep: sync(d, e["id"], day)
        elif k == "scan":
            dep[e["dep"]]["pk"] = {(a, b): v for a, b, v in e["pk"]}; dep[e["dep"]]["scan_day"] = day
            for aid in adv: sync(e["dep"], aid, day)
        elif k == "chg":
            if e.get("crit") is not None: dep[e["dep"]]["crit"] = e["crit"]
            if e.get("windows") is not None: dep[e["dep"]]["win"] = e["windows"]
    def via_of(d):
        run = {pk: K(pk[0], v) for pk, v in dep[d]["pk"].items()}
        edges = {pk: [(pk[0], rp) for rp, lo, hi in rels.get(pk, {}).get(k, []) if (pk[0], rp) in run and (pk[0], rp) != pk] for pk, k in run.items()}
        required = {t for ts in edges.values() for t in ts}; reach = {}
        for t in sorted(pk for pk in run if pk not in required):
            seen = {t}; st = [t]
            while st:
                x = st.pop()
                for y in edges[x]:
                    if y not in seen: seen.add(y); st.append(y)
            for y in seen: reach.setdefault(y, set()).add(t[1])
        return lambda pk: sorted(reach.get(pk, set()))
    out = []; vias = {}
    for (d, aid), od in sorted(opened.items()):
        a = adv[aid]; pk = (a["eco"], a["pkg"]); vias.setdefault(d, via_of(d))
        fb = od + fixdays(a["sev"]); xd = flags.get(aid)
        covering = [c["until"] for c in accs if c["dep"] == d and c["id"] == aid and c["day"] <= D <= c["until"]]
        au = max(covering) if covering else None
        w = dep[d]["crit"] * a["sev"] * (10 if xd is not None and xd <= D else 1) * (5 if D > fb else 1)
        out.append({"deployment_id": d, "advisory_id": aid, "ecosystem": a["eco"], "package": a["pkg"], "version": dep[d]["pk"][pk], "via": vias[d](pk),
                    "opened_day": od, "fix_by": fb, "exploited": xd is not None and xd <= D, "overdue": D > fb and au is None, "accepted_until": au,
                    "_w": 0 if au is not None else w})
    summ = {"day": D, "open_exposures": len(out), "overdue": sum(e["overdue"] for e in out), "exploited_open": sum(e["exploited"] for e in out), "risk": sum(e["_w"] for e in out)}
    exps = [{k: v for k, v in e.items() if k != "_w"} for e in out]
    deps_out = {}
    for d, s in dep.items():
        deps_out[d] = {"deployment_id": d, "team_id": s["team"], "criticality": s["crit"], "windows": s["win"],
                       "packages": [{"ecosystem": e, "package": p, "version": v} for (e, p), v in sorted(s["pk"].items())], "last_scan_day": s["scan_day"]}
    return {"exposures": exps, "summary": summ, "deployments": deps_out}
