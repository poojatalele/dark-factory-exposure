"""Quarter-loss comparison: service plans vs §14 baseline plans, same random scenario, loss computed by ref.Model.
Also cross-checks service exposures/summary against the reference each day. Usage: PORT=.. python3 loss_compare.py [seeds] [deps] [days]"""
import random, sys, json
from lib import *
import ref

OPEN = float(__import__('os').environ.get('OPEN', '0'))
def scenario(seed, nd, days):
    rnd = random.Random(seed)
    pk = ["p%d" % i for i in range(8)]
    deps = [{"deployment_id": "d%02d" % i, "team_id": "t1", "criticality": rnd.randint(1, 5), "windows": sorted(rnd.sample(range(7), rnd.randint(1, 3)))} for i in range(nd)]
    events = {}
    for p in pk:
        for j in range(6): events.setdefault(0 if j < 4 else rnd.randint(1, days), []).append(("rel", p, "1.%d.0" % j))
    for a in range(nd * 2):
        p = rnd.choice(pk); lo = rnd.randint(0, 3); hi = rnd.randint(lo + 1, 5)
        events.setdefault(rnd.randint(0, days), []).append(("adv", "A%03d" % a, p, [(("1.%d.0" % lo) if lo else None, None if rnd.random() < OPEN else "1.%d.0" % hi)], rnd.choice([20, 45, 75, 95]), rnd.randint(0, days)))
    initial = {d["deployment_id"]: [(p, "1.0.0") for p in rnd.sample(pk, 4)] for d in deps}
    expl = {rnd.randint(1, days): "A%03d" % rnd.randint(0, nd * 2 - 1) for _ in range(nd // 2)}
    return deps, events, initial, expl

def play(seed, nd, days, use_service, slots=3):
    deps, events, initial, expl = scenario(seed, nd, days)
    m = ref.Model(deps); loss = 0; mism = 0
    if use_service:
        st(reset(deployments=[dict(d, team_id="t1") for d in deps]), 204)
    announced = set()
    for day in range(days):
        for ev in events.get(day, []):
            if ev[0] == "rel":
                m.release(ev[1], ev[2])
                if use_service: st(rel(ev[1], ev[2], day), 201)
        if day == 0:
            for d, pk in initial.items():
                m.scan(d, pk, 0)
                if use_service: st(scan(d, pk, 0), 200)
        for ev in events.get(day, []):
            if ev[0] == "adv":
                m.advisory(ev[1], ev[2], ev[3], ev[4], day)
                if use_service: st(adv(ev[1], ev[2], [R(*r) for r in ev[3]], ev[4], 100, day), 201)
        if day in expl and expl[day] in m.adv and m.adv[expl[day]]["exploited_day"] is None:
            m.exploit(expl[day], day)
            if use_service: st(post("/advisories/%s/exploited" % expl[day], FEED, {"day": day}), 200)
        base = m.baseline_plan(day, slots)
        if use_service:
            plan = st(post("/plans", OPS, {"day": day, "slots": slots}), 201)["plan"]["upgrades"]
            plan = [(u["deployment_id"], u["package"], u["version"]) for u in plan]
            # rule checks
            allowed = {(d["deployment_id"]) for d in deps if day % 7 in d["windows"]}
            ok(len(plan) <= slots and len({(a, b) for a, b, _ in plan}) == len(plan), "plan size/uniqueness")
            for d, p, v in plan:
                ok(d in allowed and p in m.dep[d]["packages"] and ref.V(v) > m.dep[d]["packages"][p] and ref.V(v) in m.rel[p], "rule 3 violated %r day %d" % ((d, p, v), day))
        else: plan = base
        m.apply(plan, day)
        if use_service:
            for d, p, v in plan:
                st(scan(d, [(a, ref.S(b)) for a, b in sorted(m.dep[d]["packages"].items())], day), 200)
            # cross-check exposures + summary
            got = [(e["deployment_id"], e["advisory_id"], e["opened_day"], e["fix_by"]) for e in st(exps(q="?limit=500"), 200)["exposures"]]
            want = sorted((d, a, o, m.fb[(d, a)]) for (d, a), o in m.open.items())
            if got != want: mism += 1
            s = st(call("GET", "/summary", OPS), 200)
            if s["risk"] != m.risk(day) or s["open_exposures"] != len(m.open): mism += 1
            # rule 4: if fewer than slots, baseline would find nothing more (baseline set size <= service size is not required; check no closable remains)
            if len(plan) < slots:
                m2 = m  # after applying, any remaining closable exposure in window would violate rule 4
                used = {(d, p) for d, p, _ in plan}
                rest = [x for x in ref.Model.baseline_plan(m, day, 1000) if (x[0], x[1]) not in used]
                if rest: mism += 1000
        loss += m.risk(day)
    return loss, mism

if __name__ == "__main__":
    seeds = int(sys.argv[1]) if len(sys.argv) > 1 else 5
    nd = int(sys.argv[2]) if len(sys.argv) > 2 else 12
    days = int(sys.argv[3]) if len(sys.argv) > 3 else 90
    tot_b = tot_s = 0
    for s in range(seeds):
        lb, _ = play(s, nd, days, False); ls, mm = play(s, nd, days, True)
        tot_b += lb; tot_s += ls
        print("seed %d baseline_loss=%d service_loss=%d diff=%+d (%.1f%%) mismatches=%d" % (s, lb, ls, ls - lb, 100.0 * (ls - lb) / max(lb, 1), mm))
    print("TOTAL baseline=%d service=%d" % (tot_b, tot_s))
