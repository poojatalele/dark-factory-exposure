"""Adversarial small fleets probing rule-3 validity and rule-4 completeness with the brute-force reference.
usage: PORT=.. python3 stress3.py [instances] [seed]"""
import random, sys
from lib3 import *
import ref3, test_s3
from ref3 import K

def inst(rnd, eco):
    vt = {"plain": lambda k: "1.%d.0" % k, "wren": lambda k: "1.%d.0" % k, "heron": lambda k: "1.%d" % k, "crane": lambda k: "1.%d" % k}[eco]
    nd = rnd.choice([1, 2, 3]); n = rnd.randint(4, 6); pk = ["p%d" % i for i in range(n)]; nv = rnd.randint(2, 4)
    D = test_s3.Drv([{"deployment_id": "d%d" % i, "team_id": "t1", "criticality": rnd.randint(1, 5), "windows": list(range(7))} for i in range(1, nd + 1)])
    chain = rnd.random() < 0.5
    for i, p in enumerate(pk):
        for k in range(nv):
            reqs = []
            others = [x for x in pk if x != p]
            for q in rnd.sample(others, rnd.randint(1, min(3, len(others)))):
                lo = rnd.choice([None, 0, 1, 2, 3]); hi = rnd.choice([None, 1, 2, 3, 4])
                if chain and q == pk[(i + 1) % n]: lo = k; hi = None        # chains of forced co-moves
                if lo is not None and hi is not None and lo >= hi: hi = None
                reqs.append(req(q, vt(lo) if lo is not None else None, vt(hi) if hi is not None else None))
            D.rel(eco, p, vt(k), requires=reqs)
    for d in range(1, nd + 1):
        D.scan("d%d" % d, [(eco, p, vt(rnd.randrange(nv))) for p in pk if rnd.random() < 0.9], 1)
    for i in range(rnd.randint(1, 5)):
        p = rnd.choice(pk); hi = rnd.randint(1, nv); lo = rnd.choice([None, 0])
        D.adv("A%d" % i, eco, p, [(None if lo is None else vt(0), vt(hi))] if hi > 0 else [(None, vt(1))], rnd.choice([20, 50, 80, 95]), 1)
    if rnd.random() < 0.3:
        e, p = eco, rnd.choice(pk); D.yank(eco, p, vt(nv - 1), 1)
    return D

n = int(sys.argv[1]) if len(sys.argv) > 1 else 150; rnd = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 5)
bad = []; ne = 0; multi = 0
for it in range(n):
    eco = rnd.choice(["plain", "wren", "heron", "crane"]); D = inst(rnd, eco); slots = rnd.choice([1, 2, 3, 4, 5, 8])
    r = plan(7, slots)
    if r[0] != 201: bad.append((it, "status", r[0], str(r[1])[:150])); continue
    ups = [(u["deployment_id"], (u["ecosystem"], u["package"]), K(u["ecosystem"], u["version"])) for u in r[1]["plan"]["upgrades"]]
    v = ref3.check_plan(D.model(7), 7, slots, ups); ne += bool(ups); multi += len(ups) > 2
    if v: bad.append((it, eco, slots, v[:1]))
print("instances %d, nonempty plans %d, plans with >2 upgrades %d, violations %d" % (n, ne, multi, len(bad)))
for b in bad[:8]: print("  ", str(b)[:300])
sys.exit(1 if bad else 0)
