"""Max volume with dependencies, as_of and plan timing. PORT=.. python3 perf3.py"""
import time, random
from concurrent.futures import ThreadPoolExecutor
from lib3 import *
rnd = random.Random(2)
teams = [{"team_id": "t%d" % i, "token": "tok%d" % i} for i in range(20)]
deps = [{"deployment_id": "d%03d" % i, "team_id": "t%d" % (i % 20), "criticality": rnd.randint(1, 5), "windows": list(range(7))} for i in range(300)]
st(reset(teams, deps), 204)
VER = {"plain": lambda k: "1.%d.0" % k, "wren": lambda k: "1.%d.0" % k, "heron": lambda k: "1.%d" % k, "crane": lambda k: "1.%d-1" % k}
pk = [(ECOS[i % 4], "pkg%d" % (i // 4)) for i in range(100)]
def mkrel(i):
    e, p = pk[i % 100]; k = i // 100
    others = [x for x in pk if x[0] == e and x != (e, p)]
    reqs = [req(q[1], VER[e](0), VER[e](rnd.randint(1, 29)) if rnd.random() < 0.5 else None) for q in rnd.sample(others, 10 if rnd.random() < 0.5 else rnd.randint(0, 10))]
    return rel3(e, p, VER[e](k), 0, reqs)
with ThreadPoolExecutor(50) as ex:
    t = time.time(); out = list(ex.map(mkrel, range(3000))); print("3000 releases (<=10 requires) %.1fs" % (time.time() - t), {o[0] for o in out})
    # advisories + scans over days to build 180-day history
    out = list(ex.map(lambda i: adv2("A%d" % i, pk[i % 100][0], pk[i % 100][1], [R(VER[pk[i % 100][0]](0), VER[pk[i % 100][0]](2 + i % 25))], 30 + i % 70, 100, 0), range(600))); print("600 advisories", {o[0] for o in out})
    t = time.time()
    for day in range(1, 181):
        for d in rnd.sample(range(300), 4):
            ps = rnd.sample(pk, 30); r = scan2("d%03d" % d, [(e, p, VER[e](rnd.randint(0, 29))) for e, p in ps], day)
            assert r[0] == 200, r
    print("180 days of scans %.1fs" % (time.time() - t))
    def lat(f):
        t = time.time(); r = f(); return time.time() - t, r
    for label, f in [("GET /summary", lambda i: call("GET", "/summary", OPS)), ("GET /exposures", lambda i: call("GET", "/exposures?limit=500", OPS)),
                     ("as_of summary", lambda i: call("GET", "/summary?as_of=%d" % (i * 3 % 181), OPS)), ("as_of exposures", lambda i: call("GET", "/exposures?limit=500&as_of=%d" % (i * 3 % 181), OPS)),
                     ("as_of deployment", lambda i: call("GET", "/deployments/d%03d?as_of=%d" % (i, i * 3 % 181), OPS))]:
        res = list(ex.map(lambda i: lat(lambda: f(i)), range(50))); mx = max(r[0] for r in res)
        print("%-20s x50 concurrent max %.3fs %s %s" % (label, mx, "OK" if mx <= 1 else "SLOW", {r[1][0] for r in res}))
    seq = [lat(lambda a=a: call("GET", "/exposures?limit=500&as_of=%d" % a, OPS)) for a in (0, 90, 180)]; print("as_of exposures sequential", ["%.3f" % s[0] for s in seq])
for slots in [1000, 50]:
    t = time.time(); r = plan(181 + (0 if slots == 1000 else 1), slots); print("plan slots=%d %.3fs status %s upgrades %d" % (slots, time.time() - t, r[0], len(r[1]["plan"]["upgrades"]) if r[0] == 201 else -1))
t = time.time(); code, doc = call("GET", "/_test/export", timeout=30); print("export %.2fs %d bytes" % (time.time() - t, len(json.dumps(doc))))
t = time.time(); st(reset(teams, deps), 204); r = call("POST", "/_test/import", body=doc, timeout=30); print("import %.2fs status %s" % (time.time() - t, r[0]))
