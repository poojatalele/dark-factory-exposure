"""Max volume with mixed ecosystems; 50 concurrent. PORT=.. python3 perf2.py"""
import time, random
from concurrent.futures import ThreadPoolExecutor
from lib2 import *
rnd = random.Random(1)
teams = [{"team_id": "t%d" % i, "token": "tok%d" % i} for i in range(20)]
deps = [{"deployment_id": "d%03d" % i, "team_id": "t%d" % (i % 20), "criticality": rnd.randint(1, 5), "windows": [i % 7, (i + 2) % 7]} for i in range(300)]
st(reset(teams, deps), 204)
VER = {"plain": lambda a, b: "%d.%d.0" % (a, b), "wren": lambda a, b: "%d.%d.0" % (a, b) if b % 3 else "%d.%d.0-rc.1" % (a, b), "heron": lambda a, b: "%d.%d" % (a, b), "crane": lambda a, b: "%d.%d-1" % (a, b)}
pk = [(ECOS[i % 4], "pkg%d" % (i // 4)) for i in range(100)]
def mk(i):
    e, p = pk[i % 100]; return rel2(e, p, VER[e](i // 100, i % 7 if False else (i // 100) % 30), 0)
with ThreadPoolExecutor(50) as ex:
    t = time.time(); out = list(ex.map(lambda i: rel2(pk[i % 100][0], pk[i % 100][1], VER[pk[i % 100][0]](i // 100, 0 + (i // 100)), 0), range(3000))); print("3000 releases %.1fs" % (time.time() - t), {o[0] for o in out})
    out = list(ex.map(lambda i: adv2("A%d" % i, pk[i % 100][0], pk[i % 100][1], [R(VER[pk[i % 100][0]](0, 0), VER[pk[i % 100][0]](1 + i % 25, 1 + i % 25))], 30 + i % 70, 100, 0), range(600))); print("600 advisories", {o[0] for o in out})
    def sc(i):
        ps = rnd.sample(pk, 30); return scan2("d%03d" % i, [(e, p, VER[e](0, 0)) for e, p in ps], 1)
    t = time.time(); out = list(ex.map(sc, range(300))); print("300 scans %.1fs" % (time.time() - t), {o[0] for o in out})
    def lat(f):
        t = time.time(); r = f(); return time.time() - t, r
    worst = 0
    for label, f in [("GET /summary x50", lambda i: call("GET", "/summary", OPS)), ("GET /exposures x50", lambda i: call("GET", "/exposures?limit=500", OPS)),
                     ("GET /exposures eco x50", lambda i: call("GET", "/exposures?limit=50&ecosystem=heron", OPS)), ("GET /dashboard x50", lambda i: call("GET", "/dashboard")),
                     ("GET deployment x50", lambda i: call("GET", "/deployments/d%03d" % i, OPS))]:
        res = list(ex.map(lambda i: lat(lambda: f(i)), range(50))); mx = max(r[0] for r in res)
        print("%-26s max %.3fs %s %s" % (label, mx, "OK" if mx <= 1 else "SLOW", {r[1][0] for r in res}))
t = time.time(); r = plan(7, 1000); print("plan slots=1000 %.3fs status %s upgrades %d" % (time.time() - t, r[0], len(r[1]["plan"]["upgrades"]) if r[0] == 201 else -1))
t = time.time(); r = freeze("d001", 8, 9, 7); print("freeze %.3fs" % (time.time() - t), r[0])
t = time.time(); r = yank(pk[0][0], pk[0][1], VER[pk[0][0]](0, 0), 8); print("yank %.3fs" % (time.time() - t), r[0])
t = time.time(); code, doc = call("GET", "/_test/export", timeout=30); print("export %.2fs" % (time.time() - t), code, len(json.dumps(doc)), "bytes")
t = time.time(); st(reset(teams, deps), 204); r = call("POST", "/_test/import", body=doc, timeout=30); print("import %.2fs" % (time.time() - t), r[0])
