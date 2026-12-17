"""Max-volume load + timing. PORT=.. python3 perf_volume.py"""
import time, random, json
from concurrent.futures import ThreadPoolExecutor
from lib import *
rnd = random.Random(1)
teams = [{"team_id": "t%d" % i, "token": "tok%d" % i} for i in range(20)]
deps = [{"deployment_id": "d%03d" % i, "team_id": "t%d" % (i % 20), "criticality": rnd.randint(1, 5), "windows": [i % 7]} for i in range(300)]
def timed(label, f, limit=1.0):
    t = time.time(); r = f(); dt = time.time() - t
    print("%-28s %6.3fs %s" % (label, dt, "OK" if dt <= limit else "SLOW")); return r
timed("reset", lambda: st(reset(teams, deps), 204), 10)
pk = ["pkg%d" % i for i in range(100)]
def mkrel(i): return rel(pk[i % 100], "1.%d.%d" % (i // 100, i % 100 if False else 0) if False else "%d.%d.0" % (i // 100, i % 100), 0)
with ThreadPoolExecutor(50) as ex:
    t = time.time(); out = list(ex.map(mkrel, range(3000))); print("3000 releases %.1fs" % (time.time() - t), set(o[0] for o in out))
    out = list(ex.map(lambda i: adv("A%d" % i, pk[i % 100], [R("0.0.0", "%d.0.0" % (1 + i % 25))], 30 + i % 70, 100, 0), range(600))); print("600 advisories", set(o[0] for o in out))
    def sc(i):
        ps = rnd.sample(pk, 30)
        return scan("d%03d" % i, [(p, "0.%d.0" % (int(p[3:]) % 100)) for p in ps], 1)
    t = time.time(); out = list(ex.map(sc, range(300))); print("300 scans (30 pkgs) %.1fs" % (time.time() - t), set(o[0] for o in out), "max-lat n/a")
    def lat(f):
        t = time.time(); r = f(); return time.time() - t, r
    for label, f in [("GET /summary x50", lambda i: call("GET", "/summary", OPS)),
                     ("GET /exposures x50", lambda i: call("GET", "/exposures?limit=500", OPS)),
                     ("GET /exposures team x50", lambda i: call("GET", "/exposures", "tok%d" % (i % 20))),
                     ("GET deployment x50", lambda i: call("GET", "/deployments/d%03d" % i, OPS))]:
        res = list(ex.map(lambda i: lat(lambda: f(i)), range(50)))
        mx = max(r[0] for r in res); print("%-28s max %.3fs %s statuses=%s" % (label, mx, "OK" if mx <= 1 else "SLOW", set(r[1][0] for r in res)))
n = len(st(exps(q="?limit=500"), 200)["exposures"]); print("exposures page", n)
timed("POST /plans slots=1000", lambda: st(post("/plans", OPS, {"day": 7, "slots": 1000}), 201))
t0 = time.time(); code, doc = call("GET", "/_test/export", timeout=30); print("export %.2fs %d bytes" % (time.time() - t0, len(json.dumps(doc))))
t0 = time.time(); st(reset(teams, deps), 204); r = call("POST", "/_test/import", body=doc, timeout=30); print("import %.2fs status %s" % (time.time() - t0, r[0]))
