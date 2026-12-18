"""Rows 149, 146: every one of 300 deployments rescanned every day for 180 days, three of its
30 packages changing each time. Run beside the service (stdlib only).
usage: BASE_URL=... python heavy_history.py"""
import json
import random
import statistics
import time
from concurrent.futures import ThreadPoolExecutor

from lib import ALL, raw, world

worst = {}


def call(kind, method, path, token, body=None, data=None, key=None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    if method == "POST":
        headers["Idempotency-Key"] = key or f"h-{random.getrandbits(80):x}"
        headers["Content-Type"] = "application/json"
        data = data if data is not None else json.dumps(body).encode()
    status, parsed, content, seconds = raw(method, path, data, headers, timeout=30)
    assert status < 300, (kind, path, status, content[:200])
    worst.setdefault(kind, []).append(seconds)
    return content


def report(day):
    print(f"day {day}: " + "; ".join(
        f"{k} n={len(v)} med {statistics.median(v):.3f} max {max(v):.3f}" for k, v in worst.items()),
        flush=True)
    worst.clear()


rng = random.Random(7)
call("reset", "POST", "/_test/reset", None, world(
    [(f"d{d:03}", f"t{d % 20}", 3, ALL) for d in range(300)], [f"t{i}" for i in range(20)]))
for i in range(100):
    for v in ("1.0.0", "1.1.0"):
        call("release", "POST", "/releases", "feed-tok", {"package": f"p{i:03}", "version": v, "day": 0})
for a in range(600):
    call("advisory", "POST", "/advisories", "feed-tok", {
        "advisory_id": f"A{a:04}", "package": f"p{a % 100:03}", "severity": a % 101, "likelihood": 1,
        "day": 0, "ranges": [{"introduced": None, "fixed": "1.1.0"}]})
running = [{f"p{(d + j) % 100:03}": "1.0.0" for j in range(30)} for d in range(300)]
start = time.time()
with ThreadPoolExecutor(8) as pool:
    for day in range(1, 181):
        def scan(d):
            for name in rng.sample(sorted(running[d]), 3):
                running[d][name] = "1.1.0" if running[d][name] == "1.0.0" else "1.0.0"
            call("scan", "POST", f"/deployments/d{d:03}/scans", "scan-tok", {"day": day, "packages": [
                {"package": p, "version": v} for p, v in running[d].items()]})

        list(pool.map(scan, range(300)))
        if day % 30 == 0:
            for past in (0, day // 2, day - 1, day):
                call("as_of exposures", "GET", f"/exposures?limit=500&as_of={past}", "ops-tok")
                call("as_of summary", "GET", f"/summary?as_of={past}", "ops-tok")
                call("as_of deployment", "GET", f"/deployments/d007?as_of={past}", "ops-tok")
            list(pool.map(lambda n: call("c50 past", "GET", f"/summary?as_of={n * day // 50}",
                                         "ops-tok"), range(50)))
            call("live summary", "GET", "/summary", "ops-tok")
            call("plan", "POST", "/plans", "ops-tok", {"day": day, "slots": 1000})
            data = call("export", "GET", "/_test/export", None)
            print(f"export {len(data)} bytes, {time.time() - start:.0f}s elapsed", flush=True)
            report(day)
call("import", "POST", "/_test/import", None, data=data)
call("as_of after import", "GET", "/summary?as_of=90", "ops-tok")
report("imported")
