"""After volume.py (its final import leaves the max-volume state): time one plan, 50 plans for
distinct days, then 50 distinct as_of reads, each alone."""
import json
import os
import statistics
from concurrent.futures import ThreadPoolExecutor

from lib import newkey, raw


def timed(method, path, body=None):
    headers = {"Authorization": "Bearer o"}
    if method == "POST":
        headers["Idempotency-Key"] = newkey()
    try:
        status, _, _, seconds = raw(method, path, json.dumps(body).encode() if body else None,
                                    headers, 90)
    except TimeoutError:
        status, seconds = 0, 90.0
    return status, seconds


def show(name, rows):
    times = sorted(s for _, s in rows)
    print(f"{name:28} n={len(rows)} med {statistics.median(times):.3f} p95 "
          f"{times[int(len(times) * .95) - 1 if len(times) > 1 else 0]:.3f} max {times[-1]:.3f} "
          f"statuses {sorted({s for s, _ in rows})}", flush=True)


first = int(os.environ.get("DAY", "400"))
show("plan 36 alone", [timed("POST", "/plans", {"day": first, "slots": 36})])
show("plan 1000 alone", [timed("POST", "/plans", {"day": first + 1, "slots": 1000})])
for slots, at in ((36, 10), (1000, 70)):
    with ThreadPoolExecutor(50) as pool:
        show(f"50 plans {slots} slots", list(pool.map(
            lambda n: timed("POST", "/plans", {"day": first + at + n, "slots": slots}), range(50))))
with ThreadPoolExecutor(50) as pool:
    show("50 as_of reads", list(pool.map(
        lambda n: timed("GET", f"/summary?as_of={n * 3}" if n % 2 else
                        f"/exposures?limit=500&as_of={n * 3 + 1}"), range(50))))
