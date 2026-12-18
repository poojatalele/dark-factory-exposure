"""State transfer, restart (SIGKILL) and concurrency cases."""
import json
import os
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from lib import (ALL, advisory, all_exposures, case, check, check_plan, eq, exposures, get, newkey, ok, plan,
                 post, raw, refused, release, req, reset, scan, world, BASE)

CONTAINER = os.environ.get("CONTAINER")        # docker container name, for the kill cases


def rich_state():
    """Builds state with every kind of effect; returns the keyed requests and their answers."""
    reset()
    log = []

    def do(path, token, body):
        key = newkey()
        s, j, _ = req("POST", path, token, body, key)
        log.append((path, token, body, key, s, j))
        return s

    for v in ("1.0.0", "1.2.0", "2.0.0"):
        do("/releases", "feed-tok", {"package": "libz", "version": v, "day": 0})
    for aid, sev in (("A1", 95), ("A2", 40)):
        do("/advisories", "feed-tok", {"advisory_id": aid, "package": "libz", "severity": sev,
           "likelihood": 5, "ranges": [{"introduced": None, "fixed": "1.2.0"}], "day": 1})
    for d in ("d1", "d2"):
        do(f"/deployments/{d}/scans", "scan-tok",
           {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]})
    do("/advisories/A1/exploited", "feed-tok", {"day": 2})
    do("/deployments/d1/changes", "ops-tok", {"day": 3, "criticality": 5, "windows": [3, 4]})
    do("/plans", "ops-tok", {"day": 3, "slots": 2})
    do("/tokens", "ops-tok", {"day": 4, "team_id": "t1", "token": "t1-new"})
    do("/releases", "feed-tok", {"package": "libz", "version": "1.0.0", "day": 4})       # refusal
    do("/deployments/d2/scans", "scan-tok",
       {"day": 5, "packages": [{"package": "nope", "version": "1.0.0"}]})                # refusal
    do("/releases", "feed-tok", {"package": "later", "version": "1.0.0", "day": 20})
    return log


def snapshot():
    out = {"summary": get("/summary"), "exposures": all_exposures(),
           "t1": get("/exposures", "t1-new"), "old": get("/exposures", "t1-tok")[0]}
    for d in ("d1", "d2"):
        out[d] = get(f"/deployments/{d}")
    for a in ("A1", "A2"):
        out[a] = get(f"/advisories/{a}")
    return out


def verify(log, before, what):
    eq(snapshot(), before, f"{what}: reads")
    for path, token, body, key, s, j in log:
        got = req("POST", path, token, body, key)
        eq((got[0], got[1]), (s, j), f"{what}: replay {path} {body}")
    eq(snapshot(), before, f"{what}: reads after replays")
    refused(post("/releases", "feed-tok", {"package": "libz", "version": "9.0.0", "day": 19}), 409,
            "stale_time", what)
    refused(post("/releases", "feed-tok", {"package": "libz", "version": "2.0.0", "day": 20}), 409,
            "already_released", what)
    refused(post("/plans", "ops-tok", {"day": 3, "slots": 2}), 409, "stale_time", what)
    refused(post("/advisories/A1/exploited", "feed-tok", {"day": 20}), 409, "already_exploited", what)
    refused(post("/tokens", "ops-tok", {"day": 20, "role": "feed", "token": "t1-tok"}), 409,
            "token_taken", what)
    path, token, body, key, _, _ = log[0]
    refused(req("POST", path, token, dict(body, version="3.0.0"), key), 409,
            "idempotency_key_reuse", what)


def export():
    s, j, data, seconds = raw("GET", "/_test/export")
    check(s == 200 and j is not None, f"export {s}")
    return data


def imp(data, base=None):
    s, j, _, _ = raw("POST", "/_test/import", data, {"Content-Type": "application/json"}, 15, base)
    return s, j


@case(70, 71)
def export_import():
    log = rich_state()
    ok(post("/plans", "ops-tok", {"day": 20, "slots": 0}), 201)
    before = snapshot()
    data = export()
    reset(world([("zz", "t9", 1, [0])], teams=("t9",)))
    eq(imp(data)[0], 204, "import")
    verify(log, before, "after import")
    refused(post("/plans", "ops-tok", {"day": 20, "slots": 1}), 409, "already_planned")
    reset()
    eq(imp(data)[0], 204, "second import")
    eq(snapshot(), before, "second import reads")


@case(72)
def foreign_import():
    rich_state()
    good = export()
    before = snapshot()
    doc = json.loads(good)
    foreign = [b"{}", b"[]", b"null", b"1", b'"x"', b"{nope", b"", good[:len(good) // 2],
               json.dumps(world()).encode()]
    if isinstance(doc, dict):
        foreign.append(json.dumps(dict(doc, extra_field=1)).encode())
        for k in doc:
            foreign.append(json.dumps({x: v for x, v in doc.items() if x != k}).encode())
            foreign.append(json.dumps(dict(doc, **{k: [[{"bad": None}]]})).encode())
    wrong = []
    for data in foreign:
        s, j = imp(data)
        if s != 422 or (j or {}).get("error", {}).get("code") != "validation_failed":
            wrong.append(f"{data[:80]!r} -> {s}")
    check(not wrong, f"{len(wrong)} foreign docs accepted: " + "; ".join(wrong[:5]))
    eq(snapshot(), before, "unchanged after refused imports")


def docker(*args):
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True).stdout


def restart(kill=True):
    if kill:
        docker("kill", "-s", "KILL", CONTAINER)
    docker("start", CONTAINER)
    # Docker Desktop's port forwarder can drop connections for a few seconds after a kill under
    # load although the service answers inside the container: wait for a steady run of 200s.
    started, steady = time.monotonic(), 0
    while time.monotonic() - started < 60:
        try:
            steady = steady + 1 if raw("GET", "/health", timeout=2)[0] == 200 else 0
        except OSError:
            steady = 0
        if steady >= 30:
            return
        time.sleep(0.2)
    check(False, "not healthy 60s after restart")


@case(11, 69)
def kill_and_restart():
    check(CONTAINER, "set CONTAINER to run kill cases")
    log = rich_state()
    before = snapshot()
    restart()
    verify(log, before, "after kill")
    reset()
    restart()
    eq(all_exposures(), [], "reset survives kill")
    eq(ok(get("/summary"), 200)["day"], 0)
    log = rich_state()
    before = snapshot()
    data = export()
    reset()
    eq(imp(data)[0], 204)
    restart()
    verify(log, before, "import then kill")


def burst(n, fn):
    barrier = threading.Barrier(n)

    def run(i):
        barrier.wait()
        return fn(i)

    with ThreadPoolExecutor(n) as pool:
        return list(pool.map(run, range(n)))


@case(12, 66)
def concurrent_retries_and_duplicates():
    for _ in range(3):
        reset()
        key = newkey()
        body = {"package": "p", "version": "1.0.0", "day": 0}
        res = burst(50, lambda i: post("/releases", "feed-tok", body, key))
        check(all(r == res[0] and r[0] == 201 for r in res),
              f"same key: {sorted(r[0] for r in res)}")
        body = dict(body, version="1.0.1")
        res = burst(50, lambda i: post("/releases", "feed-tok", body))
        eq(sorted(r[0] for r in res), [201] + [409] * 49, "distinct keys")
        adv = {"advisory_id": "A1", "package": "p", "severity": 50, "likelihood": 1, "day": 0,
               "ranges": [{"introduced": None, "fixed": "1.0.1"}]}
        eq(sorted(post_[0] for post_ in burst(50, lambda i: post("/advisories", "feed-tok", adv))),
           [201] + [409] * 49, "advisory")
        res = burst(50, lambda i: post("/advisories/A1/exploited", "feed-tok", {"day": 0}))
        eq(sorted(r[0] for r in res), [200] + [409] * 49, "exploited")
        res = burst(50, lambda i: post("/plans", "ops-tok", {"day": 1, "slots": 3}))
        eq(sorted(r[0] for r in res), [201] + [409] * 49, "plan")
        res = burst(50, lambda i: post("/tokens", "ops-tok",
                                       {"day": 1, "team_id": f"t{1 + i % 2}", "token": "same"}))
        eq(sorted(r[0] for r in res), [200] + [409] * 49, "token")
        key = newkey()
        res = burst(50, lambda i: post("/releases", "feed-tok",
                                       {"package": "p", "version": f"2.0.{i}", "day": 1}, key))
        eq(sorted(r[0] for r in res), [201] + [409] * 49, "one key, many bodies")
        check(all(r[0] == 201 or r[1]["error"]["code"] == "idempotency_key_reuse" for r in res),
              "reuse code")


@case(12, 15)
def concurrent_distinct_writes():
    reset(world([(f"d{i:02}", "t1", 3, ALL) for i in range(50)]))
    release("p", "1.0.0")
    advisory("A1", "p")
    res = burst(50, lambda i: post(f"/deployments/d{i:02}/scans", "scan-tok",
                                   {"day": 0, "packages": [{"package": "p", "version": "1.0.0"}]}))
    eq([r[0] for r in res], [200] * 50)
    eq(len(all_exposures()), 50, "no lost scans")
    res = burst(50, lambda i: post("/releases", "feed-tok",
                                   {"package": "q", "version": f"1.0.{i}", "day": i}))
    check(all(r[0] == 201 or r[1]["error"]["code"] == "stale_time" for r in res), "day race")
    top = max(i for i, r in enumerate(res) if r[0] == 201)
    eq(ok(get("/summary"), 200)["day"], top, "highest day = highest accepted")
    for i, r in enumerate(res):
        again = post("/releases", "feed-tok", {"package": "q", "version": f"1.0.{i}", "day": 100})
        eq(again[0], 409 if r[0] == 201 else 201, f"release {i} effect matches answer")


def _plan_world(seed):
    """Random small world plus what check_plan needs."""
    import random
    rng = random.Random(seed)
    deps = [(f"d{i:02}", "t1", rng.randint(1, 5), sorted(rng.sample(range(7), rng.randint(3, 7))))
            for i in range(20)]
    reset(world(deps))
    releases = {p: {"1.0.0", "1.1.0", "2.0.0", "3.0.0"} for p in "abce"}
    for p, vs in releases.items():
        for v in sorted(vs):
            release(p, v)
    advisories = {}
    for i in range(16):
        hi = rng.choice(["1.1.0", "2.0.0", "3.0.0", "9.0.0"])
        a = advisory(f"A{i:02}", rng.choice("abce"), [(None, hi)], rng.randint(0, 100))
        advisories[a["advisory_id"]] = a
    for d, *_ in deps:
        scan(d, [(p, rng.choice(["1.0.0", "1.1.0", "2.0.0"])) for p in "abce"])
    return rng, [d for d, *_ in deps], releases, advisories


def _inputs(ids):
    return {d: ok(get(f"/deployments/{d}"), 200)["deployment"] for d in ids}, all_exposures()


@case(3, 4, 5, 12)
def plan_rules_in_bursts():
    for seed in range(3):
        rng, ids, releases, advisories = _plan_world(seed)
        records, rows = _inputs(ids)
        slots = [rng.choice([0, 1, 3, 7, 25, 1000]) for _ in range(50)]
        res = burst(50, lambda i: post("/plans", "ops-tok", {"day": i, "slots": slots[i]}))
        made = 0
        for i, (s, j) in enumerate(res):
            if s == 201:
                made += 1
                eq((j["plan"]["day"], j["plan"]["slots"]), (i, slots[i]), "echo")
                check_plan(j["plan"]["upgrades"], slots[i], i, records, advisories, releases, rows)
            else:
                eq(j["error"]["code"], "stale_time", "burst refusal")
        check(made, "no plan made")


@case(3, 5, 47)
def plans_follow_every_state_change():
    rng, ids, releases, advisories = _plan_world(7)
    day = 0

    def verify(what):
        nonlocal day
        day += 1
        records, rows = _inputs(ids)
        try:
            check_plan(plan(day, 1000)["upgrades"], 1000, day, records, advisories, releases, rows)
        except AssertionError as error:
            check(False, f"after {what}: {error}")

    verify("setup")
    release("a", "9.0.0", day)
    releases["a"].add("9.0.0")
    verify("release")
    a = advisory("Z1", "b", [("2.0.0", "9.0.0")], 99, day=day)
    advisories["Z1"] = a
    verify("advisory")
    for d in ids[:5]:
        scan(d, [("a", "1.0.0"), ("b", "3.0.0")], day)
    verify("scan")
    for d in ids[:5]:
        ok(post(f"/deployments/{d}/changes", "ops-tok",
                {"day": day, "windows": ALL, "criticality": 5}), 200)
    verify("change")
    release("b", "9.0.0", day)
    releases["b"].add("9.0.0")
    verify("second release")
    data = export()
    reset()
    eq(imp(data)[0], 204)
    verify("import")
