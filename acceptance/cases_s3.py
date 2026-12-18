"""Stage-3 acceptance cases (ledger/stage-3.md rows 130-150), with a brute-force oracle for
plan rules 3 and 4."""
import itertools
import os
import random
import time

from cases_s2 import w2  # world_2: version order only
from cases_state import export, imp, restart
from lib import (ALL, all_exposures, case, check, eq, exposures, get, newkey, ok, post, raw,
                 refused, req, reset, world)


def rq(package, introduced=None, fixed=None):
    return {"package": package, "range": {"introduced": introduced, "fixed": fixed}}


def rel(package, version, requires=None, day=0, eco="wren"):
    body = {"ecosystem": eco, "package": package, "version": version, "day": day}
    if requires is not None:
        body["requires"] = requires
    return post("/releases", "feed-tok", body)


def release(package, version, requires=None, day=0, eco="wren"):
    return ok(rel(package, version, requires, day, eco), 201, f"release {package} {version}")


def advisory(aid, package, fixed="1.1.0", severity=50, day=0, eco="wren", introduced=None):
    return ok(post("/advisories", "feed-tok", {
        "advisory_id": aid, "ecosystem": eco, "package": package, "severity": severity,
        "likelihood": 1, "day": day, "ranges": [{"introduced": introduced, "fixed": fixed}]}),
        201, aid)


def scan(dep, packages, day=0, eco="wren"):
    return ok(post(f"/deployments/{dep}/scans", "scan-tok", {"day": day, "packages": [
        {"ecosystem": eco, "package": p, "version": v} for p, v in packages]}), 200, "scan")


def plan(day, slots):
    return ok(post("/plans", "ops-tok", {"day": day, "slots": slots}), 201, f"plan {day}")["plan"]


def moves(upgrades):
    return sorted((u["deployment_id"], u["package"], u["version"]) for u in upgrades)


@case(130, 131, 132)
def requires_validation():
    reset()
    j = release("app", "1.0.0")
    eq(j["release"].get("requires"), [], "requires shown when absent")
    j = release("app", "1.0.1", [])
    eq(j["release"]["requires"], [])
    ten = [rq(f"n{i}", "1.0.0-rc.1", "2.0.0+b") for i in range(10)]
    j = release("app", "1.0.2", ten)
    eq(j["release"]["requires"], ten, "shown as written, packages need not exist")
    release("h", "1.0", [rq("x", "1.0rc1", "1!0")], eco="heron")
    good = rq("libz")
    bads = [None, {}, "x", [None], [rq(f"n{i}") for i in range(11)], [good, good],
            [rq("app")], [rq("Bad")], [dict(good, ecosystem="wren")], [dict(good, x=1)],
            [{"package": "libz"}], [{"range": good["range"]}],
            [{"package": "libz", "range": {"introduced": None}}],
            [{"package": "libz", "range": {"fixed": None}}],
            [{"package": "libz", "range": dict(good["range"], x=1)}], [{"package": "libz", "range": None}],
            [rq("libz", "2.0.0", "1.0.0")], [rq("libz", "1.0.0", "1.0.0+x")], [rq("libz", "1.0")],
            [rq("libz", None, "bad")], [rq("libz", 1)]]
    wrong = []
    for bad in bads:
        body = {"ecosystem": "wren", "package": "app", "version": "9.0.0", "day": 0, "requires": bad}
        s, _ = post("/releases", "feed-tok", body)
        if s != 422:
            wrong.append(f"{str(bad)[:80]} -> {s}")
    check(not wrong, "; ".join(wrong[:6]))


@case(133, 134, 135)
def via_and_top_level():
    reset()
    release("libz", "1.0.0")
    release("mid", "1.0.0", [rq("libz", "5.0.0")])            # listed but not holding
    release("api", "1.0.0", [rq("mid")])
    release("api", "2.0.0")
    release("worker", "1.0.0", [rq("libz"), rq("absent")])
    release("cyc-a", "1.0.0", [rq("cyc-b")])
    release("cyc-b", "1.0.0", [rq("cyc-a"), rq("deep")])
    release("deep", "1.0.0")
    release("libz", "1.0", eco="heron")
    for i, p in enumerate(("libz", "mid", "api", "worker", "cyc-a", "deep")):
        advisory(f"A-{p}", p, "9.0.0")
    advisory("H", "libz", "9", eco="heron")
    body = {"day": 0, "packages": [{"ecosystem": "wren", "package": p, "version": "1.0.0"} for p in
                                   ("libz", "mid", "api", "worker", "cyc-a", "cyc-b", "deep")]
            + [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]}
    ok(post("/deployments/d1/scans", "scan-tok", body), 200)

    def vias():
        return {e["advisory_id"]: e.get("via") for e in exposures()}

    eq(vias(), {"A-api": ["api"], "A-mid": ["api"], "A-libz": ["api", "worker"],
                "A-worker": ["worker"], "A-cyc-a": [], "A-deep": [], "H": ["libz"]}, "via")
    scan("d1", [("libz", "1.0.0"), ("mid", "1.0.0"), ("api", "2.0.0")], 1)
    eq(vias(), {"A-api": ["api"], "A-mid": ["mid"], "A-libz": ["mid"]}, "follows running versions")


@case(136, 137, 138)
def spec_bundle_example():
    reset(world([("d1", "t1", 3, ALL)]))
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        release("libz", v)
    release("api", "1.0.0", [rq("libz", None, "1.1.0")])
    release("worker", "1.0.0", [rq("libz", None, "1.1.0")])
    release("api", "2.0.0", [rq("libz", "1.1.0")])
    release("worker", "2.0.0", [rq("libz", "1.1.0", "2.0.0")])
    advisory("A1", "libz", "1.1.0")
    scan("d1", [("libz", "1.0.0"), ("api", "1.0.0"), ("worker", "1.0.0")])
    eq(plan(0, 2)["upgrades"], [], "no set fits two slots")
    u = plan(1, 3)["upgrades"]
    eq(moves(u), [("d1", "api", "2.0.0"), ("d1", "libz", "1.1.0"), ("d1", "worker", "2.0.0")])
    u = plan(2, 1000)["upgrades"]
    eq({x["package"]: x["version"] for x in u}.get("libz"), "1.1.0", "2.0.0 breaks worker")


def cost(upgrades):
    """upgrades: {(dep, (eco, name)): version}."""
    shared = {(k, w2.order(k[0], v)) for (_, k), v in upgrades.items() if k[0] != "plain"}
    return len(shared) + sum(k[0] == "plain" for _, k in upgrades)


def allowed(dep, running, moved, requires):
    """Rule 3's third sentence for one deployment: moved is {package key: version}."""
    after = {**running, **moved}
    for key, v in after.items():
        for other, introduced, fixed in requires.get((key, v), ()):
            if key in moved or other in moved:
                there = after.get(other)
                if there is None or not w2.inside(key[0], there,
                                                  [{"introduced": introduced, "fixed": fixed}]):
                    return False
    return True


def oracle(upgrades, slots, day, deps, running, releases, yanked, frozen, requires, advisories):
    plan_ = {}
    for u in upgrades:
        d, key, v = u["deployment_id"], (u["ecosystem"], u["package"]), u["version"]
        check(day % 7 in deps[d], f"{d} outside windows")
        check(not any(a <= day <= b for a, b in frozen.get(d, ())), f"{d} frozen on {day}")
        check(key in running[d], f"{d} does not run {key}")
        check(v in releases[key] and (key, v) not in yanked, f"{key} {v} not offered")
        check(w2.order(key[0], v) > w2.order(key[0], running[d][key]), f"{key} {v} not newer")
        check((d, key) not in plan_, f"{d} {key} twice")
        plan_[(d, key)] = v
    check(cost(plan_) <= slots, f"cost {cost(plan_)} > {slots}")
    for d in deps:
        moved = {k: v for (x, k), v in plan_.items() if x == d}
        check(allowed(d, running[d], moved, requires),
              f"{d}: {moved} breaks a requirement; running {running[d]}")
    if cost(plan_) >= slots:
        return 0
    examined = 0
    for d in deps:
        if day % 7 not in deps[d] or any(a <= day <= b for a, b in frozen.get(d, ())):
            continue
        done = {k: v for (x, k), v in plan_.items() if x == d}
        free = [k for k in running[d] if k not in done]
        open_ = [(k, r) for k, r in advisories if k in free
                 and w2.inside(k[0], running[d][k], r)]
        if not open_:
            continue
        options = [[None] + [v for v in releases[k] if (k, v) not in yanked
                             and w2.order(k[0], v) > w2.order(k[0], running[d][k])] for k in free]
        for choice in itertools.product(*options):
            extra = {k: v for k, v in zip(free, choice) if v is not None}
            if not any(k in extra and not w2.inside(k[0], extra[k], r) for k, r in open_):
                continue
            examined += 1
            total = plan_ | {(d, k): v for k, v in extra.items()}
            check(not (cost(total) <= slots and allowed(d, running[d], done | extra, requires)),
                  f"{cost(plan_)}/{slots} slots used but on {d} the set {extra} fits and closes an "
                  f"exposure; running {running[d]}; plan {done}")
    return examined


@case(136, 137, 138)
def plans_against_brute_force():
    versions = ["1.0.0", "1.1.0", "2.0.0", "3.0.0"]
    examined = planned = 0
    for seed in range(int(os.environ.get("ORACLE_SEEDS", "120"))):
        rng = random.Random(seed)
        eco = rng.choice(["plain", "wren", "wren", "heron", "crane"])
        v_of = dict(zip(versions, {"plain": versions, "wren": versions,
                                   "heron": ["1.0", "1.1", "2.0", "3.0"],
                                   "crane": ["1.0-1", "1.1-1", "2.0-1", "3.0-1"]}[eco]))
        v_of["9.0.0"] = {"heron": "9.0", "crane": "9.0-1"}.get(eco, "9.0.0")   # beyond every release
        names = ["a", "b", "c", "d", "e"][:rng.randint(2, 5)]
        deps = {f"d{i}": sorted(rng.sample(range(7), rng.randint(4, 7)))
                for i in range(rng.randint(1, 3))}
        reset(world([(d, "t1", rng.randint(1, 5), w) for d, w in deps.items()]))
        releases, requires, yanked, frozen = {}, {}, set(), {}
        for name in names:
            key = (eco, name)
            releases[key] = []
            for v in versions[:rng.randint(2, 4)]:
                wanted = []
                for other in names:
                    if other != name and rng.random() < 0.3:
                        lo, hi = sorted(rng.sample(versions + ["9.0.0"], 2))
                        lo = None if rng.random() < 0.4 else v_of[lo]
                        hi = None if rng.random() < 0.4 else v_of[hi]
                        wanted.append(((eco, other), lo, hi))
                release(name, v_of[v], [rq(o[1], a, b) for o, a, b in wanted], eco=eco)
                releases[key].append(v_of[v])
                requires[(key, v_of[v])] = wanted
        advisories = []
        for i in range(rng.randint(1, 5)):
            name = rng.choice(names)
            fixed = v_of[rng.choice(versions[1:])]
            advisory(f"A{i}", name, fixed, rng.randint(0, 100), eco=eco)
            advisories.append(((eco, name), [{"introduced": None, "fixed": fixed}]))
        running = {}
        for d in deps:
            running[d] = {(eco, n): rng.choice(releases[(eco, n)][:2])
                          for n in names if rng.random() < 0.85}
            scan(d, [(k[1], v) for k, v in running[d].items()], eco=eco)
        for key in releases:
            for v in releases[key]:
                if rng.random() < 0.08:
                    ok(post("/yanks", "feed-tok", {"ecosystem": eco, "package": key[1],
                                                   "version": v, "day": 0}), 200)
                    yanked.add((key, v))
        if rng.random() < 0.2:
            d = rng.choice(list(deps))
            ok(post("/freezes", "ops-tok", {"deployment_id": d, "from": 1, "until": 2, "day": 0}), 201)
            frozen[d] = [(1, 2)]
        for day, slots in zip(range(1, 5), [rng.choice([1, 2]), rng.choice([2, 3, 4]), 1000,
                                            rng.choice([0, 1, 3, 5])]):
            upgrades = plan(day, slots)["upgrades"]
            planned += len(upgrades)
            try:
                examined += oracle(upgrades, slots, day, deps, running, releases, yanked, frozen,
                                   requires, advisories)
            except AssertionError as error:
                check(False, f"seed {seed} eco {eco} day {day}: {error}")
    print(f"     oracle: {planned} upgrades checked, {examined} candidate sets examined")


class History:
    """A small eventful quarter, recording the live reads at the end of each day."""

    def __init__(self):
        self.live = {}

    def snapshot(self):
        return {"exposures": all_exposures(), "summary": ok(get("/summary"), 200),
                "d1": ok(get("/deployments/d1"), 200), "d2": ok(get("/deployments/d2"), 200),
                "t1": all_exposures("t1-tok")}

    def play(self):
        reset(world([("d1", "t1", 3, ALL), ("d2", "t2", 2, [1])]))
        self.live[0] = self.snapshot()
        release("libz", "1.0.0", day=1)
        release("libz", "2.0.0", day=1)
        release("app", "1.0.0", [rq("libz")], day=1)
        release("app", "2.0.0", day=1)
        advisory("A1", "libz", "2.0.0", 95, day=1)
        scan("d1", [("libz", "1.0.0"), ("app", "1.0.0")], 1)
        self.live[1] = self.snapshot()
        scan("d2", [("libz", "1.0.0")], 3)
        advisory("A2", "app", "2.0.0", 40, day=3)
        self.live[3] = self.snapshot()
        ok(post("/advisories/A1/exploited", "feed-tok", {"day": 5}), 200)
        ok(post("/deployments/d1/changes", "ops-tok", {"day": 5, "criticality": 5, "windows": [2]}), 200)
        self.live[5] = self.snapshot()
        scan("d1", [("libz", "1.0.0"), ("app", "2.0.0")], 9)     # via changes, A2 closes
        self.live[9] = self.snapshot()
        scan("d1", [("libz", "2.0.0")], 12)
        scan("d1", [("libz", "1.0.0"), ("app", "1.0.0")], 12)    # closed and reopened the same day
        scan("d2", [], 12)
        self.live[12] = self.snapshot()
        scan("d2", [("libz", "1.0.0")], 20)
        ok(post("/deployments/d2/changes", "ops-tok", {"day": 20, "criticality": 4}), 200)
        self.live[20] = self.snapshot()
        return self


def past_reads(day, token="ops-tok"):
    return {"exposures": all_exposures(token, {"as_of": day}),
            "summary": ok(get("/summary", as_of=day), 200),
            "d1": ok(get("/deployments/d1", as_of=day), 200),
            "d2": ok(get("/deployments/d2", as_of=day), 200),
            "t1": all_exposures("t1-tok", {"as_of": day})}


def verify_history(history, floor=0, what=""):
    for day, live in history.live.items():
        if day >= floor:
            got = past_reads(day)
            for name in live:
                eq(got[name], live[name], f"{what} as_of={day} {name}")


@case(141, 142, 143, 144)
def reading_the_past():
    history = History().play()
    verify_history(history)
    # days with no request: the previous state, judged on that day
    eq([e["overdue"] for e in past_reads(8)["exposures"] if e["advisory_id"] == "A1"],
       [False, False], "fix_by 8 is not overdue on day 8")
    r = past_reads(10)
    eq(sorted((e["deployment_id"], e["overdue"]) for e in r["exposures"]
              if e["advisory_id"] == "A1"), [("d1", True), ("d2", False)], "overdue on day 10")
    eq(r["summary"]["day"], 10)
    eq(r["summary"]["risk"], 5 * 95 * 10 * 5 + 2 * 95 * 10, "weights of day 10")
    eq(past_reads(2)["d2"]["deployment"]["last_scan_day"], None)
    eq(past_reads(2)["d1"]["deployment"]["criticality"], 3)
    j = ok(get("/exposures", as_of=3, limit=1), 200)
    eq((len(j["exposures"]), j["has_more"]), (1, True))
    eq([e["advisory_id"] for e in exposures(as_of=3, deployment_id="d2")], ["A1"])
    eq([e["advisory_id"] for e in exposures(as_of=3, after="d1/A1", ecosystem="wren")], ["A2", "A1"])
    eq(exposures(as_of=3, ecosystem="plain"), [])


@case(140)
def as_of_validation():
    History().play()
    for bad in ("-1", "21", "1.5", "x", "", " 1", "+1", "1e1", "\u0661", "9" * 40):
        for path in ("/exposures", "/summary", "/deployments/d1"):
            refused(get(path, as_of=bad), 422, what=f"{path} as_of={bad!r}")
    for good in ("0", "20"):
        for path in ("/exposures", "/summary", "/deployments/d1"):
            ok(get(path, as_of=good), 200, f"{path} {good}")
    refused(get("/deployments/zz", as_of="x"), 404, what="path id first")
    refused(get("/deployments/d2", "t1-tok", as_of="x"), 404, what="other team first")
    refused(get("/summary", "t1-tok", as_of="x"), 403, what="permission first")
    refused(get("/exposures", "nope", as_of="x"), 401)
    refused(rel("zz", "bad", day=99), 422)
    refused(get("/summary", as_of=21), 422, what="refused request does not raise the day")


@case(148, 11)
def history_survives():
    history = History().play()
    data = export()
    reset()
    eq(imp(data)[0], 204)
    verify_history(history, what="import")
    j = release("app", "3.0.0", [rq("libz", "2.0.0")], day=20)
    eq(j["release"]["requires"], [rq("libz", "2.0.0")])
    refused(get("/summary", as_of=21), 422)
    if os.environ.get("CONTAINER"):
        restart()
        verify_history(history, what="kill")
        refused(rel("app", "3.0.0", day=20), 409, "already_released")


def import_older(url, stage):
    check(url, f"set S{stage}_URL to a running stage-{stage} service")

    def old(method, path, token=None, body=None, key=None):
        return req(method, path, token, body, key, base=url)

    eq(old("POST", "/_test/reset", body=world())[0], 204, "old reset")
    log = []

    def do(path, token, body):
        key = newkey()
        s, j, _ = old("POST", path, token, body, key)
        check(s < 300 or s == 409, f"old {path} {s} {j}")
        log.append((path, token, body, key, s, j))

    extra = {"ecosystem": "wren"} if stage == 2 else {}
    for v in ("1.0.0", "2.0.0", "3.0.0"):
        do("/releases", "feed-tok", {"package": "p", "version": v, "day": 0, **extra})
    do("/advisories", "feed-tok", {"advisory_id": "A1", "package": "p", "severity": 95,
       "likelihood": 1, "ranges": [{"introduced": None, "fixed": "2.0.0"}], "day": 1, **extra})
    for d in ("d1", "d2"):
        do(f"/deployments/{d}/scans", "scan-tok",
           {"day": 4, "packages": [{"package": "p", "version": "1.0.0", **extra}]})
    do("/plans", "ops-tok", {"day": 6, "slots": 1})
    do("/releases", "feed-tok", {"package": "p", "version": "1.0.0", "day": 7, **extra})   # refused
    do("/deployments/d2/changes", "ops-tok", {"day": 9, "criticality": 5})
    s, _, data, _ = raw("GET", "/_test/export", base=url)
    eq(s, 200, "old export")
    reads = ["/deployments/d1", "/deployments/d2", "/exposures", "/summary", "/advisories/A1"]
    before = {p: old("GET", p, "ops-tok")[1] for p in reads}
    reset()
    eq(imp(data)[0], 204, "import")

    def neutral(x):
        if isinstance(x, dict):
            return {k: neutral(v) for k, v in x.items()
                    if k not in ("via", "requires") and not (stage == 1 and k == "ecosystem")}
        return [neutral(v) for v in x] if isinstance(x, list) else x

    def verify(what):
        after = {p: get(p)[1] for p in reads}
        eq(neutral(after), neutral(before), f"{what}: reads")
        eq(after["/exposures"]["exposures"][0]["via"], ["p"], "via after import")
        for path, token, body, key, status, j in log:
            got = req("POST", path, token, body, key)
            eq((got[0], got[1]), (status, j), f"{what}: replay {path}")
        for bad in (0, 4, 8):
            for path in ("/exposures", "/summary", "/deployments/d1"):
                refused(get(path, as_of=bad), 422, what=f"{what} {path} as_of={bad} below floor")
        eq(ok(get("/summary", as_of=9), 200), ok(get("/summary", as_of=9), 200))

    verify("import")
    at9 = {p: get(p, as_of=9)[1] for p in ("/exposures", "/summary", "/deployments/d1")}
    scan("d1", [("p", "3.0.0")], 12, extra.get("ecosystem", "plain"))
    for p, want in at9.items():
        eq(get(p, as_of=9)[1], want, f"as_of=9 after moving on {p}")
    refused(get("/summary", as_of=8), 422, what="floor stays")
    again = export()
    reset()
    eq(imp(again)[0], 204)
    refused(get("/summary", as_of=8), 422, what="floor survives re-export")
    eq(get("/exposures", as_of=9)[1], at9["/exposures"])
    if os.environ.get("CONTAINER"):
        restart()
        refused(get("/summary", as_of=8), 422, what="floor survives restart")
        eq(get("/summary", as_of=9)[1], at9["/summary"])


@case(145, 146, 147)
def import_stage2_export():
    import_older(os.environ.get("S2_URL"), 2)


@case(145, 146, 147)
def import_stage1_into_stage3():
    import_older(os.environ.get("S1_URL"), 1)


@case(136, 137, 149)
def lockstep_chains():
    """Version 0.0.n of p_i requires p_{i-1} at exactly n, advisory on p0 below 0.0.1: closing
    it moves the whole chain together."""
    for pkgs, versions, slots, deps, want in ((6, 12, 8, 1, 6), (8, 30, 12, 1, 8),
                                              (10, 30, 20, 1, 10), (4, 30, 1000, 300, 1000)):
        names = [f"p{i}" for i in range(pkgs)]
        ids = [f"d{i:03}" for i in range(deps)]
        reset(world([(d, "t1", 3, ALL) for d in ids]))
        for i, name in enumerate(names):
            for n in range(versions):
                release(name, f"0.0.{n}",
                        [rq(names[i - 1], f"0.0.{n}", f"0.0.{n + 1}")] if i else None, eco="plain")
        advisory("A", "p0", "0.0.1", eco="plain")
        for d in ids:
            scan(d, [(name, "0.0.0") for name in names], eco="plain")
        began = time.time()
        upgrades = plan(1, slots)
        seconds = time.time() - began
        upgrades = upgrades["upgrades"]
        label = f"{pkgs} packages, {versions} releases, {slots} slots, {deps} deployments"
        print(f"     {label}: {len(upgrades)} upgrades in {seconds:.3f}s", flush=True)
        eq(len(upgrades), want, label)
        check(seconds < 0.7, f"{label}: {seconds:.3f}s")
        for d in {u["deployment_id"] for u in upgrades}:
            mine = {u["package"]: u["version"] for u in upgrades if u["deployment_id"] == d}
            eq((sorted(mine), len(set(mine.values()))), (sorted(names), 1),
               f"{label}: {d} chain moves together")
