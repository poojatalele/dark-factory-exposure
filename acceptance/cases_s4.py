"""Stage-4 acceptance cases (ledger/stage-4.md rows 160-186)."""
import os
import random

from cases_s2 import w2
from cases_s3 import History, advisory, allowed, cost, moves, past_reads, plan, release, rq, scan
from cases_state import export, imp, restart
from lib import (ALL, all_exposures, case, check, eq, exposures, get, newkey, ok, post, raw,
                 refused, req, reset, world)
from model_s4 import Model


def amend(aid, day, **body):
    return post(f"/advisories/{aid}/amendments", "feed-tok", {"day": day, **body})


def withdraw(aid, day):
    return post(f"/advisories/{aid}/withdrawal", "feed-tok", {"day": day})


def flag(aid, day, **body):
    return post(f"/advisories/{aid}/exploited", "feed-tok", {"day": day, **body})


def accept(dep, aid, until, day, token="ops-tok", key=None):
    return post("/acceptances", token,
                {"deployment_id": dep, "advisory_id": aid, "until": until, "day": day}, key)


def record(aid):
    return ok(get(f"/advisories/{aid}"), 200)["advisory"]


def base():
    reset(world([("d1", "t1", 3, ALL), ("d2", "t2", 2, ALL)]))
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        release("libz", v)
    advisory("A1", "libz", "1.1.0", 95, day=2)
    scan("d1", [("libz", "1.0.0")], 2)
    scan("d2", [("libz", "1.0.0")], 2)


R = [{"introduced": None, "fixed": "2.0.0"}]


@case(160, 161, 162, 163)
def amendments_and_withdrawals():
    base()
    j = record("A1")
    eq((j.get("amended_day", "-"), j.get("withdrawn_day", "-")), (None, None), "new fields")
    bad = [{}, {"severity": 101}, {"severity": -1}, {"severity": 1.5}, {"severity": "9"},
           {"severity": True}, {"severity": None}, {"ranges": []}, {"ranges": None},
           {"ranges": R * 11}, {"ranges": [{"introduced": "2.0.0", "fixed": "1.0.0"}]},
           {"ranges": R, "likelihood": 1}, {"severity": 5, "x": 1}]
    wrong = [f"{b} -> {s}" for b in bad for s, _ in [amend("A1", 3, **b)] if s != 422]
    check(not wrong, "; ".join(wrong[:5]))
    for path, body in (("amendments", {"day": 3, "severity": 5}), ("withdrawal", {"day": 3})):
        for token, status in (("ops-tok", 403), ("scan-tok", 403), ("t1-tok", 403), ("no", 401)):
            eq(post(f"/advisories/A1/{path}", token, body)[0], status, f"{path} {token}")
        refused(post(f"/advisories/ZZ/{path}", "feed-tok", body), 404, what=path)
        refused(post(f"/advisories/A1/{path}", "feed-tok", dict(body, day=1)), 409, "stale_time")
    refused(post("/advisories/A1/withdrawal", "feed-tok", {"day": 3, "severity": 5}), 422)
    j = ok(amend("A1", 3, severity=40), 200)["advisory"]
    eq((j["severity"], j["amended_day"], j["published_day"]), (40, 3, 2))
    eq(exposures()[0]["fix_by"], 2 + 90, "fix_by follows severity")
    eq(exposures()[0]["opened_day"], 2)
    j = ok(amend("A1", 4, ranges=[{"introduced": "1.1.0", "fixed": None}]), 200)["advisory"]
    eq((j["severity"], j["amended_day"]), (40, 4))
    eq(exposures(), [], "no longer covered")
    ok(amend("A1", 5, ranges=R, severity=70), 200)
    eq([(e["opened_day"], e["fix_by"]) for e in exposures()], [(5, 35), (5, 35)], "a new exposure")
    key = newkey()
    first = post("/advisories/A1/withdrawal", "feed-tok", {"day": 6}, key)
    j = ok(first, 200)["advisory"]
    eq((j["withdrawn_day"], j["amended_day"], j["severity"], j["ranges"]), (6, 5, 70, R))
    eq(record("A1"), j)
    eq(exposures(), [])
    eq(post("/advisories/A1/withdrawal", "feed-tok", {"day": 6}, key), first, "replay")
    refused(withdraw("A1", 7), 409, "withdrawn")
    refused(amend("A1", 7, severity=1), 409, "withdrawn")
    refused(flag("A1", 7), 409, "withdrawn")
    refused(flag("A1", 7, since=0), 409, "withdrawn", "withdrawn before before_publication")
    eq(ok(get("/summary"), 200)["day"], 6, "refusals do not advance")


@case(164)
def late_flags():
    base()
    for bad in (-1, 11, 1.5, "3", None, True):
        refused(flag("A1", 10, since=bad), 422, what=f"since={bad!r}")
    refused(flag("A1", 10, since=1), 409, "before_publication")
    j = ok(flag("A1", 10, since=4), 200)["advisory"]
    eq(j["exploited_day"], 4)
    refused(flag("A1", 10, since=1), 409, "already_exploited", "before before_publication")
    eq([e["exploited"] for e in exposures(as_of=3)], [False, False])
    eq([e["exploited"] for e in exposures(as_of=4)], [True, True], "past shows what is known now")
    eq([e["exploited"] for e in exposures(as_of=4, known=9)], [False, False], "known before flag")
    eq([e["exploited"] for e in exposures(as_of=4, known=10)], [True, True])
    advisory("A2", "libz", "1.1.0", day=11)
    eq(ok(flag("A2", 12, since=11), 200)["advisory"]["exploited_day"], 11)


@case(169, 170, 171, 172)
def late_scans_and_known():
    base()
    scan("d1", [("libz", "2.0.0")], 20)
    refused(post("/deployments/d2/scans", "scan-tok", {"day": 5, "packages": []}), 409, "stale_time")
    refused(post("/releases", "feed-tok", {"ecosystem": "wren", "package": "n", "version": "1.0.0",
                                           "day": 19}), 409, "stale_time")
    refused(post("/plans", "ops-tok", {"day": 19, "slots": 1}), 409, "stale_time")
    scan("d2", [("libz", "2.0.0")], 6)      # exactly 14 below
    eq(ok(get("/summary"), 200)["day"], 20, "a late scan does not move the day back")
    eq(exposures(), [])
    eq(len(exposures(as_of=5)), 2)
    eq([e["deployment_id"] for e in exposures(as_of=6)], ["d1"], "late scan rewrites day 6")
    eq([e["deployment_id"] for e in exposures(as_of=6, known=19)], ["d1", "d2"], "before it")
    eq([e["deployment_id"] for e in exposures(as_of=6, known=20)], ["d1"])
    scan("d1", [("libz", "1.0.0")], 10)     # only until the later scan on day 20
    j = ok(get("/deployments/d1"), 200)["deployment"]
    eq((j["packages"][0]["version"], j["last_scan_day"]), ("2.0.0", 20))
    eq(exposures(), [])
    for bad in ("5", "21", "-1", "x", "", "1.5"):
        refused(get("/exposures", as_of=6, known=bad), 422, what=f"known={bad!r}")
        refused(get("/summary", as_of=6, known=bad), 422, what=f"summary known={bad!r}")
    for path in ("/exposures", "/summary"):
        refused(get(path, known=10), 422, what="known without as_of")
        ok(get(path, as_of=6, known=6), 200)
        ok(get(path, as_of=20, known=20), 200)
    refused(get("/summary", "t1-tok", as_of=1, known="x"), 403)


@case(173, 174, 175, 176, 177)
def acceptances():
    base()
    scan("d1", [("libz", "1.0.0")], 12)
    eq([(e["accepted_until"], e["overdue"]) for e in exposures()], [(None, True)] * 2)
    body = {"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 12}
    for bad in ({k: v for k, v in body.items() if k != name} for name in body):
        eq(post("/acceptances", "ops-tok", bad)[0], 422, f"missing field {bad}")
    for change in ({"until": 11}, {"until": -1}, {"until": "20"}, {"until": 20.5}, {"x": 1},
                   {"deployment_id": 1}, {"advisory_id": None}):
        refused(post("/acceptances", "ops-tok", {**body, **change}), 422, what=str(change))
    eq(post("/acceptances", "feed-tok", body)[0], 403)
    eq(post("/acceptances", "scan-tok", body)[0], 403)
    eq(post("/acceptances", None, body)[0], 401)
    refused(accept("zz", "A1", 20, 12), 404)
    refused(accept("d2", "A1", 20, 12, "t1-tok"), 404, what="another team's")
    refused(accept("d1", "ZZ", 20, 12), 409, "not_exposed")
    refused(accept("d1", "A1", 20, 11), 409, "stale_time")
    key = newkey()
    first = accept("d1", "A1", 20, 12, "t1-tok", key)
    eq(ok(first, 201), {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 12,
                                       "until": 20}})
    eq(accept("d1", "A1", 20, 12, "t1-tok", key), first, "replay")
    ok(accept("d1", "A1", 15, 12), 201)
    rows = exposures()
    eq([(e["accepted_until"], e["overdue"]) for e in rows], [(20, False), (None, True)])
    s = ok(get("/summary"), 200)
    eq((s["open_exposures"], s["overdue"], s["risk"]), (2, 1, 2 * 95 * 5), "accepted weighs 0")
    eq(exposures("t1-tok")[0]["accepted_until"], 20)
    eq([e["accepted_until"] for e in exposures(as_of=11)], [None, None])
    scan("d2", [("libz", "1.0.0")], 20)
    eq([(e["accepted_until"], e["overdue"]) for e in exposures()][0], (20, False), "until inclusive")
    scan("d2", [("libz", "1.0.0")], 21)
    eq([(e["accepted_until"], e["overdue"]) for e in exposures()][0], (None, True), "ended")
    ok(accept("d1", "A1", 30, 21), 201)
    scan("d1", [("libz", "2.0.0")], 22)
    refused(accept("d1", "A1", 40, 22), 409, "not_exposed", "closed exposure")


@case(178, 179, 137)
def plans_skip_accepted():
    reset(world([("d1", "t1", 3, ALL), ("d2", "t2", 2, ALL)]))
    for p, v in (("libz", "1.0.0"), ("libz", "1.1.0"), ("web", "1.0.0"), ("web", "2.0.0")):
        release(p, v, eco="plain")        # plain: every upgrade takes a slot of its own
    advisory("A1", "libz", "1.1.0", 95, eco="plain")
    advisory("W", "web", "2.0.0", 10, eco="plain")
    scan("d1", [("libz", "1.0.0"), ("web", "1.0.0")], 2, "plain")
    scan("d2", [("libz", "1.0.0")], 2, "plain")
    ok(accept("d1", "A1", 3, 2), 201)
    u = plan(3, 1)["upgrades"]
    eq(moves(u), [("d2", "libz", "1.1.0")], "d1/A1 accepted on day 3")
    u = plan(4, 2)["upgrades"]
    eq(sorted((x["deployment_id"], x["package"]) for x in u), [("d1", "libz"), ("d2", "libz")])
    # nothing carried out: the next plan offers the same upgrades again
    eq(moves(plan(5, 1000)["upgrades"]),
       [("d1", "libz", "1.1.0"), ("d1", "web", "2.0.0"), ("d2", "libz", "1.1.0")])
    eq(len(exposures()), 3)


@case(136, 137, 138, 178)
def plans_against_brute_force_with_accepted():
    versions = ["1.0.0", "1.1.0", "2.0.0", "3.0.0"]
    checked = 0
    for seed in range(int(os.environ.get("ORACLE_SEEDS", "150"))):
        rng = random.Random(10_000 + seed)
        eco = rng.choice(["plain", "wren"])
        names = ["a", "b", "c", "d"][:rng.randint(2, 4)]
        deps = {f"d{i}": [0, 1, 2, 3, 4, 5, 6] for i in range(rng.randint(1, 3))}
        reset(world([(d, "t1", rng.randint(1, 5), w) for d, w in deps.items()]))
        releases, requires = {}, {}
        for name in names:
            releases[(eco, name)] = versions[:rng.randint(2, 4)]
            for v in releases[(eco, name)]:
                wanted = [((eco, o), None if rng.random() < .4 else "1.1.0",
                           None if rng.random() < .6 else "3.0.0")
                          for o in names if o != name and rng.random() < .25]
                release(name, v, [rq(o[1], a, b) for o, a, b in wanted], eco=eco)
                requires[((eco, name), v)] = wanted
        ads = {}
        for i in range(rng.randint(2, 5)):
            name, fixed = rng.choice(names), rng.choice(versions[1:])
            advisory(f"A{i}", name, fixed, rng.randint(0, 100), eco=eco)
            ads[f"A{i}"] = ((eco, name), [{"introduced": None, "fixed": fixed}])
        running = {d: {(eco, n): rng.choice(releases[(eco, n)][:2]) for n in names} for d in deps}
        for d in deps:
            scan(d, [(k[1], v) for k, v in running[d].items()], eco=eco)
        for aid in list(ads):
            roll = rng.random()
            if roll < .15:
                ok(withdraw(aid, 0), 200)
                del ads[aid]
            elif roll < .35:
                key, fixed = ads[aid][0], rng.choice(versions[1:])
                ranges = [{"introduced": None, "fixed": fixed}]
                ok(amend(aid, 0, ranges=ranges), 200)
                ads[aid] = (key, ranges)
        accepted = set()
        for d in deps:
            for aid, (key, ranges) in ads.items():
                if w2.inside(eco, running[d][key], ranges) and rng.random() < .4:
                    ok(accept(d, aid, 9, 0), 201)
                    accepted.add((d, aid))
        for day, slots in zip((1, 2, 3), (rng.choice([0, 1, 2]), rng.choice([2, 3, 4]), 1000)):
            upgrades = plan(day, slots)["upgrades"]
            plan_ = {(u["deployment_id"], (u["ecosystem"], u["package"])): u["version"]
                     for u in upgrades}
            checked += len(plan_)
            where = f"seed {seed} day {day} plan {plan_} accepted {accepted} running {running}"
            check(cost(plan_) <= slots, f"slots: {where}")
            for (d, key), v in plan_.items():
                check(key in running[d] and v in releases[key] and
                      w2.order(eco, v) > w2.order(eco, running[d][key]), f"bad upgrade: {where}")
            for d in deps:
                done = {k: v for (x, k), v in plan_.items() if x == d}
                check(allowed(d, running[d], done, requires), f"requirement: {where}")
                if cost(plan_) >= slots:
                    continue
                free = [k for k in running[d] if k not in done]
                open_ = [(k, r) for aid, (k, r) in ads.items() if (d, aid) not in accepted
                         and k in free and w2.inside(eco, running[d][k], r)]
                import itertools
                options = [[None] + [v for v in releases[k]
                                     if w2.order(eco, v) > w2.order(eco, running[d][k])]
                           for k in free]
                for choice in itertools.product(*options) if open_ else ():
                    extra = {k: v for k, v in zip(free, choice) if v is not None}
                    if not any(k in extra and not w2.inside(eco, extra[k], r) for k, r in open_):
                        continue
                    total = plan_ | {(d, k): v for k, v in extra.items()}
                    check(not (cost(total) <= slots and
                               allowed(d, running[d], done | extra, requires)),
                          f"{d}: {extra} fits and closes an exposure: {where}")
    print(f"     oracle with accepted: {checked} upgrades checked")


ECOS = {"plain": None, "wren": None}
VERSIONS = ["1.0.0", "1.1.0", "2.0.0"]
DEPS = [("d1", "t1", 3, ALL), ("d2", "t2", 2, ALL), ("d3", "t1", 5, ALL)]


class Run:
    """A random sequence of accepted requests, mirrored into the model."""

    def __init__(self, seed):
        self.rng = random.Random(seed)
        self.seed = seed
        reset(world(DEPS))
        self.model = Model(None, DEPS)
        self.packages = [("plain", "a"), ("wren", "b"), ("wren", "c")]
        for eco, p in self.packages:
            for v in VERSIONS:
                requires = [rq("c", "1.1.0")] if (p, v) == ("b", "2.0.0") else \
                    [rq("c")] if p == "b" else []
                release(p, v, requires, eco=eco)
                self.model.add("release", {"day": 0, "eco": eco, "package": p, "version": v,
                                           "requires": requires})
        self.ids = 0
        self.replays = []

    def send(self, kind, path, token, body, data, status):
        key = newkey()
        answer = post(path, token, body, key)
        eq(answer[0], status, f"seed {self.seed} {path} {body} -> {answer[1]}")
        self.model.add(kind, data)
        self.replays.append((path, token, body, key, answer))

    def ranges(self):
        lo = self.rng.choice([None, None, "1.1.0"])
        return [{"introduced": lo, "fixed": self.rng.choice(["2.0.0", None] if lo else
                                                            ["1.1.0", "2.0.0", None])}]

    def step(self):
        rng, m = self.rng, self.model
        day = m.highest + rng.choice([0, 0, 1, 1, 3, 9, 25])
        s = m.state()
        advisories = s["advisories"]
        alive = [a for a, x in advisories.items() if not x["gone"]]
        what = rng.choice(["scan", "scan", "scan", "late", "late", "advisory", "amend", "amend",
                           "withdraw", "flag", "accept", "accept", "change", "plan"])
        if what in ("scan", "late"):
            d = rng.choice(DEPS)[0]
            when = day if what == "scan" else max(0, m.highest - rng.randint(1, 14))
            runs = {k: rng.choice(VERSIONS) for k in self.packages if rng.random() < .7}
            self.send("scan", f"/deployments/{d}/scans", "scan-tok", {
                "day": when, "packages": [{"ecosystem": e, "package": p, "version": v}
                                          for (e, p), v in runs.items()]},
                {"day": when, "deployment_id": d, "running": runs}, 200)
        elif what == "advisory" or not advisories:
            self.ids += 1
            aid, (eco, p) = f"A{self.ids}", rng.choice(self.packages)
            body = {"advisory_id": aid, "ecosystem": eco, "package": p, "ranges": self.ranges(),
                    "severity": rng.choice([10, 45, 75, 95]), "likelihood": 1, "day": day}
            self.send("advisory", "/advisories", "feed-tok", body, dict(body, eco=eco), 201)
        elif what == "amend" and alive:
            aid = rng.choice(alive)
            body = {"day": day}
            if rng.random() < .6:
                body["ranges"] = self.ranges()
            if rng.random() < .5 or len(body) == 1:
                body["severity"] = rng.choice([10, 45, 75, 95])
            self.send("amend", f"/advisories/{aid}/amendments", "feed-tok", body,
                      dict(body, advisory_id=aid), 200)
        elif what == "withdraw" and alive and rng.random() < .5:
            aid = rng.choice(alive)
            self.send("withdraw", f"/advisories/{aid}/withdrawal", "feed-tok", {"day": day},
                      {"day": day, "advisory_id": aid}, 200)
        elif what == "flag":
            fresh = [a for a in alive if a not in s["flags"]]
            if fresh:
                aid = rng.choice(fresh)
                body = {"day": day}
                if rng.random() < .7:
                    body["since"] = rng.randint(advisories[aid]["day"], day)
                self.send("flag", f"/advisories/{aid}/exploited", "feed-tok", body,
                          dict(body, advisory_id=aid), 200)
        elif what == "accept":
            here = m.state(day)["held"]
            if here:
                d, aid = rng.choice(sorted(here))
                body = {"deployment_id": d, "advisory_id": aid, "day": day,
                        "until": day + rng.choice([0, 3, 30])}
                self.send("accept", "/acceptances", "ops-tok", body, body, 201)
        elif what == "change":
            d = rng.choice(DEPS)[0]
            body = {"day": day, "criticality": rng.randint(1, 5)}
            self.send("change", f"/deployments/{d}/changes", "ops-tok", body,
                      dict(body, deployment_id=d), 200)
        elif what == "plan" and not any(k == "plan" and x["day"] == day for _, _, k, x in m.log):
            body = {"day": day, "slots": rng.choice([0, 2, 1000])}
            self.send("plan", "/plans", "ops-tok", body, body, 201)

    def compare(self, day, known, label):
        m = self.model
        params = {} if day is None else {"as_of": day, **({} if known is None else {"known": known})}
        s = m.state(day, known)
        where = f"seed {self.seed} {label} {params}"
        got = all_exposures("ops-tok", params)
        eq(got, m.rows(s), where + " exposures")
        eq(ok(get("/summary", **params), 200), m.summary(s), where + " summary")
        if known is None:
            for d, *_ in DEPS:
                j = ok(get(f"/deployments/{d}", **params), 200)["deployment"]
                j["packages"] = sorted((p["ecosystem"], p["package"], p["version"])
                                       for p in j["packages"])
                eq(j, m.deployment(s, d), where + f" {d}")

    def check_all(self, label, samples=12):
        m = self.model
        self.compare(None, None, label)
        for _ in range(samples):
            day = self.rng.randint(0, m.highest)
            known = self.rng.choice([None, self.rng.randint(day, m.highest)])
            self.compare(day, known, label)
        state = m.state()
        for aid, a in state["advisories"].items():
            j = record(aid)
            want = {"severity": a["severity"], "ranges": a["ranges"],
                    "amended_day": a["amended_day"], "withdrawn_day": a["withdrawn_day"],
                    "exploited_day": state["flags"].get(aid), "published_day": a["day"]}
            eq({k: j.get(k, "-") for k in want}, want, f"seed {self.seed} {label} record {aid}")


@case(165, 166, 167, 168, 170, 171, 172, 175, 177, 182)
def random_sequences_against_model():
    requests = 0
    for seed in range(int(os.environ.get("MODEL_SEEDS", "25"))):
        run = Run(seed)
        for n in range(70):
            run.step()
            if n % 10 == 9:
                run.check_all(f"after {n + 1} steps")
        requests += len(run.model.log)
        if seed % 5 == 0:
            data = export()
            reset()
            eq(imp(data)[0], 204, "stage-4 import")
            run.check_all("after import", 30)
            for path, token, body, key, answer in run.replays[::4]:
                eq(post(path, token, body, key), answer, f"replay after import {path}")
            for _ in range(15):
                run.step()
            run.check_all("continued after import")
            if os.environ.get("CONTAINER") and seed % 10 == 0:
                restart()
                run.check_all("after kill", 30)
    print(f"     model: {requests} accepted requests compared")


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

    extra = {"ecosystem": "wren"} if stage >= 2 else {}
    for v in ("1.0.0", "2.0.0", "3.0.0"):
        do("/releases", "feed-tok", {"package": "p", "version": v, "day": 0, **extra})
    do("/advisories", "feed-tok", {"advisory_id": "A1", "package": "p", "severity": 95,
       "likelihood": 1, "ranges": [{"introduced": None, "fixed": "2.0.0"}], "day": 1, **extra})
    for d in ("d1", "d2"):
        do(f"/deployments/{d}/scans", "scan-tok",
           {"day": 4, "packages": [{"package": "p", "version": "1.0.0", **extra}]})
    do("/plans", "ops-tok", {"day": 20, "slots": 1})
    do("/advisories/A1/exploited", "feed-tok", {"day": 21})
    do("/releases", "feed-tok", {"package": "p", "version": "1.0.0", "day": 30, **extra})  # refused
    do("/deployments/d2/changes", "ops-tok", {"day": 30, "criticality": 5})
    s, _, data, _ = raw("GET", "/_test/export", base=url)
    eq(s, 200, "old export")
    past = [(p, d) for d in (0, 3, 4, 20, 25, 29) for p in ("/exposures", "/summary",
                                                           "/deployments/d1")]
    past_before = [old("GET", f"{p}?as_of={d}", "ops-tok")[1] for p, d in past] \
        if stage == 3 else []
    reads = ["/deployments/d1", "/deployments/d2", "/exposures", "/summary", "/advisories/A1"]
    before = {p: old("GET", p, "ops-tok")[1] for p in reads}
    reset()
    eq(imp(data)[0], 204, "import")
    new = ("via", "requires", "accepted_until", "amended_day", "withdrawn_day") + \
        (("ecosystem",) if stage == 1 else ())

    def neutral(x):
        if isinstance(x, dict):
            return {k: neutral(v) for k, v in x.items() if k not in new}
        return [neutral(v) for v in x] if isinstance(x, list) else x

    after = {p: get(p)[1] for p in reads}
    eq(neutral(after), neutral(before), "reads after import")
    j = after["/advisories/A1"]["advisory"]
    eq((j.get("amended_day", "-"), j.get("withdrawn_day", "-")), (None, None))
    eq(after["/exposures"]["exposures"][0].get("accepted_until", "-"), None)
    for path, token, body, key, status, j in log:
        got = req("POST", path, token, body, key)
        eq((got[0], got[1]), (status, j), f"replay {path}")
    refused(post("/deployments/d1/scans", "scan-tok", {"day": 29, "packages": []}), 409,
            "stale_time", "scan below the document's highest day")
    for path in ("/exposures", "/summary"):
        refused(get(path, as_of=30, known=29), 422)
        ok(get(path, as_of=30, known=30), 200)
    if stage == 3:      # stage 3 kept history: the past stays readable, as it was
        eq([neutral(get(p, as_of=d)[1]) for p, d in past], neutral(past_before), "past reads")
        for as_of, known in ((10, 29), (29, 29)):
            refused(get("/summary", as_of=as_of, known=known), 422, what=f"known={known} floor")
        ok(get("/summary", as_of=10, known=30), 200)
    else:
        refused(get("/summary", as_of=29), 422, what="as_of floor")
    scan("d1", [("p", "3.0.0")], 45, extra.get("ecosystem", "plain"))
    refused(post("/deployments/d2/scans", "scan-tok", {"day": 29, "packages": []}), 409,
            "stale_time", "floor stays though within 14 days")
    scan("d2", [("p", "3.0.0")], 31, extra.get("ecosystem", "plain"))
    ok(amend("A1", 45, severity=10), 200)
    again = export()
    reset()
    eq(imp(again)[0], 204)
    refused(post("/deployments/d2/scans", "scan-tok", {"day": 29, "packages": []}), 409,
            "stale_time", "floor survives re-export")
    if os.environ.get("CONTAINER"):
        restart()
        refused(get("/summary", as_of=31 if stage < 3 else 10, known=29), 422,
                what="floor survives restart")


@case(180, 181)
def import_stage3_export():
    import_older(os.environ.get("S3_URL"), 3)


@case(180, 181)
def import_stage2_into_stage4():
    import_older(os.environ.get("S2_URL"), 2)


@case(180, 181)
def import_stage1_into_stage4():
    import_older(os.environ.get("S1_URL"), 1)
