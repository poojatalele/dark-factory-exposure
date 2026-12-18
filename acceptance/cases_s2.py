"""Stage-2 acceptance cases (ledger/stage-2.md rows 80-108). world_2.py supplies the version order
used as the oracle; the fixed examples below are read straight from the spec."""
import itertools
import os
import random
import sys

sys.path.insert(0, os.environ.get(
    "WORLD_DIR", "/Users/poojatalele/dark-factory/starfield-buildathon-2026/challenges/exposure/test"))
import world_2 as w2  # noqa: E402

from cases_state import burst, export, imp, restart  # noqa: E402
from lib import (ALL, all_exposures, case, check, eq, exposures, get, newkey, ok, post,  # noqa: E402
                 raw, refused, req, reset, scan, world)

ECOS = ["plain", "wren", "heron", "crane"]


def rel(eco, package, version, day=0, key=None):
    body = {"package": package, "version": version, "day": day}
    if eco is not None:
        body["ecosystem"] = eco
    return post("/releases", "feed-tok", body, key)


def release(eco, package, version, day=0):
    return ok(rel(eco, package, version, day), 201, f"release {eco} {package} {version}")


def advisory(aid, eco, package, ranges=((None, None),), severity=50, day=0):
    body = {"advisory_id": aid, "package": package, "severity": severity, "likelihood": 1,
            "ranges": [{"introduced": a, "fixed": b} for a, b in ranges], "day": day}
    if eco is not None:
        body["ecosystem"] = eco
    return post("/advisories", "feed-tok", body)


def scan2(dep, packages, day=0):
    body = {"day": day, "packages": [{"ecosystem": e, "package": p, "version": v}
                                     for e, p, v in packages]}
    return ok(post(f"/deployments/{dep}/scans", "scan-tok", body), 200, f"scan {dep}")["deployment"]


def yank(eco, package, version, day=0, token="feed-tok", key=None):
    body = {"package": package, "version": version, "day": day}
    if eco is not None:
        body["ecosystem"] = eco
    return post("/yanks", token, body, key)


def freeze(dep, start, until, day=0, token="ops-tok", key=None):
    return post("/freezes", token, {"deployment_id": dep, "from": start, "until": until,
                                    "day": day}, key)


def plan(day, slots):
    return ok(post("/plans", "ops-tok", {"day": day, "slots": slots}), 201, f"plan {day}")["plan"]


VALID = {
    "plain": ["0.0.0", "999999999.0.1"],
    "wren": ["1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "1.0.0-0", "1.0.0-a-b.--",
             "1.0.0+001", "1.0.0-0a", "1.0.0+" + "a" * 58],
    "heron": ["2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "0", "1.2.3.4.5",
              "0!1.0a0", "1.0b999999999"],
    "crane": ["1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "1", "0:1.0-0", "1.007", "1~",
              "1.0-a", "1" + "a" * 63, "1-+.~"],
}
INVALID = {
    "plain": ["1.0", "1.0.0-rc.1", "1.0.0+a"],
    "wren": ["1.4", "1.4.0.0", "01.4.0", "1.4.0-", "1.4.0+", "1.4.0-01", "1.4.0-a..b", "1.4.0-a_b",
             "v1.4.0", "1.4.0-1234567890", "1.4.0 ", "1.4.0\n", "1.4.0+" + "a" * 59, "1.4.0+a+b"],
    "heron": ["", "v1.0", "1.0.", "1.2.3.4.5.6", "01.0", "1.0rc", "1.0-rc1", "1.0.rc1", "1.0post1",
              "1.0.post", "1.0dev1", "1.0rc01", "1.0rc1.post1", "!1.0", "01!1.0", "1.0\n",
              "1000000000", "1.0c1", "1.0RC1"],
    "crane": ["", "a1", ".1", "1.0_1", "1:", ":1", "1-", "01:1", "1.1234567890", "1-1234567890",
              "1 ", "1\n", "1:2:3", "1-2-3", "1" + "a" * 64, "1/2"],
}


@case(80, 81, 82, 85, 88)
def version_syntax():
    reset()
    wrong = []
    for eco in ECOS:
        for i, v in enumerate(VALID[eco]):
            s, j = rel(eco, f"v{i}", v)
            if s != 201 or j["release"] != {"ecosystem": eco, "package": f"v{i}",
                                            "version": v, "day": 0}:
                wrong.append(f"{eco} {v!r} -> {s} {str(j)[:100]}")
        for v in INVALID[eco]:
            for what, (s, _) in (("release", rel(eco, "bad", v)),
                                 ("range", advisory(newkey(), eco, "bad", [(v, None)])),
                                 ("scan", post("/deployments/d1/scans", "scan-tok",
                                               {"day": 0, "packages": [{"ecosystem": eco,
                                                                        "package": "bad",
                                                                        "version": v}]})),
                                 ("yank", yank(eco, "bad", v))):
                if s != 422:
                    wrong.append(f"{what} {eco} {v!r} -> {s}")
    for bad in ("npm", "", "Plain", None, 1):
        body = {"ecosystem": bad, "package": "p", "version": "1.0.0", "day": 0}
        s, _ = post("/releases", "feed-tok", body)
        if s != 422:
            wrong.append(f"ecosystem {bad!r} -> {s}")
    j = ok(rel(None, "dflt", "1.0.0"), 201)
    if j["release"].get("ecosystem") != "plain":
        wrong.append(f"default ecosystem missing: {j}")
    check(not wrong, f"{len(wrong)}: " + "; ".join(wrong[:8]))


def random_version(eco, rng):
    n = lambda: str(rng.choice([0, 1, 2, 10]))
    if eco == "plain":
        return f"{n()}.{n()}.{n()}"
    if eco == "wren":
        pre = ".".join(rng.choice(["0", "1", "11", "2", "a", "alpha", "beta", "rc", "A", "-", "1a"])
                       for _ in range(rng.randint(1, 3)))
        return f"1.{n()}.0" + (f"-{pre}" if rng.random() < .7 else "") + \
            (rng.choice(["+1", "+b"]) if rng.random() < .2 else "")
    if eco == "heron":
        epoch = rng.choice(["", "", "0!", "1!"])
        release_ = ".".join(n() for _ in range(rng.randint(1, 3)))
        suffix = rng.choice(["", "", ".dev", "a", "b", "rc", ".post"])
        return epoch + release_ + (suffix + n() if suffix else "")
    part = lambda: rng.choice("012") + "".join(
        rng.choice(["0", "1", "9", "10", "007", "a", "B", "z", ".", "+", "~", "~~"])
        for _ in range(rng.randint(0, 4)))
    return rng.choice(["", "", "0:", "1:"]) + part() + ("-" + part() if rng.random() < .4 else "")


@case(86, 89, 90, 91, 92, 93, 94, 95)
def version_order():
    """A range is accepted only if introduced is older than fixed: a comparison oracle."""
    reset()
    spec = {
        "wren": ["1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-alpha", "1.0.0-beta", "1.0.0-rc.1",
                 "1.0.0", "1.0.1-0", "1.9.0", "1.10.0"],
        "heron": ["1.0.dev1", "1.0a1", "1.0a2", "1.0b1", "1.0rc1", "1.0", "1.0.post0", "1.0.1",
                  "1.9", "1.10", "1!0.1"],
        "crane": ["1.0~~", "1.0~rc1", "1.0", "1.0a", "1.0.", "1.0+", "1.1", "1.9", "1.10", "1:0.1"],
        "plain": ["1.9.0", "1.10.0", "2.0.0"],
    }
    # numeric identifiers are NEWER than alphanumeric ones (rule 3)
    spec["wren"] = ["1.0.0-alpha", "1.0.0-alpha.beta", "1.0.0-alpha.1", "1.0.0-beta", "1.0.0-beta.2",
                    "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0-1", "1.0.0", "1.9.0", "1.10.0"]
    pairs = []
    for eco, chain in spec.items():
        for a, b in itertools.combinations(chain, 2):
            pairs.append((eco, a, b, -1))
    same = {"wren": [("1.0.0", "1.0.0+x"), ("1.0.0-rc.1+a", "1.0.0-rc.1+b")],
            "heron": [("2.0", "2.0.0"), ("1.0", "0!1.0"), ("1.0rc1", "1.0.0rc1"), ("0", "0.0.0")],
            "crane": [("1.0", "0:1.0"), ("1.0", "1.0-0"), ("1.01", "1.1"), ("1.0-a0", "1.0-a")]}
    for eco, items in same.items():
        pairs += [(eco, a, b, 0) for a, b in items]
    rng = random.Random(5)
    for eco in ECOS:
        for _ in range(500):
            a, b = random_version(eco, rng), random_version(eco, rng)
            try:
                x, y = w2.order(eco, a), w2.order(eco, b)
            except ValueError:      # e.g. a digit run over 9 characters
                continue
            pairs.append((eco, a, b, (x > y) - (x < y)))
    wrong = []
    for eco, a, b, want in pairs:
        forward = advisory(newkey()[-40:], eco, "o", [(a, b)])[0]
        got = -1 if forward == 201 else (1 if advisory(newkey()[-40:], eco, "o", [(b, a)])[0] == 201
                                         else 0)
        if got != want:
            wrong.append(f"{eco} {a} ? {b}: got {got} want {want}")
    check(not wrong, f"{len(wrong)}/{len(pairs)}: " + "; ".join(wrong[:8]))


@case(80, 82, 83, 86, 87)
def same_version_and_text_kept():
    reset()
    release("heron", "libz", "2.0")
    release("crane", "libz", "2.0")
    release("heron", "libz", "3")
    refused(rel("heron", "libz", "2.0.0"), 409, "already_released")
    release("wren", "libz", "1.0.0+a")
    refused(rel("wren", "libz", "1.0.0+b"), 409, "already_released")
    d = scan2("d1", [("wren", "libz", "1.0.0+zz"), ("heron", "libz", "0!2.0.0"),
                     ("crane", "libz", "0:2.0-0")])
    eq(d["packages"], [{"ecosystem": e, "package": "libz", "version": v} for e, v in
                       (("crane", "0:2.0-0"), ("heron", "0!2.0.0"), ("wren", "1.0.0+zz"))],
       "text as scanned, ecosystem order")
    eq(ok(get("/deployments/d1"), 200)["deployment"], d)
    a = ok(advisory("A1", "heron", "libz", [("2", "3.0.0")]), 201)["advisory"]
    eq((a["ecosystem"], a["ranges"]), ("heron", [{"introduced": "2", "fixed": "3.0.0"}]))
    eq(exposures(), [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": "heron",
                      "package": "libz", "version": "0!2.0.0", "opened_day": 0, "fix_by": 90,
                      "exploited": False, "overdue": False}], "only heron libz exposed")
    eq(plan(0, 5)["upgrades"], [{"deployment_id": "d1", "ecosystem": "heron", "package": "libz",
                                 "version": "3"}], "upgrade names release as released")
    refused(post("/deployments/d1/scans", "scan-tok", {"day": 0, "packages": [
        {"ecosystem": "heron", "package": "libz", "version": "1"},
        {"ecosystem": "heron", "package": "libz", "version": "2.0"}]}), 422, what="same package twice")
    refused(post("/deployments/d1/scans", "scan-tok", {"day": 0, "packages": [
        {"ecosystem": "plain", "package": "libz", "version": "2.0.0"}]}), 409, "unknown_release")
    scan2("d1", [("heron", "libz", "3.0")])
    eq(exposures(), [], "3.0 is the same as 3, outside")


@case(84)
def ecosystem_filter():
    reset()
    for eco in ECOS:
        release(eco, "p", "1.0.0")
        ok(advisory(f"A-{eco}", eco, "p"), 201)
    scan2("d1", [(e, "p", "1.0.0") for e in ECOS])
    scan2("d2", [(e, "p", "1.0.0") for e in ECOS])
    for eco in ECOS:
        eq([(e["deployment_id"], e["ecosystem"]) for e in exposures(ecosystem=eco)],
           [("d1", eco), ("d2", eco)], eco)
        eq([e["deployment_id"] for e in exposures("t1-tok", ecosystem=eco)], ["d1"])
    j = ok(get("/exposures", ecosystem="wren", limit=1), 200)
    eq((len(j["exposures"]), j["has_more"]), (1, True))
    j = ok(get("/exposures", ecosystem="wren", limit=1, after="d1/A-wren"), 200)
    eq(([e["deployment_id"] for e in j["exposures"]], j["has_more"]), (["d2"], False))
    for bad in ("", "npm", "Wren"):
        refused(get("/exposures", ecosystem=bad), 422, what=f"ecosystem={bad!r}")
    eq(len(exposures()), 8)


@case(101, 102, 99)
def yanks():
    reset()
    for v in ("1.0", "2.0", "3.0"):
        release("heron", "libz", v)
    release(None, "libz", "1.0.0")
    refused(yank("heron", "libz", "4.0"), 409, "unknown_release")
    refused(yank("wren", "libz", "1.0.0"), 409, "unknown_release")
    for token, status in (("ops-tok", 403), ("scan-tok", 403), ("t1-tok", 403), ("zz", 401)):
        refused(yank("heron", "libz", "2.0", token=token), status, what=token)
    for bad in ({"package": "libz", "day": 0}, {"package": "libz", "version": "1.0.0"},
                {"package": "libz", "version": "1.0.0", "day": 0, "x": 1},
                {"package": "Libz", "version": "1.0.0", "day": 0}):
        refused(post("/yanks", "feed-tok", bad), 422, what=str(bad))
    refused(req("POST", "/yanks", "feed-tok", {"package": "libz", "version": "1.0.0", "day": 0}),
            422, what="no key")
    ok(advisory("A1", "heron", "libz", [(None, "2.0")]), 201)
    scan2("d1", [("heron", "libz", "1.0")])
    key = newkey()
    a = yank("heron", "libz", "2.0.0", 3, key=key)
    eq(ok(a, 200), {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 3}})
    eq(yank("heron", "libz", "2.0.0", 3, key=key), a, "replay")
    refused(yank("heron", "libz", "2", 3, key=key), 409, "idempotency_key_reuse")
    refused(yank("heron", "libz", "2", 3), 409, "already_yanked")
    refused(yank("heron", "libz", "3.0", 2), 409, "stale_time")
    refused(rel("heron", "libz", "2.0", 3), 409, "already_released")
    eq(plan(3, 5)["upgrades"][0]["version"], "3.0", "not the yanked one")
    scan2("d2", [("heron", "libz", "2.0")], 3)
    ok(yank("heron", "libz", "3.0", 3), 200)
    eq(plan(4, 5)["upgrades"], [], "nothing left to move to")
    eq(ok(yank(None, "libz", "1.0.0", 4), 200)["yank"]["ecosystem"], "plain")


@case(103, 104, 105, 99)
def freezes():
    reset()
    release(None, "p", "1.0.0")
    release(None, "p", "2.0.0")
    ok(advisory("A1", None, "p", [(None, "2.0.0")]), 201)
    scan("d1", [("p", "1.0.0")])
    scan("d2", [("p", "1.0.0")])
    for token, status in (("feed-tok", 403), ("scan-tok", 403), ("zz", 401)):
        refused(freeze("d1", 1, 2, token=token), status, what=token)
    refused(freeze("d2", 1, 2, token="t1-tok"), 404, what="other team")
    refused(freeze("zz", 1, 2), 404, what="unknown")
    base = {"deployment_id": "d1", "from": 5, "until": 6, "day": 5}
    for change in ({"from": 4}, {"until": 4}, {"from": 1.0}, {"until": "6"}, {"deployment_id": "a b"},
                   {"deployment_id": 1}, {"x": 1}):
        refused(post("/freezes", "ops-tok", dict(base, **change)), 422, what=str(change))
    for field in base:
        refused(post("/freezes", "ops-tok", {k: v for k, v in base.items() if k != field}), 422,
                what=f"no {field}")
    key = newkey()
    a = freeze("d1", 3, 5, 1, "t1-tok", key)
    eq(ok(a, 201), {"freeze": {"deployment_id": "d1", "from": 3, "until": 5, "day": 1}})
    eq(freeze("d1", 3, 5, 1, "t1-tok", key), a, "replay")
    refused(freeze("d1", 3, 6, 1, "t1-tok", key), 409, "idempotency_key_reuse")
    refused(freeze("d1", 3, 5, 0), 409, "stale_time")
    who = {d: sorted(u["deployment_id"] for u in plan(d, 9)["upgrades"]) for d in (2, 3, 4, 5, 6)}
    eq(who, {2: ["d1", "d2"], 3: ["d2"], 4: ["d2"], 5: ["d2"], 6: ["d1", "d2"]}, "inclusive")
    ok(freeze("d1", 7, 7, 7), 201, "one day")
    ok(freeze("d1", 9, 9, 7), 201, "second freeze")
    who = {d: len(plan(d, 9)["upgrades"]) for d in (7, 8, 9)}
    eq(who, {7: 1, 8: 2, 9: 1}, "several freezes")


@case(96, 97, 98)
def shared_slots():
    reset(world([(f"d{i}", "t1", 3, ALL) for i in range(1, 6)]))
    for eco in ("heron", "crane"):
        for v in ("1.0", "2.0", "2.1"):
            release(eco, "libz", v)
        ok(advisory(f"A-{eco}", eco, "libz", [(None, "2.0")]), 201)
    for v in ("1.0.0", "2.0.0"):
        release(None, "q", v)
    ok(advisory("A-q", None, "q", [(None, "2.0.0")]), 201)
    for i in (1, 2, 3, 4):
        scan2(f"d{i}", [("heron", "libz", "1.0")])
    eq(len(plan(0, 1)["upgrades"]), 4, "one shared slot covers four deployments")
    eq(plan(1, 0)["upgrades"], [])
    scan2("d5", [("crane", "libz", "1.0"), ("plain", "q", "1.0.0")], 1)
    u = plan(2, 3)["upgrades"]
    eq(len(u), 6, "three slots: heron shared, crane, plain")
    u = plan(3, 2)["upgrades"]
    check(len({(x["ecosystem"], x["version"]) for x in u if x["ecosystem"] != "plain"})
          + sum(x["ecosystem"] == "plain" for x in u) == 2, f"two slots: {u}")
    scan2("d1", [("plain", "q", "1.0.0")], 3)
    scan2("d2", [("plain", "q", "1.0.0")], 3)
    u = plan(4, 2)["upgrades"]
    check(sum(x["ecosystem"] == "plain" for x in u) + len(
        {(x["ecosystem"], x["version"]) for x in u if x["ecosystem"] != "plain"}) <= 2,
        f"plain upgrades cost one each: {u}")


@case(97, 98, 99, 105, 12)
def plan_rules_random_s2():
    """Random worlds through the supplied world_2 checks, which enforce rules 3 and 4."""
    for seed in range(6):
        quarter = w2.make_quarter(seed, deployments=25, teams=4, packages=12, advisories=60, days=30)
        service = w2.Http(os.environ.get("BASE_URL", "http://127.0.0.1:18080"), limit=2.0)
        try:
            played = w2.World(quarter, service)
            played.play()
            w2.audit(played)
        except w2.WorldError as error:
            check(False, f"seed {seed}: {str(error)[:500]}")
        finally:
            service.close()


def rich2():
    reset()
    log = []

    def do(path, token, body):
        key = newkey()
        s, j, _ = req("POST", path, token, body, key)
        log.append((path, token, body, key, s, j))

    for eco in ECOS:
        for v in ("1.0.0", "2.0.0", "3.0.0"):
            do("/releases", "feed-tok", {"ecosystem": eco, "package": "p", "version": v, "day": 0})
    for eco in ECOS:
        do("/advisories", "feed-tok", {"ecosystem": eco, "advisory_id": f"A-{eco}", "package": "p",
           "severity": 80, "likelihood": 1, "day": 1,
           "ranges": [{"introduced": None, "fixed": "2.0.0"}]})
    do("/deployments/d1/scans", "scan-tok", {"day": 1, "packages": [
        {"ecosystem": e, "package": "p", "version": "1.0.0"} for e in ECOS]})
    do("/yanks", "feed-tok", {"ecosystem": "heron", "package": "p", "version": "2.0", "day": 2})
    do("/freezes", "t1-tok", {"deployment_id": "d1", "from": 5, "until": 8, "day": 2})
    do("/plans", "ops-tok", {"day": 3, "slots": 10})
    do("/yanks", "feed-tok", {"ecosystem": "heron", "package": "p", "version": "2", "day": 3})
    bad = [(r[0], r[4], r[5]) for r in log[:-1] if r[4] >= 300]
    check(not bad, f"setup refused: {bad[:3]}")
    return log


def snap2():
    return {"d1": get("/deployments/d1"), "d2": get("/deployments/d2"), "x": all_exposures(),
            "heron": get("/exposures", ecosystem="heron"), "s": get("/summary")}


def verify2(log, before, what):
    eq(snap2(), before, f"{what}: reads")
    for path, token, body, key, s, j in log:
        got = req("POST", path, token, body, key)
        eq((got[0], got[1]), (s, j), f"{what}: replay {path}")
    refused(yank("heron", "p", "2.0.0", 3), 409, "already_yanked", what)
    refused(rel("wren", "p", "2.0.0+x", 3), 409, "already_released", what)
    eq(plan(6, 10)["upgrades"], [], f"{what}: freeze kept")
    u = {x["ecosystem"]: x["version"] for x in plan(9, 10)["upgrades"]}
    check(sorted(u) == sorted(ECOS) and u["heron"] == "3.0.0"         # 2.0.0 is yanked there
          and set(u.values()) <= {"2.0.0", "3.0.0"}, f"{what}: yank kept, got {u}")


@case(108, 11, 106)
def export_import_restart_s2():
    log = rich2()
    before, data = snap2(), export()
    reset()
    eq(imp(data)[0], 204)
    verify2(log, before, "import")
    if os.environ.get("CONTAINER"):
        log = rich2()
        before = snap2()
        restart()
        verify2(log, before, "kill")


@case(106, 107)
def import_stage1_export():
    old = os.environ.get("S1_URL")
    check(old, "set S1_URL to a running stage-1 service")

    def old_req(method, path, token=None, body=None, key=None):
        return req(method, path, token, body, key, base=old)

    s, _, _ = old_req("POST", "/_test/reset", body=world())
    eq(s, 204, "stage-1 reset")
    log = []

    def do(path, token, body):
        key = newkey()
        s, j, _ = old_req("POST", path, token, body, key)
        log.append((path, token, body, key, s, j))

    for v in ("1.0.0", "2.0.0", "3.0.0"):
        do("/releases", "feed-tok", {"package": "p", "version": v, "day": 0})
    do("/advisories", "feed-tok", {"advisory_id": "A1", "package": "p", "severity": 95,
       "likelihood": 1, "ranges": [{"introduced": None, "fixed": "2.0.0"}], "day": 1})
    for d in ("d1", "d2"):
        do(f"/deployments/{d}/scans", "scan-tok",
           {"day": 1, "packages": [{"package": "p", "version": "1.0.0"}]})
    do("/advisories/A1/exploited", "feed-tok", {"day": 2})
    do("/deployments/d2/changes", "ops-tok", {"day": 2, "criticality": 5})
    do("/plans", "ops-tok", {"day": 3, "slots": 1})
    do("/tokens", "ops-tok", {"day": 4, "role": "feed", "token": "feed-2"})
    do("/releases", "feed-2", {"package": "p", "version": "1.0.0", "day": 4})       # refusal
    s, _, data, _ = raw("GET", "/_test/export", base=old)
    eq(s, 200, "stage-1 export")
    reads = ["/deployments/d1", "/deployments/d2", "/exposures", "/summary", "/advisories/A1"]
    before = {p: old_req("GET", p, "ops-tok")[1] for p in reads}
    reset()
    eq(imp(data)[0], 204, "import of stage-1 export")

    def plain(x):
        if isinstance(x, dict):
            return {k: plain(v) for k, v in x.items() if not (k == "ecosystem" and v == "plain")}
        return [plain(v) for v in x] if isinstance(x, list) else x

    after = {p: get(p)[1] for p in reads}
    eq(plain(after), before, "reads after import")
    eq(after["/exposures"]["exposures"][0].get("ecosystem"), "plain", "plain on records")
    for path, token, body, key, status, j in log:
        token = "feed-2" if token == "feed-tok" else token      # same caller, new token
        got = req("POST", path, token, body, key)
        eq((got[0], got[1]), (status, j), f"replay exactly {path}")
    refused(post("/releases", "feed-tok", {"package": "p", "version": "9.0.0", "day": 4}), 401)
    refused(post("/plans", "ops-tok", {"day": 3, "slots": 1}), 409, "stale_time")
    refused(post("/tokens", "ops-tok", {"day": 4, "role": "feed", "token": "feed-tok"}), 409,
            "token_taken")
    ok(post("/yanks", "feed-2", {"package": "p", "version": "2.0.0", "day": 4}), 200)
    eq([u["version"] for u in plan(5, 5)["upgrades"]], ["3.0.0", "3.0.0"], "quarter continues")
