"""Functional acceptance cases. Numbers in @case are ledger rows (ledger/stage-1.md)."""
import json

import os

from lib import (ALL, advisory, all_exposures, case, check, check_plan, eq, exposures, get, newkey,
                 ok, plan, post, raw, refused, release, req, reset, scan, world)

BAD_VERSIONS = ["1.2", "1", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "1.2.3-rc1", "v1.2.3",
                " 1.2.3", "1.2.3 ", "1.2.3\n", "1000000000.0.0", "-1.0.0", "1..3", "", "a.b.c",
                "\u0661.0.0", "1.+2.0", "1.2.3+b"]
BAD_PACKAGES = ["", "Lib", "-lib", "li_b", "li.b", "a" * 65, "lib\n", "l b", "\u00e9"]
BAD_IDS = ["", "a b", "a/b", "a" * 65, "x\n", "\u00e9"]


def rel(body, token="feed-tok", key=None):
    return post("/releases", token, body, key)


def adv_body(**kw):
    body = {"advisory_id": "A1", "package": "libz", "severity": 75, "likelihood": 120, "day": 0,
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}]}
    body.update(kw)
    return body


def fixture():
    reset()
    for v in ("1.0.0", "1.2.0", "2.0.0"):
        release("libz", v)
    advisory("A1", "libz", [("1.0.0", "1.2.0")])
    scan("d1", [("libz", "1.0.0")])
    scan("d2", [("libz", "1.0.0")])


@case(20, 8)
def health():
    s, _, _, _ = raw("GET", "/health")
    eq(s, 200, "health")


@case(23, 21)
def unknown_route_and_ids():
    fixture()
    refused(get("/nope"), 404, what="unknown route")
    refused(get("/deployments/zzz"), 404, what="unknown deployment")
    refused(get("/advisories/zzz"), 404, what="unknown advisory")
    refused(post("/deployments/zzz/scans", "scan-tok", {"day": 0, "packages": []}), 404, what="scan")
    refused(post("/deployments/zzz/changes", "ops-tok", {"day": 0, "criticality": 1}), 404, what="change")
    refused(post("/advisories/zzz/exploited", "feed-tok", {"day": 0}), 404, what="exploited")


@case(27)
def missing_or_unknown_token():
    fixture()
    calls = [("GET", "/deployments/d1"), ("GET", "/exposures"), ("GET", "/summary"),
             ("GET", "/advisories/A1"), ("POST", "/releases"), ("POST", "/advisories"),
             ("POST", "/advisories/A1/exploited"), ("POST", "/deployments/d1/scans"),
             ("POST", "/deployments/d1/changes"), ("POST", "/tokens"), ("POST", "/plans")]
    for method, path in calls:
        for headers in ({}, {"Authorization": "Bearer nope"}, {"Authorization": "ops-tok"},
                        {"Authorization": "Basic ops-tok"}, {"Authorization": "Bearer "}):
            s, j, _, _ = raw(method, path, b"{garbage" if method == "POST" else None, headers)
            refused((s, j), 401, what=f"{method} {path} {headers}")


@case(28, 29)
def permission_matrix():
    fixture()
    tokens = {"feed": "feed-tok", "scanner": "scan-tok", "team": "t1-tok", "ops": "ops-tok"}
    table = [("POST", "/releases", {"feed"}), ("POST", "/advisories", {"feed"}),
             ("POST", "/advisories/A1/exploited", {"feed"}),
             ("POST", "/deployments/d1/scans", {"scanner"}),
             ("POST", "/deployments/d1/changes", {"ops"}), ("POST", "/tokens", {"ops"}),
             ("POST", "/plans", {"ops"}), ("GET", "/deployments/d1", {"team", "ops"}),
             ("GET", "/exposures", {"team", "ops"}), ("GET", "/advisories/A1", {"ops"}),
             ("GET", "/summary", {"ops"})]
    wrong = []
    for method, path, allowed in table:
        for who, token in tokens.items():
            s, j, _ = req(method, path, token, {} if method == "POST" else None,
                          newkey() if method == "POST" else None)
            if who in allowed:
                if s in (401, 403):
                    wrong.append(f"{who} {method} {path} -> {s}")
            elif s != 403 or j.get("error", {}).get("code") != "forbidden":
                wrong.append(f"{who} {method} {path} -> {s}, want 403")
    check(not wrong, "; ".join(wrong))


@case(30, 54, 56)
def team_scope():
    fixture()
    ok(get("/deployments/d1", "t1-tok"), 200, "own")
    refused(get("/deployments/d2", "t1-tok"), 404, what="other team deployment")
    eq({e["deployment_id"] for e in exposures("t1-tok")}, {"d1"}, "team exposures")
    eq({e["deployment_id"] for e in exposures("ops-tok")}, {"d1", "d2"}, "ops exposures")
    refused(get("/exposures", "t1-tok", deployment_id="d2"), 404, what="other team filter")
    refused(get("/exposures", "t1-tok", deployment_id="zz"), 404, what="unknown filter")
    refused(get("/exposures", "ops-tok", deployment_id="zz"), 404, what="ops unknown filter")
    eq([e["deployment_id"] for e in exposures("t1-tok", deployment_id="d1")], ["d1"], "filter")


@case(25, 26)
def reset_validation():
    fixture()
    before = all_exposures()

    def mutate(fn):
        w = world()
        fn(w)
        return w

    bad = [mutate(lambda w: w.pop("teams")), mutate(lambda w: w.pop("ops_token")),
           mutate(lambda w: w.update(extra=1)),
           mutate(lambda w: w["teams"][0].update(extra=1)),
           mutate(lambda w: w["deployments"][0].update(extra=1)),
           mutate(lambda w: w["teams"].append(dict(w["teams"][0], token="zz"))),
           mutate(lambda w: w["teams"][1].update(token="t1-tok")),
           mutate(lambda w: w.update(feed_token="ops-tok")),
           mutate(lambda w: w.update(scanner_token="t1-tok")),
           mutate(lambda w: w.update(feed_token="")),
           mutate(lambda w: w["teams"][0].update(team_id="")),
           mutate(lambda w: w["deployments"][1].update(deployment_id="d1")),
           mutate(lambda w: w["deployments"][0].update(team_id="t9")),
           mutate(lambda w: w["deployments"][0].pop("windows")),
           mutate(lambda w: w.update(teams={})), [], "x", None, 5]
    for criticality in (0, 6, 1.5, "3", True, None):
        bad.append(mutate(lambda w: w["deployments"][0].update(criticality=criticality)))
    for windows in ([], [7], [-1], [1, 1], [1.0], [True], "0", None):
        bad.append(mutate(lambda w: w["deployments"][0].update(windows=windows)))
    wrong = []
    for body in bad:
        s, j, _ = req("POST", "/_test/reset", data=json.dumps(body).encode())
        if s != 422:
            wrong.append(f"{json.dumps(body)[:120]} -> {s}")
    s, j, _ = req("POST", "/_test/reset", data=b"{nope")
    if s != 422:
        wrong.append(f"malformed -> {s}")
    check(not wrong, "; ".join(wrong[:6]))
    eq(all_exposures(), before, "state after invalid resets")
    ok(get("/deployments/d1", "t1-tok"), 200, "token after invalid reset")


@case(25, 15)
def reset_replaces_all():
    fixture()
    key = newkey()
    ok(rel({"package": "kk", "version": "1.0.0", "day": 50}, key=key), 201)
    plan(50, 0)
    reset()
    eq(exposures(), [], "exposures cleared")
    eq(ok(get("/summary"), 200)["day"], 0, "day after reset")
    refused(get("/advisories/A1"), 404, what="advisory cleared")
    eq(ok(get("/deployments/d1"), 200)["deployment"]["packages"], [], "scans cleared")
    eq(ok(get("/deployments/d1"), 200)["deployment"]["last_scan_day"], None)
    ok(rel({"package": "kk", "version": "1.0.0", "day": 0}, key=key), 201, "keys/releases cleared")
    plan(0, 0)


@case(17, 36, 37)
def releases_and_versions():
    reset()
    j = ok(rel({"package": "libz", "version": "1.2.0", "day": 3}), 201)
    eq(j, {"release": {"package": "libz", "version": "1.2.0", "day": 3}})
    refused(rel({"package": "libz", "version": "1.2.0", "day": 4}), 409, "already_released")
    for v in ("0.0.0", "999999999.999999999.999999999", "1.10.0"):
        ok(rel({"package": "libz", "version": v, "day": 3}), 201, v)
    wrong = []
    for v in BAD_VERSIONS + [1, None, ["1.0.0"]]:
        s, j = rel({"package": "libz", "version": v, "day": 3})
        if s != 422:
            wrong.append(f"{v!r}->{s}")
    check(not wrong, "bad versions accepted: " + ", ".join(wrong))
    for p in BAD_PACKAGES + [None, 3]:
        s, j = rel({"package": p, "version": "1.0.0", "day": 3})
        if s != 422:
            wrong.append(f"{p!r}->{s}")
    check(not wrong, "bad packages accepted: " + ", ".join(wrong))
    for p in ("a" * 64, "0", "a-", "a--b"):
        ok(rel({"package": p, "version": "1.0.0", "day": 3}), 201, p)


@case(17, 2)
def numeric_version_compare():
    reset()
    for v in ("1.9.0", "1.10.0"):
        release("p", v)
    advisory("A1", "p", [(None, "1.10.0")])
    scan("d1", [("p", "1.9.0")])
    scan("d2", [("p", "1.10.0")])
    eq([e["deployment_id"] for e in exposures()], ["d1"], "1.9.0 < 1.10.0")
    eq(plan(0, 5)["upgrades"], [{"deployment_id": "d1", "package": "p", "version": "1.10.0"}])


@case(18, 38, 39, 40)
def advisories_validation():
    reset()
    body = adv_body(package="nopkg", ranges=[{"introduced": None, "fixed": None}])
    j = ok(post("/advisories", "feed-tok", body), 201, "package needs no release")
    want = {k: v for k, v in body.items() if k != "day"}
    want.update(published_day=0, exploited_day=None)
    eq(j, {"advisory": want})
    eq(ok(get("/advisories/A1"), 200), j, "GET advisory")
    refused(post("/advisories", "feed-tok", body), 409, "already_exists")
    r = {"introduced": None, "fixed": "1.0.0"}
    bads = [{"ranges": []}, {"ranges": [r] * 11}, {"ranges": {}}, {"ranges": [{"fixed": "1.0.0"}]},
            {"ranges": [{"introduced": "1.0.0"}]}, {"ranges": [dict(r, x=1)]},
            {"ranges": [{"introduced": "1.0.0", "fixed": "1.0.0"}]},
            {"ranges": [{"introduced": "2.0.0", "fixed": "1.0.0"}]},
            {"ranges": [{"introduced": "1.10.0", "fixed": "1.9.0"}]},
            {"ranges": [{"introduced": "bad", "fixed": None}]}, {"ranges": [None]},
            {"severity": -1}, {"severity": 101}, {"severity": 1.5}, {"severity": "1"},
            {"severity": True}, {"likelihood": -1}, {"likelihood": 1001}, {"likelihood": None},
            {"extra": 1}, {"published_day": 0}, {"package": "Bad"}]
    bads += [{"advisory_id": x} for x in BAD_IDS + [1, None]]
    wrong = []
    for change in bads:
        s, _ = post("/advisories", "feed-tok", adv_body(**dict({"advisory_id": "B1"}, **change)))
        if s != 422:
            wrong.append(f"{change}->{s}")
    for field in adv_body():
        b = adv_body(advisory_id="B2")
        del b[field]
        s, _ = post("/advisories", "feed-tok", b)
        if s != 422:
            wrong.append(f"missing {field}->{s}")
    check(not wrong, "; ".join(wrong[:8]))
    ok(post("/advisories", "feed-tok", adv_body(advisory_id="Z_.:-9", severity=0, likelihood=0,
                                                ranges=[r] * 10)), 201, "boundaries")
    ok(post("/advisories", "feed-tok", adv_body(advisory_id="a" * 64, severity=100,
                                                likelihood=1000)), 201, "boundaries 2")


@case(41, 42, 51)
def exploited_flag():
    fixture()
    j = ok(post("/advisories/A1/exploited", "feed-tok", {"day": 9}), 200)
    eq(j["advisory"]["exploited_day"], 9)
    eq(j["advisory"]["published_day"], 0)
    eq(ok(get("/advisories/A1"), 200), j)
    check(all(e["exploited"] is True for e in exposures()), "exploited true")
    refused(post("/advisories/A1/exploited", "feed-tok", {"day": 9}), 409, "already_exploited")
    for bad in ({}, {"day": 9, "x": 1}, {"day": -1}):
        refused(post("/advisories/A1/exploited", "feed-tok", bad), 422, what=str(bad))


@case(1, 43, 44, 45, 46)
def scans():
    reset()
    for p in ("b", "a", "a0", "a-"):
        release(p, "1.0.0")
    d = scan("d1", [("b", "1.0.0"), ("a0", "1.0.0"), ("a", "1.0.0"), ("a-", "1.0.0")], 4)
    eq(d, {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": ALL,
           "packages": [{"package": p, "version": "1.0.0"} for p in ("a", "a-", "a0", "b")],
           "last_scan_day": 4})
    eq(ok(get("/deployments/d1", "t1-tok"), 200), {"deployment": d})
    d = scan("d1", [("b", "1.0.0")], 5)
    eq(d["packages"], [{"package": "b", "version": "1.0.0"}], "replaces")
    path = "/deployments/d1/scans"
    one = {"package": "b", "version": "1.0.0"}
    refused(post(path, "scan-tok", {"day": 6, "packages": [one, one]}), 422, what="dup")
    refused(post(path, "scan-tok", {"day": 6, "packages": [dict(one, x=1)]}), 422, what="nested")
    for bad in ({"day": 6}, {"day": 6, "packages": {}}, {"day": 6, "packages": [None]},
                {"day": 6, "packages": [{"package": "b"}]}, {"day": 6, "packages": [], "x": 1},
                {"day": 6, "packages": [{"package": "b", "version": "1.0"}]}):
        refused(post(path, "scan-tok", bad), 422, what=str(bad))
    for p, v in (("b", "1.0.1"), ("zz", "1.0.0")):
        refused(post(path, "scan-tok", {"day": 6, "packages": [one | {"package": p, "version": v}]}),
                409, "unknown_release")
    eq(ok(get("/deployments/d1"), 200)["deployment"], d, "unchanged after refusals")
    d = scan("d1", [], 7)
    eq((d["packages"], d["last_scan_day"]), ([], 7), "empty scan")


@case(2, 48, 49)
def open_close_reopen():
    reset()
    for v in ("0.9.0", "1.0.0", "1.1.0", "1.2.0", "3.0.0"):
        release("libz", v)
    advisory("A1", "libz", [("1.0.0", "1.2.0"), ("3.0.0", None)])
    expect = {"0.9.0": False, "1.0.0": True, "1.1.0": True, "1.2.0": False, "3.0.0": True}
    for v, exposed in expect.items():
        scan("d1", [("libz", v)])
        eq(bool(exposures()), exposed, v)
    reset()
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        release("libz", v)
    scan("d1", [("libz", "1.0.0")], 2)
    advisory("A1", "libz", [("1.0.0", "1.2.0")], day=4)
    row = {"deployment_id": "d1", "advisory_id": "A1", "package": "libz", "version": "1.0.0",
           "opened_day": 4, "fix_by": 34, "exploited": False, "overdue": False}
    eq(exposures(), [row], "opened by publication")
    scan("d1", [("libz", "1.1.0")], 6)
    eq(exposures(), [dict(row, version="1.1.0")], "stays open, version follows")
    scan("d1", [("libz", "1.2.0")], 8)
    eq(exposures(), [], "closed")
    scan("d1", [("libz", "1.0.0")], 10)
    eq(exposures(), [dict(row, opened_day=10, fix_by=40)], "reopened is new")


@case(6, 50, 52)
def fix_by_bands_and_overdue():
    reset(world([("d1", "t1", 3, ALL)]))
    release("p", "1.0.0")
    scan("d1", [("p", "1.0.0")])
    bands = {100: 7, 90: 7, 89: 30, 70: 30, 69: 90, 40: 90, 39: 180, 0: 180}
    for sev in bands:
        advisory(f"S{sev:03}", "p", severity=sev, day=1)
    got = {e["advisory_id"]: e["fix_by"] for e in exposures()}
    eq(got, {f"S{s:03}": 1 + d for s, d in bands.items()}, "bands")
    release("q", "1.0.0", 8)
    check(not any(e["overdue"] for e in exposures()), "day == fix_by not overdue")
    release("q", "1.0.1", 9)
    eq({e["advisory_id"] for e in exposures() if e["overdue"]}, {"S100", "S090"}, "overdue at 9")
    refused(rel({"package": "q", "version": "1.0.1", "day": 500}), 409, "already_released")
    eq(sum(e["overdue"] for e in exposures()), 2, "refusal does not raise day")
    ok(post("/deployments/d1/changes", "ops-tok", {"day": 9, "criticality": 5}), 200)
    scan("d1", [("p", "1.0.0")], 9)
    eq({e["advisory_id"]: (e["opened_day"], e["fix_by"]) for e in exposures()},
       {f"S{s:03}": (1, 1 + d) for s, d in bands.items()}, "fix_by stable")


@case(47, 16)
def changes():
    reset(world([("d1", "t1", 3, [0])]))
    release("p", "1.0.0")
    release("p", "2.0.0")
    advisory("A1", "p", severity=50)
    scan("d1", [("p", "1.0.0")])
    eq(plan(1, 5)["upgrades"], [], "day 1 outside windows")
    j = ok(post("/deployments/d1/changes", "ops-tok", {"day": 2, "criticality": 5}), 200)
    eq((j["deployment"]["criticality"], j["deployment"]["windows"]), (5, [0]))
    eq(ok(get("/summary"), 200)["risk"], 250, "new criticality in weight")
    j = ok(post("/deployments/d1/changes", "ops-tok", {"day": 2, "windows": [3, 2]}), 200)
    eq(sorted(j["deployment"]["windows"]), [2, 3])
    eq(ok(get("/deployments/d1"), 200), j)
    eq(exposures()[0]["fix_by"], 90)
    eq(len(plan(2, 5)["upgrades"]), 1, "new windows")
    eq(plan(7, 5)["upgrades"], [], "day 7 = weekday 0, no longer a window")
    eq(len(plan(10, 5)["upgrades"]), 1, "day 10 mod 7 = 3")
    for bad in ({"day": 10}, {"criticality": 1}, {"day": 10, "criticality": 0},
                {"day": 10, "criticality": 6}, {"day": 10, "criticality": None},
                {"day": 10, "windows": []}, {"day": 10, "windows": [7]},
                {"day": 10, "windows": [1, 1]}, {"day": 10, "criticality": 1, "team_id": "t2"}):
        refused(post("/deployments/d1/changes", "ops-tok", bad), 422, what=str(bad))


@case(7, 13, 14, 15)
def days():
    reset()
    for bad in (-1, 1.0, 1.5, "1", None, True):
        refused(rel({"package": "p", "version": "1.0.0", "day": bad}), 422, what=repr(bad))
    refused(rel({"package": "p", "version": "1.0.0"}), 422, what="no day")
    release("p", "1.0.0", 10)
    refused(rel({"package": "p", "version": "1.0.1", "day": 9}), 409, "stale_time")
    refused(post("/plans", "ops-tok", {"day": 9, "slots": 1}), 409, "stale_time")
    if os.environ.get("STAGE") != "4":    # stage 4 takes scans up to 14 days late (row 169)
        refused(post("/deployments/d1/scans", "scan-tok", {"day": 9, "packages": []}), 409,
                "stale_time")
    refused(post("/deployments/d1/changes", "ops-tok", {"day": 9, "criticality": 1}), 409, "stale_time")
    refused(post("/tokens", "ops-tok", {"day": 9, "role": "feed", "token": "n"}), 409, "stale_time")
    refused(post("/advisories", "feed-tok", adv_body(day=9)), 409, "stale_time")
    refused(get("/advisories/A1"), 404, what="stale changed nothing")
    release("p", "1.0.1", 10)
    refused(post("/deployments/d1/scans", "scan-tok",
                 {"day": 99, "packages": [{"package": "p", "version": "9.9.9"}]}), 409, "unknown_release")
    release("p", "1.0.2", 10)
    big = 10 ** 15
    release("p", "1.0.3", big)
    eq(ok(get("/summary"), 200)["day"], big, "large day exact")


@case(22, 21)
def malformed_bodies():
    fixture()
    paths = [("/releases", "feed-tok"), ("/advisories", "feed-tok"),
             ("/advisories/A1/exploited", "feed-tok"), ("/deployments/d1/scans", "scan-tok"),
             ("/deployments/d1/changes", "ops-tok"), ("/tokens", "ops-tok"), ("/plans", "ops-tok")]
    wrong = []
    for path, token in paths:
        for data in (b"", b"{", b"[]", b"1", b'"x"', b"null", b"\xff\xfe", b'{"day":NaN}',
                     b"[" * 5000 + b"]" * 5000, b'{"day":' + b"9" * 6000 + b"}"):
            s, j, _ = req("POST", path, token, key=newkey(), data=data)
            if s != 422 or (j or {}).get("error", {}).get("code") != "validation_failed":
                wrong.append(f"{path} {data[:20]!r} -> {s}")
    check(not wrong, "; ".join(wrong[:8]))
    ok(get("/health"), 200)


@case(24)
def error_order():
    fixture()
    release("p", "1.0.0", 5)
    refused(req("POST", "/deployments/zz/scans", "nope", data=b"{"), 401, what="token first")
    refused(req("POST", "/deployments/zz/scans", "feed-tok", data=b"{"), 403, what="permission")
    refused(req("POST", "/deployments/zz/scans", "scan-tok", data=b"{"), 404, what="path id")
    refused(req("POST", "/deployments/d1/scans", "scan-tok", data=b"{"), 422, what="body")
    refused(rel({"package": "p", "version": "bad", "day": 0}), 422, what="body before stale")
    refused(rel({"package": "p", "version": "1.0.0", "day": 0}), 409, "stale_time", "stale before state")
    refused(post("/plans", "ops-tok", {"day": 0, "slots": 1}), 409, "stale_time")
    refused(post("/tokens", "ops-tok", {"day": 0, "team_id": "zz", "token": "n"}), 409, "stale_time",
            "stale before unknown team")
    refused(post("/tokens", "ops-tok", {"day": 5, "team_id": "zz", "token": "ops-tok"}), 404,
            what="unknown team before token_taken")
    key = newkey()
    ok(rel({"package": "p", "version": "1.0.1", "day": 5}, key=key), 201)
    ok(rel({"package": "p", "version": "1.0.2", "day": 6}), 201)
    refused(rel({"package": "p", "version": "1.0.9", "day": 0}, key=key), 409,
            "idempotency_key_reuse", "key before stale")
    refused(rel({"package": "p", "version": "bad", "day": 0}, key=key), 422, what="body before key")
    refused(rel({"package": "p", "version": "1.0.0", "day": 6}, key="k" * 201), 422, what="bad key")


@case(31, 32, 33, 34, 35)
def tokens():
    fixture()
    j = ok(post("/tokens", "ops-tok", {"team_id": "t1", "token": "t1-new", "day": 12}), 200)
    eq(j, {"token": {"team_id": "t1", "day": 12}})
    refused(get("/exposures", "t1-tok"), 401, what="old token")
    eq({e["deployment_id"] for e in exposures("t1-new")}, {"d1"})
    for taken in ("t1-tok", "t1-new", "t2-tok", "feed-tok", "scan-tok", "ops-tok"):
        refused(post("/tokens", "ops-tok", {"team_id": "t2", "token": taken, "day": 12}), 409,
                "token_taken", taken)
    j = ok(post("/tokens", "ops-tok", {"role": "feed", "token": "feed-new", "day": 12}), 200)
    check("feed-new" not in json.dumps(j), "token repeated in response")
    refused(rel({"package": "p", "version": "1.0.0", "day": 12}), 401, what="old feed")
    ok(rel({"package": "p", "version": "1.0.0", "day": 12}, token="feed-new"), 201)
    ok(post("/tokens", "ops-tok", {"role": "scanner", "token": "scan-new", "day": 12}), 200)
    ok(post("/deployments/d1/scans", "scan-new", {"day": 12, "packages": []}), 200)
    refused(post("/tokens", "ops-tok", {"role": "feed", "token": "feed-tok", "day": 12}), 409,
            "token_taken", "held before")
    for bad in ({"day": 12, "token": "q"}, {"day": 12, "token": "q", "role": "feed", "team_id": "t1"},
                {"day": 12, "token": "q", "role": "ops"}, {"day": 12, "token": "q", "role": "team"},
                {"day": 12, "token": "", "role": "feed"}, {"day": 12, "token": 1, "role": "feed"},
                {"day": 12, "role": "feed"}, {"day": 12, "token": "q", "feed": True},
                {"day": 12, "token": "q", "team_id": None},
                {"day": 12, "token": "q", "role": "feed", "x": 1}):
        refused(post("/tokens", "ops-tok", bad), 422, what=str(bad))
    refused(post("/tokens", "ops-tok", {"day": 12, "team_id": "zz", "token": "q"}), 404)


@case(19, 53, 55, 57)
def exposure_paging():
    ids = ["d2", "d10", "D1", "a", "_x", "d1"]
    reset(world([(d, "t1", 3, ALL) for d in ids]))
    release("p", "1.0.0")
    aids = ["a1", "A2", "A10"]
    for a in aids:
        advisory(a, "p")
    for d in ids:
        scan(d, [("p", "1.0.0")])
    want = [(d, a) for d in sorted(ids) for a in sorted(aids)]
    keys = lambda rows: [(e["deployment_id"], e["advisory_id"]) for e in rows]
    j = ok(get("/exposures"), 200)
    eq((keys(j["exposures"]), j["has_more"]), (want, False), "order")
    for limit, more in ((1, True), (17, True), (18, False), (500, False)):
        j = ok(get("/exposures", limit=limit), 200)
        eq((keys(j["exposures"]), j["has_more"]), (want[:limit], more), f"limit {limit}")
    seen, after = [], None
    while True:
        params = {"limit": 4} | ({"after": after} if after else {})
        j = ok(get("/exposures", **params), 200)
        seen += keys(j["exposures"])
        if not j["has_more"]:
            break
        after = "/".join(seen[-1])
    eq(seen, want, "paged walk")
    eq(keys(exposures(after="c/zzz")), [x for x in want if x > ("c", "zzz")], "after absent pair")
    eq(keys(exposures(deployment_id="d1", after="d1/A10")), [("d1", "A2"), ("d1", "a1")])
    wrong = []
    for params in ({"limit": 0}, {"limit": 501}, {"limit": -1}, {"limit": "x"}, {"limit": "1.5"},
                   {"limit": ""}, {"after": "d1"}, {"after": ""}, {"after": "a/b/c"},
                   {"after": "/b"}, {"after": "a/"}, {"after": "a b/c"}):
        s, _ = get("/exposures", **params)
        if s != 422:
            wrong.append(f"{params}->{s}")
    check(not wrong, "; ".join(wrong))


@case(55)
def default_limit():
    reset(world([("d1", "t1", 3, ALL)]))
    release("p", "1.0.0")
    for i in range(101):
        advisory(f"A{i:03}", "p")
    scan("d1", [("p", "1.0.0")])
    j = ok(get("/exposures"), 200)
    eq((len(j["exposures"]), j["has_more"]), (100, True))


@case(58, 59, 60, 1, 4)
def plans():
    fixture()
    release("zlib", "1.0.0")
    release("zlib", "3.0.0")
    advisory("A2", "libz", [(None, "2.0.0")])
    advisory("A3", "zlib", [(None, "2.0.0")])
    scan("d1", [("libz", "1.0.0"), ("zlib", "1.0.0")])
    before = (get("/deployments/d1"), all_exposures())
    for bad in ({"day": 0}, {"day": 0, "slots": -1}, {"day": 0, "slots": 1001},
                {"day": 0, "slots": 1.0}, {"day": 0, "slots": "1"}, {"day": 0, "slots": 1, "x": 1}):
        refused(post("/plans", "ops-tok", bad), 422, what=str(bad))
    j = ok(post("/plans", "ops-tok", {"day": 0, "slots": 2}), 201)
    eq((j["plan"]["day"], j["plan"]["slots"], len(j["plan"]["upgrades"])), (0, 2, 2))
    for u in j["plan"]["upgrades"]:
        eq(sorted(u), ["deployment_id", "package", "version"])
    eq((get("/deployments/d1"), all_exposures()), before, "plan changes nothing")
    refused(post("/plans", "ops-tok", {"day": 0, "slots": 2}), 409, "already_planned")
    eq(plan(1, 0)["upgrades"], [], "0 slots")
    refused(post("/plans", "ops-tok", {"day": 0, "slots": 2}), 409, "stale_time")
    eq(len(plan(2, 1000)["upgrades"]), 3, "all closable")


@case(3, 4, 5)
def plan_rules_random():
    import random
    for seed in range(12):
        rng = random.Random(seed)
        deps = [(f"d{i}", "t1", rng.randint(1, 5), sorted(rng.sample(range(7), rng.randint(1, 7))))
                for i in range(6)]
        reset(world(deps))
        releases, advisories = {}, {}
        versions = ["1.0.0", "1.1.0", "1.2.0", "2.0.0", "2.1.0"]
        for p in ("a", "b", "c", "e"):
            releases[p] = set(rng.sample(versions, rng.randint(1, 5)))
            for v in releases[p]:
                release(p, v)
        for i in range(10):
            ranges = []
            for _ in range(rng.randint(1, 3)):
                lo, hi = sorted(rng.sample(versions + ["3.0.0"], 2))
                ranges.append((None if rng.random() < .3 else lo, None if rng.random() < .15 else hi))
            a = advisory(f"A{i}", rng.choice("abce"), ranges, rng.randint(0, 100))
            advisories[a["advisory_id"]] = a
        for d, *_ in deps:
            scan(d, [(p, rng.choice(sorted(releases[p]))) for p in "abce" if rng.random() < .8])
        records = {d: ok(get(f"/deployments/{d}"), 200)["deployment"] for d, *_ in deps}
        for day, slots in zip(range(7), [1, 2, 3, 1000, 5, 0, 4]):
            rows = all_exposures()
            check_plan(plan(day, slots)["upgrades"], slots, day, records, advisories, releases, rows)


@case(62, 63)
def summary():
    reset(world([("d1", "t1", 3, ALL), ("d2", "t1", 2, ALL)]))
    eq(ok(get("/summary"), 200),
       {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
    release("p", "1.0.0")
    advisory("A1", "p", severity=95)     # fix_by 7
    advisory("A2", "p", severity=40)     # fix_by 90
    scan("d1", [("p", "1.0.0")])
    scan("d2", [("p", "1.0.0")])
    eq(ok(get("/summary"), 200)["risk"], 3 * 135 + 2 * 135)
    ok(post("/advisories/A1/exploited", "feed-tok", {"day": 7}), 200)
    eq(ok(get("/summary"), 200), {"day": 7, "open_exposures": 4, "overdue": 0, "exploited_open": 2,
                                 "risk": 5 * 950 + 5 * 40})
    release("p", "1.0.1", 8)
    eq(ok(get("/summary"), 200), {"day": 8, "open_exposures": 4, "overdue": 2, "exploited_open": 2,
                                 "risk": 5 * 950 * 5 + 5 * 40})


@case(64)
def idempotency_key_validation():
    fixture()
    posts = [("/releases", "feed-tok", {"package": "q", "version": "1.0.0", "day": 0}),
             ("/advisories", "feed-tok", adv_body(advisory_id="K1")),
             ("/advisories/A1/exploited", "feed-tok", {"day": 0}),
             ("/deployments/d1/scans", "scan-tok", {"day": 0, "packages": []}),
             ("/deployments/d1/changes", "ops-tok", {"day": 0, "criticality": 1}),
             ("/tokens", "ops-tok", {"day": 0, "role": "feed", "token": "zz"}),
             ("/plans", "ops-tok", {"day": 0, "slots": 0})]
    for path, token, body in posts:
        refused(req("POST", path, token, body), 422, what=f"no key {path}")
        refused(req("POST", path, token, body, ""), 422, what=f"empty key {path}")
        refused(req("POST", path, token, body, "k" * 201), 422, what=f"long key {path}")
    ok(rel({"package": "q", "version": "1.0.0", "day": 0}, key="k" * 200), 201, "200 chars")


@case(65, 66, 67, 68, 12)
def idempotent_replay():
    fixture()

    def twice(path, token, body, status):
        key = newkey()
        a = req("POST", path, token, body, key)
        b = req("POST", path, token, body, key)
        eq(a[0], status, f"{path} first")
        eq((b[0], b[1]), (a[0], a[1]), f"{path} replay")
        return key, a

    k_rel, first = twice("/releases", "feed-tok", {"package": "q", "version": "1.0.0", "day": 0}, 201)
    twice("/advisories", "feed-tok", adv_body(advisory_id="K1"), 201)
    twice("/advisories/A1/exploited", "feed-tok", {"day": 0}, 200)
    twice("/deployments/d1/changes", "ops-tok", {"day": 0, "criticality": 1}, 200)
    twice("/plans", "ops-tok", {"day": 0, "slots": 3}, 201)
    k_scan, scanned = twice("/deployments/d1/scans", "scan-tok",
                            {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, 200)
    scan("d1", [("libz", "2.0.0")])
    b = post("/deployments/d1/scans", "scan-tok",
             {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}, k_scan)
    eq(b, (scanned[0], scanned[1]), "old scan replay returns first answer")
    eq(ok(get("/deployments/d1"), 200)["deployment"]["packages"][0]["version"], "2.0.0", "no reapply")
    # key order in the body does not matter
    s = req("POST", "/releases", "feed-tok", key=k_rel,
            data=b'{ "day":0 , "version":"1.0.0", "package":"q" }')
    eq((s[0], s[1]), (201, first[1]), "reordered body")
    refused(rel({"package": "q", "version": "1.0.1", "day": 0}, key=k_rel), 409, "idempotency_key_reuse")
    refused(post("/advisories", "feed-tok", {"package": "q", "version": "1.0.0", "day": 0}, k_rel),
            422, what="body invalid for other path (body decided first)")
    twice("/advisories", "feed-tok", adv_body(advisory_id="K2"), 201)
    k = newkey()
    ok(post("/advisories/K1/exploited", "feed-tok", {"day": 0}, k), 200)
    refused(post("/advisories/K2/exploited", "feed-tok", {"day": 0}, k), 409,
            "idempotency_key_reuse", "same body other path")
    # refusals are remembered
    k = newkey()
    body = {"day": 0, "packages": [{"package": "later", "version": "1.0.0"}]}
    a = post("/deployments/d1/scans", "scan-tok", body, k)
    refused(a, 409, "unknown_release")
    release("later", "1.0.0")
    eq(post("/deployments/d1/scans", "scan-tok", body, k), a, "refusal replayed")
    # success replayed after the day moved on
    release("later", "1.0.1", 30)
    eq(tuple(rel({"package": "q", "version": "1.0.0", "day": 0}, key=k_rel)), (201, first[1]),
       "replay before stale_time")
    # stale refusal is remembered too
    k = newkey()
    a = rel({"package": "q", "version": "5.0.0", "day": 1}, key=k)
    refused(a, 409, "stale_time")
    eq(rel({"package": "q", "version": "5.0.0", "day": 1}, key=k), a)
    # keys are per caller
    k = newkey()
    ok(post("/releases", "feed-tok", {"package": "q", "version": "6.0.0", "day": 30}, k), 201)
    ok(post("/plans", "ops-tok", {"day": 30, "slots": 1}, k), 201, "same key, other caller")
    ok(post("/deployments/d1/scans", "scan-tok", {"day": 30, "packages": []}, k), 200)
    # and survive a new token
    ok(post("/tokens", "ops-tok", {"day": 30, "role": "feed", "token": "feed2"}), 200)
    j = ok(post("/releases", "feed2", {"package": "q", "version": "6.0.0", "day": 30}, k), 201,
           "replay with new token")
    eq(j["release"]["version"], "6.0.0")
    refused(post("/releases", "feed2", {"package": "q", "version": "7.0.0", "day": 30}, k), 409,
            "idempotency_key_reuse")
    # a repeat of the token change itself
    k = newkey()
    body = {"day": 30, "team_id": "t1", "token": "t1-z"}
    a = post("/tokens", "ops-tok", body, k)
    ok(a, 200)
    eq(post("/tokens", "ops-tok", body, k), a, "token replay is not token_taken")
