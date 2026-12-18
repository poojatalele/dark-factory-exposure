"""Black-box helpers for the Exposure acceptance cases (stdlib only). BASE_URL selects the service."""
import copy
import http.client
import itertools
import json
import os
import re
import time
import uuid
import urllib.parse

BASE = os.environ.get("BASE_URL", "http://127.0.0.1:18080")
CASES = []          # (rows, name, function)
STRIP = False       # stage-1 cases on a later service: ignore the added "ecosystem": "plain"
STRIP_NEW = False   # earlier-stage cases on stage 3: ignore the added "requires": [] and "via"
STRIP_S4 = False    # earlier-stage cases on stage 4: ignore the added advisory and exposure fields
_keys = itertools.count()
RUN = uuid.uuid4().hex[:12]


def case(*rows):
    def add(fn):
        CASES.append((rows, fn.__name__, fn))
        return fn
    return add


class Fail(AssertionError):
    pass


def check(cond, message):
    if not cond:
        raise Fail(message)


def eq(got, want, what=""):
    check(got == want, f"{what}: got {repr(got)[:400]} want {repr(want)[:400]}")


def _hook(obj):
    if STRIP and obj.get("ecosystem") == "plain":
        del obj["ecosystem"]
    if STRIP_NEW:
        if obj.get("requires") == []:
            del obj["requires"]
        obj.pop("via", None)
    if STRIP_S4:
        for name in ("accepted_until", "amended_day", "withdrawn_day"):
            if obj.get(name, 0) is None:
                del obj[name]
    return obj


def raw(method, path, data=None, headers=None, timeout=15, base=None):
    """(status, parsed JSON or None, bytes, seconds)."""
    url = urllib.parse.urlsplit(base or BASE)
    conn = http.client.HTTPConnection(url.hostname, url.port, timeout=timeout)
    started = time.monotonic()
    try:
        conn.request(method, path, body=data, headers=headers or {})
        resp = conn.getresponse()
        body = resp.read()
        status = resp.status
    finally:
        conn.close()
    seconds = time.monotonic() - started
    try:
        parsed = json.loads(body, object_hook=_hook) if body else None
    except ValueError:
        parsed = None
    return status, parsed, body, seconds


def req(method, path, token=None, body=None, key=None, data=None, base=None, timeout=15):
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if key is not None:
        headers["Idempotency-Key"] = key
    if body is not None:
        data = json.dumps(body).encode()
    if data is not None:
        headers["Content-Type"] = "application/json"
    status, parsed, rawbody, _ = raw(method, path, data, headers, timeout, base)
    return status, parsed, rawbody


def newkey():
    return f"acc-{RUN}-{next(_keys)}"


def get(path, token="ops-tok", **params):
    if params:
        path += "?" + urllib.parse.urlencode(params)
    s, j, _ = req("GET", path, token)
    return s, j


def post(path, token, body, key=None):
    s, j, _ = req("POST", path, token, body, key if key is not None else newkey())
    return s, j


def refused(result, status, code=None, what=""):
    s, j = result[0], result[1]
    codes = {401: "unauthenticated", 403: "forbidden", 404: "not_found", 422: "validation_failed"}
    code = code or codes[status]
    check(s == status, f"{what}: status {s} want {status} {code}; body {str(j)[:200]}")
    check(isinstance(j, dict) and isinstance(j.get("error"), dict)
          and j["error"].get("code") == code and isinstance(j["error"].get("message"), str),
          f"{what}: error envelope/code {str(j)[:200]} want {code}")


def ok(result, status, what=""):
    check(result[0] == status, f"{what}: status {result[0]} want {status}; {str(result[1])[:300]}")
    return result[1]


# --- fixtures ----------------------------------------------------------------------------
ALL = [0, 1, 2, 3, 4, 5, 6]


def world(deployments=None, teams=("t1", "t2")):
    deployments = deployments or [("d1", "t1", 3, ALL), ("d2", "t2", 2, ALL)]
    return {"teams": [{"team_id": t, "token": f"{t}-tok"} for t in teams],
            "deployments": [{"deployment_id": d, "team_id": t, "criticality": c, "windows": w}
                            for d, t, c, w in deployments],
            "feed_token": "feed-tok", "scanner_token": "scan-tok", "ops_token": "ops-tok"}


def reset(body=None):
    s, j, _ = req("POST", "/_test/reset", body=body if body is not None else world())
    check(s == 204, f"reset answered {s} {j}")


def release(package, version, day=0):
    return ok(post("/releases", "feed-tok", {"package": package, "version": version, "day": day}),
              201, f"release {package} {version}")


def advisory(aid, package, ranges=((None, "2.0.0"),), severity=75, likelihood=100, day=0):
    body = {"advisory_id": aid, "package": package, "severity": severity, "likelihood": likelihood,
            "ranges": [{"introduced": a, "fixed": b} for a, b in ranges], "day": day}
    return ok(post("/advisories", "feed-tok", body), 201, f"advisory {aid}")["advisory"]


def scan(dep, packages, day=0):
    body = {"day": day, "packages": [{"package": p, "version": v} for p, v in packages]}
    return ok(post(f"/deployments/{dep}/scans", "scan-tok", body), 200, f"scan {dep}")["deployment"]


def plan(day, slots, token="ops-tok"):
    return ok(post("/plans", token, {"day": day, "slots": slots}), 201, f"plan {day}")["plan"]


def exposures(token="ops-tok", **params):
    s, j = get("/exposures", token, **params)
    check(s == 200, f"exposures {s} {j}")
    return j["exposures"]


def all_exposures(token="ops-tok", base_params=None):
    rows, after = [], None
    while True:
        params = dict(base_params or {}, limit=500)
        if after:
            params["after"] = after
        s, j = get("/exposures", token, **params)
        check(s == 200, f"exposures {s} {j}")
        rows += j["exposures"]
        if not j["has_more"]:
            return rows
        after = f"{rows[-1]['deployment_id']}/{rows[-1]['advisory_id']}"


def vt(v):
    return tuple(map(int, v.split(".")))


def inside(v, ranges):
    return any((r["introduced"] is None or vt(v) >= vt(r["introduced"]))
               and (r["fixed"] is None or vt(v) < vt(r["fixed"])) for r in ranges)


def check_plan(upgrades, slots, day, deployments, advisories, releases, open_rows):
    """Rules 3, 4, 5 of spec §1. deployments: id -> record; advisories: id -> record;
    releases: package -> set; open_rows: exposures open when the plan was asked for."""
    check(len(upgrades) <= slots, f"{len(upgrades)} upgrades for {slots} slots")
    done = set()
    for u in upgrades:
        d, p, v = u["deployment_id"], u["package"], u["version"]
        dep = deployments[d]
        running = {x["package"]: x["version"] for x in dep["packages"]}
        check(day % 7 in dep["windows"], f"{d} planned outside its windows on day {day}")
        check(p in running, f"{d} does not run {p}")
        check(v in releases.get(p, ()), f"{p} {v} not released")
        check(vt(v) > vt(running[p]), f"{d} {p} {v} not newer than {running[p]}")
        check((d, p) not in done, f"{d} {p} upgraded twice")
        done.add((d, p))
    if len(upgrades) < slots:
        for e in open_rows:
            d, p = e["deployment_id"], e["package"]
            if (d, p) in done or day % 7 not in deployments[d]["windows"]:
                continue
            ranges = advisories[e["advisory_id"]]["ranges"]
            closers = [v for v in releases.get(p, ()) if vt(v) > vt(e["version"])
                       and not inside(v, ranges)]
            check(not closers, f"{len(upgrades)}/{slots} slots used but {d} {p} -> "
                               f"{closers[:2]} would close {e['advisory_id']}")
