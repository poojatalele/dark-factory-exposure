"""Latency at the §2 maximum volume. Limit 1 s (reset/import 10 s); fails above 70%."""
import json
import os
import random
import statistics
import sys
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

from lib import newkey, raw

TIMES = defaultdict(list)
STATUS_BAD = []


S2 = os.environ.get("STAGE") in ("2", "3", "4")
S3 = os.environ.get("STAGE") in ("3", "4")
S4 = os.environ.get("STAGE") == "4"
ECOS = ["plain", "wren", "heron", "crane"]


def eco(package):
    """Stage 2: the ecosystem of a package, spread over all four (nothing added for stage 1)."""
    return {"ecosystem": ECOS[int(package[1:]) % 4]} if S2 and package[1:].isdigit() else {}


def call(kind, method, path, token=None, body=None, data=None, expect=(200, 201, 204), key=None):
    headers = {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if method == "POST" and not path.startswith("/_test"):
        headers["Idempotency-Key"] = key or newkey()
    if body is not None:
        data = json.dumps(body).encode()
    try:
        status, parsed, rawbody, seconds = raw(method, path, data, headers, 30)
    except TimeoutError:        # no answer in 30 s: record it and carry on
        status, parsed, rawbody, seconds = 0, None, b"timed out", 30.0
    TIMES[kind].append(seconds)
    if status not in expect:
        STATUS_BAD.append((kind, status, rawbody[:200]))
    return parsed, rawbody


def main():
    rng = random.Random(1)
    teams = [{"team_id": f"t{i:02}", "token": f"tok{i:02}"} for i in range(20)]
    deps = [{"deployment_id": f"d{i:03}", "team_id": f"t{i % 20:02}", "criticality": 1 + i % 5,
             "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(300)]
    body = {"teams": teams, "deployments": deps, "feed_token": "f", "scanner_token": "s",
            "ops_token": "o"}
    call("reset", "POST", "/_test/reset", body=body)
    pkgs = [f"p{i:03}" for i in range(100)]
    # SKEW=n: n packages hold nearly all 3,000 releases and all advisories, everyone runs them
    hot = int(os.environ.get("SKEW", "0"))
    per = (3000 - (100 - hot)) // hot if hot else 30
    releases = [(p, v) for i, p in enumerate(pkgs) for v in range(per if not hot or i < hot else 1)]
    def requires(p, v):
        """Stage 3: up to 10 requirements on lower packages of the same ecosystem, each just
        short of the required package's next versions, so upgrades drag others along."""
        i = int(p[1:])
        return [{"package": f"p{j:03}", "range": {"introduced": None if (i + j) % 3 else "1.0.0",
                                                  "fixed": f"1.0.{v + 3 + (i + j) % 4}"}}
                for j in range(i - 4, -1, -4)][:10]

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda pv: call("release", "POST", "/releases", "f",
                                      {"package": pv[0], "version": f"1.0.{pv[1]}", "day": 0, **eco(pv[0]),
                                       **({"requires": requires(*pv)} if S3 else {})}),
                      releases))

        def adv(i):
            ranges = [{"introduced": None, "fixed": f"1.0.{10 + i % 19}"}] + \
                     [{"introduced": f"1.0.{j}", "fixed": f"1.0.{j + 1}"} for j in range(9)]
            call("advisory", "POST", "/advisories", "f",
                 {"advisory_id": f"A{i:04}", "package": pkgs[i % (hot or 100)], "ranges": ranges,
                  "severity": i % 101, "likelihood": i % 1001, "day": 0, **eco(pkgs[i % (hot or 100)])})

        list(pool.map(adv, range(600)))

        def scan_body(day):
            chosen = pkgs[:hot] + rng.sample(pkgs[hot:], 30 - hot)
            return {"day": day, "packages": [
                {"package": p, "version": f"1.0.{rng.randrange(8 if not hot or p in pkgs[:hot] else 1)}",
                 **eco(p)}
                for p in (chosen if hot else rng.sample(pkgs, 30))]}

        list(pool.map(lambda d: call("scan", "POST", f"/deployments/{d['deployment_id']}/scans",
                                     "s", scan_body(0)), deps))
        list(pool.map(lambda i: call("exploited", "POST", f"/advisories/A{i:04}/exploited", "f",
                                     {"day": 0}), range(0, 200)))

    if S2:      # yanks and freezes at volume
        with ThreadPoolExecutor(8) as pool:
            list(pool.map(lambda pv: call("yank", "POST", "/yanks", "f",
                                          {"package": pv, "version": "1.0.9", "day": 0, **eco(pv)}),
                          pkgs[:hot or 100]))
            list(pool.map(lambda i: call("freeze", "POST", "/freezes", "o",
                                         {"deployment_id": f"d{i % 300:03}", "from": i % 180,
                                          "until": i % 180 + 3, "day": 0}), range(1000)))

    def reads():
        if S2:
            call("dashboard", "GET", "/dashboard")
            for name in ECOS:
                call("exposures ecosystem", "GET", f"/exposures?limit=500&ecosystem={name}", "o")
        call("health", "GET", "/health")
        call("get deployment", "GET", f"/deployments/d{rng.randrange(300):03}", "o")
        call("get advisory", "GET", "/advisories/A0001", "o")
        call("exposures 100", "GET", "/exposures", "o")
        call("exposures 500", "GET", "/exposures?limit=500", "o")
        call("exposures deep", "GET", "/exposures?limit=500&after=d250/A0000", "o")
        call("exposures team", "GET", "/exposures?limit=500", "tok19")
        call("exposures dep", "GET", "/exposures?deployment_id=d299", "o")
        call("summary", "GET", "/summary", "o")

    for _ in range(15):
        reads()
    summary, _ = call("summary", "GET", "/summary", "o")
    print("open exposures at peak:", summary.get("open_exposures"))

    # a full quarter of 180 days: plans, rescans, changes, tokens (fills the stored responses)
    for day in range(1, 181):
        if S3:      # history to read back
            list(map(lambda d: call("scan", "POST", f"/deployments/d{d:03}/scans", "s",
                                    scan_body(day)), rng.sample(range(300), 10)))
        if S4:      # late scans, revisions and acceptances
            if day > 14:
                for d in rng.sample(range(300), 3):
                    call("late scan", "POST", f"/deployments/d{d:03}/scans", "s",
                         scan_body(day - rng.randint(1, 14)))
            if day % 3 == 0:
                aid = f"A{(day * 7) % 600:04}"
                call("amend", "POST", f"/advisories/{aid}/amendments", "f",
                     {"day": day, "severity": rng.randrange(101)}, expect=(200, 409))     # withdrawn one
            if day % 15 == 0:
                call("withdraw", "POST", f"/advisories/A{599 - day // 15:04}/withdrawal", "f",
                     {"day": day})
            _, raw_rows = call("exposures 100", "GET",
                               f"/exposures?limit=5&after=d{rng.randrange(300):03}/A0000", "o")
            for row in json.loads(raw_rows)["exposures"][:2]:
                call("accept", "POST", "/acceptances", "o", {
                    "deployment_id": row["deployment_id"], "advisory_id": row["advisory_id"],
                    "until": day + 30, "day": day})
        plan, _ = call("plan 1000" if day % 2 else "plan 36", "POST", "/plans", "o",
                       {"day": day, "slots": 1000 if day % 2 else 36})
        if day % 3 == 0:
            d = rng.randrange(300)
            call("scan", "POST", f"/deployments/d{d:03}/scans", "s", scan_body(day))
            call("change", "POST", f"/deployments/d{d:03}/changes", "o",
                 {"day": day, "criticality": 5})
        if day % 20 == 0:
            call("token", "POST", "/tokens", "o",
                 {"day": day, "role": "scanner", "token": "s"} if False else
                 {"day": day, "team_id": "t00", "token": f"new{day}"})
            reads()
    call("plan 0", "POST", "/plans", "o", {"day": 181, "slots": 0})
    if S3:
        for day in (0, 1, 30, 90, 150, 179, 181) * 3:
            call("as_of exposures", "GET", f"/exposures?limit=500&as_of={day}", "o")
            call("as_of deep", "GET", f"/exposures?limit=500&after=d250/A0000&as_of={day}", "o")
            call("as_of team", "GET", f"/exposures?limit=500&as_of={day}", "tok19")
            call("as_of summary", "GET", f"/summary?as_of={day}", "o")
            call("as_of deployment", "GET", f"/deployments/d007?as_of={day}", "o")

    for _ in range(5):
        _, data = call("export", "GET", "/_test/export")
        call("import", "POST", "/_test/import", data=data)
    print("export bytes:", len(data))

    # 50 in flight, many different requests at once
    def mixed(i):
        kind = i % 10
        d = f"d{i % 300:03}"
        if kind == 0:
            call("c/exposures 500", "GET", "/exposures?limit=500", "o")
        elif kind == 1:
            call("c/summary", "GET", "/summary", "o")
        elif kind == 2:
            call("c/scan", "POST", f"/deployments/{d}/scans", "s", scan_body(200))
        elif kind == 3:
            call("c/plan", "POST", "/plans", "o", {"day": 200 + i // 1000, "slots": 1000},
                 expect=(201, 409))
        elif kind == 4:
            call("c/release", "POST", "/releases", "f",
                 {"package": "extra", "version": f"1.{i}.0", "day": 200}, expect=(201, 409))
        elif kind == 5:
            call("c/get deployment", "GET", f"/deployments/{d}", "o")
        elif kind == 6:
            call("c/health", "GET", "/health")
        elif kind == 7:
            call("c/change", "POST", f"/deployments/{d}/changes", "o",
                 {"day": 200, "criticality": 2})
        elif kind == 8:
            call("c/team exposures", "GET", "/exposures?limit=500", "tok19")
        else:
            call("c/advisory", "GET", "/advisories/A0002", "o")

    with ThreadPoolExecutor(50) as pool:
        list(pool.map(mixed, range(1000)))
    for i, kind in enumerate(("c50/plan-distinct-days",)):
        with ThreadPoolExecutor(50) as pool:
            list(pool.map(lambda n: call(kind, "POST", "/plans", "o",
                                         {"day": 300 + n, "slots": 36}, expect=(201, 409)),
                          range(50)))
    if S4:
        for as_of, known in ((0, 0), (1, 30), (30, 90), (90, 90), (90, 179), (150, 181),
                             (179, 181)) * 3:
            call("known exposures", "GET", f"/exposures?limit=500&as_of={as_of}&known={known}", "o")
            call("known summary", "GET", f"/summary?as_of={as_of}&known={known}", "o")
            call("known team", "GET", f"/exposures?limit=500&as_of={as_of}&known={known}", "tok19")
        with ThreadPoolExecutor(50) as pool:
            list(pool.map(lambda n: call("c50/known mixed", "GET",
                                         f"/summary?as_of={n * 2}&known={n * 3}" if n % 2 else
                                         f"/exposures?limit=500&as_of={n * 3}&known={n * 3 + 7}",
                                         "o"), range(50)))
    if S3:
        with ThreadPoolExecutor(50) as pool:
            list(pool.map(lambda n: call("c50/as_of mixed", "GET",
                                         f"/summary?as_of={n * 3}" if n % 2 else
                                         f"/exposures?limit=500&as_of={n * 3}", "o"), range(50)))
    with ThreadPoolExecutor(50) as pool:
        list(pool.map(lambda n: call("c50/exposures 500", "GET", "/exposures?limit=500", "o"),
                      range(50)))
    for _ in range(3):
        _, data = call("export", "GET", "/_test/export")
    call("reset", "POST", "/_test/reset", body=body)
    call("import", "POST", "/_test/import", data=data)

    print("load:", os.getloadavg())
    print(f"{'kind':26}{'n':>6}{'med':>8}{'p95':>8}{'max':>8}")
    failed = []
    for kind, ts in sorted(TIMES.items()):
        ts.sort()
        p95 = ts[min(len(ts) - 1, int(len(ts) * 0.95))]
        limit = 10 if kind in ("reset", "import") else 1
        mark = ""
        if ts[-1] > 0.7 * limit:
            mark = "  FAIL"
            failed.append(kind)
        print(f"{kind:26}{len(ts):6}{statistics.median(ts):8.3f}{p95:8.3f}{ts[-1]:8.3f}{mark}")
    print("unexpected statuses:", len(STATUS_BAD), STATUS_BAD[:5])
    print("ROW 10:", "FAIL " + ", ".join(failed) if failed or STATUS_BAD else "PASS")
    return 1 if failed or STATUS_BAD else 0


if __name__ == "__main__":
    sys.exit(main())
