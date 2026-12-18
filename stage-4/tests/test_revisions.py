"""Exposures over time agree with replaying the accepted requests from scratch."""
import json
import os
import random
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from exposure.app import App, Request
from exposure.storage import Storage

VERSIONS = ["1.0.0", "1.1.0", "1.2.0", "2.0.0"]
PACKAGES = ["api", "libz", "worker"]
NAMES = ("d1", "d2")
SEED = {"teams": [{"team_id": "t", "token": "team"}],
        "deployments": [{"deployment_id": name, "team_id": "t", "criticality": 3,
                         "windows": [0, 1]} for name in NAMES],
        "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"}
TOKENS = {"scan": "scan"}


def fix_days(severity):
    return 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180


def replay(log, as_of, known):
    """What day `as_of` looked like, from the requests made up to day `known`."""
    running, advisories, opened, accepted = {}, {}, {}, []
    for day, _, recorded, kind, body in sorted(log, key=lambda entry: entry[:2]):
        if day > as_of or recorded > known:
            continue
        if kind == "scan":
            running[body["id"]] = body["packages"]
        elif kind == "publish":
            advisories[body["advisory_id"]] = {**body, "since": None, "withdrawn": False}
        elif kind == "amend":
            advisories[body["id"]].update(body["values"])
        elif kind == "withdraw":
            advisories[body["id"]]["withdrawn"] = True
        elif kind == "accept":
            accepted.append(body)
        for name in NAMES:
            for key, advisory in advisories.items():
                version = running.get(name, {}).get(advisory["package"])
                holds = not advisory["withdrawn"] and version is not None and any(
                    (r["introduced"] is None or version >= r["introduced"])
                    and (r["fixed"] is None or version < r["fixed"])
                    for r in advisory["ranges"])
                if not holds:
                    opened.pop((name, key), None)
                elif (name, key) not in opened:
                    opened[name, key] = day
    flags = {body["id"]: body["since"] for _, _, recorded, kind, body in log
             if kind == "flag" and recorded <= known}
    found = []
    for (name, key), since in sorted(opened.items()):
        until = max((a["until"] for a in accepted
                     if (a["deployment_id"], a["advisory_id"]) == (name, key)
                     and a["from"] <= as_of <= a["until"]), default=None)
        fix_by = since + fix_days(advisories[key]["severity"])
        found.append((name, key, running[name][advisories[key]["package"]], since, fix_by,
                      key in flags and flags[key] <= as_of,
                      until is None and as_of > fix_by, until,
                      advisories[key]["severity"]))
    return found


class RevisionTest(unittest.TestCase):
    def call(self, method, path, token=None, body=None):
        self.keys += 1
        headers = {"idempotency-key": str(self.keys), "authorization": f"Bearer {token}"}
        data = b"" if body is None else json.dumps(body).encode()
        status, _, answer = self.app.handle(Request(method, path, headers, data))
        return status, json.loads(answer) if answer else None

    def send(self, kind, path, body, entry, token=None):
        """Make a request and, if accepted, add it to the log."""
        status, answer = self.call("POST", path, token or TOKENS.get(kind, "feed"), body)
        self.assertLess(status, 500)
        if status < 300:
            day = body["day"]
            self.highest = max(self.highest, day)
            self.log.append((day, len(self.log), self.highest, kind, entry))
        return status

    def agree(self, as_of, known):
        query = "" if as_of is None else f"&as_of={as_of}"
        if known is not None:
            query += f"&known={known}"
        read = self.call("GET", "/exposures?limit=500" + query, "ops")[1]["exposures"]
        expected = replay(self.log, self.highest if as_of is None else as_of,
                          self.highest if known is None else known)
        self.assertEqual(
            [(e["deployment_id"], e["advisory_id"], e["version"], e["opened_day"], e["fix_by"],
              e["exploited"], e["overdue"], e["accepted_until"]) for e in read],
            [row[:8] for row in expected], (as_of, known))
        summary = self.call("GET", "/summary?" + query.lstrip("&"), "ops")[1]
        risk = sum(3 * row[8] * (10 if row[5] else 1) * (5 if row[6] else 1)
                   for row in expected if row[7] is None)
        self.assertEqual(
            (summary["open_exposures"], summary["overdue"], summary["risk"]),
            (len(expected), sum(row[6] for row in expected), risk), (as_of, known))

    def test_random_sequences(self):
        for seed in range(12):
            with self.subTest(seed=seed), tempfile.TemporaryDirectory() as directory:
                self.run_sequence(random.Random(seed), os.path.join(directory, "db"))

    def run_sequence(self, rng, path):
        self.app, self.keys, self.log, self.highest = App(Storage(path)), 0, [], 0
        self.call("POST", "/_test/reset", None, SEED)
        for package in PACKAGES:
            for version in VERSIONS:
                self.call("POST", "/releases", "feed",
                          {"package": package, "version": version, "day": 0})
        day, published = 0, 0
        ranges = lambda: [{"introduced": None, "fixed": rng.choice(VERSIONS)}]
        for _ in range(120):
            day += rng.choice([0, 0, 1, 1, 3, 9])
            action = rng.randrange(10)
            name = f"A{rng.randint(1, max(published, 1))}"
            if action == 0:
                body = {"advisory_id": f"A{published + 1}", "package": rng.choice(PACKAGES),
                        "severity": rng.randrange(101), "likelihood": 1, "day": day,
                        "ranges": ranges()}
                published += self.send("publish", "/advisories", body, body,
                                       "feed") == 201
            elif action == 1:
                values = rng.choice([{"severity": rng.randrange(101)}, {"ranges": ranges()}])
                self.send("amend", f"/advisories/{name}/amendments", {"day": day, **values},
                          {"id": name, "values": values})
            elif action == 2 and rng.random() < 0.3:
                self.send("withdraw", f"/advisories/{name}/withdrawal", {"day": day},
                          {"id": name})
            elif action == 3:
                since = rng.randint(max(day - 20, 0), day)
                self.send("flag", f"/advisories/{name}/exploited", {"day": day, "since": since},
                          {"id": name, "since": since})
            elif action == 4:
                body = {"deployment_id": rng.choice(NAMES), "advisory_id": name, "day": day,
                        "until": day + rng.randrange(20)}
                self.send("accept", "/acceptances", body, {**body, "from": day}, "ops")
            else:
                deployment = rng.choice(NAMES)
                when = max(day - rng.choice([0, 0, 0, 2, 8, 14]), 0)
                packages = {p: rng.choice(VERSIONS)
                            for p in rng.sample(PACKAGES, rng.randint(0, 3))}
                body = {"day": when, "packages": [{"package": p, "version": v}
                                                  for p, v in packages.items()]}
                self.send("scan", f"/deployments/{deployment}/scans", body,
                          {"id": deployment, "packages": packages})
            self.agree(None, None)
            as_of = rng.randint(0, self.highest)
            self.agree(as_of, None)
            self.agree(as_of, rng.randint(as_of, self.highest))
        moments = [(a, rng.randint(a, self.highest)) for a in range(0, self.highest + 1, 7)]
        self.assertGreater(sum(entry[3] == "scan" for entry in self.log), 30)
        document = self.call("GET", "/_test/export")[1]
        for restore in (lambda: self.call("POST", "/_test/import", None, document),
                        lambda: setattr(self, "app", App(Storage(path)))):
            restore()
            for as_of, known in moments:
                self.agree(as_of, known)
                self.agree(as_of, None)


if __name__ == "__main__":
    unittest.main()
