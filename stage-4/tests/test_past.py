"""Reading the past agrees with what was read live on each day."""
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
PACKAGES = ["api", "libz", "worker", "tool"]
SEED = {"teams": [{"team_id": "t", "token": "team"}],
        "deployments": [{"deployment_id": name, "team_id": "t", "criticality": 3,
                         "windows": [0, 1]} for name in ("d1", "d2")],
        "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"}


class PastTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.app = App(Storage(os.path.join(self.directory.name, "db")))
        self.keys = 0
        self.call("POST", "/_test/reset", None, SEED)

    def call(self, method, path, token=None, body=None):
        self.keys += 1
        headers = {"idempotency-key": str(self.keys)}
        if token:
            headers["authorization"] = "Bearer " + token
        data = b"" if body is None else json.dumps(body).encode()
        status, _, answer = self.app.handle(Request(method, path, headers, data))
        return status, json.loads(answer) if answer else None

    def read(self, suffix=""):
        return [self.call("GET", path + suffix, "ops")[1] for path in (
            "/exposures?limit=500", "/summary", "/deployments/d1", "/deployments/d2")]

    def test_every_past_day_reads_as_it_did_live(self):
        rng = random.Random(1)
        for package in PACKAGES:
            for version in VERSIONS:
                others = rng.sample([p for p in PACKAGES if p != package], rng.randint(0, 2))
                self.call("POST", "/releases", "feed", {
                    "package": package, "version": version, "day": 0, "requires": [
                        {"package": other, "range": {"introduced": "1.0.0", "fixed": None}}
                        for other in others]})
        live, advisories = {}, 0
        for day in range(60):
            for _ in range(rng.randint(0, 3)):
                action = rng.randrange(5)
                if action == 0:
                    advisories += 1
                    self.call("POST", "/advisories", "feed", {
                        "advisory_id": f"A{advisories}", "package": rng.choice(PACKAGES),
                        "severity": rng.randrange(101), "likelihood": 1, "day": day,
                        "ranges": [{"introduced": None, "fixed": rng.choice(VERSIONS)}]})
                elif action == 1 and advisories:
                    self.call("POST", f"/advisories/A{rng.randint(1, advisories)}/exploited",
                              "feed", {"day": day})
                elif action == 2:
                    self.call("POST", f"/deployments/d{rng.randint(1, 2)}/changes", "ops",
                              {"day": day, "criticality": rng.randint(1, 5)})
                else:
                    self.call("POST", f"/deployments/d{rng.randint(1, 2)}/scans", "scan", {
                        "day": day, "packages": [
                            {"package": p, "version": rng.choice(VERSIONS)}
                            for p in rng.sample(PACKAGES, rng.randint(0, 4))]})
            self.call("POST", "/plans", "ops", {"day": day, "slots": 0})
            live[day] = self.read()
        check = lambda: [self.assertEqual(self.read_as_of(day), seen)
                         for day, seen in live.items()]
        check()
        document = self.call("GET", "/_test/export")[1]
        self.call("POST", "/_test/reset", None, SEED)
        self.assertEqual(self.call("POST", "/_test/import", None, document)[0], 204)
        check()
        self.app = App(Storage(os.path.join(self.directory.name, "db")))
        check()

    def read_as_of(self, day):
        return [self.call("GET", path, "ops")[1] for path in (
            f"/exposures?limit=500&as_of={day}", f"/summary?as_of={day}",
            f"/deployments/d1?as_of={day}", f"/deployments/d2?as_of={day}")]


if __name__ == "__main__":
    unittest.main()
