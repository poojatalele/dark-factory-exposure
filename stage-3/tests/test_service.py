"""The service over HTTP: ordering of checks, exposures, retries, restart, transfer."""
import hashlib
import hmac
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEED = {
    "teams": [{"team_id": "t1", "token": "team-one"}, {"team_id": "t2", "token": "team-two"}],
    "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                     "windows": [0, 1, 2, 3, 4, 5, 6]}],
    "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops",
}


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class ServiceTest(unittest.TestCase):
    def setUp(self):
        self.data = tempfile.TemporaryDirectory()
        self.port = free_port()
        self.start()
        self.assertEqual(self.call("POST", "/_test/reset", None, SEED)[0], 204)

    def tearDown(self):
        self.stop()
        self.data.cleanup()

    def start(self):
        env = dict(os.environ, PORT=str(self.port), DATA_DIR=self.data.name)
        self.process = subprocess.Popen([sys.executable, "-m", "exposure"], cwd=ROOT, env=env)
        for _ in range(200):
            try:
                if self.call("GET", "/health")[0] == 200:
                    return
            except OSError:
                time.sleep(0.05)
        self.fail("service did not start")

    def stop(self):
        self.process.send_signal(signal.SIGKILL)
        self.process.wait()

    def call(self, method, path, token=None, body=None, key=None):
        headers = {}
        if token:
            headers["Authorization"] = "Bearer " + token
        if key:
            headers["Idempotency-Key"] = key
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data,
                                         headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                status, text = response.status, response.read()
        except urllib.error.HTTPError as error:
            status, text = error.code, error.read()
        return status, json.loads(text) if text else None

    def expose(self):
        """Release two versions, publish an advisory and report d1 on the old one."""
        for number, version in enumerate(("1.0.0", "1.2.0")):
            self.call("POST", "/releases", "feed",
                      {"package": "libz", "version": version, "day": 0}, f"r{number}")
        self.call("POST", "/advisories", "feed",
                  {"advisory_id": "A1", "package": "libz", "severity": 75, "likelihood": 1,
                   "ranges": [{"introduced": None, "fixed": "1.2.0"}], "day": 3}, "a1")
        return self.call("POST", "/deployments/d1/scans", "scan",
                         {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]}, "s1")

    def test_exposure_summary_and_plan(self):
        self.assertEqual(self.expose()[0], 200)
        found = self.call("GET", "/exposures", "team-one")[1]["exposures"]
        self.assertEqual((found[0]["opened_day"], found[0]["fix_by"]), (4, 34))
        self.assertEqual(self.call("GET", "/exposures", "team-two")[1]["exposures"], [])
        self.assertEqual(self.call("GET", "/summary", "ops")[1]["risk"], 225)
        status, plan = self.call("POST", "/plans", "ops", {"day": 40, "slots": 5}, "p")
        self.assertEqual(status, 201)
        self.assertEqual(plan["plan"]["upgrades"],
                         [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz",
                           "version": "1.2.0"}])
        self.assertEqual(self.call("GET", "/summary", "ops")[1]["risk"], 1125)

    def test_burst_of_plans_still_closes_exposures(self):
        self.expose()
        with ThreadPoolExecutor(20) as pool:
            answers = list(pool.map(
                lambda n: self.call("POST", "/plans", "ops", {"day": 10 + n, "slots": 5}, f"b{n}"),
                range(20)))
        for status, body in answers:
            if status == 201:
                self.assertEqual(len(body["plan"]["upgrades"]), 1)
            else:
                self.assertEqual(body["error"]["code"], "stale_time")

    def test_order_of_checks(self):
        body = {"day": 0, "slots": 1}
        self.assertEqual(self.call("POST", "/plans", "nobody", {})[0], 401)
        self.assertEqual(self.call("POST", "/plans", "feed", {})[0], 403)
        self.assertEqual(self.call("GET", "/deployments/d1", "team-two")[0], 404)
        self.assertEqual(self.call("POST", "/deployments/zz/changes", "ops", {})[0], 404)
        self.assertEqual(self.call("POST", "/plans", "ops", body)[0], 422)
        self.assertEqual(self.call("POST", "/plans", "ops", {**body, "x": 1}, "k")[0], 422)

    def test_retries_survive_new_token_and_kill(self):
        self.expose()
        first = self.call("POST", "/plans", "ops", {"day": 7, "slots": 1}, "p")
        refused = self.call("POST", "/plans", "ops", {"day": 2, "slots": 1}, "old")
        self.assertEqual(refused[1]["error"]["code"], "stale_time")
        self.call("POST", "/tokens", "ops", {"role": "feed", "token": "f2", "day": 8}, "t")
        self.stop()
        self.start()
        self.assertEqual(self.call("POST", "/plans", "ops", {"day": 7, "slots": 1}, "p"), first)
        self.assertEqual(self.call("POST", "/plans", "ops", {"day": 2, "slots": 1}, "old"),
                         refused)
        self.assertEqual(self.call("POST", "/plans", "ops", {"day": 9, "slots": 1}, "p")[1]
                         ["error"]["code"], "idempotency_key_reuse")
        release = {"package": "libz", "version": "1.0.0", "day": 0}
        self.assertEqual(self.call("POST", "/releases", "feed", release, "r0")[0], 401)
        self.assertEqual(self.call("POST", "/releases", "f2", release, "r0")[0], 201)

    def post(self, token, path, body, key):
        status, answer = self.call("POST", path, token, body, key)
        return status, answer.get("error", {}).get("code", answer)

    def test_ecosystems_shared_slots_yank_and_freeze(self):
        for number, version in enumerate(("1.9", "2.0", "2.1")):
            self.post("feed", "/releases", {"ecosystem": "heron", "package": "libz",
                                            "version": version, "day": 0}, f"r{number}")
        self.assertEqual(self.post("feed", "/releases", {
            "ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 0}, "again"),
            (409, "already_released"))
        self.post("feed", "/advisories", {
            "advisory_id": "A1", "ecosystem": "heron", "package": "libz", "severity": 95,
            "likelihood": 1, "ranges": [{"introduced": None, "fixed": "2.0"}], "day": 0}, "a")
        status, scanned = self.post("scan", "/deployments/d1/scans", {
            "day": 1, "packages": [{"ecosystem": "heron", "package": "libz",
                                    "version": "1.9.0"}]}, "s")
        self.assertEqual((status, scanned["deployment"]["packages"][0]["version"]),
                         (200, "1.9.0"))
        yank = {"ecosystem": "heron", "package": "libz", "version": "2.0.0.0", "day": 1}
        self.assertEqual(self.post("feed", "/yanks", yank, "y")[1]["yank"]["version"], "2.0")
        self.assertEqual(self.post("feed", "/yanks", yank, "y2"), (409, "already_yanked"))
        freeze = {"deployment_id": "d1", "from": 2, "until": 3, "day": 2}
        self.assertEqual(self.post("team-two", "/freezes", freeze, "f"), (404, "not_found"))
        self.assertEqual(self.post("team-one", "/freezes", freeze, "f")[0], 201)
        frozen = self.post("ops", "/plans", {"day": 3, "slots": 5}, "p3")[1]
        self.assertEqual(frozen["plan"]["upgrades"], [])
        thawed = self.post("ops", "/plans", {"day": 4, "slots": 1}, "p4")[1]
        self.assertEqual(thawed["plan"]["upgrades"][0]["version"], "2.1")
        self.assertEqual(len(self.call("GET", "/exposures?ecosystem=heron", "ops")[1]
                             ["exposures"]), 1)
        self.assertEqual(self.call("GET", "/exposures?ecosystem=crane", "ops")[1]
                         ["exposures"], [])
        self.assertEqual(self.call("GET", "/exposures?ecosystem=", "ops")[0], 422)

    def test_import_of_a_stage_1_export(self):
        sys.path.insert(0, ROOT)
        from exposure.jsonutil import canonical
        from exposure.transfer import _KEY
        release = {"package": "libz", "version": "1.0.0", "day": 2}
        records = [
            ["advisory", "A1", {"advisory_id": "A1", "package": "libz", "severity": 50,
                                "likelihood": 1, "published_day": 2, "exploited_day": None,
                                "ranges": [{"introduced": None, "fixed": "2.0.0"}]}],
            ["deployment", "d1", {"team_id": "t1", "criticality": 3, "windows": [0],
                                  "packages": {"libz": "1.0.0"}, "last_scan_day": 2,
                                  "exposures": {"A1": {"opened_day": 2, "fix_by": 92}}}],
            ["release", "libz", {"1.0.0": 2}],
            ["team", "t1", {}],
            ["token", "ops", {"caller": "ops", "current": True}],
        ]
        document = {"format": "exposure/1", "records": records, "signature": hmac.new(
            _KEY, canonical(records).encode(), hashlib.sha256).hexdigest()}
        self.assertEqual(self.call("POST", "/_test/import", None, document)[0], 204)
        found = self.call("GET", "/exposures", "ops")[1]["exposures"][0]
        self.assertEqual((found["ecosystem"], found["version"], found["fix_by"]),
                         ("plain", release["version"], 92))

    def test_export_and_import(self):
        self.expose()
        before = self.call("GET", "/exposures", "ops")
        document = self.call("GET", "/_test/export")[1]
        self.call("POST", "/_test/reset", None, SEED)
        self.assertEqual(self.call("POST", "/_test/import", None, {"x": 1})[0], 422)
        forged = dict(document, records=[])
        self.assertEqual(self.call("POST", "/_test/import", None, forged)[0], 422)
        self.assertEqual(self.call("POST", "/_test/import", None, document)[0], 204)
        self.assertEqual(self.call("GET", "/exposures", "ops"), before)
        self.assertEqual(self.expose()[0], 200)
        self.assertEqual(self.call("GET", "/_test/export")[1], document)


if __name__ == "__main__":
    unittest.main()
