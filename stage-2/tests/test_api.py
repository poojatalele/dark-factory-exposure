"""Fast end-to-end checks against an in-process server. Run: python -m unittest discover tests"""
import http.client
import json
import os
import subprocess
import tempfile
import threading
import unittest

from app.server import Handler, Server
from app.service import Service
from app.store import Store

RESET = {"teams": [{"team_id": "t1", "token": "tt1"}, {"team_id": "t2", "token": "tt2"}],
         "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
                         {"deployment_id": "d2", "team_id": "t2", "criticality": 1, "windows": [1]}],
         "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"}


class Api(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.start()
        self.n = 0
        self.call("POST", "/_test/reset", RESET)

    def start(self):
        Handler.service = Service(Store(self.dir))
        self.server = Server(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def call(self, method, path, body=None, token=None, key=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port)
        headers = {}
        if token:
            headers["Authorization"] = "Bearer " + token
        if key is None and method == "POST" and not path.startswith("/_test"):
            self.n += 1
            key = "k%d" % self.n
        if key:
            headers["Idempotency-Key"] = key
        conn.request(method, path, json.dumps(body) if body is not None else None, headers)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, (json.loads(data) if data else None)

    def seed(self):
        for ver in ("1.0.0", "1.1.0", "1.2.0"):
            self.assertEqual(self.call("POST", "/releases", {"package": "libz", "version": ver, "day": 0}, "feed")[0], 201)
        self.assertEqual(self.call("POST", "/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}], "severity": 75, "likelihood": 120, "day": 1}, "feed")[0], 201)
        return self.call("POST", "/deployments/d1/scans", {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]}, "scan")

    def test_flow_and_restart(self):
        status, body = self.seed()
        self.assertEqual(status, 200)
        _, exp = self.call("GET", "/exposures", token="tt1")
        self.assertEqual(exp["exposures"][0]["fix_by"], 34)
        self.assertEqual(self.call("GET", "/exposures?deployment_id=d2", token="tt1")[0], 404)
        status, plan = self.call("POST", "/plans", {"day": 6, "slots": 3}, "ops")
        self.assertEqual(plan["plan"]["upgrades"], [])  # d1 windows 0,3; day 6 -> 6
        status, plan = self.call("POST", "/plans", {"day": 7, "slots": 3}, "ops")
        self.assertEqual(plan["plan"]["upgrades"], [{"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}])
        self.assertEqual(self.call("POST", "/plans", {"day": 7, "slots": 3}, "ops")[0], 409)
        summary = self.call("GET", "/summary", token="ops")[1]
        self.assertEqual(summary, {"day": 7, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 225})
        self.server.shutdown(); self.server.server_close()
        self.start()
        self.assertEqual(self.call("GET", "/summary", token="ops")[1], summary)

    def test_idempotency_and_stale(self):
        self.seed()
        req = {"package": "libz", "version": "1.3.0", "day": 5}
        first = self.call("POST", "/releases", req, "feed", key="same")
        self.assertEqual(first[0], 201)
        self.assertEqual(self.call("POST", "/releases", req, "feed", key="same"), first)
        self.assertEqual(self.call("POST", "/releases", dict(req, version="1.4.0"), "feed", key="same")[1]["error"]["code"], "idempotency_key_reuse")
        self.assertEqual(self.call("POST", "/releases", dict(req, version="1.5.0", day=2), "feed")[1]["error"]["code"], "stale_time")
        self.assertEqual(self.call("POST", "/releases", dict(req, day=1.0), "feed")[0], 422)
        self.assertEqual(self.call("POST", "/releases", req, "ops")[0], 403)
        self.assertEqual(self.call("POST", "/releases", req, "nope")[0], 401)

    def test_export_import(self):
        self.seed()
        _, doc = self.call("GET", "/_test/export")
        self.call("POST", "/_test/reset", RESET)
        self.assertEqual(self.call("GET", "/summary", token="ops")[1]["open_exposures"], 0)
        self.assertEqual(self.call("POST", "/_test/import", doc)[0], 204)
        self.assertEqual(self.call("GET", "/summary", token="ops")[1]["open_exposures"], 1)
        self.assertEqual(self.call("POST", "/_test/import", {"x": 1})[0], 422)

    def test_import_rejects_forgeries(self):
        self.seed()
        self.call("POST", "/plans", {"day": 7, "slots": 3}, "ops")
        _, doc = self.call("GET", "/_test/export")
        forged = json.loads(json.dumps(doc))
        forged["journal"][-1]["response"]["plan"]["upgrades"] = []
        self.assertEqual(self.call("POST", "/_test/import", forged)[0], 422)
        self.assertEqual(self.call("POST", "/_test/import", dict(doc, highest_day=False))[0], 422)
        self.assertEqual(self.call("POST", "/tokens", {"team_id": "a/b", "token": "z", "day": 8}, "ops")[0], 422)
        self.assertEqual(self.call("POST", "/_test/import", doc)[0], 204)

    def test_ecosystems_yanks_freezes(self):
        post = lambda path, body, token="feed": self.call("POST", path, body, token)
        for eco, versions in (("heron", ["1.0", "2.0", "2.0.0.post1"]), ("crane", ["1.0-1", "1.1"])):
            for version in versions:
                code = post("/releases", {"ecosystem": eco, "package": "libz", "version": version, "day": 0})
                self.assertEqual(code[0], 201 if version != "2.0.0.post1" or True else 0, code)
        self.assertEqual(post("/releases", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 0})[1]["error"]["code"], "already_released")
        self.assertEqual(post("/releases", {"ecosystem": "nope", "package": "libz", "version": "1.0.0", "day": 0})[0], 422)
        self.assertEqual(post("/releases", {"ecosystem": None, "package": "libz", "version": "1.0.0", "day": 0})[0], 422)
        self.assertEqual(post("/releases", {"ecosystem": "heron", "package": "libz", "version": "1.0.0.0.0.0", "day": 0})[0], 422)
        post("/advisories", {"advisory_id": "H1", "ecosystem": "heron", "package": "libz", "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 50, "likelihood": 1, "day": 0})
        scan = post("/deployments/d1/scans", {"day": 1, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}, {"ecosystem": "crane", "package": "libz", "version": "1.1"}]}, "scan")
        self.assertEqual([p["ecosystem"] for p in scan[1]["deployment"]["packages"]], ["crane", "heron"])
        self.assertEqual(self.call("GET", "/exposures?ecosystem=crane", token="ops")[1]["exposures"], [])
        self.assertEqual(self.call("GET", "/exposures?ecosystem=x", token="ops")[0], 422)
        # yank the closing release: plan cannot use 2.0 but 2.0.0.post1 is the same text family
        self.assertEqual(post("/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 2})[1]["yank"]["version"], "2.0")
        self.assertEqual(post("/yanks", {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 2})[1]["error"]["code"], "already_yanked")
        self.assertEqual(post("/yanks", {"package": "libz", "version": "9.9.9", "day": 2})[1]["error"]["code"], "unknown_release")
        plan = self.call("POST", "/plans", {"day": 7, "slots": 5}, "ops")[1]["plan"]
        self.assertEqual([u["version"] for u in plan["upgrades"]], ["2.0.0.post1"])
        self.assertEqual(post("/freezes", {"deployment_id": "d1", "from": 14, "until": 14, "day": 8}, "tt1")[0], 201)
        self.assertEqual(post("/freezes", {"deployment_id": "d2", "from": 14, "until": 14, "day": 8}, "tt1")[0], 404)
        self.assertEqual(post("/freezes", {"deployment_id": "d1", "from": 7, "until": 14, "day": 8}, "ops")[0], 422)

    def test_stage1_import_keeps_responses(self):
        here = os.path.dirname(os.path.abspath(__file__))
        out = subprocess.run(["python3.12", os.path.join(here, "make_stage1_export.py"),
                              os.path.join(here, "..", "..", "stage-1")],
                             check=True, capture_output=True).stdout
        doc = json.loads(out)
        self.assertEqual(self.call("POST", "/_test/import", doc)[0], 204)
        entry = doc["journal"][0]
        replay = self.call("POST", entry["path"], entry["body"], "feed", key=entry["key"])
        self.assertEqual(replay, (entry["status"], entry["response"]))   # no ecosystem field
        self.assertEqual(self.call("GET", "/summary", token="ops")[1]["open_exposures"], 1)
        _, again = self.call("GET", "/_test/export")
        self.call("POST", "/_test/reset", RESET)
        self.assertEqual(self.call("POST", "/_test/import", again)[0], 204)
        self.assertEqual(self.call("POST", entry["path"], entry["body"], "feed", key=entry["key"]),
                         (entry["status"], entry["response"]))
        forged = json.loads(out)
        forged["journal"][-1]["response"]["plan"]["upgrades"] = []
        self.assertEqual(self.call("POST", "/_test/import", forged)[0], 422)
        status, _ = self.call("POST", "/plans", {"day": 8, "slots": 1}, "ops")
        self.assertEqual(status, 201)

    def test_dashboard(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port)
        conn.request("GET", "/dashboard")
        resp = conn.getresponse()
        resp.read()
        self.assertEqual((resp.status, resp.getheader("Content-Type")), (200, "text/html; charset=utf-8"))

    def test_tokens(self):
        self.assertEqual(self.call("POST", "/tokens", {"role": "feed", "token": "f2", "day": 0}, "ops")[1], {"token": {"role": "feed", "day": 0}})
        self.assertEqual(self.call("POST", "/releases", {"package": "a", "version": "1.0.0", "day": 0}, "feed")[0], 401)
        self.assertEqual(self.call("POST", "/releases", {"package": "a", "version": "1.0.0", "day": 0}, "f2")[0], 201)
        self.assertEqual(self.call("POST", "/tokens", {"role": "feed", "token": "feed", "day": 0}, "ops")[1]["error"]["code"], "token_taken")


if __name__ == "__main__":
    unittest.main()
