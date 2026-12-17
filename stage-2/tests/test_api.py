"""Fast end-to-end checks against an in-process server. Run: python -m unittest discover tests"""
import http.client
import json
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
        self.assertEqual(plan["plan"]["upgrades"], [{"deployment_id": "d1", "package": "libz", "version": "1.2.0"}])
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

    def test_tokens(self):
        self.assertEqual(self.call("POST", "/tokens", {"role": "feed", "token": "f2", "day": 0}, "ops")[1], {"token": {"role": "feed", "day": 0}})
        self.assertEqual(self.call("POST", "/releases", {"package": "a", "version": "1.0.0", "day": 0}, "feed")[0], 401)
        self.assertEqual(self.call("POST", "/releases", {"package": "a", "version": "1.0.0", "day": 0}, "f2")[0], 201)
        self.assertEqual(self.call("POST", "/tokens", {"role": "feed", "token": "feed", "day": 0}, "ops")[1]["error"]["code"], "token_taken")


if __name__ == "__main__":
    unittest.main()
