"""Shared in-process server harness for the tests."""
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


class ApiBase(unittest.TestCase):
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
