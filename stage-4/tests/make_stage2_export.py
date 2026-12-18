"""Run a busy stage-2 quarter in-process and print its export as JSON.
Usage: python make_stage2_export.py <path to stage-2 folder>"""
import json
import sys
import tempfile

sys.path.insert(0, sys.argv[1])
from app.service import Service  # noqa: E402  (the stage-2 package)
from app.store import Store  # noqa: E402

RESET = {"teams": [{"team_id": "t1", "token": "tt1"}],
         "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}],
         "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops"}
service = Service(Store(tempfile.mkdtemp()))
service.handle("POST", "/_test/reset", "", {}, json.dumps(RESET).encode())
counter = [0]


def post(path, body, token):
    counter[0] += 1
    headers = {"Authorization": "Bearer " + token, "Idempotency-Key": "k%d" % counter[0]}
    return service.handle("POST", path, "", headers, json.dumps(body).encode())


for version in ("1.0", "1.5", "2.0"):
    post("/releases", {"ecosystem": "heron", "package": "libz", "version": version, "day": 0}, "feed")
post("/advisories", {"advisory_id": "A1", "ecosystem": "heron", "package": "libz", "ranges": [{"introduced": "1.0", "fixed": "2.0"}], "severity": 75, "likelihood": 1, "day": 1}, "feed")
post("/deployments/d1/scans", {"day": 4, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"}]}, "scan")
post("/plans", {"day": 7, "slots": 2}, "ops")
print(json.dumps(service.handle("GET", "/_test/export", "", {}, b"")[1]))
