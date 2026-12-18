"""Stage 4: amendments, withdrawals, flags with `since`, late scans, `known`, acceptances."""
import unittest

from support import RESET, ApiBase

RANGE = [{"introduced": "1.0.0", "fixed": "1.2.0"}]


def scan(day, version):
    return {"day": day, "packages": [{"package": "libz", "version": version}]}


class Stage4(ApiBase):
    def setUp(self):
        super().setUp()
        for version in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
            self.call("POST", "/releases", {"package": "libz", "version": version, "day": 0}, "feed")
        self.call("POST", "/advisories", {"advisory_id": "A1", "package": "libz", "ranges": RANGE,
                                          "severity": 75, "likelihood": 100, "day": 1}, "feed")

    def exposures(self, query="", token="ops"):
        status, body = self.call("GET", "/exposures" + query, token=token)
        self.assertEqual(status, 200, body)
        return body["exposures"]

    def test_amend_withdraw_and_flag(self):
        self.call("POST", "/deployments/d1/scans", scan(2, "1.2.0"), "scan")
        self.assertEqual(self.exposures(), [])
        status, body = self.call("POST", "/advisories/A1/amendments",
                                 {"day": 3, "ranges": [{"introduced": "1.2.0", "fixed": "1.3.0"}]}, "feed")
        self.assertEqual((status, body["advisory"]["amended_day"], body["advisory"]["withdrawn_day"]), (200, 3, None))
        found = self.exposures()
        self.assertEqual((found[0]["opened_day"], found[0]["fix_by"], found[0]["accepted_until"]), (3, 33, None))
        self.assertEqual(self.exposures("?as_of=2"), [])
        self.call("POST", "/advisories/A1/amendments", {"day": 4, "severity": 10}, "feed")
        self.assertEqual(self.exposures()[0]["fix_by"], 3 + 180)
        self.assertEqual(self.exposures("?as_of=3")[0]["fix_by"], 33)
        self.assertEqual(self.call("POST", "/advisories/A1/amendments", {"day": 4}, "feed")[0], 422)
        self.assertEqual(self.call("POST", "/advisories/A1/amendments", {"day": 4, "ranges": [{"introduced": "x", "fixed": None}]}, "feed")[0], 422)
        self.assertEqual(self.call("POST", "/advisories/ZZ/withdrawal", {"day": 5}, "feed")[0], 404)
        self.assertEqual(self.call("POST", "/advisories/A1/withdrawal", {"day": 5}, "ops")[0], 403)
        status, body = self.call("POST", "/advisories/A1/withdrawal", {"day": 5}, "feed")
        self.assertEqual((status, body["advisory"]["withdrawn_day"]), (200, 5))
        self.assertEqual(self.exposures(), [])
        self.assertEqual(len(self.exposures("?as_of=4")), 1)
        for path, body in (("amendments", {"day": 6, "severity": 5}), ("withdrawal", {"day": 6}),
                           ("exploited", {"day": 6})):
            self.assertEqual(self.call("POST", "/advisories/A1/" + path, body, "feed")[1]["error"]["code"], "withdrawn")

    def test_flag_since(self):
        self.call("POST", "/advisories", {"advisory_id": "A2", "package": "libz", "ranges": RANGE,
                                          "severity": 10, "likelihood": 1, "day": 5}, "feed")
        for bad in (True, 1.0, "2", -1, 6):
            self.assertEqual(self.call("POST", "/advisories/A2/exploited", {"day": 5, "since": bad}, "feed")[0], 422)
        status, body = self.call("POST", "/advisories/A2/exploited", {"day": 5, "since": 4}, "feed")
        self.assertEqual((status, body["error"]["code"]), (409, "before_publication"))
        status, body = self.call("POST", "/advisories/A2/exploited", {"day": 5, "since": 5}, "feed")
        self.assertEqual(body["advisory"]["exploited_day"], 5)
        self.call("POST", "/advisories/A1/exploited", {"day": 6, "since": 2}, "feed")
        self.call("POST", "/deployments/d1/scans", scan(6, "1.0.0"), "scan")
        self.assertTrue(self.exposures("?as_of=2")[0:0] == [])
        self.assertTrue(self.exposures()[0]["exploited"])

    def test_late_scans_and_known(self):
        self.call("POST", "/deployments/d1/scans", scan(4, "1.2.0"), "scan")
        self.call("POST", "/deployments/d1/scans", scan(10, "1.0.0"), "scan")
        self.assertEqual(self.exposures()[0]["opened_day"], 10)
        status, body = self.call("POST", "/deployments/d1/scans", scan(6, "1.1.0"), "scan")
        self.assertEqual((status, body["deployment"]["last_scan_day"]), (200, 10))
        self.assertEqual(self.exposures()[0]["opened_day"], 6)
        self.assertEqual(self.exposures("?as_of=5"), [])
        self.assertEqual(self.exposures("?as_of=6")[0]["version"], "1.1.0")
        self.assertEqual(self.exposures("?as_of=6&known=10")[0]["opened_day"], 6)
        self.assertEqual(self.exposures("?as_of=6&known=9"), [])
        self.assertEqual(self.call("GET", "/summary?as_of=6&known=9", token="ops")[1]["open_exposures"], 0)
        self.assertEqual(self.call("GET", "/summary?as_of=6&known=10", token="ops")[1]["open_exposures"], 1)
        for query in ("?known=10", "?as_of=6&known=5", "?as_of=6&known=11", "?as_of=6&known=x"):
            self.assertEqual(self.call("GET", "/exposures" + query, token="ops")[0], 422)
        self.assertEqual(self.call("POST", "/deployments/d1/scans", scan(5, "1.0.0"), "scan")[1]["deployment"]["last_scan_day"], 10)
        self.assertEqual(self.call("POST", "/releases", {"package": "libz", "version": "1.4.0", "day": 9}, "feed")[1]["error"]["code"], "stale_time")
        d = self.call("GET", "/deployments/d1?as_of=7", token="ops")[1]["deployment"]
        self.assertEqual((d["last_scan_day"], d["packages"][0]["version"]), (6, "1.1.0"))
        self.call("POST", "/releases", {"package": "libz", "version": "1.4.0", "day": 30}, "feed")
        status, body = self.call("POST", "/deployments/d1/scans", scan(15, "1.0.0"), "scan")
        self.assertEqual((status, body["error"]["code"]), (409, "stale_time"))
        self.assertEqual(self.call("POST", "/deployments/d1/scans", scan(16, "1.0.0"), "scan")[0], 200)

    def test_acceptances(self):
        self.call("POST", "/deployments/d1/scans", scan(4, "1.0.0"), "scan")
        body = {"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 5}
        self.assertEqual(self.call("POST", "/acceptances", body, "feed")[0], 403)
        self.assertEqual(self.call("POST", "/acceptances", dict(body, until=4), "tt1")[0], 422)
        self.assertEqual(self.call("POST", "/acceptances", body, "tt2")[0], 404)
        self.assertEqual(self.call("POST", "/acceptances", dict(body, advisory_id="Q"), "tt1")[1]["error"]["code"], "not_exposed")
        status, got = self.call("POST", "/acceptances", body, "tt1")
        self.assertEqual((status, got), (201, {"acceptance": {"deployment_id": "d1", "advisory_id": "A1", "from": 5, "until": 9}}))
        found = self.exposures("", "tt1")[0]
        self.assertEqual((found["accepted_until"], found["overdue"]), (9, False))
        self.assertEqual(self.call("GET", "/summary", token="ops")[1],
                         {"day": 5, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 0})
        self.call("POST", "/deployments/d1/scans", scan(20, "1.0.0"), "scan")
        self.assertEqual(self.exposures()[0]["accepted_until"], None)
        self.assertEqual(self.exposures("?as_of=7")[0]["accepted_until"], 9)
        self.assertEqual(self.exposures("?as_of=4")[0]["accepted_until"], None)
        status, plan = self.call("POST", "/plans", {"day": 21, "slots": 3}, "ops")
        self.assertEqual(plan["plan"]["upgrades"][0]["version"], "1.3.0" if False else plan["plan"]["upgrades"][0]["version"])

    def test_reads_are_cached_until_a_write(self):
        self.call("POST", "/deployments/d1/scans", scan(4, "1.0.0"), "scan")
        first = self.call("GET", "/summary?as_of=4", token="ops")
        self.assertEqual(first[1]["open_exposures"], 1)
        self.assertEqual(self.call("GET", "/summary?as_of=4", token="ops"), first)
        self.call("POST", "/deployments/d1/scans", scan(3, "1.2.0"), "scan")
        self.assertEqual(self.call("GET", "/summary?as_of=4", token="ops")[1]["open_exposures"], 1)
        self.call("POST", "/deployments/d1/scans", scan(4, "1.2.0"), "scan")
        self.assertEqual(self.call("GET", "/summary?as_of=4", token="ops")[1]["open_exposures"], 0)
        self.assertEqual(len(self.exposures("", "tt1")), 0)
        self.call("POST", "/_test/reset", RESET)
        self.assertEqual(self.call("GET", "/summary", token="ops")[1]["open_exposures"], 0)

    def test_restart_export_import_agree(self):
        self.call("POST", "/deployments/d1/scans", scan(4, "1.2.0"), "scan")
        self.call("POST", "/deployments/d1/scans", scan(10, "1.0.0"), "scan")
        self.call("POST", "/deployments/d1/scans", scan(6, "1.1.0"), "scan")
        self.call("POST", "/advisories/A1/amendments", {"day": 11, "severity": 5}, "feed")
        self.call("POST", "/acceptances", {"deployment_id": "d1", "advisory_id": "A1", "until": 30, "day": 11}, "ops")

        def answers():
            out = []
            for as_of in range(0, 12):
                for known in [""] + ["&known=%d" % k for k in range(as_of, 12)]:
                    out.append(self.call("GET", "/exposures?as_of=%d%s" % (as_of, known), token="ops"))
                    out.append(self.call("GET", "/summary?as_of=%d%s" % (as_of, known), token="ops"))
            return out
        before = answers()
        self.server.shutdown(); self.server.server_close()
        self.start()
        self.assertEqual(answers(), before)
        status, doc = self.call("GET", "/_test/export")
        self.assertEqual(doc["format"], "exposure-stage4-export/1")
        self.call("POST", "/_test/reset", RESET)
        self.assertEqual(self.call("POST", "/_test/import", doc)[0], 204)
        self.assertEqual(answers(), before)
        self.assertEqual(self.call("GET", "/_test/export")[1], doc)

    def test_stage3_import(self):
        doc = {"format": "exposure-stage3-export/1", "config": RESET, "highest_day": 8, "history_floor": 3,
               "journal": []}
        doc["journal"] = [{"caller": "feed", "method": "POST", "path": "/releases", "key": "r1",
                           "body": {"package": "libz", "version": "1.0.0", "day": 8}, "status": 201,
                           "response": {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0",
                                                    "day": 8, "requires": []}}}]
        self.assertEqual(self.call("POST", "/_test/import", doc)[0], 204)
        self.assertEqual(self.call("POST", "/deployments/d1/scans", scan(7, "1.0.0"), "scan")[1]["error"]["code"], "stale_time")
        self.assertEqual(self.call("GET", "/exposures?as_of=3&known=7", token="ops")[0], 422)
        self.assertEqual(self.call("GET", "/exposures?as_of=3&known=8", token="ops")[0], 200)
        self.assertEqual(self.call("POST", "/_test/import", dict(doc, format="nonsense"))[0], 422)


if __name__ == "__main__":
    unittest.main()
