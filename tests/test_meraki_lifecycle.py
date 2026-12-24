"""Tests for meraki_lifecycle.py and its web view, against the mock Dashboard API."""
from __future__ import annotations

import csv
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from datetime import date, timedelta
from http.server import ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

import meraki_lifecycle as ml  # noqa: E402
import meraki_web as mpw  # noqa: E402
import mock_meraki  # noqa: E402

KEY = "testkey_aaaaaaaaaaaaaaaaaaaa"
DEV = {"serial": "Q1", "model": "MX67", "networkId": "N1"}


def iso(n: int) -> str:
    return (ml.today() + timedelta(days=n)).isoformat() + "T00:00:00Z"


class Units(unittest.TestCase):
    def test_parse_day(self):
        self.assertEqual(ml.parse_day("Feb 8, 2027 UTC"), date(2027, 2, 8))
        self.assertEqual(ml.parse_day("2027-02-08T10:00:00Z"), date(2027, 2, 8))
        for bad in ("N/A", None, "", "Foo 1, 2027", "2027-13-40"):
            self.assertIsNone(ml.parse_day(bad))

    def test_level_boundaries(self):
        got = [ml.level_for(d, 30, 90, 180) for d in (-1, 0, 30, 31, 90, 91, 180, 181)]
        self.assertEqual(got, ["CRITICAL"] * 3 + ["WARNING"] * 2 + ["PLAN"] * 2 + ["OK"])

    def test_coterm(self):
        lvl = lambda ov, used: [f.level for f in ml.coterm_findings(ov, used, 180)]  # noqa: E731
        self.assertEqual(lvl({"status": "License Required", "expirationDate": "N/A"}, 0), [])
        self.assertEqual(lvl({"status": "License Required", "expirationDate": "N/A"}, 3), ["CRITICAL"])
        self.assertEqual(lvl({"status": "OK", "expirationDate": iso(400)}, 3), ["OK"])

    def test_queued_license_extends_device(self):
        head = {"state": "expiring", "activationDate": iso(-345), "expirationDate": iso(20),
                "durationInDays": 365, "totalDurationInDays": 365}
        self.assertEqual(ml.days_until(ml.license_end([head])), 20)
        self.assertEqual(ml.days_until(ml.license_end([head, {"state": "recentlyQueued", "durationInDays": 365}])), 385)
        self.assertEqual(ml.days_until(ml.license_end([{**head, "totalDurationInDays": 730}])), 385)

    def test_replaced_subscription_is_ignored(self):
        old = {"name": "old", "status": "expired", "endDate": iso(-9)}
        new = {"name": "new", "status": "active", "endDate": iso(700)}
        self.assertEqual([f.level for f in ml.subscription_findings([old, new], 1, 180)], ["OK"])
        self.assertEqual([f.level for f in ml.subscription_findings([old], 1, 180)], ["CRITICAL"])
        self.assertEqual([f.level for f in ml.subscription_findings([], 1, 180)], ["WARNING"])

    def test_spare_old_hardware_is_not_critical(self):
        eox = {"status": "endOfSupport", "endOfSaleAt": iso(-900), "endOfSupportAt": iso(-1)}
        eos = lambda d: [f.level for f in ml.hardware_findings([d], 730) if f.category == "End of support"]  # noqa: E731
        self.assertEqual(eos({**DEV, "eox": eox}), ["CRITICAL"])
        self.assertEqual(eos({**DEV, "networkId": None, "eox": eox}), ["INFO"])

    def test_output_is_escaped(self):
        r = ml.OrgReport("1", "=cmd<script>", findings=[ml.Finding("Spare", "INFO", "<b>MX</b>", 1)])
        self.assertNotIn("<script>", ml.html_page([r]))
        self.assertNotIn("<b>MX", ml.html_page([r]))
        self.assertIn("'=cmd", ml.findings_csv([r]))


class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv, port = mock_meraki.start_mock(0)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{port}/api/v1"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        mock_meraki.reset_state()

    def cli(self, *args):
        env = {**os.environ, "MERAKI_BASE_URL": self.base, "MERAKI_DASHBOARD_API_KEY": KEY, "NO_COLOR": "1"}
        return subprocess.run([sys.executable, os.path.join(ROOT, "meraki_lifecycle.py"), *args],
                              env=env, capture_output=True, text=True, check=False)

    def test_cli_all_licensing_models(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = lambda n: os.path.join(tmp, n)  # noqa: E731
            r = self.cli("--html", f("r.html"), "--csv", f("f.csv"), "--devices-csv", f("d.csv"))
            self.assertEqual(r.returncode, 2, r.stderr)
            with open(f("f.csv"), encoding="utf-8-sig", newline="") as fh:
                rows = list(csv.DictReader(fh, delimiter=";"))
            with open(f("d.csv"), encoding="utf-8-sig", newline="") as fh:
                devs = list(csv.DictReader(fh, delimiter=";"))
            with open(f("r.html"), encoding="utf-8") as fh:
                self.assertIn("4 organizations", fh.read())
        got = {(x["Organization"], x["Category"], x["Item"]): (x["Level"], x["Quantity"], x["Days left"]) for x in rows}
        lic = lambda org, item: got[(org, "License", item)]  # noqa: E731
        self.assertEqual(lic("Acme Corp", "Whole organization (co-term)"), ("WARNING", "6", "45"))
        self.assertEqual(lic("Gamma Retail", "Device licenses"), ("CRITICAL", "1", "-10"))
        self.assertEqual(lic("Gamma Retail", "Devices without a license"), ("WARNING", "1", ""))
        self.assertEqual(lic("Gamma Retail", "Unassigned licenses already burning down"), ("WARNING", "1", "335"))
        self.assertEqual(lic("Gamma Retail", "Unassigned licenses"), ("INFO", "2", ""))
        self.assertEqual(lic("Delta Logistics", "Subscription Delta wireless"), ("PLAN", "5", "100"))
        self.assertEqual(got[("Acme Corp", "End of support", "MS120-8")], ("PLAN", "2", "600"))
        self.assertEqual(got[("Acme Corp", "End of support", "MR33")], ("INFO", "2", "-120"))
        self.assertEqual(got[("Gamma Retail", "End of support", "MX64")], ("WARNING", "1", "200"))
        self.assertEqual(got[("Acme Corp", "Spare", "MR33")][1], "2")
        self.assertFalse([k for k in got if k[0].startswith("Epsilon")])
        self.assertEqual(len(devs), 18)
        self.assertEqual(mock_meraki.STATE["methods"], {"GET"})          # never writes

    def test_missing_license_access_is_reported(self):
        mock_meraki.STATE["error_lics"].add("1")
        r = self.cli("--org-include", "Acme")
        self.assertEqual(r.returncode, 1)
        self.assertIn("INCOMPLETE Acme Corp: Licenses: HTTP 403", r.stdout)
        self.assertIn("MS120-8", r.stdout)                                # hardware part still there

    def test_web(self):
        mpw.S.key, mpw.S.base_url, mpw.S.rate_limit = KEY, self.base, 0
        mpw.S.token, mpw.S.allowed_hosts = "test_token_1234567890", set()
        srv = ThreadingHTTPServer(("127.0.0.1", 0), mpw.Handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

        def req(path, body=None, cookie=True):
            h = {"X-MPW": "1", **({"Cookie": f"mpw={mpw.S.token}"} if cookie else {})}
            q = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}{path}", headers=h,
                                       data=json.dumps(body).encode() if body is not None else None)
            with urllib.request.urlopen(q) as r:
                return r.read().decode("utf-8")

        def run(body):
            jid = json.loads(req("/api/lifecycle", body))["job"]
            for _ in range(200):
                j = json.loads(req(f"/api/jobs/{jid}"))
                if j["done"]:
                    return j
                time.sleep(0.05)
            self.fail("job did not finish")

        j = run({"license_days": "180", "eos_days": "730"})
        self.assertIsNone(j["error"])
        self.assertIn("Delta wireless", j["result"]["html"])
        rid = j["result"]["id"]
        text = req(f"/api/lifecycle/{rid}/findings.csv").lstrip("\ufeff")
        self.assertGreater(len(list(csv.reader(io.StringIO(text), delimiter=";"))), 8)
        self.assertIn("<h1>Meraki licenses", req(f"/api/lifecycle/{rid}/report.html"))
        self.assertIn("horizon", run({"license_days": "abc"})["error"])
        with self.assertRaises(urllib.error.HTTPError) as cm:
            req(f"/api/lifecycle/{rid}/devices.csv", cookie=False)
        self.assertEqual(cm.exception.code, 401)


if __name__ == "__main__":
    unittest.main()
