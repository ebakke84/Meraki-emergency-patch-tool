"""Automated unit and end-to-end tests for meraki_patch.py and meraki_patch_web.py."""
from __future__ import annotations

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
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

import meraki_patch as mp  # noqa: E402
import meraki_patch_web as mpw  # noqa: E402
import mock_meraki  # noqa: E402


class UnitTests(unittest.TestCase):
    def test_evaluate_same_train_and_prefer(self):
        pol = mp.Policy.from_json(
            {
                "release_types": ["stable"],
                "prefer": "min",
                "products": {"appliance": {"fixed": ["18.107.13", "18.211.6"]}},
            }
        )
        avail = [
            {"id": "1", "shortName": "MX 18.211.6", "releaseType": "stable"},
            {"id": "2", "shortName": "MX 18.211.7", "releaseType": "stable"},
            {"id": "3", "shortName": "MX 18.107.13", "releaseType": "stable"},
        ]
        st, tgt, _ = mp.evaluate((18, 211, 2), avail, pol.rules["appliance"], pol)
        self.assertEqual(st, "AFFECTED")
        self.assertEqual(tgt["id"], "1")

        pol.prefer = "max"
        st, tgt, _ = mp.evaluate((18, 211, 2), avail, pol.rules["appliance"], pol)
        self.assertEqual(tgt["id"], "2")

        st, tgt, _ = mp.evaluate((18, 211, 6), avail, pol.rules["appliance"], pol)
        self.assertEqual(st, "OK")
        self.assertIsNone(tgt)

    def test_is_patched_prevents_false_done_across_trains(self):
        pol = mp.Policy.from_json(
            {
                "release_types": ["stable"],
                "products": {"appliance": {"fixed": ["18.107.13", "18.211.6"]}},
            }
        )
        item = mp.Item("appliance", "MX68", 1, 0, "18.107.10", "AFFECTED", target="18.107.13", target_id="3")
        avail = [
            {"id": "1", "shortName": "MX 18.211.6", "releaseType": "stable"},
            {"id": "3", "shortName": "MX 18.107.13", "releaseType": "stable"},
        ]
        # 18.211.2 > 18.107.13 as raw tuples, yet 18.211.2 is still vulnerable on the 18.2xx train!
        self.assertFalse(mp.is_patched((18, 211, 2), avail, item, pol))
        self.assertTrue(mp.is_patched((18, 211, 6), avail, item, pol))
        self.assertTrue(mp.is_patched((18, 107, 13), avail, item, pol))
        # Fallback without Policy also respects train boundary
        self.assertFalse(mp.is_patched((18, 211, 2), avail, item, None))

    def test_trusted_redirect_guard(self):
        self.assertTrue(mp._trusted_redirect("https://api.meraki.com/api/v1", "https://n123.meraki.com/api/v1/orgs"))
        self.assertTrue(mp._trusted_redirect("https://api.meraki.com/api/v1", "https://api.meraki.ca/api/v1/orgs"))
        self.assertFalse(mp._trusted_redirect("https://api.meraki.com/api/v1", "https://evil.example.com/steal"))
        self.assertFalse(mp._trusted_redirect("https://api.meraki.com/api/v1", "http://n123.meraki.com/downgrade"))
        self.assertTrue(mp._trusted_redirect("http://127.0.0.1:18601/api/v1", "http://127.0.0.1:18601/api/v1/x"))

    def test_wave_strategies(self):
        n1 = mp.Net("N1", "OrgA HQ", time_zone="UTC", tags=["prod"])
        n2 = mp.Net("N2", "OrgA Branch", time_zone="UTC", tags=["canary"])
        n3 = mp.Net("N3", "OrgB HQ", time_zone="UTC", tags=["prod"])
        n4 = mp.Net("N4", "OrgB Test", time_zone="UTC", tags=["test"])
        org_map = {"N1": "A", "N2": "A", "N3": "B", "N4": "B"}

        spread = mp.order_for_waves([("A", n1), ("A", n2), ("B", n3), ("B", n4)], "spread")
        self.assertEqual([n.id for n in spread], ["N1", "N3", "N2", "N4"])

        canary = mp.order_for_waves([("A", n1), ("A", n2), ("B", n3), ("B", n4)], "canary")
        # Canary picks canary/test-tagged network per org first
        self.assertEqual([n.id for n in canary[:2]], ["N2", "N4"])

        sched = {
            "mode": "at",
            "at": "2026-12-25 02:00",
            "tz": "UTC",
            "batch_size": 1,
            "batch_interval": 30,
            "wave_strategy": "canary",
        }
        mp.plan_times([n1, n2, n3, n4], sched, org_map=org_map)
        # Wave 0 (02:00) has N2 and N4 (one per org), Wave 1 (02:30) has N1, Wave 2 (03:00) has N3
        self.assertEqual(n2.planned_utc, "2026-12-25T02:00:00Z")
        self.assertEqual(n4.planned_utc, "2026-12-25T02:00:00Z")
        self.assertEqual(n1.planned_utc, "2026-12-25T02:30:00Z")
        self.assertEqual(n3.planned_utc, "2026-12-25T03:00:00Z")

    def test_backward_compatible_plan_loading(self):
        # Legacy format-2 plan dict without new fields (tags, approved on Net, template_id, staged_upgrades)
        legacy = {
            "id": "1",
            "name": "Legacy Org",
            "approved": True,
            "error": "",
            "networks": [
                {
                    "id": "N1",
                    "name": "Legacy Net",
                    "time_zone": "UTC",
                    "template_bound": False,
                    "items": [
                        {
                            "product": "appliance",
                            "models": "MX67",
                            "devices": 1,
                            "offline": 0,
                            "current": "18.211.2",
                            "state": "AFFECTED",
                            "target": "18.211.6",
                            "target_id": "5001",
                            "scheduled": "",
                            "note": "",
                            "result": "",
                        }
                    ],
                }
            ],
        }
        org = mp.org_from_dict(legacy)
        self.assertTrue(org.networks[0].approved)
        self.assertEqual(org.networks[0].tags, [])
        self.assertEqual(len(org.approved_networks()), 1)

    def test_parse_selection(self):
        orgs = [mp.Org("100", "Acme Corp"), mp.Org("200", "Gamma Retail"), mp.Org("300", "Delta")]
        self.assertEqual(mp.parse_selection("all", orgs), {"100", "200", "300"})
        self.assertEqual(mp.parse_selection("none", orgs), set())
        self.assertEqual(mp.parse_selection("1,3", orgs), {"100", "300"})
        self.assertEqual(mp.parse_selection("/acme|delta/", orgs), {"100", "300"})
        self.assertEqual(mp.parse_selection("200", orgs), {"200"})
        self.assertIsNone(mp.parse_selection("99", orgs))


class EndToEndTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mock_srv, cls.mock_port = mock_meraki.start_mock(0)
        cls.mock_thread = threading.Thread(target=cls.mock_srv.serve_forever, daemon=True)
        cls.mock_thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.mock_port}/api/v1"
        cls.api_key = "testkey_aaaaaaaaaaaaaaaaaaaa"

    @classmethod
    def tearDownClass(cls):
        cls.mock_srv.shutdown()
        cls.mock_srv.server_close()

    def setUp(self):
        mock_meraki.reset_state()
        self.tmpdir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmpdir.cleanup()

    def _run_cli(self, *args: str) -> subprocess.CompletedProcess:
        env = {
            **os.environ,
            "MERAKI_BASE_URL": self.base_url,
            "MERAKI_DASHBOARD_API_KEY": self.api_key,
            "NO_COLOR": "1",
        }
        return subprocess.run(
            [sys.executable, os.path.join(ROOT, "meraki_patch.py"), *args],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_full_lifecycle(self):
        policy = os.path.join(ROOT, "advisory.example.json")
        plan_file = os.path.join(self.tmpdir.name, "test-plan.json")
        csv_file = os.path.join(self.tmpdir.name, "scan.csv")
        md_file = os.path.join(self.tmpdir.name, "scan.md")

        # 1. Scan with tag exclusion + CSV/Markdown export
        r = self._run_cli(
            "scan",
            "--policy",
            policy,
            "--rate-limit",
            "0",
            "--tag-exclude",
            "no-auto-patch",
            "--csv",
            csv_file,
            "--markdown",
            md_file,
        )
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("Acme Corp", r.stdout)
        self.assertNotIn("Acme Frozen Lab", r.stdout)  # excluded by tag
        self.assertIn("Z4", r.stdout)  # Z-series matched by default MX*,Z*
        self.assertIn("TEMPLATE", r.stdout)  # Gamma HQ template detected
        self.assertIn("Retail-Branch-Template", r.stdout)
        self.assertIn("staged upgrades configured", r.stdout)
        self.assertTrue(os.path.isfile(csv_file))
        self.assertTrue(os.path.isfile(md_file))

        # 2. Plan + approve orgs + exclude a specific network
        r = self._run_cli(
            "plan",
            "--policy",
            policy,
            "--rate-limit",
            "0",
            "--tag-exclude",
            "no-auto-patch",
            "--approve",
            "/Acme/",
            "-o",
            plan_file,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r = self._run_cli("approve", plan_file, "--exclude-networks", "/Bergen/")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

        # 3. Apply dry-run then execute
        future_at = (datetime.now(timezone.utc) + timedelta(days=2)).strftime("%Y-%m-%d 02:00")
        r = self._run_cli("apply", plan_file, "--rate-limit", "0", "--at", future_at, "--wave-strategy", "canary")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("DRY-RUN", r.stdout)
        self.assertNotIn("Acme Bergen", r.stdout)  # excluded at network level

        r = self._run_cli(
            "apply",
            plan_file,
            "--rate-limit",
            "0",
            "--at",
            future_at,
            "--wave-strategy",
            "canary",
            "--execute",
            "--yes",
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("scheduled", r.stdout)
        audit_file = os.path.splitext(plan_file)[0] + "-audit.jsonl"
        self.assertTrue(os.path.isfile(audit_file))

        # 4. Cross-train drift on N3 (18.211.2 is still vulnerable -> NOT DONE!)
        urllib.request.urlopen(f"{self.base_url}/_cross_train_drift").read()
        # Also simulate an API error on N1 to verify status error row has 8 columns (no IndexError!)
        urllib.request.urlopen(f"{self.base_url}/_error_net?id=N1").read()
        r = self._run_cli("status", plan_file, "--rate-limit", "0")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("ERROR", r.stdout)
        self.assertNotIn("DONE=1", r.stdout)  # N3 on 18.211.2 must NOT be DONE

        # Clear error and verify postpone + cancel
        mock_meraki.STATE["error_nets"].clear()
        r = self._run_cli("cancel", plan_file, "--rate-limit", "0", "--defer-days", "7", "--execute", "--yes")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("postponed", r.stdout)

        r = self._run_cli("cancel", plan_file, "--rate-limit", "0", "--execute", "--yes")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("cancelled", r.stdout)

    def test_web_ui_api_flow(self):
        mpw.S.key = self.api_key
        mpw.S.key_source = "test"
        mpw.S.base_url = self.base_url
        mpw.S.plans_dir = self.tmpdir.name
        mpw.S.rate_limit = 0
        mpw.S.token = "test_token_1234567890"
        mpw.S.allowed_hosts = set()

        srv = ThreadingHTTPServer(("127.0.0.1", 0), mpw.Handler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        base = f"http://127.0.0.1:{port}"
        cookie = f"mpw={mpw.S.token}"

        def req(method, path, body=None, with_csrf=True, with_cookie=True):
            hdrs = {"Content-Type": "application/json"}
            if with_cookie:
                hdrs["Cookie"] = cookie
            if with_csrf:
                hdrs["X-MPW"] = "1"
            r = urllib.request.Request(
                base + path,
                data=json.dumps(body).encode() if body is not None else None,
                method=method,
                headers=hdrs,
            )
            with urllib.request.urlopen(r) as resp:
                return resp.status, resp.read().decode("utf-8")

        def wait_job(jid):
            for _ in range(50):
                _, raw = req("GET", f"/api/jobs/{jid}")
                j = json.loads(raw)
                if j["done"]:
                    self.assertIsNone(j["error"], j)
                    return j["result"]
                time.sleep(0.05)
            self.fail("Job timed out")

        try:
            # Unauthenticated GET /api/state -> 401
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                req("GET", "/api/state", with_cookie=False)
            self.assertEqual(ctx.exception.code, 401)

            # Missing X-MPW header on POST -> 403
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                req("POST", "/api/scan", {}, with_csrf=False)
            self.assertEqual(ctx.exception.code, 403)

            # Authenticated HTML page renders in English
            st, html = req("GET", "/")
            self.assertEqual(st, 200)
            self.assertIn("Meraki Emergency Patch Tool", html)
            self.assertIn("Safely audit and patch Meraki firmware", html)

            # Fetch versions job
            _, raw = req("POST", "/api/versions", {"products": {"appliance": {"enabled": True}}})
            vres = wait_job(json.loads(raw)["job"])
            self.assertIn("appliance", vres["products"])

            # Scan job
            _, raw = req(
                "POST",
                "/api/scan",
                {
                    "advisory": "CVE-TEST-2026",
                    "release_types": ["stable"],
                    "prefer": "min",
                    "tag_exclude": "no-auto-patch",
                    "products": {
                        "appliance": {"enabled": True, "mode": "fixed", "fixed": "18.107.13, 18.211.6, 19.1.8"},
                        "wireless": {"enabled": True, "mode": "target", "target": "31.1.6"},
                    },
                },
            )
            plan = wait_job(json.loads(raw)["job"])
            pname = plan["name"]
            acme = next(o for o in plan["orgs"] if o["name"] == "Acme Corp")

            # Approve org + unapprove one network
            _, raw = req(
                "POST",
                f"/api/plans/{pname}/approve",
                {"org_ids": [acme["id"]], "network_approvals": {"N2": False}},
            )
            plan = json.loads(raw)
            acme = next(o for o in plan["orgs"] if o["name"] == "Acme Corp")
            self.assertTrue(acme["approved"])
            self.assertFalse(next(n for n in acme["networks"] if n["id"] == "N2")["approved"])

            # Apply requires confirmation
            future_at = (datetime.now(timezone.utc) + timedelta(days=2)).strftime("%Y-%m-%d 02:00")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                req("POST", f"/api/plans/{pname}/apply", {"mode": "at", "at": future_at, "confirm": "WRONG"})
            self.assertEqual(ctx.exception.code, 400)

            # Apply with UPGRADE
            _, raw = req(
                "POST",
                f"/api/plans/{pname}/apply",
                {"mode": "at", "at": future_at, "tz": "network", "wave_strategy": "spread", "confirm": "UPGRADE"},
            )
            ares = wait_job(json.loads(raw)["job"])
            self.assertTrue(ares["executed"])
            self.assertGreater(ares["count"], 0)

            # Status + Audit + Exports
            _, raw = req("POST", f"/api/plans/{pname}/status", {})
            sres = wait_job(json.loads(raw)["job"])
            self.assertTrue(any(r["state"] == "SCHEDULED" for r in sres["rows"]))

            _, raw = req("GET", f"/api/plans/{pname}/audit")
            self.assertGreater(len(json.loads(raw)["entries"]), 0)

            st, csv_txt = req("GET", f"/api/plans/{pname}/export?format=csv")
            self.assertEqual(st, 200)
            self.assertIn("CVE-TEST-2026", csv_txt)

            st, md_txt = req("GET", f"/api/plans/{pname}/export?format=markdown")
            self.assertEqual(st, 200)
            self.assertIn("# CVE-TEST-2026", md_txt)

            # Cancel scheduled upgrades
            _, raw = req("POST", f"/api/plans/{pname}/cancel", {"mode": "cancel", "confirm": "CANCEL"})
            cres = wait_job(json.loads(raw)["job"])
            self.assertTrue(cres["executed"])

            # Delete plan
            st, raw = req("DELETE", f"/api/plans/{pname}")
            self.assertEqual(st, 200)
            self.assertTrue(json.loads(raw)["ok"])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
