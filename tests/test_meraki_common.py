"""Tests for the shared code in meraki_common.py."""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import unittest
from types import SimpleNamespace

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

import meraki_common as mc  # noqa: E402
import mock_meraki  # noqa: E402


class Common(unittest.TestCase):
    def test_trusted_redirect_guard(self):
        self.assertTrue(mc._trusted_redirect("https://api.meraki.com/api/v1", "https://n123.meraki.com/api/v1/orgs"))
        self.assertTrue(mc._trusted_redirect("https://api.meraki.com/api/v1", "https://api.meraki.ca/api/v1/orgs"))
        self.assertFalse(mc._trusted_redirect("https://api.meraki.com/api/v1", "https://evil.example.com/steal"))
        self.assertFalse(mc._trusted_redirect("https://api.meraki.com/api/v1", "http://n123.meraki.com/downgrade"))
        self.assertTrue(mc._trusted_redirect("http://127.0.0.1:18601/api/v1", "http://127.0.0.1:18601/api/v1/x"))

    def test_client_paginates_and_filters_orgs(self):
        srv, port = mock_meraki.start_mock(0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        api = mc.Meraki("testkey_aaaaaaaaaaaaaaaaaaaa", f"http://127.0.0.1:{port}/api/v1", rate_limit=0)
        self.assertEqual(len(api.get_all("/organizations/1/devices")), 8)          # mock serves 3 per page
        scope = SimpleNamespace(org_ids=None, org_include="a", org_exclude="gamma")
        names = [o["name"] for o in mc.select_orgs(api, scope)]
        self.assertEqual(names, ["Acme Corp", "Delta Logistics", "Epsilon Health (clean)"])   # Beta: API off

    def test_commands_start(self):
        """Every command, the old web shortcut included, starts from another folder."""
        for name in sorted(f for f in os.listdir(ROOT) if f.startswith("meraki_") and f != "meraki_common.py"):
            r = subprocess.run([sys.executable, os.path.join(ROOT, name), "--help"],
                               cwd="/", capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, f"{name}: {r.stderr}")


if __name__ == "__main__":
    unittest.main()
