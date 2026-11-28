"""Flask API & Static Asset Tests for NetKit."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from netkit.app import create_app


class TestNetKitAPI(unittest.TestCase):
    def setUp(self) -> None:
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def test_health_and_static_assets(self) -> None:
        r = self.client.get("/api/health")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_json()["ok"])

        home = self.client.get("/")
        self.assertEqual(home.status_code, 200)
        self.assertIn(b"NetKit", home.data)

        for asset in (
            "/static/css/styles.css",
            "/static/js/i18n.js",
            "/static/js/utils.js",
            "/static/js/tools_calc.js",
            "/static/js/tools_scan.js",
            "/static/js/tools_query.js",
            "/static/js/app.js",
        ):
            res = self.client.get(asset)
            try:
                self.assertEqual(res.status_code, 200, f"Missing static asset {asset}")
            finally:
                res.close()

    def test_calc_endpoints(self) -> None:
        r = self.client.post("/api/calc/subnet", json={"cidr": "192.168.1.0/24"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.get_json()["result"]["usable_hosts"], 254)

        bad = self.client.post("/api/calc/subnet", json={"cidr": "not-an-ip"})
        self.assertEqual(bad.status_code, 400)
        self.assertFalse(bad.get_json()["ok"])

        r_vlsm = self.client.post("/api/calc/vlsm", json={
            "cidr": "192.168.1.0/24",
            "requirements": [{"name": "LAN", "hosts": 50}, {"name": "WAN", "hosts": 2}],
        })
        self.assertEqual(r_vlsm.status_code, 200)
        self.assertEqual(len(r_vlsm.get_json()["result"]["allocations"]), 2)

        r_cidr = self.client.get("/api/calc/cidr-table")
        self.assertEqual(r_cidr.status_code, 200)
        self.assertEqual(len(r_cidr.get_json()["rows"]), 33)

    def test_local_and_query_endpoints(self) -> None:
        r_gs = self.client.get("/api/game-servers")
        self.assertEqual(r_gs.status_code, 200)
        self.assertGreaterEqual(len(r_gs.get_json()["servers"]), 25)

        r_if = self.client.get("/api/local/interfaces")
        self.assertEqual(r_if.status_code, 200)
        self.assertIn("interfaces", r_if.get_json())

        r_conn = self.client.get("/api/local/connections")
        self.assertEqual(r_conn.status_code, 200)
        self.assertIn("connections", r_conn.get_json())

        r_mac = self.client.post("/api/query/mac", json={"mac": "00:50:56:AA:BB:CC"})
        self.assertEqual(r_mac.status_code, 200)
        self.assertIn("VMware", r_mac.get_json()["result"]["vendor"])

        r_cancel = self.client.post("/api/jobs/nonexistent123/cancel")
        self.assertEqual(r_cancel.status_code, 200)


if __name__ == "__main__":
    unittest.main()
