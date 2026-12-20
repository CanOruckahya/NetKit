"""Unit tests for DNS Wire Codec, SPF/DMARC Parsers, MAC/WoL & HTTP Security Audit."""

from __future__ import annotations

import socket
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from netkit.core import dns_wire, mac_wol, scanner, web_sec


class TestDnsMacWeb(unittest.TestCase):
    def test_dns_wire_query_and_compressed_response(self) -> None:
        tid, q = dns_wire.build_dns_query("example.com", dns_wire.RECORD_TYPES["A"], tx_id=0x1234)
        self.assertEqual(tid, 0x1234)
        self.assertEqual(struct.unpack("!H", q[:2])[0], 0x1234)

        # Synthetic response echoing the question + 1 compressed A record (93.184.216.34)
        question_sec = q[12:]
        header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        answer = (
            b"\xc0\x0c"  # pointer to offset 12 ("example.com")
            + struct.pack("!HHIH", 1, 1, 300, 4)
            + socket.inet_aton("93.184.216.34")
        )
        records = dns_wire.parse_dns_response(header + question_sec + answer)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["type"], "A")
        self.assertEqual(records[0]["name"], "example.com")
        self.assertEqual(records[0]["ttl"], 300)
        self.assertEqual(records[0]["value"], "93.184.216.34")

    def test_spf_and_dmarc_parsers(self) -> None:
        spf = dns_wire.parse_spf_record("v=spf1 include:_spf.google.com include:spf.protection.outlook.com a mx -all")
        self.assertEqual(spf["all_policy"], "-all")
        self.assertEqual(spf["lookup_count"], 4)
        self.assertFalse(spf["lookup_warning"])

        dmarc = dns_wire.parse_dmarc_record("v=DMARC1; p=reject; sp=quarantine; pct=100; rua=mailto:sec@example.com")
        self.assertEqual(dmarc["policy"], "reject")
        self.assertEqual(dmarc["subdomain_policy"], "quarantine")
        self.assertEqual(dmarc["pct"], 100)

    def test_mac_lookup_and_wol_magic_packet(self) -> None:
        res = mac_wol.lookup_mac("b8-27-eb-12-34-56")
        self.assertEqual(res["mac"], "B8:27:EB:12:34:56")
        self.assertEqual(res["oui"], "B8:27:EB")
        self.assertIn("Raspberry Pi", res["vendor"])
        self.assertEqual(res["formats"]["cisco"], "b827.eb12.3456")
        self.assertEqual(res["formats"]["dash"], "B8-27-EB-12-34-56")
        self.assertFalse(res["is_multicast"])

        pkt = mac_wol.build_magic_packet("B8:27:EB:12:34:56")
        self.assertEqual(len(pkt), 102)
        self.assertEqual(pkt[:6], b"\xff" * 6)
        self.assertEqual(pkt[6:], bytes.fromhex("B827EB123456") * 16)

        with self.assertRaises(ValueError):
            mac_wol.normalize_mac("invalid-mac")

    def test_http_security_header_grader(self) -> None:
        strong_headers = {
            "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "geolocation=()",
        }
        grade, score, _ = web_sec.evaluate_security_headers(strong_headers, is_https=True)
        self.assertEqual(grade, "A+")
        self.assertEqual(score, 100)

        weak_headers = {"Server": "Apache/2.4.1", "X-Powered-By": "PHP/7.4"}
        grade_w, score_w, _ = web_sec.evaluate_security_headers(weak_headers, is_https=False)
        self.assertEqual(grade_w, "F")
        self.assertEqual(score_w, 0)

    def test_full_oui_db_and_randomized_mac(self) -> None:
        self.assertGreater(len(mac_wol._OUI_DB), 20000)
        # Randomized locally-administered MAC (0x02 bit set, not in IEEE OUI)
        rand_res = mac_wol.lookup_mac("02:AA:BB:CC:DD:EE")
        self.assertTrue(rand_res["is_randomized"])
        self.assertEqual(rand_res["vendor"], "Private / Randomized MAC")

        vendor, is_rand = mac_wol.lookup_vendor_display("B8:27:EB:12:34:56")
        self.assertFalse(is_rand)
        self.assertIn("Raspberry Pi", vendor)

    def test_device_classification_and_self_hosted(self) -> None:
        ctx = {"self_ips": {"192.168.1.50": "AA:BB:CC:DD:EE:FF"}, "gateways": {"192.168.1.1"}}

        pve = scanner.classify_device(
            "192.168.1.10", "00:50:56:11:22:33", "VMware, Inc.", "pve.local", 64,
            [{"port": 8006, "name": "Proxmox VE", "scheme": "https", "url": "https://192.168.1.10:8006", "self_hosted": True}],
            ctx,
        )
        self.assertTrue(pve["is_self_hosted"])
        self.assertEqual(pve["device_type"], "Self-Hosted")
        self.assertEqual(pve["os_hint"], "Linux / macOS / IoT")

        gw = scanner.classify_device("192.168.1.1", "4C:5E:0C:11:22:33", "Routerboard.com", None, 64, [], ctx)
        self.assertEqual(gw["device_type"], "Router / Gateway")
        self.assertFalse(gw["is_self_hosted"])

        win_pc = scanner.classify_device(
            "192.168.1.25", "D8:50:E6:11:22:33", "ASUSTek", "DESKTOP-1", 128,
            [{"port": 445, "name": "SMB", "scheme": None, "url": None, "self_hosted": False}],
            ctx,
        )
        self.assertEqual(win_pc["device_type"], "Windows PC")
        self.assertEqual(win_pc["os_hint"], "Windows")

        me = scanner.classify_device("192.168.1.50", "AA:BB:CC:DD:EE:FF", None, None, 128, [], ctx)
        self.assertEqual(me["device_type"], "This PC")

        phone = scanner.classify_device("192.168.1.99", "02:11:22:33:44:55", None, None, 64, [], ctx)
        self.assertTrue(phone["is_randomized_mac"])
        self.assertEqual(phone["device_type"], "Private / Mobile")


if __name__ == "__main__":
    unittest.main()
