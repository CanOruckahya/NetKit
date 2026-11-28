"""Unit tests for DNS Wire Codec, SPF/DMARC Parsers, MAC/WoL & HTTP Security Audit."""

from __future__ import annotations

import socket
import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from netkit.core import dns_wire, mac_wol, web_sec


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


if __name__ == "__main__":
    unittest.main()
