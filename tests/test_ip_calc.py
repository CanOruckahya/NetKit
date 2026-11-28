"""Unit tests for NetKit IPv4, IPv6, VLSM, Supernet, Splitter, Range, Converter & Bandwidth."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from netkit.core import ip_calc


class TestIPCalc(unittest.TestCase):
    def test_ipv4_subnet_24(self) -> None:
        res = ip_calc.calc_ipv4_subnet("192.168.1.0/24")
        self.assertEqual(res["network"], "192.168.1.0")
        self.assertEqual(res["broadcast"], "192.168.1.255")
        self.assertEqual(res["netmask"], "255.255.255.0")
        self.assertEqual(res["wildcard"], "0.0.0.255")
        self.assertEqual(res["first_usable"], "192.168.1.1")
        self.assertEqual(res["last_usable"], "192.168.1.254")
        self.assertEqual(res["total_ips"], 256)
        self.assertEqual(res["usable_hosts"], 254)
        self.assertEqual(res["ip_class"], "C")
        self.assertTrue(res["is_private"])
        self.assertEqual(res["private_type"], "RFC 1918")
        self.assertEqual(res["network_hex"], "0xC0A80100")
        self.assertEqual(res["netmask_hex"], "0xFFFFFF00")

    def test_ipv4_subnet_separate_mask_and_edge_prefixes(self) -> None:
        res = ip_calc.calc_ipv4_subnet("10.10.10.5", "255.255.255.252")
        self.assertEqual(res["cidr"], "10.10.10.4/30")
        self.assertEqual(res["usable_hosts"], 2)

        res31 = ip_calc.calc_ipv4_subnet("10.0.0.0/31")
        self.assertEqual(res31["usable_hosts"], 2)
        self.assertEqual(res31["first_usable"], "10.0.0.0")
        self.assertEqual(res31["last_usable"], "10.0.0.1")

        res32 = ip_calc.calc_ipv4_subnet("8.8.8.8/32")
        self.assertEqual(res32["usable_hosts"], 1)
        self.assertFalse(res32["is_private"])

        with self.assertRaises(ValueError):
            ip_calc.calc_ipv4_subnet("999.999.1.1/24")

    def test_ipv6_subnet_and_eui64(self) -> None:
        res = ip_calc.calc_ipv6_subnet("2001:db8::/48", new_prefix=64, mac_for_eui64="00:11:22:33:44:55")
        self.assertEqual(res["prefixlen"], 48)
        self.assertEqual(res["power_of_2"], "2^80")
        self.assertIn("Documentation", res["scope"])
        self.assertEqual(len(res["subnets"]), 64)
        self.assertTrue(res["subnets_truncated"])
        self.assertEqual(res["eui64_interface_id"], "0211:22ff:fe33:4455")
        self.assertEqual(res["eui64_address"], "2001:db8::211:22ff:fe33:4455")

    def test_vlsm_screenshot_example_and_overflow(self) -> None:
        reqs = [
            {"name": "Yönetim", "hosts": 50},
            {"name": "Muhasebe", "hosts": 25},
            {"name": "Sunucular", "hosts": 10},
            {"name": "Bağlantı", "hosts": 2},
        ]
        res = ip_calc.calc_vlsm("192.168.1.0/24", reqs)
        allocs = res["allocations"]
        self.assertEqual(len(allocs), 4)
        self.assertEqual(allocs[0]["cidr"], "192.168.1.0/26")
        self.assertEqual(allocs[1]["cidr"], "192.168.1.64/27")
        self.assertEqual(allocs[2]["cidr"], "192.168.1.96/28")
        self.assertEqual(allocs[3]["cidr"], "192.168.1.112/30")
        self.assertEqual(res["used_space"], 64 + 32 + 16 + 4)

        with self.assertRaises(ValueError):
            ip_calc.calc_vlsm("192.168.1.0/28", [{"name": "TooBig", "hosts": 30}])

    def test_supernet_and_splitter(self) -> None:
        sup = ip_calc.calc_supernet(["192.168.0.0/24", "192.168.1.0/24"])
        self.assertEqual(sup["collapsed"], ["192.168.0.0/23"])
        self.assertEqual(sup["spanning_supernet"], "192.168.0.0/23")

        sp = ip_calc.split_subnet("192.168.1.0/24", "count", 4)
        self.assertEqual(sp["new_prefix"], 26)
        self.assertEqual(sp["total_subnets"], 4)
        self.assertEqual(sp["hosts_per_subnet"], 62)

        sp_p = ip_calc.split_subnet("10.0.0.0/8", "prefix", 24)
        self.assertTrue(sp_p["truncated"])
        self.assertEqual(len(sp_p["subnets"]), 256)

    def test_range_converter_cidr_table_and_bandwidth(self) -> None:
        r2c = ip_calc.calc_ip_range("range_to_cidr", start_ip="192.168.1.0", end_ip="192.168.1.255")
        self.assertEqual(r2c["cidrs"], ["192.168.1.0/24"])
        self.assertEqual(r2c["total_ips"], 256)

        chk = ip_calc.calc_ip_range("check_ip", ip="192.168.1.50", cidr="192.168.1.0/24")
        self.assertTrue(chk["in_subnet"])
        self.assertEqual(chk["role"], "Usable Host")

        conv = ip_calc.convert_ip("192.168.1.1")
        self.assertEqual(conv["hex"], "0xC0A80101")
        self.assertEqual(conv["ipv6_mapped"], "::ffff:192.168.1.1")
        self.assertEqual(conv["reverse_ptr"], "1.1.168.192.in-addr.arpa")
        self.assertEqual(ip_calc.convert_ip("0xC0A80101")["ipv4"], "192.168.1.1")
        self.assertEqual(ip_calc.convert_ip("3232235777")["ipv4"], "192.168.1.1")

        table = ip_calc.get_cidr_table()
        self.assertEqual(len(table), 33)
        self.assertEqual(table[24]["netmask"], "255.255.255.0")

        bw = ip_calc.calc_bandwidth("convert", {"value": 100, "unit": "Mbps"})
        self.assertAlmostEqual(bw["values"]["Gbps"], 0.1)

        tr = ip_calc.calc_bandwidth("transfer", {"size": 1, "size_unit": "GB", "speed": 100, "speed_unit": "Mbps", "overhead_pct": 0})
        self.assertGreater(tr["seconds"], 80)

        bdp = ip_calc.calc_bandwidth("bdp", {"bandwidth_mbps": 1000, "rtt_ms": 50})
        self.assertGreater(bdp["bdp_mb"], 5.0)


if __name__ == "__main__":
    unittest.main()
