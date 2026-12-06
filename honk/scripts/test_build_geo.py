#!/usr/bin/env python3
import importlib.util
import ipaddress
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("build-geo.py")
spec = importlib.util.spec_from_file_location("honk_build_geo_native", SCRIPT)
geo = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(geo)


class NativeGeoSiteOutputTests(unittest.TestCase):
    def test_merges_two_and_three_field_entries_after_category_normalization(self):
        attr_a = b"attr-a"
        attr_b = b"attr-b"
        result = geo.merge_geosite_categories([
            ("CN", [(geo.T_DOMAIN, "example.cn")]),
            ("merged-cn", [(geo.T_DOMAIN, "example.cn", [attr_a]),
                           (geo.T_FULL, "www.example.cn")]),
            ("merged-BILIBILI", [(geo.T_DOMAIN, "bilibili.com", [attr_b])]),
        ])
        self.assertEqual(set(result), {"cn", "bilibili"})
        self.assertEqual(result["cn"], [
            (geo.T_DOMAIN, "example.cn", [attr_a]),
            (geo.T_FULL, "www.example.cn", []),
        ])
        self.assertEqual(result["bilibili"], [
            (geo.T_DOMAIN, "bilibili.com", [attr_b]),
        ])

    def test_category_inventory_lists_actual_dat_categories(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            site_path, ip_path, build_path = root / "geosite.dat", root / "geoip.dat", root / "BUILD.txt"
            geo.write_geosite(site_path, {"proxy": [], "cn": []})
            geo.write_geoip(ip_path, {"private": [], "cn": []})
            build_path.write_text("build summary\n", encoding="utf-8")

            geo.append_category_inventory(build_path, site_path, ip_path)
            content = build_path.read_text(encoding="utf-8")

            self.assertIn("geosite.dat (2):\n  - cn\n  - proxy", content)
            self.assertIn("geoip.dat (2):\n  - cn\n  - private", content)

    def test_rejects_invalid_geosite_entry_shape(self):
        with self.assertRaisesRegex(ValueError, "expected 2 or 3 fields"):
            geo.merge_geosite_categories([("test", [(geo.T_DOMAIN,)])])


class CustomGeoIPLoadingTests(unittest.TestCase):
    def test_loads_and_collapses_custom_ipv4_networks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "private.txt").write_text(
                "# special ranges\n"
                "100.64.0.0/10\n"
                "100.64.0.0/11\n"
                "224.0.0.0/4\n"
                "255.255.255.255/32\n",
                encoding="utf-8",
            )

            loaded = geo.load_custom_geoip(root)
            networks = {
                str(ipaddress.ip_network((ipaddress.ip_address(raw), prefix), strict=False))
                for raw, prefix in loaded["private"]
            }

            self.assertEqual(
                networks,
                {"100.64.0.0/10", "224.0.0.0/4", "255.255.255.255/32"},
            )

    def test_loads_single_label_private_suffixes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "private.txt").write_text(
                "suffix:lan\n"
                "suffix:localdomain\n"
                "suffix:localhost\n",
                encoding="utf-8",
            )

            loaded = geo.load_custom_geosite(root)
            self.assertEqual(
                [value for kind, value in loaded["private"]],
                ["lan", "localdomain", "localhost"],
            )

    def test_invalid_custom_cidr_fails_with_source_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "private.txt").write_text("not-a-cidr\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, r"private\.txt:1: invalid IP network"):
                geo.load_custom_geoip(root)


if __name__ == "__main__":
    unittest.main()
