#!/usr/bin/env python3
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("build-from-singbox.py")
spec = importlib.util.spec_from_file_location("build_from_singbox", SCRIPT)
builder = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(builder)


class SingBoxImportTests(unittest.TestCase):
    def test_final_category_names_are_normalized(self):
        self.assertEqual(builder.geo.output_category_code("merged-bilibili"), "bilibili")
        self.assertEqual(builder.geo.output_category_code("merged-telegram-ip", geoip=True), "telegram")
        self.assertEqual(builder.geo.output_category_code("cn", geoip=True), "cn")

    def test_geosite_categories_and_domain_types_are_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "geosite-ai.json").write_text(json.dumps({
                "version": 4,
                "rules": [{
                    "domain": ["api.example.com"],
                    "domain_suffix": ["example.net"],
                    "domain_keyword": ["keyword"],
                    "domain_regex": ["^regex[0-9]+\\.example$"]
                }]
            }), encoding="utf-8")
            (root / "geositeip-test.json").write_text(json.dumps({
                "version": 4,
                "rules": [{"domain": ["combined.example.org"]}]
            }), encoding="utf-8")
            (root / "geosite-geosite-cn.json").write_text(json.dumps({
                "version": 4,
                "rules": [{"domain_suffix": ["cn.example"]}]
            }), encoding="utf-8")
            (root / "geosite-merged-bilibili.json").write_text(json.dumps({
                "version": 4,
                "rules": [{"domain_suffix": ["bilibili.com"]}]
            }), encoding="utf-8")
            output = root / "geosite.dat"
            stats = builder.convert_geosite(root, output)
            parsed = builder.geo.read_geosite(output)
            self.assertEqual(stats["files"], 4)
            self.assertIn("cn", parsed)
            self.assertNotIn("geosite-cn", parsed)
            self.assertIn("test", parsed)
            self.assertIn("bilibili", parsed)
            self.assertNotIn("merged-bilibili", parsed)
            self.assertEqual(
                {kind for kind, _, _ in parsed["ai"]},
                {builder.geo.T_FULL, builder.geo.T_DOMAIN, builder.geo.T_KEYWORD, builder.geo.T_REGEX},
            )

    def test_geoip_aggregates_ipv4_and_ipv6_in_same_category(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "geoip-cn.json").write_text(json.dumps({
                "version": 4,
                "rules": [{"ip_cidr": ["192.0.2.0/25", "192.0.2.128/25", "2001:db8::/33", "2001:db8:8000::/33"]}]
            }), encoding="utf-8")
            (root / "geositeip-test.json").write_text(json.dumps({
                "version": 4,
                "rules": [{"ip_cidr": ["198.51.100.0/24"]}]
            }), encoding="utf-8")
            (root / "geoip-geoip-cn.json").write_text(json.dumps({
                "version": 4,
                "rules": [{"ip_cidr": ["203.0.113.0/24"]}]
            }), encoding="utf-8")
            (root / "geoip-merged-telegram-ip.json").write_text(json.dumps({
                "version": 4,
                "rules": [{"ip_cidr": ["192.0.2.0/24"]}]
            }), encoding="utf-8")
            output = root / "geoip.dat"
            stats = builder.convert_geoip(root, output)
            parsed = builder.geo.read_geoip(output)
            self.assertEqual(stats["files"], 4)
            self.assertIn("cn", parsed)
            self.assertNotIn("geoip-cn", parsed)
            self.assertIn("test", parsed)
            self.assertIn("telegram", parsed)
            self.assertNotIn("merged-telegram-ip", parsed)
            self.assertEqual(len(parsed["cn"]), 3)
            self.assertEqual({prefix for _, prefix in parsed["cn"]}, {24, 32})

    def test_missing_geosite_input_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                builder.convert_geosite(Path(tmp), Path(tmp) / "geosite.dat")


if __name__ == "__main__":
    unittest.main()
