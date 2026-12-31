#!/usr/bin/env python3
import importlib.util
import ipaddress
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).with_name("build-from-singbox.py")
spec = importlib.util.spec_from_file_location("build_from_singbox", SCRIPT)
builder = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(builder)

VERIFY_SCRIPT = Path(__file__).with_name("verify-honk.py")
verify_spec = importlib.util.spec_from_file_location("verify_honk", VERIFY_SCRIPT)
verifier = importlib.util.module_from_spec(verify_spec)
assert verify_spec and verify_spec.loader
verify_spec.loader.exec_module(verifier)

IMPORT_VERIFY_SCRIPT = Path(__file__).with_name("verify-singbox-import.py")
import_verify_spec = importlib.util.spec_from_file_location(
    "verify_singbox_import", IMPORT_VERIFY_SCRIPT
)
import_verifier = importlib.util.module_from_spec(import_verify_spec)
assert import_verify_spec and import_verify_spec.loader
import_verify_spec.loader.exec_module(import_verifier)


class SingBoxImportTests(unittest.TestCase):
    def test_final_category_names_are_normalized(self):
        self.assertEqual(builder.geo.output_category_code("merged-bilibili"), "bilibili")
        self.assertEqual(builder.geo.output_category_code("merged-telegram-ip", geoip=True), "telegram")
        self.assertEqual(builder.geo.output_category_code("cn", geoip=True), "cn")
        self.assertEqual(
            builder.category_code("geosite-geolocation-!cn.json", ("geosite-",)),
            "geolocation-!cn",
        )

    def test_geosite_parser_verification_does_not_require_cn(self):
        with patch.object(verifier, "run", side_effect=["GITHUB 1", "example.com"]):
            verifier.verify_geosite(Path("honk-tool"), Path("geosite.dat"))
        verifier.require_category([("CN", 1)], "CN", "geoip.dat")
        with self.assertRaises(RuntimeError):
            verifier.require_category([("GITHUB", 1)], "CN", "geoip.dat")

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

    def test_geosite_conversion_applies_private_lan_video_cn_priority(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixtures = {
                "geosite-private.json": [{"domain_suffix": ["private.test"]}],
                "geosite-lan.json": [{"domain_suffix": ["lan.test"]}],
                "geosite-video.json": [{"domain_suffix": ["video.test"]}],
                "geosite-cn.json": [{"domain": ["api.private.test", "api.lan.test", "api.video.test"], "domain_suffix": ["cn.test"]}],
                "geosite-google.json": [{"domain": ["cdn.video.test", "cdn.cn.test", "google.com"]}],
            }
            for filename, rules in fixtures.items():
                (root / filename).write_text(
                    json.dumps({"version": 4, "rules": rules}),
                    encoding="utf-8",
                )

            output = root / "geosite.dat"
            stats = builder.convert_geosite(root, output)
            parsed = builder.geo.read_geosite(output)

            self.assertEqual(stats["priority_overlaps_removed"], 5)
            self.assertEqual(
                {(kind, value) for kind, value, _ in parsed["private"]},
                {(builder.geo.T_DOMAIN, "private.test")},
            )
            self.assertEqual(
                {(kind, value) for kind, value, _ in parsed["lan"]},
                {(builder.geo.T_DOMAIN, "lan.test")},
            )
            self.assertEqual(
                {(kind, value) for kind, value, _ in parsed["video"]},
                {(builder.geo.T_DOMAIN, "video.test")},
            )
            self.assertEqual(
                {(kind, value) for kind, value, _ in parsed["cn"]},
                {(builder.geo.T_DOMAIN, "cn.test")},
            )
            self.assertEqual(
                {(kind, value) for kind, value, _ in parsed["google"]},
                {(builder.geo.T_FULL, "google.com")},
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
                "rules": [{"ip_cidr": ["8.8.8.0/24"]}]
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

    def test_pure_singbox_geosite_applies_core_overseas_protection_before_exclusion(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "geosite-cn.json").write_text(json.dumps({
                "version": 4,
                "rules": [{"domain": ["api.google.com", "safe.example.cn"]}],
            }), encoding="utf-8")
            (root / "geosite-google.json").write_text(json.dumps({
                "version": 4,
                "rules": [{"domain_suffix": ["google.com"]}],
            }), encoding="utf-8")
            output = root / "geosite.dat"

            stats = builder.convert_geosite(root, output, {"google"})
            parsed = builder.geo.read_geosite(output)

            self.assertNotIn("google", parsed)
            self.assertEqual(
                {(kind, value) for kind, value, _ in parsed["cn"]},
                {(builder.geo.T_FULL, "safe.example.cn")},
            )
            self.assertEqual(stats["core_overseas_entries_removed"], 1)

    def test_pure_singbox_geoip_applies_core_overseas_protection_before_exclusion(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "geoip-cn.json").write_text(json.dumps({
                "version": 4,
                "rules": [{"ip_cidr": ["8.8.8.0/24", "192.0.2.0/24"]}],
            }), encoding="utf-8")
            (root / "geoip-google.json").write_text(json.dumps({
                "version": 4,
                "rules": [{"ip_cidr": ["8.8.8.0/24"]}],
            }), encoding="utf-8")
            output = root / "geoip.dat"

            stats = builder.convert_geoip(root, output, {"google"})
            parsed = builder.geo.read_geoip(output)

            self.assertNotIn("google", parsed)
            self.assertEqual(
                parsed["cn"],
                [(bytes([192, 0, 2, 0]), 24)],
            )
            self.assertEqual(stats["protected_cn_networks_adjusted"], 1)

    def test_configured_categories_are_excluded_from_linked_conversion(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "geosite-cn.json").write_text(json.dumps({"version": 4, "rules": [{"domain_suffix": ["example.cn"]}]}), encoding="utf-8")
            (root / "geosite-fakeip-filter.json").write_text(json.dumps({"version": 4, "rules": [{"domain_suffix": ["fake.example"]}]}), encoding="utf-8")
            (root / "geoip-cn.json").write_text(json.dumps({"version": 4, "rules": [{"ip_cidr": ["203.0.113.0/24"]}]}), encoding="utf-8")
            (root / "geoip-fakeip-filter.json").write_text(json.dumps({"version": 4, "rules": [{"ip_cidr": ["198.51.100.0/24"]}]}), encoding="utf-8")
            sites_out, ips_out = root / "geosite.dat", root / "geoip.dat"
            site_stats = builder.convert_geosite(root, sites_out, {"fakeip-filter"})
            ip_stats = builder.convert_geoip(root, ips_out, {"fakeip-filter"})
            sites, ips = builder.geo.read_geosite(sites_out), builder.geo.read_geoip(ips_out)
            self.assertIn("cn", sites)
            self.assertNotIn("fakeip-filter", sites)
            self.assertIn("cn", ips)
            self.assertNotIn("fakeip-filter", ips)
            self.assertEqual(site_stats["excluded_files"], 1)
            self.assertEqual(ip_stats["excluded_files"], 1)

    def test_geosite_conversion_allows_missing_cn_and_keeps_other_priorities(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixtures = {
                "geosite-lan.json": [{"domain_suffix": ["lan.test"]}],
                "geosite-google.json": [{"domain": ["cdn.lan.test", "google.com"]}],
            }
            for filename, rules in fixtures.items():
                (root / filename).write_text(
                    json.dumps({"version": 4, "rules": rules}),
                    encoding="utf-8",
                )
            output = root / "geosite.dat"
            stats = builder.convert_geosite(root, output)
            parsed = builder.geo.read_geosite(output)
            self.assertNotIn("cn", parsed)
            self.assertEqual(stats["priority_overlaps_removed"], 1)
            self.assertEqual(parsed["lan"], [
                (builder.geo.T_DOMAIN, "lan.test", []),
            ])
            self.assertEqual(parsed["google"], [
                (builder.geo.T_FULL, "google.com", []),
            ])

    def test_geosite_conversion_uses_configured_priority_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixtures = {
                "geosite-cn.json": [{"domain_suffix": ["example.test"]}],
                "geosite-video.json": [{"domain": ["cdn.example.test"]}],
                "geosite-google.json": [{"domain": ["cdn.example.test", "google.com"]}],
            }
            for filename, rules in fixtures.items():
                (root / filename).write_text(
                    json.dumps({"version": 4, "rules": rules}),
                    encoding="utf-8",
                )
            output = root / "geosite.dat"
            priority = ("cn", "video")
            builder.convert_geosite(root, output, priority_categories=priority)
            parsed = builder.geo.read_geosite(output)
            self.assertEqual(parsed["video"], [])
            self.assertEqual(parsed["google"], [
                (builder.geo.T_FULL, "google.com", []),
            ])

    def test_geosite_exclusion_runs_before_priority(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "geosite-cn.json").write_text(json.dumps({
                "version": 4,
                "rules": [{"domain": ["cdn.cn.test"]}],
            }), encoding="utf-8")
            (root / "geosite-google.json").write_text(json.dumps({
                "version": 4,
                "rules": [{"domain": ["cdn.cn.test", "google.com"]}],
            }), encoding="utf-8")
            output = root / "geosite.dat"
            builder.convert_geosite(root, output, {"cn"})
            parsed = builder.geo.read_geosite(output)
            self.assertNotIn("cn", parsed)
            self.assertEqual(parsed["google"], [
                (builder.geo.T_FULL, "cdn.cn.test", []),
                (builder.geo.T_FULL, "google.com", []),
            ])

    def test_geosite_cn_exclusion_preserves_geolocation_fallback_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "geosite-cn.json").write_text(json.dumps({
                "version": 4,
                "rules": [{"domain_suffix": ["shared.example"]}],
            }), encoding="utf-8")
            (root / "geosite-geolocation-!cn.json").write_text(json.dumps({
                "version": 4,
                "rules": [{"domain": ["api.shared.example", "outside.example"]}],
            }), encoding="utf-8")
            output = root / "geosite.dat"

            builder.convert_geosite(root, output, {"cn"})
            parsed = builder.geo.read_geosite(output)

            self.assertNotIn("cn", parsed)
            self.assertEqual(
                {(kind, value) for kind, value, _ in parsed["geolocation-!cn"]},
                {
                    (builder.geo.T_FULL, "api.shared.example"),
                    (builder.geo.T_FULL, "outside.example"),
                },
            )

    def test_pure_singbox_geoip_conversion_enforces_minimum_cn_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "geoip-cn.json").write_text(json.dumps({
                "version": 4,
                "rules": [{"ip_cidr": ["192.0.2.0/24", "2001:db8::/32"]}],
            }), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "geoip:cn unexpectedly small"):
                builder.convert_geoip(
                    root, root / "geoip.dat", enforce_cn_minimum=True
                )

    def test_singbox_import_verifier_enforces_cn_minimum_and_samples(self):
        with self.assertRaisesRegex(ValueError, "geoip:cn unexpectedly small"):
            import_verifier.validate_cn_geoip({
                "cn": [(ipaddress.ip_address("192.0.2.0").packed, 24)],
            })

        entries = [
            (ipaddress.ip_address(value).packed, ipaddress.ip_address(value).max_prefixlen)
            for value in import_verifier.CN_IP_PROBES
        ]
        filler_start = int(ipaddress.IPv4Address("198.18.0.0"))
        filler_count = builder.geo.MIN_CN_GEOIP_ENTRIES + 10 - len(entries)
        entries.extend(
            (ipaddress.IPv4Address(filler_start + offset).packed, 32)
            for offset in range(filler_count)
        )
        import_verifier.validate_cn_geoip({"cn": entries})

        overseas_entry = (ipaddress.ip_address("8.8.8.8").packed, 32)
        with self.assertRaisesRegex(RuntimeError, "overseas IP wrongly included"):
            import_verifier.validate_cn_geoip({"cn": entries + [overseas_entry]})

        missing_ipv6 = ipaddress.ip_address("240e::1").packed
        without_ipv6 = [entry for entry in entries if entry[0] != missing_ipv6]
        with self.assertRaisesRegex(RuntimeError, "expected CN IP missing"):
            import_verifier.validate_cn_geoip({"cn": without_ipv6})

    def test_geoip_cn_remains_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "geoip-google.json").write_text(json.dumps({
                "version": 4,
                "rules": [{"ip_cidr": ["198.51.100.0/24"]}],
            }), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "requires geoip:cn"):
                builder.convert_geoip(root, root / "geoip.dat")

    def test_missing_geosite_input_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                builder.convert_geosite(Path(tmp), Path(tmp) / "geosite.dat")

    def test_geosite_import_rejects_unsupported_fields_instead_of_dropping_them(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "geosite-cn.json").write_text(json.dumps({
                "version": 4,
                "rules": [{"domain_suffix": ["example.cn"]}],
            }), encoding="utf-8")
            (root / "geosite-test.json").write_text(json.dumps({
                "version": 4,
                "rules": [{"process_name": ["app.example"]}],
            }), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unsupported geosite rule fields"):
                builder.convert_geosite(root, root / "geosite.dat")

    def test_geoip_import_rejects_unsupported_fields_instead_of_dropping_them(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "geoip-cn.json").write_text(json.dumps({
                "version": 4,
                "rules": [{"ip_cidr": ["192.0.2.0/24"]}],
            }), encoding="utf-8")
            (root / "geoip-test.json").write_text(json.dumps({
                "version": 4,
                "rules": [{"port": [443]}],
            }), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unsupported geoip rule fields"):
                builder.convert_geoip(root, root / "geoip.dat")


if __name__ == "__main__":
    unittest.main()
