#!/usr/bin/env python3
import tempfile
import ipaddress
import json
import sys
import unittest
from unittest.mock import patch
from pathlib import Path

import importlib.util

SCRIPT = Path(__file__).with_name("merge-native.py")
spec = importlib.util.spec_from_file_location("merge_native", SCRIPT)
builder = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(builder)


class NativeMergeTests(unittest.TestCase):
    def test_only_allowlisted_native_categories_are_merged_and_deduplicated(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base_site, native_site = root / "base-site.dat", root / "native-site.dat"
            base_ip, native_ip = root / "base-ip.dat", root / "native-ip.dat"
            builder.geo.write_geosite(base_site, {
                "cn": [(builder.geo.T_DOMAIN, "base.cn", [])],
                "base-only": [(builder.geo.T_FULL, "base.example", [])],
            })
            builder.geo.write_geosite(native_site, {
                "cn": [
                    (builder.geo.T_DOMAIN, "base.cn", []),
                    (builder.geo.T_DOMAIN, "native.cn", []),
                ],
                "native-only": [(builder.geo.T_FULL, "ignored.example", [])],
            })
            builder.geo.write_geoip(base_ip, {
                "cn": [(bytes([192, 0, 2, 0]), 25)],
                "base-only": [(bytes([198, 51, 100, 0]), 24)],
            })
            builder.geo.write_geoip(native_ip, {
                "cn": [
                    (bytes([192, 0, 2, 0]), 25),
                    (bytes([192, 0, 2, 128]), 25),
                ],
                "native-only": [(bytes([203, 0, 113, 0]), 24)],
            })

            builder.merge_geosite(base_site, native_site, {"cn"})
            builder.merge_geoip(base_ip, native_ip, {"cn"})
            sites = builder.geo.read_geosite(base_site)
            ips = builder.geo.read_geoip(base_ip)

            self.assertEqual(
                {(kind, value) for kind, value, _ in sites["cn"]},
                {(builder.geo.T_DOMAIN, "base.cn"), (builder.geo.T_DOMAIN, "native.cn")},
            )
            self.assertNotIn("native-only", sites)
            self.assertNotIn("native-only", ips)
            self.assertEqual(len(ips["cn"]), 1)
            self.assertEqual(ips["cn"][0][1], 24)

    def test_legacy_assets_source_is_not_imported_and_cn_keeps_resource_domain(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / "base.dat"
            native = root / "native.dat"
            selector = (builder.geo.T_DOMAIN, "static.asset.example")
            builder.geo.write_geosite(base, {
                "cn": [(selector[0], selector[1], [])],
            })
            builder.geo.write_geosite(native, {
                "assets": [(selector[0], selector[1], [])],
                "unused": [(builder.geo.T_DOMAIN, "ignored.example", [])],
                "cn": [(builder.geo.T_DOMAIN, "native-resource.example", [])],
            })

            # Only CN is allowlisted: legacy Assets entries are ignored while
            # resource domains from the native CN category are retained.
            builder.merge_geosite(base, native, {"cn"})
            sites = builder.geo.read_geosite(base)

            self.assertNotIn("assets", sites)
            self.assertNotIn("unused", sites)
            self.assertEqual(
                {(kind, value) for kind, value, _ in sites["cn"]},
                {selector, (builder.geo.T_DOMAIN, "native-resource.example")},
            )

    def test_hybrid_merge_keeps_cn_and_subtracts_geolocation_not_cn_overlap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / "base.dat"
            native = root / "native.dat"
            builder.geo.write_geosite(base, {
                "cn": [(builder.geo.T_DOMAIN, "base.example.com", [])],
                "geolocation-!cn": [
                    (builder.geo.T_FULL, "api.base.example.com", []),
                    (builder.geo.T_FULL, "keep.example", []),
                ],
            })
            builder.geo.write_geosite(native, {
                "cn": [(builder.geo.T_FULL, "native.example.com", [])],
                "overseas": [
                    (builder.geo.T_FULL, "native.example.com", []),
                    (builder.geo.T_FULL, "native-overseas.example", []),
                ],
            })

            stats = builder.merge_geosite(
                base,
                native,
                {"cn", "overseas"},
                {"overseas": "geolocation-!cn"},
            )
            sites = builder.geo.read_geosite(base)

            self.assertEqual(
                {(kind, value) for kind, value, _ in sites["cn"]},
                {
                    (builder.geo.T_DOMAIN, "base.example.com"),
                    (builder.geo.T_FULL, "native.example.com"),
                },
            )
            self.assertEqual(
                {(kind, value) for kind, value, _ in sites["geolocation-!cn"]},
                {
                    (builder.geo.T_FULL, "keep.example"),
                    (builder.geo.T_FULL, "native-overseas.example"),
                },
            )
            self.assertEqual(stats["geolocation_not_cn_entries_removed"], 2)

    def test_missing_allowlisted_native_category_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base, native = root / "base.dat", root / "native.dat"
            builder.geo.write_geosite(base, {"cn": []})
            builder.geo.write_geosite(native, {"other": []})
            with self.assertRaisesRegex(ValueError, "not found"):
                builder.merge_geosite(base, native, {"cn"})


    def test_native_categories_can_be_renamed_and_merged_into_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base_site, native_site = root / "base-site.dat", root / "native-site.dat"
            base_ip, native_ip = root / "base-ip.dat", root / "native-ip.dat"
            builder.geo.write_geosite(base_site, {
                "proxy": [(builder.geo.T_DOMAIN, "existing.example", [])],
            })
            builder.geo.write_geosite(native_site, {
                "overseas": [(builder.geo.T_DOMAIN, "native.example", [])],
                "unused": [(builder.geo.T_DOMAIN, "ignored.example", [])],
            })
            builder.geo.write_geoip(base_ip, {
                "proxy": [(bytes([192, 0, 2, 0]), 25)],
            })
            builder.geo.write_geoip(native_ip, {
                "overseas": [(bytes([198, 51, 100, 0]), 25)],
                "unused": [(bytes([203, 0, 113, 0]), 24)],
            })

            builder.merge_geosite(base_site, native_site, {"overseas"}, {"overseas": "proxy"})
            builder.merge_geoip(base_ip, native_ip, {"overseas"}, {"overseas": "proxy"})
            sites = builder.geo.read_geosite(base_site)
            ips = builder.geo.read_geoip(base_ip)

            self.assertEqual(
                {value for _, value, _ in sites["proxy"]},
                {"existing.example", "native.example"},
            )
            self.assertNotIn("overseas", sites)
            self.assertNotIn("unused", sites)
            self.assertEqual(len(ips["proxy"]), 2)
            self.assertNotIn("overseas", ips)
            self.assertNotIn("unused", ips)

            build_path = root / "BUILD.txt"
            build_path.write_text("hybrid build\n", encoding="utf-8")
            builder.geo.append_category_inventory(build_path, base_site, base_ip)
            inventory = build_path.read_text(encoding="utf-8")
            self.assertIn("geosite.dat：1 个分类", inventory)
            self.assertIn("  - proxy：2", inventory)
            self.assertIn("geoip.dat：2 个分类", inventory)
            self.assertIn("  - proxy：2", inventory)

    def test_rename_map_categories_are_validated(self):
        with self.assertRaisesRegex(ValueError, "must be an object"):
            builder.normalize_rename_map({"native_geosite_rename": ["overseas"]}, "native_geosite_rename")
        with self.assertRaisesRegex(ValueError, "non-empty target category name"):
            builder.normalize_rename_map({"native_geosite_rename": {"overseas": ""}}, "native_geosite_rename")


    def test_grouped_native_lists_and_rename_maps_are_read(self):
        config = {
            "native": {
                "geosite": ["bilibili"],
                "geoip": ["cn"],
                "rename": {
                    "geosite": {"chinamedia": "video"},
                    "geoip": {"lan": "private"},
                },
            },
            "exclude": {
                "categories": ["fakeip-filter"],
                "geosite": ["video"],
            },
        }
        self.assertEqual(
            builder.normalize_list(config, "native_geosite_categories"),
            {"bilibili"},
        )
        self.assertEqual(
            builder.normalize_list(config, "native_geoip_categories", geoip=True),
            {"cn"},
        )
        self.assertEqual(
            builder.normalize_rename_map(config, "native_geosite_rename"),
            {"chinamedia": "video"},
        )
        self.assertEqual(
            builder.normalize_rename_map(config, "native_geoip_rename", geoip=True),
            {"lan": "private"},
        )
        self.assertEqual(
            builder.normalize_list(config, "exclude_geosite_categories"),
            {"video"},
        )

    def test_consolidated_native_mapping_selects_and_renames_categories(self):
        config = {
            "native": {
                "geosite": {
                    "cn": None,
                    "lan": None,
                    "chinamedia": "video",
                    "overseas": "geolocation-!cn",
                },
                "geoip": {
                    "cn": None,
                    "lan": "private",
                },
            },
        }
        self.assertEqual(
            builder.normalize_list(config, "native_geosite_categories"),
            {"cn", "lan", "chinamedia", "overseas"},
        )
        self.assertEqual(
            builder.normalize_rename_map(config, "native_geosite_rename"),
            {"chinamedia": "video", "overseas": "geolocation-!cn"},
        )
        self.assertEqual(
            builder.normalize_list(config, "native_geoip_categories", geoip=True),
            {"cn", "lan"},
        )
        self.assertEqual(
            builder.normalize_rename_map(config, "native_geoip_rename", geoip=True),
            {"lan": "private"},
        )

    def test_custom_geoip_merges_without_requiring_native_category(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base_ip, native_ip = root / "base-ip.dat", root / "native-ip.dat"

            def packed(cidr):
                network = ipaddress.ip_network(cidr)
                return network.network_address.packed, network.prefixlen

            builder.geo.write_geoip(base_ip, {
                "private": [packed("10.0.0.0/8")],
            })
            builder.geo.write_geoip(native_ip, {
                "lan": [packed("172.16.0.0/12")],
            })
            custom = {
                "private": [
                    packed("100.64.0.0/10"),
                    packed("224.0.0.0/4"),
                    packed("255.255.255.255/32"),
                ],
            }

            builder.merge_geoip(
                base_ip, native_ip, {"lan"}, {"lan": "private"}, custom
            )
            result = builder.geo.read_geoip(base_ip)
            networks = {
                str(ipaddress.ip_network((ipaddress.ip_address(raw), prefix), strict=False))
                for raw, prefix in result["private"]
            }

            self.assertEqual(networks, {
                "10.0.0.0/8",
                "100.64.0.0/10",
                "172.16.0.0/12",
                "224.0.0.0/4",
                "255.255.255.255/32",
            })
            self.assertNotIn("lan", result)


    def test_hybrid_geosite_dedup_preserves_different_attributes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base, native = root / "base.dat", root / "native.dat"
            parent_attr, child_attr = b"region=parent", b"region=child"
            builder.geo.write_geosite(base, {"proxy": [
                (builder.geo.T_DOMAIN, "example.com", [parent_attr])
            ]})
            builder.geo.write_geosite(native, {"overseas": [
                (builder.geo.T_DOMAIN, "sub.example.com", [child_attr])
            ]})
            builder.merge_geosite(base, native, {"overseas"}, {"overseas": "proxy"})
            entries = builder.geo.read_geosite(base)["proxy"]
            self.assertEqual(
                {(kind, value, tuple(attrs)) for kind, value, attrs in entries},
                {
                    (builder.geo.T_DOMAIN, "example.com", (parent_attr,)),
                    (builder.geo.T_DOMAIN, "sub.example.com", (child_attr,)),
                },
            )

    def test_excluded_private_category_does_not_filter_remaining_categories(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / "base.dat"
            native = root / "native.dat"
            builder.geo.write_geosite(base, {
                "private": [
                    (builder.geo.T_DOMAIN, "private.test", []),
                ],
                "cn": [
                    (builder.geo.T_DOMAIN, "cn.test", []),
                ],
            })
            builder.geo.write_geosite(native, {
                "google": [
                    (builder.geo.T_FULL, "cdn.private.test", []),
                    (builder.geo.T_DOMAIN, "google.com", []),
                ],
            })

            builder.merge_geosite(
                base,
                native,
                {"google"},
                excluded_categories={"private"},
            )
            sites = builder.geo.read_geosite(base)

            self.assertNotIn("private", sites)
            self.assertEqual(sites["google"], [
                (builder.geo.T_DOMAIN, "google.com", []),
                (builder.geo.T_FULL, "cdn.private.test", []),
            ])

    def test_hybrid_merge_gives_custom_cn_priority_over_other_categories(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / "base.dat"
            native = root / "native.dat"
            custom_cn = [
                (builder.geo.T_DOMAIN, "mf.tzgm.cn"),
                (builder.geo.T_DOMAIN, "gvt1.com"),
                (builder.geo.T_DOMAIN, "xn--ngstr-lra8j.com"),
            ]
            builder.geo.write_geosite(base, {
                "cn": [
                    (builder.geo.T_DOMAIN, "tzgm.cn", []),
                    *[(kind, value, []) for kind, value in custom_cn],
                ],
            })
            builder.geo.write_geosite(native, {
                "cn": [],
                "google": [
                    (builder.geo.T_FULL, "api.tzgm.cn", []),
                    (builder.geo.T_DOMAIN, "gvt1.com", []),
                    (builder.geo.T_FULL, "redirector.gvt1.com", []),
                    (builder.geo.T_DOMAIN, "xn--ngstr-lra8j.com", []),
                    (builder.geo.T_FULL, "redirector.xn--ngstr-lra8j.com", []),
                    (builder.geo.T_DOMAIN, "google.com", []),
                ],
            })

            builder.merge_geosite(
                base,
                native,
                {"cn", "google"},
                custom_cn_entries=custom_cn,
            )
            sites = builder.geo.read_geosite(base)
            self.assertEqual(
                {(kind, value) for kind, value, _ in sites["cn"]},
                {
                    (builder.geo.T_DOMAIN, "tzgm.cn"),
                    (builder.geo.T_DOMAIN, "gvt1.com"),
                    (builder.geo.T_DOMAIN, "xn--ngstr-lra8j.com"),
                },
            )
            self.assertEqual(sites["google"], [
                (builder.geo.T_DOMAIN, "google.com", []),
            ])
            cn_trie = builder.geo.build_trie_from_entries([
                (kind, value) for kind, value, _ in sites["cn"]
            ])
            self.assertTrue(cn_trie.covered_by("mf.tzgm.cn"))

    def test_excluded_video_does_not_suppress_cn_or_lower_categories(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / "base.dat"
            native = root / "native.dat"
            builder.geo.write_geosite(base, {
                "private": [(builder.geo.T_DOMAIN, "private.test", [])],
                "lan": [(builder.geo.T_DOMAIN, "lan.test", [])],
                "video": [(builder.geo.T_DOMAIN, "video.test", [])],
                "cn": [
                    (builder.geo.T_FULL, "api.video.test", []),
                    (builder.geo.T_DOMAIN, "cn.test", []),
                ],
                "google": [
                    (builder.geo.T_FULL, "cdn.video.test", []),
                    (builder.geo.T_FULL, "cdn.cn.test", []),
                    (builder.geo.T_DOMAIN, "google.com", []),
                ],
            })
            builder.geo.write_geosite(native, {
                "unused": [(builder.geo.T_FULL, "unused.example", [])],
            })

            builder.merge_geosite(
                base, native, set(), excluded_categories={"video"}
            )
            sites = builder.geo.read_geosite(base)
            self.assertNotIn("video", sites)
            self.assertIn(
                (builder.geo.T_FULL, "api.video.test", []),
                sites["cn"],
            )
            self.assertEqual(sites["google"], [
                (builder.geo.T_DOMAIN, "google.com", []),
                (builder.geo.T_FULL, "cdn.video.test", []),
            ])

    def test_hybrid_merge_uses_configured_priority_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / "base.dat"
            native = root / "native.dat"
            builder.geo.write_geosite(base, {
                "cn": [(builder.geo.T_DOMAIN, "example.test", [])],
                "video": [(builder.geo.T_FULL, "cdn.example.test", [])],
                "google": [
                    (builder.geo.T_FULL, "cdn.example.test", []),
                    (builder.geo.T_DOMAIN, "google.com", []),
                ],
            })
            builder.geo.write_geosite(native, {
                "unused": [(builder.geo.T_FULL, "unused.example", [])],
            })

            builder.merge_geosite(
                base,
                native,
                set(),
                priority_categories=("cn", "video"),
            )
            sites = builder.geo.read_geosite(base)
            self.assertEqual(sites["video"], [])
            self.assertEqual(sites["google"], [
                (builder.geo.T_DOMAIN, "google.com", []),
            ])

    def test_hybrid_merge_enforces_private_lan_video_cn_priority(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / "base.dat"
            native = root / "native.dat"
            builder.geo.write_geosite(base, {
                "private": [
                    (builder.geo.T_DOMAIN, "private.test", []),
                ],
                "lan": [
                    (builder.geo.T_DOMAIN, "host.private.test", []),
                    (builder.geo.T_DOMAIN, "lan.test", []),
                ],
                "video": [
                    (builder.geo.T_DOMAIN, "host.private.test", []),
                    (builder.geo.T_DOMAIN, "host.lan.test", []),
                    (builder.geo.T_DOMAIN, "video.test", []),
                ],
                "cn": [
                    (builder.geo.T_DOMAIN, "host.private.test", []),
                    (builder.geo.T_DOMAIN, "host.lan.test", []),
                    (builder.geo.T_DOMAIN, "host.video.test", []),
                    (builder.geo.T_DOMAIN, "cn.test", []),
                ],
            })
            builder.geo.write_geosite(native, {
                "google": [
                    (builder.geo.T_FULL, "cdn.private.test", []),
                    (builder.geo.T_FULL, "cdn.lan.test", []),
                    (builder.geo.T_FULL, "cdn.video.test", []),
                    (builder.geo.T_FULL, "cdn.cn.test", []),
                    (builder.geo.T_DOMAIN, "google.com", []),
                ],
            })

            builder.merge_geosite(base, native, {"google"})
            sites = builder.geo.read_geosite(base)

            self.assertEqual(sites["private"], [
                (builder.geo.T_DOMAIN, "private.test", []),
            ])
            self.assertEqual(sites["lan"], [
                (builder.geo.T_DOMAIN, "lan.test", []),
            ])
            self.assertEqual(sites["video"], [
                (builder.geo.T_DOMAIN, "video.test", []),
            ])
            self.assertEqual(sites["cn"], [
                (builder.geo.T_DOMAIN, "cn.test", []),
            ])
            self.assertEqual(sites["google"], [
                (builder.geo.T_DOMAIN, "google.com", []),
            ])

    def test_hybrid_geosite_protection_uses_unmerged_core_category(self):
        mapping = {
            "cn": [
                (builder.geo.T_FULL, "api.apple.com", []),
                (builder.geo.T_FULL, "colab.research.google.com", []),
                (builder.geo.T_FULL, "api.openai.com", []),
                (builder.geo.T_REGEX, r"^api\.apple\.com$", []),
                (builder.geo.T_KEYWORD, "apple", []),
                (builder.geo.T_FULL, "safe.example.cn", []),
            ]
        }
        source = {
            "apple": [(builder.geo.T_DOMAIN, "apple.com", [])],
            "google": [(builder.geo.T_KEYWORD, "colab", [])],
            "openai": [(builder.geo.T_REGEX, r"^api\.openai\.com$", [])],
        }
        removed = builder.protect_cn_geosite(mapping, source)
        self.assertEqual(removed, 5)
        self.assertEqual(mapping["cn"], [
            (builder.geo.T_FULL, "safe.example.cn", []),
        ])

    def test_hybrid_merge_applies_core_overseas_protection_before_cn_supplements(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / "base-geosite.dat"
            native = root / "native-geosite.dat"
            builder.geo.write_geosite(base, {
                "cn": [
                    (builder.geo.T_FULL, "api.apple.com", []),
                    (builder.geo.T_FULL, "colab.research.google.com", []),
                    (builder.geo.T_FULL, "api.openai.com", []),
                    (builder.geo.T_REGEX, r"^api\.apple\.com$", []),
                    (builder.geo.T_KEYWORD, "apple", []),
                    (builder.geo.T_FULL, "safe.example.cn", []),
                ],
            })
            builder.geo.write_geosite(native, {
                "apple": [(builder.geo.T_DOMAIN, "apple.com", [])],
                "google": [(builder.geo.T_KEYWORD, "colab", [])],
                "openai": [(builder.geo.T_REGEX, r"^api\.openai\.com$", [])],
            })

            stats = builder.merge_geosite(
                base,
                native,
                set(),
                custom_cn_entries=[(builder.geo.T_FULL, "api.apple.com")],
            )
            sites = builder.geo.read_geosite(base)

            self.assertEqual(stats["core_overseas_entries_removed"], 5)
            self.assertEqual(
                {(kind, value) for kind, value, *_ in sites["cn"]},
                {(builder.geo.T_FULL, "api.apple.com"),
                 (builder.geo.T_FULL, "safe.example.cn")},
            )


    def test_hybrid_protection_uses_unmerged_native_core_categories(self):
        def packed(cidr):
            n = ipaddress.ip_network(cidr)
            return n.network_address.packed, n.prefixlen
        mapping = {"cn": [packed("17.8.0.0/16"), packed("1.1.1.0/24")]}
        source = {"apple": [packed("17.0.0.0/8")]}
        removed, touched = builder.protect_cn_geoip(mapping, source)
        self.assertEqual((removed, touched), (1, 1))
        result = [
            ipaddress.ip_network((ipaddress.ip_address(raw), prefix), strict=False)
            for raw, prefix in mapping["cn"]
        ]
        self.assertEqual(list(map(str, result)), ["1.1.1.0/24"])

    def test_post_merge_geosite_protects_overseas_across_domain_types(self):
        mapping = {
            "cn": [
                (builder.geo.T_DOMAIN, "google.com", []),
                (builder.geo.T_FULL, "api.google.com", []),
                (builder.geo.T_DOMAIN, "cn.example", []),
                (builder.geo.T_KEYWORD, "google.com", []),
            ],
            "google": [(builder.geo.T_FULL, "api.google.com", [])],
            "youtube": [(builder.geo.T_DOMAIN, "youtube.com", [])],
        }
        removed = builder.protect_cn_geosite(mapping)
        self.assertEqual(removed, 2)
        self.assertEqual(
            {(kind, value) for kind, value, *_ in mapping["cn"]},
            {
                (builder.geo.T_DOMAIN, "google.com"),
                (builder.geo.T_DOMAIN, "cn.example"),
            },
        )

    def test_post_merge_geoip_subtracts_overseas_networks_from_cn(self):
        def packed(cidr):
            network = ipaddress.ip_network(cidr)
            return network.network_address.packed, network.prefixlen

        mapping = {
            "cn": [packed("192.0.2.0/24"), packed("2001:db8::/32")],
            "google": [packed("192.0.2.64/26")],
            "telegram": [packed("2001:db8:1::/48")],
        }
        removed, touched = builder.protect_cn_geoip(mapping)
        self.assertEqual(removed, 2)
        self.assertEqual(touched, 2)
        cn = [
            ipaddress.ip_network((ipaddress.ip_address(raw), prefix), strict=False)
            for raw, prefix in mapping["cn"]
        ]
        overseas = [
            ipaddress.ip_network((ipaddress.ip_address(raw), prefix), strict=False)
            for code in ("google", "telegram")
            for raw, prefix in mapping[code]
        ]
        self.assertFalse(any(a.version == b.version and a.overlaps(b) for a in cn for b in overseas))
        self.assertTrue(any(net.version == 4 for net in cn))
        self.assertTrue(any(net.version == 6 for net in cn))



    def test_geosite_merge_preserves_case_variant_category_blocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base_site, native_site = root / "base-site.dat", root / "native-site.dat"

            builder.geo.write_geosite(base_site, {
                "proxy": [(builder.geo.T_DOMAIN, "base-lower.example", [])],
            })
            base_lower = base_site.read_bytes()
            builder.geo.write_geosite(base_site, {
                "PROXY": [(builder.geo.T_DOMAIN, "base-upper.example", [])],
            })
            base_upper = base_site.read_bytes()
            base_site.write_bytes(base_lower + base_upper)

            builder.geo.write_geosite(native_site, {
                "overseas": [(builder.geo.T_DOMAIN, "native-lower.example", [])],
            })
            native_lower = native_site.read_bytes()
            builder.geo.write_geosite(native_site, {
                "OVERSEAS": [(builder.geo.T_DOMAIN, "native-upper.example", [])],
            })
            native_upper = native_site.read_bytes()
            native_site.write_bytes(native_lower + native_upper)

            builder.merge_geosite(
                base_site, native_site, {"overseas"}, {"overseas": "proxy"}
            )
            result = builder.geo.read_geosite(base_site)
            self.assertEqual(
                {value for _, value, _ in result["proxy"]},
                {
                    "base-lower.example",
                    "base-upper.example",
                    "native-lower.example",
                    "native-upper.example",
                },
            )

    def test_hybrid_skips_geoip_source_when_renamed_target_is_excluded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scripts_dir = root / "honk" / "scripts"
            (root / "honk" / "geosite").mkdir(parents=True)
            (root / "honk" / "geoip").mkdir(parents=True)
            out_dir = root / "out"
            native_dir = root / "native"
            for path in (scripts_dir, out_dir, native_dir):
                path.mkdir(parents=True, exist_ok=True)

            def packed(cidr):
                network = ipaddress.ip_network(cidr)
                return network.network_address.packed, network.prefixlen

            builder.geo.write_geosite(out_dir / "geosite.dat", {
                "cn": [(builder.geo.T_DOMAIN, "safe.example.cn", [])],
                "google": [(builder.geo.T_DOMAIN, "google.com", [])],
            })
            builder.geo.write_geoip(out_dir / "geoip.dat", {
                "cn": [packed("192.0.2.0/24")],
            })
            builder.geo.write_geosite(native_dir / "geosite.dat", {
                "google": [(builder.geo.T_DOMAIN, "google.test", [])],
            })
            # The excluded renamed source is intentionally absent.
            builder.geo.write_geoip(native_dir / "geoip.dat", {})
            (native_dir / "BUILD.json").write_text(json.dumps({
                "schema_version": 1,
                "sources": {},
            }), encoding="utf-8")
            config_path = root / "config.json"
            config_path.write_text(json.dumps({
                "native_geosite_categories": ["google"],
                "native_geoip_categories": [],
                "native_geosite_rename": {},
                "native_geoip_rename": {"lan": "private"},
                "exclude_categories": ["private"],
            }), encoding="utf-8")

            argv = [
                "merge-native.py",
                "--native-dist", str(native_dir),
                "--out-dir", str(out_dir),
                "--config", str(config_path),
            ]
            with patch.object(builder, "HERE", scripts_dir):
                with patch.object(builder.geo, "load_custom_geoip", return_value={}):
                    with patch.object(sys, "argv", argv):
                        builder.main()

            self.assertNotIn("private", builder.geo.read_geoip(out_dir / "geoip.dat"))
            self.assertIn("google", builder.geo.read_geosite(out_dir / "geosite.dat"))

    def test_hybrid_main_applies_exclusions_after_all_sources_are_merged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            scripts_dir = root / "honk" / "scripts"
            geosite_dir = root / "honk" / "geosite"
            geoip_dir = root / "honk" / "geoip"
            out_dir = root / "out"
            native_dir = root / "native"
            for path in (scripts_dir, geosite_dir, geoip_dir, out_dir, native_dir):
                path.mkdir(parents=True, exist_ok=True)

            def packed(cidr):
                network = ipaddress.ip_network(cidr)
                return network.network_address.packed, network.prefixlen

            builder.geo.write_geosite(out_dir / "geosite.dat", {
                "cn": [
                    (builder.geo.T_DOMAIN, "safe.example.cn", []),
                    (builder.geo.T_DOMAIN, "shared.overlap.example", []),
                ],
                "blocked": [(builder.geo.T_DOMAIN, "base.blocked.example", [])],
            })
            builder.geo.write_geoip(out_dir / "geoip.dat", {
                "cn": [packed("192.0.2.0/24")],
                "blocked": [packed("192.0.2.0/25")],
            })
            builder.geo.write_geosite(native_dir / "geosite.dat", {
                "test-native": [
                    (builder.geo.T_DOMAIN, "native.example", []),
                    (builder.geo.T_DOMAIN, "shared.overlap.example", []),
                ],
                "blocked": [(builder.geo.T_DOMAIN, "native.blocked.example", [])],
            })
            builder.geo.write_geoip(native_dir / "geoip.dat", {
                "test-native": [packed("203.0.113.0/24")],
                "blocked": [packed("198.51.100.0/24")],
            })
            (geosite_dir / "blocked.txt").write_text(
                "suffix:custom.blocked.example\n", encoding="utf-8"
            )
            (native_dir / "BUILD.json").write_text(json.dumps({
                "schema_version": 1,
                "sources": {
                    "来源A": {
                        "domain_entries": 10,
                        "cn_geoip_cidrs": 5,
                        "total_entries": 15,
                    },
                    "来源B": {
                        "domain_entries": 0,
                        "cn_geoip_cidrs": 3,
                        "total_entries": 3,
                    },
                },
            }), encoding="utf-8")
            config_path = root / "config.json"
            config_path.write_text(json.dumps({
                "native_geosite_categories": ["test-native", "blocked"],
                "native_geoip_categories": ["test-native", "blocked"],
                "native_geosite_rename": {},
                "native_geoip_rename": {},
                "exclude_categories": ["blocked"],
            }), encoding="utf-8")

            argv = [
                "merge-native.py",
                "--native-dist", str(native_dir),
                "--out-dir", str(out_dir),
                "--config", str(config_path),
            ]
            with patch.object(builder, "HERE", scripts_dir):
                with patch.object(builder.geo, "load_custom_geoip", return_value={}):
                    with patch.object(sys, "argv", argv):
                        builder.main()

            sites = builder.geo.read_geosite(out_dir / "geosite.dat")
            ips = builder.geo.read_geoip(out_dir / "geoip.dat")
            self.assertNotIn("blocked", sites)
            self.assertNotIn("blocked", ips)
            self.assertIn("cn", sites)
            self.assertIn("cn", ips)
            summary = (out_dir / "BUILD.txt").read_text(encoding="utf-8")
            self.assertIn("构建模式：混合（sing-box 基础规则 + 原生分类）", summary)
            self.assertIn("【原生来源贡献】", summary)
            self.assertIn("- 来源A：15", summary)
            self.assertIn("- 来源B：3", summary)
            self.assertNotIn("原始条目", summary)
            self.assertNotIn("下载成功", summary)
            self.assertNotIn("有效 8 条", summary)
            self.assertNotIn("跨分类重叠检查", summary)
            self.assertIn(
                "配置排除：GeoSite blocked；GeoIP blocked",
                summary,
            )
            self.assertIn(
                "本次合并移除：GeoSite 1 个，GeoIP 1 个分类",
                summary,
            )
            self.assertIn("geosite.dat：2 个分类", summary)
            self.assertIn("geoip.dat：2 个分类", summary)

    def test_geosite_cn_exclusion_does_not_remove_geoip_cn(self):
        sites = {
            "cn": [(builder.geo.T_DOMAIN, "example.cn", [])],
            "google": [(builder.geo.T_DOMAIN, "google.com", [])],
        }
        ips = {
            "cn": [(bytes([192, 0, 2, 0]), 24)],
        }

        removed = builder.remove_excluded_categories(sites, {"cn"})
        builder.remove_excluded_categories(ips, set(), required_category="cn")

        self.assertEqual(removed, 1)
        self.assertNotIn("cn", sites)
        self.assertIn("google", sites)
        self.assertIn("cn", ips)



    def test_global_cn_exclusion_still_protects_required_geoip_cn(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = root / "base-geoip.dat"
            native = root / "native-geoip.dat"
            builder.geo.write_geoip(base, {
                "cn": [(bytes([192, 0, 2, 0]), 24)],
            })
            builder.geo.write_geoip(native, {})

            with self.assertRaisesRegex(ValueError, "required geoip:cn"):
                builder.merge_geoip(
                    base,
                    native,
                    set(),
                    excluded_categories={"cn"},
                )


    def test_protected_geoip_categories_include_apple(self):
        self.assertIn("apple", builder.PROTECTED_GEOIP_CATEGORIES)


    def test_hybrid_native_reader_selects_merge_and_protection_categories_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base_site, native_site = root / "base-site.dat", root / "native-site.dat"
            base_ip, native_ip = root / "base-ip.dat", root / "native-ip.dat"

            protected_sites = {
                code: [] for code in builder.geo.CORE_OVERSEAS_PROTECT_CATEGORIES
            }
            native_sites = {
                "cn": [(builder.geo.T_DOMAIN, "native.cn", [])],
                **protected_sites,
                "unused": [(builder.geo.T_DOMAIN, "ignored.example", [])],
            }
            builder.geo.write_geosite(base_site, {
                "cn": [(builder.geo.T_DOMAIN, "base.cn", [])],
            })
            builder.geo.write_geosite(native_site, native_sites)

            protected_ips = {code: [] for code in builder.PROTECTED_GEOIP_CATEGORIES}
            native_ips = {
                "cn": [(bytes([192, 0, 2, 0]), 24)],
                **protected_ips,
                "unused": [(bytes([203, 0, 113, 0]), 24)],
            }
            builder.geo.write_geoip(base_ip, {
                "cn": [(bytes([198, 51, 100, 0]), 24)],
            })
            builder.geo.write_geoip(native_ip, native_ips)

            original_read_site = builder.geo.read_geosite
            original_read_ip = builder.geo.read_geoip
            with patch.object(builder.geo, "read_geosite", wraps=original_read_site) as read_site:
                with patch.object(builder.geo, "read_geoip", wraps=original_read_ip) as read_ip:
                    builder.merge_geosite(base_site, native_site, {"cn"})
                    builder.merge_geoip(base_ip, native_ip, {"cn"})

            self.assertEqual(
                read_site.call_args_list[1].kwargs["categories"],
                {"cn"} | set(builder.geo.CORE_OVERSEAS_PROTECT_CATEGORIES),
            )
            self.assertEqual(
                read_ip.call_args_list[1].kwargs["categories"],
                {"cn"} | builder.PROTECTED_GEOIP_CATEGORIES,
            )
            self.assertNotIn("unused", builder.geo.read_geosite(base_site))
            self.assertNotIn("unused", builder.geo.read_geoip(base_ip))

if __name__ == "__main__":
    unittest.main()
