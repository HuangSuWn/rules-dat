#!/usr/bin/env python3
import importlib.util
import ipaddress
import json
import tempfile
import unittest
from unittest import mock
from pathlib import Path

SCRIPT = Path(__file__).with_name("build-geo.py")
spec = importlib.util.spec_from_file_location("honk_build_geo_native", SCRIPT)
geo = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(geo)


class NativeGeoSiteOutputTests(unittest.TestCase):
    def test_geoip_single_source_category_skips_redundant_collapse(self):
        entries = [
            (bytes([10, 0, 0, 0]), 24),
            (bytes([10, 0, 2, 0]), 24),
        ]
        with mock.patch.object(
            geo, "collapse_networks",
            side_effect=AssertionError("single-source compiled category must not be collapsed again"),
        ):
            result, collapsed_count, reused_count = geo.merge_geoip_categories([
                ("GOOGLE", entries),
            ])
        self.assertEqual(collapsed_count, 0)
        self.assertEqual(reused_count, 1)
        self.assertEqual(result, {"google": entries})

    def test_geoip_multi_source_category_is_collapsed_after_merge(self):
        result, collapsed_count, reused_count = geo.merge_geoip_categories([
            ("CN", [(bytes([10, 0, 0, 0]), 25)]),
            ("merged-CN", [(bytes([10, 0, 0, 128]), 25)]),
        ])
        self.assertEqual(collapsed_count, 1)
        self.assertEqual(reused_count, 0)
        self.assertEqual(
            result["cn"],
            [(bytes([10, 0, 0, 0]), 24)],
        )

    def test_geoip_single_source_sibling_networks_are_still_collapsed(self):
        result, collapsed_count, reused_count = geo.merge_geoip_categories([
            ("CN", [
                (bytes([10, 0, 0, 0]), 25),
                (bytes([10, 0, 0, 128]), 25),
            ]),
        ])
        self.assertEqual(collapsed_count, 1)
        self.assertEqual(reused_count, 0)
        self.assertEqual(result["cn"], [(bytes([10, 0, 0, 0]), 24)])

    def test_geoip_single_source_overlapping_entries_are_normalized(self):
        result, collapsed_count, reused_count = geo.merge_geoip_categories([
            ("CN", [
                (bytes([10, 0, 0, 0]), 24),
                (bytes([10, 0, 0, 0]), 25),
            ]),
        ])
        self.assertEqual(collapsed_count, 1)
        self.assertEqual(reused_count, 0)
        self.assertEqual(result["cn"], [(bytes([10, 0, 0, 0]), 24)])

    def test_geoip_empty_single_source_category_is_preserved(self):
        result, collapsed_count, reused_count = geo.merge_geoip_categories([
            ("EMPTY", []),
        ])
        self.assertEqual(collapsed_count, 0)
        self.assertEqual(reused_count, 1)
        self.assertEqual(result, {"empty": []})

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

    def test_category_inventory_lists_each_category_and_its_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            site_path, ip_path, build_path = root / "geosite.dat", root / "geoip.dat", root / "BUILD.txt"
            geo.write_geosite(site_path, {
                "proxy": [(geo.T_DOMAIN, "example.com", [])],
                "cn": [],
            })
            geo.write_geoip(ip_path, {
                "private": [(bytes([10, 0, 0, 0]), 8)],
                "cn": [],
            })
            build_path.write_text("build summary\n", encoding="utf-8")

            geo.append_category_inventory(build_path, site_path, ip_path)
            content = build_path.read_text(encoding="utf-8")

            self.assertIn("geosite.dat：2 个分类", content)
            self.assertIn("  - cn：0", content)
            self.assertIn("  - proxy：1", content)
            self.assertIn("geoip.dat：2 个分类", content)
            self.assertIn("  - cn：0", content)
            self.assertIn("  - private：1", content)

    def test_category_inventory_reuses_supplied_in_memory_counts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_path = root / "BUILD.txt"
            build_path.write_text("build summary\\n", encoding="utf-8")

            geo.append_category_inventory(
                build_path,
                root / "missing-geosite.dat",
                root / "missing-geoip.dat",
                geosite_counts={"cn": 4, "proxy": 2},
                geoip_counts={"cn": 3, "private": 1},
            )
            content = build_path.read_text(encoding="utf-8")

            self.assertIn("geosite.dat：2 个分类", content)
            self.assertIn("  - cn：4", content)
            self.assertIn("  - proxy：2", content)
            self.assertIn("geoip.dat：2 个分类", content)
            self.assertIn("  - cn：3", content)
            self.assertIn("  - private：1", content)

    def test_rejects_invalid_geosite_entry_shape(self):
        with self.assertRaisesRegex(ValueError, "expected 2 or 3 fields"):
            geo.merge_geosite_categories([("test", [(geo.T_DOMAIN,)])])

    def test_final_geosite_dedup_removes_child_suffix_and_preserves_parent_attributes(self):
        attr = b"attr-cn"
        result, stats = geo.deduplicate_geosite_entries([
            (geo.T_DOMAIN, "example.com", [attr]),
            (geo.T_DOMAIN, "sub.example.com", [attr]),
            (geo.T_FULL, "www.example.com", [attr]),
            (geo.T_FULL, "other.example", [attr]),
        ])
        self.assertEqual(result, [
            (geo.T_DOMAIN, "example.com", [attr]),
            (geo.T_FULL, "other.example", [attr]),
        ])
        self.assertEqual(stats["subsumed"], 2)

    def test_final_geosite_dedup_does_not_cross_attribute_boundaries(self):
        parent_attr = b"attr-parent"
        child_attr = b"attr-child"
        result, _ = geo.deduplicate_geosite_entries([
            (geo.T_DOMAIN, "example.com", [parent_attr]),
            (geo.T_DOMAIN, "sub.example.com", [child_attr]),
        ])
        self.assertEqual(result, [
            (geo.T_DOMAIN, "example.com", [parent_attr]),
            (geo.T_DOMAIN, "sub.example.com", [child_attr]),
        ])

    def test_final_geosite_dedup_unions_attributes_for_normalized_exact_entries(self):
        attr_a = b"attr-a"
        attr_b = b"attr-b"
        result, stats = geo.deduplicate_geosite_entries([
            (geo.T_DOMAIN, ".Example.COM.", [attr_a]),
            (geo.T_DOMAIN, "example.com", [attr_b]),
        ])
        self.assertEqual(result, [
            (geo.T_DOMAIN, "example.com", sorted([attr_a, attr_b])),
        ])
        self.assertEqual(stats["duplicate"], 1)


class CoreOverseasProtectionTests(unittest.TestCase):
    def test_core_protection_catalog_includes_critical_services_but_not_emby(self):
        protected = set(geo.CORE_OVERSEAS_PROTECT_CATEGORIES)
        self.assertTrue({"googlefcm", "steam", "apple", "microsoft"} <= protected)
        self.assertNotIn("emby", protected)

    def test_core_protection_excludes_suffix_and_exact_keyword_without_boundary_overreach(self):
        category_entries = {
            category: [] for category in geo.CORE_OVERSEAS_PROTECT_CATEGORIES
        }
        category_entries["steam"] = [
            (geo.T_DOMAIN, "steampowered.com"),
        ]
        category_entries["googlefcm"] = [
            (geo.T_KEYWORD, "mtalk.google"),
        ]
        extra_domains = [(geo.T_DOMAIN, "protected.example")]
        protected = geo.build_core_overseas_protection(category_entries, extra_domains)
        protected_set = set(protected)
        protected_trie = geo.build_trie_from_entries(protected)

        result, stats = geo.dedup_domains(
            [
                (geo.T_DOMAIN, "steampowered.com"),
                (geo.T_FULL, "api.steampowered.com"),
                (geo.T_FULL, "notsteampowered.com"),
                (geo.T_KEYWORD, "mtalk.google"),
                (geo.T_DOMAIN, "protected.example"),
                (geo.T_FULL, "other.example"),
            ],
            exclude_domains=protected_set,
            exclude_trie=protected_trie,
        )

        self.assertEqual(
            result,
            [
                (geo.T_FULL, "notsteampowered.com"),
                (geo.T_FULL, "other.example"),
            ],
        )
        self.assertEqual(stats["excluded"], 4)


class CustomGeoSiteLoadingTests(unittest.TestCase):
    def test_loads_all_supported_custom_rule_types(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pattern = r"^api\.[a-z]+\.example\.com$"
            (root / "video.txt").write_text(
                "# custom video selectors\n"
                "suffix:Example.COM.\n"
                "full:API.Example.COM.\n"
                "keyword:MiXeDVideo\n"
                f"regex:{pattern}\n",
                encoding="utf-8",
            )

            loaded = geo.load_custom_geosite(root)

            self.assertEqual(
                loaded["video"],
                [
                    (geo.T_DOMAIN, "example.com"),
                    (geo.T_FULL, "api.example.com"),
                    (geo.T_KEYWORD, "mixedvideo"),
                    (geo.T_REGEX, pattern),
                ],
            )

    def test_suffix_syntax_remains_backward_compatible(self):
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
                loaded["private"],
                [
                    (geo.T_DOMAIN, "lan"),
                    (geo.T_DOMAIN, "localdomain"),
                    (geo.T_DOMAIN, "localhost"),
                ],
            )

    def test_regex_accepts_colons_inside_pattern(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pattern = r"^service:443$"
            (root / "test.txt").write_text(
                f"regex:{pattern}\n",
                encoding="utf-8",
            )
            self.assertEqual(
                geo.load_custom_geosite(root)["test"],
                [(geo.T_REGEX, pattern)],
            )

    def test_invalid_custom_geosite_rule_fails_with_source_line(self):
        invalid_rules = (
            ("suffix:", "invalid suffix domain"),
            ("full:not a domain", "invalid full domain"),
            ("keyword:", "invalid domain keyword"),
            ("keyword:two words", "invalid domain keyword"),
            ("regex:[", "invalid or unsupported Rust regex"),
            ("regex:(?=api)", "invalid or unsupported Rust regex"),
            (r"regex:(api)\1", "invalid or unsupported Rust regex"),
            ("unknown:example.com", "unsupported rule type"),
            ("example.com", "expected type:value"),
        )
        for rule, message in invalid_rules:
            with self.subTest(rule=rule), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "custom.txt").write_text(
                    "# ignored comment\n" + rule + "\n",
                    encoding="utf-8",
                )
                with self.assertRaisesRegex(
                    ValueError,
                    rf"custom\.txt:2: {message}",
                ):
                    geo.load_custom_geosite(root)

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



class FinalCoreProtectionTests(unittest.TestCase):
    def test_final_geosite_protection_does_not_create_missing_cn(self):
        mapping = {"proxy": [(geo.T_DOMAIN, "example.com", [])]}
        removed = geo.protect_core_overseas_geosite(
            mapping, [(geo.T_DOMAIN, "overseas.example")]
        )
        self.assertEqual(removed, 0)
        self.assertNotIn("cn", mapping)

    def test_final_geosite_protection_runs_after_category_remerge(self):
        mapping = {"cn": [
            (geo.T_FULL, "api.apple.com", [b"region=global"]),
            (geo.T_DOMAIN, "mirror.apple.cn", []),
            (geo.T_KEYWORD, "mtalk.google", []),
            (geo.T_FULL, "safe.example.cn", []),
        ]}
        protected = [(geo.T_DOMAIN, "apple.com"), (geo.T_KEYWORD, "mtalk.google")]
        removed = geo.protect_core_overseas_geosite(mapping, protected)
        self.assertEqual(removed, 2)
        self.assertEqual(mapping["cn"], [
            (geo.T_DOMAIN, "mirror.apple.cn", []),
            (geo.T_FULL, "safe.example.cn", []),
        ])

    def test_core_overseas_protection_respects_attribute_groups(self):
        mapping = {
            "cn": [
                (geo.T_FULL, "api.google.com", [b"region=cn"]),
                (geo.T_FULL, "api.google.com", [b"region=global"]),
                (geo.T_FULL, "untagged.google.com", []),
                (geo.T_FULL, "safe.example.cn", [b"region=cn"]),
            ]
        }
        protected = [
            (geo.T_DOMAIN, "google.com", [b"region=global"]),
        ]

        removed = geo.protect_core_overseas_geosite(mapping, protected)

        self.assertEqual(removed, 1)
        self.assertEqual(mapping["cn"], [
            (geo.T_FULL, "api.google.com", [b"region=cn"]),
            (geo.T_FULL, "untagged.google.com", []),
            (geo.T_FULL, "safe.example.cn", [b"region=cn"]),
        ])

    def test_final_geosite_protection_keeps_cn_parent_for_overseas_full_host(self):
        mapping = {
            "cn": [
                (geo.T_DOMAIN, "apple.com", []),
                (geo.T_FULL, "notapple.com", []),
            ]
        }
        removed = geo.protect_core_overseas_geosite(
            mapping, [(geo.T_FULL, "api.apple.com")]
        )
        self.assertEqual(removed, 0)
        self.assertEqual(mapping["cn"], [
            (geo.T_DOMAIN, "apple.com", []),
            (geo.T_FULL, "notapple.com", []),
        ])

    def test_final_geosite_protection_matches_keyword_and_regex_selectors(self):
        mapping = {
            "cn": [
                (geo.T_FULL, "colab.research.google.com", []),
                (geo.T_FULL, "api.openai.com", []),
                (geo.T_DOMAIN, "apple.com", []),
                (geo.T_REGEX, r"^api\.apple\.com$", []),
                (geo.T_KEYWORD, "apple", []),
                (geo.T_FULL, "safe.example.cn", []),
            ]
        }
        protected = [
            (geo.T_KEYWORD, "colab"),
            (geo.T_REGEX, r"^api\.openai\.com$"),
            (geo.T_FULL, "api.apple.com"),
        ]

        removed = geo.protect_core_overseas_geosite(mapping, protected)

        self.assertEqual(removed, 4)
        self.assertEqual(mapping["cn"], [
            (geo.T_DOMAIN, "apple.com", []),
            (geo.T_FULL, "safe.example.cn", []),
        ])

    def test_custom_cn_rules_override_other_categories_and_parent_suffix_covers_child(self):
        custom_cn = [
            (geo.T_DOMAIN, "mf.tzgm.cn"),
            (geo.T_DOMAIN, "gvt1.com"),
            (geo.T_DOMAIN, "xn--ngstr-lra8j.com"),
        ]
        mapping = {
            "cn": [
                (geo.T_DOMAIN, "tzgm.cn", []),
                *[(kind, value, []) for kind, value in custom_cn],
            ],
            "google": [
                (geo.T_FULL, "api.tzgm.cn", []),
                (geo.T_DOMAIN, "gvt1.com", []),
                (geo.T_FULL, "redirector.gvt1.com", []),
                (geo.T_DOMAIN, "xn--ngstr-lra8j.com", []),
                (geo.T_FULL, "redirector.xn--ngstr-lra8j.com", []),
                (geo.T_DOMAIN, "google.com", []),
            ],
        }

        geo.preserve_custom_cn_entries(mapping, custom_cn)
        removed = geo.apply_geosite_category_priority(mapping)

        cn_rules = {(kind, value) for kind, value, _ in mapping["cn"]}
        self.assertEqual(cn_rules, {
            (geo.T_DOMAIN, "tzgm.cn"),
            (geo.T_DOMAIN, "gvt1.com"),
            (geo.T_DOMAIN, "xn--ngstr-lra8j.com"),
        })
        trie = geo.build_trie_from_entries([(kind, value) for kind, value in cn_rules])
        self.assertTrue(trie.covered_by("mf.tzgm.cn"))
        self.assertEqual(removed, 5)
        self.assertEqual(mapping["google"], [
            (geo.T_DOMAIN, "google.com", []),
        ])

    def test_renamed_native_categories_share_target_priority_group(self):
        mapping = {
            "bilibili": [(geo.T_DOMAIN, "video.example", [])],
            "douyin": [(geo.T_FULL, "api.video.example", [])],
            "chinamedia": [(geo.T_DOMAIN, "media.example", [])],
            "cn": [
                (geo.T_DOMAIN, "sub.video.example", []),
                (geo.T_FULL, "api.video.example", []),
                (geo.T_FULL, "api.media.example", []),
                (geo.T_DOMAIN, "cn.example", []),
            ],
            "cn-mirror": [
                (geo.T_DOMAIN, "mirror.cn.example", []),
            ],
            "google": [
                (geo.T_FULL, "cdn.video.example", []),
                (geo.T_FULL, "api.video.example", []),
                (geo.T_FULL, "api.media.example", []),
                (geo.T_FULL, "host.cn.example", []),
                (geo.T_FULL, "host.mirror.cn.example", []),
                (geo.T_DOMAIN, "google.com", []),
            ],
        }
        aliases = {
            "bilibili": "video",
            "douyin": "video",
            "chinamedia": "video",
            "cn-mirror": "cn",
        }

        removed = geo.apply_geosite_category_priority(
            mapping,
            ("private", "lan", "video", "assets", "cn"),
            aliases,
        )

        # Source categories in one rename group must not delete one another.
        self.assertEqual(mapping["bilibili"], [
            (geo.T_DOMAIN, "video.example", []),
        ])
        self.assertEqual(mapping["douyin"], [
            (geo.T_FULL, "api.video.example", []),
        ])
        self.assertEqual(mapping["chinamedia"], [
            (geo.T_DOMAIN, "media.example", []),
        ])
        # The entire video group outranks CN; CN then outranks unlisted rules.
        self.assertEqual(mapping["cn"], [
            (geo.T_DOMAIN, "cn.example", []),
        ])
        # CN aliases also stay together instead of being filtered by cn itself.
        self.assertEqual(mapping["cn-mirror"], [
            (geo.T_DOMAIN, "mirror.cn.example", []),
        ])
        self.assertEqual(mapping["google"], [
            (geo.T_DOMAIN, "google.com", []),
        ])
        self.assertEqual(removed, 8)

    def test_load_geosite_category_aliases_from_explicit_config(self):
        config = {
            "native": {
                "geosite": {
                    "include": ["cn"],
                    "rename": {
                        "bilibili": "video",
                        "douyin": "video",
                        "chinamedia": "video",
                        "cn-mirror": "cn",
                    },
                }
            }
        }
        self.assertEqual(
            geo.load_geosite_category_aliases(config),
            {
                "bilibili": "video",
                "douyin": "video",
                "chinamedia": "video",
                "cn-mirror": "cn",
            },
        )

    def test_private_lan_video_cn_priority_filters_only_lower_categories(self):
        mapping = {
            "private": [
                (geo.T_DOMAIN, "private.test", []),
            ],
            "lan": [
                (geo.T_DOMAIN, "host.private.test", []),
                (geo.T_DOMAIN, "lan.test", []),
            ],
            "video": [
                (geo.T_DOMAIN, "host.private.test", []),
                (geo.T_DOMAIN, "host.lan.test", []),
                (geo.T_DOMAIN, "video.test", []),
            ],
            "cn": [
                (geo.T_DOMAIN, "host.private.test", []),
                (geo.T_DOMAIN, "host.lan.test", []),
                (geo.T_DOMAIN, "host.video.test", []),
                (geo.T_DOMAIN, "cn.test", []),
            ],
            "google": [
                (geo.T_FULL, "cdn.private.test", []),
                (geo.T_FULL, "cdn.lan.test", []),
                (geo.T_FULL, "cdn.video.test", []),
                (geo.T_FULL, "cdn.cn.test", []),
                (geo.T_DOMAIN, "google.com", []),
            ],
        }

        removed = geo.apply_geosite_category_priority(mapping)

        self.assertEqual(removed, 10)
        self.assertEqual(mapping["private"], [
            (geo.T_DOMAIN, "private.test", []),
        ])
        self.assertEqual(mapping["lan"], [
            (geo.T_DOMAIN, "lan.test", []),
        ])
        self.assertEqual(mapping["video"], [
            (geo.T_DOMAIN, "video.test", []),
        ])
        self.assertEqual(mapping["cn"], [
            (geo.T_DOMAIN, "cn.test", []),
        ])
        self.assertEqual(mapping["google"], [
            (geo.T_DOMAIN, "google.com", []),
        ])

    def test_priority_matching_preserves_distinct_attribute_groups(self):
        mapping = {
            "private": [
                (geo.T_FULL, "api.example.com", [b"region=private"]),
                (geo.T_DOMAIN, "all.example", []),
            ],
            "google": [
                (geo.T_FULL, "api.example.com", [b"region=private"]),
                (geo.T_FULL, "api.example.com", [b"region=global"]),
                (geo.T_FULL, "cdn.all.example", [b"region=global"]),
            ],
        }

        removed = geo.apply_geosite_category_priority(mapping)

        self.assertEqual(removed, 2)
        self.assertEqual(mapping["google"], [
            (geo.T_FULL, "api.example.com", [b"region=global"]),
        ])

    def test_high_priority_full_domain_does_not_delete_lower_parent_suffix(self):
        mapping = {
            "private": [(geo.T_FULL, "api.example.com", [])],
            "google": [
                (geo.T_DOMAIN, "example.com", []),
                (geo.T_FULL, "api.example.com", []),
            ],
        }

        removed = geo.apply_geosite_category_priority(mapping)

        self.assertEqual(removed, 1)
        self.assertEqual(mapping["google"], [
            (geo.T_DOMAIN, "example.com", []),
        ])

    def test_final_protection_uses_categories_after_base_data_merge(self):
        final_core_categories = {
            code: [] for code in geo.CORE_OVERSEAS_PROTECT_CATEGORIES
        }
        # Simulate a protected domain present only in the original MetaCubeX
        # category, not in the curated merged-apple bucket.
        final_core_categories["apple"] = [
            (geo.T_FULL, "api.apple.com"),
        ]
        protected = geo.build_core_overseas_protection(final_core_categories)
        mapping = {
            "cn": [
                (geo.T_FULL, "api.apple.com", []),
                (geo.T_FULL, "safe.example.cn", []),
            ]
        }

        removed = geo.protect_core_overseas_geosite(mapping, protected)

        self.assertEqual(removed, 1)
        self.assertEqual(mapping["cn"], [
            (geo.T_FULL, "safe.example.cn", []),
        ])

    def test_cn_priority_removes_covered_entries_from_geolocation_not_cn(self):
        same_attr = b"region=shared"
        different_attr = b"region=different"
        cn = [
            (geo.T_DOMAIN, "example.com", [same_attr]),
            (geo.T_FULL, "exact.example", [same_attr]),
            (geo.T_KEYWORD, "brand", [same_attr]),
            (geo.T_REGEX, r"^regex\.example$", [same_attr]),
            (geo.T_DOMAIN, "different.example", [different_attr]),
        ]
        non_cn = [
            (geo.T_FULL, "api.example.com", [same_attr]),
            (geo.T_DOMAIN, "sub.example.com", [same_attr]),
            (geo.T_FULL, "exact.example", [same_attr]),
            (geo.T_FULL, "brand-shop.example", [same_attr]),
            (geo.T_FULL, "regex.example", [same_attr]),
            (geo.T_FULL, "deep.different.example", [b"region=other"]),
            (geo.T_FULL, "keep.example", []),
        ]
        mapping = {"cn": list(cn), "geolocation-!cn": list(non_cn)}

        removed = geo.protect_geolocation_not_cn(mapping)

        self.assertEqual(removed, 5)
        self.assertEqual(mapping["cn"], cn)
        self.assertEqual(
            mapping["geolocation-!cn"],
            [
                (geo.T_FULL, "deep.different.example", [b"region=other"]),
                (geo.T_FULL, "keep.example", []),
            ],
        )

    def test_final_geoip_protection_removes_apple_reintroduced_by_base_data(self):
        def packed(cidr):
            n = ipaddress.ip_network(cidr)
            return n.network_address.packed, n.prefixlen
        mapping = {
            "cn": [packed("17.8.0.0/16"), packed("1.1.1.0/24")],
            "cn-v4": [packed("17.8.0.0/16"), packed("1.1.1.0/24")],
            "cn-v6": [], "apple": [packed("17.0.0.0/8")],
        }
        stats = geo.protect_core_overseas_geoip(mapping)
        self.assertGreater(stats["cn"]["adjusted"], 0)
        result = [
            ipaddress.ip_network((ipaddress.ip_address(raw), prefix), strict=False)
            for raw, prefix in mapping["cn"]
        ]
        self.assertEqual(list(map(str, result)), ["1.1.1.0/24"])
        self.assertEqual(mapping["cn-v4"], mapping["cn"])

    def test_core_geoip_protection_catalog_includes_apple(self):
        self.assertIn("apple", geo.CORE_OVERSEAS_PROTECT_GEOIP_CATEGORIES)


class PublicCIDRFilteringTests(unittest.TestCase):
    def test_cidr_aggregation_reports_counts_and_preserves_coverage(self):
        raw = [
            "10.10.0.0/24",
            "10.10.1.0/24",
            "10.10.0.128/25",
            "2001:db8::/127",
            "2001:db8::2/127",
        ]

        _, v4, v6, stats = geo.collapse_cidrs(raw, public_only=False)

        self.assertEqual([str(network) for network in v4], ["10.10.0.0/23"])
        self.assertEqual([str(network) for network in v6], ["2001:db8::/126"])
        self.assertEqual(stats["raw_v4"], 3)
        self.assertEqual(stats["raw_v6"], 2)
        self.assertEqual(stats["aggregated_v4"], 1)
        self.assertEqual(stats["aggregated_v6"], 1)
        self.assertEqual(stats["col_v4"], 1)
        self.assertEqual(stats["col_v6"], 1)

    def test_partially_overlapping_cgnat_range_is_subtracted_not_whole_dropped(self):
        _, v4, v6, stats = geo.collapse_cidrs(["100.0.0.0/9"], public_only=True)
        self.assertEqual([str(network) for network in v4], ["100.0.0.0/10"])
        self.assertEqual(v6, [])
        self.assertEqual(stats["special_excluded"], 1)
        self.assertEqual(stats["dropped"], 0)

    def test_exact_cgnat_range_is_fully_removed(self):
        _, v4, _, stats = geo.collapse_cidrs(["100.64.0.0/10"], public_only=True)
        self.assertEqual(v4, [])
        self.assertEqual(stats["special_excluded"], 1)


class DuplicateCategoryBlockTests(unittest.TestCase):
    def test_read_geosite_merges_repeated_category_blocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "geosite.dat"
            geo.write_geosite(path, {
                "cn": [(geo.T_DOMAIN, "first.example", [])],
            })
            first = path.read_bytes()
            geo.write_geosite(path, {
                "cn": [(geo.T_FULL, "api.second.example", [])],
            })
            second = path.read_bytes()
            path.write_bytes(first + second)

            result = geo.read_geosite(path)
            self.assertEqual(
                {(kind, value) for kind, value, _ in result["cn"]},
                {
                    (geo.T_DOMAIN, "first.example"),
                    (geo.T_FULL, "api.second.example"),
                },
            )

    def test_read_geoip_merges_repeated_category_blocks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "geoip.dat"
            geo.write_geoip(path, {
                "cn": [(bytes([192, 0, 2, 0]), 24)],
            })
            first = path.read_bytes()
            geo.write_geoip(path, {
                "cn": [(bytes([198, 51, 100, 0]), 24)],
            })
            second = path.read_bytes()
            path.write_bytes(first + second)

            result = geo.read_geoip(path)
            networks = {
                str(ipaddress.ip_network((ipaddress.ip_address(raw), prefix), strict=False))
                for raw, prefix in result["cn"]
            }
            self.assertEqual(networks, {"192.0.2.0/24", "198.51.100.0/24"})

class BM7SourceValidationTests(unittest.TestCase):
    def test_selected_category_without_supported_file_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Lan").mkdir()
            with self.assertRaisesRegex(FileNotFoundError, "no supported"):
                geo.load_bm7_category(root, "Lan")

    def test_selected_category_with_empty_classical_file_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            category = root / "Lan"
            category.mkdir()
            (category / "Lan_Classical.yaml").write_text(
                "payload: []\n", encoding="utf-8"
            )
            with self.assertRaisesRegex(ValueError, "no parseable rules"):
                geo.load_bm7_category(root, "Lan")


    def test_final_geosite_regex_preserves_case_sensitive_pattern_text(self):
        upper = r"^Foo.Example$"
        lower = r"^foo.example$"
        result, stats = geo.deduplicate_geosite_entries([
            (geo.T_REGEX, upper, []),
            (geo.T_REGEX, lower, []),
            (geo.T_REGEX, upper, []),
        ])
        self.assertEqual(
            {(kind, value) for kind, value, _ in result},
            {(geo.T_REGEX, upper), (geo.T_REGEX, lower)},
        )
        self.assertEqual(stats["duplicate"], 1)

    def test_final_geosite_normalizes_idn_and_service_labels(self):
        result, stats = geo.deduplicate_geosite_entries([
            (geo.T_DOMAIN, "BÜCHER。Example.", []),
            (geo.T_DOMAIN, "_sip._tcp.Example.com", []),
            (geo.T_DOMAIN, "bad..example", []),
            (geo.T_DOMAIN, "a" * 64 + ".example", []),
        ])
        self.assertEqual(
            {(kind, value) for kind, value, _ in result},
            {
                (geo.T_DOMAIN, "xn--bcher-kva.example"),
                (geo.T_DOMAIN, "_sip._tcp.example.com"),
            },
        )
        self.assertEqual(stats["invalid"], 2)

    def test_source_contribution_report_keeps_only_raw_source_counts(self):
        domain_sources = {
            "MetaCubeX": [(geo.T_DOMAIN, "shared.example"), (geo.T_FULL, "mcx.example")],
            "Blackmatrix7": [(geo.T_DOMAIN, "shared.example"), (geo.T_FULL, "bm7.example")],
        }
        cidr_sources = {
            "MetaCubeX": ["1.1.1.0/24", "1.1.1.0/24"],
            "Blackmatrix7": ["1.1.1.0/24", "8.8.8.0/24"],
        }
        report = geo.build_source_contribution_report(domain_sources, cidr_sources)
        joined = "\n".join(report)
        self.assertIn("MetaCubeX：2", joined)
        self.assertIn("Blackmatrix7：2", joined)
        self.assertNotIn("原始", joined)
        self.assertNotIn("有效", joined)
        self.assertNotIn("跨源共享", joined)
        self.assertNotIn("来源独有", joined)

    def test_source_contribution_data_is_machine_readable_and_sums_source_counts(self):
        domain_sources = {
            "MetaCubeX": [(geo.T_DOMAIN, "one.example"), (geo.T_FULL, "two.example")],
            "Blackmatrix7": [(geo.T_DOMAIN, "shared.example")],
        }
        cidr_sources = {
            "MetaCubeX": ["1.1.1.0/24", "8.8.8.0/24"],
            "Blackmatrix7": ["203.0.113.0/24"],
            "IPinfo Lite": ["192.0.2.0/24"],
        }

        report = geo.build_source_contribution_data(domain_sources, cidr_sources)

        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["sources"]["MetaCubeX"], {
            "domain_entries": 2,
            "cn_geoip_cidrs": 2,
            "total_entries": 4,
        })
        self.assertEqual(report["sources"]["Blackmatrix7"]["total_entries"], 2)
        self.assertEqual(report["sources"]["IPinfo Lite"]["total_entries"], 1)

    def test_geosite_only_exclusion_config_is_normalized(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.json"
            config_path.write_text(json.dumps({
                "exclude_geosite_categories": ["CN", "merged-video"],
            }), encoding="utf-8")
            self.assertEqual(
                geo.load_excluded_geosite_categories(config_path),
                {"cn", "video"},
            )

    def test_native_global_exclusions_remove_geoip_and_logical_geosite_groups(self):
        sites = {
            "video": [(geo.T_DOMAIN, "custom-video.example", [])],
            "bilibili": [(geo.T_DOMAIN, "bilibili.example", [])],
            "douyin": [(geo.T_DOMAIN, "douyin.example", [])],
            "cn": [(geo.T_DOMAIN, "example.cn", [])],
        }
        removed_sites, site_count = geo.remove_excluded_geosite_categories(
            sites,
            {"video"},
            {"bilibili": "video", "douyin": "video"},
        )
        self.assertEqual(removed_sites, ["bilibili", "douyin", "video"])
        self.assertEqual(site_count, 3)
        self.assertEqual(set(sites), {"cn"})

        ips = {
            "cn": [(bytes([1, 1, 1, 0]), 24)],
            "ai": [(bytes([8, 8, 8, 0]), 24)],
            "google": [(bytes([8, 8, 4, 0]), 24)],
        }
        removed_ips, ip_count = geo.remove_excluded_geoip_categories(ips, {"ai"})
        self.assertEqual(removed_ips, ["ai"])
        self.assertEqual(ip_count, 1)
        self.assertEqual(set(ips), {"cn", "google"})
        with self.assertRaisesRegex(ValueError, "required geoip:cn"):
            geo.remove_excluded_geoip_categories(ips, {"cn"})

    def test_global_and_geosite_only_exclusions_are_normalized_separately(self):
        config = {
            "exclude": {
                "all": ["AI", "merged-youtube"],
                "geosite": ["Video", "CN"],
            }
        }
        self.assertEqual(
            geo.load_excluded_categories(config),
            {"ai", "youtube"},
        )
        self.assertEqual(
            geo.load_excluded_geosite_categories(config),
            {"video", "cn"},
        )
        self.assertEqual(
            geo.load_effective_excluded_geosite_categories(config),
            {"ai", "youtube", "video", "cn"},
        )

    def test_grouped_config_reads_priority_and_geosite_exclusions(self):
        config = {
            "exclude": {"categories": ["fakeip-filter"], "geosite": ["CN"]},
            "priority": {"geosite": ["CN", "video"]},
            "native": {
                "geosite": ["bilibili"],
                "geoip": ["cn"],
                "rename": {
                    "geosite": {"chinamedia": "video"},
                    "geoip": {"lan": "private"},
                },
            },
        }
        self.assertEqual(
            geo.load_geosite_category_priority(config),
            ("cn", "video"),
        )
        self.assertEqual(
            geo.load_excluded_geosite_categories(config),
            {"cn"},
        )
        self.assertEqual(
            geo.get_config_value(config, "exclude_categories"),
            ["fakeip-filter"],
        )
        self.assertEqual(
            geo.get_config_value(config, "native_geosite_categories"),
            ["bilibili"],
        )

    def test_explicit_native_include_and_rename_groups(self):
        config = {
            "exclude": {
                "all": ["fakeip-filter", "ai"],
                "geosite": ["video"],
            },
            "priority": {"geosite": ["private", "lan", "video", "assets", "cn"]},
            "native": {
                "geosite": {
                    "include": ["cn", "lan"],
                    "rename": {"chinamedia": "video"},
                },
                "geoip": {
                    "include": ["cn"],
                    "rename": {"lan": "private"},
                },
            },
        }
        self.assertEqual(
            geo.get_config_value(config, "exclude_categories"),
            ["fakeip-filter", "ai"],
        )
        self.assertEqual(
            geo.get_config_value(config, "exclude_geosite_categories"),
            ["video"],
        )
        self.assertEqual(
            geo.get_config_value(config, "native_geosite_categories"),
            ["cn", "lan"],
        )
        self.assertEqual(
            geo.get_config_value(config, "native_geoip_categories"),
            ["cn"],
        )
        self.assertEqual(
            geo.get_config_value(config, "native_geosite_rename"),
            {"chinamedia": "video"},
        )
        self.assertEqual(
            geo.get_config_value(config, "native_geoip_rename"),
            {"lan": "private"},
        )
        self.assertEqual(
            geo.load_geosite_category_priority(config),
            ("private", "lan", "video", "assets", "cn"),
        )

    def test_legacy_native_mapping_layout_remains_supported(self):
        config = {
            "native": {
                "geosite": {"cn": None, "chinamedia": "video"},
                "geoip": {"cn": None, "lan": "private"},
            }
        }
        self.assertEqual(
            geo.get_config_value(config, "native_geosite_categories"),
            ["cn", "chinamedia"],
        )
        self.assertEqual(
            geo.get_config_value(config, "native_geosite_rename"),
            {"cn": None, "chinamedia": "video"},
        )

    def test_geosite_category_priority_is_loaded_from_config_and_controls_order(self):
        self.assertEqual(
            geo.load_geosite_category_priority(),
            ("private", "lan", "video", "assets", "cn"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.json"
            config_path.write_text(json.dumps({
                "geosite_category_priority": ["CN", "merged-video"],
            }), encoding="utf-8")
            priority = geo.load_geosite_category_priority(config_path)
            self.assertEqual(priority, ("cn", "video",))

            mapping = {
                "cn": [(geo.T_DOMAIN, "example.test", [])],
                "video": [(geo.T_FULL, "cdn.example.test", [])],
                "google": [
                    (geo.T_FULL, "cdn.example.test", []),
                    (geo.T_DOMAIN, "google.com", []),
                ],
            }
            removed = geo.apply_geosite_category_priority(mapping, priority)
            self.assertEqual(removed, 2)
            self.assertEqual(mapping["cn"], [
                (geo.T_DOMAIN, "example.test", []),
            ])
            self.assertEqual(mapping["video"], [])
            self.assertEqual(mapping["google"], [
                (geo.T_DOMAIN, "google.com", []),
            ])

    def test_geosite_category_priority_rejects_duplicate_names(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.json"
            config_path.write_text(json.dumps({
                "geosite_category_priority": ["cn", "CN"],
            }), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "duplicate categories"):
                geo.load_geosite_category_priority(config_path)

    def test_cn_geosite_count_guard_rejects_regressions_below_100k(self):
        accepted = {"cn": [(geo.T_DOMAIN, "example.cn", [])] * 100_000}
        self.assertEqual(geo.validate_cn_geosite_count(accepted), 100_000)

        regressed = {"cn": [(geo.T_DOMAIN, "example.cn", [])] * 99_999}
        with self.assertRaisesRegex(ValueError, r"geosite:cn unexpectedly small.*minimum: 100,000"):
            geo.validate_cn_geosite_count(regressed)

        with self.assertRaisesRegex(ValueError, r"geosite:cn unexpectedly small"):
            geo.validate_cn_geosite_count({})

    def test_effective_geosite_exclusions_include_global_and_geosite_only(self):
        config = {
            "exclude": {
                "all": ["ai", "cn"],
                "geosite": ["youtube"],
            }
        }
        self.assertEqual(
            geo.load_effective_excluded_geosite_categories(config),
            {"ai", "cn", "youtube"},
        )

    def test_priority_skips_missing_categories_and_promotes_next_enabled(self):
        mapping = {
            "lan": [(geo.T_DOMAIN, "lan.test", [])],
            "cn": [
                (geo.T_FULL, "api.lan.test", []),
                (geo.T_DOMAIN, "cn.test", []),
            ],
            "google": [
                (geo.T_FULL, "cdn.lan.test", []),
                (geo.T_FULL, "cdn.cn.test", []),
                (geo.T_DOMAIN, "google.com", []),
            ],
        }
        removed = geo.apply_geosite_category_priority(mapping)
        self.assertEqual(removed, 3)
        self.assertNotIn("private", mapping)
        self.assertNotIn("video", mapping)
        self.assertEqual(mapping["lan"], [(geo.T_DOMAIN, "lan.test", [])])
        self.assertEqual(mapping["cn"], [(geo.T_DOMAIN, "cn.test", [])])
        self.assertEqual(mapping["google"], [(geo.T_DOMAIN, "google.com", [])])

        without_cn = {
            "video": [(geo.T_DOMAIN, "video.test", [])],
            "google": [
                (geo.T_FULL, "cdn.video.test", []),
                (geo.T_DOMAIN, "google.com", []),
            ],
        }
        removed_without_cn = geo.apply_geosite_category_priority(without_cn)
        self.assertEqual(removed_without_cn, 1)
        self.assertNotIn("cn", without_cn)
        self.assertEqual(without_cn["google"], [
            (geo.T_DOMAIN, "google.com", []),
        ])


class GeoDataSelectionAndRegressionTests(unittest.TestCase):
    def test_read_geosite_decodes_only_selected_categories(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "geosite.dat"
            geo.write_geosite(path, {
                "cn": [(geo.T_DOMAIN, "example.cn", [])],
                "google": [(geo.T_DOMAIN, "google.com", [])],
            })
            selected = geo.read_geosite(path, categories={"cn"})
            self.assertEqual(set(selected), {"cn"})
            self.assertEqual(selected["cn"], [(geo.T_DOMAIN, "example.cn", [])])

    def test_read_geoip_decodes_only_selected_categories(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "geoip.dat"
            geo.write_geoip(path, {
                "cn": [(bytes([1, 1, 1, 0]), 24)],
                "google": [(bytes([8, 8, 8, 0]), 24)],
            })
            selected = geo.read_geoip(path, categories={"cn"})
            self.assertEqual(set(selected), {"cn"})
            self.assertEqual(selected["cn"], [(bytes([1, 1, 1, 0]), 24)])

    def test_video_count_guard_accepts_current_floor_and_rejects_regression(self):
        accepted = {"video": [(geo.T_DOMAIN, f"video-{i}.example", []) for i in range(500)]}
        self.assertEqual(geo.validate_video_geosite_count(accepted), 500)

        regressed = {"video": [(geo.T_DOMAIN, f"video-{i}.example", []) for i in range(499)]}
        with self.assertRaisesRegex(ValueError, r"geosite:video category group unexpectedly small.*minimum: 500"):
            geo.validate_video_geosite_count(regressed)

        with self.assertRaisesRegex(ValueError, r"geosite:video category group unexpectedly small"):
            geo.validate_video_geosite_count({})

    def test_video_count_guard_includes_native_rename_sources(self):
        mapping = {
            "video": [(geo.T_DOMAIN, f"video-{i}.example", []) for i in range(200)],
            "bilibili": [(geo.T_DOMAIN, f"bili-{i}.example", []) for i in range(100)],
            "douyin": [(geo.T_DOMAIN, f"douyin-{i}.example", []) for i in range(100)],
            "chinamedia": [(geo.T_DOMAIN, f"media-{i}.example", []) for i in range(100)],
        }
        aliases = {
            "bilibili": "video",
            "douyin": "video",
            "chinamedia": "video",
        }
        self.assertEqual(geo.validate_video_geosite_count(mapping, aliases), 500)
        mapping["chinamedia"] = mapping["chinamedia"][:-1]
        with self.assertRaisesRegex(ValueError, "category group unexpectedly small"):
            geo.validate_video_geosite_count(mapping, aliases)

    def test_final_cn_geoip_count_guard(self):
        accepted = {"cn": [(bytes([1, 1, 1, 0]), 32)] * 8001}
        self.assertEqual(geo.validate_cn_geoip_count(accepted), 8001)
        with self.assertRaisesRegex(ValueError, "geoip:cn unexpectedly small"):
            geo.validate_cn_geoip_count({"cn": accepted["cn"][:-1]})

    def test_ipinfo_lite_uses_named_columns_and_requires_cn_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ipinfo.csv"
            rows = ["country_code,extra,network"]
            rows.extend(
                f"CN,x,{ipaddress.ip_address(0x0A000000 + index)}/32"
                for index in range(10_000)
            )
            path.write_text("\n".join(rows) + "\n", encoding="utf-8")
            result = geo.read_ipinfo_lite_cn(path)
            self.assertEqual(len(result), 10_000)
            self.assertEqual(result[0], "10.0.0.0/32")

            duplicate_path = Path(tmp) / "ipinfo-duplicates.csv"
            duplicate_path.write_text(
                "network,country_code\n"
                + "10.0.0.0/8,CN\n" * 10_000,
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "extraction unexpectedly small"):
                geo.read_ipinfo_lite_cn(duplicate_path)

    def test_ipinfo_lite_rejects_missing_columns_and_empty_cn_extract(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "ipinfo.csv"
            path.write_text("network,country\n10.0.0.0/8,CN\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "network and country_code"):
                geo.read_ipinfo_lite_cn(path)

            path.write_text("network,country_code\n1.1.1.0/24,US\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "extraction unexpectedly small"):
                geo.read_ipinfo_lite_cn(path)


if __name__ == "__main__":
    unittest.main()
