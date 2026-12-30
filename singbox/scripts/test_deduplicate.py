import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "singbox" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from utils import deduplicate_json, subtract_domain_overlaps, subtract_rules


class SingBoxRegexRegressionTests(unittest.TestCase):
    def test_domain_regex_excludes_matching_exact_domains_only(self):
        result = deduplicate_json([
            {"domain_regex": [r"^blocked\.example$"]},
            {"domain": ["blocked.example", "safe.example"]},
        ])
        self.assertEqual(result, [
            {"domain": ["safe.example"]},
            {"domain_regex": [r"^blocked\.example$"]},
        ])

    def test_domain_regex_does_not_remove_entire_domain_suffix_scope(self):
        result = deduplicate_json([
            {"domain_regex": [r"^blocked\.example$"]},
            {"domain_suffix": ["blocked.example", "safe.example"]},
        ])
        self.assertEqual(result, [
            {"domain_regex": [r"^blocked\.example$"]},
            {"domain_suffix": ["blocked.example", "safe.example"]},
        ])

    def test_compound_and_logical_rules_are_not_flattened(self):
        compound = {"domain": ["api.example.com"], "port": [443]}
        logical = {
            "type": "logical",
            "mode": "and",
            "rules": [{"domain_suffix": ["example.org"]}, {"port": [8443]}],
        }
        result = deduplicate_json([
            compound,
            logical,
            compound,
            logical,
        ])
        self.assertEqual(result, [compound, logical])

    def test_subtract_rules_removes_exact_structured_rules_only(self):
        keep_compound = {"domain": ["api.example.com"], "port": [443]}
        remove_logical = {
            "type": "logical",
            "mode": "and",
            "rules": [{"domain_suffix": ["blocked.example"]}, {"port": [443]}],
        }
        base = [
            keep_compound,
            remove_logical,
            {"domain": ["blocked.example", "safe.example"]},
        ]
        subtract = [
            remove_logical,
            {"domain": ["blocked.example"]},
        ]
        result = subtract_rules(base, subtract)
        self.assertIn(keep_compound, result)
        self.assertNotIn(remove_logical, result)
        self.assertEqual(
            [rule for rule in result if set(rule) == {"domain"}],
            [{"domain": ["safe.example"]}],
        )


    def test_structured_rules_deduplicate_equivalent_selector_values(self):
        first = {
            "domain": ["BÜCHER.Example.", "api.example.com"],
            "port": [443, 80],
        }
        equivalent = {
            "port": [80, 443, 443],
            "domain": ["api.example.com", "xn--bcher-kva.example"],
        }
        result = deduplicate_json([first, equivalent])
        self.assertEqual(result, [first])

    def test_logical_children_are_canonicalized_without_flattening(self):
        first = {
            "type": "logical",
            "mode": "and",
            "rules": [
                {"domain_suffix": [".Example.org"]},
                {"port": [8443, 443]},
            ],
        }
        equivalent = {
            "mode": "and",
            "rules": [
                {"port": [443, 8443, 8443]},
                {"domain_suffix": ["example.org."]},
            ],
            "type": "logical",
        }
        self.assertEqual(deduplicate_json([first, equivalent]), [first])

    def test_numeric_and_string_ports_remain_distinct(self):
        numeric = {"port": [443, 80, 443]}
        string = {"port": ["443", "80"]}
        result = deduplicate_json([numeric, string, {"port": [80, 443]}])
        # String-only selectors are emitted before structured numeric rules.
        self.assertEqual(result, [string, numeric])

    def test_subtract_rules_matches_equivalent_structured_logic(self):
        base_rule = {
            "type": "logical",
            "mode": "or",
            "rules": [{"port": [443, 8443]}, {"domain": ["Example.com."]}],
        }
        equivalent_subtract = {
            "rules": [{"domain": ["example.com"]}, {"port": [8443, 443, 443]}],
            "mode": "or",
            "type": "logical",
        }
        self.assertEqual(
            subtract_rules([base_rule], [equivalent_subtract]),
            [],
        )


    def test_cn_primary_removes_fully_covered_geolocation_non_cn_values(self):
        compound = {"domain": ["shared.example"], "port": [443]}
        primary = [
            {"domain": ["Shared.Example.", "exact.example"]},
            {"domain_suffix": ["cn.example"]},
            {"domain_keyword": ["brand"]},
            {"domain_regex": [r"^regex\.example$"]},
        ]
        secondary = [
            {"domain": [
                "shared.example", "api.cn.example", "brand-shop.test",
                "regex.example", "keep.example",
            ]},
            {"domain_suffix": ["nested.cn.example", "brand.example", "other.example"]},
            {"domain_keyword": ["brand", "brandplus", "other"]},
            {"domain_regex": [r"^regex\.example$", r"^other$"]},
            compound,
        ]

        result, removed = subtract_domain_overlaps(primary, secondary)

        self.assertEqual(removed, 9)
        self.assertEqual(result, [
            {"domain": ["keep.example"]},
            {"domain_suffix": ["other.example"]},
            {"domain_keyword": ["other"]},
            {"domain_regex": [r"^other$"]},
            compound,
        ])


if __name__ == "__main__":
    unittest.main()
