import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "singbox" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from utils import deduplicate_json, subtract_rules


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

    def test_domain_suffix_regex_exclusion_is_preserved(self):
        result = deduplicate_json([
            {"domain_regex": [r"^blocked\.example$"]},
            {"domain_suffix": ["blocked.example", "safe.example"]},
        ])
        self.assertEqual(result, [
            {"domain_regex": [r"^blocked\.example$"]},
            {"domain_suffix": ["safe.example"]},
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


if __name__ == "__main__":
    unittest.main()
