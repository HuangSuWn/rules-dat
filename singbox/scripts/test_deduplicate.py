import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "singbox" / "scripts"
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

from utils import deduplicate_json


class SingBoxRegexRegressionTests(unittest.TestCase):
    def test_domain_regex_excludes_matching_exact_domains_only(self):
        result = deduplicate_json([{
            "domain_regex": [r"^blocked\.example$"],
            "domain": ["blocked.example", "safe.example"],
        }])
        self.assertEqual(result, [
            {"domain": ["safe.example"]},
            {"domain_regex": [r"^blocked\.example$"]},
        ])

    def test_domain_suffix_regex_exclusion_is_preserved(self):
        result = deduplicate_json([{
            "domain_regex": [r"^blocked\.example$"],
            "domain_suffix": ["blocked.example", "safe.example"],
        }])
        self.assertEqual(result, [
            {"domain_regex": [r"^blocked\.example$"]},
            {"domain_suffix": ["safe.example"]},
        ])


if __name__ == "__main__":
    unittest.main()
