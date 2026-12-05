import ipaddress
import unittest

from shared.rule_engine import (
    T_DOMAIN, T_FULL, deduplicate_domain_entries,
    deduplicate_rule_mapping, collapse_networks,
)


class RuleEngineTests(unittest.TestCase):
    def test_suffix_parent_removes_child_and_covered_full_domain(self):
        entries = [
            (T_DOMAIN, "example.com"),
            (T_DOMAIN, "sub.example.com"),
            (T_FULL, "www.example.com"),
            (T_FULL, "other.test"),
        ]
        result, stats = deduplicate_domain_entries(entries)
        self.assertEqual(result, [(T_DOMAIN, "example.com"), (T_FULL, "other.test")])
        self.assertEqual(stats["subsumed"], 2)

    def test_suffix_matching_observes_label_boundaries(self):
        result, _ = deduplicate_domain_entries([
            (T_DOMAIN, "example.com"),
            (T_FULL, "notexample.com"),
        ])
        self.assertIn((T_FULL, "notexample.com"), result)

    def test_singbox_mapping_collapses_domains_and_cidrs(self):
        result = deduplicate_rule_mapping([
            {"domain_suffix": ["example.com", "sub.example.com"],
             "domain": ["www.example.com", "other.test"],
             "ip_cidr": ["10.0.0.0/25", "10.0.0.128/25"]},
        ])
        self.assertEqual(result["domain_suffix"], ["example.com"])
        self.assertEqual(result["domain"], ["other.test"])
        self.assertEqual(result["ip_cidr"], ["10.0.0.0/24"])

    def test_cidr_collapse_preserves_private_ranges(self):
        result = collapse_networks(["192.168.1.0/25", "192.168.1.128/25"])
        self.assertEqual([str(net) for net in result], ["192.168.1.0/24"])


if __name__ == "__main__":
    unittest.main()
