import unittest

from shared.rule_engine import (
    T_DOMAIN, T_FULL, T_REGEX, collapse_networks,
    deduplicate_domain_entries, deduplicate_rule_mapping,
)


class RuleEngineTests(unittest.TestCase):
    def test_suffix_parent_removes_child_and_covered_full_domain(self):
        result, stats = deduplicate_domain_entries([
            (T_DOMAIN, "example.com"), (T_DOMAIN, "sub.example.com"),
            (T_FULL, "www.example.com"), (T_FULL, "other.test"),
        ])
        self.assertEqual(result, [(T_DOMAIN, "example.com"), (T_FULL, "other.test")])
        self.assertEqual(stats["subsumed"], 2)

    def test_suffix_matching_observes_label_boundaries(self):
        result, _ = deduplicate_domain_entries([
            (T_DOMAIN, "example.com"), (T_FULL, "notexample.com"),
            (T_FULL, "example.com.evil"),
        ])
        self.assertIn((T_FULL, "notexample.com"), result)
        self.assertIn((T_FULL, "example.com.evil"), result)

    def test_domain_normalization_and_exact_deduplication(self):
        result, stats = deduplicate_domain_entries([
            (T_DOMAIN, ".Example.COM."), (T_DOMAIN, "example.com"),
        ])
        self.assertEqual(result, [(T_DOMAIN, "example.com")])
        self.assertEqual(stats["exact"], 1)

    def test_exclusions_are_applied_before_suffix_collapse(self):
        result, stats = deduplicate_domain_entries(
            [(T_DOMAIN, "example.com"), (T_DOMAIN, "sub.example.com")],
            exclude_domains={(T_DOMAIN, "example.com")},
        )
        self.assertEqual(result, [(T_DOMAIN, "sub.example.com")])
        self.assertEqual(stats["excluded"], 1)

    def test_exclusion_trie_respects_dns_label_boundaries(self):
        class Exclusions:
            def covered_by(self, value):
                return value == "blocked.example"
        result, _ = deduplicate_domain_entries(
            [(T_DOMAIN, "blocked.example"), (T_DOMAIN, "notblocked.example")],
            exclude_trie=Exclusions(),
        )
        self.assertEqual(result, [(T_DOMAIN, "notblocked.example")])

    def test_valid_regex_is_preserved_and_unsupported_regex_is_dropped(self):
        result, _ = deduplicate_domain_entries([
            (T_REGEX, r"^safe\.example$"),
            (T_REGEX, r"(?<=bad)\.example"),
            (T_REGEX, r"(bad)\1"),
        ])
        self.assertEqual(result, [(T_REGEX, r"^safe\.example$")])

    def test_mapping_keeps_categories_separate_and_deduplicates_exact_values(self):
        result = deduplicate_rule_mapping([{
            "domain_suffix": ["example.com", "sub.example.com"],
            "domain": ["www.example.com", "other.test"],
            "process_name": ["app", "app"],
            "domain_keyword": ["example", "example"],
        }])
        self.assertEqual(result["domain_suffix"], ["example.com"])
        self.assertEqual(result["domain"], ["other.test"])
        self.assertEqual(result["process_name"], ["app"])
        self.assertEqual(result["domain_keyword"], ["example"])

    def test_mapping_normalizes_domains_and_drops_invalid_domains(self):
        result = deduplicate_rule_mapping([
            {"domain": [".Example.COM.", "bad domain", "example.com"]}
        ])
        self.assertEqual(result["domain"], ["example.com"])

    def test_ipv4_and_ipv6_cidrs_collapse_independently(self):
        result = collapse_networks([
            "10.0.0.0/25", "10.0.0.128/25",
            "2001:db8::/33", "2001:db8:8000::/33",
        ])
        self.assertEqual([str(net) for net in result],
                         ["10.0.0.0/24", "2001:db8::/32"])

    def test_cidr_collapse_preserves_private_ranges(self):
        result = collapse_networks(["192.168.1.0/25", "192.168.1.128/25"])
        self.assertEqual([str(net) for net in result], ["192.168.1.0/24"])

    def test_invalid_cidrs_are_ignored(self):
        result = collapse_networks(["not-a-cidr", "10.0.0.0/24"])
        self.assertEqual([str(net) for net in result], ["10.0.0.0/24"])

    def test_output_order_is_deterministic(self):
        first = deduplicate_rule_mapping([
            {"domain": ["z.example", "a.example"],
             "ip_cidr": ["10.0.1.0/24", "10.0.0.0/24"]}
        ])
        second = deduplicate_rule_mapping([
            {"ip_cidr": ["10.0.0.0/24", "10.0.1.0/24"],
             "domain": ["a.example", "z.example"]}
        ])
        self.assertEqual(first, second)


    def test_regex_case_is_preserved_and_case_distinct_patterns_remain_distinct(self):
        first = r"^Foo\\.Example$"
        second = r"^foo\\.example$"
        result, stats = deduplicate_domain_entries([
            (T_REGEX, first), (T_REGEX, second), (T_REGEX, first),
        ])
        self.assertEqual(result, [(T_REGEX, first), (T_REGEX, second)])
        self.assertEqual(stats["duplicate"], 1)

    def test_idn_is_normalized_to_punycode_and_validated_by_dns_labels(self):
        result, stats = deduplicate_domain_entries([
            (T_DOMAIN, "BÜCHER。Example."),
            (T_DOMAIN, "_sip._tcp.Example.com"),
            (T_DOMAIN, "__sip._tcp.example.com"),
            (T_DOMAIN, "bad..example"),
            (T_DOMAIN, "-bad.example"),
            (T_DOMAIN, "a" * 64 + ".example"),
        ])
        self.assertEqual(result, [
            (T_DOMAIN, "xn--bcher-kva.example"),
            (T_DOMAIN, "_sip._tcp.example.com"),
        ])
        self.assertEqual(stats["invalid"], 4)


if __name__ == "__main__":
    unittest.main()
