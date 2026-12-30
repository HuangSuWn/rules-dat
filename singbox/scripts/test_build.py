import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pandas as pd

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "singbox" / "scripts"))
import build
from build import RuleParser


class SingBoxBuildFailureTests(unittest.TestCase):
    def test_fails_when_any_required_source_returns_none(self):
        parser = RuleParser()
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "rules.json"
            with patch.object(parser, "parse_link_file_to_json", return_value=None):
                with self.assertRaisesRegex(RuntimeError, "规则源解析失败"):
                    parser.generate_json_file(["https://invalid.example/rules.yaml"], output, "test")


    def test_preserves_logical_and_compound_rules_and_all_mapped_fields(self):
        parser = RuleParser()
        logical = {
            "type": "logical",
            "mode": "and",
            "rules": [
                {"domain_suffix": ["example.org"]},
                {"port": [443]},
            ],
        }
        compound = {"domain": ["api.example.com"], "port": [8443]}
        source = {
            "version": 4,
            "rules": [
                {"domain": ["one.example.com", "one.example.com"]},
                compound,
                logical,
                {"domain_keyword": ["keyword"]},
                {"source_ip_cidr": ["10.0.0.0/8"]},
                {"geoip": ["cn"]},
                {"source_port": [53]},
                {"port": [8080]},
                {"process_name": ["example-app"]},
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "rules.json"
            parser.merge_json([source], output, "test")
            result = json.loads(output.read_text(encoding="utf-8"))
            rules = result["rules"]

        self.assertIn(compound, rules)
        self.assertIn(logical, rules)
        simple = {key: values for rule in rules for key, values in rule.items() if len(rule) == 1}
        self.assertEqual(simple["domain"], ["one.example.com"])
        self.assertEqual(simple["domain_keyword"], ["keyword"])
        self.assertEqual(simple["source_ip_cidr"], ["10.0.0.0/8"])
        self.assertEqual(simple["geoip"], ["cn"])
        self.assertEqual(simple["source_port"], [53])
        self.assertEqual(simple["port"], [8080])
        self.assertEqual(simple["process_name"], ["example-app"])

    def test_rejects_unknown_fields_instead_of_silently_dropping_them(self):
        parser = RuleParser()
        source = {"version": 4, "rules": [{"domain": ["example.com"], "unknown_selector": ["x"]}]}
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "rules.json"
            with self.assertRaisesRegex(RuntimeError, "unsupported rule fields"):
                parser.merge_json([source], output, "test")

    def test_preserves_logical_rules_parsed_from_list_sources(self):
        parser = RuleParser()
        logical = {
            "type": "logical",
            "mode": "and",
            "rules": [
                {"domain_suffix": ["example.org"]},
                {"port": ["443"]},
            ],
        }
        empty_frame = pd.DataFrame(
            columns=["pattern", "address", "other", "other2", "other3"]
        )
        with patch.object(
            build,
            "parse_and_convert_to_dataframe",
            return_value=(empty_frame, [logical]),
        ):
            result = parser.parse_link_file_to_json("https://example.test/rules.list")
        self.assertIsNotNone(result)
        self.assertIn(logical, result["rules"])


    def test_category_merge_rechecks_existing_non_cn_against_cn_priority(self):
        parser = RuleParser()
        category = "geosite-category-demo"
        with tempfile.TemporaryDirectory() as tmp:
            general_path = Path(tmp) / f"{category}.json"
            cn_path = Path(tmp) / f"{category}@cn.json"
            non_cn_path = Path(tmp) / f"{category}@!cn.json"
            general_path.write_text(json.dumps({
                "version": 4,
                "rules": [{"domain": ["new.example"]}],
            }), encoding="utf-8")
            cn_path.write_text(json.dumps({
                "version": 4,
                "rules": [{"domain_keyword": ["brand"]}],
            }), encoding="utf-8")
            non_cn_path.write_text(json.dumps({
                "version": 4,
                "rules": [{"domain": ["brand-shop.example", "outside.example"]}],
            }), encoding="utf-8")

            parser.process_single_category(tmp, category, [
                general_path.name, cn_path.name, non_cn_path.name,
            ])

            result = json.loads(non_cn_path.read_text(encoding="utf-8"))
            self.assertEqual(result["rules"], [
                {"domain": ["new.example", "outside.example"]},
            ])

    def test_generated_non_cn_is_checked_against_cn_when_only_cn_file_exists(self):
        parser = RuleParser()
        category = "geosite-category-demo"
        with tempfile.TemporaryDirectory() as tmp:
            general_path = Path(tmp) / f"{category}.json"
            cn_path = Path(tmp) / f"{category}@cn.json"
            non_cn_path = Path(tmp) / f"{category}@!cn.json"
            general_path.write_text(json.dumps({
                "version": 4,
                "rules": [{"domain": ["brand-shop.example", "keep.example"]}],
            }), encoding="utf-8")
            cn_path.write_text(json.dumps({
                "version": 4,
                "rules": [{"domain_keyword": ["brand"]}],
            }), encoding="utf-8")

            parser.process_single_category(tmp, category, [
                general_path.name, cn_path.name,
            ])

            result = json.loads(non_cn_path.read_text(encoding="utf-8"))
            self.assertEqual(result["rules"], [{"domain": ["keep.example"]}])

    def test_generated_cn_excludes_existing_non_cn_when_only_non_cn_file_exists(self):
        parser = RuleParser()
        category = "geosite-category-demo"
        with tempfile.TemporaryDirectory() as tmp:
            general_path = Path(tmp) / f"{category}.json"
            non_cn_path = Path(tmp) / f"{category}@!cn.json"
            cn_path = Path(tmp) / f"{category}@cn.json"
            general_path.write_text(json.dumps({
                "version": 4,
                "rules": [{"domain": ["brand-shop.example", "keep.example"]}],
            }), encoding="utf-8")
            non_cn_path.write_text(json.dumps({
                "version": 4,
                "rules": [{"domain_keyword": ["brand"]}],
            }), encoding="utf-8")

            parser.process_single_category(tmp, category, [
                general_path.name, non_cn_path.name,
            ])

            result = json.loads(cn_path.read_text(encoding="utf-8"))
            self.assertEqual(result["rules"], [{"domain": ["keep.example"]}])

    def test_cn_category_has_priority_over_geolocation_not_cn(self):
        parser = RuleParser()
        cn_data = {
            "version": 4,
            "rules": [{"domain": ["shared.example", "cn-only.example"]}],
        }
        non_cn_data = {
            "version": 4,
            "rules": [{"domain": ["SHARED.EXAMPLE.", "outside.example"]}],
        }
        with tempfile.TemporaryDirectory() as tmp:
            cn_path = Path(tmp) / "geosite-cn.json"
            non_cn_path = Path(tmp) / "geosite-geolocation-!cn.json"
            cn_path.write_text(json.dumps(cn_data), encoding="utf-8")
            non_cn_path.write_text(json.dumps(non_cn_data), encoding="utf-8")

            removed = parser.process_cn_geolocation_overlap(tmp)

            self.assertEqual(removed, 1)
            self.assertEqual(json.loads(cn_path.read_text(encoding="utf-8")), cn_data)
            self.assertEqual(
                json.loads(non_cn_path.read_text(encoding="utf-8")),
                {"version": 4, "rules": [{"domain": ["outside.example"]}]},
            )


    def test_generate_json_file_fetches_multiple_sources_and_keeps_stable_merge(self):
        parser = RuleParser()
        source_rules = {
            "https://example.test/a.json": {
                "version": 4,
                "rules": [{"domain": ["a.example"]}],
            },
            "https://example.test/b.json": {
                "version": 4,
                "rules": [{"domain": ["b.example"]}],
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "merged.json"
            with patch.object(
                parser,
                "parse_link_file_to_json",
                side_effect=lambda link: source_rules[link],
            ) as parse_source:
                parser.generate_json_file(
                    ["https://example.test/b.json", "https://example.test/a.json"],
                    str(output),
                    "parallel-test",
                )

            self.assertEqual(parse_source.call_count, 2)
            result = json.loads(output.read_text(encoding="utf-8"))
            domains = {
                domain
                for rule in result["rules"]
                for domain in rule.get("domain", [])
            }
            self.assertEqual(domains, {"a.example", "b.example"})

if __name__ == "__main__":
    unittest.main()
