import json
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from geodata.config import validate_honk_config


VALID_CONFIG = {
    "source_mode": "hybrid",
    "exclude": {"all": ["fakeip-filter"], "geosite": []},
    "priority": {"geosite": ["private", "lan", "video", "cn"]},
    "native": {
        "geosite": {"include": ["cn", "lan"], "rename": {"chinamedia": "video"}},
        "geoip": {"include": ["cn"], "rename": {"lan": "private"}},
    },
}


class HonkConfigValidationTests(unittest.TestCase):
    def _validate_file(self, config):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_text(json.dumps(config), encoding="utf-8")
            return validate_honk_config(path)

    def test_repository_config_passes_preflight(self):
        result = validate_honk_config(HERE.parents[0] / "config.json")
        self.assertEqual(result["source_mode"], "hybrid")
        self.assertEqual(result["priority"], ("private", "lan", "video", "cn"))

    def test_valid_grouped_config_and_mode_are_returned(self):
        result = validate_honk_config(VALID_CONFIG)
        self.assertEqual(result["source_mode"], "hybrid")
        self.assertEqual(result["geosite_aliases"], {"chinamedia": "video"})

    def test_allows_negated_geolocation_category_alias(self):
        config = json.loads(json.dumps(VALID_CONFIG))
        config["native"]["geosite"]["rename"]["overseas"] = "geolocation-!cn"
        result = validate_honk_config(config)
        self.assertEqual(result["geosite_aliases"]["overseas"], "geolocation-!cn")

    def test_legacy_native_mapping_layout_remains_supported(self):
        config = {
            "source_mode": "native",
            "priority": {"geosite": ["private", "lan", "video", "cn"]},
            "native": {
                "geosite": {"chinamedia": "video"},
                "geoip": {"lan": "private"},
            },
        }
        result = validate_honk_config(config)
        self.assertEqual(result["source_mode"], "native")
        self.assertEqual(result["geosite_aliases"], {"chinamedia": "video"})

    def test_rejects_invalid_source_mode(self):
        config = dict(VALID_CONFIG, source_mode="Hybrid")
        with self.assertRaisesRegex(ValueError, "source_mode"):
            validate_honk_config(config)

    def test_rejects_global_cn_exclusion(self):
        config = dict(VALID_CONFIG, exclude={"all": ["cn"]})
        with self.assertRaisesRegex(ValueError, "geoip:cn"):
            validate_honk_config(config)

    def test_rejects_duplicate_normalized_exclusions(self):
        config = dict(VALID_CONFIG, exclude={"all": ["cn", "merged-cn"]})
        with self.assertRaisesRegex(ValueError, "duplicate"):
            validate_honk_config(config)

    def test_rejects_priority_order_regression(self):
        config = dict(
            VALID_CONFIG,
            priority={"geosite": ["private", "video", "lan", "cn"]},
        )
        with self.assertRaisesRegex(ValueError, "private > lan > video > cn"):
            validate_honk_config(config)

    def test_rejects_invalid_native_include_and_rename_types(self):
        config = dict(VALID_CONFIG)
        config["native"] = {
            "geosite": {"include": "cn", "rename": {}},
            "geoip": {"include": ["cn"]},
        }
        with self.assertRaisesRegex(ValueError, "include"):
            validate_honk_config(config)

        config["native"] = {
            "geosite": {"include": ["cn"], "rename": []},
            "geoip": {"include": ["cn"]},
        }
        with self.assertRaisesRegex(ValueError, "rename"):
            validate_honk_config(config)

    def test_rejects_grouped_native_rename_without_include(self):
        config = dict(VALID_CONFIG)
        config["native"] = {
            "geosite": {"rename": {"chinamedia": "video"}},
            "geoip": {"include": ["cn"]},
        }
        with self.assertRaisesRegex(ValueError, "include is required"):
            validate_honk_config(config)

    def test_rejects_malformed_json_and_non_object_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.json"
            path.write_text("{", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "invalid JSON"):
                validate_honk_config(path)
            path.write_text("[]", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "top-level"):
                validate_honk_config(path)


if __name__ == "__main__":
    unittest.main()
