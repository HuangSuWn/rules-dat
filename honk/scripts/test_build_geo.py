#!/usr/bin/env python3
import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("build-geo.py")
spec = importlib.util.spec_from_file_location("honk_build_geo_native", SCRIPT)
geo = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(geo)


class NativeGeoSiteOutputTests(unittest.TestCase):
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

    def test_rejects_invalid_geosite_entry_shape(self):
        with self.assertRaisesRegex(ValueError, "expected 2 or 3 fields"):
            geo.merge_geosite_categories([("test", [(geo.T_DOMAIN,)])])


if __name__ == "__main__":
    unittest.main()
