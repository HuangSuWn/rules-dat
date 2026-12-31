#!/usr/bin/env python3
import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).with_name("build-geo.py")
spec = importlib.util.spec_from_file_location("honk_build_geo_facade", SCRIPT)
geo = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(geo)

from geodata import codec, constants, domains, network


class GeodataFacadeTests(unittest.TestCase):
    def test_format_helpers_are_reexported(self):
        self.assertIs(geo.output_category_code, codec.output_category_code)
        self.assertIs(geo.read_geosite, codec.read_geosite)
        self.assertIs(geo.write_geosite, codec.write_geosite)
        self.assertIs(geo.read_geoip, codec.read_geoip)
        self.assertIs(geo.write_geoip, codec.write_geoip)
        self.assertIs(geo.merge_geosite_categories, codec.merge_geosite_categories)
        self.assertIs(geo.merge_geoip_categories, codec.merge_geoip_categories)
        self.assertIs(geo.append_category_inventory, codec.append_category_inventory)

    def test_domain_helpers_are_reexported(self):
        self.assertIs(geo.clean_regex, domains.clean_regex)
        self.assertIs(geo.dedup_domains, domains.dedup_domains)

    def test_network_helpers_are_reexported(self):
        self.assertIs(geo.is_public_net, network.is_public_net)
        self.assertIs(geo.subtract_networks, network.subtract_networks)
        self.assertIs(geo.collapse_cidrs, network.collapse_cidrs)

    def test_public_constants_are_reexported(self):
        self.assertEqual(geo.T_DOMAIN, constants.T_DOMAIN)
        self.assertEqual(geo.T_FULL, constants.T_FULL)
        self.assertEqual(geo.GEOSITE_CATEGORY_PRIORITY, constants.GEOSITE_CATEGORY_PRIORITY)
        self.assertEqual(geo.MIN_CN_GEOSITE_ENTRIES, constants.MIN_CN_GEOSITE_ENTRIES)
        self.assertEqual(geo.MIN_CN_GEOIP_ENTRIES, constants.MIN_CN_GEOIP_ENTRIES)


if __name__ == "__main__":
    unittest.main()
