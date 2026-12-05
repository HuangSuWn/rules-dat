#!/usr/bin/env python3
"""Validate Honk geodata generated from sing-box rule sets."""
import importlib.util
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("honk_build_geo", here / "build-geo.py")
geo = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(geo)

dist = Path(sys.argv[1])
sites = geo.read_geosite(dist / "geosite.dat")
ips = geo.read_geoip(dist / "geoip.dat")
assert sites and all(entries for entries in sites.values()), "empty geosite category"
assert ips and all(entries for entries in ips.values()), "empty geoip category"
print(f"VERIFY PASSED: geosite={len(sites)} categories; geoip={len(ips)} categories")
