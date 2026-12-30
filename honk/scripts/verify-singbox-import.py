#!/usr/bin/env python3
"""Validate Honk geodata generated from sing-box, including hybrid CN protection."""

import argparse
from pathlib import Path
import importlib.util

here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("honk_build_geo", here / "build-geo.py")
geo = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(geo)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path)
    parser.add_argument("--native-dist", type=Path)
    args = parser.parse_args()
    sites = geo.read_geosite(args.dist / "geosite.dat")
    ips = geo.read_geoip(args.dist / "geoip.dat")
    assert sites and all(entries for entries in sites.values()), "empty geosite category"
    assert ips and all(entries for entries in ips.values()), "empty geoip category"
    for code in sites:
        assert code == code.lower(), f"geosite category is not lowercase: {code}"
        assert not code.startswith("merged-"), f"unstripped geosite category: {code}"
    for code in ips:
        assert code == code.lower(), f"geoip category is not lowercase: {code}"
        assert not code.startswith("merged-"), f"unstripped geoip category: {code}"
        assert not code.endswith("-ip"), f"unstripped geoip suffix: {code}"
    assert sites.get("cn"), "missing geosite:cn"
    assert ips.get("cn"), "missing geoip:cn"

    if args.native_dist:
        native_sites = geo.read_geosite(args.native_dist / "geosite.dat")
        native_ips = geo.read_geoip(args.native_dist / "geoip.dat")
        protection_sites = {
            code: [(kind, value) for kind, value, _ in native_sites.get(code, [])]
            for code in geo.CORE_OVERSEAS_PROTECT_CATEGORIES
        }
        protected_domains = geo.build_core_overseas_protection(
            protection_sites, list(geo.CORE_OVERSEAS_PROTECT_EXTRA_DOMAINS)
        )
        site_probe = {"cn": list(sites["cn"])}
        assert geo.protect_core_overseas_geosite(site_probe, protected_domains) == 0, (
            "hybrid geosite:cn overlaps core overseas rules"
        )
        ip_probe = {"cn": list(ips["cn"])}
        for code in geo.CORE_OVERSEAS_PROTECT_GEOIP_CATEGORIES:
            ip_probe[code] = list(native_ips.get(code, []))
        conflicts = geo.protect_core_overseas_geoip(ip_probe)
        assert not conflicts.get("cn", {}).get("adjusted", 0), (
            "hybrid geoip:cn overlaps protected overseas networks"
        )
    print(f"VERIFY PASSED: geosite={len(sites)} categories; geoip={len(ips)} categories")


if __name__ == "__main__":
    main()
