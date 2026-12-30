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
    assert ips.get("cn"), "missing geoip:cn"

    excluded_geosite_categories = geo.load_effective_excluded_geosite_categories()
    if "cn" not in excluded_geosite_categories:
        geo.validate_cn_geosite_count(sites)
    if args.native_dist and "video" not in excluded_geosite_categories:
        geo.validate_video_geosite_count(sites)

    if args.native_dist:
        native_sites = geo.read_geosite(args.native_dist / "geosite.dat")
        native_ips = geo.read_geoip(args.native_dist / "geoip.dat")
        if "cn" in sites:
            custom_cn = geo.load_custom_geosite(geo.HERE.parent / "geosite").get("cn", [])
            custom_cn_keys = {(kind, value) for kind, value, *_ in custom_cn}
            core_categories = {
                code: list(sites.get(code, [])) + list(native_sites.get(code, []))
                for code in geo.CORE_OVERSEAS_PROTECT_CATEGORIES
            }
            protected_core = geo.build_core_overseas_protection(
                core_categories,
                list(geo.CORE_OVERSEAS_PROTECT_EXTRA_DOMAINS),
            )
            cn_probe = {
                "cn": [
                    entry for entry in sites["cn"]
                    if (entry[0], entry[1]) not in custom_cn_keys
                ]
            }
            assert geo.protect_core_overseas_geosite(cn_probe, protected_core) == 0, (
                "hybrid geosite:cn still overlaps protected core overseas selectors"
            )
        site_priority_probe = {
            code: list(entries) for code, entries in sites.items()
        }
        assert geo.apply_geosite_category_priority(site_priority_probe) == 0, (
            "hybrid geosite still contains entries fully covered by a higher-priority category"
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
