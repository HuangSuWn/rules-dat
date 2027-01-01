#!/usr/bin/env python3
"""Validate Honk geodata generated from sing-box, including CN protection."""

import argparse
import ipaddress
from pathlib import Path
import importlib.util


def require(condition: bool, message: str) -> None:
    """Raise an explicit verification error even when Python assertions are optimized out."""
    if not condition:
        raise RuntimeError(message)

here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("honk_build_geo", here / "build-geo.py")
require(spec and spec.loader, "unable to load the Honk GeoData builder")
geo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(geo)


CN_IP_PROBES = (
    "223.5.5.5",
    "114.114.114.114",
    "119.29.29.29",
    "180.101.50.242",
    "240e::1",
    "2409:8000::1",
)
OVERSEAS_IP_PROBES = (
    "8.8.8.8",
    "1.1.1.1",
    "149.154.167.50",
    "140.82.112.4",
    "104.21.89.181",
)


def validate_cn_ip_samples(entries: list[tuple[bytes, int]]) -> None:
    """Check representative mainland IPv4/IPv6 and overseas IPs against CN."""
    networks = {4: [], 6: []}
    for raw, prefix in entries:
        network = ipaddress.ip_network(
            (ipaddress.ip_address(raw), prefix), strict=False
        )
        networks[network.version].append(network)

    def is_cn(value: str) -> bool:
        address = ipaddress.ip_address(value)
        return any(address in network for network in networks[address.version])

    for value in CN_IP_PROBES:
        require(is_cn(value), f"expected CN IP missing from geoip:cn: {value}")
    for value in OVERSEAS_IP_PROBES:
        require(
            not is_cn(value),
            f"overseas IP wrongly included in geoip:cn: {value}",
        )


def validate_cn_geoip(ips: dict[str, list[tuple[bytes, int]]]) -> None:
    """Apply the same CN CIDR floor and sample checks in every import mode."""
    require(ips.get("cn"), "missing geoip:cn")
    geo.validate_cn_geoip_count(ips)
    validate_cn_ip_samples(ips["cn"])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path)
    parser.add_argument("--native-dist", type=Path)
    args = parser.parse_args()

    sites = geo.read_geosite(args.dist / "geosite.dat")
    ips = geo.read_geoip(args.dist / "geoip.dat")
    require(sites and all(entries for entries in sites.values()), "empty geosite category")
    require(ips and all(entries for entries in ips.values()), "empty geoip category")

    for code in sites:
        require(code == code.lower(), f"geosite category is not lowercase: {code}")
        require(not code.startswith("merged-"), f"unstripped geosite category: {code}")
    for code in ips:
        require(code == code.lower(), f"geoip category is not lowercase: {code}")
        require(not code.startswith("merged-"), f"unstripped geoip category: {code}")
        require(not code.endswith("-ip"), f"unstripped geoip suffix: {code}")
    validate_cn_geoip(ips)

    excluded_geosite_categories = geo.load_effective_excluded_geosite_categories()
    excluded_geoip_categories = geo.load_excluded_categories()
    require(
        not (set(sites) & excluded_geosite_categories),
        "excluded GeoSite categories remain in output",
    )
    require(
        not (set(ips) & excluded_geoip_categories),
        "excluded GeoIP categories remain in output",
    )
    if "cn" not in excluded_geosite_categories:
        geo.validate_cn_geosite_count(sites)
    if args.native_dist and "video" not in excluded_geosite_categories:
        geo.validate_video_geosite_count(sites)
        geo.validate_video_geosite_samples(sites)
    if args.native_dist and "assets" not in excluded_geosite_categories:
        geo.validate_assets_geosite_count(sites)
        geo.validate_assets_geosite_samples(sites)

    native_sites = {}
    native_ips = {}
    custom_cn_keys = set()
    if args.native_dist:
        native_sites = geo.read_geosite(args.native_dist / "geosite.dat")
        native_ips = geo.read_geoip(args.native_dist / "geoip.dat")
        custom_cn = geo.load_custom_geosite(geo.HERE.parent / "geosite").get("cn", [])
        custom_cn_keys = {(kind, value) for kind, value, *_ in custom_cn}

    if "cn" in sites:
        # Include selected native core categories even when they are not part
        # of the final output, matching the builder's protection source.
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
                if (not args.native_dist or (entry[0], entry[1]) not in custom_cn_keys)
            ]
        }
        require(
            geo.protect_core_overseas_geosite(cn_probe, protected_core) == 0,
            "geosite:cn still overlaps protected core overseas selectors",
        )

        geolocation_probe = {
            "cn": list(sites.get("cn", [])),
            "geolocation-!cn": list(sites.get("geolocation-!cn", [])),
        }
        require(
            geo.protect_geolocation_not_cn(geolocation_probe) == 0,
            "geosite:geolocation-!cn still overlaps geosite:cn",
        )

    site_priority_probe = {
        code: list(entries) for code, entries in sites.items()
    }
    require(
        geo.apply_geosite_category_priority(
            site_priority_probe, geo.load_geosite_category_priority()
        ) == 0,
        "geosite still contains entries fully covered by a higher-priority category",
    )

    # For Hybrid, add unmerged native protection sources to the probe. For
    # pure sing-box, the converter has already protected CN using its own
    # imported categories before applying output exclusions.
    ip_probe = {code: list(entries) for code, entries in ips.items()}
    if args.native_dist:
        for code in geo.CORE_OVERSEAS_PROTECT_GEOIP_CATEGORIES:
            ip_probe[code] = list(ip_probe.get(code, [])) + list(native_ips.get(code, []))
    conflicts = geo.protect_core_overseas_geoip(ip_probe)
    require(
        not conflicts.get("cn", {}).get("adjusted", 0),
        "geoip:cn overlaps protected overseas service networks",
    )

    print(f"VERIFY PASSED: geosite={len(sites)} categories; geoip={len(ips)} categories")


if __name__ == "__main__":
    main()
