#!/usr/bin/env python3
"""Convert the already-built sing-box JSON rule sets into Honk geodata."""

from __future__ import annotations

import argparse
import importlib.util
import ipaddress
import json
import re
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
GEOSITE_RULE_FIELDS = {"domain", "domain_suffix", "domain_keyword", "domain_regex"}
GEOIP_RULE_FIELDS = {"ip_cidr", "geoip"}
spec = importlib.util.spec_from_file_location("honk_build_geo", HERE / "build-geo.py")
geo = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(geo)


def category_code(filename: str, prefixes: tuple[str, ...]) -> str:
    prefix = next((item for item in prefixes if filename.startswith(item)), None)
    if prefix is None:
        raise ValueError(f"Unexpected rule-set filename: {filename}")
    name = filename[len(prefix):-5]
    name = name.replace("@!cn", "-NOT-CN").replace("@cn", "-CN")
    # 输入文件可能重复携带数据类型前缀，例如
    # geosite-geosite-cn.json / geoip-geoip-cn.json。
    # Honk 的 geosite:cn / geoip:cn 依赖 .dat 内部类别代码为 CN。
    while name.lower().startswith(("geosite-", "geoip-")):
        name = name.split("-", 1)[1]
    code = re.sub(r"[^A-Za-z0-9_!-]+", "-", name).strip("-").lower()
    if not code:
        raise ValueError(f"Cannot derive a Honk category from {filename}")
    return code


def read_rule_files(directory: Path, prefixes: tuple[str, ...]) -> list[tuple[str, dict]]:
    files = sorted(
        path for path in directory.glob("*.json")
        if any(path.name.startswith(prefix) for prefix in prefixes)
    )
    if not files:
        raise FileNotFoundError(f"No {prefixes} rule-set JSON files found in {directory}")
    result = []
    for path in files:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
            raise ValueError(f"Invalid sing-box rule-set JSON: {path}")
        result.append((category_code(path.name, prefixes), data))
    return result


def convert_geosite(
    directory: Path,
    output: Path,
    exclude_categories: set[str] | None = None,
    priority_categories: tuple[str, ...] | None = None,
) -> dict:
    raw_by_code: dict[str, list[tuple[int, str]]] = defaultdict(list)
    merged: dict[str, list[tuple[int, str, list[bytes]]]] = {}
    stats = {"files": 0, "entries": 0, "excluded_files": 0}
    excluded = exclude_categories or set()
    for code, data in read_rule_files(directory, ("geositeip-", "geosite-")):
        code = geo.output_category_code(code)
        stats["files"] += 1
        if code in excluded:
            stats["excluded_files"] += 1
        entries: list[tuple[int, str]] = []
        for rule_index, rule in enumerate(data["rules"], 1):
            if not isinstance(rule, dict):
                raise ValueError(f"{code}: rule #{rule_index} must be an object")
            unsupported = set(rule) - GEOSITE_RULE_FIELDS
            if unsupported:
                raise ValueError(
                    f"{code}: unsupported geosite rule fields in {rule_index}: "
                    f"{', '.join(sorted(unsupported))}"
                )
            for field in sorted(GEOSITE_RULE_FIELDS):
                values = rule.get(field, []) or []
                if isinstance(values, str):
                    values = [values]
                if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
                    raise ValueError(f"{code}: {field} must contain strings in rule #{rule_index}")
                for value in values:
                    if field == "domain":
                        entries.append((geo.T_FULL, value.strip().lower().rstrip(".")))
                    elif field == "domain_suffix":
                        entries.append((geo.T_DOMAIN, value.strip().lower().lstrip(".").rstrip(".")))
                    elif field == "domain_keyword":
                        entries.append((geo.T_KEYWORD, value.strip().lower()))
                    elif field == "domain_regex":
                        cleaned = geo.clean_regex(value)
                        if cleaned:
                            entries.append((geo.T_REGEX, cleaned))
        if entries:
            raw_by_code[code].extend(entries)
    for code, entries in raw_by_code.items():
        cleaned, _ = geo.dedup_domains(entries)
        if not cleaned:
            continue
        merged[code] = [(kind, value, []) for kind, value in cleaned]
        stats["entries"] += len(cleaned)
    if not merged:
        raise ValueError("No supported domain rules found in geosite/geositeip JSON files")

    # Use all imported core categories for CN protection, even when a category
    # is excluded from the final output.
    core_categories = {
        code: list(merged.get(code, []))
        for code in geo.CORE_OVERSEAS_PROTECT_CATEGORIES
    }
    protected_core = geo.build_core_overseas_protection(
        core_categories,
        list(geo.CORE_OVERSEAS_PROTECT_EXTRA_DOMAINS),
    )
    stats["core_overseas_entries_removed"] = geo.protect_core_overseas_geosite(
        merged, protected_core
    )

    for code in list(merged):
        if code in excluded:
            merged.pop(code, None)
    if not merged:
        raise ValueError("No supported domain rules remain after configured exclusions")

    # Exclusions must run before CN-vs-geolocation overlap removal, so an
    # excluded CN category cannot suppress rules in the remaining fallback.
    stats["geolocation_not_cn_entries_removed"] = geo.protect_geolocation_not_cn(merged)
    stats["priority_overlaps_removed"] = geo.apply_geosite_category_priority(
        merged, priority_categories
    )
    stats["entries"] = sum(len(entries) for entries in merged.values())
    output.parent.mkdir(parents=True, exist_ok=True)
    geo.write_geosite(output, dict(sorted(merged.items())))
    return stats


def convert_geoip(
    directory: Path,
    output: Path,
    exclude_categories: set[str] | None = None,
    *,
    enforce_cn_minimum: bool = False,
) -> dict:
    raw_by_code: dict[str, list[ipaddress.IPv4Network | ipaddress.IPv6Network]] = defaultdict(list)
    merged: dict[str, list[tuple[bytes, int]]] = {}
    stats = {"files": 0, "entries": 0, "excluded_files": 0}
    excluded = exclude_categories or set()
    for code, data in read_rule_files(directory, ("geositeip-", "geoip-")):
        code = geo.output_category_code(code, geoip=True)
        stats["files"] += 1
        if code in excluded:
            stats["excluded_files"] += 1
        networks = []
        for rule_index, rule in enumerate(data["rules"], 1):
            if not isinstance(rule, dict):
                raise ValueError(f"{code}: rule #{rule_index} must be an object")
            unsupported = set(rule) - GEOIP_RULE_FIELDS
            if unsupported:
                raise ValueError(
                    f"{code}: unsupported geoip rule fields in rule #{rule_index}: "
                    f"{', '.join(sorted(unsupported))}"
                )
            if rule.get("geoip"):
                raise ValueError(
                    f"{code}: sing-box geoip country-code selectors cannot be converted "
                    "to Honk CIDRs without an IP database; provide ip_cidr rules"
                )
            values = rule.get("ip_cidr", []) or []
            if isinstance(values, str):
                values = [values]
            if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
                raise ValueError(f"{code}: ip_cidr must contain strings in rule #{rule_index}")
            for value in values:
                networks.append(ipaddress.ip_network(value, strict=False))
        if networks:
            raw_by_code[code].extend(networks)
    for code, networks in raw_by_code.items():
        if not networks:
            continue
        v4 = ipaddress.collapse_addresses([net for net in networks if net.version == 4])
        v6 = ipaddress.collapse_addresses([net for net in networks if net.version == 6])
        collapsed = list(v4) + list(v6)
        merged[code] = [(net.network_address.packed, net.prefixlen) for net in collapsed]
        stats["entries"] += len(merged[code])
    if "cn" not in merged:
        raise ValueError("Missing canonical CN category: Honk requires geoip:cn")
    if "cn" in excluded:
        raise ValueError("exclude.all must not remove the required geoip:cn category")
    if not merged:
        raise ValueError("No ip_cidr rules found in geoip/geositeip JSON files")

    # Keep excluded core ranges available for CN subtraction, then omit them
    # from the published category set.
    protection_stats = geo.protect_core_overseas_geoip(merged)
    stats["protected_cn_networks_adjusted"] = (
        protection_stats.get("cn", {}).get("adjusted", 0)
    )
    for code in excluded:
        if code != "cn":
            merged.pop(code, None)
    if not merged:
        raise ValueError("No GeoIP categories remain after configured exclusions")
    if enforce_cn_minimum:
        geo.validate_cn_geoip_count(merged)
    stats["entries"] = sum(len(entries) for entries in merged.values())
    output.parent.mkdir(parents=True, exist_ok=True)
    geo.write_geoip(output, dict(sorted(merged.items())))
    return stats


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--singbox-dist", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--config", type=Path, default=HERE.parent / "config.json")
    args = parser.parse_args()
    config = json.loads(args.config.read_text(encoding="utf-8"))
    source_mode = config.get("source_mode", "native")
    excluded_categories = geo.load_excluded_categories(config)
    if "cn" in excluded_categories:
        raise ValueError("exclude.all must not remove the required geoip:cn category")
    excluded_geosite_categories = geo.load_excluded_geosite_categories(args.config)
    excluded_site_categories = excluded_categories | excluded_geosite_categories
    priority_categories = geo.load_geosite_category_priority(args.config)
    geosite = args.out_dir / "geosite.dat"
    geoip = args.out_dir / "geoip.dat"
    site_stats = convert_geosite(
        args.singbox_dist, geosite, excluded_site_categories, priority_categories,
    )
    ip_stats = convert_geoip(
        args.singbox_dist,
        geoip,
        excluded_categories,
        enforce_cn_minimum=source_mode == "sing-box",
    )
    summary = [
        "构建模式：sing-box 规则转换",
        "规则来源：sing-box 已构建规则集",
        f"排除分类：{', '.join(sorted(excluded_categories)) if excluded_categories else '无'}",
        f"GeoSite 单独排除：{', '.join(sorted(excluded_geosite_categories)) if excluded_geosite_categories else '无'}",
        f"GeoSite 核心海外保护：从 CN 移除 {site_stats['core_overseas_entries_removed']} 条重叠规则",
        f"CN 优先去重：geolocation-!cn 移除 {site_stats['geolocation_not_cn_entries_removed']} 条",
        f"GeoSite 优先级：{' > '.join(priority_categories) if priority_categories else '无'} > 其他，移除 {site_stats['priority_overlaps_removed']} 条低优先级重叠规则",
        f"GeoIP 海外冲突保护：从 CN 移除 {ip_stats['protected_cn_networks_adjusted']} 个网段",
        f"geosite.dat：{site_stats['files']} 个文件（排除 {site_stats['excluded_files']} 个），{site_stats['entries']:,} 条规则",
        f"geoip.dat：{ip_stats['files']} 个文件（排除 {ip_stats['excluded_files']} 个），{ip_stats['entries']:,} 条网段",
    ]
    build_file = args.out_dir / "BUILD.txt"
    build_file.write_text("\n".join(summary) + "\n", encoding="utf-8")
    geo.append_category_inventory(build_file, geosite, geoip)
    print("\n".join(summary))


if __name__ == "__main__":
    main()
