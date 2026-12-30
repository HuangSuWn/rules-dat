#!/usr/bin/env python3
"""Merge selected and renamed native Honk categories into sing-box geodata."""

from __future__ import annotations

import argparse
import datetime
import ipaddress
import json
import re
from pathlib import Path
import importlib.util

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("honk_build_geo", HERE / "build-geo.py")
geo = importlib.util.module_from_spec(spec)
assert spec and spec.loader
spec.loader.exec_module(geo)


def normalize_list(config: dict, key: str, *, geoip: bool = False) -> set[str]:
    values = geo.get_config_value(config, key, [])
    if not isinstance(values, list) or any(not isinstance(v, str) or not v.strip() for v in values):
        raise ValueError(f"honk config {key} must be an array of non-empty category names")
    return {geo.output_category_code(v.strip(), geoip=geoip) for v in values}


def normalize_rename_map(config: dict, key: str, *, geoip: bool = False) -> dict[str, str]:
    values = geo.get_config_value(config, key, {})
    if not isinstance(values, dict):
        raise ValueError(f"honk config {key} must be an object mapping source categories to target categories")
    normalized: dict[str, str] = {}
    for source, target in values.items():
        if not isinstance(source, str) or not source.strip():
            raise ValueError(f"honk config {key} entries must have non-empty source names")
        if target is None:
            target = source
        if not isinstance(target, str) or not target.strip():
            raise ValueError(f"honk config {key} entries must have a non-empty target category name")
        source_code = geo.output_category_code(source.strip(), geoip=geoip)
        target_code = geo.output_category_code(target.strip(), geoip=geoip)
        if source_code in normalized and normalized[source_code] != target_code:
            raise ValueError(f"Conflicting normalized source category in {key}: {source_code}")
        normalized[source_code] = target_code
    # Identity mappings mean "include without renaming" and need no separate map entry.
    return {
        source: target for source, target in normalized.items()
        if source != target
    }


PROTECTED_GEOSITE_CATEGORIES = set(geo.CORE_OVERSEAS_PROTECT_CATEGORIES)
PROTECTED_GEOIP_CATEGORIES = set(geo.CORE_OVERSEAS_PROTECT_GEOIP_CATEGORIES)
PROTECTED_EXTRA_DOMAINS = {
    value for kind, value in geo.CORE_OVERSEAS_PROTECT_EXTRA_DOMAINS
}


def _domain_rules_overlap(left: tuple[int, str], right: tuple[int, str]) -> bool:
    left_kind, left_value = left
    right_kind, right_value = right
    if left_kind not in (geo.T_DOMAIN, geo.T_FULL) or right_kind not in (geo.T_DOMAIN, geo.T_FULL):
        return False
    if left_value == right_value:
        return True
    if left_kind == geo.T_DOMAIN and right_value.endswith("." + left_value):
        return True
    if right_kind == geo.T_DOMAIN and left_value.endswith("." + right_value):
        return True
    return False


def protect_cn_geosite(
    mapping: dict[str, list[tuple]],
    protection_source: dict[str, list[tuple]] | None = None,
) -> int:
    """Use full native core categories, including categories not selected for merge."""
    source = protection_source or mapping
    protected = [
        (kind, value)
        for code in PROTECTED_GEOSITE_CATEGORIES
        for kind, value, *_ in source.get(code, [])
    ]
    protected.extend((geo.T_DOMAIN, value) for value in PROTECTED_EXTRA_DOMAINS)
    if not protected:
        return 0

    # Index exact protected values and suffix rules once. The previous implementation
    # scanned every protected domain for every CN entry (O(CN * overseas)).
    exact_entries = set(protected)
    domain_rules = [
        (kind, value) for kind, value in protected
        if kind in (geo.T_DOMAIN, geo.T_FULL)
    ]
    exact_values = {value for _, value in domain_rules}
    protected_suffixes = {value for kind, value in domain_rules if kind == geo.T_DOMAIN}
    protected_ancestors = set()
    for _, value in domain_rules:
        labels = value.split(".")
        for index in range(len(labels)):
            protected_ancestors.add(".".join(labels[index:]))

    def overlaps(kind: int, value: str) -> bool:
        if (kind, value) in exact_entries:
            return True
        if kind not in (geo.T_DOMAIN, geo.T_FULL):
            return False
        if value in exact_values:
            return True

        # A protected suffix covers this CN entry or one of its parent domains.
        parent = value
        while "." in parent:
            parent = parent.split(".", 1)[1]
            if parent in protected_suffixes:
                return True

        # A CN suffix also overlaps protected full/suffix entries below it.
        return kind == geo.T_DOMAIN and value in protected_ancestors

    kept = []
    removed = 0
    for entry in mapping.get("cn", []):
        kind, value, *rest = entry
        if overlaps(kind, value):
            removed += 1
        else:
            kept.append(entry)
    mapping["cn"] = kept

    # Retain the fail-closed postcondition check, using the same indexed lookup.
    conflicts = [
        (kind, value)
        for kind, value, *_ in kept
        if overlaps(kind, value)
    ]
    if conflicts:
        raise ValueError(f"Protected overseas geosite overlap remains in CN: {conflicts[:5]}")
    return removed


def protect_cn_geoip(
    mapping: dict[str, list[tuple[bytes, int]]],
    protection_source: dict[str, list[tuple[bytes, int]]] | None = None,
) -> tuple[int, int]:
    """Subtract core overseas networks even when their categories are not merged."""
    source = protection_source or mapping
    protected = [
        ipaddress.ip_network((ipaddress.ip_address(raw), prefix), strict=False)
        for code in PROTECTED_GEOIP_CATEGORIES
        for raw, prefix in source.get(code, [])
    ]
    cn_networks = [
        ipaddress.ip_network((ipaddress.ip_address(raw), prefix), strict=False)
        for raw, prefix in mapping.get("cn", [])
    ]
    protected_v4 = list(ipaddress.collapse_addresses(n for n in protected if n.version == 4))
    protected_v6 = list(ipaddress.collapse_addresses(n for n in protected if n.version == 6))
    cn_v4 = list(ipaddress.collapse_addresses(n for n in cn_networks if n.version == 4))
    cn_v6 = list(ipaddress.collapse_addresses(n for n in cn_networks if n.version == 6))
    cn_v4, hits4 = geo.subtract_networks(cn_v4, protected_v4)
    cn_v6, hits6 = geo.subtract_networks(cn_v6, protected_v6)
    mapping["cn"] = [(net.network_address.packed, net.prefixlen) for net in cn_v4 + cn_v6]
    remaining = [
        ipaddress.ip_network((ipaddress.ip_address(raw), prefix), strict=False)
        for raw, prefix in mapping.get("cn", [])
    ]

    # Both sides are collapsed CIDR sets. Verify overlap with a sorted interval
    # sweep instead of materializing an O(CN * overseas) Cartesian product.
    def first_overlap(left: list, right: list):
        for version in (4, 6):
            right_nets = sorted(
                (net for net in right if net.version == version),
                key=lambda net: int(net.network_address),
            )
            left_nets = sorted(
                (net for net in left if net.version == version),
                key=lambda net: int(net.network_address),
            )
            index = 0
            for candidate in left_nets:
                start = int(candidate.network_address)
                end = int(candidate.broadcast_address)
                while index < len(right_nets) and int(right_nets[index].broadcast_address) < start:
                    index += 1
                if index < len(right_nets) and int(right_nets[index].network_address) <= end:
                    return candidate, right_nets[index]
        return None

    conflict = first_overlap(remaining, protected_v4 + protected_v6)
    if conflict:
        raise ValueError(f"Protected overseas GeoIP overlap remains in CN: {conflict}")
    return hits4 + hits6, hits4 + hits6


def remove_excluded_categories(
    mapping: dict,
    excluded: set[str],
    *,
    required_category: str | None = None,
) -> int:
    """Remove configured categories and optionally enforce one required category."""
    removed = sorted(set(mapping) & excluded)
    for code in removed:
        del mapping[code]
    if required_category and not mapping.get(required_category):
        raise ValueError(
            f"Hybrid geodata:{required_category} is missing or empty after final exclusions"
        )
    return len(removed)


def merge_geosite(
    base_path: Path,
    native_path: Path,
    categories: set[str],
    rename_map: dict[str, str] | None = None,
    excluded_categories: set[str] | None = None,
    custom_cn_entries: list[tuple[int, str]] | None = None,
    priority_categories: tuple[str, ...] | None = None,
) -> dict:
    rename_map = rename_map or {}
    base = geo.read_geosite(base_path)
    native = geo.read_geosite(native_path)
    normalized_native: dict[str, list[tuple]] = {}
    for code, entries in native.items():
        target = geo.output_category_code(code)
        normalized_native.setdefault(target, []).extend(entries)
    missing = categories - set(normalized_native)
    if missing:
        raise ValueError(f"Native geosite categories not found: {', '.join(sorted(missing))}")

    combined: dict[str, list[tuple]] = {}
    for code, entries in base.items():
        target = geo.output_category_code(code)
        combined.setdefault(target, []).extend(entries)
    for source in categories:
        target = rename_map.get(source, source)
        combined.setdefault(target, []).extend(normalized_native[source])

    output = {}
    for code, entries in combined.items():
        cleaned, _ = geo.deduplicate_geosite_entries(entries)
        output[code] = cleaned
    if custom_cn_entries:
        geo.preserve_custom_cn_entries(output, custom_cn_entries)
    # Exclude disabled categories before CN protection and priority filtering,
    # so the next enabled category inherits priority without losing covered rules.
    excluded_count = (
        remove_excluded_categories(output, excluded_categories)
        if excluded_categories is not None else 0
    )
    geolocation_not_cn_removed = geo.protect_geolocation_not_cn(output)
    priority_overlap_removed = geo.apply_geosite_category_priority(
        output, priority_categories
    )
    category_counts = {code: len(entries) for code, entries in output.items()}
    geo.write_geosite(base_path, dict(sorted(output.items())))
    renamed = sum(1 for source in categories if rename_map.get(source, source) != source)
    return {
        "selected_categories": len(categories),
        "renamed_categories": renamed,
        "categories": len(output),
        "geolocation_not_cn_entries_removed": geolocation_not_cn_removed,
        "priority_overlaps_removed": priority_overlap_removed,
        "excluded_categories_removed": excluded_count,
        "category_counts": category_counts,
    }


def merge_geoip(
    base_path: Path,
    native_path: Path,
    categories: set[str],
    rename_map: dict[str, str] | None = None,
    custom_geoip: dict[str, list[tuple[bytes, int]]] | None = None,
    excluded_categories: set[str] | None = None,
) -> dict:
    rename_map = rename_map or {}
    base = geo.read_geoip(base_path)
    native = geo.read_geoip(native_path)
    normalized_native: dict[str, list[tuple[bytes, int]]] = {}
    for code, entries in native.items():
        normalized_native.setdefault(geo.output_category_code(code, geoip=True), []).extend(entries)
    missing = categories - set(normalized_native)
    if missing:
        raise ValueError(f"Native geoip categories not found: {', '.join(sorted(missing))}")

    output: dict[str, list[tuple[bytes, int]]] = {}
    for code, entries in base.items():
        output.setdefault(geo.output_category_code(code, geoip=True), []).extend(entries)
    for source in categories:
        target = rename_map.get(source, source)
        output.setdefault(target, []).extend(normalized_native[source])
    for code, entries in (custom_geoip or {}).items():
        target = geo.output_category_code(code, geoip=True)
        output.setdefault(target, []).extend(entries)

    for code, entries in output.items():
        networks = [
            ipaddress.ip_network((ipaddress.ip_address(raw), prefix), strict=False)
            for raw, prefix in entries
        ]
        collapsed4 = ipaddress.collapse_addresses([net for net in networks if net.version == 4])
        collapsed6 = ipaddress.collapse_addresses([net for net in networks if net.version == 6])
        output[code] = [
            (net.network_address.packed, net.prefixlen)
            for net in list(collapsed4) + list(collapsed6)
        ]
    protected_removed, protected_hits = protect_cn_geoip(output, normalized_native)
    excluded_count = (
        remove_excluded_categories(output, excluded_categories, required_category="cn")
        if excluded_categories is not None else 0
    )
    category_counts = {code: len(entries) for code, entries in output.items()}
    geo.write_geoip(base_path, dict(sorted(output.items())))
    renamed = sum(1 for source in categories if rename_map.get(source, source) != source)
    return {
        "selected_categories": len(categories),
        "renamed_categories": renamed,
        "categories": len(output),
        "protected_cn_networks_adjusted": protected_removed,
        "protected_cn_networks_touched": protected_hits,
        "excluded_categories_removed": excluded_count,
        "category_counts": category_counts,
    }


def exclude_final_categories(
    out_dir: Path,
    config: dict,
    priority_categories: tuple[str, ...] | None = None,
) -> dict[str, int]:
    """Apply the configured exclusions after every Hybrid source has been merged."""
    excluded_geosite = (
        normalize_list(config, "exclude_categories")
        | normalize_list(config, "exclude_geosite_categories")
    )
    excluded_geoip = normalize_list(config, "exclude_categories", geoip=True)
    if "cn" in excluded_geoip:
        raise ValueError("exclude_categories must not remove the required geoip:cn category")

    geosite_path = out_dir / "geosite.dat"
    geoip_path = out_dir / "geoip.dat"
    sites = geo.read_geosite(geosite_path)
    ips = geo.read_geoip(geoip_path)

    removed_geosite = remove_excluded_categories(sites, excluded_geosite)
    if priority_categories is None:
        priority_categories = geo.load_geosite_category_priority(config)
    geo.apply_geosite_category_priority(sites, priority_categories)
    removed_geoip = remove_excluded_categories(
        ips, excluded_geoip, required_category="cn"
    )

    geo.write_geosite(geosite_path, dict(sorted(sites.items())))
    geo.write_geoip(geoip_path, dict(sorted(ips.items())))
    return {
        "geosite_categories_removed": removed_geosite,
        "geoip_categories_removed": removed_geoip,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-dist", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--config", type=Path, default=HERE.parent / "config.json")
    args = parser.parse_args()
    config = json.loads(args.config.read_text(encoding="utf-8"))
    priority_categories = geo.load_geosite_category_priority(args.config)

    site_rename = normalize_rename_map(config, "native_geosite_rename")
    ip_rename = normalize_rename_map(config, "native_geoip_rename", geoip=True)
    geosite_dir = HERE.parent / "geosite"
    custom_geosite = geo.load_custom_geosite(geosite_dir)
    custom_geosite_categories = set(custom_geosite)
    custom_geoip = geo.load_custom_geoip(HERE.parent / "geoip")
    excluded_geosite = (
        normalize_list(config, "exclude_categories")
        | normalize_list(config, "exclude_geosite_categories")
    )
    excluded_geoip = normalize_list(config, "exclude_categories", geoip=True)
    if "cn" in excluded_geoip:
        raise ValueError("exclude_categories must not remove the required geoip:cn category")

    site_candidates = (
        normalize_list(config, "native_geosite_categories")
        | set(site_rename)
        | custom_geosite_categories
    )
    # Exclude by final target name, so aliases such as chinamedia -> video
    # are skipped before they are required from the native build.
    site_categories = {
        source for source in site_candidates
        if site_rename.get(source, source) not in excluded_geosite
    }
    ip_categories = normalize_list(config, "native_geoip_categories", geoip=True) | set(ip_rename)
    if not site_categories and not ip_categories:
        raise ValueError("Hybrid mode requires at least one native category or rename mapping")

    site_stats = merge_geosite(
        args.out_dir / "geosite.dat",
        args.native_dist / "geosite.dat",
        site_categories,
        site_rename,
        excluded_geosite,
        custom_geosite.get("cn", []) if "cn" not in excluded_geosite else [],
        priority_categories,
    )
    ip_stats = merge_geoip(
        args.out_dir / "geoip.dat",
        args.native_dist / "geoip.dat",
        ip_categories,
        ip_rename,
        custom_geoip,
        excluded_geoip,
    )
    exclusion_stats = {
        "geosite_categories_removed": site_stats["excluded_categories_removed"],
        "geoip_categories_removed": ip_stats["excluded_categories_removed"],
    }
    summary = [
        f"原生分类合并：GeoSite {len(site_categories)} 个，GeoIP {len(ip_categories)} 个，自定义 GeoIP {len(custom_geoip)} 个",
        f"分类重命名：GeoSite {site_stats['renamed_categories']} 个，GeoIP {ip_stats['renamed_categories']} 个",
        f"大陆 IP 网段保护：调整 {ip_stats['protected_cn_networks_adjusted']} 个网段",
        f"CN 优先去重：geolocation-!cn 移除 {site_stats['geolocation_not_cn_entries_removed']} 条",
        f"GeoSite 优先级：{' > '.join(priority_categories) if priority_categories else '无'} > 其他，移除 {site_stats['priority_overlaps_removed']} 条",
        f"GeoSite 单独排除：{', '.join(sorted(normalize_list(config, 'exclude_geosite_categories'))) if normalize_list(config, 'exclude_geosite_categories') else '无'}",
        f"排除分类：GeoSite {exclusion_stats['geosite_categories_removed']} 个，GeoIP {exclusion_stats['geoip_categories_removed']} 个",
    ]
    build_file = args.out_dir / "BUILD.txt"
    native_build_file = args.native_dist / "BUILD.txt"
    native_build_lines = (
        native_build_file.read_text(encoding="utf-8").splitlines()
        if native_build_file.is_file() else []
    )
    native_source_entry_counts: dict[str, int] = {}
    if "【来源贡献统计】" in native_build_lines:
        start = native_build_lines.index("【来源贡献统计】") + 1
        end = next(
            (i for i in range(start, len(native_build_lines)) if native_build_lines[i].startswith(("【", "["))),
            len(native_build_lines),
        )
        for line in native_build_lines[start:end]:
            if not line.startswith("  ") or "：" not in line:
                continue
            source_name, details = line.strip().split("：", 1)
            if source_name in {"域名规则", "中国 IP 网段"}:
                continue
            match = re.search(r"原始\s+([\d,]+)\s*条", details)
            if match:
                original_count = int(match.group(1).replace(",", ""))
            elif re.fullmatch(r"[\d,]+", details.strip()):
                original_count = int(details.strip().replace(",", ""))
            else:
                continue
            native_source_entry_counts[source_name] = (
                native_source_entry_counts.get(source_name, 0) + original_count
            )
    native_source_contribution_section = [
        f"- {name}：{count:,}"
        for name, count in sorted(native_source_entry_counts.items())
    ]

    final_summary = [
        f"构建时间：{datetime.datetime.now().isoformat(timespec='seconds')}",
        "构建模式：混合（sing-box 基础规则 + 原生分类）",
        "",
        "【混合合并统计】",
        *summary,
        "",
        "【原生来源贡献】",
        *(native_source_contribution_section or ["无可用来源统计"]),
    ]
    build_file.write_text("\n".join(final_summary) + "\n", encoding="utf-8")
    geo.append_category_inventory(
        build_file,
        args.out_dir / "geosite.dat",
        args.out_dir / "geoip.dat",
        geosite_counts=site_stats["category_counts"],
        geoip_counts=ip_stats["category_counts"],
    )


if __name__ == "__main__":
    main()
