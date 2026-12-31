"""Stable source contribution summaries for Native Honk builds."""

from __future__ import annotations


def build_source_contribution_report(
    domain_sources: dict[str, list[tuple[int, str]]],
    cidr_sources: dict[str, list[str]],
) -> list[str]:
    """Report raw per-source counts without repeating expensive normalization."""
    lines = ["【来源贡献统计】", "域名规则："]
    lines.extend(
        f"  {name}：{len(entries):,}"
        for name, entries in sorted(domain_sources.items())
    )
    lines.append("中国 IP 网段：")
    lines.extend(
        f"  {name}：{len(entries):,}"
        for name, entries in sorted(cidr_sources.items())
    )
    return lines


def build_source_contribution_data(
    domain_sources: dict[str, list[tuple[int, str]]],
    cidr_sources: dict[str, list[str]],
) -> dict:
    """Build a stable machine-readable source contribution report for Hybrid."""
    names = sorted(set(domain_sources) | set(cidr_sources))
    sources = {}
    for name in names:
        domain_entries = len(domain_sources.get(name, []))
        cn_geoip_cidrs = len(cidr_sources.get(name, []))
        sources[name] = {
            "domain_entries": domain_entries,
            "cn_geoip_cidrs": cn_geoip_cidrs,
            "total_entries": domain_entries + cn_geoip_cidrs,
        }
    return {"schema_version": 1, "sources": sources}
