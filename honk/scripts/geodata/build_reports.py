"""Native Honk build report and inventory output."""

import datetime
import json
import time
from pathlib import Path

from geodata.codec import append_category_inventory
from geodata.reporting import (
    build_source_contribution_data,
    build_source_contribution_report,
)


def write_native_build_reports(
    build_txt: Path | None,
    out_geosite: Path,
    out_geoip: Path,
    out_sites: dict[str, list],
    out_ips: dict[str, list],
    source_report: list[str],
    domain_source_entries: dict[str, list[tuple[int, str]]],
    cn_ip_source_entries: dict[str, list[str]],
    domain_bucket_stats: dict[str, dict[str, int]],
    final_geosite_totals: dict[str, int],
    ip_bucket_stats: dict[str, dict[str, int]],
    priority_categories: list[str],
    excluded_geosite_categories: set[str],
    excluded_geoip_categories: set[str],
    priority_overlap_removed: int,
    final_geoip_protection_stats: dict[str, dict[str, int]],
) -> None:
    """Write the existing native BUILD.json and BUILD.txt reports unchanged."""
    if build_txt is None:
        return

    report_started = time.perf_counter()
    source_contribution_report = build_source_contribution_report(
        domain_source_entries, cn_ip_source_entries
    )
    source_contribution_data = build_source_contribution_data(
        domain_source_entries, cn_ip_source_entries
    )
    build_json = build_txt.with_name("BUILD.json")
    build_json.write_text(
        json.dumps(
            source_contribution_data,
            ensure_ascii=False,
            indent=2,
            sort_keys=True,
        ) + "\n",
        encoding="utf-8",
    )
    source_report_seconds = time.perf_counter() - report_started
    print(
        f"  来源贡献统计耗时：{source_report_seconds:.2f} 秒",
        flush=True,
    )

    domain_totals = {
        key: sum(stats[key] for stats in domain_bucket_stats.values())
        for key in ("raw", "exact", "excluded", "subsumed", "final")
    }
    gs_sz = out_geosite.stat().st_size
    gi_sz = out_geoip.stat().st_size
    summary = [
        f"构建时间：{datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8))).isoformat(timespec='seconds')}",
        "构建模式：原生规则融合",
        "",
        "【数据文件】",
        f"geosite.dat：{len(out_sites):,} 个分类，{sum(len(items) for items in out_sites.values()):,} 条规则，{gs_sz:,} 字节",
        f"geoip.dat：{len(out_ips):,} 个分类，{sum(len(items) for items in out_ips.values()):,} 条网段，{gi_sz:,} 字节",
        "",
        "【数据来源】",
        *source_report,
        "",
        "【规则处理汇总】",
        (
            f"域名：输入 {domain_totals['raw']:,} 条，精确去重后 {domain_totals['exact']:,} 条，"
            f"排除 {domain_totals['excluded']:,} 条，后缀覆盖 {domain_totals['subsumed']:,} 条，"
            f"最终 {domain_totals['final']:,} 条"
        ),
        (
            f"GeoSite 最终清理：无效 {final_geosite_totals['invalid']:,} 条，"
            f"重复 {final_geosite_totals['duplicate']:,} 条，"
            f"后缀覆盖 {final_geosite_totals['subsumed']:,} 条"
        ),
        f"GeoIP：最终保留 {sum(len(items) for items in out_ips.values()):,} 条网段",
        (
            "中国 GeoIP 融合："
            f"IPv4 有效输入 {ip_bucket_stats['CN']['raw_v4']:,} → 聚合后 {ip_bucket_stats['CN']['aggregated_v4']:,} "
            f"→ 最终 {ip_bucket_stats['CN']['col_v4']:,}；"
            f"IPv6 有效输入 {ip_bucket_stats['CN']['raw_v6']:,} → 聚合后 {ip_bucket_stats['CN']['aggregated_v6']:,} "
            f"→ 最终 {ip_bucket_stats['CN']['col_v6']:,}"
        ),
        "",
        "【分类优先级与 IP 保护】",
        f"GeoSite 优先级：{' > '.join(priority_categories) if priority_categories else '无'} > 其他，移除 {priority_overlap_removed:,} 条低优先级重叠规则",
        f"GeoSite 排除分类：{', '.join(sorted(excluded_geosite_categories)) if excluded_geosite_categories else '无'}",
        f"GeoIP 排除分类：{', '.join(sorted(excluded_geoip_categories)) if excluded_geoip_categories else '无'}",
        (
            "GeoIP 大陆网段保护调整："
            f"{sum(data['adjusted'] for data in final_geoip_protection_stats.values()):,} 个网段"
        ),
        "",
        *source_contribution_report,
        "",
    ]
    build_txt.write_text("\n".join(summary) + "\n", encoding="utf-8")
    append_category_inventory(
        build_txt,
        out_geosite,
        out_geoip,
        geosite_counts={code: len(entries) for code, entries in out_sites.items()},
        geoip_counts={code: len(entries) for code, entries in out_ips.items()},
    )
