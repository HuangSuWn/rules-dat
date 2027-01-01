#!/usr/bin/env python3
"""多源融合 + 深度去重的 honk geosite.dat / geoip.dat 构建器。

融合数据源：
  1. MetaCubeX/meta-rules-dat（基础 geosite.dat / geoip.dat，亦为 Surfing 全部 .mrs 的上游）
  2. blackmatrix7/ios_rule_script（rule/Clash 完整 *_Classical.yaml / *_Domain.yaml / *_IP.yaml）
  3. GitMetaio/Surfing（AWAvenue-Ads-Rule、自定义放行/IMS 规则、WebRTC.list）
  4. Hackl0us/GeoIP2-CN（CN-ip-cidr.txt IPv4）
  5. ispip.clang.cn/all_cn_ipv6.txt（大陆运营商 IPv6）
  6. X-Shelby/geoip（cn_v4.txt + cn_v6.txt）
  7. IPinfo Lite 免费国家数据库（ipinfo_lite.csv.gz，按 country_code == CN 提取 IPv4+IPv6）

去重与冲突消解：
  - 域名：规范化 + 精确去重 + 反转标签 Trie 后缀覆盖消除（母域覆盖子域与同域 full）
         + Rust regex 兼容性过滤（剔除 PCRE 环视/反向引用）
         + 跨类冲突扣减（放行白名单从广告剔除；海外核心域名从大陆直连剔除；
           大陆镜像与已分类专属域从海外兜底剔除）
  - IP：过滤保留/私网/假 IP（公共集合）+ ipaddress.collapse_addresses 超网聚合去重
        + 海外核心服务 IP 与大陆 CN IP 冲突检查与剔除
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT))
from shared.rule_engine import (  # noqa: E402
    SuffixTrie,
    collapse_networks,
    deduplicate_domain_entries,
    normalize_domain,
)

from geodata.constants import (
    CHINA_VIDEO_EXTRA_BM7_CATEGORIES,
    CONFIG_KEY_PATHS,
    CORE_OVERSEAS_PROTECT_CATEGORIES,
    CORE_OVERSEAS_PROTECT_EXTRA_DOMAINS,
    CORE_OVERSEAS_PROTECT_GEOIP_CATEGORIES,
    EXTRA_NON_PUBLIC_V4,
    GEOSITE_CATEGORY_PRIORITY,
    MIN_CN_GEOIP_ENTRIES,
    MIN_CN_GEOSITE_ENTRIES,
    MIN_IPINFO_LITE_CN_CIDRS,
    MIN_VIDEO_GEOSITE_ENTRIES,
    PCRE_UNSUPPORTED_RE,
    T_DOMAIN,
    T_FULL,
    T_KEYWORD,
    T_REGEX,
)
from geodata.codec import (
    append_category_inventory,
    deduplicate_geosite_entries,
    deduplicate_final_geosite_categories,
    merge_geoip_categories,
    merge_geosite_categories,
    output_category_code,
    parse_attr_keys,
    read_geoip,
    read_geosite,
    write_geoip,
    write_geosite,
)
from geodata.domains import clean_regex, dedup_domains
from geodata.custom import load_and_merge_custom_geodata
from geodata.network import collapse_cidrs, is_public_net, subtract_networks

from geodata.sources import (
    collect_bucket,
    load_bm7_category,
    load_custom_geoip,
    load_custom_geosite,
    load_mcx_ip,
    load_mcx_site,
    parse_rule_text,
    load_bm7_category_cached,
    read_ipinfo_lite_cn,
    read_cidr_file,
    load_cn_ip_sources,
    load_supplemental_rules,
)
from geodata.config import (
    get_config_value,
    load_geosite_category_priority,
    load_geosite_category_aliases,
    load_effective_excluded_geosite_categories,
    load_excluded_categories,
    load_excluded_geosite_categories,
    remove_excluded_geosite_categories,
    remove_excluded_geoip_categories,
    validate_cn_geoip_count,
    validate_cn_geosite_count,
    validate_video_geosite_count,
    validate_video_geosite_samples,
    validate_assets_geosite_count,
    validate_assets_geosite_samples,
)
from geodata.protection import (
    _compile_geosite_regex,
    _unescape_regex_literals,
    apply_geosite_category_priority,
    build_core_overseas_protection,
    build_trie_from_entries,
    preserve_custom_cn_entries,
    protect_core_overseas_geosite,
    protect_core_overseas_geoip,
    protect_geolocation_not_cn,
)
from geodata.finalize import finalize_geosite_categories
from geodata.reporting import (
    build_source_contribution_data,
    build_source_contribution_report,
)
from geodata.build_reports import write_native_build_reports
from geodata.domain_pipeline import build_domain_pipeline
from geodata.ip_pipeline import build_ip_pipeline
from geodata.buckets import (
    DomainBucketContext,
    DomainBucketState,
    build_domain_bucket,
    build_domain_bucket as build_domain_bucket_impl,
)
from geodata.ip_buckets import (
    IpBucketState,
    build_ip_bucket,
    build_ip_bucket as build_ip_bucket_impl,
)

# ── Protobuf 读写 ────────────────────────────────────────────────────────


# ── 文本规则解析（支持 Clash Classical / Clash Domain / .list / 纯 CIDR）──



def main() -> None:
    ap = argparse.ArgumentParser(description="构建多源融合且深度去重的 honk geosite.dat / geoip.dat")
    ap.add_argument("--mcx-geosite", required=True, type=Path)
    ap.add_argument("--mcx-geoip", required=True, type=Path)
    ap.add_argument("--bm7-clash-dir", required=True, type=Path)
    ap.add_argument("--surfing-dir", required=True, type=Path)
    ap.add_argument("--awavenue-yaml", required=True, type=Path)
    ap.add_argument("--hackl0us-cn", required=True, type=Path)
    ap.add_argument("--clang-cn-v6", required=True, type=Path)
    ap.add_argument("--shelby-cn-v4", required=True, type=Path)
    ap.add_argument("--shelby-cn-v6", required=True, type=Path)
    ap.add_argument("--ipinfo-lite-csv", type=Path, default=None, help="IPinfo Lite 数据库（.csv 或 .csv.gz），按 country_code==CN 提取 IPv4+IPv6")
    ap.add_argument("--out-geosite", required=True, type=Path)
    ap.add_argument("--out-geoip", required=True, type=Path)
    ap.add_argument("--build-txt", type=Path, default=None)
    args = ap.parse_args()

    build_started = time.perf_counter()
    stage_started = build_started

    def finish_stage(name: str) -> None:
        nonlocal stage_started
        now = time.perf_counter()
        print(f"  {name}耗时：{now - stage_started:.2f} 秒", flush=True)
        stage_started = now

    print("[1/5] 读取 MetaCubeX 基础库...", flush=True)
    mcx_sites = read_geosite(args.mcx_geosite)
    mcx_ips = read_geoip(args.mcx_geoip)
    print(f"  MetaCubeX: geosite={len(mcx_sites)} codes, geoip={len(mcx_ips)} codes")
    domain_source_entries: dict[str, list[tuple[int, str]]] = {
        "MetaCubeX": [
            (kind, value)
            for entries in mcx_sites.values()
            for kind, value, *_ in entries
        ],
        "Blackmatrix7": [], "GitMetaio/Surfing": [],
        "TG-Twilight/AWAvenue": [], "Repository supplements": [],
    }

    finish_stage("阶段 1/5")
    print("[2/5] 解析 Surfing 规则与 AWAvenue 广告库...", flush=True)
    (
        surfing_custom_doms,
        surfing_custom_ips,
        surfing_webrtc_doms,
        surfing_webrtc_ips,
        aw_doms,
        aw_ips,
    ) = load_supplemental_rules(args.surfing_dir, args.awavenue_yaml)
    print(
        f"  Surfing 自定义={len(surfing_custom_doms)} 域, WebRTC={len(surfing_webrtc_doms)} 域, "
        f"AWAvenue={len(aw_doms)} 域 + {len(aw_ips)} IP"
    )

    finish_stage("阶段 2/5")
    print("[3/5] 融合并深度去重各语义域名桶...", flush=True)
    asset_extra_domains = load_custom_geosite(HERE.parent / "geosite").get("assets", [])
    domain_pipeline = build_domain_pipeline(
        mcx_sites=mcx_sites,
        bm7_clash_dir=args.bm7_clash_dir,
        domain_source_entries=domain_source_entries,
        surfing_custom_doms=surfing_custom_doms,
        surfing_custom_ips=surfing_custom_ips,
        surfing_webrtc_doms=surfing_webrtc_doms,
        surfing_webrtc_ips=surfing_webrtc_ips,
        aw_doms=aw_doms,
        aw_ips=aw_ips,
        asset_extra_domains=asset_extra_domains,
    )
    bm7_cache = domain_pipeline.bm7_cache
    merged_sites = domain_pipeline.merged_sites
    bm7_bucket_ips = domain_pipeline.bm7_bucket_ips
    domain_report = domain_pipeline.domain_report
    domain_bucket_stats = domain_pipeline.domain_bucket_stats
    protected_core_overseas_entries = domain_pipeline.protected_core_overseas_entries

    # ── 4. 融合并超网聚合去重 GeoIP ─────────────────────────────────────
    finish_stage("阶段 3/5")
    print("[4/5] 融合并超网聚合去重 GeoIP（含 7 源大陆 IPv4+IPv6）...", flush=True)
    ip_pipeline = build_ip_pipeline(
        mcx_ips=mcx_ips,
        bm7_bucket_ips=bm7_bucket_ips,
        bm7_cache=bm7_cache,
        bm7_clash_dir=args.bm7_clash_dir,
        domain_source_entries=domain_source_entries,
        ipinfo_lite_csv=args.ipinfo_lite_csv,
        hackl0us_cn=args.hackl0us_cn,
        shelby_cn_v4=args.shelby_cn_v4,
        shelby_cn_v6=args.shelby_cn_v6,
        clang_cn_v6=args.clang_cn_v6,
    )
    merged_ips = ip_pipeline.merged_ips
    ip_bucket_stats = ip_pipeline.ip_bucket_stats
    ipinfo_cn_cidrs = ip_pipeline.ipinfo_cn_cidrs
    hackl0us_cn_cidrs = ip_pipeline.hackl0us_cn_cidrs
    shelby_cn_v4_cidrs = ip_pipeline.shelby_cn_v4_cidrs
    shelby_cn_v6_cidrs = ip_pipeline.shelby_cn_v6_cidrs
    clang_cn_v6_cidrs = ip_pipeline.clang_cn_v6_cidrs
    cn_ip_source_entries = ip_pipeline.cn_ip_source_entries

    # 5.1 合并 honk/geosite 下的自定义 Geosite 分类
    custom_sites, custom_geoips, custom_domain_report = (
        load_and_merge_custom_geodata(
            HERE.parent / "geosite",
            HERE.parent / "geoip",
            merged_sites,
            domain_source_entries["Repository supplements"],
        )
    )
    domain_report.extend(custom_domain_report)

    # ── 5. 写出 geosite.dat / geoip.dat ─────────────────────────────────
    finish_stage("阶段 4/5")
    print("[5/5] 写出合并去重后的 geosite.dat 与 geoip.dat...", flush=True)
    phase_started = time.perf_counter()
    out_sites = merge_geosite_categories(
        list(mcx_sites.items()) + list(merged_sites.items())
    )
    print(
        f"  GeoSite 分类合并耗时：{time.perf_counter() - phase_started:.2f} 秒",
        flush=True,
    )
    phase_started = time.perf_counter()
    # Final attribute-aware deduplication across every merged category.
    final_geosite_report, final_geosite_totals = (
        deduplicate_final_geosite_categories(out_sites)
    )
    print(
        f"  GeoSite 逐分类最终去重耗时：{time.perf_counter() - phase_started:.2f} 秒",
        flush=True,
    )
    phase_started = time.perf_counter()
    (
        excluded_geosite_categories,
        priority_categories,
        priority_overlap_removed,
    ) = finalize_geosite_categories(
        out_sites,
        final_geosite_totals,
        final_geosite_report,
        protected_core_overseas_entries,
        custom_sites,
    )

    print(
        f"  GeoSite 保护与优先级处理耗时：{time.perf_counter() - phase_started:.2f} 秒",
        flush=True,
    )
    print(
        "  GeoSite final totals: "
        f"raw={final_geosite_totals['raw']:,}, exact={final_geosite_totals['exact']:,}, "
        f"invalid={final_geosite_totals['invalid']:,}, "
        f"duplicate={final_geosite_totals['duplicate']:,}, "
        f"subsumed={final_geosite_totals['subsumed']:,}, "
        f"final={final_geosite_totals['final']:,}"
    )

    phase_started = time.perf_counter()
    out_ips, collapsed_geoip_categories, reused_geoip_categories = merge_geoip_categories(
        list(mcx_ips.items()) + list(merged_ips.items()) + list(custom_geoips.items())
    )
    print(
        f"  GeoIP 分类融合耗时：{time.perf_counter() - phase_started:.2f} 秒 "
        f"（重新聚合 {collapsed_geoip_categories} 类，直接复用 {reused_geoip_categories} 类）",
        flush=True,
    )

    phase_started = time.perf_counter()
    final_geoip_protection_stats = protect_core_overseas_geoip(out_ips)
    excluded_geoip_categories = load_excluded_categories()
    excluded_ip_present, excluded_ip_entry_count = remove_excluded_geoip_categories(
        out_ips, excluded_geoip_categories
    )
    if excluded_ip_present:
        print(
            "  GeoIP disabled categories: "
            + ", ".join(excluded_ip_present)
            + f" ({excluded_ip_entry_count:,} entries removed)",
            flush=True,
        )
    print(
        f"  GeoIP 海外冲突保护耗时：{time.perf_counter() - phase_started:.2f} 秒",
        flush=True,
    )

    phase_started = time.perf_counter()
    args.out_geosite.parent.mkdir(parents=True, exist_ok=True)
    args.out_geoip.parent.mkdir(parents=True, exist_ok=True)
    write_geosite(args.out_geosite, out_sites)
    write_geoip(args.out_geoip, out_ips)
    print(
        f"  GeoData 序列化写盘耗时：{time.perf_counter() - phase_started:.2f} 秒",
        flush=True,
    )

    gs_sz, gi_sz = args.out_geosite.stat().st_size, args.out_geoip.stat().st_size

    bm7_domain_raw = sum(len(domains) for domains, _ in bm7_cache.values())
    bm7_cidr_raw = sum(len(cidrs) for _, cidrs in bm7_cache.values())
    source_report = [
        (
            "MetaCubeX："
            f"geosite {sum(len(items) for items in mcx_sites.values()):,} 条，"
            f"geoip {sum(len(items) for items in mcx_ips.values()):,} 条"
        ),
        f"Blackmatrix7：域名 {bm7_domain_raw:,} 条，网段 {bm7_cidr_raw:,} 条",
        (
            "GitMetaio/Surfing："
            f"域名 {len(surfing_custom_doms) + len(surfing_webrtc_doms):,} 条，"
            f"网段 {len(surfing_custom_ips) + len(surfing_webrtc_ips):,} 条"
        ),
        f"AWAvenue Ads：域名 {len(aw_doms):,} 条，网段 {len(aw_ips):,} 条",
        f"Hackl0us：IPv4 网段输入 {len(hackl0us_cn_cidrs):,} 条",
        f"ispip.clang.cn：IPv6 网段输入 {len(clang_cn_v6_cidrs):,} 条",
        f"X-Shelby：IPv4 {len(shelby_cn_v4_cidrs):,} 条，IPv6 {len(shelby_cn_v6_cidrs):,} 条",
        (
            "IPinfo Lite："
            f"{'已启用' if args.ipinfo_lite_csv is not None else '未启用'}，"
            f"中国网段 {len(ipinfo_cn_cidrs):,} 条"
        ),
    ]
    print(f"  geosite.dat：{len(out_sites):,} 个分类，{gs_sz:,} 字节")
    print(f"  geoip.dat：{len(out_ips):,} 个分类，{gi_sz:,} 字节")

    write_native_build_reports(
        args.build_txt,
        args.out_geosite,
        args.out_geoip,
        out_sites,
        out_ips,
        source_report,
        domain_source_entries,
        cn_ip_source_entries,
        domain_bucket_stats,
        final_geosite_totals,
        ip_bucket_stats,
        priority_categories,
        excluded_geosite_categories,
        excluded_geoip_categories,
        priority_overlap_removed,
        final_geoip_protection_stats,
    )

    finish_stage("阶段 5/5")
    print(f"  构建总耗时：{time.perf_counter() - build_started:.2f} 秒", flush=True)


if __name__ == "__main__":
    main()
