"""Ordered GeoIP bucket aggregation and China conflict protection."""

import ipaddress
from dataclasses import dataclass
from functools import partial
from pathlib import Path

from geodata.ip_buckets import IpBucketState, build_ip_bucket as build_ip_bucket_impl
from geodata.sources import load_cn_ip_sources, load_mcx_ip


@dataclass(slots=True)
class IpPipelineResult:
    """Final GeoIP buckets and source counts required by the native build report."""

    merged_ips: dict[str, list[tuple[bytes, int]]]
    ip_bucket_stats: dict[str, dict[str, int]]
    ipinfo_cn_cidrs: list[str]
    hackl0us_cn_cidrs: list[str]
    shelby_cn_v4_cidrs: list[str]
    shelby_cn_v6_cidrs: list[str]
    clang_cn_v6_cidrs: list[str]
    cn_ip_source_entries: dict[str, list[str]]


def build_ip_pipeline(
    *,
    mcx_ips: dict[str, list[tuple[bytes, int]]],
    bm7_bucket_ips: dict[str, list[str]],
    bm7_cache: dict[str, tuple[list[tuple[int, str]], list[str]]],
    bm7_clash_dir: Path,
    domain_source_entries: dict[str, list[tuple[int, str]]],
    ipinfo_lite_csv: Path | None,
    hackl0us_cn: Path,
    shelby_cn_v4: Path,
    shelby_cn_v6: Path,
    clang_cn_v6: Path,
) -> IpPipelineResult:
    """Build protected service IPs first, then seven-source CN, then overseas fallback."""
        ip_bucket_state = IpBucketState(
            merged_ips={},
            ip_report=[],
            ip_bucket_stats={},
        )
        merged_ips = ip_bucket_state.merged_ips
        ip_report = ip_bucket_state.ip_report
        ip_bucket_stats = ip_bucket_state.ip_bucket_stats
        build_ip_bucket = partial(build_ip_bucket_impl, state=ip_bucket_state)
    
        # 4.1 专属海外服务 IP 桶（先构建，以便保护不被大陆 CN 误含）
        tg_v4, tg_v6 = build_ip_bucket("merged-telegram-ip", load_mcx_ip(mcx_ips, "TELEGRAM") + bm7_bucket_ips.get("merged-telegram", []))
        tw_v4, tw_v6 = build_ip_bucket("merged-twitter-ip", load_mcx_ip(mcx_ips, "TWITTER") + bm7_bucket_ips.get("merged-twitter", []))
        oai_v4, oai_v6 = build_ip_bucket("merged-openai-ip", bm7_bucket_ips.get("merged-openai", []))
        ai_v4, ai_v6 = build_ip_bucket("merged-ai-ip", load_mcx_ip(mcx_ips, "AI") + bm7_bucket_ips.get("merged-ai", []))
        yt_v4, yt_v6 = build_ip_bucket("merged-youtube-ip", bm7_bucket_ips.get("merged-youtube", []))
        fcm_v4, fcm_v6 = build_ip_bucket("merged-googlefcm-ip", bm7_bucket_ips.get("merged-googlefcm", []))
        gg_v4, gg_v6 = build_ip_bucket("merged-google-ip", load_mcx_ip(mcx_ips, "GOOGLE") + bm7_bucket_ips.get("merged-google", []))
        nf_v4, nf_v6 = build_ip_bucket("merged-netflix-ip", load_mcx_ip(mcx_ips, "NETFLIX") + bm7_bucket_ips.get("merged-netflix", []))
        sp_v4, sp_v6 = build_ip_bucket("merged-spotify-ip", bm7_bucket_ips.get("merged-spotify", []))
        fb_v4, fb_v6 = build_ip_bucket("merged-facebook-ip", load_mcx_ip(mcx_ips, "FACEBOOK") + bm7_bucket_ips.get("merged-facebook", []))
        apple_v4, apple_v6 = build_ip_bucket(
            "merged-apple-ip",
            load_mcx_ip(mcx_ips, "APPLE") + bm7_bucket_ips.get("merged-apple", []),
        )
        build_ip_bucket("merged-ehentai-ip", bm7_bucket_ips.get("merged-ehentai", []))
        build_ip_bucket("merged-asianmedia-ip", bm7_bucket_ips.get("merged-asianmedia", []))
        build_ip_bucket("merged-bilibili-ip", load_mcx_ip(mcx_ips, "BILIBILI") + bm7_bucket_ips.get("merged-bilibili", []))
        build_ip_bucket("merged-lan-ip", bm7_bucket_ips.get("merged-lan", []), public_only=False)
        build_ip_bucket("merged-webrtc-ip", bm7_bucket_ips.get("merged-webrtc", []), public_only=True)
        build_ip_bucket("merged-ads-ip", bm7_bucket_ips.get("merged-ads", []), public_only=True)
    
        # 4.2 大陆全量 IPv4 + IPv6（7 源融合 + 超网聚合 + 强海外服务 IP 防冲突扣减）
        cn_ip_sources = load_cn_ip_sources(
            args.ipinfo_lite_csv,
            bm7_cache,
            args.bm7_clash_dir,
            mcx_ips,
            bm7_bucket_ips,
            domain_source_entries["Blackmatrix7"],
            args.hackl0us_cn,
            args.shelby_cn_v4,
            args.shelby_cn_v6,
            args.clang_cn_v6,
        )
        ipinfo_cn_cidrs = cn_ip_sources.ipinfo_cn_cidrs
        if args.ipinfo_lite_csv is not None:
            print(f"  IPinfo Lite CN 提取: {len(ipinfo_cn_cidrs):,} 条 CIDR（仅按国家码 CN 筛选）")
    
        hackl0us_cn_cidrs = cn_ip_sources.hackl0us_cn_cidrs
        shelby_cn_v4_cidrs = cn_ip_sources.shelby_cn_v4_cidrs
        shelby_cn_v6_cidrs = cn_ip_sources.shelby_cn_v6_cidrs
        clang_cn_v6_cidrs = cn_ip_sources.clang_cn_v6_cidrs
        cn_ip_source_entries = cn_ip_sources.source_entries
        cn_raw_cidrs = cn_ip_sources.raw_cidrs
    
        protect_ov_v4 = list(ipaddress.collapse_addresses(
            tg_v4 + tw_v4 + oai_v4 + ai_v4 + yt_v4 + fcm_v4 + gg_v4 + nf_v4 + sp_v4 + fb_v4 + apple_v4
        ))
        protect_ov_v6 = list(ipaddress.collapse_addresses(
            tg_v6 + tw_v6 + oai_v6 + ai_v6 + yt_v6 + fcm_v6 + gg_v6 + nf_v6 + sp_v6 + fb_v6 + apple_v6
        ))
    
        cn_v4, cn_v6 = build_ip_bucket("CN", cn_raw_cidrs, public_only=True, excl_v4=protect_ov_v4, excl_v6=protect_ov_v6)
        merged_ips["cn-v4"] = [(n.network_address.packed, n.prefixlen) for n in cn_v4]
        merged_ips["cn-v6"] = [(n.network_address.packed, n.prefixlen) for n in cn_v6]
    
        # 4.3 海外其余兜底 IP（扣除 CN 避免重叠）
        ov_other_raw_ips = (
            bm7_bucket_ips.get("merged-media-other", [])
            + bm7_bucket_ips.get("merged-dev-other", [])
            + bm7_bucket_ips.get("merged-social-other", [])
            + bm7_bucket_ips.get("merged-games-other", [])
            + bm7_bucket_ips.get("merged-tech-other", [])
            + bm7_bucket_ips.get("merged-overseas", [])
            + bm7_bucket_ips.get("merged-steam", [])
        )
        build_ip_bucket("merged-overseas-ip", ov_other_raw_ips, public_only=True, excl_v4=cn_v4, excl_v6=cn_v6)

    return IpPipelineResult(
        merged_ips=merged_ips,
        ip_bucket_stats=ip_bucket_stats,
        ipinfo_cn_cidrs=ipinfo_cn_cidrs,
        hackl0us_cn_cidrs=hackl0us_cn_cidrs,
        shelby_cn_v4_cidrs=shelby_cn_v4_cidrs,
        shelby_cn_v6_cidrs=shelby_cn_v6_cidrs,
        clang_cn_v6_cidrs=clang_cn_v6_cidrs,
        cn_ip_source_entries=cn_ip_source_entries,
    )
