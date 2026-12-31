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
import csv
import datetime
import gzip
import ipaddress
import json
import os
import re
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
from geodata.network import collapse_cidrs, is_public_net, subtract_networks

from geodata.sources import (
    load_bm7_category,
    load_custom_geoip,
    load_custom_geosite,
    load_mcx_ip,
    load_mcx_site,
    parse_rule_text,
    read_ipinfo_lite_cn,
)
from geodata.config import (
    get_config_value,
    load_effective_excluded_geosite_categories,
    load_excluded_categories,
    load_excluded_geosite_categories,
    load_geosite_category_aliases,
    load_geosite_category_priority,
    remove_excluded_geoip_categories,
    remove_excluded_geosite_categories,
    validate_cn_geoip_count,
    validate_cn_geosite_count,
    validate_video_geosite_count,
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

# ── Protobuf 读写 ────────────────────────────────────────────────────────


# ── 文本规则解析（支持 Clash Classical / Clash Domain / .list / 纯 CIDR）──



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

    # 缓存 bm7 解析结果，避免同一分类重复解析
    bm7_cache: dict[str, tuple[list[tuple[int, str]], list[str]]] = {}

    def get_bm7(rel: str) -> tuple[list[tuple[int, str]], list[str]]:
        if rel not in bm7_cache:
            bm7_cache[rel] = load_bm7_category(args.bm7_clash_dir, rel)
            domain_source_entries["Blackmatrix7"].extend(bm7_cache[rel][0])
        return bm7_cache[rel]

    def collect_bucket(
        mcx_codes: list[str],
        bm7_cats: list[str],
        extra_domains: list[tuple[int, str]] | None = None,
        extra_cidrs: list[str] | None = None,
        extra_domain_source: str | None = None,
    ) -> tuple[list[tuple[int, str]], list[str]]:
        doms: list[tuple[int, str]] = []
        cidrs: list[str] = []
        for c in mcx_codes:
            doms.extend(load_mcx_site(mcx_sites, c))
        for cat in bm7_cats:
            d, ip_list = get_bm7(cat)
            doms.extend(d)
            cidrs.extend(ip_list)
        if extra_domains:
            doms.extend(extra_domains)
            domain_source_entries[extra_domain_source or "Repository supplements"].extend(extra_domains)
        if extra_cidrs:
            cidrs.extend(extra_cidrs)
        return doms, cidrs

    finish_stage("阶段 1/5")
    print("[2/5] 解析 Surfing 规则与 AWAvenue 广告库...", flush=True)
    surfing_custom_doms, surfing_custom_ips = parse_rule_text(
        (args.surfing_dir / "box_bll/clash/etc/自定义规则.list").read_text(encoding="utf-8", errors="replace"),
        "classical",
    )
    # 补充 Surfing config.yaml 的 skip-domain（如 io.mi.com）
    surfing_custom_doms.append((T_DOMAIN, "io.mi.com"))

    surfing_webrtc_doms, surfing_webrtc_ips = parse_rule_text(
        (args.surfing_dir / "box_bll/clash/rules/WebRTC.list").read_text(encoding="utf-8", errors="replace"),
        "classical",
    )
    aw_doms, aw_ips = parse_rule_text(
        args.awavenue_yaml.read_text(encoding="utf-8", errors="replace"),
        "domain",
    )
    print(
        f"  Surfing 自定义={len(surfing_custom_doms)} 域, WebRTC={len(surfing_webrtc_doms)} 域, "
        f"AWAvenue={len(aw_doms)} 域 + {len(aw_ips)} IP"
    )

    finish_stage("阶段 2/5")
    print("[3/5] 融合并深度去重各语义域名桶...", flush=True)
    merged_sites: dict[str, list[tuple[int, str]]] = {}
    bm7_bucket_ips: dict[str, list[str]] = {}
    domain_report: list[str] = []
    domain_bucket_stats: dict[str, dict[str, int]] = {}

    def build_domain_bucket(
        code: str,
        mcx_codes: list[str],
        bm7_cats: list[str],
        extra_domains: list[tuple[int, str]] | None = None,
        extra_cidrs: list[str] | None = None,
        excl_domains: set[tuple[int, str]] | None = None,
        excl_trie: SuffixTrie | None = None,
        exclusion_label: str | None = None,
        extra_domain_source: str | None = None,
    ) -> list[tuple[int, str]]:
        doms, cidrs = collect_bucket(
            mcx_codes, bm7_cats, extra_domains, extra_cidrs, extra_domain_source
        )
        deduped, st = dedup_domains(doms, excl_domains, excl_trie)
        merged_sites[code] = deduped
        domain_bucket_stats[code] = st
        if cidrs:
            bm7_bucket_ips[code] = cidrs
        display_code = output_category_code(code)
        exclusion_summary = (
            f"{exclusion_label}={st['excluded']}"
            if exclusion_label
            else f"excl={st['excluded']}"
        )
        line = (
            f"  {display_code:22s}: raw={st['raw']:6d} -> exact={st['exact']:6d} "
            f"({exclusion_summary}, subsumed={st['subsumed']:5d}) -> final={st['final']:6d}"
        )
        print(line)
        domain_report.append(line.strip())
        return deduped

    # 3.1 基础直连与白名单
    build_domain_bucket("merged-lan", ["private"], ["Lan", "NTPService"])
    surfing_direct = build_domain_bucket(
        "surfing-direct",
        [],
        [],
        extra_domains=surfing_custom_doms,
        extra_cidrs=surfing_custom_ips,
        extra_domain_source="GitMetaio/Surfing",
    )
    cn_mirror = build_domain_bucket(
        "merged-cn-mirror",
        [
            "apple-cn",
            "apple@cn",
            "microsoft@cn",
            "google-cn",
            "google@cn",
            "amazon@cn",
            "steam@cn",
            "category-games@cn",
            "category-dev-cn",
            "category-dev@cn",
            "bilibili-game",
        ],
        ["SteamCN", "Game/GameDownloadCN", "AmazonCN", "Cloudflarecn", "PrivateTracker"],
    )
    cn_mirror_set = set(cn_mirror)
    cn_mirror_trie = build_trie_from_entries(cn_mirror)

    # 3.2 广告拦截（AWAvenue + MetaCubeX ads-all + bm7 AdvertisingLite + Hijacking + BlockHttpDNS）
    # 明确扣减 Surfing 放行白名单 + 用户自建/测速/Play CDN 关键域名，避免误杀
    ads_allow_extra = [
        (T_DOMAIN, "00p.net"),
        (T_DOMAIN, "6kuai.top"),
        (T_DOMAIN, "20030913.xyz"),
        (T_DOMAIN, "mozhe.world"),
        (T_DOMAIN, "gvt1.com"),
        (T_DOMAIN, "xn--ngstr-lra8j.com"),
        (T_DOMAIN, "cp.cloudflare.com"),
        (T_DOMAIN, "gstatic.com"),
        (T_DOMAIN, "googleapis.com"),
        (T_DOMAIN, "io.mi.com"),
    ]
    ads_allow_all = list(surfing_direct) + ads_allow_extra
    ads_allow_set = set(ads_allow_all)
    ads_allow_trie = build_trie_from_entries(ads_allow_all)
    build_domain_bucket(
        "merged-ads",
        ["category-ads-all"],
        ["AdvertisingLite", "Hijacking", "BlockHttpDNS"],
        extra_domains=aw_doms,
        extra_cidrs=aw_ips,
        extra_domain_source="TG-Twilight/AWAvenue",
        excl_domains=ads_allow_set,
        excl_trie=ads_allow_trie,
    )

    # 3.3 WebRTC / STUN
    build_domain_bucket(
        "merged-webrtc",
        [],
        ["STUN"],
        extra_domains=surfing_webrtc_doms,
        extra_cidrs=surfing_webrtc_ips,
        extra_domain_source="GitMetaio/Surfing",
    )

    # 3.4 大陆三大内容平台 + 大陆影音
    build_domain_bucket("merged-bilibili", ["bilibili", "bilibili-game"], ["BiliBili"])
    build_domain_bucket("merged-douyin", ["douyin"], ["DouYin"])
    build_domain_bucket("merged-xiaohongshu", ["xiaohongshu"], ["XiaoHongShu"])
    build_domain_bucket(
        "merged-chinamedia",
        ["category-media-cn"],
        ["ChinaMedia", *CHINA_VIDEO_EXTRA_BM7_CATEGORIES],
    )

    # 3.5 海外专属服务（各桶内部去重；对含国内镜像的大厂扣减 cn_mirror）
    ov_openai = build_domain_bucket("merged-openai", ["openai"], ["OpenAI"])
    ov_ai = build_domain_bucket(
        "merged-ai",
        ["anthropic", "google-gemini", "github-copilot", "category-ai-!cn"],
        ["Claude", "Anthropic", "Gemini", "BardAI", "Copilot", "Civitai"],
        extra_domains=[
            (T_FULL, "ai.google.dev"),
            (T_FULL, "alkalimakersuite-pa.clients6.google.com"),
            (T_FULL, "makersuite.google.com"),
            (T_DOMAIN, "bard.google.com"),
            (T_DOMAIN, "deepmind.com"),
            (T_DOMAIN, "deepmind.google"),
            (T_DOMAIN, "gemini.google.com"),
            (T_DOMAIN, "generativeai.google"),
            (T_DOMAIN, "proactivebackend-pa.googleapis.com"),
            (T_DOMAIN, "apis.google.com"),
            (T_KEYWORD, "colab"),
            (T_KEYWORD, "developerprofiles"),
            (T_KEYWORD, "generativelanguage"),
        ],
    )
    ov_github = build_domain_bucket("merged-github", ["github"], ["GitHub"])
    ov_emby = build_domain_bucket("merged-emby", ["category-emby"], ["Emby"])
    ov_ehentai = build_domain_bucket("merged-ehentai", ["ehentai"], ["EHGallery"])
    ov_pixiv = build_domain_bucket("merged-pixiv", ["pixiv"], ["Pixiv"])
    ov_discord = build_domain_bucket("merged-discord", ["discord"], ["Discord"])
    ov_tiktok = build_domain_bucket("merged-tiktok", ["tiktok"], ["TikTok"])
    ov_twitter = build_domain_bucket("merged-twitter", ["twitter", "x"], ["Twitter"])
    ov_telegram = build_domain_bucket("merged-telegram", ["telegram"], ["Telegram"])
    ov_fcm = build_domain_bucket(
        "merged-googlefcm",
        ["googlefcm"],
        ["GoogleFCM"],
        extra_domains=[(T_KEYWORD, "mtalk.google")],
    )
    ov_youtube = build_domain_bucket("merged-youtube", ["youtube"], ["YouTube", "YouTubeMusic"])
    ov_google = build_domain_bucket(
        "merged-google",
        ["google"],
        ["Google", "GoogleDrive", "GoogleVoice"],
        excl_domains=cn_mirror_set,
        excl_trie=cn_mirror_trie,
    )
    ov_instagram = build_domain_bucket("merged-instagram", ["instagram"], ["Instagram", "Threads"])
    ov_netflix = build_domain_bucket("merged-netflix", ["netflix"], ["Netflix"])
    ov_spotify = build_domain_bucket("merged-spotify", ["spotify"], ["Spotify"])
    ov_steam = build_domain_bucket(
        "merged-steam",
        ["steam"],
        ["Steam"],
        excl_domains=cn_mirror_set,
        excl_trie=cn_mirror_trie,
    )
    ov_apple = build_domain_bucket(
        "merged-apple",
        ["apple"],
        ["AppleProxy", "AppStore", "iCloud", "TestFlight", "Apple"],
        excl_domains=cn_mirror_set,
        excl_trie=cn_mirror_trie,
    )
    ov_ms = build_domain_bucket(
        "merged-microsoft",
        ["microsoft"],
        ["Microsoft", "OneDrive", "Teams", "MicrosoftEdge", "Bing"],
        excl_domains=cn_mirror_set,
        excl_trie=cn_mirror_trie,
    )
    ov_fb = build_domain_bucket("merged-facebook", ["facebook"], ["Facebook"])
    ov_pikpak = build_domain_bucket(
        "merged-pikpak",
        ["pikpak"],
        ["PikPak"],
        extra_domains=[
            (T_DOMAIN, "mypikpak.com"),
            (T_DOMAIN, "mypikpak.net"),
            (T_DOMAIN, "pikpak.com"),
            (T_DOMAIN, "pikpak.me"),
            (T_DOMAIN, "pikpak.site"),
        ],
    )
    ov_asian = build_domain_bucket(
        "merged-asianmedia",
        ["bahamut"],
        ["Bahamut", "HBOHK", "HBOAsia", "TVB", "ViuTV", "myTVSUPER", "BiliBiliIntl", "AsianMedia"],
    )
    ov_media_other = build_domain_bucket(
        "merged-media-other",
        ["disney", "hbo", "primevideo", "apple-tvplus"],
        [
            "Disney",
            "HBO",
            "HBOUSA",
            "PrimeVideo",
            "AmazonPrimeVideo",
            "Hulu",
            "HuluJP",
            "HuluUSA",
            "Abema",
            "Niconico",
            "DMM",
            "Twitch",
            "BBC",
            "DAZN",
            "AppleTV",
            "AppleMusic",
            "GlobalMedia",
        ],
    )
    ov_dev_other = build_domain_bucket(
        "merged-dev-other",
        ["jetbrains", "stackexchange", "npmjs", "docker", "category-dev"],
        [
            "GitLab",
            "Docker",
            "Jetbrains",
            "Stackexchange",
            "Npmjs",
            "Python",
            "Developer",
            "Vercel",
            "DigitalOcean",
            "HashiCorp",
            "Atlassian",
            "Figma",
            "Notion",
            "Slack",
            "Adobe",
            "Dropbox",
            "MEGA",
            "Ubuntu",
            "Linux",
            "GlobalScholar",
            "Scholar",
            "Cloud/CloudGlobal",
        ],
        excl_domains=cn_mirror_set,
        excl_trie=cn_mirror_trie,
    )
    ov_social_other = build_domain_bucket(
        "merged-social-other",
        ["reddit"],
        ["Reddit", "Whatsapp", "Line", "LinkedIn", "Pinterest", "Wikipedia", "Wikimedia"],
    )
    ov_games_other = build_domain_bucket(
        "merged-games-other",
        ["epicgames", "xbox", "playstation", "nintendo", "category-games"],
        [
            "Epic",
            "Xbox",
            "PlayStation",
            "Nintendo",
            "Blizzard",
            "Battle",
            "Riot",
            "Rockstar",
            "EA",
            "Ubisoft",
            "Gog",
            "Supercell",
            "HoYoverse",
            "Game",
            "Game/GameDownload",
        ],
        excl_domains=cn_mirror_set,
        excl_trie=cn_mirror_trie,
    )
    ov_tech_other = build_domain_bucket(
        "merged-tech-other",
        ["amazon", "paypal", "cloudflare"],
        [
            "Amazon",
            "PayPal",
            "Stripe",
            "TeraBox",
            "Cryptocurrency",
            "Binance",
            "OKX",
            "Speedtest",
            "Download",
            "Cloudflare",
        ],
        extra_domains=[(T_DOMAIN, "v2ex.com")],
        excl_domains=cn_mirror_set,
        excl_trie=cn_mirror_trie,
    )

    core_overseas_category_entries = {
        "openai": ov_openai,
        "ai": ov_ai,
        "github": ov_github,
        "ehentai": ov_ehentai,
        "pixiv": ov_pixiv,
        "discord": ov_discord,
        "tiktok": ov_tiktok,
        "twitter": ov_twitter,
        "telegram": ov_telegram,
        "youtube": ov_youtube,
        "google": ov_google,
        "googlefcm": ov_fcm,
        "instagram": ov_instagram,
        "netflix": ov_netflix,
        "spotify": ov_spotify,
        "facebook": ov_fb,
        "pikpak": ov_pikpak,
        "steam": ov_steam,
        "apple": ov_apple,
        "microsoft": ov_ms,
    }
    protected_core_overseas_entries = build_core_overseas_protection(
        core_overseas_category_entries,
        list(CORE_OVERSEAS_PROTECT_EXTRA_DOMAINS),
    )

    # 3.6 大陆全量域名（MetaCubeX cn + geolocation-cn + bm7 ChinaMax + Direct + CloudCN + ChinaMedia）
    # CN 是核心大陆直连分类。先完整收集大陆来源，再按
    # honk/config.json 中的 geosite_category_priority 统一扣减低优先级分类。
    merged_cn = build_domain_bucket(
        "merged-cn",
        ["cn", "geolocation-cn", "category-media-cn"],
        ["ChinaMax", "Direct", "Cloud/CloudCN", "ChinaMedia"],
    )

    # 3.7 海外全量兜底域名（MetaCubeX geolocation-!cn + bm7 Global + Proxy）
    # 扣减所有已在前序规则出现的专属海外桶 + 大陆镜像 + 大陆全量，消除跨桶重复
    all_already_classified = (
        cn_mirror
        + merged_cn
        + ov_openai
        + ov_ai
        + ov_github
        + ov_emby
        + ov_ehentai
        + ov_pixiv
        + ov_discord
        + ov_tiktok
        + ov_twitter
        + ov_telegram
        + ov_fcm
        + ov_youtube
        + ov_google
        + ov_instagram
        + ov_netflix
        + ov_spotify
        + ov_steam
        + ov_apple
        + ov_ms
        + ov_fb
        + ov_pikpak
        + ov_asian
        + ov_media_other
        + ov_dev_other
        + ov_social_other
        + ov_games_other
        + ov_tech_other
    )
    already_set = set(all_already_classified)
    already_trie = build_trie_from_entries(all_already_classified)

    build_domain_bucket(
        "merged-overseas",
        ["geolocation-!cn"],
        ["Global", "Proxy"],
        excl_domains=already_set,
        excl_trie=already_trie,
    )

    # ── 4. 融合并超网聚合去重 GeoIP ─────────────────────────────────────
    finish_stage("阶段 3/5")
    print("[4/5] 融合并超网聚合去重 GeoIP（含 7 源大陆 IPv4+IPv6）...", flush=True)
    merged_ips: dict[str, list[tuple[bytes, int]]] = {}
    ip_report: list[str] = []
    ip_bucket_stats: dict[str, dict[str, int]] = {}

    def build_ip_bucket(
        code: str,
        raw_cidrs: list[str],
        public_only: bool = True,
        excl_v4: list[ipaddress.IPv4Network] | None = None,
        excl_v6: list[ipaddress.IPv6Network] | None = None,
    ) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
        packed, c4, c6, st = collapse_cidrs(raw_cidrs, public_only, excl_v4, excl_v6)
        merged_ips[code] = packed
        ip_bucket_stats[code] = st
        display_code = output_category_code(code, geoip=True)
        line = (
            f"  {display_code:22s}: "
            f"IPv4 {st['raw_v4']:,}→{st['aggregated_v4']:,}→{st['col_v4']:,}, "
            f"IPv6 {st['raw_v6']:,}→{st['aggregated_v6']:,}→{st['col_v6']:,} "
            f"(无效/非公网={st['dropped']}, 特殊网段命中={st['special_excluded']}, "
            f"海外冲突命中={st['excluded']})"
        )
        print(line)
        ip_report.append(line.strip())
        return c4, c6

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
    def read_cidr_file(p: Path) -> list[str]:
        _, cidrs = parse_rule_text(p.read_text(encoding="utf-8", errors="replace"), "auto")
        return cidrs

    ipinfo_cn_cidrs = read_ipinfo_lite_cn(args.ipinfo_lite_csv)
    if args.ipinfo_lite_csv is not None:
        print(f"  IPinfo Lite CN 提取: {len(ipinfo_cn_cidrs):,} 条 CIDR（仅按国家码 CN 筛选）")

    _, bm7_chinaips_cidrs = get_bm7("ChinaIPs")
    mcx_cn_cidrs = load_mcx_ip(mcx_ips, "CN")
    hackl0us_cn_cidrs = read_cidr_file(args.hackl0us_cn)
    shelby_cn_v4_cidrs = read_cidr_file(args.shelby_cn_v4)
    shelby_cn_v6_cidrs = read_cidr_file(args.shelby_cn_v6)
    clang_cn_v6_cidrs = read_cidr_file(args.clang_cn_v6)
    bm7_cn_cidrs = (
        bm7_chinaips_cidrs
        + bm7_bucket_ips.get("merged-cn", [])
        + bm7_bucket_ips.get("merged-chinamedia", [])
        + bm7_bucket_ips.get("merged-bilibili", [])
        + bm7_bucket_ips.get("merged-cn-mirror", [])
    )
    cn_ip_source_entries = {
        "MetaCubeX": mcx_cn_cidrs,
        "Blackmatrix7": bm7_cn_cidrs,
        "Hackl0us/GeoIP2-CN": hackl0us_cn_cidrs,
        "ispip.clang.cn": clang_cn_v6_cidrs,
        "X-Shelby IPv4": shelby_cn_v4_cidrs,
        "X-Shelby IPv6": shelby_cn_v6_cidrs,
        "IPinfo Lite": ipinfo_cn_cidrs,
    }
    cn_raw_cidrs = (
        mcx_cn_cidrs
        + hackl0us_cn_cidrs
        + shelby_cn_v4_cidrs
        + shelby_cn_v6_cidrs
        + clang_cn_v6_cidrs
        + ipinfo_cn_cidrs
        + bm7_cn_cidrs
    )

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

    # 5.1 合并 honk/geosite 下的自定义 Geosite 分类
    custom_sites = load_custom_geosite(HERE.parent / "geosite")
    custom_geoips = load_custom_geoip(HERE.parent / "geoip")
    domain_source_entries["Repository supplements"].extend(
        entry for entries in custom_sites.values() for entry in entries
    )
    for code, entries in custom_sites.items():
        combined = merged_sites.get(code, []) + entries
        deduped, stats = dedup_domains(combined)
        merged_sites[code] = deduped
        line = (
            f"  geosite/{code:16s}: raw={stats['raw']:6d} -> exact={stats['exact']:6d} "
            f"(subsumed={stats['subsumed']:5d}) -> final={stats['final']:6d}"
        )
        print(line)
        domain_report.append(line.strip())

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
    final_geosite_report: list[str] = []
    final_geosite_totals = {
        "raw": 0, "exact": 0, "invalid": 0, "duplicate": 0,
        "subsumed": 0, "final": 0,
    }
    for code, entries in out_sites.items():
        cleaned, stats = deduplicate_geosite_entries(entries)
        out_sites[code] = cleaned
        for key in final_geosite_totals:
            final_geosite_totals[key] += stats[key]
        if stats["raw"] != stats["final"]:
            line = (
                f"  geosite/{code:20s}: raw={stats['raw']:7d} -> exact={stats['exact']:7d} "
                f"(invalid={stats['invalid']}, duplicate={stats['duplicate']}, "
                f"subsumed={stats['subsumed']}) -> final={stats['final']:7d}"
            )
            print(line)
            final_geosite_report.append(line.strip())
    print(
        f"  GeoSite 逐分类最终去重耗时：{time.perf_counter() - phase_started:.2f} 秒",
        flush=True,
    )
    phase_started = time.perf_counter()
    # Remove disabled categories before CN protection and priority filtering.
    # This lets the next enabled category inherit priority without losing rules
    # to a category that will not be written to the final GeoSite database.
    excluded_geosite_categories = load_effective_excluded_geosite_categories()
    priority_aliases = load_geosite_category_aliases()
    excluded_present, excluded_entry_count = remove_excluded_geosite_categories(
        out_sites, excluded_geosite_categories, priority_aliases
    )
    if excluded_present:
        final_geosite_totals["final"] -= excluded_entry_count
        print(
            "  GeoSite disabled categories: "
            + ", ".join(excluded_present)
            + f" ({excluded_entry_count:,} entries removed)"
        )

    core_overseas_removed = protect_core_overseas_geosite(
        out_sites, protected_core_overseas_entries
    )
    if core_overseas_removed:
        final_geosite_totals["final"] -= core_overseas_removed
        final_geosite_report.append(
            "geosite/cn: core overseas protection removed "
            f"{core_overseas_removed} overlapping entries"
        )

    # Explicit repository CN supplements intentionally override core overseas protection.
    restored_custom_cn = 0
    if "cn" not in excluded_geosite_categories:
        restored_custom_cn = preserve_custom_cn_entries(
            out_sites, custom_sites.get("cn", [])
        )
    if restored_custom_cn:
        final_geosite_totals["final"] += restored_custom_cn
        final_geosite_report.append(
            f"geosite/cn: custom priority preserved {restored_custom_cn} entries"
        )

    final_geolocation_not_cn_removed = protect_geolocation_not_cn(out_sites)
    if final_geolocation_not_cn_removed:
        final_geosite_totals["final"] -= final_geolocation_not_cn_removed
        final_geosite_report.append(
            "geosite/geolocation-!cn: CN-first overlap removed "
            f"{final_geolocation_not_cn_removed} entries"
        )

    priority_categories = load_geosite_category_priority()
    priority_overlap_removed = apply_geosite_category_priority(
        out_sites, priority_categories, priority_aliases
    )
    if priority_overlap_removed:
        final_geosite_totals["final"] -= priority_overlap_removed
        final_geosite_report.append(
            "geosite priority ("
            + (" > ".join(priority_categories) if priority_categories else "none")
            + f"): lower categories removed {priority_overlap_removed} overlapping entries"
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

    if args.build_txt:
        report_started = time.perf_counter()
        source_contribution_report = build_source_contribution_report(
            domain_source_entries, cn_ip_source_entries
        )
        source_contribution_data = build_source_contribution_data(
            domain_source_entries, cn_ip_source_entries
        )
        build_json = args.build_txt.with_name("BUILD.json")
        build_json.write_text(
            json.dumps(source_contribution_data, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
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
        args.build_txt.write_text("\n".join(summary) + "\n", encoding="utf-8")
        append_category_inventory(
            args.build_txt,
            args.out_geosite,
            args.out_geoip,
            geosite_counts={code: len(entries) for code, entries in out_sites.items()},
            geoip_counts={code: len(entries) for code, entries in out_ips.items()},
        )

    finish_stage("阶段 5/5")
    print(f"  构建总耗时：{time.perf_counter() - build_started:.2f} 秒", flush=True)


if __name__ == "__main__":
    main()
