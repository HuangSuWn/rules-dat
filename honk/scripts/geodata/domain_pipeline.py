"""Ordered GeoSite bucket orchestration for the native Honk build."""

from dataclasses import dataclass
from functools import partial
from pathlib import Path

from geodata.buckets import (
    DomainBucketContext,
    DomainBucketState,
    build_domain_bucket as build_domain_bucket_impl,
)
from geodata import discovery
from geodata.constants import (
    CHINA_VIDEO_EXTRA_BM7_CATEGORIES,
    CHINA_VIDEO_MCX_CATEGORIES,
    CORE_OVERSEAS_PROTECT_EXTRA_DOMAINS,
    T_DOMAIN,
    T_FULL,
    T_KEYWORD,
)
from geodata.protection import build_core_overseas_protection, build_trie_from_entries


@dataclass(slots=True)
class DomainPipelineResult:
    """All mutable products required by the following GeoIP and output stages."""

    bm7_cache: dict[str, tuple[list[tuple[int, str]], list[str]]]
    merged_sites: dict[str, list[tuple[int, str]]]
    bm7_bucket_ips: dict[str, list[str]]
    domain_report: list[str]
    domain_bucket_stats: dict[str, dict[str, int]]
    protected_core_overseas_entries: list[tuple]


def build_domain_pipeline(
    *,
    mcx_sites: dict[str, list[tuple[int, str, list[bytes]]]],
    bm7_clash_dir: Path,
    domain_source_entries: dict[str, list[tuple[int, str]]],
    surfing_custom_doms: list[tuple[int, str]],
    surfing_custom_ips: list[str],
    surfing_webrtc_doms: list[tuple[int, str]],
    surfing_webrtc_ips: list[str],
    aw_doms: list[tuple[int, str]],
    aw_ips: list[str],
) -> DomainPipelineResult:
    """Build all semantic GeoSite buckets in their established priority-safe order."""
    bm7_cache: dict[str, tuple[list[tuple[int, str]], list[str]]] = {}
    merged_sites: dict[str, list[tuple[int, str]]] = {}
    bm7_bucket_ips: dict[str, list[str]] = {}
    domain_report: list[str] = []
    domain_bucket_stats: dict[str, dict[str, int]] = {}
    
    bucket_context = DomainBucketContext(
        mcx_sites=mcx_sites,
        bm7_cache=bm7_cache,
        bm7_clash_dir=bm7_clash_dir,
        domain_source_entries=domain_source_entries,
    )
    bucket_state = DomainBucketState(
        merged_sites=merged_sites,
        bm7_bucket_ips=bm7_bucket_ips,
        domain_report=domain_report,
        domain_bucket_stats=domain_bucket_stats,
    )
    # 保持原有调用形式和桶处理顺序；共享状态由独立模块显式接收。
    build_domain_bucket = partial(
        build_domain_bucket_impl,
        context=bucket_context,
        state=bucket_state,
    )
    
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

    # Collect the current CN domain inventory before classifying video/resources.
    merged_cn = build_domain_bucket(
        "merged-cn",
        ["cn", "geolocation-cn", "category-media-cn"],
        ["ChinaMax", "Direct", "Cloud/CloudCN", "ChinaMedia"],
    )
    cn_domain_universe = cn_mirror + merged_cn

    # 3.4 大陆视频：平台专属来源 + 专用视频分类统一归入 video。
    # 仅保留当前 CN 域名全集中存在的候选域名；宽泛 ChinaMedia 仍只进入 CN。
    build_domain_bucket(
        "merged-video",
        list(CHINA_VIDEO_MCX_CATEGORIES),
        list(CHINA_VIDEO_EXTRA_BM7_CATEGORIES),
        cn_domains=cn_domain_universe,
        exclude_domain_matcher=discovery.is_game_domain,
    )

    # 3.5 Games：从当次 CN 域名中自动识别，并动态发现上游游戏语义分类。
    game_domains = build_domain_bucket(
        "merged-games",
        discovery.discover_mcx_category_specs(mcx_sites, "games"),
        discovery.discover_bm7_category_paths(bm7_clash_dir, "games"),
        cn_domains=cn_domain_universe,
        cn_derived_domains=discovery.discover_cn_domain_candidates(cn_domain_universe, "games"),
    )
    # 3.6 Assets：从当次 CN 域名中自动识别，并动态发现 CDN/资源/下载/API 分类。
    asset_domains = build_domain_bucket(
        "merged-assets",
        discovery.discover_mcx_category_specs(mcx_sites, "assets"),
        discovery.discover_bm7_category_paths(bm7_clash_dir, "assets"),
        cn_domains=cn_domain_universe,
        cn_derived_domains=discovery.discover_cn_domain_candidates(cn_domain_universe, "assets"),
        exclude_domain_matcher=discovery.is_excluded_asset_domain,
    )
    resource_exclusions = cn_mirror + game_domains + asset_domains
    resource_exclusions_set = set(resource_exclusions)
    resource_exclusions_trie = build_trie_from_entries(resource_exclusions)

    
    # 3.6 海外专属服务（各桶内部去重；对含国内镜像的大厂扣减 cn_mirror）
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
        excl_domains=resource_exclusions_set,
        excl_trie=resource_exclusions_trie,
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
        excl_domains=resource_exclusions_set,
        excl_trie=resource_exclusions_trie,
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
        excl_domains=resource_exclusions_set,
        excl_trie=resource_exclusions_trie,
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
        ],
        excl_domains=resource_exclusions_set,
        excl_trie=resource_exclusions_trie,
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
        excl_domains=resource_exclusions_set,
        excl_trie=resource_exclusions_trie,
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
    
    # 3.8 海外全量兜底域名（MetaCubeX geolocation-!cn + bm7 Global + Proxy）
    # 扣减所有已在前序规则出现的专属海外桶 + 大陆镜像 + 大陆全量，消除跨桶重复
    all_already_classified = (
        cn_mirror
        + game_domains
        + asset_domains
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

    return DomainPipelineResult(
        bm7_cache=bm7_cache,
        merged_sites=merged_sites,
        bm7_bucket_ips=bm7_bucket_ips,
        domain_report=domain_report,
        domain_bucket_stats=domain_bucket_stats,
        protected_core_overseas_entries=protected_core_overseas_entries,
    )
