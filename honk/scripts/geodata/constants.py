"""Shared constants for the Honk geodata builder."""

import ipaddress
import re

# honk crates/honk-core/src/routing/geo.rs 编码：
#   0 = Keyword, 1 = Regex, 2 = Domain(后缀), 3 = Full(完整域名)
T_KEYWORD, T_REGEX, T_DOMAIN, T_FULL = 0, 1, 2, 3

# 这些分类的规则在 merged-cn 构建前已完成中国镜像扣减（如适用）。
# 新增核心海外服务时，应先在这里登记，再提供对应的分类条目。
CORE_OVERSEAS_PROTECT_CATEGORIES = (
    "openai", "ai", "github", "ehentai", "pixiv", "discord", "tiktok",
    "twitter", "telegram", "youtube", "google", "googlefcm", "instagram",
    "netflix", "spotify", "facebook", "pikpak", "steam", "apple", "microsoft",
)

CORE_OVERSEAS_PROTECT_GEOIP_CATEGORIES = (
    "telegram", "twitter", "openai", "ai", "youtube", "googlefcm",
    "google", "netflix", "spotify", "facebook", "apple",
)

CORE_OVERSEAS_PROTECT_EXTRA_DOMAINS = (
    (T_DOMAIN, "sehuatang.org"),
    (T_DOMAIN, "dmn12.vip"),
    (T_DOMAIN, "ttou.j03og.app"),
    (T_DOMAIN, "tu.ymawv.la"),
    (T_DOMAIN, "djhdhs.us"),
    (T_DOMAIN, "etboo.cc"),
    (T_DOMAIN, "ghfast.top"),
)

# Rust regex crate 不支持环视和反向引用
PCRE_UNSUPPORTED_RE = re.compile(r"\(\?[<!=]|\\[1-9]")

# Dedicated mainland video, TV, film and live-streaming candidates.
# Platform-specific sources are combined into one logical video bucket and
# intersected with the current CN domain inventory before output.
# Keep broad ChinaMedia/category-media-cn sources in CN: they also contain
# news, portal and music domains that do not belong in the video category.
# Avoid the broad upstream KuaiShou list, which also contains unrelated services.
CHINA_VIDEO_MCX_CATEGORIES = (
    "bilibili",
    "douyin",
    "xiaohongshu",
)

CHINA_VIDEO_EXTRA_BM7_CATEGORIES = (
    "BiliBili",
    "DouYin",
    "XiaoHongShu",
    "CCTV",
    "BesTV",
    "CETV",
    "Funshion",
    "HuaShuTV",
    "Ku6",
    "LeTV",
    "PPTV",
    "TencentVideo",
    "iQIYI",
    "Youku",
    "56",
    "Migu",
    "HunanTV",
    "AcFun",
    "Douyu",
    "HuYa",
    "YiZhiBo",
    "zhanqi",
)


# Game candidates are classified separately and restricted to the current CN inventory.
CHINA_GAMES_MCX_CATEGORIES = (
    "category-games",
    "category-games-cn",
    "category-games@cn",
    "category-game-platforms-download",
    "bilibili-game",
    "steam@cn",
)
CHINA_GAMES_EXTRA_BM7_CATEGORIES = (
    "Game",
    "Game/GameDownload",
    "Game/GameDownloadCN",
    "17173",
    "178",
    "2KGames",
    "3dm",
    "4399",
    "Ali213",
    "Assassin'sCreed",
    "Battle",
    "BianFeng",
    "Blizzard",
    "DiabloIII",
    "EA",
    "Epic",
    "Garena",
    "Hearthstone",
    "HoYoverse",
    "Majsoul",
    "Nintendo",
    "Origin",
    "Overwatch",
    "PlayStation",
    "Riot",
    "Rockstar",
    "StarCraftII",
    "Steam",
    "SteamCN",
    "Supercell",
    "TapTap",
    "UBI",
    "Ubisoft",
    "WildRift",
    "WorldofWarcraft",
    "Xbox",
)
# Only domain-based, resource-focused upstream sources are added here.
# Every candidate is intersected with the current CN domain inventory.
ASSETS_EXTRA_BM7_CATEGORIES = (
    "Akamai",
    "BaiShanYunKeJi",
    "Bootcss",
    "Cloudflarecn",
    "Download",
    "QiNiuYun",
    "SystemOTA",
    "UPYun",
    "WangSuKeJi",
    "Xunlei",
    "YunFanJiaSu",
)

# 公共集合需剔除的特殊网段（除了标准 is_private 等之外额外显式排除 CGNAT / FakeIP）
EXTRA_NON_PUBLIC_V4 = [
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("198.18.0.0/15"),
]

GEOSITE_CATEGORY_PRIORITY = ("private", "lan", "video", "games", "assets", "cn")

# Guard against silently publishing incomplete mainland China rule categories.
MIN_CN_GEOSITE_ENTRIES = 100_000
MIN_CN_GEOIP_ENTRIES = 8_001
# The CN-derived video category must retain at least 100 explicit domain rules.
MIN_VIDEO_GEOSITE_ENTRIES = 100
# Dynamic resources are selected from upstream CDN, game and download categories.
MIN_ASSETS_GEOSITE_ENTRIES = 30
# IPinfo Lite is optional, but a successful download must contain a meaningful CN subset.
MIN_IPINFO_LITE_CN_CIDRS = 10_000

CONFIG_KEY_PATHS = {
    "exclude_categories": (("exclude", "all"), ("exclude", "categories")),
    "exclude_geosite_categories": (
        ("exclude", "geosite"),
        ("exclude", "geosite_only"),
    ),
    "geosite_category_priority": (("priority", "geosite"),),
    # Preferred layout: include unchanged source categories, rename only changed ones.
    # The second/third paths keep older grouped and flat configs readable.
    "native_geosite_categories": (
        ("native", "geosite", "include"),
        ("native", "geosite"),
    ),
    "native_geoip_categories": (
        ("native", "geoip", "include"),
        ("native", "geoip"),
    ),
    "native_geosite_rename": (
        ("native", "geosite", "rename"),
        ("native", "rename", "geosite"),
        ("native", "geosite"),
    ),
    "native_geoip_rename": (
        ("native", "geoip", "rename"),
        ("native", "rename", "geoip"),
        ("native", "geoip"),
    ),
}
