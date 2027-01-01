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

# Curated dedicated mainland video, TV, film and live-streaming categories.
# BiliBili, DouYin and XiaoHongShu are handled in their own buckets.
# Avoid broad ChinaMedia/category-media-cn sources here: they also contain news,
# portal and music services. Those broad sources remain available in geosite:cn.
# Kuaishou uses a first-party allowlist in honk/geosite/video.txt rather than its
# upstream KuaiShou list, which currently contains hundreds of unrelated suffixes.
CHINA_VIDEO_EXTRA_BM7_CATEGORIES = (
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


# Every final native/hybrid video artifact must retain at least one selector per platform group.
# Alternatives let an upstream merge change an individual host without silently losing a whole media type.
CHINA_VIDEO_REQUIRED_SELECTOR_GROUPS = (
    ("长视频", (
        (T_DOMAIN, "yangshipin.cn"),
        (T_DOMAIN, "imgo.tv"),
    )),
    ("短视频", (
        (T_DOMAIN, "douyincdn.com"),
        (T_DOMAIN, "kuaishou.com"),
        (T_DOMAIN, "weishi.qq.com"),
    )),
    ("短剧", (
        (T_DOMAIN, "hongguoduanju.com"),
        (T_DOMAIN, "qznovelvod.com"),
        (T_DOMAIN, "fanqieopenvod.com"),
    )),
    ("直播", (
        (T_DOMAIN, "huajiao.com"),
        (T_DOMAIN, "inke.com"),
        (T_DOMAIN, "live.polyv.cn"),
        (T_DOMAIN, "yy.com"),
    )),
    ("动漫", (
        (T_DOMAIN, "acfun.net"),
        (T_DOMAIN, "mwcy.net"),
    )),
    ("视频 CDN", (
        (T_DOMAIN, "dcloudvod.com"),
        (T_DOMAIN, "tcdnvod.com"),
        (T_DOMAIN, "tlivecdn.com"),
    )),
)

# Curated non-video resource sources. These BM7 lists contain download hosts, not process-name rules.
ASSETS_EXTRA_BM7_CATEGORIES = (
    "Game/GameDownload",
    "Game/GameDownloadCN",
)

ASSETS_REQUIRED_SELECTOR_GROUPS = (
    ("图片/静态资源", (
        (T_DOMAIN, "byteimg.com"),
        (T_DOMAIN, "bdxiguaimg.com"),
    )),
    ("共享 CDN", (
        (T_DOMAIN, "baomitu.com"),
        (T_DOMAIN, "b-cdn.net"),
    )),
    ("游戏/下载 CDN", (
        (T_FULL, "download.epicgames.com"),
        (T_DOMAIN, "steamcontent.com"),
    )),
    ("国内游戏域名", (
        (T_DOMAIN, "4399.com"),
        (T_DOMAIN, "mihoyo.com"),
        (T_DOMAIN, "biligame.com"),
    )),
    ("国区游戏平台", (
        (T_DOMAIN, "steamchina.com"),
        (T_DOMAIN, "leagueoflegends.cn"),
        (T_DOMAIN, "xboxlive.cn"),
    )),
    ("通用 API", (
        (T_DOMAIN, "zijieapi.com"),
        (T_DOMAIN, "dcarapi.com"),
    )),
)

# Keep one canonical selector per group for concise test fixtures and compatibility.
CHINA_VIDEO_REQUIRED_SELECTORS = tuple(
    selectors[0]
    for _, selectors in CHINA_VIDEO_REQUIRED_SELECTOR_GROUPS
)


# 公共集合需剔除的特殊网段（除了标准 is_private 等之外额外显式排除 CGNAT / FakeIP）
EXTRA_NON_PUBLIC_V4 = [
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("198.18.0.0/15"),
]

GEOSITE_CATEGORY_PRIORITY = ("private", "lan", "video", "assets", "cn")

# Guard against silently publishing incomplete mainland China rule categories.
MIN_CN_GEOSITE_ENTRIES = 100_000
MIN_CN_GEOIP_ENTRIES = 8_001
# The logical video group combines multiple platform and CDN buckets; 500 catches major upstream loss.
MIN_VIDEO_GEOSITE_ENTRIES = 500
# Curated resources include image/static, shared CDN, download and generic API hosts.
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
