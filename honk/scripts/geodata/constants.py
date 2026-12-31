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

# Additional mainland video, film and live-streaming sources beyond ChinaMedia.
# BiliBili and CCTV are already included in ChinaMedia; DouYin has its own bucket.
# Kuaishou uses a small first-party domain allowlist in honk/geosite/video.txt:
# the upstream KuaiShou list currently contains hundreds of unrelated suffixes.
CHINA_VIDEO_EXTRA_BM7_CATEGORIES = (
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


# Explicit music-only selectors removed from the logical video bucket.
# These remain collected by merged-cn, so domestic music traffic stays direct.
# Do not exclude mixed-use roots such as kugou.com (Kugou Live is also video).
CHINA_VIDEO_EXCLUDED_MUSIC_DOMAINS = (
    "music.163.com",
    "music.126.net",
    "music.qq.com",
    "music.tc.qq.com",
    "aqqmusic.tc.qq.com",
    "qqmusic.qq.com",
    "y.qq.com",
    "moo.qq.com",
    "tencentmusic.com",
    "kuwo.cn",
    "koowo.com",
    "qianqian.com",
    "taihe.com",
    "dmhmusic.com",
    "xiami.com",
    "xiami.net",
)

# Stable repository-owned selectors required in every native/hybrid video artifact.
CHINA_VIDEO_REQUIRED_SELECTORS = (
    (T_DOMAIN, "douyincdn.com"),
    (T_DOMAIN, "kuaishou.com"),
    (T_DOMAIN, "huajiao.com"),
    (T_DOMAIN, "inke.com"),
    (T_DOMAIN, "yangshipin.cn"),
    (T_DOMAIN, "live.polyv.cn"),
    (T_DOMAIN, "dcloudvod.com"),
    (T_DOMAIN, "acfun.net"),
)


# 公共集合需剔除的特殊网段（除了标准 is_private 等之外额外显式排除 CGNAT / FakeIP）
EXTRA_NON_PUBLIC_V4 = [
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("198.18.0.0/15"),
]

GEOSITE_CATEGORY_PRIORITY = ("private", "lan", "video", "cn")

# Guard against silently publishing incomplete mainland China rule categories.
MIN_CN_GEOSITE_ENTRIES = 100_000
MIN_CN_GEOIP_ENTRIES = 8_001
# The logical video group combines multiple platform and CDN buckets; 500 catches major upstream loss.
MIN_VIDEO_GEOSITE_ENTRIES = 500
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
