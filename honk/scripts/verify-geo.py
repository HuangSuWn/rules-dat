#!/usr/bin/env python3
"""Verify generated geosite.dat and geoip.dat integrity before publishing Release."""
import ipaddress
import sys
from pathlib import Path


def require(condition: bool, message: str) -> None:
    """Raise an explicit verification error even when Python assertions are optimized out."""
    if not condition:
        raise RuntimeError(message)

sys.path.insert(0, str(Path(__file__).resolve().parent))
import importlib.util

spec = importlib.util.spec_from_file_location("bg", Path(__file__).resolve().parent / "build-geo.py")
require(spec and spec.loader, "unable to load the Honk GeoData builder")
bg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bg)

dist = Path(sys.argv[1])
gs_path = dist / "geosite.dat"
gi_path = dist / "geoip.dat"

excluded_geoip_categories = bg.load_excluded_categories()
excluded_geosite_categories = bg.load_effective_excluded_geosite_categories()
min_geosite_size = 1_000_000 if excluded_geosite_categories else 4_000_000
require(gs_path.stat().st_size > min_geosite_size, f"geosite.dat too small: {gs_path.stat().st_size}")
require(gi_path.stat().st_size > 10_000_000, f"geoip.dat too small: {gi_path.stat().st_size}")

sites = bg.read_geosite(gs_path)
ips = bg.read_geoip(gi_path)

# Build-time names are internal labels. Validate the final public category names
# using exactly the same normalization function as the native builder.
required_site_sources = [
    "merged-lan", "surfing-direct", "merged-cn-mirror", "merged-ads",
    "merged-webrtc", "merged-video", "merged-games", "merged-assets",
    "merged-openai", "merged-ai", "merged-github",
    "merged-emby", "merged-ehentai", "merged-pixiv", "merged-discord",
    "merged-tiktok", "merged-twitter", "merged-telegram", "merged-googlefcm",
    "merged-youtube", "merged-google", "merged-instagram", "merged-netflix",
    "merged-spotify", "merged-steam", "merged-apple", "merged-microsoft",
    "merged-facebook", "merged-pikpak", "merged-asianmedia", "merged-media-other",
    "merged-dev-other", "merged-social-other", "merged-games-other",
    "merged-tech-other", "merged-cn", "merged-overseas", "private", "cn",
]
priority_aliases = bg.load_geosite_category_aliases()
required_sites = sorted({
    bg.output_category_code(code)
    for code in required_site_sources
    if priority_aliases.get(
        bg.output_category_code(code), bg.output_category_code(code)
    ) not in excluded_geosite_categories
})
# Priority filtering may empty lower-priority categories when their
# selectors are covered by earlier enabled categories. Explicitly excluded
# categories are omitted from the required-category checks below.
for code in required_sites:
    require(code in sites, f"missing geosite code: {code}")

required_ip_sources = [
    "CN", "cn-v4", "cn-v6", "merged-lan-ip", "merged-webrtc-ip", "merged-ads-ip",
    "merged-telegram-ip", "merged-twitter-ip", "merged-openai-ip", "merged-ai-ip",
    "merged-youtube-ip", "merged-googlefcm-ip", "merged-google-ip", "merged-netflix-ip",
    "merged-spotify-ip", "merged-facebook-ip", "merged-apple-ip", "merged-ehentai-ip",
    "merged-asianmedia-ip", "merged-overseas-ip",
]
required_ips = sorted({
    bg.output_category_code(code, geoip=True)
    for code in required_ip_sources
    if bg.output_category_code(code, geoip=True) not in excluded_geoip_categories
})
for code in required_ips:
    cnt = len(ips.get(code) or [])
    require(cnt > 0, f"missing or empty geoip code: {code}")

for code in sites:
    logical_code = priority_aliases.get(code, code)
    require(
        logical_code not in excluded_geosite_categories,
        f"excluded GeoSite category remains in output: {code}",
    )
for code in ips:
    require(
        code not in excluded_geoip_categories,
        f"excluded GeoIP category remains in output: {code}",
    )

# Enforce the requested final naming contract across every category, not only
# the handful of required categories. This catches future upstream name variants.
for code in sites:
    require(code == code.lower(), f"geosite category is not lowercase: {code}")
    require(not code.startswith("merged-"), f"unstripped geosite category: {code}")
for code in ips:
    require(code == code.lower(), f"geoip category is not lowercase: {code}")
    require(not code.startswith("merged-"), f"unstripped geoip category: {code}")
    require(not code.endswith("-ip"), f"unstripped geoip suffix: {code}")

if "cn" not in excluded_geosite_categories:
    bg.validate_cn_geosite_count(sites)
if "cn" in sites:
    custom_cn = bg.load_custom_geosite(bg.HERE.parent / "geosite").get("cn", [])
    custom_cn_keys = {(kind, value) for kind, value, *_ in custom_cn}
    core_categories = {
        code: list(sites.get(code, []))
        for code in bg.CORE_OVERSEAS_PROTECT_CATEGORIES
    }
    protected_core = bg.build_core_overseas_protection(
        core_categories,
        list(bg.CORE_OVERSEAS_PROTECT_EXTRA_DOMAINS),
    )
    cn_probe = {
        "cn": [
            entry for entry in sites["cn"]
            if (entry[0], entry[1]) not in custom_cn_keys
        ]
    }
    require(
        bg.protect_core_overseas_geosite(cn_probe, protected_core) == 0,
        "geosite:cn still overlaps protected core overseas selectors",
    )
if "ads" not in excluded_geosite_categories:
    require(len(sites.get("ads", [])) > 20_000, f"ads unexpectedly small: {len(sites.get('ads', []))}")
if "video" not in excluded_geosite_categories:
    bg.validate_video_geosite_count(sites, priority_aliases)
    bg.validate_video_geosite_samples(sites, priority_aliases)
if "games" not in excluded_geosite_categories:
    bg.validate_games_geosite_samples(sites)
if "assets" not in excluded_geosite_categories:
    bg.validate_assets_geosite_count(sites)
    bg.validate_assets_geosite_samples(sites)

site_priority_probe = {
    code: list(entries) for code, entries in sites.items()
}
# Use the same rename aliases as the builder: renamed source categories share
# their target category's priority tier during both build and verification.
priority_categories = bg.load_geosite_category_priority()
require(
    bg.apply_geosite_category_priority(
        site_priority_probe, priority_categories, priority_aliases
    ) == 0,
    "geosite.dat still contains entries fully covered by a higher-priority category",
)
ip_probe = dict(ips)
ip_protection = bg.protect_core_overseas_geoip(ip_probe)
require(
    not ip_protection.get("cn", {}).get("adjusted", 0),
    "geoip:cn overlaps protected overseas service networks",
)
bg.validate_cn_geoip_count(ips)
if "cn-v4" not in excluded_geoip_categories:
    require(len(ips["cn-v4"]) > 5_000, f"geoip:cn-v4 unexpectedly small: {len(ips['cn-v4'])}")
if "cn-v6" not in excluded_geoip_categories:
    require(len(ips["cn-v6"]) > 2_000, f"geoip:cn-v6 unexpectedly small: {len(ips['cn-v6'])}")

cn_all_nets = [
    ipaddress.ip_network((raw, prefix), strict=False)
    for raw, prefix in ips["cn"]
]
cn_v4_nets = (
    [ipaddress.IPv4Network((raw, prefix)) for raw, prefix in ips.get("cn-v4", [])]
    if "cn-v4" not in excluded_geoip_categories
    else [net for net in cn_all_nets if net.version == 4]
)
cn_v6_nets = (
    [ipaddress.IPv6Network((raw, prefix)) for raw, prefix in ips.get("cn-v6", [])]
    if "cn-v6" not in excluded_geoip_categories
    else [net for net in cn_all_nets if net.version == 6]
)

def in_cn(ip_s: str) -> bool:
    ip = ipaddress.ip_address(ip_s)
    nets = cn_v4_nets if ip.version == 4 else cn_v6_nets
    return any(ip in n for n in nets)

for must_cn in ["223.5.5.5", "114.114.114.114", "119.29.29.29", "180.101.50.242", "240e::1", "2409:8000::1"]:
    require(in_cn(must_cn), f"expected CN IP missing from geoip:cn: {must_cn}")
for must_not_cn in ["8.8.8.8", "1.1.1.1", "149.154.167.50", "140.82.112.4", "104.21.89.181"]:
    require(not in_cn(must_not_cn), f"overseas IP wrongly included in geoip:cn: {must_not_cn}")

print(
    f"VERIFY PASSED: geosite={len(sites)} codes ({gs_path.stat().st_size:,} B, "
    f"cn={len(sites['cn']) if 'cn' in sites else 'excluded'}, "
    f"ads={len(sites['ads']) if 'ads' in sites else 'excluded'}, "
    f"overseas={len(sites.get('overseas', []))}); "
    f"geoip={len(ips)} codes ({gi_path.stat().st_size:,} B, "
    f"cn={len(ips['cn'])} [v4={len(ips['cn-v4'])}, v6={len(ips['cn-v6'])}])"
)
