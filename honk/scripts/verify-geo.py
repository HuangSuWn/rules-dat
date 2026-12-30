#!/usr/bin/env python3
"""Verify generated geosite.dat and geoip.dat integrity before publishing Release."""
import ipaddress
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import importlib.util

spec = importlib.util.spec_from_file_location("bg", Path(__file__).resolve().parent / "build-geo.py")
bg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bg)

dist = Path(sys.argv[1])
gs_path = dist / "geosite.dat"
gi_path = dist / "geoip.dat"

assert gs_path.stat().st_size > 4_000_000, f"geosite.dat too small: {gs_path.stat().st_size}"
assert gi_path.stat().st_size > 10_000_000, f"geoip.dat too small: {gi_path.stat().st_size}"

sites = bg.read_geosite(gs_path)
ips = bg.read_geoip(gi_path)

# Build-time names are internal labels. Validate the final public category names
# using exactly the same normalization function as the native builder.
required_site_sources = [
    "merged-lan", "surfing-direct", "merged-cn-mirror", "merged-ads",
    "merged-webrtc", "merged-bilibili", "merged-douyin", "merged-xiaohongshu",
    "merged-chinamedia", "merged-openai", "merged-ai", "merged-github",
    "merged-emby", "merged-ehentai", "merged-pixiv", "merged-discord",
    "merged-tiktok", "merged-twitter", "merged-telegram", "merged-googlefcm",
    "merged-youtube", "merged-google", "merged-instagram", "merged-netflix",
    "merged-spotify", "merged-steam", "merged-apple", "merged-microsoft",
    "merged-facebook", "merged-pikpak", "merged-asianmedia", "merged-media-other",
    "merged-dev-other", "merged-social-other", "merged-games-other",
    "merged-tech-other", "merged-cn", "merged-overseas", "private", "cn",
]
required_sites = sorted({bg.output_category_code(code) for code in required_site_sources})
# A lower-priority category may legitimately become empty when every
# selector is covered by private > lan > cn. Keep the category block present
# so consumers retain a stable category name, but do not fail the build solely
# because CN-priority filtering removed all bilibili entries.
EMPTY_ALLOWED_PRIORITY_SITES = {"bilibili"}
for code in required_sites:
    assert code in sites, f"missing geosite code: {code}"
    cnt = len(sites[code])
    if code in EMPTY_ALLOWED_PRIORITY_SITES:
        continue
    assert cnt > 0, f"empty geosite code: {code}"

required_ip_sources = [
    "CN", "cn-v4", "cn-v6", "merged-lan-ip", "merged-webrtc-ip", "merged-ads-ip",
    "merged-telegram-ip", "merged-twitter-ip", "merged-openai-ip", "merged-ai-ip",
    "merged-youtube-ip", "merged-googlefcm-ip", "merged-google-ip", "merged-netflix-ip",
    "merged-spotify-ip", "merged-facebook-ip", "merged-apple-ip", "merged-ehentai-ip",
    "merged-asianmedia-ip", "merged-bilibili-ip", "merged-overseas-ip",
]
required_ips = sorted({bg.output_category_code(code, geoip=True) for code in required_ip_sources})
for code in required_ips:
    cnt = len(ips.get(code) or [])
    assert cnt > 0, f"missing or empty geoip code: {code}"

# Enforce the requested final naming contract across every category, not only
# the handful of required categories. This catches future upstream name variants.
for code in sites:
    assert code == code.lower(), f"geosite category is not lowercase: {code}"
    assert not code.startswith("merged-"), f"unstripped geosite category: {code}"
for code in ips:
    assert code == code.lower(), f"geoip category is not lowercase: {code}"
    assert not code.startswith("merged-"), f"unstripped geoip category: {code}"
    assert not code.endswith("-ip"), f"unstripped geoip suffix: {code}"

assert len(sites["cn"]) > 50_000, f"cn unexpectedly small: {len(sites['cn'])}"
assert len(sites["ads"]) > 20_000, f"ads unexpectedly small: {len(sites['ads'])}"

site_priority_probe = {
    code: list(entries) for code, entries in sites.items()
}
assert bg.apply_geosite_category_priority(site_priority_probe) == 0, (
    "geosite.dat still contains entries fully covered by a higher-priority category"
)
ip_probe = dict(ips)
ip_protection = bg.protect_core_overseas_geoip(ip_probe)
assert not ip_protection.get("cn", {}).get("adjusted", 0), (
    "geoip:cn overlaps protected overseas service networks"
)
assert len(ips["cn"]) > 8_000, f"geoip:cn unexpectedly small: {len(ips['cn'])}"
assert len(ips["cn-v4"]) > 5_000, f"geoip:cn-v4 unexpectedly small: {len(ips['cn-v4'])}"
assert len(ips["cn-v6"]) > 2_000, f"geoip:cn-v6 unexpectedly small: {len(ips['cn-v6'])}"

cn_v4_nets = [ipaddress.IPv4Network((b, p)) for b, p in ips["cn-v4"]]
cn_v6_nets = [ipaddress.IPv6Network((b, p)) for b, p in ips["cn-v6"]]

def in_cn(ip_s: str) -> bool:
    ip = ipaddress.ip_address(ip_s)
    nets = cn_v4_nets if ip.version == 4 else cn_v6_nets
    return any(ip in n for n in nets)

for must_cn in ["223.5.5.5", "114.114.114.114", "119.29.29.29", "180.101.50.242", "240e::1", "2409:8000::1"]:
    assert in_cn(must_cn), f"expected CN IP missing from geoip:cn: {must_cn}"
for must_not_cn in ["8.8.8.8", "1.1.1.1", "149.154.167.50", "140.82.112.4", "104.21.89.181"]:
    assert not in_cn(must_not_cn), f"overseas IP wrongly included in geoip:cn: {must_not_cn}"

print(
    f"VERIFY PASSED: geosite={len(sites)} codes ({gs_path.stat().st_size:,} B, "
    f"cn={len(sites['cn'])}, ads={len(sites['ads'])}, overseas={len(sites['overseas'])}); "
    f"geoip={len(ips)} codes ({gi_path.stat().st_size:,} B, "
    f"cn={len(ips['cn'])} [v4={len(ips['cn-v4'])}, v6={len(ips['cn-v6'])}])"
)
