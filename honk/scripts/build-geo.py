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
import pbmini as pb  # noqa: E402
from shared.rule_engine import (  # noqa: E402
    SuffixTrie,
    collapse_networks,
    deduplicate_domain_entries,
    normalize_domain,
)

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
# BiliBili, DouYin and CCTV are already covered by their existing buckets/sources.
CHINA_VIDEO_EXTRA_BM7_CATEGORIES = (
    "BesTV",
    "HuaShuTV",
    "LeTV",
    "PPTV",
    "TencentVideo",
    "iQIYI",
    "Youku",
    "Migu",
    "HunanTV",
    "AcFun",
    "Douyu",
    "HuYa",
)


# 公共集合需剔除的特殊网段（除了标准 is_private 等之外额外显式排除 CGNAT / FakeIP）
EXTRA_NON_PUBLIC_V4 = [
    ipaddress.IPv4Network("100.64.0.0/10"),
    ipaddress.IPv4Network("198.18.0.0/15"),
]


# ── Protobuf 读写 ────────────────────────────────────────────────────────


def output_category_code(code: str, *, geoip: bool = False) -> str:
    """Remove internal merge labels from final Honk category codes."""
    if code.lower().startswith("merged-"):
        code = code[len("merged-"):]
    if geoip and code.lower().endswith("-ip"):
        code = code[:-3]
    return code.lower()


def merge_geosite_categories(
    categories: list[tuple[str, list[tuple]]],
) -> dict[str, list[tuple[int, str, list[bytes]]]]:
    """Normalize final category names and merge two- or three-field entries."""
    merged: dict[str, dict[tuple[int, str], set[bytes]]] = {}
    for code, entries in categories:
        target = output_category_code(code)
        bucket = merged.setdefault(target, {})
        for entry in entries:
            if len(entry) == 2:
                kind, value = entry
                attrs = ()
            elif len(entry) == 3:
                kind, value, attrs = entry
            else:
                raise ValueError(
                    f"Invalid GeoSite entry in category {code!r}: expected 2 or 3 fields"
                )
            bucket.setdefault((kind, value), set()).update(attrs or ())
    return {
        code: [
            (kind, value, sorted(attrs))
            for (kind, value), attrs in sorted(entries.items())
        ]
        for code, entries in sorted(merged.items())
    }


def deduplicate_geosite_entries(
    entries: list[tuple[int, str, list[bytes]]],
) -> tuple[list[tuple[int, str, list[bytes]]], dict[str, int]]:
    """Deduplicate final GeoSite entries without merging different attribute sets.

    Attributes are part of a GeoSite entry's meaning. Only entries carrying the
    same attribute set may subsume one another through suffix matching.
    """
    attrs_by_entry: dict[tuple[int, str], set[bytes]] = {}
    invalid = 0

    for entry in entries:
        if len(entry) == 2:
            kind, raw_value = entry
            attrs = ()
        elif len(entry) == 3:
            kind, raw_value, attrs = entry
        else:
            raise ValueError("Invalid GeoSite entry: expected 2 or 3 fields")

        if not isinstance(raw_value, str):
            invalid += 1
            continue
        value = raw_value.strip()
        if kind in (T_DOMAIN, T_FULL):
            value = normalize_domain(value)
            if value is None:
                invalid += 1
                continue
        elif kind == T_REGEX:
            value = clean_regex(value)
            if value is None:
                invalid += 1
                continue
        elif kind == T_KEYWORD:
            value = value.lower()
            if not value:
                invalid += 1
                continue
        elif not value:
            invalid += 1
            continue

        attrs_by_entry.setdefault((kind, value), set()).update(attrs or ())

    # A parent suffix may only remove a child when both carry the same
    # attributes; otherwise attribute-filtered GeoSite lookups could lose data.
    groups: dict[tuple[bytes, ...], list[tuple[int, str]]] = {}
    for key, attrs in attrs_by_entry.items():
        groups.setdefault(tuple(sorted(attrs)), []).append(key)

    kept: dict[tuple[int, str], set[bytes]] = {}
    subsumed = 0
    for attrs, raw_items in groups.items():
        cleaned, stats = dedup_domains(raw_items)
        subsumed += stats["subsumed"]
        for key in cleaned:
            kept.setdefault(key, set()).update(attrs)

    result = [
        (kind, value, sorted(attrs))
        for (kind, value), attrs in sorted(kept.items())
    ]
    stats = {
        "raw": len(entries),
        "exact": len(attrs_by_entry),
        "invalid": invalid,
        "duplicate": len(entries) - invalid - len(attrs_by_entry),
        "subsumed": subsumed,
        "final": len(result),
    }
    return result, stats


def read_geosite(
    path: Path,
    categories: set[str] | None = None,
) -> dict[str, list[tuple[int, str, list[bytes]]]]:
    """Read GeoSite data, optionally decoding only the requested categories."""
    selected = (
        {output_category_code(code) for code in categories}
        if categories is not None else None
    )
    data = path.read_bytes()
    out: dict[str, list[tuple[int, str, list[bytes]]]] = {}
    for f, w, v in pb.iter_fields(data):
        if f != 1 or w != 2:
            continue
        fields = list(pb.iter_fields(v))
        code = next(
            (pb.decode_utf8(value) for field, _, value in fields if field == 1),
            None,
        )
        if not code or (selected is not None and output_category_code(code) not in selected):
            continue
        entries = []
        for f2, w2, v2 in fields:
            if f2 != 2 or w2 != 2:
                continue
            t, val = T_DOMAIN, None
            attrs = []
            for f3, w3, v3 in pb.iter_fields(v2):
                if f3 == 1:
                    t = v3
                elif f3 == 2:
                    val = pb.decode_utf8(v3)
                elif f3 == 3:
                    attrs.append(v3)
            if val is not None:
                entries.append((t, val, attrs))
        out.setdefault(code, []).extend(entries)
    return out


def write_geosite(path: Path, mapping: dict[str, list[tuple[int, str, list[bytes]]]]) -> None:
    parts = []
    for code, entries in mapping.items():
        dom_parts = []
        for t, val, attrs in entries:
            inner = pb.field_varint(1, t) + pb.field_bytes(2, val)
            for a in attrs:
                inner += pb.field_bytes(3, a)
            dom_parts.append(pb.field_bytes(2, inner))
        site = pb.field_bytes(1, code) + b"".join(dom_parts)
        parts.append(pb.field_bytes(1, site))
    path.write_bytes(b"".join(parts))


def read_geoip(
    path: Path,
    categories: set[str] | None = None,
) -> dict[str, list[tuple[bytes, int]]]:
    """Read GeoIP data, optionally decoding only the requested categories."""
    selected = (
        {output_category_code(code, geoip=True) for code in categories}
        if categories is not None else None
    )
    data = path.read_bytes()
    out: dict[str, list[tuple[bytes, int]]] = {}
    for f, w, v in pb.iter_fields(data):
        if f != 1 or w != 2:
            continue
        fields = list(pb.iter_fields(v))
        code = next(
            (pb.decode_utf8(value) for field, _, value in fields if field == 1),
            None,
        )
        if not code or (selected is not None and output_category_code(code, geoip=True) not in selected):
            continue
        cidrs = []
        for f2, w2, v2 in fields:
            if f2 != 2 or w2 != 2:
                continue
            ip = pref = None
            for f3, w3, v3 in pb.iter_fields(v2):
                if f3 == 1:
                    ip = v3
                elif f3 == 2:
                    pref = v3
            if ip is not None and pref is not None:
                cidrs.append((ip, pref))
        out.setdefault(code, []).extend(cidrs)
    return out


def _is_preaggregated_geoip(entries: list[tuple[bytes, int]]) -> bool:
    """Check in linear time whether packed CIDRs are already canonical/collapsed."""
    previous_key = None
    previous_network = None
    max_end_by_family: dict[int, int] = {}

    for raw_ip, prefix in entries:
        bits = len(raw_ip) * 8
        if bits not in (32, 128) or not isinstance(prefix, int) or not 0 <= prefix <= bits:
            raise ValueError(f"Invalid packed GeoIP network: {raw_ip!r}/{prefix}")

        start = int.from_bytes(raw_ip, "big")
        host_bits = bits - prefix
        if host_bits:
            host_mask = (1 << host_bits) - 1
            if start & host_mask:
                return False

        family = len(raw_ip)
        key = (family, start, prefix)
        if previous_key is not None and key < previous_key:
            return False

        size = 1 << host_bits
        end = start + size - 1
        previous_end = max_end_by_family.get(family)
        if previous_end is not None and start <= previous_end:
            return False

        if previous_network is not None:
            prev_family, prev_start, prev_prefix = previous_network
            if prev_family == family and prev_prefix == prefix:
                prev_size = 1 << (bits - prev_prefix)
                if prev_start + prev_size == start and prev_start % (2 * prev_size) == 0:
                    return False

        max_end_by_family[family] = end
        previous_key = key
        previous_network = (family, start, prefix)

    return True


def merge_geoip_categories(
    categories: list[tuple[str, list[tuple[bytes, int]]]],
) -> tuple[dict[str, list[tuple[bytes, int]]], int, int]:
    """Merge normalized GeoIP categories and collapse only buckets that need it.

    MetaCubeX GeoIP .dat categories are already compiled upstream. Locally
    generated/custom buckets are also pre-aggregated before reaching this
    function. A linear packed-CIDR check identifies those that can be reused;
    only multi-source, unsorted, overlapping, non-canonical or sibling buckets
    are passed through ipaddress.collapse_addresses again.
    """
    grouped: dict[str, list[tuple[bytes, int]]] = {}
    needs_collapse: set[str] = set()

    for source_code, entries in categories:
        target = output_category_code(source_code, geoip=True)
        current = grouped.setdefault(target, [])
        if current and entries:
            needs_collapse.add(target)
        current.extend(entries)

    output: dict[str, list[tuple[bytes, int]]] = {}
    collapsed_count = 0
    reused_count = 0
    for code, entries in grouped.items():
        if code not in needs_collapse and _is_preaggregated_geoip(entries):
            output[code] = entries
            reused_count += 1
            continue

        networks = (
            ipaddress.ip_network(
                (ipaddress.ip_address(raw_ip), prefix),
                strict=False,
            )
            for raw_ip, prefix in entries
        )
        collapsed = collapse_networks(networks)
        output[code] = [
            (network.network_address.packed, network.prefixlen)
            for network in collapsed
        ]
        collapsed_count += 1

    return output, collapsed_count, reused_count

def write_geoip(path: Path, mapping: dict[str, list[tuple[bytes, int]]]) -> None:
    parts = []
    for code, cidrs in mapping.items():
        cidr_parts = []
        for ip, pref in cidrs:
            cidr_parts.append(pb.field_bytes(2, pb.field_bytes(1, ip) + pb.field_varint(2, pref)))
        entry = pb.field_bytes(1, code) + b"".join(cidr_parts)
        parts.append(pb.field_bytes(1, entry))
    path.write_bytes(b"".join(parts))


def append_category_inventory(
    build_file: Path,
    geosite_path: Path,
    geoip_path: Path,
    *,
    geosite_counts: dict[str, int] | None = None,
    geoip_counts: dict[str, int] | None = None,
) -> None:
    """Append final category counts, reusing in-memory data when available."""
    if geosite_counts is None:
        geosite = read_geosite(geosite_path)
        geosite_counts = {code: len(entries) for code, entries in geosite.items()}
    if geoip_counts is None:
        geoip = read_geoip(geoip_path)
        geoip_counts = {code: len(entries) for code, entries in geoip.items()}

    lines = [
        "",
        "【最终分类统计】",
        f"geosite.dat：{len(geosite_counts):,} 个分类",
    ]
    for code, count in sorted(geosite_counts.items(), key=lambda item: item[0].casefold()):
        lines.append(f"  - {code}：{count:,}")
    lines.append(f"geoip.dat：{len(geoip_counts):,} 个分类")
    for code, count in sorted(geoip_counts.items(), key=lambda item: item[0].casefold()):
        lines.append(f"  - {code}：{count:,}")
    with build_file.open("a", encoding="utf-8") as stream:
        stream.write("\n".join(lines) + "\n")


def parse_attr_keys(attrs: list[bytes]) -> set[str]:
    keys = set()
    for a in attrs:
        for f, w, v in pb.iter_fields(a):
            if f == 1 and w == 2:
                keys.add(pb.decode_utf8(v).lower())
    return keys


# ── 文本规则解析（支持 Clash Classical / Clash Domain / .list / 纯 CIDR）──


def clean_regex(pattern: str) -> str | None:
    s = pattern.strip()
    if not s or PCRE_UNSUPPORTED_RE.search(s):
        return None
    try:
        re.compile(s)
    except re.error:
        return None
    return s


def parse_rule_text(text: str, default_behavior: str = "auto") -> tuple[list[tuple[int, str]], list[str]]:
    """返回 (domains: list[(type, value)], cidrs: list[str])。"""
    domains: list[tuple[int, str]] = []
    cidrs: list[str] = []

    lines = text.splitlines()
    has_payload = any(l.strip().startswith("payload:") for l in lines[:80])
    in_payload = not has_payload

    for raw in lines:
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if has_payload:
            if s.startswith("payload:"):
                in_payload = True
                continue
            if not in_payload:
                continue
            if s.startswith("- "):
                s = s[2:].strip()
            else:
                if not s.startswith("#"):
                    in_payload = False
                continue
        elif s.startswith("- "):
            s = s[2:].strip()

        # 去掉行尾注释
        if " #" in s:
            s = s[: s.index(" #")].strip()
        # 去掉外层单/双引号
        if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
            s = s[1:-1].strip()
        if not s:
            continue

        # 1) Clash Classical 规则：KIND,VALUE[,no-resolve]
        if "," in s:
            kind, rest = s.split(",", 1)
            kind_u = kind.strip().upper()
            val = rest.split(",", 1)[0].strip().strip("'\"")
            if kind_u == "DOMAIN":
                v = normalize_domain(val)
                if v:
                    domains.append((T_FULL, v))
            elif kind_u == "DOMAIN-SUFFIX":
                v = normalize_domain(val)
                if v:
                    domains.append((T_DOMAIN, v))
            elif kind_u == "DOMAIN-KEYWORD":
                v = val.lower()
                if v:
                    domains.append((T_KEYWORD, v))
            elif kind_u == "DOMAIN-REGEX":
                rx = clean_regex(val)
                if rx:
                    domains.append((T_REGEX, rx))
            elif kind_u in ("IP-CIDR", "IP-CIDR6"):
                if val:
                    cidrs.append(val)
            continue

        # 2) 纯 IP / CIDR 行
        if "/" in s or ":" in s:
            try:
                ipaddress.ip_network(s, strict=False)
                cidrs.append(s)
                continue
            except ValueError:
                pass

        # 3) Clash behavior: domain 行（'+.foo.com' / '.foo.com' / '*.foo.com' / 'foo.com'）
        if default_behavior in ("auto", "domain"):
            v = s.strip().lower()
            if v.startswith("+.") or v.startswith("*."):
                sub = normalize_domain(v[2:])
                if sub:
                    domains.append((T_DOMAIN, sub))
            elif v.startswith("."):
                sub = normalize_domain(v[1:])
                if sub:
                    domains.append((T_DOMAIN, sub))
            else:
                normalized = normalize_domain(v)
                if normalized and "." in normalized:
                    domains.append((T_FULL, normalized))

    return domains, cidrs


def load_bm7_category(clash_dir: Path, rel_path: str) -> tuple[list[tuple[int, str]], list[str]]:
    """Read a selected Blackmatrix7 category and fail on missing/empty inputs."""
    cat_dir = clash_dir / rel_path
    if not cat_dir.is_dir():
        raise FileNotFoundError(f"bm7 category dir missing: {cat_dir}")
    name = cat_dir.name

    def require_entries(path: Path, result: tuple[list[tuple[int, str]], list[str]]):
        domains, cidrs = result
        if not domains and not cidrs:
            raise ValueError(
                f"bm7 category {rel_path} has no parseable rules in {path}"
            )
        return domains, cidrs

    # Prefer the complete Classical file (domains, keywords, regexes and IPs).
    classical = cat_dir / f"{name}_Classical.yaml"
    if classical.is_file():
        parsed = parse_rule_text(
            classical.read_text(encoding="utf-8", errors="replace"),
            "classical",
        )
        return require_entries(classical, parsed)

    # Otherwise combine the split Domain and IP files.
    dom_f = cat_dir / f"{name}_Domain.yaml"
    ip_f = cat_dir / f"{name}_IP.yaml"
    if dom_f.is_file() or ip_f.is_file():
        domains: list[tuple[int, str]] = []
        cidrs: list[str] = []
        if dom_f.is_file():
            parsed_domains, parsed_cidrs = parse_rule_text(
                dom_f.read_text(encoding="utf-8", errors="replace"),
                "domain",
            )
            domains.extend(parsed_domains)
            cidrs.extend(parsed_cidrs)
        if ip_f.is_file():
            parsed_domains, parsed_cidrs = parse_rule_text(
                ip_f.read_text(encoding="utf-8", errors="replace"),
                "auto",
            )
            domains.extend(parsed_domains)
            cidrs.extend(parsed_cidrs)
        return require_entries(dom_f if dom_f.is_file() else ip_f, (domains, cidrs))

    # Some smaller categories still publish a single <Name>.yaml or .list file.
    plain = cat_dir / f"{name}.yaml"
    if plain.is_file():
        parsed = parse_rule_text(
            plain.read_text(encoding="utf-8", errors="replace"),
            "classical",
        )
        return require_entries(plain, parsed)

    list_file = cat_dir / f"{name}.list"
    if list_file.is_file():
        parsed = parse_rule_text(
            list_file.read_text(encoding="utf-8", errors="replace"),
            "classical",
        )
        return require_entries(list_file, parsed)

    raise FileNotFoundError(
        f"bm7 category {rel_path} contains no supported Classical, Domain/IP, YAML or list file"
    )


def load_mcx_site(
    mcx_sites: dict[str, list[tuple[int, str, list[bytes]]]],
    spec: str,
) -> list[tuple[int, str]]:
    """从 MetaCubeX geosite 提取条目，支持 'code' 或 'code@attr'。"""
    if "@" in spec:
        code_raw, attr = spec.split("@", 1)
        attr = attr.lower()
    else:
        code_raw, attr = spec, None

    entries = mcx_sites.get(code_raw.upper()) or mcx_sites.get(code_raw.lower()) or mcx_sites.get(code_raw)
    if not entries:
        return []
    out: list[tuple[int, str]] = []
    for t, val, attrs in entries:
        if attr is not None and attr not in parse_attr_keys(attrs):
            continue
        if t == T_REGEX:
            rx = clean_regex(val)
            if rx:
                out.append((T_REGEX, rx))
        elif t == T_KEYWORD:
            v = val.strip().lower()
            if v:
                out.append((T_KEYWORD, v))
        elif t in (T_DOMAIN, T_FULL):
            v = normalize_domain(val)
            if v:
                out.append((t, v))
    return out


def load_mcx_ip(mcx_ips: dict[str, list[tuple[bytes, int]]], code: str) -> list[str]:
    entries = mcx_ips.get(code.upper()) or mcx_ips.get(code.lower()) or mcx_ips.get(code) or []
    out = []
    for raw, pref in entries:
        try:
            out.append(str(ipaddress.ip_network((raw, pref), strict=False)))
        except ValueError:
            pass
    return out


# ── 域名深度去重（精确去重 + 反转标签 Trie 后缀覆盖消除）────────────────




def build_trie_from_entries(entries: list[tuple[int, str]]) -> SuffixTrie:
    trie = SuffixTrie()
    for t, v in entries:
        if t == T_DOMAIN:
            trie.insert(v)
    return trie


def build_core_overseas_protection(
    category_entries: dict[str, list[tuple]],
    extra_domains: list[tuple] | None = None,
) -> list[tuple]:
    """Collect explicitly allowlisted core overseas categories and custom suffixes."""
    missing = [
        category for category in CORE_OVERSEAS_PROTECT_CATEGORIES
        if category not in category_entries
    ]
    if missing:
        raise ValueError(
            "Missing core overseas protection categories: " + ", ".join(missing)
        )

    protected = [
        entry
        for category in CORE_OVERSEAS_PROTECT_CATEGORIES
        for entry in category_entries[category]
    ]
    if extra_domains:
        protected.extend(extra_domains)
    return protected


def _compile_geosite_regex(value: str) -> re.Pattern[str] | None:
    cleaned = clean_regex(value)
    if not cleaned:
        return None
    try:
        return re.compile(cleaned)
    except re.error:
        return None


def _unescape_regex_literals(value: str) -> str:
    """Expose escaped punctuation for conservative domain-literal checks."""
    return re.sub(r"\\([^A-Za-z0-9])", r"\1", value)


def protect_core_overseas_geosite(
    mapping: dict[str, list[tuple]],
    protected_entries: list[tuple],
) -> int:
    """Remove CN selectors overlapping protected overseas selectors.

    GeoSite attributes are part of selector semantics. An untagged protected
    selector applies to every CN attribute group; a tagged selector applies
    only to CN entries carrying the same complete attribute set.
    """
    if "cn" not in mapping:
        return 0

    def attribute_key(entry: tuple) -> tuple[bytes, ...]:
        if len(entry) == 2:
            return ()
        if len(entry) == 3:
            return tuple(sorted(entry[2] or ()))
        raise ValueError("Invalid GeoSite entry: expected 2 or 3 fields")

    protected_by_attributes: dict[tuple[bytes, ...], list[tuple[int, str]]] = {}
    for entry in protected_entries:
        if len(entry) not in (2, 3):
            raise ValueError("Invalid protected GeoSite entry: expected 2 or 3 fields")
        protected_by_attributes.setdefault(attribute_key(entry), []).append(
            (entry[0], entry[1])
        )

    def build_overlap_matcher(selectors: list[tuple[int, str]]):
        exact_entries = set(selectors)
        domain_rules = [
            (kind, value) for kind, value in selectors
            if kind in (T_DOMAIN, T_FULL)
        ]
        domain_values = [value for _, value in domain_rules]
        suffix_trie = build_trie_from_entries(selectors)
        protected_ancestors = set()
        # Only DOMAIN suffix selectors cover their parent suffix space. FULL
        # selectors protect one exact host and must not erase broader CN domains.
        for kind, value in domain_rules:
            if kind != T_DOMAIN:
                continue
            labels = value.split(".")
            for index in range(len(labels)):
                protected_ancestors.add(".".join(labels[index:]))

        protected_keywords = [
            value for kind, value in selectors if kind == T_KEYWORD
        ]
        protected_regexes = [
            pattern for kind, value in selectors
            if kind == T_REGEX
            for pattern in [_compile_geosite_regex(value)]
            if pattern is not None
        ]
        protected_regex_literals = [
            _unescape_regex_literals(value)
            for kind, value in selectors if kind == T_REGEX
        ]

        def overlaps(kind: int, value: str) -> bool:
            if (kind, value) in exact_entries:
                return True

            if kind in (T_DOMAIN, T_FULL):
                if suffix_trie.covered_by(value):
                    return True
                if kind == T_DOMAIN and value in protected_ancestors:
                    return True
                if any(keyword in value for keyword in protected_keywords):
                    return True
                if kind == T_FULL and any(pattern.search(value) for pattern in protected_regexes):
                    return True

            elif kind == T_KEYWORD:
                if any(value in domain for domain in domain_values):
                    return True
                if any(value in keyword or keyword in value for keyword in protected_keywords):
                    return True
                if any(value in literal for literal in protected_regex_literals):
                    return True

            elif kind == T_REGEX:
                candidate = _compile_geosite_regex(value)
                if candidate is not None:
                    for protected_kind, domain in domain_rules:
                        candidates = [domain]
                        if protected_kind == T_DOMAIN:
                            candidates.extend(
                                f"{label}.{domain}" for label in ("api", "www", "cdn")
                            )
                        if any(candidate.search(host) for host in candidates):
                            return True
                literal = _unescape_regex_literals(value)
                if any(keyword in literal for keyword in protected_keywords):
                    return True

            return False

        return overlaps

    matcher_cache = {}
    kept = []
    removed = 0
    for entry in mapping.get("cn", []):
        kind, value, *_ = entry
        attrs = attribute_key(entry)
        if attrs not in matcher_cache:
            # Match untagged protection universally, plus the exact CN tag group.
            selectors = list(protected_by_attributes.get((), []))
            if attrs:
                selectors.extend(protected_by_attributes.get(attrs, []))
            matcher_cache[attrs] = build_overlap_matcher(selectors)
        if matcher_cache[attrs](kind, value):
            removed += 1
        else:
            kept.append(entry)
    mapping["cn"] = kept
    return removed


def preserve_custom_cn_entries(
    mapping: dict[str, list[tuple]],
    custom_entries: list[tuple[int, str]],
) -> int:
    """Keep explicitly configured custom CN suffixes above all other categories.

    These entries are an explicit user override, so core-overseas protection
    must not remove them. Global deduplication still applies within geosite:cn.
    """
    if not custom_entries:
        return 0

    remaining = [(kind, value, []) for kind, value in custom_entries]
    before = len(mapping.get("cn", []))
    cleaned, _ = deduplicate_geosite_entries(
        mapping.get("cn", []) + remaining
    )
    mapping["cn"] = cleaned
    return max(0, len(cleaned) - before)


GEOSITE_CATEGORY_PRIORITY = ("private", "lan", "video", "cn")

# Guard against silently publishing incomplete mainland China rule categories.
MIN_CN_GEOSITE_ENTRIES = 100_000
MIN_CN_GEOIP_ENTRIES = 8_001
# The current logical video group has 896 rules; 500 catches major upstream loss.
MIN_VIDEO_GEOSITE_ENTRIES = 500
# IPinfo Lite is optional, but a successful download must contain a meaningful CN subset.
MIN_IPINFO_LITE_CN_CIDRS = 10_000


def apply_geosite_category_priority(
    mapping: dict[str, list[tuple]],
    priority_categories: tuple[str, ...] | list[str] | None = None,
    category_aliases: dict[str, str] | None = None,
) -> int:
    """Apply priority to logical categories, including configured rename aliases."""
    if priority_categories is None:
        priority_categories = load_geosite_category_priority()
    aliases = {
        output_category_code(source): output_category_code(target)
        for source, target in (category_aliases or {}).items()
    }
    category_members: dict[str, list[str]] = {}
    for code in mapping:
        group = aliases.get(code, code)
        category_members.setdefault(group, []).append(code)

    protected_by_attributes: dict[tuple[bytes, ...], list[tuple[int, str]]] = {}
    processed: set[str] = set()
    removed = 0

    def attribute_key(entry: tuple) -> tuple[bytes, ...]:
        if len(entry) == 2:
            return ()
        if len(entry) != 3:
            raise ValueError("Invalid GeoSite entry: expected 2 or 3 fields")
        return tuple(sorted(entry[2] or ()))

    def build_overlap_matcher(protected: list[tuple[int, str]]):
        exact_entries = set(protected)
        domain_rules = [
            (rule_kind, rule_value)
            for rule_kind, rule_value in protected
            if rule_kind in (T_DOMAIN, T_FULL)
        ]
        suffix_trie = build_trie_from_entries([
            (rule_kind, rule_value)
            for rule_kind, rule_value in domain_rules
            if rule_kind == T_DOMAIN
        ])
        # An exact Full selector covers one host only. Do not use its parent
        # labels to delete a broader lower-priority Domain suffix.
        protected_keywords = [
            rule_value for rule_kind, rule_value in protected
            if rule_kind == T_KEYWORD
        ]
        protected_regexes = []
        for rule_kind, rule_value in protected:
            if rule_kind == T_REGEX:
                pattern = clean_regex(rule_value)
                if pattern:
                    try:
                        protected_regexes.append(re.compile(pattern))
                    except re.error:
                        continue

        def matches(kind: int, value: str) -> bool:
            if (kind, value) in exact_entries:
                return True
            if kind in (T_DOMAIN, T_FULL) and suffix_trie.covered_by(value):
                return True
            if kind in (T_DOMAIN, T_FULL, T_KEYWORD) and any(
                keyword in value for keyword in protected_keywords
            ):
                return True
            if kind == T_FULL and any(
                pattern.search(value) for pattern in protected_regexes
            ):
                return True
            return False

        return matches

    for category in priority_categories:
        members = category_members.get(category, [])
        if not members:
            continue

        # All source categories renamed to this target share one priority tier.
        # Keep their entries separate here; they are physically merged later.
        for member in members:
            for entry in mapping.get(member, []):
                kind, value, *_ = entry
                protected_by_attributes.setdefault(attribute_key(entry), []).append(
                    (kind, value)
                )

        matcher_cache = {}
        for lower_group, lower_members in category_members.items():
            if lower_group in processed or lower_group == category:
                continue
            for lower_category in lower_members:
                kept = []
                for entry in mapping[lower_category]:
                    kind, value, *_ = entry
                    attrs = attribute_key(entry)
                    if attrs not in matcher_cache:
                        # An untagged higher-priority selector is universal. A
                        # tagged selector only overrides entries with the same tags.
                        protected = list(protected_by_attributes.get((), []))
                        if attrs:
                            protected.extend(protected_by_attributes.get(attrs, []))
                        matcher_cache[attrs] = build_overlap_matcher(protected)
                    if matcher_cache[attrs](kind, value):
                        removed += 1
                    else:
                        kept.append(entry)
                mapping[lower_category] = kept

        processed.add(category)

    return removed


def protect_geolocation_not_cn(
    mapping: dict[str, list[tuple]],
) -> int:
    """Keep geosite:cn primary and remove covered entries from geolocation-!cn.

    Attribute sets are compared independently so a category-specific entry is
    never discarded because of a selector carrying different GeoSite attributes.
    """
    cn_entries = mapping.get("cn", [])
    non_cn_entries = mapping.get("geolocation-!cn", [])
    if not cn_entries or not non_cn_entries:
        return 0

    def group_by_attributes(entries: list[tuple]) -> dict[tuple[bytes, ...], list[tuple[int, str]]]:
        grouped: dict[tuple[bytes, ...], list[tuple[int, str]]] = {}
        for entry in entries:
            if len(entry) == 2:
                kind, value = entry
                attrs = ()
            elif len(entry) == 3:
                kind, value, raw_attrs = entry
                attrs = tuple(sorted(raw_attrs or ()))
            else:
                raise ValueError("Invalid GeoSite entry: expected 2 or 3 fields")
            grouped.setdefault(attrs, []).append((kind, value))
        return grouped

    cn_by_attributes = group_by_attributes(cn_entries)
    non_cn_by_attributes = group_by_attributes(non_cn_entries)
    remaining: list[tuple[int, str, list[bytes]]] = []
    removed = 0

    for attrs, entries in non_cn_by_attributes.items():
        protected = cn_by_attributes.get(attrs, [])
        protected_exact = set(protected)
        protected_suffix_trie = build_trie_from_entries(protected)
        protected_keywords = [
            value for kind, value in protected if kind == T_KEYWORD
        ]
        protected_regexes = []
        for kind, value in protected:
            if kind == T_REGEX:
                pattern = clean_regex(value)
                if pattern:
                    protected_regexes.append(re.compile(pattern))

        cleaned, stats = deduplicate_domain_entries(
            entries,
            exclude_domains=protected_exact,
            exclude_trie=protected_suffix_trie,
            keyword_type=T_KEYWORD,
            regex_type=T_REGEX,
            suffix_type=T_DOMAIN,
            full_type=T_FULL,
        )
        removed += stats["excluded"]

        for kind, value in cleaned:
            overlaps = kind in (T_DOMAIN, T_FULL, T_KEYWORD) and any(
                keyword in value for keyword in protected_keywords
            )
            if kind == T_FULL and not overlaps:
                overlaps = any(pattern.search(value) for pattern in protected_regexes)
            if overlaps:
                removed += 1
            else:
                remaining.append((kind, value, list(attrs)))

    mapping["geolocation-!cn"] = sorted(
        remaining,
        key=lambda entry: (entry[0], entry[1], tuple(entry[2])),
    )
    return removed


def protect_core_overseas_geoip(mapping: dict[str, list[tuple[bytes, int]]]) -> dict[str, dict[str, int]]:
    """Re-apply protected overseas IP exclusions after raw categories are merged back."""
    protected = [
        ipaddress.ip_network((ipaddress.ip_address(raw), prefix), strict=False)
        for category in CORE_OVERSEAS_PROTECT_GEOIP_CATEGORIES
        for raw, prefix in mapping.get(category, [])
    ]
    if not protected:
        return {}
    protected_v4 = list(ipaddress.collapse_addresses(n for n in protected if n.version == 4))
    protected_v6 = list(ipaddress.collapse_addresses(n for n in protected if n.version == 6))
    stats = {}
    for code in ("cn", "cn-v4", "cn-v6"):
        if code not in mapping:
            continue
        networks = [
            ipaddress.ip_network((ipaddress.ip_address(raw), prefix), strict=False)
            for raw, prefix in mapping[code]
        ]
        v4 = list(ipaddress.collapse_addresses(n for n in networks if n.version == 4))
        v6 = list(ipaddress.collapse_addresses(n for n in networks if n.version == 6))
        kept_v4, hits4 = subtract_networks(v4, protected_v4)
        kept_v6, hits6 = subtract_networks(v6, protected_v6)
        kept = kept_v4 + kept_v6
        mapping[code] = [(n.network_address.packed, n.prefixlen) for n in kept]
        stats[code] = {"before": len(networks), "after": len(kept), "adjusted": hits4 + hits6}
    return stats


def dedup_domains(
    raw_items: list[tuple[int, str]],
    exclude_domains: set[tuple[int, str]] | None = None,
    exclude_trie: SuffixTrie | None = None,
) -> tuple[list[tuple[int, str]], dict[str, int]]:
    """调用共享规则引擎：精确去重、域名规范化与后缀 Trie 覆盖消除。"""
    return deduplicate_domain_entries(
        raw_items,
        exclude_domains=exclude_domains,
        exclude_trie=exclude_trie,
        keyword_type=T_KEYWORD,
        regex_type=T_REGEX,
        suffix_type=T_DOMAIN,
        full_type=T_FULL,
    )


# ── IP/CIDR 去重与超网聚合 ──────────────────────────────────────────────


def is_public_net(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    if (
        net.is_private
        or net.is_loopback
        or net.is_link_local
        or net.is_multicast
        or net.is_unspecified
        or net.is_reserved
    ):
        return False
    return True


def subtract_networks(
    base_nets: list[ipaddress.IPv4Network] | list[ipaddress.IPv6Network],
    excl_nets: list[ipaddress.IPv4Network] | list[ipaddress.IPv6Network],
) -> tuple[list, int]:
    """O(N+M) 排序双指针区间差集，从已聚合的 base_nets 中精确扣减 excl_nets 重叠部分。"""
    if not base_nets or not excl_nets:
        return base_nets, 0
    cls = ipaddress.IPv4Address if base_nets[0].version == 4 else ipaddress.IPv6Address
    ex_intervals = [(int(e.network_address), int(e.broadcast_address)) for e in excl_nets]
    ex_intervals.sort()
    j = 0
    m = len(ex_intervals)
    out = []
    hits = 0
    for net in base_nets:
        a, b = int(net.network_address), int(net.broadcast_address)
        while j < m and ex_intervals[j][1] < a:
            j += 1
        k = j
        cur = a
        had_hit = False
        while k < m and ex_intervals[k][0] <= b:
            ea, eb = ex_intervals[k]
            had_hit = True
            if ea > cur:
                out.extend(ipaddress.summarize_address_range(cls(cur), cls(ea - 1)))
            if eb + 1 > cur:
                cur = eb + 1
            if cur > b:
                break
            k += 1
        if had_hit:
            hits += 1
            if cur <= b:
                out.extend(ipaddress.summarize_address_range(cls(cur), cls(b)))
        else:
            out.append(net)
    return list(ipaddress.collapse_addresses(out)) if out else [], hits


def collapse_cidrs(
    raw_cidrs: list[str],
    public_only: bool = True,
    exclude_v4: list[ipaddress.IPv4Network] | None = None,
    exclude_v6: list[ipaddress.IPv6Network] | None = None,
) -> tuple[list[tuple[bytes, int]], list[ipaddress.IPv4Network], list[ipaddress.IPv6Network], dict[str, int]]:
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    dropped = 0
    for s in raw_cidrs:
        try:
            n = ipaddress.ip_network(s.strip(), strict=False)
        except ValueError:
            dropped += 1
            continue
        if public_only and not is_public_net(n):
            dropped += 1
            continue
        if n.version == 4:
            v4.append(n)
        else:
            v6.append(n)

    raw_v4, raw_v6 = len(v4), len(v6)
    col_v4 = [net for net in collapse_networks(v4) if net.version == 4]
    col_v6 = [net for net in collapse_networks(v6) if net.version == 6]
    aggregated_v4, aggregated_v6 = len(col_v4), len(col_v6)

    # Remove only the CGNAT/FakeIP address portions, not an entire larger
    # source CIDR that happens to overlap one of these special-purpose ranges.
    special_hits = 0
    if public_only and col_v4:
        col_v4, special_hits = subtract_networks(col_v4, EXTRA_NON_PUBLIC_V4)

    ex_hits = special_hits
    if exclude_v4 and col_v4:
        col_v4, h4 = subtract_networks(col_v4, exclude_v4)
        ex_hits += h4
    if exclude_v6 and col_v6:
        col_v6, h6 = subtract_networks(col_v6, exclude_v6)
        ex_hits += h6

    packed = [(n.network_address.packed, n.prefixlen) for n in col_v4] + [
        (n.network_address.packed, n.prefixlen) for n in col_v6
    ]
    stats = {
        # raw_* are valid public input CIDR rows before aggregation.
        # aggregated_* are merged CIDR counts before protected-range subtraction.
        "raw_v4": raw_v4,
        "raw_v6": raw_v6,
        "aggregated_v4": aggregated_v4,
        "aggregated_v6": aggregated_v6,
        "col_v4": len(col_v4),
        "col_v6": len(col_v6),
        "dropped": dropped,
        "special_excluded": special_hits,
        "excluded": ex_hits - special_hits,
    }
    return packed, col_v4, col_v6, stats


# ── 主构建流程 ──────────────────────────────────────────────────────────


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


def load_custom_geosite(geosite_dir: Path) -> dict[str, list[tuple[int, str]]]:
    """Load one custom geosite category from each honk/geosite/<category>.txt file."""
    categories: dict[str, list[tuple[int, str]]] = {}
    if not geosite_dir.is_dir():
        return categories

    for path in sorted(geosite_dir.glob("*.txt")):
        code = path.stem.strip().lower()
        if not re.fullmatch(r"[a-z0-9_-]+", code):
            raise ValueError(f"Invalid custom geosite category filename: {path.name}")

        entries: list[tuple[int, str]] = []
        for line_no, raw in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            kind, separator, value = line.partition(":")
            if not separator or kind.strip().lower() != "suffix":
                raise ValueError(
                    f"{path}:{line_no}: expected suffix:domain.example"
                )
            domain = normalize_domain(value)
            if domain is None:
                raise ValueError(f"{path}:{line_no}: invalid domain suffix: {value!r}")
            entries.append((T_DOMAIN, domain))

        categories[code] = entries
    return categories


def load_custom_geoip(geoip_dir: Path) -> dict[str, list[tuple[bytes, int]]]:
    """Load custom IPv4/IPv6 CIDRs from honk/geoip/<category>.txt files."""
    categories: dict[str, list[tuple[bytes, int]]] = {}
    if not geoip_dir.is_dir():
        return categories

    for path in sorted(geoip_dir.glob("*.txt")):
        code = path.stem.strip().lower()
        if not re.fullmatch(r"[a-z0-9_-]+", code):
            raise ValueError(f"Invalid custom geoip category filename: {path.name}")

        networks = []
        for line_no, raw in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            try:
                networks.append(ipaddress.ip_network(line, strict=False))
            except ValueError as exc:
                raise ValueError(
                    f"{path}:{line_no}: invalid IP network: {line!r}"
                ) from exc

        categories[code] = [
            (network.network_address.packed, network.prefixlen)
            for network in collapse_networks(networks)
        ]
    return categories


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


def get_config_value(config: dict, key: str, default=None):
    """Read the explicit include/rename layout and remain compatible with older layouts."""
    for path in CONFIG_KEY_PATHS.get(key, ()):
        current = config
        for part in path:
            if not isinstance(current, dict) or part not in current:
                break
            current = current[part]
        else:
            if key.endswith("_rename") and not isinstance(current, dict):
                continue
            if key.endswith("_categories") and isinstance(current, dict):
                return list(current)
            return current
    return config.get(key, default)


def load_geosite_category_priority(
    config_source: Path | dict | None = None,
) -> tuple[str, ...]:
    """Load ordered GeoSite categories from config.json, highest priority first."""
    if isinstance(config_source, dict):
        config = config_source
    else:
        config_path = config_source or (HERE.parent / "config.json")
        if not config_path.is_file():
            return GEOSITE_CATEGORY_PRIORITY
        config = json.loads(config_path.read_text(encoding="utf-8"))
    values = get_config_value(config, "geosite_category_priority", list(GEOSITE_CATEGORY_PRIORITY))
    if not isinstance(values, list) or any(
        not isinstance(value, str) or not value.strip() for value in values
    ):
        raise ValueError(
            "honk config geosite_category_priority must be an array of non-empty category names"
        )
    normalized = tuple(output_category_code(value.strip()) for value in values)
    if len(normalized) != len(set(normalized)):
        raise ValueError("honk config geosite_category_priority contains duplicate categories")
    return normalized


def load_geosite_category_aliases(
    config_source: Path | dict | None = None,
) -> dict[str, str]:
    """Load native source-to-target names for priority grouping."""
    if isinstance(config_source, dict):
        config = config_source
    else:
        config_path = config_source or (HERE.parent / "config.json")
        if not config_path.is_file():
            return {}
        config = json.loads(config_path.read_text(encoding="utf-8"))

    values = get_config_value(config, "native_geosite_rename", {})
    if not isinstance(values, dict):
        raise ValueError("honk config native.geosite.rename must be an object")
    aliases: dict[str, str] = {}
    for source, target in values.items():
        if not isinstance(source, str) or not source.strip():
            raise ValueError("honk config native.geosite.rename has an empty source name")
        if target is None:
            target = source
        if not isinstance(target, str) or not target.strip():
            raise ValueError("honk config native.geosite.rename has an empty target name")
        source_code = output_category_code(source.strip())
        target_code = output_category_code(target.strip())
        if source_code in aliases and aliases[source_code] != target_code:
            raise ValueError(
                f"Conflicting normalized native.geosite.rename source: {source_code}"
            )
        aliases[source_code] = target_code
    return aliases


def load_excluded_geosite_categories(config_source: Path | dict | None = None) -> set[str]:
    """Load optional GeoSite-only exclusions without affecting GeoIP categories."""
    if isinstance(config_source, dict):
        config = config_source
    else:
        config_path = config_source or (HERE.parent / "config.json")
        if not config_path.is_file():
            return set()
        config = json.loads(config_path.read_text(encoding="utf-8"))
    values = get_config_value(config, "exclude_geosite_categories", [])
    if not isinstance(values, list) or any(
        not isinstance(value, str) or not value.strip() for value in values
    ):
        raise ValueError(
            "honk config exclude_geosite_categories must be an array of non-empty category names"
        )
    return {output_category_code(value.strip()) for value in values}

def load_excluded_categories(
    config_source: Path | dict | None = None,
) -> set[str]:
    """Load global categories excluded from both GeoSite and GeoIP."""
    if isinstance(config_source, dict):
        config = config_source
    else:
        config_path = config_source or (HERE.parent / "config.json")
        if not config_path.is_file():
            return set()
        config = json.loads(config_path.read_text(encoding="utf-8"))

    values = get_config_value(config, "exclude_categories", [])
    if not isinstance(values, list) or any(
        not isinstance(value, str) or not value.strip() for value in values
    ):
        raise ValueError(
            "honk config exclude.all must be an array of non-empty category names"
        )
    return {output_category_code(value.strip()) for value in values}


def load_effective_excluded_geosite_categories(
    config_source: Path | dict | None = None,
) -> set[str]:
    """Return categories excluded from GeoSite by global or GeoSite-only rules."""
    return load_excluded_categories(config_source) | load_excluded_geosite_categories(
        config_source
    )


def remove_excluded_geosite_categories(
    mapping: dict[str, list[tuple]],
    excluded_categories: set[str],
    category_aliases: dict[str, str] | None = None,
) -> tuple[list[str], int]:
    """Remove GeoSite categories by their configured logical output name."""
    aliases = category_aliases or {}
    removed = sorted(
        code for code in mapping
        if aliases.get(code, code) in excluded_categories
    )
    count = sum(len(mapping.pop(code)) for code in removed)
    return removed, count


def remove_excluded_geoip_categories(
    mapping: dict[str, list[tuple]],
    excluded_categories: set[str],
) -> tuple[list[str], int]:
    """Remove globally excluded GeoIP categories while preserving required CN."""
    if "cn" in excluded_categories:
        raise ValueError("exclude.all must not remove the required geoip:cn category")
    removed = sorted(set(mapping) & excluded_categories)
    count = sum(len(mapping.pop(code)) for code in removed)
    return removed, count


def validate_cn_geosite_count(
    mapping: dict[str, list[tuple]],
) -> int:
    """Reject GeoSite output when mainland-China entries fall below the safety floor."""
    count = len(mapping.get("cn") or [])
    if count < MIN_CN_GEOSITE_ENTRIES:
        raise ValueError(
            f"geosite:cn unexpectedly small: {count:,} entries "
            f"(minimum: {MIN_CN_GEOSITE_ENTRIES:,})"
        )
    return count


def validate_video_geosite_count(
    mapping: dict[str, list[tuple]],
    category_aliases: dict[str, str] | None = None,
) -> int:
    """Validate the logical video category, including native rename sources."""
    aliases = {
        output_category_code(source): output_category_code(target)
        for source, target in (category_aliases or {}).items()
    }
    count = sum(
        len(entries)
        for code, entries in mapping.items()
        if aliases.get(output_category_code(code), output_category_code(code)) == "video"
    )
    if count < MIN_VIDEO_GEOSITE_ENTRIES:
        raise ValueError(
            f"geosite:video category group unexpectedly small: {count:,} entries "
            f"(minimum: {MIN_VIDEO_GEOSITE_ENTRIES:,})"
        )
    return count


def validate_cn_geoip_count(
    mapping: dict[str, list[tuple]],
) -> int:
    """Reject silently truncated final mainland-China GeoIP CIDR data."""
    count = len(mapping.get("cn") or [])
    if count < MIN_CN_GEOIP_ENTRIES:
        raise ValueError(
            f"geoip:cn unexpectedly small: {count:,} CIDRs "
            f"(minimum: {MIN_CN_GEOIP_ENTRIES:,})"
        )
    return count


def read_ipinfo_lite_cn(path: Path | None) -> list[str]:
    """Read IPinfo Lite CN networks and fail closed on malformed or empty exports."""
    if path is None:
        return []
    if not path.is_file() or path.stat().st_size == 0:
        raise ValueError(f"IPinfo Lite file is missing or empty: {path}")

    opener = gzip.open if path.suffix.lower() == ".gz" else open
    cidrs: set[str] = set()
    row_count = 0
    malformed_rows = 0
    invalid_cn_networks = 0
    with opener(path, "rt", encoding="utf-8-sig", errors="replace", newline="") as handle:
        reader = csv.reader(handle)
        header = next(reader, None)
        if not header:
            raise ValueError("IPinfo Lite CSV is empty")
        normalized_header = [item.strip().lower() for item in header]
        try:
            network_index = normalized_header.index("network")
            country_index = normalized_header.index("country_code")
        except ValueError as exc:
            raise ValueError(
                "IPinfo Lite CSV must contain network and country_code columns"
            ) from exc

        required_index = max(network_index, country_index)
        for row in reader:
            row_count += 1
            if len(row) <= required_index:
                malformed_rows += 1
                continue
            if row[country_index].strip().upper() != "CN":
                continue
            raw_network = row[network_index].strip()
            try:
                network = ipaddress.ip_network(raw_network, strict=False)
            except ValueError:
                invalid_cn_networks += 1
                continue
            cidrs.add(str(network))

    malformed_limit = max(100, row_count // 1000)
    invalid_limit = max(100, len(cidrs) // 1000)
    if malformed_rows > malformed_limit:
        raise ValueError(
            f"IPinfo Lite CSV has too many malformed rows: {malformed_rows:,}/{row_count:,}"
        )
    if invalid_cn_networks > invalid_limit:
        raise ValueError(
            f"IPinfo Lite CN rows contain too many invalid networks: {invalid_cn_networks:,}"
        )
    if len(cidrs) < MIN_IPINFO_LITE_CN_CIDRS:
        raise ValueError(
            f"IPinfo Lite CN extraction unexpectedly small: {len(cidrs):,} CIDRs "
            f"(minimum: {MIN_IPINFO_LITE_CN_CIDRS:,})"
        )
    return sorted(cidrs)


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
