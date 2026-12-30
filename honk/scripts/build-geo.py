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
import hashlib
import heapq
import ipaddress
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


def read_geosite(path: Path) -> dict[str, list[tuple[int, str, list[bytes]]]]:
    data = path.read_bytes()
    out: dict[str, list[tuple[int, str, list[bytes]]]] = {}
    for f, w, v in pb.iter_fields(data):
        if f != 1 or w != 2:
            continue
        code = None
        entries = []
        for f2, w2, v2 in pb.iter_fields(v):
            if f2 == 1:
                code = pb.decode_utf8(v2)
            elif f2 == 2:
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
        if code:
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


def read_geoip(path: Path) -> dict[str, list[tuple[bytes, int]]]:
    data = path.read_bytes()
    out: dict[str, list[tuple[bytes, int]]] = {}
    for f, w, v in pb.iter_fields(data):
        if f != 1 or w != 2:
            continue
        code = None
        cidrs = []
        for f2, w2, v2 in pb.iter_fields(v):
            if f2 == 1:
                code = pb.decode_utf8(v2)
            elif f2 == 2:
                ip = pref = None
                for f3, w3, v3 in pb.iter_fields(v2):
                    if f3 == 1:
                        ip = v3
                    elif f3 == 2:
                        pref = v3
                if ip is not None and pref is not None:
                    cidrs.append((ip, pref))
        if code:
            out.setdefault(code, []).extend(cidrs)
    return out


def write_geoip(path: Path, mapping: dict[str, list[tuple[bytes, int]]]) -> None:
    parts = []
    for code, cidrs in mapping.items():
        cidr_parts = []
        for ip, pref in cidrs:
            cidr_parts.append(pb.field_bytes(2, pb.field_bytes(1, ip) + pb.field_varint(2, pref)))
        entry = pb.field_bytes(1, code) + b"".join(cidr_parts)
        parts.append(pb.field_bytes(1, entry))
    path.write_bytes(b"".join(parts))


def append_category_inventory(build_file: Path, geosite_path: Path, geoip_path: Path) -> None:
    """Append the exact category names present in the final generated dat files."""
    geosite_categories = sorted(read_geosite(geosite_path))
    geoip_categories = sorted(read_geoip(geoip_path))
    lines = [
        "",
        "[Final Category Inventory]",
        f"geosite.dat ({len(geosite_categories)}):",
        *(f"  - {code}" for code in geosite_categories),
        "",
        f"geoip.dat ({len(geoip_categories)}):",
        *(f"  - {code}" for code in geoip_categories),
    ]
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


class SuffixTrie:
    __slots__ = ("root",)

    def __init__(self) -> None:
        self.root: dict = {}

    def insert(self, domain: str) -> None:
        node = self.root
        for label in reversed(domain.split(".")):
            nxt = node.get(label)
            if nxt is None:
                nxt = {}
                node[label] = nxt
            node = nxt
        node[""] = True

    def covered_by(self, domain: str, strict_parent: bool = False) -> bool:
        """判断 domain 是否被已有后缀覆盖。strict_parent=True 时仅检查严格父域。"""
        labels = domain.split(".")
        node = self.root
        n = len(labels)
        for idx, label in enumerate(reversed(labels)):
            node = node.get(label)
            if node is None:
                return False
            if "" in node:
                if not strict_parent or idx < n - 1:
                    return True
        return False


def build_trie_from_entries(entries: list[tuple[int, str]]) -> SuffixTrie:
    trie = SuffixTrie()
    for t, v in entries:
        if t == T_DOMAIN:
            trie.insert(v)
    return trie


def build_core_overseas_protection(
    category_entries: dict[str, list[tuple[int, str]]],
    extra_domains: list[tuple[int, str]] | None = None,
) -> list[tuple[int, str]]:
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


def protect_core_overseas_geosite(mapping: dict[str, list[tuple]], protected_entries: list[tuple[int, str]]) -> int:
    """Re-apply exact and suffix exclusions after all Geosite sources are merged."""
    protected_set = set(protected_entries)
    protected_trie = build_trie_from_entries(protected_entries)
    protected_ancestors = set()
    for protected_kind, protected_value in protected_entries:
        if protected_kind in (T_DOMAIN, T_FULL):
            labels = protected_value.split(".")
            for index in range(len(labels)):
                protected_ancestors.add(".".join(labels[index:]))

    kept = []
    removed = 0
    for entry in mapping.get("cn", []):
        kind, value, *rest = entry
        overlaps = (kind, value) in protected_set
        if kind in (T_DOMAIN, T_FULL):
            overlaps = overlaps or protected_trie.covered_by(value)
            if kind == T_DOMAIN and value in protected_ancestors:
                overlaps = True
        if overlaps:
            removed += 1
        else:
            kept.append(entry)
    mapping["cn"] = kept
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
        "raw_v4": raw_v4,
        "raw_v6": raw_v6,
        "col_v4": len(col_v4),
        "col_v6": len(col_v6),
        "dropped": dropped,
        "special_excluded": special_hits,
        "excluded": ex_hits - special_hits,
    }
    return packed, col_v4, col_v6, stats


# ── 主构建流程 ──────────────────────────────────────────────────────────


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def fingerprint_source(label: str, path: Path | None) -> str:
    """Record the size and SHA-256 digest of a downloaded input file."""
    if path is None or not path.is_file():
        return f"{label}: skipped or missing"
    return f"{label}: size={path.stat().st_size:,} sha256={sha256_file(path)}"


def build_source_contribution_report(
    domain_sources: dict[str, list[tuple[int, str]]],
    cidr_sources: dict[str, list[str]],
) -> list[str]:
    """Report exact cross-source reuse without removing source-specific rules."""
    lines = ["[Source Contribution Report]", "Domain sources (after in-source normalization):"]
    domain_sets: dict[str, set[tuple[int, str]]] = {}
    for name, entries in domain_sources.items():
        normalized, _ = deduplicate_domain_entries(
            entries, keyword_type=T_KEYWORD, regex_type=T_REGEX,
            suffix_type=T_DOMAIN, full_type=T_FULL,
        )
        domain_sets[name] = set(normalized)
    domain_owners: dict[tuple[int, str], int] = {}
    for values in domain_sets.values():
        for value in values:
            domain_owners[value] = domain_owners.get(value, 0) + 1
    for name in sorted(domain_sources):
        values = domain_sets[name]
        shared = sum(1 for value in values if domain_owners.get(value, 0) > 1)
        lines.append(
            f"  {name}: raw={len(domain_sources[name]):,}, normalized_unique={len(values):,}, "
            f"shared_with_other_sources={shared:,}, unique_to_source={len(values) - shared:,}"
        )

    lines.append("CN GeoIP sources (exact normalized CIDRs; containment overlaps are separate):")
    cidr_sets: dict[str, set[str]] = {}
    for name, entries in cidr_sources.items():
        values = set()
        for raw in entries:
            try:
                values.add(str(ipaddress.ip_network(str(raw).strip(), strict=False)))
            except ValueError:
                continue
        cidr_sets[name] = values
    cidr_owners: dict[str, int] = {}
    for values in cidr_sets.values():
        for value in values:
            cidr_owners[value] = cidr_owners.get(value, 0) + 1
    for name in sorted(cidr_sources):
        values = cidr_sets[name]
        shared = sum(1 for value in values if cidr_owners.get(value, 0) > 1)
        lines.append(
            f"  {name}: raw={len(cidr_sources[name]):,}, valid_unique={len(values):,}, "
            f"shared_with_other_sources={shared:,}, unique_to_source={len(values) - shared:,}"
        )
    lines.append("  Note: contribution statistics are diagnostic only; no source is discarded.")
    return lines


def build_cross_category_overlap_report(
    geosite: dict[str, list[tuple]],
    geoip: dict[str, list[tuple[bytes, int]]],
    *,
    domains_normalized: bool = False,
    report_timing: bool = False,
) -> list[str]:
    """Report cross-category domain/CIDR overlaps without altering categories.

    The build pipeline passes already-normalized GeoSite values. Keeping that
    fast path avoids repeating DNS/IDNA validation across hundreds of thousands
    of entries. Standalone callers retain normalization by default.
    """
    domain_index_started = time.perf_counter()
    domain_categories: dict[str, set[str]] = {}
    suffix_categories: dict[str, set[str]] = {}
    for code, entries in geosite.items():
        for entry in entries:
            kind, raw_value = entry[:2]
            if kind not in (T_DOMAIN, T_FULL) or not isinstance(raw_value, str):
                continue
            value = raw_value if domains_normalized else normalize_domain(raw_value)
            if value is None:
                continue
            domain_categories.setdefault(value, set()).add(code)
            if kind == T_DOMAIN:
                suffix_categories.setdefault(value, set()).add(code)
    domain_index_seconds = time.perf_counter() - domain_index_started

    domain_overlap_started = time.perf_counter()

    # Each domain value contributes at most once to a category pair. Keep only
    # the count and three lexicographically smallest samples instead of storing
    # every overlapping value in large per-pair sets.
    def add_bounded_sample(report: dict[tuple[str, str], list], pair: tuple[str, str], sample) -> None:
        record = report.get(pair)
        if record is None:
            report[pair] = [1, [sample]]
            return
        record[0] += 1
        samples = record[1]
        if len(samples) < 3:
            samples.append(sample)
            samples.sort()
        elif sample < samples[-1]:
            samples[-1] = sample
            samples.sort()

    exact_pairs: dict[tuple[str, str], list] = {}
    suffix_pairs: dict[tuple[str, str], list] = {}
    for value, categories in domain_categories.items():
        ordered = sorted(categories)
        for index, left in enumerate(ordered):
            for right in ordered[index + 1:]:
                add_bounded_sample(exact_pairs, (left, right), value)

        labels = value.split(".")
        for index in range(1, len(labels)):
            parent = ".".join(labels[index:])
            parent_categories = suffix_categories.get(parent)
            if not parent_categories:
                continue

            # A pair can be discovered in both directions only when both
            # categories contain both the parent suffix and child domain.
            # Emit that reciprocal pair once while preserving every real
            # parent/child/category overlap.
            shared_categories = parent_categories & categories
            for parent_category in parent_categories:
                for child_category in categories:
                    if child_category == parent_category:
                        continue
                    if (
                        parent_category in shared_categories
                        and child_category in shared_categories
                        and parent_category > child_category
                    ):
                        continue
                    pair = (
                        (parent_category, child_category)
                        if parent_category < child_category
                        else (child_category, parent_category)
                    )
                    add_bounded_sample(suffix_pairs, pair, (parent, value))
    domain_overlap_seconds = time.perf_counter() - domain_overlap_started

    geoip_index_started = time.perf_counter()
    ip_networks: dict[str, list] = {}
    for code, entries in geoip.items():
        networks = []
        for raw, prefix in entries:
            try:
                networks.append(ipaddress.ip_network(
                    (ipaddress.ip_address(raw), prefix), strict=False
                ))
            except ValueError:
                continue
        ip_networks[code] = list(collapse_networks(networks))
    geoip_index_seconds = time.perf_counter() - geoip_index_started

    # Sweep all CIDR intervals once per address family. Once a category pair
    # has its first overlap sample, remove it from both categories' pending
    # sets. This avoids rechecking already-resolved pairs for every remaining
    # CIDR record (a costly Python-level scan on large geodata sets).
    cidr_pairs: dict[tuple[str, str], tuple[str, str]] = {}
    cidr_sweep_started = time.perf_counter()
    for version in (4, 6):
        records = [
            (
                int(network.network_address),
                int(network.broadcast_address),
                code,
                str(network),
            )
            for code, networks in ip_networks.items()
            for network in networks
            if network.version == version
        ]
        records.sort(key=lambda item: (item[0], item[1], item[2]))

        codes = {record[2] for record in records}
        unresolved_pairs = {
            code: codes - {code}
            for code in codes
        }
        active_heap: list[tuple[int, int, str]] = []
        active_by_category: dict[str, dict[int, tuple[int, str]]] = {}
        sequence = 0
        for start, end, code, network_text in records:
            while active_heap and active_heap[0][0] < start:
                _, old_id, old_code = heapq.heappop(active_heap)
                old_items = active_by_category.get(old_code)
                if old_items is not None:
                    old_items.pop(old_id, None)
                    if not old_items:
                        del active_by_category[old_code]

            remaining = unresolved_pairs[code]
            if remaining and active_by_category:
                # dict_keys/set intersection runs in C and visits only active
                # categories whose pair with this category is still unknown.
                for other_code in active_by_category.keys() & remaining:
                    active_items = active_by_category[other_code]
                    pair = (
                        (other_code, code)
                        if other_code < code
                        else (code, other_code)
                    )
                    _, sample_network = next(iter(active_items.values()))
                    cidr_pairs[pair] = (
                        (sample_network, network_text)
                        if other_code == pair[0]
                        else (network_text, sample_network)
                    )
                    remaining.discard(other_code)
                    unresolved_pairs[other_code].discard(code)

            sequence += 1
            active_by_category.setdefault(code, {})[sequence] = (end, network_text)
            heapq.heappush(active_heap, (end, sequence, code))
    cidr_sweep_seconds = time.perf_counter() - cidr_sweep_started

    if report_timing:
        print(
            f"  Cross-category phases: domain index={domain_index_seconds:.2f}s, "
            f"domain pairs={domain_overlap_seconds:.2f}s, "
            f"GeoIP index={geoip_index_seconds:.2f}s, "
            f"GeoIP sweep={cidr_sweep_seconds:.2f}s",
            flush=True,
        )

    lines = ["[Cross-Category Overlap Report]"]
    lines.append(
        f"  exact domain values shared across categories: "
        f"{sum(record[0] for record in exact_pairs.values()):,} "
        f"across {len(exact_pairs):,} category pairs"
    )
    lines.append(
        f"  parent-suffix coverage across categories: "
        f"{sum(record[0] for record in suffix_pairs.values()):,} "
        f"across {len(suffix_pairs):,} category pairs"
    )
    lines.append(f"  overlapping GeoIP category pairs: {len(cidr_pairs):,}")
    for pair in sorted(exact_pairs)[:20]:
        count, samples = exact_pairs[pair]
        lines.append(
            f"  domain exact {pair[0]} <-> {pair[1]}: {count:,} values; "
            f"sample={', '.join(samples)}"
        )
    for pair in sorted(suffix_pairs)[:20]:
        count, samples = suffix_pairs[pair]
        lines.append(
            f"  domain suffix {pair[0]} <-> {pair[1]}: {count:,} overlaps; "
            f"sample={', '.join(f'{parent} covers {child}' for parent, child in samples)}"
        )
    for pair in sorted(cidr_pairs)[:20]:
        left_net, right_net = cidr_pairs[pair]
        lines.append(f"  GeoIP {pair[0]} <-> {pair[1]}: {left_net} overlaps {right_net}")
    lines.append("  Note: cross-category overlaps are diagnostic only; no category entries are removed.")
    return lines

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
    ap.add_argument("--defer-cross-category-overlap-report", action="store_true", help="在最终 Hybrid 合并后生成跨分类报告，跳过中间 Native 报告")
    args = ap.parse_args()

    print("[1/5] 读取 MetaCubeX 基础库...")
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

    print("[2/5] 解析 Surfing 规则与 AWAvenue 广告库...")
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

    print("[3/5] 融合并深度去重各语义域名桶...")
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
    build_domain_bucket("merged-chinamedia", ["category-media-cn"], ["ChinaMedia"])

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

    # 3.6 大陆全量域名（MetaCubeX cn + geolocation-cn + bm7 ChinaMax + Direct + CloudCN + ChinaMedia）
    # 核心海外服务保护名单集中维护；Apple / Microsoft / Steam 使用已扣除 cn_mirror 的分类结果。
    strict_overseas_category_entries = {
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
    strict_overseas_extra_domains = list(CORE_OVERSEAS_PROTECT_EXTRA_DOMAINS)
    strict_overseas_protect = build_core_overseas_protection(
        strict_overseas_category_entries,
        strict_overseas_extra_domains,
    )
    strict_ov_set = set(strict_overseas_protect)
    strict_ov_trie = build_trie_from_entries(strict_overseas_protect)

    merged_cn = build_domain_bucket(
        "merged-cn",
        ["cn", "geolocation-cn", "category-media-cn"],
        ["ChinaMax", "Direct", "Cloud/CloudCN", "ChinaMedia"],
        excl_domains=strict_ov_set,
        excl_trie=strict_ov_trie,
        exclusion_label="core-protect-cut",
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
    print("[4/5] 融合并超网聚合去重 GeoIP（含 7 源大陆 IPv4+IPv6）...")
    merged_ips: dict[str, list[tuple[bytes, int]]] = {}
    ip_report: list[str] = []

    def build_ip_bucket(
        code: str,
        raw_cidrs: list[str],
        public_only: bool = True,
        excl_v4: list[ipaddress.IPv4Network] | None = None,
        excl_v6: list[ipaddress.IPv6Network] | None = None,
    ) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
        packed, c4, c6, st = collapse_cidrs(raw_cidrs, public_only, excl_v4, excl_v6)
        merged_ips[code] = packed
        display_code = output_category_code(code, geoip=True)
        line = (
            f"  {display_code:22s}: v4 {st['raw_v4']:5d}->{st['col_v4']:5d}, "
            f"v6 {st['raw_v6']:5d}->{st['col_v6']:5d} "
            f"(drop={st['dropped']}, special-cut={st['special_excluded']}, conflict-cut={st['excluded']})"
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

    def read_ipinfo_lite_cn(p: Path | None) -> list[str]:
        if p is None or not p.exists() or p.stat().st_size == 0:
            return []
        opener = gzip.open if p.suffix == ".gz" else open
        cidrs: list[str] = []
        with opener(p, "rt", encoding="utf-8", errors="replace") as f:
            reader = csv.reader(f)
            header = next(reader, None)
            if not header:
                return []
            try:
                net_i = header.index("network")
                cc_i = header.index("country_code")
            except ValueError:
                return []
            for row in reader:
                if len(row) > cc_i and row[cc_i] == "CN":
                    net_s = row[net_i].strip()
                    if net_s:
                        cidrs.append(net_s)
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
    print("[5/5] 写出合并去重后的 geosite.dat 与 geoip.dat...")
    out_sites = merge_geosite_categories(
        list(mcx_sites.items()) + list(merged_sites.items())
    )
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
    # Build the final protection set from the same normalized categories that
    # will be written to geosite.dat. MetaCubeX base categories are merged here
    # too, so protecting only the pre-merge custom buckets leaves overlaps behind.
    final_core_category_entries = {
        code: [
            (kind, value)
            for kind, value, *_ in out_sites.get(code, [])
        ]
        for code in CORE_OVERSEAS_PROTECT_CATEGORIES
    }
    final_core_overseas_protect = build_core_overseas_protection(
        final_core_category_entries,
        strict_overseas_extra_domains,
    )
    final_cn_protected_removed = protect_core_overseas_geosite(
        out_sites, final_core_overseas_protect
    )
    if final_cn_protected_removed:
        final_geosite_totals["final"] -= final_cn_protected_removed
        final_geosite_report.append(
            f"geosite/cn: final core overseas protection removed {final_cn_protected_removed} entries"
        )

    print(
        "  GeoSite final totals: "
        f"raw={final_geosite_totals['raw']:,}, exact={final_geosite_totals['exact']:,}, "
        f"invalid={final_geosite_totals['invalid']:,}, "
        f"duplicate={final_geosite_totals['duplicate']:,}, "
        f"subsumed={final_geosite_totals['subsumed']:,}, "
        f"final={final_geosite_totals['final']:,}"
    )

    out_ips = {}
    for code, entries in list(mcx_ips.items()) + list(merged_ips.items()) + list(custom_geoips.items()):
        target = output_category_code(code, geoip=True)
        combined = out_ips.get(target, []) + entries
        networks = collapse_networks(
            ipaddress.ip_network((ipaddress.ip_address(ip), prefix), strict=False)
            for ip, prefix in combined
        )
        out_ips[target] = [
            (network.network_address.packed, network.prefixlen)
            for network in networks
        ]

    final_geoip_protection_stats = protect_core_overseas_geoip(out_ips)

    args.out_geosite.parent.mkdir(parents=True, exist_ok=True)
    args.out_geoip.parent.mkdir(parents=True, exist_ok=True)
    write_geosite(args.out_geosite, out_sites)
    write_geoip(args.out_geoip, out_ips)

    gs_sz, gi_sz = args.out_geosite.stat().st_size, args.out_geoip.stat().st_size
    gs_sha, gi_sha = sha256_file(args.out_geosite), sha256_file(args.out_geoip)

    bm7_domain_raw = sum(len(domains) for domains, _ in bm7_cache.values())
    bm7_cidr_raw = sum(len(cidrs) for _, cidrs in bm7_cache.values())
    source_fingerprint_report = [
        f"Blackmatrix7 commit: {os.environ.get('BM7_COMMIT_SHA', 'unknown')}",
        fingerprint_source("MetaCubeX geosite.dat", args.mcx_geosite),
        fingerprint_source("MetaCubeX geoip.dat", args.mcx_geoip),
        fingerprint_source("Surfing custom rules", args.surfing_dir / "box_bll/clash/etc/自定义规则.list"),
        fingerprint_source("Surfing WebRTC", args.surfing_dir / "box_bll/clash/rules/WebRTC.list"),
        fingerprint_source("AWAvenue Ads", args.awavenue_yaml),
        fingerprint_source("Hackl0us CN IPv4", args.hackl0us_cn),
        fingerprint_source("ispip CN IPv6", args.clang_cn_v6),
        fingerprint_source("X-Shelby CN IPv4", args.shelby_cn_v4),
        fingerprint_source("X-Shelby CN IPv6", args.shelby_cn_v6),
        fingerprint_source("IPinfo Lite", args.ipinfo_lite_csv),
    ]
    source_report = [
        (
            "MetaCubeX: "
            f"geosite={sum(len(items) for items in mcx_sites.values()):,}, "
            f"geoip={sum(len(items) for items in mcx_ips.values()):,} raw entries"
        ),
        f"Blackmatrix7 (loaded categories): domain={bm7_domain_raw:,}, cidr={bm7_cidr_raw:,} raw entries",
        (
            "GitMetaio/Surfing: "
            f"domain={len(surfing_custom_doms) + len(surfing_webrtc_doms):,}, "
            f"cidr={len(surfing_custom_ips) + len(surfing_webrtc_ips):,} raw entries"
        ),
        f"TG-Twilight/AWAvenue: domain={len(aw_doms):,}, cidr={len(aw_ips):,} raw entries",
        f"Hackl0us/GeoIP2-CN: cidr={len(hackl0us_cn_cidrs):,} raw entries",
        f"ispip.clang.cn: cidr={len(clang_cn_v6_cidrs):,} raw entries",
        (
            "X-Shelby/geoip: "
            f"v4={len(shelby_cn_v4_cidrs):,}, v6={len(shelby_cn_v6_cidrs):,} raw entries"
        ),
        (
            "IPinfo Lite: "
            f"{'loaded' if args.ipinfo_lite_csv is not None else 'skipped'}, "
            f"CN cidr={len(ipinfo_cn_cidrs):,} raw entries"
        ),
    ]
    print(f"  geosite.dat: {len(out_sites)} codes, {gs_sz:,} bytes, sha256={gs_sha[:16]}...")
    print(f"  geoip.dat  : {len(out_ips)} codes, {gi_sz:,} bytes, sha256={gi_sha[:16]}...")

    if args.build_txt:
        report_started = time.perf_counter()
        source_contribution_report = build_source_contribution_report(
            domain_source_entries, cn_ip_source_entries
        )
        source_report_seconds = time.perf_counter() - report_started
        print(
            f"  Source contribution report: {source_report_seconds:.2f}s",
            flush=True,
        )

        if args.defer_cross_category_overlap_report:
            cross_category_report = [
                "[Cross-Category Overlap Report]",
                "  deferred: final hybrid report is generated after native categories are merged.",
            ]
            print(
                "  Cross-category overlap report: deferred to final hybrid output.",
                flush=True,
            )
        else:
            report_started = time.perf_counter()
            cross_category_report = build_cross_category_overlap_report(
                out_sites, out_ips, domains_normalized=True, report_timing=True
            )
            overlap_report_seconds = time.perf_counter() - report_started
            print(
                f"  Cross-category overlap report: {overlap_report_seconds:.2f}s",
                flush=True,
            )
        summary = [
            f"built: {datetime.datetime.now().isoformat(timespec='seconds')}",
            "sources:",
            "  - MetaCubeX/meta-rules-dat (base geosite/geoip + Surfing .mrs upstream)",
            "  - blackmatrix7/ios_rule_script (rule/Clash full *_Classical.yaml)",
            "  - GitMetaio/Surfing (AWAvenue-Ads-Rule + 自定义规则.list + WebRTC.list)",
            "  - Hackl0us/GeoIP2-CN (CN-ip-cidr.txt)",
            "  - ispip.clang.cn/all_cn_ipv6.txt",
            "  - X-Shelby/geoip (cn_v4.txt + cn_v6.txt)",
            f"  - IPinfo Lite (country_code==CN, {len(ipinfo_cn_cidrs):,} raw CIDRs)" if ipinfo_cn_cidrs else "  - IPinfo Lite (skipped)",
            f"geosite.dat: {gs_sz} bytes ({len(out_sites)} codes) sha256={gs_sha}",
            f"geoip.dat: {gi_sz} bytes ({len(out_ips)} codes) sha256={gi_sha}",
            "",
            "[Source Input Report]",
            *source_report,
            "",
            "[Source Fingerprint Report]",
            *source_fingerprint_report,
            "",
            "[Core Overseas Protection]",
            "categories: " + ", ".join(CORE_OVERSEAS_PROTECT_CATEGORIES),
            f"custom suffixes: {len(strict_overseas_extra_domains)}",
            (
                "merged-cn rules excluded before final merge: "
                f"{domain_bucket_stats['merged-cn']['excluded']:,}"
            ),
            f"final CN geosite entries removed after merge: {final_cn_protected_removed:,}",
            (
                "final CN geoip networks adjusted after merge: "
                + ", ".join(f"{code}={data['adjusted']:,}" for code, data in final_geoip_protection_stats.items())
            ),
            "",
            "[Domain Dedup Report]",
            *domain_report,
            "",
            "[Final Geosite Dedup Report]",
            (
                "totals: "
                f"raw={final_geosite_totals['raw']:,}, exact={final_geosite_totals['exact']:,}, "
                f"invalid={final_geosite_totals['invalid']:,}, "
                f"duplicate={final_geosite_totals['duplicate']:,}, "
                f"subsumed={final_geosite_totals['subsumed']:,}, "
                f"final={final_geosite_totals['final']:,}"
            ),
            *final_geosite_report,
            "",
            "[GeoIP Collapse Report]",
            *ip_report,
            "",
            *source_contribution_report,
            "",
            *cross_category_report,
        ]
        args.build_txt.write_text("\n".join(summary) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
