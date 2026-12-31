"""Rule source parsers and repository-local source loaders."""

import csv
import gzip
import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path

from geodata.codec import parse_attr_keys
from geodata.constants import (
    MIN_IPINFO_LITE_CN_CIDRS,
    T_DOMAIN,
    T_FULL,
    T_KEYWORD,
    T_REGEX,
)
from geodata.domains import clean_regex
from shared.rule_engine import collapse_networks, normalize_domain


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


def load_bm7_category_cached(
    cache: dict[str, tuple[list[tuple[int, str]], list[str]]],
    clash_dir: Path,
    rel_path: str,
    source_domain_entries: list[tuple[int, str]],
) -> tuple[list[tuple[int, str]], list[str]]:
    """Load each BM7 category once and count its raw domain entries once."""
    if rel_path not in cache:
        cache[rel_path] = load_bm7_category(clash_dir, rel_path)
        source_domain_entries.extend(cache[rel_path][0])
    return cache[rel_path]


def read_cidr_file(path: Path) -> list[str]:
    """Read CIDRs from a rule file using the shared automatic parser."""
    _, cidrs = parse_rule_text(
        path.read_text(encoding="utf-8", errors="replace"),
        "auto",
    )
    return cidrs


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


def collect_bucket(
    mcx_sites: dict[str, list[tuple[int, str, list[bytes]]]],
    mcx_codes: list[str],
    bm7_categories: list[str],
    bm7_cache: dict[str, tuple[list[tuple[int, str]], list[str]]],
    bm7_clash_dir: Path,
    bm7_source_domain_entries: list[tuple[int, str]],
    extra_domains: list[tuple[int, str]] | None = None,
    extra_cidrs: list[str] | None = None,
    extra_source_domain_entries: list[tuple[int, str]] | None = None,
) -> tuple[list[tuple[int, str]], list[str]]:
    """Collect one bucket's MetaCubeX, BM7 and optional repository inputs."""
    domains: list[tuple[int, str]] = []
    cidrs: list[str] = []
    for code in mcx_codes:
        domains.extend(load_mcx_site(mcx_sites, code))
    for category in bm7_categories:
        category_domains, category_cidrs = load_bm7_category_cached(
            bm7_cache,
            bm7_clash_dir,
            category,
            bm7_source_domain_entries,
        )
        domains.extend(category_domains)
        cidrs.extend(category_cidrs)
    if extra_domains:
        domains.extend(extra_domains)
        if extra_source_domain_entries is not None:
            extra_source_domain_entries.extend(extra_domains)
    if extra_cidrs:
        cidrs.extend(extra_cidrs)
    return domains, cidrs


# ── 域名深度去重（精确去重 + 反转标签 Trie 后缀覆盖消除）────────────────


def load_custom_geosite(geosite_dir: Path) -> dict[str, list[tuple[int, str]]]:
    """Load typed custom geosite rules from honk/geosite/<category>.txt files."""
    categories: dict[str, list[tuple[int, str]]] = {}
    if not geosite_dir.is_dir():
        return categories

    rule_types = {
        "suffix": T_DOMAIN,
        "full": T_FULL,
        "keyword": T_KEYWORD,
    }
    supported_types = "suffix, full, keyword, regex"

    for path in sorted(geosite_dir.glob("*.txt")):
        code = path.stem.strip().lower()
        if not re.fullmatch(r"[a-z0-9_-]+", code):
            raise ValueError(f"Invalid custom geosite category filename: {path.name}")

        entries: list[tuple[int, str]] = []
        for line_no, raw in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue

            rule_type, separator, raw_value = line.partition(":")
            if not separator:
                raise ValueError(
                    f"{path}:{line_no}: expected type:value "
                    f"(supported types: {supported_types})"
                )

            kind = rule_type.strip().lower()
            value = raw_value.strip()
            if kind in ("suffix", "full"):
                domain = normalize_domain(value)
                if domain is None:
                    raise ValueError(
                        f"{path}:{line_no}: invalid {kind} domain: {raw_value!r}"
                    )
                entries.append((rule_types[kind], domain))
            elif kind == "keyword":
                if (
                    not value
                    or any(char.isspace() for char in value)
                    or any(ord(char) < 32 or ord(char) == 127 for char in value)
                ):
                    raise ValueError(
                        f"{path}:{line_no}: invalid domain keyword: {raw_value!r}"
                    )
                entries.append((T_KEYWORD, value.lower()))
            elif kind == "regex":
                pattern = clean_regex(value)
                if pattern is None:
                    raise ValueError(
                        f"{path}:{line_no}: invalid or unsupported Rust regex: {raw_value!r}"
                    )
                entries.append((T_REGEX, pattern))
            else:
                raise ValueError(
                    f"{path}:{line_no}: unsupported rule type {kind!r}; "
                    f"supported types: {supported_types}"
                )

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


def load_supplemental_rules(
    surfing_dir: Path,
    awavenue_yaml: Path,
) -> tuple[
    list[tuple[int, str]],
    list[str],
    list[tuple[int, str]],
    list[str],
    list[tuple[int, str]],
    list[str],
]:
    """Load Surfing custom/WebRTC rules and AWAvenue rules in build order."""
    surfing_custom_domains, surfing_custom_cidrs = parse_rule_text(
        (surfing_dir / "box_bll/clash/etc/自定义规则.list").read_text(
            encoding="utf-8", errors="replace"
        ),
        "classical",
    )
    # Preserve the Surfing config.yaml skip-domain supplement (for example io.mi.com).
    surfing_custom_domains.append((T_DOMAIN, "io.mi.com"))

    surfing_webrtc_domains, surfing_webrtc_cidrs = parse_rule_text(
        (surfing_dir / "box_bll/clash/rules/WebRTC.list").read_text(
            encoding="utf-8", errors="replace"
        ),
        "classical",
    )
    awavenue_domains, awavenue_cidrs = parse_rule_text(
        awavenue_yaml.read_text(encoding="utf-8", errors="replace"),
        "domain",
    )
    return (
        surfing_custom_domains,
        surfing_custom_cidrs,
        surfing_webrtc_domains,
        surfing_webrtc_cidrs,
        awavenue_domains,
        awavenue_cidrs,
    )

@dataclass(slots=True)
class ChinaIpSources:
    """Ordered China IP source inputs used by the GeoIP merge pipeline."""

    ipinfo_cn_cidrs: list[str]
    hackl0us_cn_cidrs: list[str]
    shelby_cn_v4_cidrs: list[str]
    shelby_cn_v6_cidrs: list[str]
    clang_cn_v6_cidrs: list[str]
    source_entries: dict[str, list[str]]
    raw_cidrs: list[str]


def load_cn_ip_sources(
    ipinfo_lite_csv: Path | None,
    bm7_cache: dict[str, tuple[list[tuple[int, str]], list[str]]],
    bm7_clash_dir: Path,
    mcx_ips: dict[str, list[tuple[bytes, int]]],
    bm7_bucket_ips: dict[str, list[str]],
    bm7_source_domain_entries: list[tuple[int, str]],
    hackl0us_cn: Path,
    shelby_cn_v4: Path,
    shelby_cn_v6: Path,
    clang_cn_v6: Path,
) -> ChinaIpSources:
    """Collect the seven China IP sources, preserving the original read and merge order."""
    ipinfo_cn_cidrs = read_ipinfo_lite_cn(ipinfo_lite_csv)
    _, bm7_chinaips_cidrs = load_bm7_category_cached(
        bm7_cache,
        bm7_clash_dir,
        "ChinaIPs",
        bm7_source_domain_entries,
    )
    mcx_cn_cidrs = load_mcx_ip(mcx_ips, "CN")
    hackl0us_cn_cidrs = read_cidr_file(hackl0us_cn)
    shelby_cn_v4_cidrs = read_cidr_file(shelby_cn_v4)
    shelby_cn_v6_cidrs = read_cidr_file(shelby_cn_v6)
    clang_cn_v6_cidrs = read_cidr_file(clang_cn_v6)

    bm7_cn_cidrs = (
        bm7_chinaips_cidrs
        + bm7_bucket_ips.get("merged-cn", [])
        + bm7_bucket_ips.get("merged-chinamedia", [])
        + bm7_bucket_ips.get("merged-bilibili", [])
        + bm7_bucket_ips.get("merged-cn-mirror", [])
    )
    source_entries = {
        "MetaCubeX": mcx_cn_cidrs,
        "Blackmatrix7": bm7_cn_cidrs,
        "Hackl0us/GeoIP2-CN": hackl0us_cn_cidrs,
        "ispip.clang.cn": clang_cn_v6_cidrs,
        "X-Shelby IPv4": shelby_cn_v4_cidrs,
        "X-Shelby IPv6": shelby_cn_v6_cidrs,
        "IPinfo Lite": ipinfo_cn_cidrs,
    }
    raw_cidrs = (
        mcx_cn_cidrs
        + hackl0us_cn_cidrs
        + shelby_cn_v4_cidrs
        + shelby_cn_v6_cidrs
        + clang_cn_v6_cidrs
        + ipinfo_cn_cidrs
        + bm7_cn_cidrs
    )
    return ChinaIpSources(
        ipinfo_cn_cidrs=ipinfo_cn_cidrs,
        hackl0us_cn_cidrs=hackl0us_cn_cidrs,
        shelby_cn_v4_cidrs=shelby_cn_v4_cidrs,
        shelby_cn_v6_cidrs=shelby_cn_v6_cidrs,
        clang_cn_v6_cidrs=clang_cn_v6_cidrs,
        source_entries=source_entries,
        raw_cidrs=raw_cidrs,
    )

