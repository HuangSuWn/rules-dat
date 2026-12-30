"""Shared rule fusion and deduplication primitives for Honk and sing-box.

The engine is deliberately format-agnostic: callers retain ownership of source
selection, category semantics, conflict exclusions, and output serialization.
"""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping

T_KEYWORD, T_REGEX, T_DOMAIN, T_FULL = 0, 1, 2, 3
DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9_-]+$")
SERVICE_LABEL_RE = re.compile(r"^_[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
PCRE_UNSUPPORTED_RE = re.compile(r"\(\?[<!=]|\\[1-9]")


def normalize_domain(value: str) -> str | None:
    """Normalize DNS names to lowercase ASCII/Punycode with label validation.

    A leading dot or '+.' suffix marker and one terminal root dot are accepted.
    Leading underscores remain supported for service-discovery labels such as
    _sip._tcp.example.com; ordinary labels follow hostname hyphen boundaries.
    """
    if not isinstance(value, str):
        return None
    value = value.strip().translate({
        ord("\u3002"): ".", ord("\uff0e"): ".", ord("\uff61"): "."
    })
    if value.startswith("+."):
        value = value[2:]
    elif value.startswith("."):
        value = value[1:]
    if value.endswith("."):
        value = value[:-1]
    value = value.lower()
    if not value or len(value) > 1024:
        return None

    labels = value.split(".")
    normalized = []
    for label in labels:
        if not label:
            return None
        if any(ord(char) > 127 for char in label):
            try:
                label = label.encode("idna").decode("ascii").lower()
            except UnicodeError:
                return None
        if len(label) > 63 or not DOMAIN_LABEL_RE.fullmatch(label):
            return None
        if label.startswith("_"):
            if not SERVICE_LABEL_RE.fullmatch(label):
                return None
        elif not (label[0].isalnum() and label[-1].isalnum()):
            return None
        normalized.append(label)

    result = ".".join(normalized)
    if len(result) > 253:
        return None
    return result


def clean_regex(pattern: str) -> str | None:
    pattern = pattern.strip()
    if not pattern or PCRE_UNSUPPORTED_RE.search(pattern):
        return None
    try:
        re.compile(pattern)
    except re.error:
        return None
    return pattern


class SuffixTrie:
    """Reverse-label trie; matches DNS label boundaries, not string suffixes."""

    __slots__ = ("root",)

    def __init__(self) -> None:
        self.root: dict = {}

    def insert(self, domain: str) -> None:
        node = self.root
        for label in reversed(domain.split(".")):
            node = node.setdefault(label, {})
        node[""] = True

    def covered_by(self, domain: str, strict_parent: bool = False) -> bool:
        labels = domain.split(".")
        node = self.root
        last = len(labels) - 1
        for index, label in enumerate(reversed(labels)):
            node = node.get(label)
            if node is None:
                return False
            if "" in node and (not strict_parent or index < last):
                return True
        return False


def deduplicate_domain_entries(
    raw_items: Iterable[tuple[int, str]],
    exclude_domains: set[tuple[int, str]] | None = None,
    exclude_trie: object | None = None,
    *,
    keyword_type: int = T_KEYWORD,
    regex_type: int = T_REGEX,
    suffix_type: int = T_DOMAIN,
    full_type: int = T_FULL,
) -> tuple[list[tuple[int, str]], dict[str, int]]:
    """Normalize, exact-deduplicate and suffix-collapse typed domain entries."""
    raw_items = list(raw_items)
    stats = {
        "raw": len(raw_items), "exact": 0, "invalid": 0, "duplicate": 0,
        "excluded": 0, "subsumed": 0, "final": 0,
    }
    unique: set[tuple[int, str]] = set()
    for kind, raw_value in raw_items:
        if not isinstance(raw_value, str):
            stats["invalid"] += 1
            continue
        value = raw_value.strip()
        if kind in (suffix_type, full_type):
            normalized = normalize_domain(value)
            if normalized is None:
                stats["invalid"] += 1
                continue
            value = normalized
        elif kind == regex_type:
            normalized = clean_regex(value)
            if normalized is None:
                stats["invalid"] += 1
                continue
            value = normalized
        elif kind == keyword_type:
            value = value.lower()
            if not value:
                stats["invalid"] += 1
                continue
        elif not value:
            stats["invalid"] += 1
            continue
        if value:
            unique.add((kind, value))
        else:
            stats["invalid"] += 1
    stats["exact"] = len(unique)
    stats["duplicate"] = stats["raw"] - stats["invalid"] - stats["exact"]

    filtered: set[tuple[int, str]] = set()
    for kind, value in unique:
        if exclude_domains and (kind, value) in exclude_domains:
            stats["excluded"] += 1
            continue
        if exclude_trie and kind in (suffix_type, full_type) and exclude_trie.covered_by(value):
            stats["excluded"] += 1
            continue
        filtered.add((kind, value))

    suffixes = sorted(
        (value for kind, value in filtered if kind == suffix_type),
        key=lambda item: (item.count("."), len(item), item),
    )
    trie = SuffixTrie()
    kept_suffixes: list[str] = []
    for suffix in suffixes:
        if trie.covered_by(suffix, strict_parent=True):
            stats["subsumed"] += 1
            continue
        trie.insert(suffix)
        kept_suffixes.append(suffix)

    output = [(suffix_type, suffix) for suffix in kept_suffixes]
    for kind, value in sorted(filtered):
        if kind == suffix_type:
            continue
        if kind == full_type and trie.covered_by(value):
            stats["subsumed"] += 1
            continue
        output.append((kind, value))

    stats["final"] = len(output)
    return output, stats


def collapse_networks(networks: Iterable[str | ipaddress._BaseNetwork]) -> list:
    """Parse and aggregate CIDRs by family without dropping private/special ranges."""
    parsed = []
    for item in networks:
        try:
            parsed.append(item if isinstance(item, (ipaddress.IPv4Network, ipaddress.IPv6Network))
                          else ipaddress.ip_network(str(item).strip(), strict=False))
        except ValueError:
            continue
    v4 = list(ipaddress.collapse_addresses(n for n in parsed if n.version == 4))
    v6 = list(ipaddress.collapse_addresses(n for n in parsed if n.version == 6))
    return sorted(v4 + v6, key=lambda net: (net.version, int(net.network_address), net.prefixlen))


def deduplicate_rule_mapping(rule_items: Iterable[Mapping]) -> dict[str, list[str]]:
    """Shared sing-box-style rule cleanup, preserving category boundaries.

    Domain suffixes are collapsed by DNS label hierarchy, exact domains covered
    by a suffix are removed, and IP CIDRs are aggregated within address families.
    Other categories receive deterministic exact deduplication only.
    """
    merged: dict[str, set[str]] = {}
    for rule in rule_items:
        if not isinstance(rule, Mapping):
            continue
        for category, values in rule.items():
            if isinstance(values, str):
                values = [values]
            if not isinstance(values, (list, tuple, set)):
                continue
            bucket = merged.setdefault(category, set())
            for value in values:
                if isinstance(value, str) and value.strip():
                    bucket.add(value.strip())

    suffix_values = set()
    for raw in merged.get("domain_suffix", set()):
        value = normalize_domain(raw)
        if value:
            suffix_values.add(value)
    suffix_trie = SuffixTrie()
    kept_suffixes = []
    for suffix in sorted(suffix_values, key=lambda item: (item.count("."), len(item), item)):
        if not suffix_trie.covered_by(suffix, strict_parent=True):
            suffix_trie.insert(suffix)
            kept_suffixes.append(suffix)
    if "domain_suffix" in merged:
        merged["domain_suffix"] = set(kept_suffixes)

    domains = set()
    for raw in merged.get("domain", set()):
        value = normalize_domain(raw)
        if value and not suffix_trie.covered_by(value):
            domains.add(value)
    if "domain" in merged:
        merged["domain"] = domains

    if "ip_cidr" in merged:
        merged["ip_cidr"] = {str(net) for net in collapse_networks(merged["ip_cidr"])}

    return {category: sorted(values) for category, values in sorted(merged.items()) if values}
