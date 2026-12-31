"""Cross-category protection and logical GeoSite priority rules."""

import ipaddress
import re

from geodata.codec import deduplicate_geosite_entries, output_category_code
from geodata.config import load_geosite_category_priority
from geodata.constants import (
    CORE_OVERSEAS_PROTECT_CATEGORIES,
    CORE_OVERSEAS_PROTECT_EXTRA_DOMAINS,
    CORE_OVERSEAS_PROTECT_GEOIP_CATEGORIES,
    T_DOMAIN,
    T_FULL,
    T_KEYWORD,
    T_REGEX,
)
from geodata.domains import clean_regex
from geodata.network import subtract_networks
from shared.rule_engine import SuffixTrie, deduplicate_domain_entries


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



# ── 主构建流程 ──────────────────────────────────────────────────────────
