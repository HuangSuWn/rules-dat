"""Domain normalization and deduplication helpers."""

import re

from geodata.constants import PCRE_UNSUPPORTED_RE, T_DOMAIN, T_FULL, T_KEYWORD, T_REGEX
from shared.rule_engine import SuffixTrie, deduplicate_domain_entries, normalize_domain


def clean_regex(pattern: str) -> str | None:
    s = pattern.strip()
    if not s or PCRE_UNSUPPORTED_RE.search(s):
        return None
    try:
        re.compile(s)
    except re.error:
        return None
    return s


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




def intersect_domain_entries_with_cn(
    candidates: list[tuple[int, str]],
    cn_entries: list[tuple[int, str]],
) -> list[tuple[int, str]]:
    """Restrict semantic category candidates to domains in the current CN set.

    Only explicit suffix/full rules can be safely intersected. Keyword and
    regex rules are omitted because their match space cannot be bounded by the
    current CN domain inventory.
    """
    def domain_chain(domain: str) -> tuple[str, ...]:
        labels = domain.split(".")
        return tuple(
            ".".join(labels[index:])
            for index in range(max(0, len(labels) - 1))
        )

    cn_suffixes: set[str] = set()
    cn_full: set[str] = set()
    cn_descendants: dict[str, set[tuple[int, str]]] = {}

    for kind, raw_value in cn_entries:
        if kind not in (T_DOMAIN, T_FULL):
            continue
        value = normalize_domain(raw_value)
        if value is None:
            continue
        entry = (kind, value)
        if kind == T_DOMAIN:
            cn_suffixes.add(value)
        else:
            cn_full.add(value)
        for parent in domain_chain(value)[1:]:
            cn_descendants.setdefault(parent, set()).add(entry)

    result: set[tuple[int, str]] = set()
    for kind, raw_value in candidates:
        if kind not in (T_DOMAIN, T_FULL):
            continue
        value = normalize_domain(raw_value)
        if value is None:
            continue
        chain = domain_chain(value)
        if kind == T_FULL:
            if value in cn_full or any(item in cn_suffixes for item in chain):
                result.add((T_FULL, value))
        elif any(item in cn_suffixes for item in chain):
            result.add((T_DOMAIN, value))
        else:
            if value in cn_full:
                result.add((T_FULL, value))
            result.update(cn_descendants.get(value, ()))

    return sorted(result)


# ── IP/CIDR 去重与超网聚合 ──────────────────────────────────────────────
