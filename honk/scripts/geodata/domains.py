"""Domain normalization and deduplication helpers."""

import re

from geodata.constants import PCRE_UNSUPPORTED_RE, T_DOMAIN, T_FULL, T_KEYWORD, T_REGEX
from shared.rule_engine import SuffixTrie, deduplicate_domain_entries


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


# ── IP/CIDR 去重与超网聚合 ──────────────────────────────────────────────
