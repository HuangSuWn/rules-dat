"""Domain bucket collection, deduplication and reporting."""

from dataclasses import dataclass
from pathlib import Path
from collections.abc import Callable

from geodata.codec import output_category_code
from geodata.domains import dedup_domains, intersect_domain_entries_with_cn
from geodata.sources import collect_bucket
from shared.rule_engine import SuffixTrie


@dataclass
class DomainBucketContext:
    """Read-only inputs shared by every domain bucket in one build."""

    mcx_sites: dict[str, list[tuple[int, str, list[bytes]]]]
    bm7_cache: dict[str, tuple[list[tuple[int, str]], list[str]]]
    bm7_clash_dir: Path
    domain_source_entries: dict[str, list[tuple[int, str]]]


@dataclass
class DomainBucketState:
    """Mutable result collections shared across domain bucket builds."""

    merged_sites: dict[str, list[tuple[int, str]]]
    bm7_bucket_ips: dict[str, list[str]]
    domain_report: list[str]
    domain_bucket_stats: dict[str, dict[str, int]]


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
    *,
    context: DomainBucketContext,
    state: DomainBucketState,
    cn_domains: list[tuple[int, str]] | None = None,
    cn_derived_domains: list[tuple[int, str]] | None = None,
    exclude_domain_matcher: Callable[[str], bool] | None = None,
) -> list[tuple[int, str]]:
    """Build one bucket while preserving the original collection/reporting order."""
    doms, cidrs = collect_bucket(
        context.mcx_sites,
        mcx_codes,
        bm7_cats,
        context.bm7_cache,
        context.bm7_clash_dir,
        context.domain_source_entries["Blackmatrix7"],
        extra_domains,
        extra_cidrs,
        (
            context.domain_source_entries[extra_domain_source or "Repository supplements"]
            if extra_domains
            else None
        ),
    )
    if exclude_domain_matcher is not None:
        doms = [
            (kind, value)
            for kind, value in doms
            if not exclude_domain_matcher(value)
        ]
    if cn_derived_domains:
        doms.extend(cn_derived_domains)
    if cn_domains is not None:
        doms = intersect_domain_entries_with_cn(doms, cn_domains)
    deduped, stats = dedup_domains(doms, excl_domains, excl_trie)
    state.merged_sites[code] = deduped
    state.domain_bucket_stats[code] = stats
    if cidrs:
        state.bm7_bucket_ips[code] = cidrs

    display_code = output_category_code(code)
    exclusion_summary = (
        f"{exclusion_label}={stats['excluded']}"
        if exclusion_label
        else f"excl={stats['excluded']}"
    )
    line = (
        f"  {display_code:22s}: raw={stats['raw']:6d} -> exact={stats['exact']:6d} "
        f"({exclusion_summary}, subsumed={stats['subsumed']:5d}) -> final={stats['final']:6d}"
    )
    print(line)
    state.domain_report.append(line.strip())
    return deduped
