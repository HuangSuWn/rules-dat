"""Repository-local custom GeoSite and GeoIP integration helpers."""

from pathlib import Path

from geodata.domains import dedup_domains
from geodata.sources import load_custom_geoip, load_custom_geosite


def load_and_merge_custom_geodata(
    geosite_dir: Path,
    geoip_dir: Path,
    merged_sites: dict[str, list[tuple[int, str]]],
    repository_source_entries: list[tuple[int, str]],
) -> tuple[
    dict[str, list[tuple[int, str]]],
    dict[str, list[tuple[bytes, int]]],
    list[str],
]:
    """Load repository overrides, merge GeoSite entries, and return GeoIP data/report."""
    custom_sites = load_custom_geosite(geosite_dir)
    custom_geoips = load_custom_geoip(geoip_dir)

    repository_source_entries.extend(
        entry for entries in custom_sites.values() for entry in entries
    )

    report: list[str] = []
    for code, entries in custom_sites.items():
        combined = merged_sites.get(code, []) + entries
        deduped, stats = dedup_domains(combined)
        merged_sites[code] = deduped
        line = (
            f"  geosite/{code:16s}: raw={stats['raw']:6d} -> exact={stats['exact']:6d} "
            f"(subsumed={stats['subsumed']:5d}) -> final={stats['final']:6d}"
        )
        print(line)
        report.append(line.strip())

    return custom_sites, custom_geoips, report
