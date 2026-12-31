"""Final GeoSite exclusion, protection, and priority orchestration."""

from geodata.config import (
    load_effective_excluded_geosite_categories,
    load_geosite_category_aliases,
    load_geosite_category_priority,
    remove_excluded_geosite_categories,
)
from geodata.protection import (
    apply_geosite_category_priority,
    preserve_custom_cn_entries,
    protect_core_overseas_geosite,
    protect_geolocation_not_cn,
)


def finalize_geosite_categories(
    out_sites: dict[str, list],
    final_geosite_totals: dict[str, int],
    final_geosite_report: list[str],
    protected_core_overseas_entries: dict[str, list[tuple[int, str]]],
    custom_sites: dict[str, list[tuple[int, str]]],
) -> tuple[set[str], list[str], int]:
    """Apply the existing final GeoSite cleanup and protection sequence in order."""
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

    return excluded_geosite_categories, priority_categories, priority_overlap_removed
