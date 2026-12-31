"""Honk configuration access, exclusions, and data-count guards."""

import json
from pathlib import Path

from geodata.codec import output_category_code
from geodata.constants import (
    CONFIG_KEY_PATHS,
    GEOSITE_CATEGORY_PRIORITY,
    MIN_CN_GEOIP_ENTRIES,
    MIN_CN_GEOSITE_ENTRIES,
    MIN_VIDEO_GEOSITE_ENTRIES,
)


def _default_config_path() -> Path:
    return Path(__file__).resolve().parents[2] / "config.json"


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
