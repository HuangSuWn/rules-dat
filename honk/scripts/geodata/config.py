"""Honk configuration access, exclusions, and data-count guards."""

import json
import re
from pathlib import Path

from geodata.codec import output_category_code
from geodata.constants import (
    CONFIG_KEY_PATHS,
    GEOSITE_CATEGORY_PRIORITY,
    MIN_CN_GEOIP_ENTRIES,
    MIN_CN_GEOSITE_ENTRIES,
    MIN_ASSETS_GEOSITE_ENTRIES,
    MIN_VIDEO_GEOSITE_ENTRIES,
    T_DOMAIN,
    T_FULL,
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
        config_path = config_source or (_default_config_path())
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
        config_path = config_source or (_default_config_path())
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
        config_path = config_source or (_default_config_path())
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
        config_path = config_source or (_default_config_path())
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
    """Validate the canonical video category, with compatibility aliases supported."""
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


def validate_video_geosite_samples(
    mapping: dict[str, list[tuple]],
    category_aliases: dict[str, str] | None = None,
) -> int:
    """Require explicit domain rules selected from the current CN inventory."""
    aliases = {
        output_category_code(source): output_category_code(target)
        for source, target in (category_aliases or {}).items()
    }
    count = sum(
        1
        for code, entries in mapping.items()
        if aliases.get(output_category_code(code), output_category_code(code)) == "video"
        for entry in entries
        if len(entry) >= 2 and entry[0] in (T_DOMAIN, T_FULL)
    )
    if count == 0:
        raise ValueError("geosite:video has no CN-derived domain rules")
    return count


def validate_games_geosite_samples(mapping: dict[str, list[tuple]]) -> int:
    """Require explicit game-domain rules selected from the current CN inventory."""
    count = sum(
        1 for entry in mapping.get("games", [])
        if len(entry) >= 2 and entry[0] in (T_DOMAIN, T_FULL)
    )
    if count == 0:
        raise ValueError("geosite:games has no CN-derived domain rules")
    return count


def validate_assets_geosite_count(mapping: dict[str, list[tuple]]) -> int:
    """Reject an unexpectedly small final resources category."""
    count = len(mapping.get("assets") or [])
    if count < MIN_ASSETS_GEOSITE_ENTRIES:
        raise ValueError(
            f"geosite:assets unexpectedly small: {count:,} entries "
            f"(minimum: {MIN_ASSETS_GEOSITE_ENTRIES:,})"
        )
    return count


def validate_assets_geosite_samples(
    mapping: dict[str, list[tuple]],
) -> int:
    """Require explicit domain rules selected from the current CN inventory."""
    count = sum(
        1
        for entry in mapping.get("assets", [])
        if len(entry) >= 2 and entry[0] in (T_DOMAIN, T_FULL)
    )
    if count == 0:
        raise ValueError("geosite:assets has no CN-derived domain rules")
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



_CATEGORY_TOKEN_RE = re.compile(r"^[a-z0-9_.!-]+$")
_VALID_SOURCE_MODES = {"native", "sing-box", "hybrid"}
_REQUIRED_GEOSITE_PRIORITY = ("private", "lan", "video", "games", "assets", "cn")
_ALLOWED_TOP_LEVEL_KEYS = frozenset({
    "source_mode", "exclude", "priority", "native", *CONFIG_KEY_PATHS,
})


def _reject_unknown_keys(mapping: dict, allowed: set[str] | frozenset[str], label: str) -> None:
    """Reject misspelled or unsupported configuration keys instead of ignoring them."""
    unknown = sorted(set(mapping) - set(allowed))
    if unknown:
        raise ValueError(f"{label} has unsupported keys: {', '.join(unknown)}")


def _validated_category(value, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must contain non-empty category names")
    normalized = output_category_code(value.strip())
    if not _CATEGORY_TOKEN_RE.fullmatch(normalized):
        raise ValueError(f"{label} contains an invalid category name: {value!r}")
    return normalized


def _validate_category_list(values, label: str) -> tuple[str, ...]:
    if not isinstance(values, list):
        raise ValueError(f"{label} must be an array of category names")
    normalized = tuple(_validated_category(value, label) for value in values)
    if len(normalized) != len(set(normalized)):
        raise ValueError(f"{label} contains duplicate categories")
    return normalized


def _validate_rename_map(values, label: str) -> dict[str, str]:
    if not isinstance(values, dict):
        raise ValueError(f"{label} must be an object")
    aliases: dict[str, str] = {}
    for source, target in values.items():
        source_code = _validated_category(source, f"{label} source")
        target_code = source_code if target is None else _validated_category(
            target, f"{label} target for {source!r}"
        )
        previous = aliases.get(source_code)
        if previous is not None and previous != target_code:
            raise ValueError(f"{label} has conflicting normalized source: {source_code}")
        aliases[source_code] = target_code
    return aliases


def _validate_native_config(config: dict) -> None:
    native = config.get("native")
    if native is not None and not isinstance(native, dict):
        raise ValueError("honk config native must be an object")

    if isinstance(native, dict):
        _reject_unknown_keys(native, {"geosite", "geoip", "rename"}, "honk config native")
        for area in ("geosite", "geoip"):
            if area not in native:
                continue
            section = native[area]
            label = f"honk config native.{area}"
            if isinstance(section, list):
                _validate_category_list(section, f"{label}.include")
            elif isinstance(section, dict):
                if "include" in section or "rename" in section:
                    unknown = set(section) - {"include", "rename"}
                    if unknown:
                        raise ValueError(
                            f"{label} has unsupported keys: {', '.join(sorted(unknown))}"
                        )
                    if "include" not in section:
                        raise ValueError(f"{label}.include is required in the grouped layout")
                    _validate_category_list(section["include"], f"{label}.include")
                    if "rename" in section:
                        _validate_rename_map(section["rename"], f"{label}.rename")
                else:
                    # Legacy layout: native.geosite/native.geoip is a rename map.
                    _validate_rename_map(section, label)
            else:
                raise ValueError(
                    f"{label} must be an include array, a grouped object, or a legacy rename map"
                )

        rename = native.get("rename")
        if rename is not None:
            if not isinstance(rename, dict):
                raise ValueError("honk config native.rename must be an object")
            _reject_unknown_keys(
                rename, {"geosite", "geoip"}, "honk config native.rename"
            )
            for area in ("geosite", "geoip"):
                if area in rename:
                    _validate_rename_map(rename[area], f"honk config native.rename.{area}")

    # Validate effective values too, including supported flat/legacy aliases.
    for key, label in (
        ("native_geosite_categories", "honk config native.geosite.include"),
        ("native_geoip_categories", "honk config native.geoip.include"),
    ):
        value = get_config_value(config, key, [])
        if value is not None:
            _validate_category_list(value, label)

    for key, label in (
        ("native_geosite_rename", "honk config native.geosite.rename"),
        ("native_geoip_rename", "honk config native.geoip.rename"),
    ):
        value = get_config_value(config, key, {})
        if value is not None:
            _validate_rename_map(value, label)


def validate_honk_config(config_source: Path | dict | None = None) -> dict:
    """Validate the repository Honk config before expensive build inputs are fetched."""
    if isinstance(config_source, dict):
        config = config_source
    else:
        config_path = config_source or _default_config_path()
        if not config_path.is_file():
            raise FileNotFoundError(f"honk config file does not exist: {config_path}")
        try:
            config = json.loads(config_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"{config_path}:{exc.lineno}:{exc.colno}: invalid JSON: {exc.msg}"
            ) from exc

    if not isinstance(config, dict):
        raise ValueError("honk config top-level value must be an object")

    _reject_unknown_keys(config, _ALLOWED_TOP_LEVEL_KEYS, "honk config")

    source_mode = config.get("source_mode", "native")
    if not isinstance(source_mode, str) or source_mode not in _VALID_SOURCE_MODES:
        raise ValueError("honk config source_mode must be one of: native, sing-box, hybrid")

    exclude = config.get("exclude")
    if exclude is not None:
        if not isinstance(exclude, dict):
            raise ValueError("honk config exclude must be an object")
        _reject_unknown_keys(
            exclude, {"all", "categories", "geosite", "geosite_only"},
            "honk config exclude",
        )
        for key in ("all", "categories", "geosite", "geosite_only"):
            if key in exclude:
                _validate_category_list(exclude[key], f"honk config exclude.{key}")

    for key, label in (
        ("exclude_categories", "honk config exclude.all"),
        ("exclude_geosite_categories", "honk config exclude.geosite"),
    ):
        _validate_category_list(get_config_value(config, key, []), label)

    excluded_geoip = load_excluded_categories(config)
    excluded_geosite = load_excluded_geosite_categories(config)
    if "cn" in excluded_geoip:
        raise ValueError("honk config exclude.all must not exclude required geoip:cn")

    priority_section = config.get("priority")
    if priority_section is not None and not isinstance(priority_section, dict):
        raise ValueError("honk config priority must be an object")
    if priority_section is not None:
        _reject_unknown_keys(priority_section, {"geosite"}, "honk config priority")
    priority = load_geosite_category_priority(config)
    normalized_priority = _validate_category_list(list(priority), "honk config priority.geosite")
    missing_priority = [
        name for name in _REQUIRED_GEOSITE_PRIORITY if name not in normalized_priority
    ]
    if missing_priority:
        raise ValueError(
            "honk config priority.geosite must retain private > lan > video > games > assets > cn; "
            f"missing: {', '.join(missing_priority)}"
        )
    positions = [normalized_priority.index(name) for name in _REQUIRED_GEOSITE_PRIORITY]
    if positions != sorted(positions):
        raise ValueError(
            "honk config priority.geosite must retain private > lan > video > games > assets > cn order"
        )

    _validate_native_config(config)
    aliases = load_geosite_category_aliases(config)
    return {
        "source_mode": source_mode,
        "priority": normalized_priority,
        "excluded_geoip": excluded_geoip,
        "excluded_geosite": excluded_geosite,
        "geosite_aliases": aliases,
    }
