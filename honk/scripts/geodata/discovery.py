"""Automatic semantic candidate discovery from current CN data and upstream rule catalogs."""

from __future__ import annotations

import re
from pathlib import Path

from geodata.constants import T_DOMAIN, T_FULL

_GAME_CATEGORY_TOKENS = frozenset({"game", "games", "gaming"})
_ASSET_CATEGORY_TOKENS = frozenset({
    "api", "asset", "assets", "cdn", "cloud", "cloudflare", "css", "file",
    "files", "firmware", "font", "fonts", "image", "images", "img", "js", "ota",
    "oss", "package", "packages", "pic", "photo", "resource", "resources", "res",
    "static", "storage", "update", "upload", "uploads", "yun",
})
_ASSET_DOMAIN_TOKENS = _ASSET_CATEGORY_TOKENS | {"download", "downloads"}
_ASSET_EXCLUDED_CATEGORY_TOKENS = frozenset({"bt", "pt", "private", "torrent", "tracker"})
_ASSET_EXCLUDED_DOMAIN_MARKERS = ("bittorrent", "torrent", "tracker")
_GAME_DOMAIN_PREFIXES = ("game", "games", "gaming")
_ASSET_DOMAIN_PREFIXES = tuple(sorted(_ASSET_DOMAIN_TOKENS - {"res", "file", "files", "pic", "photo", "css", "js", "font", "fonts"}, key=len, reverse=True))
_ASSET_HEADING_RE = re.compile(r"(?:cdn|静态|图片|图床|资源|云|存储|文件|加速)", re.I)
_GAME_HEADING_RE = re.compile(r"(?:游戏|手游|网游|游戏平台|游戏中心)", re.I)
_SUPPORTED_BM7_SUFFIXES = (
    "_Classical.yaml",
    "_Domain.yaml",
    "_IP.yaml",
    ".yaml",
    ".list",
)


def _name_tokens(value: str) -> set[str]:
    """Split category names such as QiNiuYun or GameDownload into semantic words."""
    return {
        token.lower()
        for token in re.findall(r"[A-Z]+(?=[A-Z][a-z]|\d|$)|[A-Z]?[a-z]+|\d+", value)
    }


def discover_mcx_category_specs(
    mcx_sites: dict[str, list[tuple[int, str, list[bytes]]]],
    semantic: str,
) -> list[str]:
    """Discover matching current MetaCubeX categories without pinning source names."""
    if semantic not in {"games", "assets"}:
        raise ValueError(f"unsupported semantic category: {semantic!r}")
    wanted = _GAME_CATEGORY_TOKENS if semantic == "games" else _ASSET_CATEGORY_TOKENS
    found = []
    for code in mcx_sites:
        tokens = set(re.split(r"[^a-z0-9]+", str(code).lower()))
        tokens.discard("")
        if semantic == "assets" and tokens & (_GAME_CATEGORY_TOKENS | _ASSET_EXCLUDED_CATEGORY_TOKENS):
            continue
        if tokens & wanted:
            found.append(str(code))
    return sorted(set(found), key=str.lower)


def _has_supported_bm7_rules(category_dir: Path) -> bool:
    name = category_dir.name
    return any((category_dir / f"{name}{suffix}").is_file() for suffix in _SUPPORTED_BM7_SUFFIXES)


def _category_heading(category_dir: Path) -> str:
    readme = category_dir / "README.md"
    if not readme.is_file():
        return ""
    try:
        with readme.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                stripped = line.strip()
                if stripped:
                    return stripped[:300]
    except OSError:
        return ""
    return ""


def discover_bm7_category_paths(clash_dir: Path, semantic: str) -> list[str]:
    """Discover semantic BM7 category folders from the live upstream checkout."""
    if semantic not in {"games", "assets"}:
        raise ValueError(f"unsupported semantic category: {semantic!r}")
    if not clash_dir.is_dir():
        return []

    found: set[str] = set()
    for category_dir in sorted(clash_dir.rglob("*")):
        if not category_dir.is_dir() or not _has_supported_bm7_rules(category_dir):
            continue

        relative = category_dir.relative_to(clash_dir).as_posix()
        components = category_dir.relative_to(clash_dir).parts
        tokens: set[str] = set()
        for component in components:
            tokens.update(_name_tokens(component))
            lowered = component.lower()
            if lowered.startswith("cloudflare"):
                tokens.add("cloudflare")

        heading = _category_heading(category_dir)
        if semantic == "games":
            matched = bool(tokens & _GAME_CATEGORY_TOKENS) or bool(_GAME_HEADING_RE.search(heading))
        else:
            # The BM7 Cloud subtree is itself a resource taxonomy; its current
            # child folders are discovered recursively rather than enumerated.
            in_cloud_tree = bool(components and components[0].lower() == "cloud")
            matched = (
                in_cloud_tree
                or bool(tokens & _ASSET_CATEGORY_TOKENS)
                or bool(_ASSET_HEADING_RE.search(heading))
            )
            if tokens & (_GAME_CATEGORY_TOKENS | _ASSET_EXCLUDED_CATEGORY_TOKENS):
                matched = False
        if matched:
            found.add(relative)

    return sorted(found, key=str.lower)


def _domain_labels(value: str) -> tuple[str, ...]:
    return tuple(label for label in re.split(r"[.]", value.lower().strip(".")) if label)


def _matches_game_domain(value: str) -> bool:
    for label in _domain_labels(value):
        tokens = set(re.split(r"[^a-z0-9]+", label))
        if "game" in label:
            return True
        if tokens & _GAME_CATEGORY_TOKENS:
            return True
        if label.startswith(_GAME_DOMAIN_PREFIXES):
            return True
    return False


def is_game_domain(value: str) -> bool:
    """Return whether a hostname or selector contains an unambiguous game signal."""
    return _matches_game_domain(value)


def is_excluded_asset_domain(value: str) -> bool:
    """Return whether a host belongs to Games or BT/PT tracker infrastructure."""
    labels = _domain_labels(value)
    return _matches_game_domain(value) or any(
        marker in label
        for label in labels
        for marker in _ASSET_EXCLUDED_DOMAIN_MARKERS
    )


def _matches_asset_domain(value: str) -> bool:
    # Game-specific hosts and BT/PT trackers are never general Assets.
    if is_excluded_asset_domain(value):
        return False
    labels = _domain_labels(value)
    for label in labels:
        tokens = set(re.split(r"[^a-z0-9]+", label))
        if tokens & _ASSET_CATEGORY_TOKENS:
            return True
        if any(
            label.startswith(prefix)
            and (
                len(label) == len(prefix)
                or label[len(prefix)].isdigit()
                or label[len(prefix)] in "-_"
            )
            for prefix in _ASSET_DOMAIN_PREFIXES
        ):
            return True
    return False


def discover_cn_domain_candidates(
    cn_domains: list[tuple[int, str]],
    semantic: str,
) -> list[tuple[int, str]]:
    """Select current CN entries by host-label semantics; never add external domains."""
    if semantic not in {"games", "assets"}:
        raise ValueError(f"unsupported semantic category: {semantic!r}")
    matcher = _matches_game_domain if semantic == "games" else _matches_asset_domain
    return sorted({
        (kind, value.lower().strip("."))
        for kind, value in cn_domains
        if kind in (T_DOMAIN, T_FULL) and matcher(value)
    })
