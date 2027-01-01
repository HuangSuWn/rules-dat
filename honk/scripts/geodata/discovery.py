"""Automatic game candidate discovery from current CN data and upstream rule catalogs."""

from __future__ import annotations

import re
from pathlib import Path

from geodata.constants import T_DOMAIN, T_FULL

_GAME_CATEGORY_TOKENS = frozenset({"game", "games", "gaming"})
_GAME_DOMAIN_AFFIXES = ("game", "games", "gaming")
_GAME_HEADING_RE = re.compile(r"(?:游戏|手游|网游|游戏平台|游戏中心)", re.I)
_SUPPORTED_BM7_SUFFIXES = (
    "_Classical.yaml",
    "_Domain.yaml",
    "_IP.yaml",
    ".yaml",
    ".list",
)


def _name_tokens(value: str) -> set[str]:
    """Split category names such as GameDownload into semantic words."""
    return {
        token.lower()
        for token in re.findall(r"[A-Z]+(?=[A-Z][a-z]|\d|$)|[A-Z]?[a-z]+|\d+", value)
    }


def discover_mcx_category_specs(
    mcx_sites: dict[str, list[tuple[int, str, list[bytes]]]],
    semantic: str,
) -> list[str]:
    """Discover current MetaCubeX game categories without pinning source names."""
    if semantic != "games":
        raise ValueError(f"unsupported semantic category: {semantic!r}")
    found = []
    for code in mcx_sites:
        tokens = set(re.split(r"[^a-z0-9]+", str(code).lower()))
        tokens.discard("")
        if tokens & _GAME_CATEGORY_TOKENS:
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
    """Discover game-related BM7 category folders from the live upstream checkout."""
    if semantic != "games":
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

        heading = _category_heading(category_dir)
        heading_tokens = _name_tokens(heading)
        matched = (
            bool(tokens & _GAME_CATEGORY_TOKENS)
            or bool(heading_tokens & _GAME_CATEGORY_TOKENS)
            or bool(_GAME_HEADING_RE.search(heading))
        )
        if matched:
            found.add(relative)

    return sorted(found, key=str.lower)


def _domain_labels(value: str) -> tuple[str, ...]:
    return tuple(label for label in re.split(r"[.]", value.lower().strip(".")) if label)


def _matches_game_domain(value: str) -> bool:
    """Match explicit game words or common game-prefixed/suffixed host labels."""
    for label in _domain_labels(value):
        parts = {
            part for part in re.split(r"[^a-z0-9]+", label)
            if part
        }
        for part in parts:
            if part in _GAME_CATEGORY_TOKENS:
                return True
            # Keep common compact hostnames such as gamecdn, biligame,
            # bilibiligame, dyhgames and cloudgaming without matching an
            # arbitrary internal substring like "notagameanalytics".
            if part.startswith("game") or part.endswith(_GAME_DOMAIN_AFFIXES):
                return True
    return False


def is_game_domain(value: str) -> bool:
    """Return whether a hostname or selector contains an unambiguous game signal."""
    return _matches_game_domain(value)


def discover_cn_domain_candidates(
    cn_domains: list[tuple[int, str]],
    semantic: str,
) -> list[tuple[int, str]]:
    """Select current CN game entries by host-label semantics."""
    if semantic != "games":
        raise ValueError(f"unsupported semantic category: {semantic!r}")
    return sorted({
        (kind, value.lower().strip("."))
        for kind, value in cn_domains
        if kind in (T_DOMAIN, T_FULL) and _matches_game_domain(value)
    })
