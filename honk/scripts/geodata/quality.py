"""Compare final GeoData category counts with the last published build."""

from pathlib import Path
import re

from .constants import MIN_ASSETS_GEOSITE_ENTRIES, MIN_VIDEO_GEOSITE_ENTRIES

DATASETS = ("geosite", "geoip")
CRITICAL_CATEGORIES = {
    ("geosite", "cn"),
    ("geosite", "video"),
    ("geosite", "games"),
    ("geosite", "assets"),
    ("geoip", "cn"),
}
CRITICAL_DROP_PERCENT = 20.0
# video now uses upstream semantic categories intersected with the current CN set.
# Permit that rebase only while the final category stays above its explicit size floor.
APPROVED_REBASE_FLOORS = {
    ("geosite", "video"): MIN_VIDEO_GEOSITE_ENTRIES,
    ("geosite", "assets"): MIN_ASSETS_GEOSITE_ENTRIES,
}

_INVENTORY_MARKER = "【最终分类统计】"
_HEADER_RE = re.compile(r"^(geosite|geoip)\.dat\s*[：:]\s*([0-9][0-9,]*)\s*个分类$")
_CATEGORY_RE = re.compile(r"^\s*-\s*(\S+)\s*[：:]\s*([0-9][0-9,]*)\s*$")


def load_category_inventory(path: str | Path) -> dict[str, dict[str, int]]:
    """Read the final category inventory from an existing Honk BUILD.txt."""
    report_path = Path(path)
    content = report_path.read_text(encoding="utf-8")
    in_inventory = False
    current_dataset = None
    declared_counts: dict[str, int] = {}
    inventory: dict[str, dict[str, int]] = {name: {} for name in DATASETS}

    for line_number, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if stripped == _INVENTORY_MARKER:
            in_inventory = True
            current_dataset = None
            continue
        if not in_inventory:
            continue

        header = _HEADER_RE.fullmatch(stripped)
        if header:
            dataset = header.group(1)
            if dataset in declared_counts:
                raise ValueError(
                    f"{report_path}: duplicate {dataset}.dat inventory header"
                )
            declared_counts[dataset] = int(header.group(2).replace(",", ""))
            current_dataset = dataset
            continue

        category = _CATEGORY_RE.fullmatch(line)
        if category and current_dataset:
            code = category.group(1)
            count = int(category.group(2).replace(",", ""))
            if code in inventory[current_dataset]:
                raise ValueError(
                    f"{report_path}:{line_number}: duplicate {current_dataset} category {code}"
                )
            inventory[current_dataset][code] = count

    if not in_inventory:
        raise ValueError(f"{report_path}: missing {_INVENTORY_MARKER} section")

    for dataset in DATASETS:
        if dataset not in declared_counts:
            raise ValueError(f"{report_path}: missing {dataset}.dat category header")
        actual = len(inventory[dataset])
        expected = declared_counts[dataset]
        if actual != expected:
            raise ValueError(
                f"{report_path}: {dataset}.dat declares {expected} categories "
                f"but lists {actual}"
            )

    return inventory


def compare_category_inventories(
    current: dict[str, dict[str, int]],
    baseline: dict[str, dict[str, int]],
    critical_drop_percent: float = CRITICAL_DROP_PERCENT,
) -> tuple[list[dict], list[dict]]:
    """Return category changes and critical shrinkages that must block publishing."""
    changes = []
    blocked = []

    for dataset in DATASETS:
        current_categories = current.get(dataset, {})
        baseline_categories = baseline.get(dataset, {})
        for code in sorted(set(current_categories) | set(baseline_categories)):
            was_present = code in baseline_categories
            is_present = code in current_categories
            previous = baseline_categories.get(code, 0)
            latest = current_categories.get(code, 0)
            if was_present == is_present and previous == latest:
                continue

            if not was_present:
                change_type = "added"
            elif not is_present:
                change_type = "removed"
            else:
                change_type = "changed"

            critical = (dataset, code) in CRITICAL_CATEGORIES
            drop_percent = (
                (previous - latest) * 100.0 / previous
                if previous > 0 and latest < previous
                else 0.0
            )
            large_critical_drop = (
                critical
                and previous > 0
                and latest < previous
                and drop_percent >= critical_drop_percent
            )
            rebase_floor = APPROVED_REBASE_FLOORS.get((dataset, code))
            approved_rebase = (
                large_critical_drop
                and rebase_floor is not None
                and latest >= rebase_floor
            )
            change = {
                "dataset": dataset,
                "category": code,
                "previous": previous,
                "current": latest,
                "delta": latest - previous,
                "change_type": change_type,
                "critical": critical,
                "drop_percent": drop_percent,
                "approved_rebase": approved_rebase,
                "rebase_floor": rebase_floor,
                "blocked": large_critical_drop and not approved_rebase,
            }
            changes.append(change)
            if change["blocked"]:
                blocked.append(change)

    changes.sort(key=lambda item: (item["dataset"], item["category"]))
    blocked.sort(key=lambda item: (item["dataset"], item["category"]))
    return changes, blocked


def _format_count(value: int) -> str:
    return f"{value:,}"


def format_category_diff_report(
    changes: list[dict],
    baseline_label: str = "release/honk/BUILD.txt",
    critical_drop_percent: float = CRITICAL_DROP_PERCENT,
) -> str:
    """Render a compact Chinese per-category comparison report."""
    lines = [
        "【分类数据差异】",
        f"比较基线：{baseline_label}",
        f"关键分类收缩拦截阈值：{critical_drop_percent:.0f}%",
        "已审核动态分类收窄底线："
        f"video {MIN_VIDEO_GEOSITE_ENTRIES:,} 条，"
        f"assets {MIN_ASSETS_GEOSITE_ENTRIES:,} 条",
    ]

    for dataset in DATASETS:
        items = [item for item in changes if item["dataset"] == dataset]
        added = sum(item["change_type"] == "added" for item in items)
        removed = sum(item["change_type"] == "removed" for item in items)
        changed = sum(item["change_type"] == "changed" for item in items)
        label = "GeoSite" if dataset == "geosite" else "GeoIP"
        lines.append(
            f"{label}：新增 {added}，移除 {removed}，数量变化 {changed}"
        )
        if not items:
            lines.append("  无变化")
            continue

        for item in items:
            previous = (
                _format_count(item["previous"])
                if item["change_type"] != "added"
                else "—"
            )
            current = (
                _format_count(item["current"])
                if item["change_type"] != "removed"
                else "—"
            )
            if item["change_type"] == "added":
                detail = f"{previous} → {current}（新增分类）"
            elif item["change_type"] == "removed":
                suffix = "，-100.0%" if item["previous"] else ""
                detail = f"{previous} → {current}（移除分类{suffix}）"
            else:
                delta = item["delta"]
                if item["previous"]:
                    percent = delta * 100.0 / item["previous"]
                    change_label = f"{delta:+,}，{percent:+.1f}%"
                else:
                    change_label = f"{delta:+,}，原数量为 0"
                detail = f"{previous} → {current}（{change_label}）"
            if item.get("approved_rebase"):
                marker = "【已审核收窄】"
            else:
                marker = "【关键】" if item["critical"] else ""
            lines.append(
                f"  {dataset}:{item['category']} {marker}{detail}"
            )

    approved_rebases = [item for item in changes if item.get("approved_rebase")]
    warnings = [
        item for item in changes
        if item["delta"] < 0 and not item["blocked"] and not item.get("approved_rebase")
    ]
    lines.append(f"已审核收窄放行：{len(approved_rebases)} 项")
    lines.append(f"普通收缩预警：{len(warnings)} 项")
    return "\n".join(lines)
