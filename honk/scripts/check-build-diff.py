#!/usr/bin/env python3
"""Check final Honk category changes before publishing to the release branch."""

import argparse
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from geodata.quality import (  # noqa: E402
    CRITICAL_DROP_PERCENT,
    compare_category_inventories,
    format_category_diff_report,
    load_category_inventory,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--current", required=True, type=Path, help="当前构建的 BUILD.txt")
    parser.add_argument("--baseline", required=True, type=Path, help="release 分支上一版 BUILD.txt")
    args = parser.parse_args()

    if not args.baseline.is_file():
        print("::warning::release 分支没有可用的上一版 BUILD.txt，跳过跨版本差异检查。")
        print("现有 CN、Video 和 GeoIP 数量阈值检查仍会照常执行。")
        return 0

    try:
        current = load_category_inventory(args.current)
        baseline = load_category_inventory(args.baseline)
    except (OSError, UnicodeError, ValueError) as exc:
        print(f"::error::分类差异检查无法读取完整清单：{exc}", file=sys.stderr)
        return 1

    changes, blocked = compare_category_inventories(
        current,
        baseline,
        critical_drop_percent=CRITICAL_DROP_PERCENT,
    )
    print(
        format_category_diff_report(
            changes,
            baseline_label="release/honk/BUILD.txt",
            critical_drop_percent=CRITICAL_DROP_PERCENT,
        )
    )

    for item in changes:
        if item["delta"] >= 0 or item["blocked"]:
            continue
        print(
            "::warning::"
            f"{item['dataset']}:{item['category']} 数量收缩 "
            f"{item['previous']:,} → {item['current']:,} "
            f"（-{item['drop_percent']:.1f}%），请检查上游数据变化。"
        )

    for item in blocked:
        print(
            "::error::"
            f"关键分类 {item['dataset']}:{item['category']} 异常收缩 "
            f"{item['previous']:,} → {item['current']:,} "
            f"（-{item['drop_percent']:.1f}%），达到 "
            f"{CRITICAL_DROP_PERCENT:.0f}% 拦截阈值，禁止发布。"
        )

    if blocked:
        print(f"结果：拦截发布，关键分类异常收缩 {len(blocked)} 项。")
        return 1

    print("结果：通过分类差异检查。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
