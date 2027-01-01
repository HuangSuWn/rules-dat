import tempfile
import unittest
from pathlib import Path

from geodata.constants import MIN_VIDEO_GEOSITE_ENTRIES

from geodata.quality import (
    compare_category_inventories,
    format_category_diff_report,
    load_category_inventory,
)


def write_report(path: Path, geosite: dict[str, int], geoip: dict[str, int]) -> None:
    lines = [
        "Build summary",
        "",
        "【最终分类统计】",
        f"geosite.dat：{len(geosite)} 个分类",
    ]
    lines.extend(f"  - {code}：{count:,}" for code, count in sorted(geosite.items()))
    lines.append(f"geoip.dat：{len(geoip)} 个分类")
    lines.extend(f"  - {code}：{count:,}" for code, count in sorted(geoip.items()))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


class CategoryInventoryTests(unittest.TestCase):
    def test_parses_existing_build_report_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "BUILD.txt"
            write_report(
                path,
                {"cn": 113154, "geolocation-!cn": 29671, "video": 896},
                {"cn": 24405, "private": 28},
            )
            self.assertEqual(
                load_category_inventory(path),
                {
                    "geosite": {
                        "cn": 113154,
                        "geolocation-!cn": 29671,
                        "video": 896,
                    },
                    "geoip": {"cn": 24405, "private": 28},
                },
            )

    def test_rejects_missing_inventory_section(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "BUILD.txt"
            path.write_text("no category inventory\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "missing"):
                load_category_inventory(path)

    def test_rejects_incomplete_category_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "BUILD.txt"
            path.write_text(
                "【最终分类统计】\n"
                "geosite.dat：2 个分类\n"
                "  - cn：100\n"
                "geoip.dat：1 个分类\n"
                "  - cn：10\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "lists 1"):
                load_category_inventory(path)


class CategoryDiffTests(unittest.TestCase):
    def test_blocks_critical_category_shrinkage_at_twenty_percent(self):
        current = {
            "geosite": {"cn": 8000, "video": 810, "ads": 1500, "new": 20},
            "geoip": {"cn": 9000},
        }
        baseline = {
            "geosite": {"cn": 10000, "video": 1000, "ads": 2000, "removed": 10},
            "geoip": {"cn": 10000},
        }

        changes, blocked = compare_category_inventories(current, baseline)
        self.assertEqual(
            [(item["dataset"], item["category"]) for item in blocked],
            [("geosite", "cn")],
        )
        self.assertAlmostEqual(blocked[0]["drop_percent"], 20.0)
        self.assertIn(
            ("geosite", "video", False),
            [
                (item["dataset"], item["category"], item["blocked"])
                for item in changes
            ],
        )

    def test_allows_reviewed_assets_rebase_above_minimum_floor(self):
        current = {
            "geosite": {"assets": 396},
            "geoip": {"cn": 19380},
        }
        baseline = {
            "geosite": {"assets": 740},
            "geoip": {"cn": 19380},
        }

        changes, blocked = compare_category_inventories(current, baseline)
        self.assertEqual(blocked, [])
        assets_change = next(
            item for item in changes
            if item["dataset"] == "geosite" and item["category"] == "assets"
        )
        self.assertAlmostEqual(assets_change["drop_percent"], 46.4865, places=3)
        self.assertTrue(assets_change["approved_rebase"])
        self.assertEqual(assets_change["rebase_floor"], 30)

        report = format_category_diff_report(changes)
        self.assertIn("geosite:assets 【已审核收窄】", report)
        self.assertIn("assets 30 条", report)

    def test_blocks_assets_rebase_below_minimum_floor(self):
        current = {
            "geosite": {"assets": 29},
            "geoip": {"cn": 19380},
        }
        baseline = {
            "geosite": {"assets": 740},
            "geoip": {"cn": 19380},
        }

        changes, blocked = compare_category_inventories(current, baseline)
        self.assertEqual(
            [(item["dataset"], item["category"]) for item in blocked],
            [("geosite", "assets")],
        )
        assets_change = next(
            item for item in changes
            if item["dataset"] == "geosite" and item["category"] == "assets"
        )
        self.assertFalse(assets_change["approved_rebase"])
        self.assertEqual(assets_change["rebase_floor"], 30)

    def test_allows_reviewed_video_rebase_above_minimum_floor(self):
        current = {
            "geosite": {"cn": 113369, "video": 610},
            "geoip": {"cn": 19380},
        }
        baseline = {
            "geosite": {"cn": 113031, "video": 1062},
            "geoip": {"cn": 19380},
        }

        changes, blocked = compare_category_inventories(current, baseline)
        self.assertEqual(blocked, [])
        video_change = next(
            item for item in changes
            if item["dataset"] == "geosite" and item["category"] == "video"
        )
        self.assertAlmostEqual(video_change["drop_percent"], 42.5612, places=3)
        self.assertTrue(video_change["approved_rebase"])
        self.assertEqual(video_change["rebase_floor"], MIN_VIDEO_GEOSITE_ENTRIES)

        report = format_category_diff_report(changes)
        self.assertIn("geosite:video 【已审核收窄】", report)
        self.assertIn("已审核收窄放行：1 项", report)

    def test_blocks_video_rebase_below_minimum_floor(self):
        current = {
            "geosite": {"cn": 113369, "video": MIN_VIDEO_GEOSITE_ENTRIES - 1},
            "geoip": {"cn": 19380},
        }
        baseline = {
            "geosite": {"cn": 113031, "video": 1062},
            "geoip": {"cn": 19380},
        }

        changes, blocked = compare_category_inventories(current, baseline)
        self.assertEqual(
            [(item["dataset"], item["category"]) for item in blocked],
            [("geosite", "video")],
        )
        self.assertFalse(
            next(
                item for item in changes
                if item["dataset"] == "geosite" and item["category"] == "video"
            )["approved_rebase"]
        )

    def test_reports_added_removed_and_ordinary_shrinkage(self):
        changes, blocked = compare_category_inventories(
            {"geosite": {"cn": 100, "new": 12}, "geoip": {"cn": 100}},
            {"geosite": {"cn": 100, "old": 12, "ads": 50}, "geoip": {"cn": 100}},
        )
        self.assertEqual(blocked, [])
        self.assertEqual(
            {(item["dataset"], item["category"], item["change_type"]) for item in changes},
            {
                ("geosite", "new", "added"),
                ("geosite", "old", "removed"),
                ("geosite", "ads", "removed"),
            },
        )
        report = format_category_diff_report(changes)
        self.assertIn("新增 1，移除 2", report)
        self.assertIn("geosite:old", report)
        self.assertIn("普通收缩预警：2 项", report)

    def test_sub_threshold_critical_shrinkage_does_not_block(self):
        changes, blocked = compare_category_inventories(
            {"geosite": {"cn": 8100}, "geoip": {"cn": 9500}},
            {"geosite": {"cn": 10000}, "geoip": {"cn": 10000}},
        )
        self.assertEqual(blocked, [])
        self.assertEqual(len(changes), 2)
        self.assertTrue(all(item["delta"] < 0 for item in changes))


if __name__ == "__main__":
    unittest.main()
