#!/usr/bin/env python3
"""Validate Honk configuration before downloading upstream geodata."""

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

from geodata.config import validate_honk_config  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / "honk" / "config.json")
    parser.add_argument("--github-output", type=Path)
    args = parser.parse_args()

    result = validate_honk_config(args.config)
    mode = result["source_mode"]
    priorities = " > ".join(result["priority"])
    print(f"Honk config validation passed: mode={mode}")
    print(f"GeoSite priority: {priorities}")
    print(
        "Exclusions: "
        f"GeoIP/GeoSite={len(result['excluded_geoip'])}, "
        f"GeoSite-only={len(result['excluded_geosite'])}"
    )
    if args.github_output:
        with args.github_output.open("a", encoding="utf-8") as output:
            output.write(f"mode={mode}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
