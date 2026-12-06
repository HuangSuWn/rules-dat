#!/usr/bin/env python3
"""Verify generated Honk GeoData with the pinned Honk Android v1.0.13 parser."""

from __future__ import annotations

import argparse
import ipaddress
import json
import subprocess
from pathlib import Path


def run(tool: Path, *args: str) -> str:
    result = subprocess.run(
        [str(tool), *args],
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode:
        raise RuntimeError(
            f"honk-tool {' '.join(args)} failed ({result.returncode}): "
            f"{result.stderr.strip()}"
        )
    return result.stdout


def categories(output: str) -> list[tuple[str, int]]:
    parsed = []
    for line in output.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[1].isdigit():
            parsed.append((fields[0].upper(), int(fields[1])))
    return parsed


def require_category(rows: list[tuple[str, int]], code: str, asset: str) -> None:
    matches = [count for name, count in rows if name == code]
    if len(matches) != 1:
        raise RuntimeError(
            f"{asset}: expected exactly one {code} category, found {len(matches)}"
        )
    if matches[0] <= 0:
        raise RuntimeError(f"{asset}: {code} category is empty")


def required_geosite_categories(excluded: set[str]) -> tuple[str, ...]:
    """Keep CN mandatory; honor configured exclusions for optional categories."""
    return ("CN",) + tuple(
        code for code in ("GITHUB", "PIXIV") if code not in excluded
    )


def load_excluded_categories(config_path: Path) -> set[str]:
    config = json.loads(config_path.read_text(encoding="utf-8"))
    configured = config.get("exclude_categories", [])
    if not isinstance(configured, list) or any(
        not isinstance(item, str) or not item.strip() for item in configured
    ):
        raise ValueError("honk config exclude_categories must be an array of non-empty category names")
    return {item.strip().upper() for item in configured}


def verify_geosite(tool: Path, path: Path, excluded: set[str]) -> None:
    rows = categories(run(tool, "geosite", "--file", str(path), "list"))
    names = [name for name, _ in rows]
    if len(names) != len(set(names)):
        raise RuntimeError("geosite.dat contains duplicate category blocks")
    required = required_geosite_categories(excluded)
    for code in required:
        require_category(rows, code, "geosite.dat")
        entries = run(tool, "geosite", "--file", str(path), "show", code)
        if not entries.strip():
            raise RuntimeError(f"geosite.dat: {code} parsed but contains no entries")
    if any(name.startswith("GEOSITE-") for name in names):
        raise RuntimeError("geosite.dat contains a duplicated geosite- type prefix")
    print(f"Honk v1.0.13 geosite parser: {'/'.join(required)} OK")


def verify_geoip(tool: Path, path: Path) -> None:
    rows = categories(run(tool, "geoip", "--file", str(path), "list"))
    names = [name for name, _ in rows]
    if len(names) != len(set(names)):
        raise RuntimeError("geoip.dat contains duplicate category blocks")
    require_category(rows, "CN", "geoip.dat")
    if any(name.startswith("GEOIP-") for name in names):
        raise RuntimeError("geoip.dat contains a duplicated geoip- type prefix")

    lines = run(tool, "geoip", "--file", str(path), "show", "CN").splitlines()
    networks = []
    for line in lines:
        fields = line.split()
        if len(fields) == 2 and fields[0].upper() == "CN":
            networks.append(ipaddress.ip_network(fields[1], strict=False))
    if not networks:
        raise RuntimeError("geoip.dat: CN has no parseable CIDR entries")
    versions = {network.version for network in networks}
    if versions != {4, 6}:
        raise RuntimeError(f"geoip.dat: expected IPv4 and IPv6 CN CIDRs, got {sorted(versions)}")

    for version in (4, 6):
        candidates = [net for net in networks if net.version == version]
        matched = False
        for network in candidates[:32]:
            offset = 1 if network.num_addresses > 1 else 0
            address = network.network_address + offset
            output = run(tool, "geoip", "--file", str(path), "lookup", str(address))
            if any(
                line.split() and line.split()[0].upper() == "CN"
                for line in output.splitlines()
            ):
                matched = True
                break
        if not matched:
            raise RuntimeError(f"geoip.dat: Honk lookup failed to resolve CN IPv{version}")

    print("Honk v1.0.13 geoip parser: CN IPv4/IPv6 CIDR and lookup OK")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool", type=Path, required=True)
    parser.add_argument("--dat-dir", type=Path, required=True)
    parser.add_argument(
        "--config",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "config.json",
    )
    args = parser.parse_args()

    if not args.tool.is_file():
        raise FileNotFoundError(args.tool)
    excluded = load_excluded_categories(args.config)
    verify_geosite(args.tool, args.dat_dir / "geosite.dat", excluded)
    verify_geoip(args.tool, args.dat_dir / "geoip.dat")


if __name__ == "__main__":
    main()
