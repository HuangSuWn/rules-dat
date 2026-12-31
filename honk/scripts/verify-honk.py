#!/usr/bin/env python3
"""Verify generated Honk GeoData with the selected Honk Android parser."""

from __future__ import annotations

import argparse
import ipaddress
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


def verify_geosite(tool: Path, path: Path) -> None:
    rows = categories(run(tool, "geosite", "--file", str(path), "list"))
    names = [name for name, _ in rows]
    if len(names) != len(set(names)):
        raise RuntimeError("geosite.dat contains duplicate category blocks")
    for name, count in rows:
        if count < 0:
            raise RuntimeError(f"geosite.dat: {name} has an invalid negative entry count")
        # Empty categories are valid GeoData records and remain addressable by
        # Honk. They need no show-content check; non-empty categories do.
        if count == 0:
            continue
        entries = run(tool, "geosite", "--file", str(path), "show", name)
        if not entries.strip():
            raise RuntimeError(f"geosite.dat: {name} reports entries but show returned none")

    if any(name.startswith("GEOSITE-") for name in names):
        raise RuntimeError("geosite.dat contains a duplicated geosite- type prefix")
    print(f"Honk geosite parser: {len(rows)} categories OK")


def verify_geoip(tool: Path, path: Path) -> None:
    rows = categories(run(tool, "geoip", "--file", str(path), "list"))
    names = [name for name, _ in rows]
    if len(names) != len(set(names)):
        raise RuntimeError("geoip.dat contains duplicate category blocks")
    require_category(rows, "CN", "geoip.dat")
    if any(name.startswith("GEOIP-") for name in names):
        raise RuntimeError("geoip.dat contains a duplicated geoip- type prefix")

    for name, count in rows:
        if count < 0:
            raise RuntimeError(f"geoip.dat: {name} has an invalid negative CIDR count")
        # Empty non-required categories are legal; CN is checked separately.
        if count == 0:
            continue
        entries = run(tool, "geoip", "--file", str(path), "show", name)
        if not entries.strip():
            raise RuntimeError(f"geoip.dat: {name} reports CIDRs but show returned none")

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
        raise RuntimeError(
            f"geoip.dat: expected IPv4 and IPv6 CN CIDRs, got {sorted(versions)}"
        )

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

    print(f"Honk geoip parser: {len(rows)} categories; CN IPv4/IPv6 lookup OK")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tool", type=Path, required=True)
    parser.add_argument("--dat-dir", type=Path, required=True)
    args = parser.parse_args()

    if not args.tool.is_file():
        raise FileNotFoundError(args.tool)
    verify_geosite(args.tool, args.dat_dir / "geosite.dat")
    verify_geoip(args.tool, args.dat_dir / "geoip.dat")


if __name__ == "__main__":
    main()
