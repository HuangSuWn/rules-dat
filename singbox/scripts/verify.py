#!/usr/bin/env python3
"""Validate generated sing-box JSON and SRS rule-set artifacts."""

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path


def _validate_rule_json(path: Path, *, allow_compiled_version: bool = False) -> None:
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("top-level JSON value must be an object")

    version = data.get("version")
    allowed_versions = (2, 3, 4) if allow_compiled_version else (4,)
    if version not in allowed_versions:
        if allow_compiled_version:
            raise ValueError(f"expected decompiled rule-set version 2, 3 or 4; got {version!r}")
        raise ValueError("expected source rule-set version 4")

    rules = data.get("rules")
    if not isinstance(rules, list) or not rules:
        raise ValueError("expected a non-empty rules array")


def verify(output_dir: Path) -> int:
    if not output_dir.is_dir():
        print(f"ERROR: output directory does not exist: {output_dir}", file=sys.stderr)
        return 1

    artifacts = sorted(
        path for path in output_dir.iterdir()
        if path.is_file() and path.suffix in {".json", ".srs"}
    )
    json_files = [path for path in artifacts if path.suffix == ".json"]
    srs_files = [path for path in artifacts if path.suffix == ".srs"]
    if not json_files or not srs_files:
        print("ERROR: expected both JSON and SRS rule-set artifacts", file=sys.stderr)
        return 1

    errors = []
    for path in json_files:
        try:
            _validate_rule_json(path)
        except Exception as exc:
            errors.append(f"{path.name}: {exc}")

    missing_srs = sorted({path.stem for path in json_files} - {path.stem for path in srs_files})
    if missing_srs:
        errors.append("missing SRS output for JSON: " + ", ".join(missing_srs))

    with tempfile.TemporaryDirectory(prefix="singbox-verify-") as tmp:
        tmp_dir = Path(tmp)
        for path in srs_files:
            if path.stat().st_size == 0:
                errors.append(f"{path.name}: SRS file is empty")
                continue
            output_json = tmp_dir / f"{path.stem}.json"
            try:
                result = subprocess.run(
                    ["sing-box", "rule-set", "decompile", "--output", str(output_json), str(path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if result.returncode != 0:
                    raise RuntimeError(result.stderr.strip() or f"exit code {result.returncode}")
                if not output_json.is_file():
                    raise RuntimeError("decompile command produced no JSON output")
                _validate_rule_json(output_json, allow_compiled_version=True)
            except Exception as exc:
                errors.append(f"{path.name}: SRS parse/decompile failed: {exc}")

    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1

    print(f"Verified {len(json_files)} JSON and {len(srs_files)} parseable SRS artifacts in {output_dir}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=Path("singbox/dist"))
    args = parser.parse_args()
    return verify(args.output_dir)


if __name__ == "__main__":
    raise SystemExit(main())
