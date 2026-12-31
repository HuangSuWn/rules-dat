"""Honk GeoSite/GeoIP protobuf codecs and category merge helpers."""

import ipaddress
from pathlib import Path

import pbmini as pb
from geodata.constants import T_DOMAIN, T_FULL, T_KEYWORD, T_REGEX
from geodata.domains import clean_regex, dedup_domains
from shared.rule_engine import collapse_networks, normalize_domain


def output_category_code(code: str, *, geoip: bool = False) -> str:
    """Remove internal merge labels from final Honk category codes."""
    if code.lower().startswith("merged-"):
        code = code[len("merged-"):]
    if geoip and code.lower().endswith("-ip"):
        code = code[:-3]
    return code.lower()


def merge_geosite_categories(
    categories: list[tuple[str, list[tuple]]],
) -> dict[str, list[tuple[int, str, list[bytes]]]]:
    """Normalize final category names and merge two- or three-field entries."""
    merged: dict[str, dict[tuple[int, str], set[bytes]]] = {}
    for code, entries in categories:
        target = output_category_code(code)
        bucket = merged.setdefault(target, {})
        for entry in entries:
            if len(entry) == 2:
                kind, value = entry
                attrs = ()
            elif len(entry) == 3:
                kind, value, attrs = entry
            else:
                raise ValueError(
                    f"Invalid GeoSite entry in category {code!r}: expected 2 or 3 fields"
                )
            bucket.setdefault((kind, value), set()).update(attrs or ())
    return {
        code: [
            (kind, value, sorted(attrs))
            for (kind, value), attrs in sorted(entries.items())
        ]
        for code, entries in sorted(merged.items())
    }


def deduplicate_geosite_entries(
    entries: list[tuple[int, str, list[bytes]]],
) -> tuple[list[tuple[int, str, list[bytes]]], dict[str, int]]:
    """Deduplicate final GeoSite entries without merging different attribute sets.

    Attributes are part of a GeoSite entry's meaning. Only entries carrying the
    same attribute set may subsume one another through suffix matching.
    """
    attrs_by_entry: dict[tuple[int, str], set[bytes]] = {}
    invalid = 0

    for entry in entries:
        if len(entry) == 2:
            kind, raw_value = entry
            attrs = ()
        elif len(entry) == 3:
            kind, raw_value, attrs = entry
        else:
            raise ValueError("Invalid GeoSite entry: expected 2 or 3 fields")

        if not isinstance(raw_value, str):
            invalid += 1
            continue
        value = raw_value.strip()
        if kind in (T_DOMAIN, T_FULL):
            value = normalize_domain(value)
            if value is None:
                invalid += 1
                continue
        elif kind == T_REGEX:
            value = clean_regex(value)
            if value is None:
                invalid += 1
                continue
        elif kind == T_KEYWORD:
            value = value.lower()
            if not value:
                invalid += 1
                continue
        elif not value:
            invalid += 1
            continue

        attrs_by_entry.setdefault((kind, value), set()).update(attrs or ())

    # A parent suffix may only remove a child when both carry the same
    # attributes; otherwise attribute-filtered GeoSite lookups could lose data.
    groups: dict[tuple[bytes, ...], list[tuple[int, str]]] = {}
    for key, attrs in attrs_by_entry.items():
        groups.setdefault(tuple(sorted(attrs)), []).append(key)

    kept: dict[tuple[int, str], set[bytes]] = {}
    subsumed = 0
    for attrs, raw_items in groups.items():
        cleaned, stats = dedup_domains(raw_items)
        subsumed += stats["subsumed"]
        for key in cleaned:
            kept.setdefault(key, set()).update(attrs)

    result = [
        (kind, value, sorted(attrs))
        for (kind, value), attrs in sorted(kept.items())
    ]
    stats = {
        "raw": len(entries),
        "exact": len(attrs_by_entry),
        "invalid": invalid,
        "duplicate": len(entries) - invalid - len(attrs_by_entry),
        "subsumed": subsumed,
        "final": len(result),
    }
    return result, stats



def deduplicate_final_geosite_categories(
    mapping: dict[str, list[tuple[int, str, list[bytes]]]],
) -> tuple[list[str], dict[str, int]]:
    """Deduplicate each final GeoSite category and collect the original report totals."""
    report: list[str] = []
    totals = {
        "raw": 0, "exact": 0, "invalid": 0, "duplicate": 0,
        "subsumed": 0, "final": 0,
    }
    for code, entries in mapping.items():
        cleaned, stats = deduplicate_geosite_entries(entries)
        mapping[code] = cleaned
        for key in totals:
            totals[key] += stats[key]
        if stats["raw"] != stats["final"]:
            line = (
                f"  geosite/{code:20s}: raw={stats['raw']:7d} -> exact={stats['exact']:7d} "
                f"(invalid={stats['invalid']}, duplicate={stats['duplicate']}, "
                f"subsumed={stats['subsumed']}) -> final={stats['final']:7d}"
            )
            print(line)
            report.append(line.strip())
    return report, totals

def read_geosite(
    path: Path,
    categories: set[str] | None = None,
) -> dict[str, list[tuple[int, str, list[bytes]]]]:
    """Read GeoSite data, optionally decoding only the requested categories."""
    selected = (
        {output_category_code(code) for code in categories}
        if categories is not None else None
    )
    data = path.read_bytes()
    out: dict[str, list[tuple[int, str, list[bytes]]]] = {}
    for f, w, v in pb.iter_fields(data):
        if f != 1 or w != 2:
            continue
        fields = list(pb.iter_fields(v))
        code = next(
            (pb.decode_utf8(value) for field, _, value in fields if field == 1),
            None,
        )
        if not code or (selected is not None and output_category_code(code) not in selected):
            continue
        entries = []
        for f2, w2, v2 in fields:
            if f2 != 2 or w2 != 2:
                continue
            t, val = T_DOMAIN, None
            attrs = []
            for f3, w3, v3 in pb.iter_fields(v2):
                if f3 == 1:
                    t = v3
                elif f3 == 2:
                    val = pb.decode_utf8(v3)
                elif f3 == 3:
                    attrs.append(v3)
            if val is not None:
                entries.append((t, val, attrs))
        out.setdefault(code, []).extend(entries)
    return out


def write_geosite(path: Path, mapping: dict[str, list[tuple[int, str, list[bytes]]]]) -> None:
    parts = []
    for code, entries in mapping.items():
        dom_parts = []
        for t, val, attrs in entries:
            inner = pb.field_varint(1, t) + pb.field_bytes(2, val)
            for a in attrs:
                inner += pb.field_bytes(3, a)
            dom_parts.append(pb.field_bytes(2, inner))
        site = pb.field_bytes(1, code) + b"".join(dom_parts)
        parts.append(pb.field_bytes(1, site))
    path.write_bytes(b"".join(parts))


def read_geoip(
    path: Path,
    categories: set[str] | None = None,
) -> dict[str, list[tuple[bytes, int]]]:
    """Read GeoIP data, optionally decoding only the requested categories."""
    selected = (
        {output_category_code(code, geoip=True) for code in categories}
        if categories is not None else None
    )
    data = path.read_bytes()
    out: dict[str, list[tuple[bytes, int]]] = {}
    for f, w, v in pb.iter_fields(data):
        if f != 1 or w != 2:
            continue
        fields = list(pb.iter_fields(v))
        code = next(
            (pb.decode_utf8(value) for field, _, value in fields if field == 1),
            None,
        )
        if not code or (selected is not None and output_category_code(code, geoip=True) not in selected):
            continue
        cidrs = []
        for f2, w2, v2 in fields:
            if f2 != 2 or w2 != 2:
                continue
            ip = pref = None
            for f3, w3, v3 in pb.iter_fields(v2):
                if f3 == 1:
                    ip = v3
                elif f3 == 2:
                    pref = v3
            if ip is not None and pref is not None:
                cidrs.append((ip, pref))
        out.setdefault(code, []).extend(cidrs)
    return out


def _is_preaggregated_geoip(entries: list[tuple[bytes, int]]) -> bool:
    """Check in linear time whether packed CIDRs are already canonical/collapsed."""
    previous_key = None
    previous_network = None
    max_end_by_family: dict[int, int] = {}

    for raw_ip, prefix in entries:
        bits = len(raw_ip) * 8
        if bits not in (32, 128) or not isinstance(prefix, int) or not 0 <= prefix <= bits:
            raise ValueError(f"Invalid packed GeoIP network: {raw_ip!r}/{prefix}")

        start = int.from_bytes(raw_ip, "big")
        host_bits = bits - prefix
        if host_bits:
            host_mask = (1 << host_bits) - 1
            if start & host_mask:
                return False

        family = len(raw_ip)
        key = (family, start, prefix)
        if previous_key is not None and key < previous_key:
            return False

        size = 1 << host_bits
        end = start + size - 1
        previous_end = max_end_by_family.get(family)
        if previous_end is not None and start <= previous_end:
            return False

        if previous_network is not None:
            prev_family, prev_start, prev_prefix = previous_network
            if prev_family == family and prev_prefix == prefix:
                prev_size = 1 << (bits - prev_prefix)
                if prev_start + prev_size == start and prev_start % (2 * prev_size) == 0:
                    return False

        max_end_by_family[family] = end
        previous_key = key
        previous_network = (family, start, prefix)

    return True


def merge_geoip_categories(
    categories: list[tuple[str, list[tuple[bytes, int]]]],
) -> tuple[dict[str, list[tuple[bytes, int]]], int, int]:
    """Merge normalized GeoIP categories and collapse only buckets that need it.

    MetaCubeX GeoIP .dat categories are already compiled upstream. Locally
    generated/custom buckets are also pre-aggregated before reaching this
    function. A linear packed-CIDR check identifies those that can be reused;
    only multi-source, unsorted, overlapping, non-canonical or sibling buckets
    are passed through ipaddress.collapse_addresses again.
    """
    grouped: dict[str, list[tuple[bytes, int]]] = {}
    needs_collapse: set[str] = set()

    for source_code, entries in categories:
        target = output_category_code(source_code, geoip=True)
        current = grouped.setdefault(target, [])
        if current and entries:
            needs_collapse.add(target)
        current.extend(entries)

    output: dict[str, list[tuple[bytes, int]]] = {}
    collapsed_count = 0
    reused_count = 0
    for code, entries in grouped.items():
        if code not in needs_collapse and _is_preaggregated_geoip(entries):
            output[code] = entries
            reused_count += 1
            continue

        networks = (
            ipaddress.ip_network(
                (ipaddress.ip_address(raw_ip), prefix),
                strict=False,
            )
            for raw_ip, prefix in entries
        )
        collapsed = collapse_networks(networks)
        output[code] = [
            (network.network_address.packed, network.prefixlen)
            for network in collapsed
        ]
        collapsed_count += 1

    return output, collapsed_count, reused_count

def write_geoip(path: Path, mapping: dict[str, list[tuple[bytes, int]]]) -> None:
    parts = []
    for code, cidrs in mapping.items():
        cidr_parts = []
        for ip, pref in cidrs:
            cidr_parts.append(pb.field_bytes(2, pb.field_bytes(1, ip) + pb.field_varint(2, pref)))
        entry = pb.field_bytes(1, code) + b"".join(cidr_parts)
        parts.append(pb.field_bytes(1, entry))
    path.write_bytes(b"".join(parts))


def append_category_inventory(
    build_file: Path,
    geosite_path: Path,
    geoip_path: Path,
    *,
    geosite_counts: dict[str, int] | None = None,
    geoip_counts: dict[str, int] | None = None,
) -> None:
    """Append final category counts, reusing in-memory data when available."""
    if geosite_counts is None:
        geosite = read_geosite(geosite_path)
        geosite_counts = {code: len(entries) for code, entries in geosite.items()}
    if geoip_counts is None:
        geoip = read_geoip(geoip_path)
        geoip_counts = {code: len(entries) for code, entries in geoip.items()}

    lines = [
        "",
        "【最终分类统计】",
        f"geosite.dat：{len(geosite_counts):,} 个分类",
    ]
    for code, count in sorted(geosite_counts.items(), key=lambda item: item[0].casefold()):
        lines.append(f"  - {code}：{count:,}")
    lines.append(f"geoip.dat：{len(geoip_counts):,} 个分类")
    for code, count in sorted(geoip_counts.items(), key=lambda item: item[0].casefold()):
        lines.append(f"  - {code}：{count:,}")
    with build_file.open("a", encoding="utf-8") as stream:
        stream.write("\n".join(lines) + "\n")


def parse_attr_keys(attrs: list[bytes]) -> set[str]:
    keys = set()
    for a in attrs:
        for f, w, v in pb.iter_fields(a):
            if f == 1 and w == 2:
                keys.add(pb.decode_utf8(v).lower())
    return keys
