"""GeoIP bucket aggregation and reporting."""

from dataclasses import dataclass
import ipaddress

from geodata.codec import output_category_code
from geodata.network import collapse_cidrs


@dataclass
class IpBucketState:
    """Mutable GeoIP results shared across bucket builds."""

    merged_ips: dict[str, list[tuple[bytes, int]]]
    ip_report: list[str]
    ip_bucket_stats: dict[str, dict[str, int]]


def build_ip_bucket(
    code: str,
    raw_cidrs: list[str],
    public_only: bool = True,
    excl_v4: list[ipaddress.IPv4Network] | None = None,
    excl_v6: list[ipaddress.IPv6Network] | None = None,
    *,
    state: IpBucketState,
) -> tuple[list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    """Build one GeoIP bucket while preserving its original report format."""
    packed, c4, c6, stats = collapse_cidrs(
        raw_cidrs, public_only, excl_v4, excl_v6
    )
    state.merged_ips[code] = packed
    state.ip_bucket_stats[code] = stats
    display_code = output_category_code(code, geoip=True)
    line = (
        f"  {display_code:22s}: "
        f"IPv4 {stats['raw_v4']:,}→{stats['aggregated_v4']:,}→{stats['col_v4']:,}, "
        f"IPv6 {stats['raw_v6']:,}→{stats['aggregated_v6']:,}→{stats['col_v6']:,} "
        f"(无效/非公网={stats['dropped']}, 特殊网段命中={stats['special_excluded']}, "
        f"海外冲突命中={stats['excluded']})"
    )
    print(line)
    state.ip_report.append(line.strip())
    return c4, c6
