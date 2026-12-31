"""IP/CIDR filtering, subtraction, and aggregation helpers."""

import ipaddress

from geodata.constants import EXTRA_NON_PUBLIC_V4
from shared.rule_engine import collapse_networks


def is_public_net(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    if (
        net.is_private
        or net.is_loopback
        or net.is_link_local
        or net.is_multicast
        or net.is_unspecified
        or net.is_reserved
    ):
        return False
    return True


def subtract_networks(
    base_nets: list[ipaddress.IPv4Network] | list[ipaddress.IPv6Network],
    excl_nets: list[ipaddress.IPv4Network] | list[ipaddress.IPv6Network],
) -> tuple[list, int]:
    """O(N+M) 排序双指针区间差集，从已聚合的 base_nets 中精确扣减 excl_nets 重叠部分。"""
    if not base_nets or not excl_nets:
        return base_nets, 0
    cls = ipaddress.IPv4Address if base_nets[0].version == 4 else ipaddress.IPv6Address
    ex_intervals = [(int(e.network_address), int(e.broadcast_address)) for e in excl_nets]
    ex_intervals.sort()
    j = 0
    m = len(ex_intervals)
    out = []
    hits = 0
    for net in base_nets:
        a, b = int(net.network_address), int(net.broadcast_address)
        while j < m and ex_intervals[j][1] < a:
            j += 1
        k = j
        cur = a
        had_hit = False
        while k < m and ex_intervals[k][0] <= b:
            ea, eb = ex_intervals[k]
            had_hit = True
            if ea > cur:
                out.extend(ipaddress.summarize_address_range(cls(cur), cls(ea - 1)))
            if eb + 1 > cur:
                cur = eb + 1
            if cur > b:
                break
            k += 1
        if had_hit:
            hits += 1
            if cur <= b:
                out.extend(ipaddress.summarize_address_range(cls(cur), cls(b)))
        else:
            out.append(net)
    return list(ipaddress.collapse_addresses(out)) if out else [], hits


def collapse_cidrs(
    raw_cidrs: list[str],
    public_only: bool = True,
    exclude_v4: list[ipaddress.IPv4Network] | None = None,
    exclude_v6: list[ipaddress.IPv6Network] | None = None,
) -> tuple[list[tuple[bytes, int]], list[ipaddress.IPv4Network], list[ipaddress.IPv6Network], dict[str, int]]:
    v4: list[ipaddress.IPv4Network] = []
    v6: list[ipaddress.IPv6Network] = []
    dropped = 0
    for s in raw_cidrs:
        try:
            n = ipaddress.ip_network(s.strip(), strict=False)
        except ValueError:
            dropped += 1
            continue
        if public_only and not is_public_net(n):
            dropped += 1
            continue
        if n.version == 4:
            v4.append(n)
        else:
            v6.append(n)

    raw_v4, raw_v6 = len(v4), len(v6)
    col_v4 = [net for net in collapse_networks(v4) if net.version == 4]
    col_v6 = [net for net in collapse_networks(v6) if net.version == 6]
    aggregated_v4, aggregated_v6 = len(col_v4), len(col_v6)

    # Remove only the CGNAT/FakeIP address portions, not an entire larger
    # source CIDR that happens to overlap one of these special-purpose ranges.
    special_hits = 0
    if public_only and col_v4:
        col_v4, special_hits = subtract_networks(col_v4, EXTRA_NON_PUBLIC_V4)

    ex_hits = special_hits
    if exclude_v4 and col_v4:
        col_v4, h4 = subtract_networks(col_v4, exclude_v4)
        ex_hits += h4
    if exclude_v6 and col_v6:
        col_v6, h6 = subtract_networks(col_v6, exclude_v6)
        ex_hits += h6

    packed = [(n.network_address.packed, n.prefixlen) for n in col_v4] + [
        (n.network_address.packed, n.prefixlen) for n in col_v6
    ]
    stats = {
        # raw_* are valid public input CIDR rows before aggregation.
        # aggregated_* are merged CIDR counts before protected-range subtraction.
        "raw_v4": raw_v4,
        "raw_v6": raw_v6,
        "aggregated_v4": aggregated_v4,
        "aggregated_v6": aggregated_v6,
        "col_v4": len(col_v4),
        "col_v6": len(col_v6),
        "dropped": dropped,
        "special_excluded": special_hits,
        "excluded": ex_hits - special_hits,
    }
    return packed, col_v4, col_v6, stats
