from __future__ import annotations

import ipaddress
from typing import Iterator


def expand_targets(target: str, *, max_addresses: int = 65536) -> list[str]:
    """Return host list from host/ip/cidr."""
    return list(iter_targets(target, max_addresses=max_addresses))


def estimate_target_count(target: str) -> int:
    value = target.strip()
    if not value:
        raise ValueError("target must be non-empty")

    if "/" not in value:
        return 1

    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise ValueError(f"invalid CIDR target '{value}'") from exc

    if network.num_addresses <= 2:
        return int(network.num_addresses)
    return int(network.num_addresses - 2)


def iter_targets(target: str, *, max_addresses: int = 65536) -> Iterator[str]:
    """Yield targets lazily from host/ip/cidr input."""
    value = target.strip()
    if not value:
        raise ValueError("target must be non-empty")

    if "/" not in value:
        yield value
        return

    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise ValueError(f"invalid CIDR target '{value}'") from exc

    count = estimate_target_count(value)
    if count > max_addresses:
        raise ValueError(f"CIDR too large; max {max_addresses} addresses")

    if network.num_addresses <= 2:
        for ip in network:
            yield str(ip)
        return

    for ip in network.hosts():
        yield str(ip)
