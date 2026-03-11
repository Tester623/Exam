from __future__ import annotations

import socket
from dataclasses import dataclass
from typing import Iterable

DEFAULT_DISCOVERY_PORTS = (80, 443, 22)


@dataclass
class DiscoveryResult:
    reachable: bool
    confidence: str
    reason: str


def discover_host(
    host: str,
    *,
    timeout: float,
    ports: Iterable[int] = DEFAULT_DISCOVERY_PORTS,
    strategy: str = "hybrid",
) -> DiscoveryResult:
    """Best-effort host discovery with dns-only/tcp/hybrid strategies."""
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except OSError:
        return DiscoveryResult(
            reachable=False,
            confidence="none",
            reason="resolve_failed",
        )

    addresses = []
    seen = set()
    for family, _, _, _, sockaddr in infos:
        ip = sockaddr[0]
        key = (family, ip)
        if key not in seen:
            seen.add(key)
            addresses.append(key)

    if not addresses:
        return DiscoveryResult(
            reachable=False,
            confidence="none",
            reason="no_addresses",
        )

    if strategy == "dns-only":
        return DiscoveryResult(
            reachable=True,
            confidence="low",
            reason="dns_resolved",
        )

    for family, ip in addresses:
        for port in ports:
            try:
                with socket.socket(family, socket.SOCK_STREAM) as sock:
                    sock.settimeout(timeout)
                    code = sock.connect_ex((ip, int(port)))
                if code == 0:
                    return DiscoveryResult(
                        reachable=True,
                        confidence="high",
                        reason="tcp_connect_open",
                    )
            except OSError:
                continue

    if strategy == "hybrid":
        return DiscoveryResult(
            reachable=True,
            confidence="low",
            reason="dns_only_fallback",
        )

    return DiscoveryResult(
        reachable=False,
        confidence="low",
        reason="no_open_discovery_ports",
    )
