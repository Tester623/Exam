from __future__ import annotations

import asyncio
import random
import socket
import time
from typing import Sequence

from .models import PortProbe, ScanConfig, ScanMetrics, ScanResult
from .ports import normalize_ports


class AsyncPortScanner:
    def __init__(self, config: ScanConfig | None = None) -> None:
        self.config = config or ScanConfig()
        self._next_allowed_at = 0.0
        self._rate_lock = asyncio.Lock()

    async def scan(self, host: str, ports: Sequence[int]) -> ScanResult:
        started = time.perf_counter()
        metrics = ScanMetrics()

        try:
            valid_ports = normalize_ports(list(ports))
        except ValueError as exc:
            return ScanResult(
                target=host,
                resolved_ips=[],
                scanned_ports=0,
                protocols=["tcp"],
                probes=[],
                duration_sec=0.0,
                errors=[f"invalid ports: {exc}"],
                metrics=metrics,
            )

        try:
            infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
            addresses: list[str] = []
            seen: set[str] = set()
            for info in infos:
                ip = info[4][0]
                if not isinstance(ip, str):
                    continue
                if ip not in seen:
                    seen.add(ip)
                    addresses.append(ip)
        except OSError as exc:
            return ScanResult(
                target=host,
                resolved_ips=[],
                scanned_ports=len(valid_ports),
                protocols=["tcp"],
                probes=[],
                duration_sec=time.perf_counter() - started,
                errors=[f"failed to resolve host '{host}': {exc}"],
                metrics=metrics,
            )

        sem = asyncio.Semaphore(
            min(self.config.max_workers, (len(valid_ports) * len(addresses)) or 1)
        )
        tasks = [
            self._probe_with_retry(host, ip, port, sem)
            for port in valid_ports
            for ip in addresses
        ]
        raw_records = await asyncio.gather(*tasks)
        grouped: dict[int, list[tuple[PortProbe, int, int]]] = {}
        for probe, attempts, retries in raw_records:
            grouped.setdefault(probe.port, []).append((probe, attempts, retries))

        probes: list[PortProbe] = []
        for port in valid_ports:
            records = grouped.get(port, [])
            if not records:
                probes.append(
                    PortProbe(
                        target=host,
                        ip=None,
                        port=port,
                        protocol="tcp",
                        status="error",
                        error="no probe records collected",
                    )
                )
                continue
            probe, attempts, retries = self._aggregate_port_records(records)
            probes.append(probe)
            metrics.attempts_total += attempts
            metrics.retries_used += retries
        probes.sort(key=lambda p: p.port)

        for probe in probes:
            if probe.status == "open":
                metrics.open_total += 1
            elif probe.status == "closed":
                metrics.closed_total += 1
            elif probe.status == "open|filtered":
                metrics.filtered_total += 1
            elif probe.status == "error":
                metrics.errors_total += 1

        return ScanResult(
            target=host,
            resolved_ips=addresses,
            scanned_ports=len(valid_ports),
            protocols=["tcp"],
            probes=probes,
            duration_sec=time.perf_counter() - started,
            errors=[],
            metrics=metrics,
        )

    async def _probe_with_retry(
        self,
        host: str,
        ip: str,
        port: int,
        sem: asyncio.Semaphore,
    ) -> tuple[PortProbe, int, int]:
        attempts = self.config.retries + 1
        last_probe: PortProbe | None = None

        for attempt in range(attempts):
            probe = await self._probe_once(host, ip, port, sem)
            last_probe = probe
            if probe.status in {"open", "closed"}:
                return probe, attempt + 1, attempt

            if attempt < attempts - 1:
                delay = self.config.retry_backoff_sec * (2**attempt)
                delay += random.uniform(0.0, self.config.retry_jitter_sec)
                await asyncio.sleep(delay)

        return (
            last_probe
            or PortProbe(target=host, ip=ip, port=port, protocol="tcp", status="error"),
            attempts,
            max(attempts - 1, 0),
        )

    async def _probe_once(
        self, host: str, ip: str, port: int, sem: asyncio.Semaphore
    ) -> PortProbe:
        started = time.perf_counter()
        await self._wait_for_rate_limit()

        async with sem:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port), timeout=self.config.timeout
                )
                writer.close()
                await writer.wait_closed()
                return PortProbe(
                    target=host,
                    ip=ip,
                    port=port,
                    protocol="tcp",
                    status="open",
                    service=_service_name(port),
                    latency_ms=(time.perf_counter() - started) * 1000,
                )
            except ConnectionRefusedError:
                return PortProbe(
                    target=host,
                    ip=ip,
                    port=port,
                    protocol="tcp",
                    status="closed",
                    service=_service_name(port),
                    latency_ms=(time.perf_counter() - started) * 1000,
                )
            except asyncio.TimeoutError as exc:
                return PortProbe(
                    target=host,
                    ip=ip,
                    port=port,
                    protocol="tcp",
                    status="open|filtered",
                    service=_service_name(port),
                    latency_ms=(time.perf_counter() - started) * 1000,
                    error=str(exc),
                )
            except OSError as exc:
                return PortProbe(
                    target=host,
                    ip=ip,
                    port=port,
                    protocol="tcp",
                    status="error",
                    service=_service_name(port),
                    latency_ms=(time.perf_counter() - started) * 1000,
                    error=str(exc),
                )

    async def _wait_for_rate_limit(self) -> None:
        if self.config.rate_limit_per_sec <= 0:
            return
        interval = 1.0 / self.config.rate_limit_per_sec
        async with self._rate_lock:
            now = time.perf_counter()
            wait = self._next_allowed_at - now
            if wait > 0:
                await asyncio.sleep(wait)
                now = time.perf_counter()
            self._next_allowed_at = max(self._next_allowed_at, now) + interval

    @staticmethod
    def _aggregate_port_records(
        records: list[tuple[PortProbe, int, int]],
    ) -> tuple[PortProbe, int, int]:
        attempts_total = sum(item[1] for item in records)
        retries_total = sum(item[2] for item in records)

        def pick(status: str) -> PortProbe | None:
            matches = [probe for probe, _, _ in records if probe.status == status]
            if not matches:
                return None
            return min(matches, key=lambda item: item.latency_ms)

        chosen = (
            pick("open") or pick("closed") or pick("open|filtered") or pick("error")
        )
        if chosen is None:  # pragma: no cover
            chosen = records[0][0]
        return chosen, attempts_total, retries_total


def _service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"
