from __future__ import annotations

import errno
import os
import random
import socket
import ssl
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Sequence

from .models import (
    PortProbe,
    ProbeStatus,
    Protocol,
    ScanConfig,
    ScanMetrics,
    ScanResult,
)
from .ports import normalize_ports


class PortScanner:
    def __init__(self, config: ScanConfig | None = None) -> None:
        self.config = config or ScanConfig()
        self._rate_lock = threading.Lock()
        self._next_allowed_at = 0.0
        self._host_semaphores: dict[str, threading.Semaphore] = {}
        self._host_sem_lock = threading.Lock()

    def scan(
        self,
        host: str,
        ports: Sequence[int],
        protocols: Sequence[Protocol] = ("tcp",),
    ) -> ScanResult:
        started = time.perf_counter()
        errors: list[str] = []
        metrics = ScanMetrics()

        if not isinstance(host, str) or not host.strip():
            message = f"invalid host value: {host!r}"
            self._log_error(message)
            return ScanResult(
                target=str(host),
                resolved_ips=[],
                scanned_ports=0,
                protocols=list(protocols),
                probes=[],
                duration_sec=0.0,
                errors=[message],
                metrics=metrics,
            )

        try:
            valid_ports = normalize_ports(list(ports))
        except ValueError as exc:
            message = f"invalid ports: {exc}"
            self._log_error(message)
            return ScanResult(
                target=host,
                resolved_ips=[],
                scanned_ports=0,
                protocols=list(protocols),
                probes=[],
                duration_sec=0.0,
                errors=[message],
                metrics=metrics,
            )

        if not valid_ports:
            return ScanResult(
                target=host,
                resolved_ips=[],
                scanned_ports=0,
                protocols=list(protocols),
                probes=[],
                duration_sec=0.0,
                errors=[],
                metrics=metrics,
            )

        try:
            addresses = self._resolve_target(host)
            resolved_ips = [ip for _, ip in addresses]
        except socket.gaierror as exc:
            message = f"failed to resolve host '{host}': {exc}"
            errors.append(message)
            self._log_error(message)
            resolved_ips = []
            addresses = []

        probes: list[PortProbe] = []
        if addresses:
            worker_count = max(
                1,
                min(
                    self.config.max_workers,
                    len(valid_ports) * len(protocols) * len(addresses),
                ),
            )
            with ThreadPoolExecutor(max_workers=worker_count) as executor:
                future_map = {}
                for protocol in protocols:
                    for port in valid_ports:
                        for family, ip in addresses:
                            future = executor.submit(
                                self._probe_with_retries,
                                host,
                                ip,
                                family,
                                port,
                                protocol,
                            )
                            future_map[future] = (port, protocol, ip)

                grouped: dict[
                    tuple[Protocol, int], list[tuple[PortProbe, int, int]]
                ] = {}
                for future in as_completed(future_map):
                    port, protocol, ip = future_map[future]
                    try:
                        probe, attempts_used, retries_used = future.result()
                    except Exception as exc:  # pragma: no cover
                        message = (
                            f"unexpected error while scanning {host}:{port}/{protocol} "
                            f"(ip={ip}): {exc}"
                        )
                        errors.append(message)
                        self._log_error(message)
                        metrics.errors_total += 1
                        continue

                    grouped.setdefault((protocol, port), []).append(
                        (probe, attempts_used, retries_used)
                    )

                for protocol in protocols:
                    for port in valid_ports:
                        records = grouped.get((protocol, port), [])
                        if not records:
                            probe = PortProbe(
                                target=host,
                                ip=None,
                                port=port,
                                protocol=protocol,
                                status="error",
                                error="no probe records collected",
                            )
                            probes.append(probe)
                            errors.append(
                                f"{host}:{port}/{protocol}: no probe records collected"
                            )
                            continue

                        probe, attempts_used, retries_used = (
                            self._aggregate_port_records(records)
                        )
                        probes.append(probe)
                        metrics.attempts_total += attempts_used
                        metrics.retries_used += retries_used
                        if probe.status == "error" and probe.error:
                            errors.append(
                                f"{host}:{probe.port}/{probe.protocol}: {probe.error}"
                            )
                            self._log_verbose(
                                f"probe failed {host}:{probe.port}/{probe.protocol}: {probe.error}"
                            )

        duration = time.perf_counter() - started
        probes.sort(key=lambda item: (item.protocol, item.port, item.ip or ""))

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
            resolved_ips=sorted(set(resolved_ips)),
            scanned_ports=len(valid_ports),
            protocols=list(protocols),
            probes=probes,
            duration_sec=duration,
            errors=errors,
            metrics=metrics,
        )

    def scan_port(self, host: str, port: int) -> bool:
        result = self.scan(host, [port], protocols=("tcp",))
        return any(
            p.status == "open" and p.port == port and p.protocol == "tcp"
            for p in result.probes
        )

    def _probe_with_retries(
        self,
        host: str,
        ip: str,
        family: int,
        port: int,
        protocol: Protocol,
    ) -> tuple[PortProbe, int, int]:
        total_attempts = self.config.retries + 1
        last_probe: PortProbe | None = None

        for attempt in range(total_attempts):
            probe = self._probe_once(host, ip, family, port, protocol)
            last_probe = probe

            if probe.status in {"open", "closed", "open|filtered"}:
                return probe, attempt + 1, attempt

            if attempt < total_attempts - 1:
                base = self.config.retry_backoff_sec * (2**attempt)
                jitter = random.uniform(0.0, self.config.retry_jitter_sec)
                time.sleep(base + jitter)

        if last_probe is None:  # pragma: no cover
            last_probe = PortProbe(
                target=host,
                ip=ip,
                port=port,
                protocol=protocol,
                status="error",
                error="unknown probe error",
            )

        return last_probe, total_attempts, max(total_attempts - 1, 0)

    def _probe_once(
        self,
        host: str,
        ip: str,
        family: int,
        port: int,
        protocol: Protocol,
    ) -> PortProbe:
        self._wait_for_rate_limit()
        sem = self._get_host_semaphore(host)
        started = time.perf_counter()

        with sem:
            if protocol == "tcp":
                return self._probe_tcp(host, ip, family, port, started)
            return self._probe_udp(host, ip, family, port, started)

    def _probe_tcp(
        self, host: str, ip: str, family: int, port: int, started: float
    ) -> PortProbe:
        try:
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.config.timeout)
                code = sock.connect_ex((ip, port))
                latency_ms = (time.perf_counter() - started) * 1000

                if code != 0:
                    status, error = self._classify_connect_code(code)
                    return PortProbe(
                        target=host,
                        ip=ip,
                        port=port,
                        protocol="tcp",
                        status=status,
                        service=self._service_name(port, "tcp"),
                        latency_ms=latency_ms,
                        error=error,
                    )

                banner = self._grab_banner(sock) if self.config.banner_grab else None
                tls = None
                if self.config.tls_probe and port in {443, 8443, 9443}:
                    tls = self._probe_tls(host, ip, port, family)

                return PortProbe(
                    target=host,
                    ip=ip,
                    port=port,
                    protocol="tcp",
                    status="open",
                    service=self._service_name(port, "tcp"),
                    latency_ms=latency_ms,
                    banner=banner,
                    tls=tls,
                )
        except (socket.timeout, OSError) as exc:
            latency_ms = (time.perf_counter() - started) * 1000
            return PortProbe(
                target=host,
                ip=ip,
                port=port,
                protocol="tcp",
                status="error",
                service=self._service_name(port, "tcp"),
                latency_ms=latency_ms,
                error=str(exc),
            )

    @staticmethod
    def _classify_connect_code(code: int) -> tuple[ProbeStatus, str | None]:
        closed_codes = {
            errno.ECONNREFUSED,
            errno.ECONNRESET,
            errno.ENOTCONN,
        }
        filtered_codes = {errno.ETIMEDOUT}
        error_codes = {
            errno.EHOSTUNREACH,
            errno.ENETUNREACH,
            errno.EHOSTDOWN,
            errno.ENETDOWN,
            errno.EADDRNOTAVAIL,
            errno.EACCES,
            errno.EPERM,
        }

        if code in closed_codes:
            return ("closed", None)
        if code in filtered_codes:
            return ("open|filtered", os.strerror(code))
        if code in error_codes:
            return ("error", os.strerror(code))
        return ("closed", os.strerror(code))

    def _probe_udp(
        self, host: str, ip: str, family: int, port: int, started: float
    ) -> PortProbe:
        service = self._service_name(port, "udp")
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.settimeout(self.config.timeout)
                sock.connect((ip, port))
                sock.send(b"\x00")
                try:
                    _ = sock.recv(1024)
                    status: ProbeStatus = "open"
                except socket.timeout:
                    status = "open|filtered"
                except OSError as exc:
                    return PortProbe(
                        target=host,
                        ip=ip,
                        port=port,
                        protocol="udp",
                        status="closed",
                        service=service,
                        latency_ms=(time.perf_counter() - started) * 1000,
                        error=str(exc),
                    )

                return PortProbe(
                    target=host,
                    ip=ip,
                    port=port,
                    protocol="udp",
                    status=status,
                    service=service,
                    latency_ms=(time.perf_counter() - started) * 1000,
                )
        except OSError as exc:
            return PortProbe(
                target=host,
                ip=ip,
                port=port,
                protocol="udp",
                status="error",
                service=service,
                latency_ms=(time.perf_counter() - started) * 1000,
                error=str(exc),
            )

    def _wait_for_rate_limit(self) -> None:
        if self.config.rate_limit_per_sec <= 0:
            return

        interval = 1.0 / self.config.rate_limit_per_sec
        with self._rate_lock:
            now = time.perf_counter()
            wait = self._next_allowed_at - now
            if wait > 0:
                time.sleep(wait)
                now = time.perf_counter()
            self._next_allowed_at = max(self._next_allowed_at, now) + interval

    def _get_host_semaphore(self, host: str) -> threading.Semaphore:
        with self._host_sem_lock:
            sem = self._host_semaphores.get(host)
            if sem is None:
                sem = threading.Semaphore(self.config.per_host_limit)
                self._host_semaphores[host] = sem
            return sem

    def _resolve_target(self, host: str) -> list[tuple[int, str]]:
        infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        addresses: list[tuple[int, str]] = []
        seen: set[tuple[int, str]] = set()
        for family, _, _, _, sockaddr in infos:
            ip = sockaddr[0]
            if not isinstance(ip, str):
                continue
            key = (int(family), ip)
            if key not in seen:
                seen.add(key)
                addresses.append(key)
        return addresses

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

    def _log_error(self, message: str) -> None:
        if self.config.show_errors:
            print(f"[scanner] {message}", file=sys.stderr)

    def _log_verbose(self, message: str) -> None:
        if self.config.verbose:
            print(f"[debug] {message}", file=sys.stderr)

    @staticmethod
    def _service_name(port: int, protocol: str) -> str:
        try:
            return socket.getservbyport(port, protocol)
        except OSError:
            return "unknown"

    def _grab_banner(self, sock: socket.socket) -> str | None:
        try:
            sock.settimeout(min(self.config.timeout, 0.3))
            data = sock.recv(128)
            if not data:
                return None
            return data.decode("utf-8", errors="ignore").strip()[:120] or None
        except OSError:
            return None

    def _probe_tls(self, host: str, ip: str, port: int, family: int) -> str | None:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            with socket.socket(family, socket.SOCK_STREAM) as raw:
                raw.settimeout(self.config.timeout)
                raw.connect((ip, port))
                with context.wrap_socket(raw, server_hostname=host) as tls_sock:
                    return tls_sock.version() or "TLS"
        except OSError:
            return None


def scan_port(host: str, port: int, timeout: float = 1.0) -> bool:
    scanner = PortScanner(ScanConfig(timeout=timeout, max_workers=1, show_errors=True))
    return scanner.scan_port(host, port)


def scan_ports(
    host: str,
    ports: Sequence[int],
    timeout: float = 1.0,
    max_workers: int = 200,
) -> list[int]:
    scanner = PortScanner(
        ScanConfig(timeout=timeout, max_workers=max_workers, show_errors=True)
    )
    result = scanner.scan(host, ports, protocols=("tcp",))
    return [item.port for item in result.open_ports]
