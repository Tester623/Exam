from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

Protocol = Literal["tcp", "udp"]
ProbeStatus = Literal["open", "closed", "open|filtered", "error"]


@dataclass
class ScanConfig:
    timeout: float = 1.0
    max_workers: int = 200
    per_host_limit: int = 100
    retries: int = 0
    retry_backoff_sec: float = 0.15
    retry_jitter_sec: float = 0.05
    rate_limit_per_sec: float = 0.0
    show_errors: bool = True
    verbose: bool = False
    banner_grab: bool = False
    tls_probe: bool = False

    def __post_init__(self) -> None:
        if self.timeout <= 0:
            raise ValueError("timeout must be > 0")
        if self.max_workers <= 0:
            raise ValueError("max_workers must be > 0")
        if self.per_host_limit <= 0:
            raise ValueError("per_host_limit must be > 0")
        if self.retries < 0:
            raise ValueError("retries must be >= 0")
        if self.retry_backoff_sec < 0:
            raise ValueError("retry_backoff_sec must be >= 0")
        if self.retry_jitter_sec < 0:
            raise ValueError("retry_jitter_sec must be >= 0")
        if self.rate_limit_per_sec < 0:
            raise ValueError("rate_limit_per_sec must be >= 0")


@dataclass
class PortProbe:
    target: str
    ip: str | None
    port: int
    protocol: Protocol
    status: ProbeStatus
    service: str = "unknown"
    latency_ms: float = 0.0
    banner: str | None = None
    tls: str | None = None
    error: str | None = None


@dataclass
class ScanMetrics:
    attempts_total: int = 0
    retries_used: int = 0
    errors_total: int = 0
    open_total: int = 0
    closed_total: int = 0
    filtered_total: int = 0


@dataclass
class ScanResult:
    target: str
    resolved_ips: list[str]
    scanned_ports: int
    protocols: list[Protocol]
    probes: list[PortProbe] = field(default_factory=list)
    duration_sec: float = 0.0
    errors: list[str] = field(default_factory=list)
    metrics: ScanMetrics = field(default_factory=ScanMetrics)

    @property
    def open_ports(self) -> list[PortProbe]:
        return [p for p in self.probes if p.status == "open"]
