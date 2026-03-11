from __future__ import annotations

import json
from datetime import datetime, timezone

from .models import ScanConfig, ScanResult


def build_snapshot(
    results: list[ScanResult],
    *,
    engine: str,
    profile: str,
    targets_count: int,
    ports_count: int,
    config: ScanConfig,
) -> dict[str, object]:
    total_duration = sum(r.duration_sec for r in results)
    total_open = sum(r.metrics.open_total for r in results)
    total_closed = sum(r.metrics.closed_total for r in results)
    total_filtered = sum(r.metrics.filtered_total for r in results)
    total_errors = sum(r.metrics.errors_total for r in results)
    total_attempts = sum(r.metrics.attempts_total for r in results)

    probes_total = max(1, targets_count * ports_count)
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "engine": engine,
        "profile": profile,
        "targets_count": targets_count,
        "ports_count": ports_count,
        "probes_total": probes_total,
        "duration_total_sec": round(total_duration, 6),
        "probes_per_sec": round(probes_total / max(total_duration, 1e-6), 3),
        "open_total": total_open,
        "closed_total": total_closed,
        "filtered_total": total_filtered,
        "errors_total": total_errors,
        "attempts_total": total_attempts,
        "config": {
            "timeout": config.timeout,
            "max_workers": config.max_workers,
            "per_host_limit": config.per_host_limit,
            "rate_limit_per_sec": config.rate_limit_per_sec,
            "retries": config.retries,
            "retry_backoff_sec": config.retry_backoff_sec,
            "retry_jitter_sec": config.retry_jitter_sec,
        },
    }


def append_snapshot(path: str, snapshot: dict[str, object]) -> None:
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(snapshot, ensure_ascii=True) + "\n")
