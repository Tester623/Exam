from __future__ import annotations

from .models import ScanConfig

PROFILE_PRESETS = ("quick", "balanced", "aggressive")


def config_from_profile(profile: str) -> ScanConfig:
    if profile == "quick":
        return ScanConfig(
            timeout=0.6,
            max_workers=800,
            per_host_limit=250,
            rate_limit_per_sec=5000.0,
            retries=0,
            retry_backoff_sec=0.05,
            retry_jitter_sec=0.02,
        )
    if profile == "balanced":
        return ScanConfig(
            timeout=1.0,
            max_workers=400,
            per_host_limit=120,
            rate_limit_per_sec=1500.0,
            retries=1,
            retry_backoff_sec=0.15,
            retry_jitter_sec=0.05,
        )
    if profile == "aggressive":
        return ScanConfig(
            timeout=0.4,
            max_workers=1500,
            per_host_limit=400,
            rate_limit_per_sec=12000.0,
            retries=0,
            retry_backoff_sec=0.03,
            retry_jitter_sec=0.01,
        )
    raise ValueError(f"unknown profile '{profile}'")


def apply_overrides(base: ScanConfig, **overrides: object) -> ScanConfig:
    def pick_float(name: str, fallback: float) -> float:
        value = overrides.get(name, fallback)
        if isinstance(value, (int, float)):
            return float(value)
        return fallback

    def pick_int(name: str, fallback: int) -> int:
        value = overrides.get(name, fallback)
        if isinstance(value, (int, float)):
            return int(value)
        return fallback

    def pick_bool(name: str, fallback: bool) -> bool:
        value = overrides.get(name, fallback)
        if isinstance(value, bool):
            return value
        return fallback

    return ScanConfig(
        timeout=pick_float("timeout", base.timeout),
        max_workers=pick_int("max_workers", base.max_workers),
        per_host_limit=pick_int("per_host_limit", base.per_host_limit),
        retries=pick_int("retries", base.retries),
        retry_backoff_sec=pick_float("retry_backoff_sec", base.retry_backoff_sec),
        retry_jitter_sec=pick_float("retry_jitter_sec", base.retry_jitter_sec),
        rate_limit_per_sec=pick_float("rate_limit_per_sec", base.rate_limit_per_sec),
        show_errors=pick_bool("show_errors", base.show_errors),
        verbose=pick_bool("verbose", base.verbose),
        banner_grab=pick_bool("banner_grab", base.banner_grab),
        tls_probe=pick_bool("tls_probe", base.tls_probe),
    )
