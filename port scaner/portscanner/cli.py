from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict
from typing import Iterable, cast

from .async_scanner import AsyncPortScanner
from .benchmark import append_snapshot, build_snapshot
from .checkpoint import CheckpointStore
from .discovery import discover_host
from .models import Protocol, ScanConfig, ScanResult
from .ports import exclude_ports, load_ports_file, parse_ports, top_ports
from .profiles import apply_overrides, config_from_profile
from .progress import ProgressPrinter
from .report import print_open_ports_report, render_csv_rows
from .scanner import PortScanner
from .targets import estimate_target_count, iter_targets

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_RUNTIME = 3
EXIT_NO_TARGETS = 4
EXIT_INTERRUPTED = 130


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="port_scanner",
        description="Fast TCP/UDP port scanner (parallel, multi-target, report-first).",
    )
    parser.add_argument("target", help="Target host/IP or CIDR (e.g. 192.168.1.0/24)")
    parser.add_argument(
        "ports", nargs="?", default=None, help="Ports list/ranges: 22,80,443"
    )

    parser.add_argument(
        "--ports-file", help="File with ports/ranges, one item per line"
    )
    parser.add_argument(
        "--top-ports", type=int, default=0, help="Use top N common ports"
    )
    parser.add_argument("--exclude-ports", default="", help="Exclude ports/ranges")

    parser.add_argument("--protocol", choices=["tcp", "udp", "both"], default="tcp")
    parser.add_argument("--engine", choices=["thread", "async"], default="thread")
    parser.add_argument(
        "--profile", choices=["quick", "balanced", "aggressive"], default="balanced"
    )

    parser.add_argument("--timeout", type=float, default=None)
    parser.add_argument("--workers", type=int, default=None)
    parser.add_argument("--per-host-limit", type=int, default=None)
    parser.add_argument(
        "--rate-limit", type=float, default=None, help="Probes per second"
    )
    parser.add_argument("--retries", type=int, default=None)
    parser.add_argument("--retry-backoff", type=float, default=None)
    parser.add_argument("--retry-jitter", type=float, default=None)
    parser.add_argument("--target-workers", type=int, default=4)
    parser.add_argument("--target-chunk-size", type=int, default=1024)
    parser.add_argument("--max-targets", type=int, default=65536)

    parser.add_argument(
        "--banner", action="store_true", help="Try to read service banner"
    )
    parser.add_argument(
        "--tls-probe", action="store_true", help="Try TLS handshake on TLS ports"
    )

    parser.add_argument("--quiet-errors", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--debug", action="store_true")
    parser.add_argument("--log-format", choices=["text", "json"], default="text")

    parser.add_argument(
        "--progress", action="store_true", help="Show target-level progress"
    )
    parser.add_argument(
        "--discover-hosts", action="store_true", help="Probe host liveness before scan"
    )
    parser.add_argument(
        "--discover-mode",
        choices=["soft", "strict"],
        default="soft",
        help="soft=warn only, strict=skip unreachable hosts",
    )
    parser.add_argument(
        "--discover-timeout",
        type=float,
        default=0.35,
        help="Timeout per host-discovery connect (seconds)",
    )
    parser.add_argument(
        "--discover-ports",
        default="80,443,22",
        help="Ports for host discovery probes",
    )
    parser.add_argument(
        "--discover-strategy",
        choices=["dns-only", "tcp", "hybrid"],
        default="hybrid",
        help="Host discovery strategy",
    )

    parser.add_argument(
        "--checkpoint-file", metavar="FILE", help="Path to checkpoint state file"
    )
    parser.add_argument(
        "--resume", action="store_true", help="Skip targets already in checkpoint"
    )

    parser.add_argument("--json", metavar="FILE", help="Write full results to JSON")
    parser.add_argument("--csv", metavar="FILE", help="Write raw probes to CSV")
    parser.add_argument("--summary-json", metavar="FILE", help="Write summary JSON")
    parser.add_argument(
        "--benchmark-file", metavar="FILE", help="Append benchmark snapshot JSONL"
    )

    parser.add_argument(
        "--consent-file",
        help="Path to authorization file containing 'I_HAVE_AUTHORIZATION'",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    _emit_event(
        args.log_format,
        "notice",
        "Scan only systems you own or are authorized to test.",
    )

    try:
        ports = _resolve_ports(
            args.ports, args.ports_file, args.top_ports, args.exclude_ports
        )
        target_count = estimate_target_count(args.target)
        _validate_consent(args.consent_file, target_count)
        protocols = _resolve_protocols(args.protocol)
        config = _resolve_config(args)
        run_fingerprint = _build_run_fingerprint(
            ports=ports,
            protocols=protocols,
            engine=args.engine,
            profile=args.profile,
            config=config,
        )
        target_workers = _resolve_target_workers(args.target_workers)
        target_chunk_size = _resolve_target_chunk_size(args.target_chunk_size)
        if args.max_targets <= 0:
            raise ValueError("max-targets must be > 0")
        discover_ports = parse_ports(args.discover_ports)
        if args.discover_timeout <= 0:
            raise ValueError("discover-timeout must be > 0")
    except ValueError as exc:
        _emit_event(args.log_format, "error", f"{exc}")
        return EXIT_USAGE

    target_stream = iter_targets(args.target, max_addresses=args.max_targets)

    checkpoint = CheckpointStore(args.checkpoint_file) if args.checkpoint_file else None
    completed_before: set[str] = set()
    if checkpoint and args.resume:
        completed_before, fingerprint_mismatch = _load_checkpoint_completed(
            checkpoint, run_fingerprint=run_fingerprint
        )
        if fingerprint_mismatch:
            _emit_event(
                args.log_format,
                "resume",
                "checkpoint fingerprint mismatch, starting fresh",
                mismatch=True,
            )
    skipped_by_resume = min(len(completed_before), target_count)
    if args.resume and skipped_by_resume:
        _emit_event(
            args.log_format,
            "resume",
            f"skipping {skipped_by_resume} completed target(s)",
            skipped=skipped_by_resume,
        )

    discovery_failed: set[str] = set()
    interrupted = False
    results: list[ScanResult] = []
    scanned_targets = 0
    try:
        completed_runtime = set(completed_before)
        for chunk in _iter_chunks(target_stream, target_chunk_size):
            scan_targets = [
                target for target in chunk if target not in completed_runtime
            ]
            if not scan_targets:
                continue

            if args.discover_hosts:
                scan_targets, discovery_failed_chunk = _filter_reachable_targets(
                    scan_targets,
                    timeout=args.discover_timeout,
                    ports=discover_ports,
                    show_progress=args.progress,
                    mode=args.discover_mode,
                    strategy=args.discover_strategy,
                )
                discovery_failed.update(discovery_failed_chunk)
                if discovery_failed_chunk:
                    if args.discover_mode == "strict":
                        _emit_event(
                            args.log_format,
                            "discovery",
                            f"skipped unreachable targets: {len(discovery_failed_chunk)}",
                            skipped=len(discovery_failed_chunk),
                            mode=args.discover_mode,
                            strategy=args.discover_strategy,
                        )
                    else:
                        _emit_event(
                            args.log_format,
                            "discovery",
                            (
                                "unreachable targets detected "
                                f"(soft mode, scanning anyway): {len(discovery_failed_chunk)}"
                            ),
                            unreachable=len(discovery_failed_chunk),
                            mode=args.discover_mode,
                            strategy=args.discover_strategy,
                        )
                if args.discover_mode == "strict" and not scan_targets:
                    continue

            if not scan_targets:
                continue

            chunk_results, chunk_interrupted = _scan_targets(
                targets=scan_targets,
                ports=ports,
                protocols=protocols,
                engine=args.engine,
                config=config,
                target_workers=target_workers,
                show_progress=args.progress,
                checkpoint=checkpoint,
                completed_before=completed_runtime,
                run_fingerprint=run_fingerprint,
            )
            results.extend(chunk_results)
            scanned_targets += len(chunk_results)
            completed_runtime.update(result.target for result in chunk_results)
            if chunk_interrupted:
                interrupted = True
                break
    except KeyboardInterrupt:
        if checkpoint:
            checkpoint.save_completed_targets(
                completed_before, fingerprint=run_fingerprint
            )
        _emit_event(args.log_format, "interrupt", "scan interrupted by user")
        return EXIT_INTERRUPTED

    if scanned_targets == 0:
        if args.discover_hosts and args.discover_mode == "strict":
            _emit_event(
                args.log_format, "discovery", "no reachable targets left to scan"
            )
        else:
            _emit_event(args.log_format, "resume", "no targets left to scan")
        return EXIT_NO_TARGETS

    for result in results:
        print_open_ports_report(result)

    if args.json:
        payload = [asdict(r) for r in results]
        with open(args.json, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)

    if args.csv:
        lines: list[str] = []
        for idx, result in enumerate(results):
            rows = render_csv_rows(result.probes)
            if idx == 0:
                lines.extend(rows)
            else:
                lines.extend(rows[1:])
        with open(args.csv, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")

    if args.benchmark_file:
        snapshot = build_snapshot(
            results,
            engine=args.engine,
            profile=args.profile,
            targets_count=scanned_targets,
            ports_count=len(ports),
            config=config,
        )
        snapshot["discovery_skipped_targets"] = len(discovery_failed)
        append_snapshot(args.benchmark_file, snapshot)

    summary = _build_run_summary(results, discovery_skipped=len(discovery_failed))
    _print_run_summary(summary, log_format=args.log_format)

    if args.summary_json:
        with open(args.summary_json, "w", encoding="utf-8") as handle:
            json.dump(summary, handle, indent=2)

    if interrupted:
        _emit_event(args.log_format, "interrupt", "partial results returned")
        return EXIT_INTERRUPTED
    if any(result.errors for result in results):
        return EXIT_RUNTIME
    if any(result.metrics.errors_total > 0 for result in results):
        return EXIT_RUNTIME
    return EXIT_OK


def _resolve_ports(
    ports_arg: str | None,
    ports_file: str | None,
    top_n: int,
    excluded: str,
) -> list[int]:
    candidates: list[int] = []

    if ports_arg:
        candidates.extend(parse_ports(ports_arg))
    if ports_file:
        candidates.extend(load_ports_file(ports_file))
    if top_n:
        candidates.extend(top_ports(top_n))

    if not candidates:
        raise ValueError("provide ports via <ports>, --ports-file or --top-ports")

    if excluded.strip():
        excluded_ports = parse_ports(excluded)
        candidates = exclude_ports(candidates, excluded_ports)

    if not candidates:
        raise ValueError("no ports left after exclusions")

    return sorted(set(candidates))


def _resolve_protocols(protocol_arg: str) -> list[Protocol]:
    if protocol_arg == "both":
        return ["tcp", "udp"]
    return [cast(Protocol, protocol_arg)]


def _resolve_target_workers(value: int) -> int:
    if value <= 0:
        raise ValueError("target-workers must be > 0")
    return value


def _resolve_target_chunk_size(value: int) -> int:
    if value <= 0:
        raise ValueError("target-chunk-size must be > 0")
    return value


def _resolve_config(args: argparse.Namespace) -> ScanConfig:
    base = config_from_profile(args.profile)
    return apply_overrides(
        base,
        timeout=args.timeout,
        max_workers=args.workers,
        per_host_limit=args.per_host_limit,
        retries=args.retries,
        retry_backoff_sec=args.retry_backoff,
        retry_jitter_sec=args.retry_jitter,
        rate_limit_per_sec=args.rate_limit,
        show_errors=not args.quiet_errors,
        verbose=args.verbose or args.debug,
        banner_grab=args.banner,
        tls_probe=args.tls_probe,
    )


def _build_run_fingerprint(
    *,
    ports: list[int],
    protocols: Iterable[Protocol],
    engine: str,
    profile: str,
    config: ScanConfig,
) -> str:
    payload = {
        "ports": ports,
        "protocols": sorted(protocols),
        "engine": engine,
        "profile": profile,
        "timeout": config.timeout,
        "max_workers": config.max_workers,
        "per_host_limit": config.per_host_limit,
        "rate_limit_per_sec": config.rate_limit_per_sec,
        "retries": config.retries,
        "retry_backoff_sec": config.retry_backoff_sec,
        "retry_jitter_sec": config.retry_jitter_sec,
        "banner_grab": config.banner_grab,
        "tls_probe": config.tls_probe,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _load_checkpoint_completed(
    checkpoint: CheckpointStore,
    *,
    run_fingerprint: str,
) -> tuple[set[str], bool]:
    state = checkpoint.load_state()
    if not state:
        return set(), False

    stored_fingerprint = state.get("run_fingerprint")
    if not isinstance(stored_fingerprint, str) or not stored_fingerprint:
        return set(), True
    if stored_fingerprint != run_fingerprint:
        return set(), True

    return checkpoint.load_completed_targets(fingerprint=run_fingerprint), False


def _iter_chunks(iterable: Iterable[str], chunk_size: int) -> Iterable[list[str]]:
    chunk: list[str] = []
    for item in iterable:
        chunk.append(item)
        if len(chunk) >= chunk_size:
            yield chunk
            chunk = []
    if chunk:
        yield chunk


def _filter_reachable_targets(
    targets: list[str],
    *,
    timeout: float,
    ports: list[int],
    show_progress: bool,
    mode: str,
    strategy: str,
) -> tuple[list[str], set[str]]:
    reachable: list[str] = []
    failed: set[str] = set()
    progress = ProgressPrinter(len(targets), enabled=show_progress)

    for target in targets:
        result = discover_host(
            target,
            timeout=timeout,
            ports=ports,
            strategy=strategy,
        )
        if result.reachable:
            reachable.append(target)
        else:
            failed.add(target)
            if mode == "soft":
                reachable.append(target)
        progress.advance(f"discover:{target}")

    progress.finish()
    return reachable, failed


def _scan_targets(
    *,
    targets: list[str],
    ports: list[int],
    protocols: list[Protocol],
    engine: str,
    config: ScanConfig,
    target_workers: int,
    show_progress: bool,
    checkpoint: CheckpointStore | None,
    completed_before: set[str],
    run_fingerprint: str,
) -> tuple[list[ScanResult], bool]:
    progress = ProgressPrinter(len(targets), enabled=show_progress)

    if len(targets) <= 1:
        interrupted = False
        try:
            result = _run_scan(targets[0], ports, protocols, engine, config)
            progress.advance(targets[0])
        except KeyboardInterrupt:
            interrupted = True
            result = ScanResult(
                target=targets[0],
                resolved_ips=[],
                scanned_ports=len(ports),
                protocols=protocols,
                probes=[],
                duration_sec=0.0,
                errors=["interrupted"],
            )
        progress.finish()
        if checkpoint:
            next_completed = set(completed_before)
            if not interrupted:
                next_completed.add(targets[0])
            checkpoint.save_completed_targets(
                next_completed,
                fingerprint=run_fingerprint,
            )
        return [result], interrupted

    results_by_idx: dict[int, ScanResult] = {}
    completed_now = set(completed_before)
    worker_count = min(target_workers, len(targets))
    interrupted = False
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        future_map = {
            executor.submit(_run_scan, target, ports, protocols, engine, config): (
                idx,
                target,
            )
            for idx, target in enumerate(targets)
        }
        try:
            for future in as_completed(future_map):
                idx, target = future_map[future]
                results_by_idx[idx] = future.result()
                progress.advance(target)
                completed_now.add(target)
                if checkpoint:
                    checkpoint.save_completed_targets(
                        completed_now,
                        fingerprint=run_fingerprint,
                    )
        except KeyboardInterrupt:
            interrupted = True
            for future in future_map:
                future.cancel()
            if checkpoint:
                checkpoint.save_completed_targets(
                    completed_now,
                    fingerprint=run_fingerprint,
                )
        finally:
            progress.finish()

    ordered = [results_by_idx[i] for i in sorted(results_by_idx)]
    return ordered, interrupted


def _run_scan(
    target: str,
    ports: Iterable[int],
    protocols: list[Protocol],
    engine: str,
    config: ScanConfig,
) -> ScanResult:
    if engine == "async":
        if protocols != ["tcp"]:
            print(
                "[cli] async engine currently supports tcp only, switching to thread",
                file=sys.stderr,
            )
        else:
            return asyncio.run(AsyncPortScanner(config).scan(target, list(ports)))

    scanner = PortScanner(config)
    return scanner.scan(target, list(ports), protocols=protocols)


def _validate_consent(consent_file: str | None, target_count: int) -> None:
    if target_count <= 1:
        return
    if not consent_file:
        raise ValueError("CIDR scan requires --consent-file")
    if not os.path.exists(consent_file):
        raise ValueError("consent file not found")
    with open(consent_file, "r", encoding="utf-8") as handle:
        token = handle.read()
    if "I_HAVE_AUTHORIZATION" not in token:
        raise ValueError("consent file must contain I_HAVE_AUTHORIZATION")


def _emit_event(log_format: str, event: str, message: str, **fields: object) -> None:
    if log_format == "json":
        payload: dict[str, object] = {"event": event, "message": message}
        payload.update(fields)
        print(json.dumps(payload, ensure_ascii=True))
    else:
        print(f"[{event}] {message}")


def _build_run_summary(
    results: list[ScanResult],
    *,
    discovery_skipped: int,
) -> dict[str, object]:
    total_open = sum(r.metrics.open_total for r in results)
    total_closed = sum(r.metrics.closed_total for r in results)
    total_filtered = sum(r.metrics.filtered_total for r in results)
    total_errors = sum(r.metrics.errors_total for r in results)
    total_duration = sum(r.duration_sec for r in results)
    error_causes = _top_error_causes(results, limit=3)

    return {
        "targets": len(results),
        "open": total_open,
        "closed": total_closed,
        "filtered": total_filtered,
        "errors": total_errors,
        "discovery_skipped": discovery_skipped,
        "duration_sec": round(total_duration, 3),
        "top_error_causes": error_causes,
    }


def _print_run_summary(summary: dict[str, object], *, log_format: str) -> None:
    if log_format == "json":
        _emit_event(log_format, "summary", "scan summary", **summary)
        return

    error_tail = ""
    top_errors = summary.get("top_error_causes")
    if isinstance(top_errors, list) and top_errors:
        chunks: list[str] = []
        for entry in top_errors:
            if isinstance(entry, dict):
                cause = str(entry.get("cause", "unknown"))
                count = int(entry.get("count", 0))
                chunks.append(f"{cause}:{count}")
        if chunks:
            error_tail = f" top_errors={','.join(chunks)}"

    print(
        "[summary] "
        f"targets={summary['targets']} open={summary['open']} closed={summary['closed']} "
        f"filtered={summary['filtered']} errors={summary['errors']} "
        f"discovery_skipped={summary['discovery_skipped']} "
        f"duration={summary['duration_sec']:.3f}s{error_tail}"
    )


def _top_error_causes(
    results: list[ScanResult], *, limit: int
) -> list[dict[str, object]]:
    counter: Counter[str] = Counter()
    for result in results:
        for probe in result.probes:
            if probe.error and probe.status == "error":
                counter[_normalize_error_message(probe.error)] += 1

    most_common = counter.most_common(limit)
    return [{"cause": cause, "count": count} for cause, count in most_common]


def _normalize_error_message(value: str) -> str:
    value = value.strip()
    if not value:
        return "unknown"
    head = value.split(":")[0].strip()
    return head[:80]
