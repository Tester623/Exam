from __future__ import annotations

import csv
import io

from .models import PortProbe, ScanResult


def render_open_ports_report(result: ScanResult) -> str:
    target = result.target
    if result.resolved_ips:
        target = f"{result.target} ({', '.join(result.resolved_ips[:2])})"

    lines = [
        "",
        "================ Port Scanner Report ================",
        f"Target: {target}",
        f"Protocols: {', '.join(result.protocols)}",
        f"Scanned ports: {result.scanned_ports}",
        f"Duration: {result.duration_sec:.3f}s",
        (
            "Metrics: "
            f"open={result.metrics.open_total} "
            f"closed={result.metrics.closed_total} "
            f"filtered={result.metrics.filtered_total} "
            f"errors={result.metrics.errors_total} "
            f"retries={result.metrics.retries_used}"
        ),
        "",
        "Open ports:",
    ]

    open_rows = [p for p in result.probes if p.status == "open"]
    if not open_rows:
        lines.append("  none")
        return "\n".join(lines)

    lines.append("  PORT     PROTO   SERVICE       LATENCY    TLS")
    lines.append("  -------  ------  ------------  ---------  --------")

    for item in open_rows:
        tls = item.tls or "-"
        lines.append(
            f"  {item.port:<7}  {item.protocol:<6}  {item.service:<12}  {item.latency_ms:>7.2f} ms  {tls}"
        )

    return "\n".join(lines)


def render_csv_rows(probes: list[PortProbe]) -> list[str]:
    rows = [
        _to_csv_line(
            [
                "target",
                "ip",
                "port",
                "protocol",
                "status",
                "service",
                "latency_ms",
                "banner",
                "tls",
                "error",
            ]
        )
    ]
    for p in probes:
        row = _to_csv_line(
            [
                p.target,
                p.ip or "",
                str(p.port),
                p.protocol,
                p.status,
                p.service,
                f"{p.latency_ms:.3f}",
                _sanitize_csv_field(p.banner or ""),
                p.tls or "",
                _sanitize_csv_field(p.error or ""),
            ]
        )
        rows.append(row)
    return rows


def _to_csv_line(fields: list[str]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(fields)
    return buffer.getvalue().rstrip("\r\n")


def _sanitize_csv_field(value: str) -> str:
    return value.replace("\r", " ").replace("\n", " ")


def print_open_ports_report(result: ScanResult) -> None:
    print(render_open_ports_report(result))
