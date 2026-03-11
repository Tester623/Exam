from __future__ import annotations

from portscanner.cli import main
from portscanner.models import ScanConfig
from portscanner.scanner import PortScanner


def scan_port(host: str, port: int) -> bool:
    """Backward-compatible helper for single-port scans."""
    scanner = PortScanner(ScanConfig(timeout=1.0, max_workers=1, show_errors=True))
    return scanner.scan_port(host, port)


def scan_ports(host: str, ports: list[int], max_workers: int = 100) -> list[int]:
    """Backward-compatible helper returning only open ports."""
    scanner = PortScanner(
        ScanConfig(timeout=1.0, max_workers=max_workers, show_errors=True)
    )
    result = scanner.scan(host, ports)
    return [item.port for item in result.open_ports]


def print_open_ports_report(host: str, open_ports: list[int]) -> None:
    """Backward-compatible report function."""
    print("\n=== Port Scan Report ===")
    print(f"Target: {host}")
    print("Open ports:")

    if not open_ports:
        print("  none")
        return

    for port in open_ports:
        print(f"  - {port}")


if __name__ == "__main__":
    raise SystemExit(main())
