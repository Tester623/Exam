import contextlib
import errno
import socket
import threading
import unittest

from portscanner.models import PortProbe, ScanConfig
from portscanner.scanner import PortScanner


@contextlib.contextmanager
def open_test_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(10)
    stop_event = threading.Event()

    def accept_loop() -> None:
        server.settimeout(0.2)
        while not stop_event.is_set():
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn.close()

    thread = threading.Thread(target=accept_loop, daemon=True)
    thread.start()

    try:
        yield server.getsockname()[1]
    finally:
        stop_event.set()
        server.close()
        thread.join(timeout=1.0)


class ScannerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scanner = PortScanner(
            ScanConfig(timeout=1.0, max_workers=50, show_errors=False)
        )

    def test_scan_port_open(self) -> None:
        with open_test_server() as open_port:
            self.assertTrue(self.scanner.scan_port("127.0.0.1", open_port))

    def test_scan_port_closed(self) -> None:
        closed_port = 65534
        self.assertFalse(self.scanner.scan_port("127.0.0.1", closed_port))

    def test_scan_returns_only_open_ports(self) -> None:
        with open_test_server() as open_port:
            neighbor = open_port + 1 if open_port < 65535 else open_port - 1
            result = self.scanner.scan("127.0.0.1", [open_port, neighbor])

        self.assertEqual([item.port for item in result.open_ports], [open_port])
        self.assertEqual(result.scanned_ports, 2)

    def test_invalid_host_returns_empty_result(self) -> None:
        result = self.scanner.scan("bad_domain_@@@", [80, 443])
        self.assertEqual(result.open_ports, [])
        self.assertEqual(result.scanned_ports, 2)

    def test_scan_aggregates_across_resolved_ips(self) -> None:
        class MultiIPScanner(PortScanner):
            def _resolve_target(self, host: str) -> list[tuple[int, str]]:
                return [(socket.AF_INET, "10.0.0.1"), (socket.AF_INET, "10.0.0.2")]

            def _probe_with_retries(
                self,
                host: str,
                ip: str,
                family: int,
                port: int,
                protocol: str,
            ) -> tuple[PortProbe, int, int]:
                if ip == "10.0.0.1":
                    probe = PortProbe(
                        target=host,
                        ip=ip,
                        port=port,
                        protocol="tcp",
                        status="closed",
                        service="http",
                        latency_ms=10.0,
                    )
                else:
                    probe = PortProbe(
                        target=host,
                        ip=ip,
                        port=port,
                        protocol="tcp",
                        status="open",
                        service="http",
                        latency_ms=5.0,
                    )
                return probe, 1, 0

        scanner = MultiIPScanner(
            ScanConfig(timeout=1.0, max_workers=10, show_errors=False)
        )
        result = scanner.scan("example.local", [80], protocols=("tcp",))
        self.assertEqual(len(result.probes), 1)
        self.assertEqual(result.probes[0].status, "open")
        self.assertEqual(result.probes[0].ip, "10.0.0.2")
        self.assertEqual(result.metrics.attempts_total, 2)

    def test_classify_connect_code(self) -> None:
        status, _ = PortScanner._classify_connect_code(errno.ECONNREFUSED)
        self.assertEqual(status, "closed")
        status, _ = PortScanner._classify_connect_code(errno.ETIMEDOUT)
        self.assertEqual(status, "open|filtered")
        status, _ = PortScanner._classify_connect_code(errno.EHOSTUNREACH)
        self.assertEqual(status, "error")


if __name__ == "__main__":
    unittest.main()
