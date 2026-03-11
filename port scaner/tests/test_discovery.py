import contextlib
import socket
import threading
import unittest

from portscanner.discovery import discover_host


@contextlib.contextmanager
def open_test_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(5)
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


class DiscoveryTests(unittest.TestCase):
    def test_discover_host_true_for_reachable_port(self) -> None:
        with open_test_server() as port:
            result = discover_host(
                "127.0.0.1",
                timeout=0.2,
                ports=[port],
                strategy="tcp",
            )
        self.assertTrue(result.reachable)
        self.assertEqual(result.reason, "tcp_connect_open")

    def test_discover_host_false_for_bad_host(self) -> None:
        result = discover_host(
            "bad_domain_@@@",
            timeout=0.2,
            ports=[80],
            strategy="hybrid",
        )
        self.assertFalse(result.reachable)
        self.assertEqual(result.reason, "resolve_failed")

    def test_discover_host_dns_only(self) -> None:
        result = discover_host("127.0.0.1", timeout=0.2, strategy="dns-only")
        self.assertTrue(result.reachable)
        self.assertEqual(result.reason, "dns_resolved")


if __name__ == "__main__":
    unittest.main()
