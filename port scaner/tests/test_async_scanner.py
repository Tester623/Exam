import asyncio
import contextlib
import socket
import threading
import unittest
from unittest import mock

from portscanner.async_scanner import AsyncPortScanner
from portscanner.models import ScanConfig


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


class AsyncScannerTests(unittest.IsolatedAsyncioTestCase):
    async def test_async_scan_finds_open_port(self) -> None:
        scanner = AsyncPortScanner(
            ScanConfig(timeout=1.0, max_workers=100, show_errors=False)
        )
        with open_test_server() as open_port:
            result = await scanner.scan("127.0.0.1", [open_port])
        self.assertEqual([p.port for p in result.open_ports], [open_port])

    async def test_async_connection_refused_is_closed(self) -> None:
        scanner = AsyncPortScanner(
            ScanConfig(timeout=1.0, max_workers=10, show_errors=False)
        )
        sem = asyncio.Semaphore(1)

        async def _raise_refused(*args, **kwargs):
            raise ConnectionRefusedError("refused")

        with mock.patch(
            "portscanner.async_scanner.asyncio.open_connection",
            side_effect=_raise_refused,
        ):
            probe = await scanner._probe_once("host", "127.0.0.1", 12345, sem)

        self.assertEqual(probe.status, "closed")

    async def test_async_oserror_is_error(self) -> None:
        scanner = AsyncPortScanner(
            ScanConfig(timeout=1.0, max_workers=10, show_errors=False)
        )
        sem = asyncio.Semaphore(1)

        async def _raise_oserror(*args, **kwargs):
            raise OSError("network down")

        with mock.patch(
            "portscanner.async_scanner.asyncio.open_connection",
            side_effect=_raise_oserror,
        ):
            probe = await scanner._probe_once("host", "127.0.0.1", 12345, sem)

        self.assertEqual(probe.status, "error")


if __name__ == "__main__":
    unittest.main()
