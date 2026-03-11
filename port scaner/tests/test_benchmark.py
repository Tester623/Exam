import unittest

from portscanner.benchmark import build_snapshot
from portscanner.models import PortProbe, ScanConfig, ScanMetrics, ScanResult


class BenchmarkTests(unittest.TestCase):
    def test_build_snapshot(self) -> None:
        result = ScanResult(
            target="127.0.0.1",
            resolved_ips=["127.0.0.1"],
            scanned_ports=2,
            protocols=["tcp"],
            probes=[
                PortProbe(
                    target="127.0.0.1",
                    ip="127.0.0.1",
                    port=22,
                    protocol="tcp",
                    status="closed",
                ),
                PortProbe(
                    target="127.0.0.1",
                    ip="127.0.0.1",
                    port=80,
                    protocol="tcp",
                    status="open",
                ),
            ],
            duration_sec=0.5,
            errors=[],
            metrics=ScanMetrics(attempts_total=2, open_total=1, closed_total=1),
        )
        snapshot = build_snapshot(
            [result],
            engine="thread",
            profile="balanced",
            targets_count=1,
            ports_count=2,
            config=ScanConfig(),
        )

        self.assertEqual(snapshot["engine"], "thread")
        self.assertEqual(snapshot["profile"], "balanced")
        self.assertEqual(snapshot["targets_count"], 1)
        self.assertEqual(snapshot["ports_count"], 2)


if __name__ == "__main__":
    unittest.main()
