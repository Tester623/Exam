import unittest

from portscanner.cli import (
    _build_run_fingerprint,
    _resolve_target_chunk_size,
    _resolve_target_workers,
)
from portscanner.models import ScanConfig


class CliHelperTests(unittest.TestCase):
    def test_target_workers_validation(self) -> None:
        self.assertEqual(_resolve_target_workers(3), 3)
        with self.assertRaises(ValueError):
            _resolve_target_workers(0)

    def test_target_chunk_size_validation(self) -> None:
        self.assertEqual(_resolve_target_chunk_size(8), 8)
        with self.assertRaises(ValueError):
            _resolve_target_chunk_size(0)

    def test_run_fingerprint_changes_with_params(self) -> None:
        config = ScanConfig()
        fp1 = _build_run_fingerprint(
            ports=[22, 80],
            protocols=["tcp"],
            engine="thread",
            profile="balanced",
            config=config,
        )
        fp2 = _build_run_fingerprint(
            ports=[22, 80],
            protocols=["tcp"],
            engine="thread",
            profile="balanced",
            config=config,
        )
        fp3 = _build_run_fingerprint(
            ports=[22, 80],
            protocols=["udp"],
            engine="thread",
            profile="balanced",
            config=config,
        )
        self.assertEqual(fp1, fp2)
        self.assertNotEqual(fp1, fp3)


if __name__ == "__main__":
    unittest.main()
