import os
import tempfile
import unittest

from portscanner.checkpoint import CheckpointStore


class CheckpointTests(unittest.TestCase):
    def test_save_and_load(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "state.json")
            store = CheckpointStore(path)
            store.save_completed_targets(
                ["host1", "host2", "host1"], fingerprint="abc123"
            )
            loaded = store.load_completed_targets(fingerprint="abc123")
            self.assertEqual(loaded, {"host1", "host2"})

    def test_load_ignores_mismatched_fingerprint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "state.json")
            store = CheckpointStore(path)
            store.save_completed_targets(["host1"], fingerprint="run-A")
            loaded = store.load_completed_targets(fingerprint="run-B")
            self.assertEqual(loaded, set())


if __name__ == "__main__":
    unittest.main()
