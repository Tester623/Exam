import unittest

from portscanner.targets import estimate_target_count, expand_targets, iter_targets


class TargetTests(unittest.TestCase):
    def test_single_target(self) -> None:
        self.assertEqual(expand_targets("example.com"), ["example.com"])

    def test_cidr_expansion(self) -> None:
        targets = expand_targets("192.168.1.0/30")
        self.assertEqual(targets, ["192.168.1.1", "192.168.1.2"])

    def test_invalid_cidr(self) -> None:
        with self.assertRaises(ValueError):
            expand_targets("192.168.1.0/99")

    def test_estimate_target_count(self) -> None:
        self.assertEqual(estimate_target_count("127.0.0.1"), 1)
        self.assertEqual(estimate_target_count("192.168.1.0/30"), 2)

    def test_iter_targets_respects_max(self) -> None:
        with self.assertRaises(ValueError):
            list(iter_targets("10.0.0.0/16", max_addresses=10))


if __name__ == "__main__":
    unittest.main()
