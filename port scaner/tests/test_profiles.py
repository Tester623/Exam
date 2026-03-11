import unittest

from portscanner.profiles import PROFILE_PRESETS, apply_overrides, config_from_profile


class ProfileTests(unittest.TestCase):
    def test_known_profiles_exist(self) -> None:
        self.assertIn("quick", PROFILE_PRESETS)
        self.assertIn("balanced", PROFILE_PRESETS)
        self.assertIn("aggressive", PROFILE_PRESETS)

    def test_config_from_profile(self) -> None:
        config = config_from_profile("balanced")
        self.assertGreater(config.max_workers, 0)

    def test_apply_overrides(self) -> None:
        base = config_from_profile("quick")
        updated = apply_overrides(base, timeout=2.0, retries=3)
        self.assertEqual(updated.timeout, 2.0)
        self.assertEqual(updated.retries, 3)
        self.assertEqual(updated.max_workers, base.max_workers)


if __name__ == "__main__":
    unittest.main()
