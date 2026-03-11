import json
import os
import subprocess
import sys
import tempfile
import unittest

PROJECT_ROOT = "/Users/ilyavassilyev/Desktop/port scaner"


class CliE2ETests(unittest.TestCase):
    def _run_cli(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        cmd = [sys.executable, "-m", "portscanner", *args]
        return subprocess.run(
            cmd,
            cwd=PROJECT_ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )

    def test_json_csv_and_summary_outputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            json_path = os.path.join(tmp, "result.json")
            csv_path = os.path.join(tmp, "result.csv")
            summary_path = os.path.join(tmp, "summary.json")

            proc = self._run_cli(
                [
                    "127.0.0.1",
                    "1",
                    "--json",
                    json_path,
                    "--csv",
                    csv_path,
                    "--summary-json",
                    summary_path,
                    "--log-format",
                    "json",
                ]
            )

            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
            self.assertTrue(os.path.exists(json_path))
            self.assertTrue(os.path.exists(csv_path))
            self.assertTrue(os.path.exists(summary_path))

            with open(csv_path, "r", encoding="utf-8") as handle:
                header = handle.readline().strip()
            self.assertEqual(
                header,
                "target,ip,port,protocol,status,service,latency_ms,banner,tls,error",
            )

            with open(summary_path, "r", encoding="utf-8") as handle:
                summary = json.load(handle)
            self.assertIn("targets", summary)
            self.assertIn("top_error_causes", summary)

    def test_resume_fingerprint_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            checkpoint_path = os.path.join(tmp, "checkpoint.json")

            first = self._run_cli(
                [
                    "127.0.0.1",
                    "1",
                    "--checkpoint-file",
                    checkpoint_path,
                ]
            )
            self.assertEqual(first.returncode, 0, msg=first.stdout + first.stderr)

            second = self._run_cli(
                [
                    "127.0.0.1",
                    "2",
                    "--checkpoint-file",
                    checkpoint_path,
                    "--resume",
                ]
            )
            self.assertEqual(second.returncode, 0, msg=second.stdout + second.stderr)
            self.assertIn("fingerprint mismatch", second.stdout)

    def test_discovery_strict_and_soft_modes(self) -> None:
        strict = self._run_cli(
            [
                "bad_domain_@@@",
                "80",
                "--discover-hosts",
                "--discover-mode",
                "strict",
                "--discover-strategy",
                "tcp",
            ]
        )
        self.assertEqual(strict.returncode, 4, msg=strict.stdout + strict.stderr)

        soft = self._run_cli(
            [
                "bad_domain_@@@",
                "80",
                "--discover-hosts",
                "--discover-mode",
                "soft",
                "--discover-strategy",
                "tcp",
            ]
        )
        self.assertEqual(soft.returncode, 3, msg=soft.stdout + soft.stderr)


if __name__ == "__main__":
    unittest.main()
