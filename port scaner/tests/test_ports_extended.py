import os
import tempfile
import unittest

from portscanner.ports import exclude_ports, load_ports_file, top_ports


class PortsExtendedTests(unittest.TestCase):
    def test_exclude_ports(self) -> None:
        self.assertEqual(exclude_ports([22, 80, 443], [80]), [22, 443])

    def test_top_ports(self) -> None:
        values = top_ports(5)
        self.assertEqual(len(values), 5)

    def test_load_ports_file(self) -> None:
        with tempfile.NamedTemporaryFile("w", delete=False) as handle:
            path = handle.name
            handle.write("22\n80,443\n# comment\n")

        try:
            self.assertEqual(load_ports_file(path), [22, 80, 443])
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
