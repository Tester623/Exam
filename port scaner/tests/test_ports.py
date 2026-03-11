import unittest

from portscanner.ports import parse_ports


class ParsePortsTests(unittest.TestCase):
    def test_parse_single_and_range(self) -> None:
        self.assertEqual(parse_ports("22,80,100-102"), [22, 80, 100, 101, 102])

    def test_parse_deduplicates_and_sorts(self) -> None:
        self.assertEqual(parse_ports("443,80,443,22"), [22, 80, 443])

    def test_parse_raises_on_invalid_port(self) -> None:
        with self.assertRaises(ValueError):
            parse_ports("22,abc")

    def test_parse_raises_on_invalid_range(self) -> None:
        with self.assertRaises(ValueError):
            parse_ports("200-100")


if __name__ == "__main__":
    unittest.main()
