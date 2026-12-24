import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from floodwatch.detect import detect  # noqa: E402


def req(ip, minute):
    return f'{ip} - - [24/Dec/2026:10:{minute:02d}:05 +0800] "GET / HTTP/1.1" 200 12'


class Flood(unittest.TestCase):
    def test_one_loud_source(self):
        found = detect([req("198.51.100.5", 1)] * 700)
        self.assertEqual([a["technique"] for a in found], ["T1499"])

    def test_many_sources(self):
        quiet = [req("192.0.2.1", m) for m in range(30) for _ in range(20)]
        burst = [req(f"203.0.113.{i % 200}", 40) for i in range(3000)]
        self.assertIn("T1498", [a["technique"] for a in detect(quiet + burst)])

    def test_escaped_quote_is_still_counted(self):
        line = r'198.51.100.5 - - [24/Dec/2026:10:01:05 +0800] "GET /a?q=\"x\\ HTTP/1.1" 200 12'
        self.assertEqual([a["technique"] for a in detect([line] * 700)], ["T1499"])

    def test_ordinary_day(self):
        self.assertEqual(detect([req("192.0.2.1", m) for m in range(30) for _ in range(20)]), [])


if __name__ == "__main__":
    unittest.main()
