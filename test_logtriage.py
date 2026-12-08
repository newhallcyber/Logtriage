import unittest
import json
from logtriage import parse_event, detect

def event(minute, ip="192.0.2.10", outcome="failure"):
    return parse_event(json.dumps(dict(timestamp=f"2026-01-01T12:{minute:02}:00+00:00", source_ip=ip, username="demo", outcome=outcome)))

class LogTriageTests(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(event(0)["source_ip"], "192.0.2.10")
    def test_invalid_ip(self):
        with self.assertRaises(ValueError):
            event(0, "invalid")
    def test_threshold(self):
        self.assertEqual(len(detect([event(i) for i in range(5)])), 1)
    def test_outside_window(self):
        self.assertEqual(detect([event(i) for i in range(5)], window=30), [])
    def test_success_ignored(self):
        self.assertEqual(detect([event(i, outcome="success") for i in range(5)]), [])
    def test_separate_sources(self):
        self.assertEqual(detect([event(i, f"192.0.2.{i+1}") for i in range(5)]), [])
    def test_unsorted(self):
        self.assertEqual(len(detect([event(i) for i in reversed(range(5))])), 1)

if __name__ == "__main__":
    unittest.main()
