import gzip
import json
import unittest

from dataguard.guard import Guard, records
from dataguard.learn import learn
from dataguard.report import report


def people(a, b):
    return {f"p{i}@example.com" for i in range(a, b)}


class T(unittest.TestCase):
    def setUp(self):
        self.now = 1000.0
        self.g = Guard(clock=lambda: self.now)

    def test_own_record_passes_and_bulk_is_held(self):
        self.assertTrue(self.g.decide("a", people(0, 1)))
        self.assertFalse(self.g.decide("b", people(0, 500)))
        self.assertFalse(self.g.decide("b", set()))             # now blocked altogether
        self.assertEqual(self.g.let_out(), 1)

    def test_one_by_one_is_cut_off_at_the_limit(self):
        sent = sum(self.g.decide("a", people(i, i + 1)) for i in range(500))
        self.assertEqual(sent, 20)

    def test_many_addresses_pause_records_but_not_pages(self):
        sent = sum(self.g.decide(f"c{i // 15}", people(i, i + 1)) for i in range(500))
        self.assertEqual(sent, 100)
        self.assertTrue(self.g.decide("honest", set()))

    def test_limits_expire(self):
        self.g.decide("a", people(0, 500))
        self.now += 4000
        self.assertTrue(self.g.decide("a", people(0, 1)))

    def test_unreadable_is_held(self):
        self.assertIsNone(records(b"xx", "br"))
        self.assertFalse(self.g.decide("a", None))
        self.assertEqual(records(gzip.compress(b"a@b.sg"), "gzip"), {"a@b.sg"})

    def test_two_details_of_one_person_count_once(self):
        both = people(0, 15) | {f"S{i:07d}A" for i in range(15)}
        self.assertTrue(self.g.decide("a", both))
        self.assertEqual(self.g.let_out(), 15)

    def test_learn_and_report(self):
        rows = [json.dumps({"time": i * 100, "client": "a", "records": 1, "sent": True}) for i in range(100)]
        self.assertEqual(learn(rows + ["junk"])["window"], 3600)
        self.assertIn("does not name anyone", report(rows + ["{}", "junk"]))


if __name__ == "__main__":
    unittest.main()
