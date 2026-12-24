import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from datasweep.scan import find, nric_ok, scan  # noqa: E402

# S0000001I and 4111111111111111 are made-up test values that pass the check digits
NRIC, CARD = "S0000001I", "4111 1111 1111 1111"


class Sweep(unittest.TestCase):
    def test_check_digits(self):
        self.assertTrue(nric_ok(NRIC))
        self.assertFalse(nric_ok("S0000001A"))
        self.assertEqual(find("order 1234567812345678 ref S1234567A"), (set(), set()))

    def test_values_are_masked(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "customers.csv"), "w") as fh:
                fh.write(f"name,nric,card\nMei,{NRIC},{CARD}\n")
            found = scan(d)
        self.assertEqual(len(found), 2)
        self.assertNotIn(NRIC, str(found))
        self.assertNotIn("4111111111111111", str(found))


class Regressions(unittest.TestCase):
    def test_card_next_to_other_digits_or_a_full_stop(self):
        for text in ("card 4111111111111111.", "card no.4111111111111111", "4111 1111 1111 1111 123", "4111 1111 1111 1111 12/26",
                     "ref 12 4111 1111 1111 1111", "4111 1111 1111 1111 12.50"):
            self.assertEqual(find(text)[1], {"4111111111111111"}, text)
        for text in ("4111111111111111.5", "3.4111111111111111"):    # parts of a decimal number, not cards
            self.assertEqual(find(text)[1], set(), text)

    def test_missing_path_is_an_error(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with tempfile.TemporaryDirectory() as d:
            run = subprocess.run([sys.executable, "-B", "-m", "datasweep", os.path.join(d, "nope")], cwd=root, capture_output=True, text=True)
        self.assertEqual(run.returncode, 2)
        self.assertIn("not scanned", run.stderr)


if __name__ == "__main__":
    unittest.main()
