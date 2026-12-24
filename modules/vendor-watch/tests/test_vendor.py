import os
import sys
import unittest
from datetime import date

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from vendorwatch.check import check  # noqa: E402


class Vendor(unittest.TestCase):
    def test_samples(self):
        found = check(os.path.join(ROOT, "samples/vendors.csv"), os.path.join(ROOT, "samples/accounts.csv"), date(2026, 12, 24))
        text = " | ".join(a["title"] for a in found)
        for want in ("PracticeCRM holds personal data with no MFA", "OldMailer has ended", "former.dev is still enabled", "ops.admin has no MFA"):
            self.assertIn(want, text)
        self.assertNotIn("kai", text)


if __name__ == "__main__":
    unittest.main()
