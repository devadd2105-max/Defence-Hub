import os
import sys
import tempfile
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


class Regressions(unittest.TestCase):
    def test_idle_account_with_a_future_leaving_date(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "accounts.csv")
            with open(path, "w") as fh:
                fh.write("account,enabled,admin,mfa,left_on,last_used\nz,yes,no,yes,2027-06-01,2025-01-01\n")
            found = check(None, path, date(2026, 12, 24))
        self.assertEqual([a["title"] for a in found], ["Account z has not been used for 722 days"])


if __name__ == "__main__":
    unittest.main()
