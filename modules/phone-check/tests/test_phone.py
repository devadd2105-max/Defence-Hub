import json
import os
import unittest
from datetime import date

from phonecheck.check import check

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class T(unittest.TestCase):
    def test_sample(self):
        with open(os.path.join(HERE, "samples/infected.json")) as fh:
            out = check(json.load(fh), date(2026, 12, 24))
        highs = sorted(a["title"] for a in out if a["severity"] == "high")
        self.assertEqual(len(highs), 2, highs)
        self.assertTrue(any("administrator" in a["title"] for a in out))
        self.assertFalse(any(a["entity"] == "com.whatsapp" for a in out))

    def test_clean_and_empty(self):
        clean = dict(patch="2026-12-01", adb_wifi="0", accessibility="null", listeners="null",
                     packages="", system="package:android", admins="Current Device Policy Manager state:", lock_disabled="false", encryption="encrypted")
        self.assertEqual(check(clean, date(2026, 12, 24)), [])
        self.assertIn("Not checked", check({})[0]["title"])

    def test_system_looking_name_is_not_trusted(self):
        out = check({"system": "package:com.android.settings", "packages": "package:com.google.spy  installer=null",
                     "accessibility": "com.google.spy/.S"}, date(2026, 12, 24))
        self.assertTrue(any(a["entity"] == "com.google.spy" and a["severity"] == "high" for a in out))

    def test_odd_answers_are_not_passes(self):
        out = check(dict(patch="garbage", lock_disabled="", encryption="", admins="Permission Denial"), date(2026, 12, 24))
        for k in ("patch", "lock_disabled", "encryption", "admins"):
            self.assertIn(k, out[-1]["title"])

if __name__ == "__main__":
    unittest.main()
