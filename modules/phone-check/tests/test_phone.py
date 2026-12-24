import json
import os
import unittest
from datetime import date

from phonecheck.check import check, lock_type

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
                     packages="", system="package:android", admins="Current Device Policy Manager state:", lock_disabled="false", encryption="encrypted", lock_type="PIN")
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

    def test_unsupported_encryption_is_reported(self):
        out = check({"encryption": "unsupported"}, date(2026, 12, 24))
        self.assertTrue(any(a["severity"] == "high" and "encrypt" in a["title"] for a in out))

    def test_swipe_only_lock(self):
        dump = ("Current lock settings service state:\n\nUser State:\n  User 0\n    Quality: 0\n    CredentialType: NONE\n"
                "    IsLockScreenDisabled: false\n  User 10\n    CredentialType: PIN\n")
        self.assertEqual(lock_type(dump), "NONE")
        self.assertEqual(lock_type("Permission Denial: can't dump"), "")
        self.assertEqual(lock_type("User State:\n  User 0\n    Quality: 0\n  User 10\n    CredentialType: PIN\n"), "")
        out = check({"lock_disabled": "false", "lock_type": "NONE"}, date(2026, 12, 24))
        self.assertTrue(any(a["severity"] == "high" and "swipe" in a["title"] for a in out))
        self.assertIn("lock_type", check({"lock_disabled": "false"}, date(2026, 12, 24))[-1]["title"])

    def test_alert_names_the_phone(self):
        self.assertEqual(check({"model": "Pixel 8"})[0]["host"], "Pixel 8")
        self.assertEqual(check({})[0]["host"], "android-phone")


if __name__ == "__main__":
    unittest.main()
