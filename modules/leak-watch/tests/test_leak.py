import hashlib
import io
import os
import tempfile
import unittest

from leakwatch.check import check, plain_site, read_export, seen

H = hashlib.sha1(b"password").hexdigest().upper()


class T(unittest.TestCase):
    def test_only_five_characters_leave(self):
        asked = []

        def get(prefix):
            asked.append(prefix)
            return H[5:] + ":42\r\n" + "0" * 35 + ":0"

        self.assertEqual(seen("password", get), 42)
        self.assertEqual(asked, [H[:5]])

    def test_reuse_and_no_password_in_output(self):
        rows = [("a.example", "me", "hunter2hunter2"), ("b.example", "me", "hunter2hunter2")]
        out = check(rows, lambda p: "0" * 35 + ":0")
        self.assertEqual([a["severity"] for a in out], ["medium"])
        self.assertNotIn("hunter2", str(out))

    def test_export(self):
        fd, p = tempfile.mkstemp()
        os.write(fd, b"name,url,username,password\nx,https://x.example,me,abc\nbad,,,\n")
        os.close(fd)
        self.assertEqual(read_export(p), [("https://x.example", "me", "abc")])
        os.remove(p)

    def test_nothing_is_cleared_by_accident(self):
        self.assertRaises(ValueError, seen, "password", lambda p: "<html>Sign in to Wi-Fi</html>")
        fd, p = tempfile.mkstemp()
        os.write(fd, b"url;username;passphrase\nx;me;abc\n")
        os.close(fd)
        self.assertRaises(ValueError, read_export, p)
        with open(p, "wb") as fh:
            fh.write(b"url;username;password\nhttps://me:tok@a.example/?t=abc;me;caf\xe9123\n")
        self.assertEqual(read_export(p), [("https://a.example/", "me", "caf\u00e9123")])
        os.remove(p)


class Regressions(unittest.TestCase):
    def test_address_without_https_loses_sign_in_details(self):
        self.assertEqual(plain_site("me:tok@a.example/x?t=abc"), "a.example/x")
        self.assertEqual(plain_site("me:tok@a.example:8080/?next=https://b.example"), "a.example:8080/")
        self.assertEqual(plain_site("https://me:tok@a.example/x?t=abc"), "https://a.example/x")
        self.assertEqual(plain_site("My bank"), "My bank")
        for url in ("me:pa/ss@a.example", "https://me:pa?ss@a.example", "me:pa#ss@a.example"):
            self.assertEqual(plain_site(url), "?", url)


if __name__ == "__main__":
    unittest.main()
