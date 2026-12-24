import hashlib
import io
import os
import tempfile
import unittest

from leakwatch.check import check, read_export, seen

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
        out = check(rows, lambda p: "")
        self.assertEqual([a["severity"] for a in out], ["medium"])
        self.assertNotIn("hunter2", str(out))

    def test_export(self):
        fd, p = tempfile.mkstemp()
        os.write(fd, b"name,url,username,password\nx,https://x.example,me,abc\nbad,,,\n")
        os.close(fd)
        self.assertEqual(read_export(p), [("https://x.example", "me", "abc")])
        os.remove(p)


if __name__ == "__main__":
    unittest.main()
