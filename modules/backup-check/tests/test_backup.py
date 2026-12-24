import os
import sys
import tarfile
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from backupcheck.check import check  # noqa: E402


class Backup(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.src, self.dst = os.path.join(self.tmp.name, "src"), os.path.join(self.tmp.name, "dst")
        os.mkdir(self.src)
        os.mkdir(self.dst)
        for i in range(3):
            with open(os.path.join(self.src, f"n{i}.txt"), "w") as fh:
                fh.write("notes " * 200)

    def tearDown(self):
        self.tmp.cleanup()

    def pack(self):
        time.sleep(0.02)
        with tarfile.open(os.path.join(self.dst, "b.tar.gz"), "w:gz") as t:
            t.add(self.src, arcname=".")

    def titles(self, **kw):
        return " | ".join(a["title"] for a in check(self.src, self.dst, **kw) if a["severity"] == "high")

    def test_no_backup(self):
        self.assertIn("no backup", self.titles())

    def test_good_backup(self):
        self.pack()
        self.assertEqual(self.titles(), "")

    def test_missing_file(self):
        os.rename(os.path.join(self.src, "n0.txt"), os.path.join(self.tmp.name, "aside"))
        self.pack()
        os.rename(os.path.join(self.tmp.name, "aside"), os.path.join(self.src, "n0.txt"))
        self.assertIn("missing", self.titles())

    def test_encrypted_files_backed_up(self):
        with open(os.path.join(self.src, "n1.txt"), "wb") as fh:
            fh.write(os.urandom(4096))
        self.pack()
        self.assertIn("look encrypted", self.titles())

    def test_damaged_archive(self):
        with open(os.path.join(self.dst, "b.tar.gz"), "wb") as fh:
            fh.write(b"not an archive")
        self.assertIn("cannot be opened", self.titles())


if __name__ == "__main__":
    unittest.main()
