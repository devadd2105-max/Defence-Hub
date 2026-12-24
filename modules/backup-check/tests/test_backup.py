import os
import sys
import tarfile
import tempfile
import time
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from backupcheck.check import check  # noqa: E402


class Folders(unittest.TestCase):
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


class Backup(Folders):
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


class Regressions(Folders):
    def test_corrupted_zip(self):
        time.sleep(0.02)
        path = os.path.join(self.dst, "b.zip")
        with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
            z.write(os.path.join(self.src, "n0.txt"), "n0.txt")
        for i in (1, 2):
            os.remove(os.path.join(self.src, f"n{i}.txt"))
        with open(path, "r+b") as fh:
            fh.seek(30 + len("n0.txt"))          # the first bytes of the compressed data
            fh.write(b"\xff" * 4)
        self.assertIn("cannot be opened", self.titles())

    def test_missing_source_folder(self):
        self.pack()
        self.src = os.path.join(self.tmp.name, "typo")
        self.assertEqual(self.titles(), "The source folder cannot be found, so no files were compared")

    def test_unreadable_source_file(self):
        self.pack()
        real, locked = open, os.path.join(self.src, "n0.txt")

        def fake(path, *args, **kwargs):
            if path == locked:
                raise PermissionError(13, "denied")
            return real(path, *args, **kwargs)

        with mock.patch("builtins.open", fake):
            self.assertEqual(self.titles(), "1 source files or folders could not be read, so they were not compared")


if __name__ == "__main__":
    unittest.main()
