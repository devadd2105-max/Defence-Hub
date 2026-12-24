import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODULES = os.path.dirname(HERE)
NEEDS = ("drill-range", "proc-sentry", "backup-check", "cloud-lint", "live-watch")


@unittest.skipUnless(sys.platform.startswith("linux"), "the drills need Linux")
class T(unittest.TestCase):
    def test_blind_spot_does_not_depend_on_where_the_repo_is(self):
        with tempfile.TemporaryDirectory() as d:                       # a copy under /tmp
            for name in NEEDS:
                shutil.copytree(os.path.join(MODULES, name), os.path.join(d, "modules", name),
                                ignore=shutil.ignore_patterns("__pycache__"))
            out = subprocess.run([sys.executable, "-B", os.path.join(d, "modules", "drill-range", "drill.py")],
                                 capture_output=True, text=True, timeout=200).stdout
        row = next(x for x in out.splitlines() if "renamed program" in x)
        self.assertRegex(row, r"\| missed \| (missed|not run) \|")
        self.assertIn("Known blind spots: 2", out)

    def test_only_the_drills_own_alerts_count_for_a_blind_spot(self):
        sys.path.insert(0, HERE)
        import drill
        other = [{"technique": "T1571", "entity": "/usr/bin/other", "evidence": "pid 9"}]
        self.assertFalse(drill.noticed(other, None, "/home/x/.drill-tmp-1"))
        self.assertTrue(drill.noticed([dict(other[0], entity="/home/x/.drill-tmp-1/systemd-helper")], None, "/home/x/.drill-tmp-1"))
        self.assertIsNone(drill.ordinary_folder(["/tmp"]))


if __name__ == "__main__":
    unittest.main()
