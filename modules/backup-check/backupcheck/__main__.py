"""python3 -m backupcheck SOURCE_FOLDER BACKUP_FOLDER [--max-age-hours 26] [--state state.json] [--out alerts.jsonl]"""
import argparse
import sys

from .alerts import line
from .check import check

ap = argparse.ArgumentParser(prog="backup-check", usage=__doc__)
ap.add_argument("source")
ap.add_argument("backups")
ap.add_argument("--max-age-hours", type=float, default=26)
ap.add_argument("--sample", type=int, default=50)
ap.add_argument("--state")
ap.add_argument("--out")
a = ap.parse_args()
found = check(a.source, a.backups, a.max_age_hours, a.sample, a.state)
text = "".join(line(x) for x in found)
if a.out:
    with open(a.out, "a", encoding="utf-8") as fh:
        fh.write(text)
else:
    sys.stdout.write(text)
sys.exit(1 if any(x["severity"] == "high" for x in found) else 0)
