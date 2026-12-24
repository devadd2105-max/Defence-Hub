"""python3 -m cloudlint FILE... [--out alerts.jsonl]"""
import argparse
import os
import sys

from .alerts import line
from .lint import lint

ap = argparse.ArgumentParser(prog="cloud-lint", usage=__doc__)
ap.add_argument("files", nargs="+")
ap.add_argument("--out")
a = ap.parse_args()
found, unread = [], 0
for path in a.files:
    try:
        with open(path, encoding="utf-8-sig") as fh:
            found += lint(os.path.basename(path), fh.read())
    except (OSError, ValueError, AttributeError, TypeError) as e:
        unread += 1
        print(f"{path}: could not read ({type(e).__name__})", file=sys.stderr)
out = open(a.out, "a", encoding="utf-8") if a.out else sys.stdout
out.write("".join(line(x) for x in found))
sys.exit(2 if unread else 1 if any(x["severity"] == "high" for x in found) else 0)
