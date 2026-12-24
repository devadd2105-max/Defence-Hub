"""python3 -m floodwatch ACCESS_LOG [--host NAME] [--out alerts.jsonl]"""
import argparse
import sys

from .alerts import line
from .detect import detect

ap = argparse.ArgumentParser(prog="flood-watch", usage=__doc__)
ap.add_argument("log")
ap.add_argument("--host", default="")
ap.add_argument("--out")
a = ap.parse_args()
with open(a.log, errors="replace") as fh:
    found = detect(fh, a.host)
out = open(a.out, "a", encoding="utf-8") if a.out else sys.stdout
out.write("".join(line(x) for x in found))
sys.exit(1 if found else 0)
