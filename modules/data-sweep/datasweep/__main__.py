"""python3 -m datasweep PATH... [--out alerts.jsonl]"""
import argparse
import socket
import sys

from .alerts import line
from .scan import scan

ap = argparse.ArgumentParser(prog="data-sweep", usage=__doc__)
ap.add_argument("paths", nargs="+")
ap.add_argument("--out")
a = ap.parse_args()
found = [x for p in a.paths for x in scan(p, socket.gethostname())]
out = open(a.out, "a", encoding="utf-8") if a.out else sys.stdout
out.write("".join(line(x) for x in found))
sys.exit(1 if found else 0)
