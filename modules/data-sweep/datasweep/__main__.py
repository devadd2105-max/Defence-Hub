"""python3 -m datasweep PATH... [--out alerts.jsonl]"""
import argparse
import os
import socket
import sys

from .alerts import line
from .scan import scan

ap = argparse.ArgumentParser(prog="data-sweep", usage=__doc__)
ap.add_argument("paths", nargs="+")
ap.add_argument("--out")
a = ap.parse_args()
missing = [p for p in a.paths if not os.path.exists(p)]
for p in missing:
    print(f"{p}: no such file or folder, so it was not scanned", file=sys.stderr)
found = [x for p in a.paths if p not in missing for x in scan(p, socket.gethostname())]
out = open(a.out, "a", encoding="utf-8") if a.out else sys.stdout
out.write("".join(line(x) for x in found))
sys.exit(2 if missing else 1 if found else 0)
