"""python3 -m vendorwatch [--vendors vendors.csv] [--accounts accounts.csv]"""
import argparse
import sys

from .alerts import line
from .check import check

ap = argparse.ArgumentParser(prog="vendor-watch", usage=__doc__)
ap.add_argument("--vendors")
ap.add_argument("--accounts")
ap.add_argument("--out")
a = ap.parse_args()
if not (a.vendors or a.accounts):
    ap.error("give --vendors, --accounts or both")
found = check(a.vendors, a.accounts)
out = open(a.out, "a", encoding="utf-8") if a.out else sys.stdout
out.write("".join(line(x) for x in found))
sys.exit(1 if any(x["severity"] == "high" for x in found) else 0)
