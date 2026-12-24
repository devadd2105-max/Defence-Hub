"""python3 -m leakwatch                     type one password (it is not shown or stored)
python3 -m leakwatch --export logins.csv   check a password manager's export"""
import argparse
import getpass
import http.client
import sys

from .alerts import line
from .check import check, read_export

ap = argparse.ArgumentParser(prog="leak-watch", usage=__doc__)
ap.add_argument("--export")
a = ap.parse_args()
try:
    rows = read_export(a.export) if a.export else [("typed password", "", getpass.getpass("Password to check: "))]
    found = check(rows)
except (OSError, ValueError, http.client.HTTPException) as e:
    sys.exit(f"Could not finish the check, so treat nothing as cleared: {e}")
sys.stdout.write("".join(line(x) for x in found))
print(f"{len(rows)} checked, {len(found)} findings.", file=sys.stderr)
if a.export:
    print("Delete the export file now. It holds your passwords in plain text.", file=sys.stderr)
sys.exit(1 if any(x["severity"] == "high" for x in found) else 0)
