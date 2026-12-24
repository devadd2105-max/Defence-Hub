"""python3 -m phonecheck                 check the phone plugged in (needs adb and USB debugging)
python3 -m phonecheck --facts f.json   check saved readings
--host NAME puts your own name for the phone in the alerts (default: its model)"""
import argparse
import json
import subprocess
import sys

from .alerts import line
from .check import check, collect

ap = argparse.ArgumentParser(prog="phone-check", usage=__doc__)
ap.add_argument("--facts")
ap.add_argument("--save", help="also save the raw readings (they list your apps)")
ap.add_argument("--host", default="")
a = ap.parse_args()
try:
    if a.facts:
        with open(a.facts, encoding="utf-8", errors="replace") as fh:
            facts = json.load(fh)
        if not isinstance(facts, dict) or not all(isinstance(v, (str, type(None))) for v in facts.values()):
            raise ValueError("not a readings file")
    else:
        facts = collect()
except (OSError, ValueError, RecursionError, RuntimeError, subprocess.TimeoutExpired) as e:
    sys.exit(f"Nothing was checked: {e}")
if a.save:
    with open(a.save, "w", encoding="utf-8") as fh:
        json.dump(facts, fh, indent=1)
found = check(facts)
for x in found:
    x["host"] = a.host or x["host"]
sys.stdout.write("".join(line(x) for x in found))
if not a.facts:
    print("Turn USB debugging off again when you are done.", file=sys.stderr)
sys.exit(1 if any(x["severity"] == "high" for x in found) else 0)
