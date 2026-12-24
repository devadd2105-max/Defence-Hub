"""python3 -m dataguard serve --backend http://127.0.0.1:8000 [--listen 127.0.0.1:8001] [--config limits.json]
python3 -m dataguard learn ledger.jsonl > limits.json      set limits from normal traffic
python3 -m dataguard report ledger.jsonl > incident.md     write the incident report"""
import argparse
import json
import sys

from .guard import DEFAULTS, Guard
from .learn import learn
from .proxy import serve
from .report import report

ap = argparse.ArgumentParser(prog="data-guard", usage=__doc__)
ap.add_argument("cmd", choices=["serve", "learn", "report"])
ap.add_argument("ledger", nargs="?")
ap.add_argument("--backend")
ap.add_argument("--listen", default="127.0.0.1:8001")
ap.add_argument("--config")
ap.add_argument("--alerts", default="alerts.jsonl")
ap.add_argument("--log", default="ledger.jsonl")
a = ap.parse_args()
try:
    if a.cmd == "serve":
        if not a.backend:
            ap.error("serve needs --backend")
        limits = {}
        if a.config:
            with open(a.config, encoding="utf-8") as fh:
                limits = json.load(fh)
            if not isinstance(limits, dict) or set(limits) - set(DEFAULTS) or not all(type(v) is int and v >= 0 for v in limits.values()):
                sys.exit("limits file: unknown setting or not a whole number")
        serve(Guard(limits), a.listen, a.backend, a.alerts, a.log)
    else:
        with open(a.ledger or a.log, encoding="utf-8", errors="replace") as fh:
            print(json.dumps(learn(fh)) if a.cmd == "learn" else report(fh), end="")
except (OSError, ValueError) as e:
    sys.exit(str(e))
