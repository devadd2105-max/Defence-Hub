"""python3 -m procsentry scan|watch [--out alerts.jsonl] [--allow /path/prefix] [--seconds N]"""
import argparse
import sys

from .alerts import line
from .watch import Watcher

ap = argparse.ArgumentParser(prog="proc-sentry", usage=__doc__)
ap.add_argument("cmd", choices=["scan", "watch"])
ap.add_argument("--out")
ap.add_argument("--allow", action="append", default=[])
ap.add_argument("--seconds", type=float)
a = ap.parse_args()
out = open(a.out, "a", encoding="utf-8") if a.out else sys.stdout


def emit(alert):
    out.write(line(alert))
    out.flush()


w = Watcher(emit, a.allow)
try:
    w.scan() if a.cmd == "scan" else w.watch(a.seconds)
except KeyboardInterrupt:
    pass
