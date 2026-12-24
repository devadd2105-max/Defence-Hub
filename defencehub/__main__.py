"""defence-hub: joins the alerts of every tool in the set into incident timelines, and shows what
the set covers and what it does not.

  python3 -m defencehub assets LOGS... [--out assets.csv]
  python3 -m defencehub run PATH... [--assets assets.csv] [--window 24] [--spread 6] [--ignore KEY]
                                    [--year 2026] [--format text|md|json|html]
  python3 -m defencehub coverage [PATH...] [--format md|text|html]
  python3 -m defencehub simulate FOLDER [--seed N]
  python3 -m defencehub evaluate dev|heldout [--no-assets]
  python3 -m defencehub hard

PATH is any mix of files or folders: defence-alert/1 lines (--format alerts from the newer tools)
and the JSON or text that the older tools write.
"""
import argparse
import json
import sys
from datetime import timedelta

from . import adapters, assetlist, correlate, coverage, dashboard, evaluate, graph, hard_cases, report, simulate, threats, unseen_cases


ENGINES = {"graph": graph, "simple": correlate}


def main(argv=None):
    ap = argparse.ArgumentParser(prog="defence-hub", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    al = sub.add_parser("assets", help="build the asset list from Windows event and DHCP logs")
    al.add_argument("paths", nargs="+")
    al.add_argument("--out", help="write the CSV here (default: print it)")
    r = sub.add_parser("run", help="join alerts into incidents")
    r.add_argument("paths", nargs="+")
    r.add_argument("--assets", help="CSV with columns host, ips, users: names that are the same machine")
    r.add_argument("--window", type=float, default=24, help="hours allowed between two linked steps (default 24)")
    r.add_argument("--spread", type=int, default=6, help="a key seen with this many machines or accounts is not used for joining")
    r.add_argument("--ignore", action="append", default=[], help="a key never to join on, e.g. addr:10.0.0.53")
    r.add_argument("--year", type=int, help="year for Wire-Watch times, which carry none")
    r.add_argument("--format", default="text", choices=list(report.FORMATS))
    r.add_argument("--engine", default="graph", choices=["graph", "simple"])
    r.add_argument("--org", action="append", default=[], help="your email domain, e.g. acme.example")
    c = sub.add_parser("coverage", help="the coverage map, optionally with what an input contains")
    c.add_argument("paths", nargs="*")
    c.add_argument("--format", default="md", choices=["md", "text", "html"])
    s = sub.add_parser("simulate", help="write a practice week of alerts with hidden attack chains")
    s.add_argument("folder")
    s.add_argument("--seed", type=int, default=7)
    e = sub.add_parser("evaluate", help="score the joining on practice weeks")
    e.add_argument("split", choices=["dev", "heldout", "fresh"])
    e.add_argument("--no-assets", action="store_true")
    e.add_argument("--engine", default="graph", choices=["graph", "simple"])
    h = sub.add_parser("hard", help="cases that show where the joining fails")
    h.add_argument("--engine", default="graph", choices=["graph", "simple"])
    h.add_argument("--unseen", action="store_true", help="the cases not used while building the graph engine")
    d = sub.add_parser("dashboard", help="the live dashboard over a folder of tool reports")
    d.add_argument("folder", nargs="?", default="alerts")
    d.add_argument("--assets")
    d.add_argument("--port", type=int, default=8787)
    d.add_argument("--keys", help="live-watch agent keys, to also accept signed alerts from other machines' agents")
    d.add_argument("--year", type=int)
    d.add_argument("--demo", metavar="FILE", help="write one self-contained demo page instead of serving")
    sub.add_parser("threats", help="what the set does against each kind of incident")
    a = ap.parse_args(argv)
    if a.cmd == "assets":
        rows, dropped = assetlist.build(a.paths)
        if a.out:
            with open(a.out, "w", newline="") as fh:
                assetlist.write(rows, fh)
        else:
            assetlist.write(rows, sys.stdout)
        for d in dropped:
            print("left out: " + d, file=sys.stderr)
        print(f"{len(rows)} machines listed, {len(dropped)} entries left out. Read it before relying on it.", file=sys.stderr)
        return 0
    if a.cmd == "threats":
        print(threats.markdown(), end="")
        return 0
    if a.cmd == "dashboard":
        if a.demo:
            with open(a.demo, "w", encoding="utf-8") as fh:
                fh.write(dashboard.demo(a.folder, a.assets))
            return 0
        dashboard.serve(a.folder, a.assets, a.port, a.keys, a.year)

    if a.cmd == "simulate":
        t = simulate.make_week(a.folder, a.seed)
        print(f"wrote {len(t['alerts'])} alerts with {len(t['chains'])} hidden attack chains to {a.folder} (answers in truth.json)")
        return 0
    if a.cmd == "evaluate":
        seeds = {"dev": evaluate.DEV, "heldout": evaluate.HELD_OUT, "fresh": evaluate.FRESH}[a.split]
        print(json.dumps(evaluate.run(seeds, not a.no_assets, ENGINES[a.engine]), indent=1))
        return 0
    if a.cmd == "hard":
        print(hard_cases.render(ENGINES[a.engine], unseen_cases.cases if a.unseen else None))
        return 0
    if a.cmd == "coverage":
        alerts = adapters.read_all(a.paths)[0] if a.paths else None
        cov = coverage.build(alerts)
        if a.format == "md":
            print("\n".join(report.coverage_md(cov)))
        elif a.format == "html":
            print(f"<!doctype html><meta charset='utf-8'><style>{report.CSS}</style>" + report.coverage_html(cov))
        else:
            print(report.text({"alerts": 0, "events": 0, "incidents": [], "posture": [], "common_keys": []}, cov).split("\n", 1)[1])
        return 0
    alerts, problems, _ = adapters.read_all(a.paths, a.year)
    extra = {"org": a.org} if a.engine == "graph" else {}
    res = ENGINES[a.engine].run(alerts, timedelta(hours=a.window), correlate.Assets(a.assets), a.spread, a.ignore, **extra)
    sys.stdout.write(report.FORMATS[a.format](res, coverage.build(alerts), problems))
    return 0


if __name__ == "__main__":
    sys.exit(main())
