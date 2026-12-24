"""Score the hub's joining on practice weeks. Seeds 1-10 were used while building; 101-200 are held
out and were run once at the end.

  chains joined whole   every step of an attack chain ended up in one incident
  pair recall           of all pairs of alerts from the same chain, the share put in the same incident
  pair precision        of all pairs put in the same incident, the share that really belong together
  chains ranked on top  with k chains in the week, chains whose incident is among the top k
  false incidents high  incidents made only of false alarms that were still labelled 'likely attack'
"""
import itertools
import os
import tempfile
from collections import Counter, defaultdict

from . import adapters, correlate, graph, simulate

DEV = range(1, 11)
HELD_OUT = range(101, 201)
FRESH = range(2001, 2101)          # not looked at until the graph engine was finished


def score_week(folder, truth, use_assets=True, engine=graph):
    alerts, _, _ = adapters.read_all([folder])
    assets = correlate.Assets(os.path.join(folder, "assets.csv") if use_assets else None)
    r = engine.run(alerts, assets=assets)
    lab = truth["alerts"]
    tp = fp = fn = 0
    where = {}
    for n, inc in enumerate(r["incidents"]):
        ids = [i for a in inc["alerts"] for i in a["_ids"]]
        for i in ids:
            where[i] = n
        for x, y in itertools.combinations(ids, 2):
            same = lab.get(x) is not None and lab.get(x) == lab.get(y)
            tp += same
            fp += not same
    chain_ids = defaultdict(list)
    for i, c in lab.items():
        if c:
            chain_ids[c].append(i)
    whole = 0
    top = set(range(len(truth["chains"])))
    on_top = 0
    for c, ids in chain_ids.items():
        incs = Counter(where.get(i) for i in ids)
        whole += len(incs) == 1
        main = incs.most_common(1)[0][0]
        on_top += main in top
        for x, y in itertools.combinations(ids, 2):
            fn += where.get(x) != where.get(y)
    false_high = sum(1 for inc in r["incidents"] if inc["label"].startswith("likely")
                     and not any(lab.get(i) for a in inc["alerts"] for i in a["_ids"]))
    return {"chains": len(chain_ids), "whole": whole, "on_top": on_top, "tp": tp, "fp": fp, "fn": fn, "false_high": false_high,
            "incidents": len(r["incidents"]), "alerts": r["alerts"]}


def run(seeds, use_assets=True, engine=graph):
    tot = Counter()
    kinds = Counter()
    kinds_whole = Counter()
    for s in seeds:
        with tempfile.TemporaryDirectory() as d:
            truth = simulate.make_week(d, s)
            got = score_week(d, truth, use_assets, engine)
            tot.update(got)
    p = tot["tp"] / max(1, tot["tp"] + tot["fp"])
    rcl = tot["tp"] / max(1, tot["tp"] + tot["fn"])
    return {"weeks": len(seeds), "alerts": tot["alerts"], "chains": tot["chains"],
            "chains_joined_whole": f"{tot['whole']}/{tot['chains']}", "chains_ranked_on_top": f"{tot['on_top']}/{tot['chains']}",
            "pair_precision": round(p, 3), "pair_recall": round(rcl, 3),
            "false_alarm_incidents_labelled_likely_attack": tot["false_high"], "incidents": tot["incidents"]}
