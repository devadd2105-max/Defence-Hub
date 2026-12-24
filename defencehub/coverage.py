"""Which layers and ATT&CK tactics the set of tools can see, what each tool says it cannot do, and
what no tool covers. Built from data/tools.json (each tool's own README and the ATT&CK ids in its code)."""
import json
import os
from collections import defaultdict

from . import attack

# Tools that find weaknesses before an attack (settings, secrets, old packages, headers, firewall rules)
# rather than signs of one happening.
PREVENT = {"harden-check", "secret-sweep", "dep-audit", "web-guard", "firewall-lint", "cloud-lint", "vendor-watch", "data-sweep",
           "leak-watch", "lock-check", "phone-check"}
LAYERS = ["network", "dns", "email", "endpoint", "host-config", "identity", "web", "code", "dependencies", "cloud", "recovery", "intel", "response", "message", "device"]
# Tools that stop an attack while it is happening, and what they stop.
LIVE = [("Front-Gate", "web attacks, refused before they reach the site"),
        ("Login-Shield", "password guessing, blocked at the server's firewall after the line is crossed"),
        ("Reflex", "any tool's high alert, turned into a firewall block or a locked account within seconds")]
NOT_COVERED = [
    ("recovery", "Backup-Check tests that a backup restores. Nothing rebuilds a machine or recovers files without a good backup."),
    ("cloud", "Cloud-Lint reads AWS exports when you run it. There is no live cloud monitoring."),
    ("mobile", "Phone-Check reads an Android phone's settings when you plug it in. iPhones and tablets are not covered."),
    ("people", "Scam-Check reads a message you paste in. Calls, training and reporting habits are outside what software here can check."),
]


def tools():
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "tools.json")) as fh:
        return json.load(fh)["tools"]


def build(alerts=None):
    ts = tools()
    by_layer = defaultdict(list)
    detect, prevent = defaultdict(set), defaultdict(set)
    for t in ts:
        by_layer[t["layer"]].append(t["tool"])
        side = prevent if t["tool"].lower() in PREVENT else detect
        for tid in t["techniques"]:
            for tac in attack.lookup(tid)[1]:
                side[tac].add(t["tool"])
    seen_layers = {}
    if alerts is not None:
        for a in alerts:
            seen_layers[a["layer"]] = seen_layers.get(a["layer"], 0) + 1
    tactics = [(tac, sorted(detect.get(tac, ())), sorted(prevent.get(tac, ()))) for tac in attack.ORDER if tac != "Defense Evasion"]
    return {"layers": [(l, by_layer.get(l, []), seen_layers.get(l)) for l in LAYERS],
            "tactics": tactics, "tools": ts, "not_covered": NOT_COVERED, "live": LIVE,
            "input_given": alerts is not None}
