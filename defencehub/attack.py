"""MITRE ATT&CK technique -> tactics, from the copy in data/attack.json (built from MITRE's own file).
The copy is from November 2026, where Defense Evasion is split into Stealth and Defense Impairment;
both sit where Defense Evasion used to in the kill-chain order."""
import json
import os

ORDER = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence", "Privilege Escalation",
         "Stealth", "Defense Impairment", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command And Control",
         "Exfiltration", "Impact"]
_DATA = None


def data():
    global _DATA
    if _DATA is None:
        with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "attack.json")) as fh:
            _DATA = json.load(fh)
    return _DATA


def lookup(tid):
    """(name, [tactics in kill-chain order]) for a technique id; a sub-technique falls back to its parent."""
    t = data()["techniques"]
    e = t.get(tid) or t.get(tid.split(".")[0]) if tid else None
    if not e:
        return "", []
    return e["name"], sorted(e["tactics"], key=lambda x: ORDER.index(x) if x in ORDER else 99)


def stage(tid):
    """Index of the earliest tactic of a technique in the kill-chain order, or None."""
    _, tac = lookup(tid)
    return ORDER.index(tac[0]) if tac and tac[0] in ORDER else None
