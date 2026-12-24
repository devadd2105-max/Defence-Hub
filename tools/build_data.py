"""Build the hub's two data files from the sibling tool repos (run from the folder that holds them).
data/attack.json  technique id -> name and tactics, from ATTACK-Assistant's copy of MITRE ATT&CK.
data/tools.json   each tool's layer, headline results, limits and the ATT&CK ids its code can raise."""
import json
import os
import re
import sys

ROOT = sys.argv[1] if len(sys.argv) > 1 else ".."
TOOLS = [("Wire-Watch", "wirewatch", "network", "flow records (CSV)"),
         ("Packet-Trail", "packettrail", "network", "packet captures (pcap, pcapng)"),
         ("Firewall-Lint", "fwlint", "network", "firewall rules (iptables-save)"),
         ("Domain-Sift", "domainsift", "dns", "DNS logs"),
         ("Mail-Trace", "mailtrace", "email", "saved emails (.eml)"),
         ("Safe-Triage", "triage", "endpoint", "Windows programs (PE files), never run"),
         ("File-Sentry", "filesentry", "endpoint", "file system snapshots and changes"),
         ("Harden-Check", "hardencheck", "host-config", "a Linux machine's settings"),
         ("Access-Audit", "accessaudit", "identity", "sign-in logs and account lists"),
         ("Log-Lens", "loglens", "identity", "SSH and web server logs"),
         ("Hop-Watch", "hopwatch", "identity", "Windows events, SSH and network logs between machines"),
         ("Secret-Sweep", "secretsweep", "code", "code and config files"),
         ("Dep-Audit", "depaudit", "dependencies", "lock files and requirements"),
         ("Web-Guard", "webguard", "web", "saved responses and certificates"),
         ("ATTACK-Assistant", "attackask", "intel", "questions about attacker behaviour"),
         ("Front-Gate", "frontgate", "web", "live web requests, as a reverse proxy"),
         ("Login-Shield", "loginshield", "identity", "sign-in logs as they are written"),
         ("Reflex", "reflex", "response", "other tools' alerts, as they arrive")]
TECH = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")


def limits(readme):
    m = re.search(r"^## (?:Honest limits|Limits|What the results say)\s*\n(.*?)(?=^## |\Z)", readme, re.S | re.M)
    out = []
    for line in (m.group(1) if m else "").splitlines():
        line = line.strip()
        if line.startswith("- "):
            b = re.match(r"- \*\*(.+?)\*\*", line)
            out.append(b.group(1).rstrip(".") if b else re.sub(r"[*`]", "", line[2:]).split(". ")[0])
        elif line.startswith("|") and "| yes |" in line and line.rstrip("| ").endswith("nothing"):
            out.append("Misses: " + line.strip("| ").split(" |")[0].lower())
    return out[:6]


attack = json.load(open(os.path.join(ROOT, "ATTACK-Assistant/data/techniques.json")))
tech = {t["id"]: {"name": t["name"], "tactics": t["tactics"]} for t in attack["techniques"]}
json.dump({"source": attack["source"], "modified": attack["data_modified"], "techniques": tech},
          open("data/attack.json", "w"), separators=(",", ":"))

tools = []
for name, pkg, layer, sees in TOOLS:
    d = os.path.join(ROOT, name)
    ids = set()
    for base, _, files in os.walk(os.path.join(d, pkg)):
        for f in files:
            if f.endswith(".py") and f not in ("simulate.py", "hard_cases.py", "evaluate.py", "livetest.py"):
                ids |= set(TECH.findall(open(os.path.join(base, f), encoding="utf-8").read()))
    if pkg in ("attackask", "reflex"):          # these answer questions or act on alerts; they detect nothing themselves
        ids = set()
    site = json.load(open(os.path.join(d, "site.json")))
    readme = open(os.path.join(d, "README.md"), encoding="utf-8").read()
    tools.append({"tool": name, "layer": layer, "sees": sees, "repo": f"devadd2105-max/{name}",
                  "page": f"https://devadd2105-max.github.io/{name}/",
                  "results": [f"{s['value']} {s['label']} ({s.get('note', '')})".replace(' ()', '') for s in site["stats"][:3]],
                  "limits": limits(readme), "techniques": sorted(i for i in ids if i in tech)})
# the modules that live inside this repo are kept as they are
tools += [t for t in json.load(open("data/tools.json"))["tools"] if t["tool"] not in {n for n, *_ in TOOLS}]
json.dump({"tools": tools}, open("data/tools.json", "w"), indent=1)
for t in tools:
    print(f"{t['tool']:17} {t['layer']:13} {len(t['techniques']):3} techniques, {len(t['limits'])} limits")
