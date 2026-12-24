"""Join alerts from different tools into incidents.

1. Repeats are folded: the same tool saying the same thing about the same things within an hour
   becomes one alert with a count.
2. Each alert is reduced to keys: the machine, the account, the other address, a domain, a file hash.
   An asset list can say that a host name, its IP addresses and its owner are the same thing.
3. Alerts that share a key and are no more than `window` apart are joined (an attack chain can be
   longer than the window, as long as each step is close to the one before).
4. Keys that tie together many unrelated machines (a DNS server, a proxy, an admin account) are
   left out of the joining, and listed so a person can see that.
5. Findings with no time (settings, secrets, old packages, weak headers) are not events. They are
   attached to an incident when they are about the same machine, as 'weaknesses that may have helped'.
"""
import csv
import ipaddress
import re
from collections import defaultdict
from datetime import datetime, timedelta

from . import attack

POSTURE_TOOLS = {"harden-check", "secret-sweep", "dep-audit", "web-guard", "firewall-lint", "cloud-lint", "vendor-watch", "data-sweep", "leak-watch", "lock-check", "phone-check"}
RANK = {"high": 3, "medium": 2, "low": 1}
STOP_USERS = {"root", "admin", "administrator", "system", "guest", "nobody", "user", "test", "-", "unknown", "anonymous"}
DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$")
TLDS = set("com net org edu gov mil int info biz io ai app dev xyz top online site cloud co me tv cc ly gg sh "
           "shop store tech live news blog page link click work email zip mov example test invalid local internal localhost lan arpa".split())
SHA256 = re.compile(r"\b[0-9a-f]{64}\b")


def ts(a):
    return datetime.fromisoformat(a["time"]) if a.get("time") else None


def is_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def private(s):
    try:
        return ipaddress.ip_address(s).is_private
    except ValueError:
        return False


class Assets:
    """CSV with columns host, ips, users (ips and users separated by ';'). Each row is one machine."""

    def __init__(self, path=None):
        self.alias = {}
        if not path:
            return
        with open(path, newline="", encoding="utf-8", errors="replace") as fh:
            for row in csv.DictReader(fh):
                if not isinstance(row, dict):
                    continue
                host = str(row.get("host") or "").strip().lower()
                if not host:
                    continue
                canon = f"asset:{host}"
                self.alias[f"host:{host}"] = canon
                for ip in str(row.get("ips") or "").split(";"):
                    if ip.strip():
                        self.alias[f"addr:{ip.strip().lower()}"] = canon
                for u in str(row.get("users") or "").split(";"):
                    if u.strip():
                        self.alias.setdefault(f"user:{norm_user(u)}", canon)

    def __call__(self, k):
        return self.alias.get(k, k)


def norm_user(u):
    u = u.strip().lower()
    if "\\" in u:
        u = u.split("\\")[-1]
    return u.split("@")[0] if "@" in u else u


def keys(a, assets):
    out = set()
    for field in ("host", "ip"):
        v = (a.get(field) or "").strip().lower()
        if v:
            out.add(assets(f"addr:{v}" if is_ip(v) or ":" in v else f"host:{v}"))
    u = norm_user(a.get("user") or "")
    if u and u not in STOP_USERS:
        out.add(assets(f"user:{u}"))
    for part in re.split(r"[,\s]+", (a.get("entity") or "").lower()):
        part = part.strip("<>()\"'")
        if "@" in part:
            part = part.split("@")[1]
        if is_ip(part):
            out.add(assets(f"addr:{part}"))
        elif DOMAIN.match(part) and (len(part.rsplit(".", 1)[1]) == 2 or part.rsplit(".", 1)[1] in TLDS) \
                and not part.endswith((".exe", ".dll", ".py", ".js", ".sh", ".json", ".txt", ".ts")):
            out.add(f"dom:{part}")
    for h in SHA256.findall((a.get("evidence") or "").lower()):
        out.add(f"hash:{h}")
    return out


def fold(alerts, gap=timedelta(hours=1)):
    """Fold repeats of the same alert into one, keeping the first time, the last time and a count."""
    out, last = [], {}
    for a in sorted(alerts, key=lambda a: (a.get("time") or "", a["_id"])):
        sig = (a["tool"], a["technique"], a["title"] if not a["technique"] else "", a["host"], a["user"], a["ip"], a["entity"])
        t = ts(a)
        prev = last.get(sig)
        if prev is not None and t and prev.get("_last") and t - datetime.fromisoformat(prev["_last"]) <= gap:
            prev["_count"] += 1
            prev["_last"] = a["time"]
            prev["_ids"].append(a["_id"])
            continue
        b = dict(a, _count=1, _last=a.get("time") or "", _ids=[a["_id"]])
        last[sig] = b
        out.append(b)
    return out


class UF:
    def __init__(self, n):
        self.p = list(range(n))

    def find(self, i):
        while self.p[i] != i:
            self.p[i] = self.p[self.p[i]]
            i = self.p[i]
        return i

    def join(self, a, b):
        a, b = self.find(a), self.find(b)
        if a != b:
            self.p[max(a, b)] = min(a, b)


def common_keys(events, ks, spread):
    """Keys seen with `spread` or more different machines or accounts are shared infrastructure (a DNS server,
    a proxy, a CDN name, an admin account), except outside (public) addresses, which are kept because one
    attacker address hitting many accounts is the point of a spray."""
    machines = defaultdict(set)
    for a, k in zip(events, ks):
        hosts = {x for x in k if x.startswith(("host:", "asset:", "user:")) or (x.startswith("addr:") and private(x[5:]))}
        for x in k:
            machines[x] |= hosts - {x}
    out = set()
    for k, m in machines.items():
        if len(m) >= spread and (k.startswith(("host:", "asset:", "user:", "dom:")) or (k.startswith("addr:") and private(k[5:]))):
            out.add(k)
    return out


def run(alerts, window=timedelta(hours=24), assets=None, spread=6, ignore=()):
    assets = assets or Assets()
    posture = [a for a in alerts if a["tool"] in POSTURE_TOOLS or not a.get("time")]
    events = fold([a for a in alerts if a not in posture])
    events.sort(key=lambda a: a["time"])
    ks = [keys(a, assets) for a in events]
    skip = common_keys(events, ks, spread) | {i.lower() for i in ignore}
    uf = UF(len(events))
    last = {}
    for i, (a, k) in enumerate(zip(events, ks)):
        t = ts(a)
        for x in k - skip:
            j = last.get(x)
            if j is not None and t - datetime.fromisoformat(events[j]["_last"] or events[j]["time"]) <= window:
                uf.join(i, j)
            last[x] = i
    groups = defaultdict(list)
    for i in range(len(events)):
        groups[uf.find(i)].append(i)
    incidents = []
    for members in groups.values():
        items = [events[i] for i in members]
        kset = set().union(*(ks[i] for i in members)) - skip
        incidents.append(build(items, kset))
    used = set()
    pk = [keys(p, assets) for p in posture]
    for inc in incidents:
        inc["weaknesses"] = [p for p, k in zip(posture, pk) if k & inc["_keys"] and (k & inc["_keys"]) - {x for x in k if x.startswith("dom:")}]
        used |= {p["_id"] for p in inc["weaknesses"]}
    incidents.sort(key=lambda x: (-x["score"], x["start"]))
    for n, inc in enumerate(incidents, 1):
        inc["id"] = f"INC-{n:03d}"
    loose = [p for p in posture if p["_id"] not in used]
    return {"incidents": incidents, "posture": loose, "common_keys": sorted(skip), "events": len(events), "alerts": len(alerts),
            "tools": sorted({a["tool"] for a in alerts})}


def build(items, kset):
    items.sort(key=lambda a: a["time"])
    tactics = []
    for a in items:
        name, tac = attack.lookup(a["technique"])
        a["_tactics"] = tac
        a["_technique_name"] = name
        for t in tac[:1]:
            if t not in tactics:
                tactics.append(t)
    layers = sorted({a["layer"] for a in items})
    top = max(RANK[a["severity"]] for a in items)
    stages = sorted({attack.ORDER.index(t) for t in tactics if t in attack.ORDER})
    score = top * 10 + 6 * (len(layers) - 1) + 4 * (len(stages) - 1 if stages else 0) + min(8, len({(a["tool"], a["technique"], a["title"]) for a in items}))
    if top == 3 and len(layers) >= 2 and len(stages) >= 2:
        label = "likely attack: several layers and stages"
    elif top == 3:
        label = "check: one strong signal"
    else:
        label = "low: weak signals only"
    return {"alerts": items, "_keys": kset, "layers": layers, "tools": sorted({a["tool"] for a in items}),
            "tactics": sorted(tactics, key=attack.ORDER.index) if all(t in attack.ORDER for t in tactics) else tactics,
            "start": items[0]["time"], "end": max(a["_last"] or a["time"] for a in items), "score": score, "label": label,
            "severity": {3: "high", 2: "medium", 1: "low"}[top],
            "entities": sorted(k for k in kset)[:12]}
