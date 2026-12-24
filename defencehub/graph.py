"""The graph engine: alerts are nodes, and an edge between two alerts is only drawn when the evidence
for it is good enough. It differs from the simple engine (correlate.py) in four ways.

1. Identities. 'ACME\\jpatel' and 'Jun.Patel@acme.example' are one staff account. 'lee@partner.example'
   is an outside sender and is not the staff account 'lee'.
2. Evidence has a weight. A file hash or an attacker's address is strong; sharing only a machine is weak.
3. Weak alerts need more. A medium or low alert joins through a strong key, or when it happens soon
   after and continues the attack's order. Two serious alerts can bridge up to seven days.
4. Different attackers stay apart. Two sign-in or web alerts from different outside addresses are not
   joined just because they hit the same machine.
"""
import ipaddress
from collections import defaultdict
from datetime import timedelta

from . import attack, correlate
from .correlate import DOMAIN, SHA256, STOP_USERS, TLDS, ts

WEIGHT = {"hash": 5, "extaddr": 4, "dom": 3, "user": 3, "asset": 2.5, "host": 2.5, "intaddr": 2.5}
STRONG = {"hash", "extaddr", "dom"}
INBOUND = {"log-lens", "access-audit", "login-shield", "front-gate"}
INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128")]


def internal_ip(s):
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    return any(ip.version == n.version and ip in n for n in INTERNAL_NETS)


class Identities:
    def __init__(self, alerts, assets, org=()):
        self.org = {o.lower() for o in org}
        netbios, bare, by_domain = set(), set(), defaultdict(set)
        for a in alerts:
            u = (a.get("user") or "").strip().lower()
            if "\\" in u:
                netbios.add(u.split("\\")[0])
                bare.add(u.split("\\")[-1])
            elif "@" in u:
                by_domain[u.split("@", 1)[1]].add(u.split("@")[0])
            elif u:
                bare.add(u)
        listed = {k[5:] for k in assets.alias if k.startswith("user:")}
        for d, names in by_domain.items():
            if d.split(".")[0] in netbios or len(names & (listed | bare)) >= 2:
                self.org.add(d)
        self.bare = bare | listed

    def __call__(self, u):
        u = (u or "").strip().lower()
        if "\\" in u:
            u = u.split("\\")[-1]
        if "@" in u:
            name, domain = u.split("@", 1)
            if domain not in self.org:
                return f"ext:{u}"
            u = name
            parts = u.replace("_", ".").split(".")
            if u not in self.bare and len(parts) == 2 and all(parts):
                options = [c for c in (parts[0][0] + parts[1], parts[0] + parts[1], parts[0] + parts[1][0]) if c in self.bare]
                if len(set(options)) == 1:
                    u = options[0]
        return "" if u in STOP_USERS else u


def keys(a, assets, who):
    """{key: kind} for one alert."""
    out = {}

    def addr(v):
        k = assets(f"addr:{v}")
        out[k] = "asset" if k.startswith("asset:") else ("intaddr" if internal_ip(v) else "extaddr")

    def user(v):
        n = who(v)
        if n:
            k = assets(f"user:{n}")
            out[k] = "user"                        # an account, even when the asset list ties it to a machine

    for field in ("host", "ip"):
        v = (a.get(field) or "").strip().lower()
        if not v:
            continue
        if correlate.is_ip(v):
            addr(v)
        else:
            short = v.rstrip("$").split(".")[0]
            k = assets(f"host:{short}")
            out[k] = "asset" if k.startswith("asset:") else "host"
    user(a.get("user"))
    for part in (a.get("entity") or "").lower().replace(",", " ").split():
        part = part.strip("<>()\"'")
        if "@" in part:
            if part.split("@")[1] in who.org:
                user(part)
                continue
            part = part.split("@")[1]
        if correlate.is_ip(part):
            addr(part)
        elif DOMAIN.match(part) and part not in who.org and (len(part.rsplit(".", 1)[1]) == 2 or part.rsplit(".", 1)[1] in TLDS) \
                and not part.endswith((".exe", ".dll", ".py", ".js", ".sh", ".json", ".txt", ".ts")):
            out[f"dom:{part}"] = "dom"
    for h in SHA256.findall((a.get("evidence") or "").lower()):
        out[f"hash:{h}"] = "hash"
    return out


def edge(a, b, shared, gap, window):
    """Score for joining an earlier alert a to a later alert b, or None."""
    kinds = set(shared.values())
    sa, sb = attack.stage(a["technique"]), attack.stage(b["technique"])
    onward = sa is None or sb is None or sb >= sa
    ranks = sorted((correlate.RANK[a["severity"]], correlate.RANK[b["severity"]]))
    if gap > window:
        if not (ranks[0] == 3 and onward and gap <= 7 * window):
            return None
    if ranks[0] < 3 and not kinds & STRONG:
        limit = window / 2 if ranks[0] == 2 else window / 12
        if not (ranks[1] == 3 and onward and gap <= limit):
            return None
    return max(WEIGHT[k] for k in kinds) + 0.5 * (len(shared) - 1) + 0.5 * onward + 0.3 * ranks[0] - gap / (7 * window)


def attackers(a, k):
    if a["tool"] in INBOUND or a["layer"] == "email":
        return {x for x, kind in k.items() if kind == "extaddr"}
    return set()


def run(alerts, window=timedelta(hours=24), assets=None, spread=6, ignore=(), org=()):
    assets = assets or correlate.Assets()
    posture = [a for a in alerts if a["tool"] in correlate.POSTURE_TOOLS or not a.get("time")]
    events = correlate.fold([a for a in alerts if a not in posture])
    events.sort(key=lambda a: a["time"])
    who = Identities(alerts, assets, org)
    ks = [keys(a, assets, who) for a in events]
    seen = defaultdict(set)
    for k in ks:
        parts = {x for x, kind in k.items() if kind in ("host", "asset", "user", "intaddr")}
        for x in k:
            seen[x] |= parts - {x}
    skip = {x for k in ks for x, kind in k.items() if kind not in ("extaddr", "hash") and len(seen[x]) >= spread} | {i.lower() for i in ignore}
    by_key = defaultdict(list)
    for i, k in enumerate(ks):
        for x in k:
            if x not in skip:
                by_key[x].append(i)
    pairs = defaultdict(dict)
    for x, members in by_key.items():
        for n, j in enumerate(members):
            for i in members[max(0, n - 60):n]:
                pairs[(i, j)][x] = ks[j][x]
    edges = []
    for (i, j), shared in pairs.items():
        a, b = events[i], events[j]
        gap = max(timedelta(), ts(b) - ts(dict(a, time=a["_last"] or a["time"])))
        score = edge(a, b, shared, gap, window)
        if score is not None:
            edges.append((score, i, j, shared))
    uf = correlate.UF(len(events))
    actors = {i: attackers(a, ks[i]) for i, a in enumerate(events)}
    links = []
    for score, i, j, shared in sorted(edges, key=lambda e: (-e[0], e[1], e[2])):
        ri, rj = uf.find(i), uf.find(j)
        if ri == rj:
            continue
        if actors[ri] and actors[rj] and not actors[ri] & actors[rj] and set(shared.values()) <= {"host", "asset", "intaddr"}:
            continue
        merged = actors[ri] | actors[rj]
        uf.join(ri, rj)
        actors[uf.find(ri)] = merged
        links.append((i, j, sorted(shared), round(score, 2)))
    groups = defaultdict(list)
    for i in range(len(events)):
        groups[uf.find(i)].append(i)
    incidents = []
    for members in groups.values():
        kset = set().union(*(ks[i] for i in members)) - skip
        inc = correlate.build([events[i] for i in members], kset)
        inc["links"] = [{"from": events[i]["_ids"][0], "to": events[j]["_ids"][0], "why": why, "score": s}
                        for i, j, why, s in links if i in members]
        incidents.append(inc)
    used = set()
    pk = [set(keys(p, assets, who)) for p in posture]
    for inc in incidents:
        inc["weaknesses"] = [p for p, k in zip(posture, pk) if {x for x in k & inc["_keys"] if not x.startswith("dom:")}]
        used |= {p["_id"] for p in inc["weaknesses"]}
    incidents.sort(key=lambda x: (-x["score"], x["start"]))
    for n, inc in enumerate(incidents, 1):
        inc["id"] = f"INC-{n:03d}"
    return {"incidents": incidents, "posture": [p for p in posture if p["_id"] not in used], "common_keys": sorted(skip),
            "events": len(events), "alerts": len(alerts), "tools": sorted({a["tool"] for a in alerts})}
