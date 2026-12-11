"""Practice weeks for the hub: alert files, as each tool would write them, with attack chains whose
steps cross layers, hidden among ordinary false alarms. truth.json says which alert belongs to which
chain. Alerts only carry what that kind of tool can see: network tools know IP addresses, file and
settings tools know host names, sign-in tools know accounts. assets.csv links them, as a company's
asset list would. All names and addresses are made up (10.x, 192.0.2.x, 198.51.100.x, 203.0.113.x)."""
import csv
import hashlib
import json
import os
import random
from datetime import datetime, timedelta, timezone

from .alerts import make

FIRST = ["amir", "bea", "chen", "dina", "eli", "farah", "gus", "hana", "ivan", "jia", "kofi", "lena", "ming", "nora", "omar", "priya",
         "quan", "rui", "sara", "tomas", "uma", "vik", "wen", "xin", "yusuf", "zara"]
ORG = "acme.example"


def h(*parts):
    return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()


class World:
    def __init__(self, rnd, machines=40):
        self.rnd = rnd
        self.people = rnd.sample(FIRST, min(len(FIRST), machines // 2 + 4))
        self.hosts = []
        for i in range(machines):
            name = f"{rnd.choice(['lt', 'pc', 'srv', 'web'])}-{i:02d}"
            owner = self.people[i % len(self.people)] if not name.startswith(("srv", "web")) else ""
            self.hosts.append({"host": name, "ip": f"10.{rnd.choice([10, 20, 30])}.{i // 200}.{10 + i}", "owner": owner})
        self.dns_server = "10.0.0.53"
        self.proxy = "10.0.0.3"
        self.used = set()

    def victim(self, kind=None):
        pool = [x for x in self.hosts if (kind is None or x["host"].startswith(kind)) and x["host"] not in self.used] or self.hosts
        v = self.rnd.choice(pool)
        self.used.add(v["host"])
        return v

    def outside(self, net=None):
        return f"{net or self.rnd.choice(['198.51.100', '203.0.113'])}.{self.rnd.randrange(2, 250)}"

    def c2(self):
        return "".join(self.rnd.choice("bcdfghklmnprstvz") for _ in range(self.rnd.randint(9, 15))) + self.rnd.choice([".example", ".test"])


def step(rnd, t, lo, hi):
    return t + timedelta(minutes=rnd.uniform(lo, hi))


# Each template returns a list of (alert, time). Gaps between steps stay under a day.
def phish_to_exfil(w, t):
    r, v = w.rnd, w.victim("lt")
    user = v["owner"] or r.choice(w.people)
    mailsrv, c2ip, c2d, out = w.outside("203.0.113"), w.outside(), w.c2(), w.outside()
    fh = h("payload", t, v["host"])
    s = [(make("mail-trace", "email", "high", "Suspicious email: Invoice overdue from billing@payfast-help.example", "T1566",
               user=f"{user}@{ORG}", ip=mailsrv, entity="billing@payfast-help.example", evidence="DMARC fail; link text lies"), t)]
    t = step(r, t, 5, 240)
    s.append((make("file-sentry", "endpoint", "high", f"New program in a user folder: /home/{user}/Downloads/invoice.bin", "T1204.002",
                   host=v["host"], user=user, entity=f"/home/{user}/Downloads/invoice.bin", evidence=f"sha256 {fh}"), t))
    t = step(r, t, 1, 30)
    s.append((make("safe-triage", "endpoint", "high", "Program invoice.bin looks suspicious", "T1105", entity="invoice.bin",
                   evidence=f"sha256 {fh}; DownloadAndRun"), t))
    t = step(r, t, 2, 60)
    s.append((make("domain-sift", "dns", "high", f"{v['ip']} looked up 64 machine-made-looking names", "T1568.002", host=v["ip"],
                   entity=c2d, evidence="58 did not exist"), t))
    t = step(r, t, 5, 120)
    s.append((make("packet-trail", "network", "high", f"{v['ip']} contacted {c2ip} ({c2d}) every 60 seconds", "T1071.001",
                   host=v["ip"], ip=c2ip, entity=c2d, evidence="timing varies by 4%"), t))
    if r.random() < .7:
        t = step(r, t, 60, 600)
        s.append((make("wire-watch", "network", "high", "Exfiltration Over Alternative Protocol (Exfiltration)", "T1048", host=v["ip"], ip=out,
                       evidence="tens of megabytes to a rare address"), t))
    return s


def ssh_takeover(w, t):
    r, v = w.rnd, w.victim("srv")
    a, acct = w.outside(), r.choice(["deploy", "backup", "ci", "svc_git"])
    s = [(make("log-lens", "identity", "medium", f"{r.randint(80, 400)} failed sign-ins", "T1110.001", host=v["host"], ip=a,
               evidence="sshd log"), t)]
    t = step(r, t, 10, 180)
    s.append((make("log-lens", "identity", "high", f"{acct} signed in after many failures from the same address", "T1078",
                   host=v["host"], user=acct, ip=a, evidence="sshd log"), t))
    t = step(r, t, 2, 60)
    s.append((make("file-sentry", "endpoint", "high", f"SSH: new key in /home/{acct}/.ssh/authorized_keys", "T1098.004", host=v["host"],
                   user=acct, entity=f"/home/{acct}/.ssh/authorized_keys"), t))
    t = step(r, t, 2, 90)
    s.append((make("file-sentry", "endpoint", "high", "Cron: new file etc/cron.d/sysupdate", "T1053.003", host=v["host"],
                   entity="/etc/cron.d/sysupdate"), t))
    if r.random() < .7:
        t = step(r, t, 30, 600)
        s.append((make("wire-watch", "network", "medium", "Network Service Discovery (Discovery)", "T1046", host=v["ip"],
                       evidence="many ports, most unanswered"), t))
    return s


def spray_to_mailbox(w, t):
    r = w.rnd
    a = w.outside("192.0.2")
    users = r.sample(w.people, 3)
    s = [(make("access-audit", "identity", "high", f"Password spray from {a}: 23 accounts in 40 minutes", "T1110.003", ip=a,
               evidence="23 accounts, 1 guess each"), t)]
    t = step(r, t, 5, 120)
    s.append((make("access-audit", "identity", "high", f"{users[0]} signed in from {a} during a spray", "T1078", user=users[0], ip=a), t))
    t = step(r, t, 10, 300)
    a2 = w.outside("192.0.2")
    s.append((make("access-audit", "identity", "high", f"{users[0]} approved an MFA prompt after 9 refusals", "T1621",
                   user=users[0], ip=a2), t))
    if r.random() < .6:
        t = step(r, t, 30, 600)
        s.append((make("mail-trace", "email", "high", f"Suspicious email: Updated bank details from {users[0]}@{ORG}", "T1534",
                       user=f"{r.choice(w.people)}@{ORG}", ip=a2, entity=f"{users[0]}@{ORG}", evidence="sent from an outside address"), t))
    return s


def web_shell(w, t):
    r, v = w.rnd, w.victim("web")
    a, c2ip = w.outside(), w.outside()
    s = [(make("log-lens", "web", "high", "130 requests with SQL injection payloads; 40 got a 2xx response", "T1190", host=v["host"], ip=a), t)]
    t = step(r, t, 5, 200)
    s.append((make("file-sentry", "endpoint", "high", "Web shell: new file var/www/html/uploads/x.php", "T1505.003", host=v["host"],
                   entity="/var/www/html/uploads/x.php"), t))
    t = step(r, t, 10, 400)
    s.append((make("packet-trail", "network", "high", f"{v['ip']} contacted {c2ip} on port 4444 every 30 seconds", "T1071.001",
                   host=v["ip"], ip=c2ip), t))
    return s


def ransomware(w, t):
    r, v = w.rnd, w.victim("pc")
    user = v["owner"] or r.choice(w.people)
    s = [(make("mail-trace", "email", "high", "Suspicious email: Scan from printer with a password-protected zip", "T1027.013",
               user=f"{user}@{ORG}", ip=w.outside("203.0.113"), entity="scanner@printer-docs.example"), t)]
    t = step(r, t, 10, 300)
    s.append((make("file-sentry", "endpoint", "high", "Ransomware: 412 files rewritten with random contents", "T1486", host=v["host"],
                   user=user, entity=f"/home/{user}/Documents"), t))
    return s


def leaver(w, t):
    r, v = w.rnd, w.victim("lt")
    user = v["owner"] or r.choice(w.people)
    out = w.outside()
    s = [(make("access-audit", "identity", "high", f"{user}.left signed in after leaving", "T1078", user=user, ip=w.outside("192.0.2")), t)]
    t = step(r, t, 20, 400)
    s.append((make("wire-watch", "network", "high", "Exfiltration Over Alternative Protocol (Exfiltration)", "T1048", host=v["ip"], ip=out), t))
    return s


TEMPLATES = [phish_to_exfil, ssh_takeover, spray_to_mailbox, web_shell, ransomware, leaver]


def noise(w, t):
    """One false alarm or harmless finding, as the tools really produce them."""
    r = w.rnd
    x = r.choice(w.hosts)
    kind = r.randrange(9)
    if kind == 0:
        return make("domain-sift", "dns", "medium", f"{x['ip']} looked up 11 machine-made-looking names", "T1568.002", host=x["ip"],
                    ip=w.dns_server, entity="d3k9x0m2.cloudfront.net"), t
    if kind == 1:
        return make("wire-watch", "network", r.choice(["medium", "low"]), "Application Layer Protocol: Web Protocols (Command and Control)",
                    "T1071.001", host=x["ip"], ip=w.proxy, evidence="steady clock (an updater)"), t
    if kind == 2:
        return make("file-sentry", "endpoint", "medium", "Systemd: changed file etc/systemd/system/snapd.service", "T1543.002",
                    host=x["host"], entity="/etc/systemd/system/snapd.service"), t
    if kind == 3:
        u = r.choice(w.people)
        return make("access-audit", "identity", r.choice(["medium", "high"]), f"{u} signed in from two countries in 3 hours", "T1078",
                    user=u, ip=w.outside("192.0.2")), t
    if kind == 4:
        return make("mail-trace", "email", "medium", "Suspicious email: newsletter whose link text lies", "T1566",
                    user=f"{r.choice(w.people)}@{ORG}", ip=w.outside("203.0.113"), entity="news@shop-deals.example"), t
    if kind == 5:
        return make("log-lens", "identity", "medium", f"{r.randint(20, 90)} failed sign-ins", "T1110.001", host=r.choice(w.hosts)["host"],
                    ip=w.outside()), t
    if kind == 6:
        return make("packet-trail", "network", "medium", f"{x['ip']} sent 40 MB to a cloud backup service", "T1048", host=x["ip"],
                    ip=w.proxy), t
    if kind == 7:
        return make("log-lens", "web", "low", "232 requests, mostly for missing pages", "T1595.002", host=r.choice(w.hosts)["host"],
                    ip=w.outside()), t
    return make("file-sentry", "endpoint", "low", f"Login: changed file home/{x['owner'] or 'admin'}/.bashrc", "T1546.004", host=x["host"],
                user=x["owner"], entity=f"/home/{x['owner'] or 'admin'}/.bashrc"), t


def posture(w):
    r = w.rnd
    out = []
    for x in r.sample(w.hosts, max(3, len(w.hosts) // 5)):
        kind = r.randrange(4)
        if kind == 0:
            out.append(make("harden-check", "host-config", "medium", "SSH allows password sign-in", "T1110", host=x["host"],
                            entity="PasswordAuthentication yes", time=""))
        elif kind == 1:
            out.append(make("secret-sweep", "code", "high", "AWS key in deploy/config.yml", "T1552.001", host=x["host"],
                            entity="deploy/config.yml", time=""))
        elif kind == 2:
            out.append(make("dep-audit", "dependencies", "high", "django 3.2.0 has 31 known flaws", "", host=x["host"],
                            entity="PyPI:django@3.2.0", time=""))
        else:
            out.append(make("web-guard", "web", "medium", "No Content-Security-Policy", "", host=x["host"], entity=f"https://{x['host']}.{ORG}/", time=""))
    for a in out:
        a["time"] = ""
    return out


def make_week(folder, seed=1, chains=None, noise_n=None, days=7):
    rnd = random.Random(seed)
    w = World(rnd, rnd.randint(30, 60))
    start = datetime(2026, 11, 2, tzinfo=timezone.utc) + timedelta(days=rnd.randrange(20))
    n = chains if chains is not None else rnd.randint(2, 5)
    out, truth = [], {"seed": seed, "chains": [], "alerts": {}}
    for c in range(n):
        tmpl = TEMPLATES[(seed + c) % len(TEMPLATES)] if c < len(TEMPLATES) else rnd.choice(TEMPLATES)
        t0 = start + timedelta(minutes=rnd.uniform(0, (days - 1.5) * 1440))
        steps = tmpl(w, t0)
        truth["chains"].append({"chain": f"C{c + 1}", "kind": tmpl.__name__, "steps": len(steps)})
        for a, t in steps:
            a["time"] = t.replace(microsecond=0).isoformat()
            out.append((a, f"C{c + 1}"))
    for _ in range(noise_n if noise_n is not None else rnd.randint(25, 60)):
        a, t = noise(w, start + timedelta(minutes=rnd.uniform(0, days * 1440)))
        a["time"] = t.replace(microsecond=0).isoformat()
        out.append((a, None))
    for a in posture(w):
        out.append((a, None))
    os.makedirs(folder, exist_ok=True)
    by_tool = {}
    for a, chain in out:
        by_tool.setdefault(a["tool"], []).append((a, chain))
    for tool, items in by_tool.items():
        items.sort(key=lambda x: x[0]["time"])
        name = f"{tool}.jsonl"
        with open(os.path.join(folder, name), "w") as fh:
            for i, (a, chain) in enumerate(items, 1):
                fh.write(json.dumps(a) + "\n")
                truth["alerts"][f"{name}#{i}"] = chain
    with open(os.path.join(folder, "assets.csv"), "w", newline="") as fh:
        wr = csv.writer(fh)
        wr.writerow(["host", "ips", "users"])
        for x in w.hosts:
            wr.writerow([x["host"], x["ip"], x["owner"]])
    with open(os.path.join(folder, "truth.json"), "w") as fh:
        json.dump(truth, fh, indent=1)
    return truth
