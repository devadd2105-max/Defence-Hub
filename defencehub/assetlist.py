"""Build the asset list from logs, so nobody has to type it.

Reads three kinds of record, each of which states who is who at first hand:
  Sysmon event 3 (a connection this machine started): the machine's name and its own address
  Windows sign-in 4624 at the keyboard or by Remote Desktop: who uses the machine
  DHCP server logs (Windows DhcpSrvLog, or dhcpd "DHCPACK" lines): which name got which address

Anything two machines both claim is left out and reported, because a wrong row joins the wrong
alerts. A user is only listed when they sat at exactly one machine."""
import csv
import ipaddress
import json
import os
import re
from collections import defaultdict

DHCPD = re.compile(r"DHCPACK (?:on|to) (\S+) (?:to|\()\s*\S+ \(([^)]+)\) via")
KEYBOARD = {"2", "10", "11"}
NOT_PEOPLE = re.compile(r"^(dwm-\d+|umfd-\d+|system|anonymous logon|local service|network service|-)?$|\$$", re.I)


def short(name):
    return str(name or "").strip().split(".")[0].lower()


def usable(ip):
    try:
        a = ipaddress.ip_address(str(ip).strip().split("%")[0])
    except ValueError:
        return ""
    a = getattr(a, "ipv4_mapped", None) or a
    return "" if a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified or str(a) == "255.255.255.255" else str(a)


def files_in(paths):
    for p in paths:
        if os.path.isdir(p):
            for root, _, names in os.walk(p):
                for n in sorted(names):
                    yield os.path.join(root, n)
        else:
            yield p


class Seen:
    def __init__(self):
        self.ips, self.users = defaultdict(set), defaultdict(set)    # address -> machines, user -> machines

    def address(self, host, ip):
        host, ip = short(host), usable(ip)
        if host and ip:
            self.ips[ip].add(host)

    def person(self, host, user):
        host, user = short(host), str(user or "").strip().split("\\")[-1].lower()
        if host and not NOT_PEOPLE.search(user):
            self.users[user].add(host)

    def line(self, line):
        line = line.strip()
        if line.startswith("{"):
            try:
                e = json.loads(line)
            except ValueError:
                return
            if not isinstance(e, dict):
                return
            w = e.get("winlog") if isinstance(e.get("winlog"), dict) else {}
            d = dict(e, **(w.get("event_data") or e.get("event_data") or {}))
            eid = str(e.get("EventID") or e.get("event_id") or w.get("event_id") or "")
            host = e.get("Hostname") or e.get("Computer") or e.get("computer_name") or w.get("computer_name")
            channel = str(e.get("Channel") or w.get("channel") or "")
            if eid == "3" and "Sysmon" in channel and str(d.get("Initiated")).lower() == "true":
                self.address(host, d.get("SourceIp"))
            elif eid == "4624" and str(d.get("LogonType")) in KEYBOARD:
                self.person(host, d.get("TargetUserName"))
            return
        m = DHCPD.search(line)
        if m:
            self.address(m.group(2), m.group(1))
            return
        f = line.split(",")
        if len(f) >= 7 and f[0] in ("10", "11"):          # Windows DHCP: new lease, renewed lease
            self.address(f[5], f[4])

    def rows(self):
        hosts, dropped = defaultdict(lambda: (set(), set())), []
        for ip, names in sorted(self.ips.items()):
            if len(names) == 1:
                hosts[min(names)][0].add(ip)
            else:
                dropped.append(f"{ip}: claimed by {', '.join(sorted(names))}")
        for user, names in sorted(self.users.items()):
            if len(names) == 1:
                hosts[min(names)][1].add(user)
            else:
                dropped.append(f"user {user}: sat at {len(names)} machines, not tied to one")
        return [(h, sorted(i), sorted(u)) for h, (i, u) in sorted(hosts.items())], dropped


def build(paths):
    seen = Seen()
    for path in files_in(paths):
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                seen.line(line)
    return seen.rows()


def write(rows, fh):
    w = csv.writer(fh, lineterminator="\n")
    w.writerow(["host", "ips", "users"])
    for h, ips, users in rows:
        w.writerow([h, ";".join(ips), ";".join(users)])
