"""Is a password in a known breach? Uses the Pwned Passwords range service: only the first five
characters of the password's SHA-1 hash are sent. The password and the full hash stay on this machine."""
import csv
import hashlib
import urllib.request

from .alerts import make

URL = "https://api.pwnedpasswords.com/range/"


def fetch(prefix):
    req = urllib.request.Request(URL + prefix, headers={"User-Agent": "Leak-Watch", "Add-Padding": "true"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return r.read(2_000_000).decode("ascii", "replace")


def seen(password, get=fetch):
    h = hashlib.sha1(password.encode("utf-8", "surrogatepass")).hexdigest().upper()
    for row in get(h[:5]).splitlines():
        tail, _, n = row.partition(":")
        if tail.strip().upper() == h[5:] and n.strip().isdigit():
            return int(n)
    return 0


def read_export(path):
    """A browser or password manager's CSV export. Returns (site, user, password) rows."""
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
        reader, out = csv.DictReader(fh), []
        while True:
            try:
                r = next(reader, None)
            except csv.Error:
                continue
            if r is None:
                return out
            r = {k.strip().lower(): v for k, v in r.items() if k and isinstance(v, str)}
            pw = r.get("password") or r.get("login_password")
            if pw:
                out.append((r.get("url") or r.get("login_uri") or r.get("name") or "?",
                            r.get("username") or r.get("login_username") or "", pw))


def check(rows, get=fetch):
    out, sites, cache = [], {}, {}
    for site, user, pw in rows:
        sites.setdefault(pw, []).append(site)
        if pw not in cache:
            cache[pw] = seen(pw, get)
            if cache[pw]:
                out.append(make("high", f"Password has appeared in breaches {cache[pw]:,} times", "T1110.004",
                                entity=site, user=user, next_step="Change it, and everywhere else it is used."))
        if len(pw) < 10:
            out.append(make("medium", "Password is shorter than 10 characters", "T1110", entity=site, user=user,
                            next_step="Use a long random one from a password manager."))
    for used in sites.values():
        if len(set(used)) > 1:
            out.append(make("medium", f"One password is shared by {len(set(used))} sites", "T1110.004",
                            entity=", ".join(sorted(set(used)))[:200],
                            next_step="Give each site its own, so one leak does not open the rest."))
    return out
