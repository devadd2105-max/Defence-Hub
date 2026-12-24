"""Is a password in a known breach? Uses the Pwned Passwords range service: only the first five
characters of the password's SHA-1 hash are sent. The password and the full hash stay on this machine."""
import csv
import hashlib
import io
import re
import urllib.request
from urllib.parse import urlsplit

from .alerts import make

URL = "https://api.pwnedpasswords.com/range/"


def fetch(prefix):
    req = urllib.request.Request(URL + prefix, headers={"User-Agent": "Leak-Watch", "Add-Padding": "true"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return r.read(2_000_000).decode("ascii", "replace")


def seen(password, get=fetch):
    h = hashlib.sha1(password.encode("utf-8", "surrogatepass")).hexdigest().upper()
    rows = [r.strip() for r in get(h[:5]).splitlines() if r.strip()]
    # A Wi-Fi sign-in page or an error page must never read as "not breached".
    if not rows or not all(re.fullmatch(r"[0-9A-Fa-f]{35}:\d+", r) for r in rows):
        raise ValueError("the breach service sent an unexpected reply")
    for row in rows:
        tail, _, n = row.partition(":")
        if tail.upper() == h[5:]:
            return int(n)
    return 0


def plain_site(url):
    """The address without any sign-in details or query, which can hold secrets."""
    try:
        full = re.match(r"[A-Za-z][A-Za-z0-9+.-]*://", url)
        p = urlsplit(url if full else "//" + url)      # "//" makes an address typed without https:// split the same way
        if "@" in url:
            p.port      # a "/", "?" or "#" inside the password splits it early; the bad port then gives "?" below
        return (f"{p.scheme}://" if full else "") + p.netloc.rsplit('@', 1)[-1] + p.path
    except ValueError:
        return "?"


def read_export(path):
    """A browser or password manager's CSV export. Returns (site, user, password) rows.
    Anything that cannot be read in full is an error, so nothing is cleared by being skipped."""
    with open(path, "rb") as fh:
        raw = fh.read(50_000_000)
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("cp1252")          # raises ValueError if it is not text at all
    first = text.split("\n", 1)[0]
    csv.field_size_limit(10_000_000)
    try:
        reader = csv.DictReader(io.StringIO(text, newline=""), delimiter=max(",;\t", key=first.count))
        names = {(k or "").strip().lower() for k in reader.fieldnames or []}
        if not names & {"password", "login_password"}:
            raise ValueError("no password column was found in the export")
        out = []
        for r in reader:
            r = {k.strip().lower(): v for k, v in r.items() if k and isinstance(v, str)}
            pw = r.get("password") or r.get("login_password")
            if pw:
                out.append((plain_site(r.get("url") or r.get("login_uri") or r.get("name") or "?"),
                            r.get("username") or r.get("login_username") or "", pw))
    except csv.Error as e:
        raise ValueError(f"the export could not be read: {e}")
    if not out:
        raise ValueError("the export holds no passwords")
    return out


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
