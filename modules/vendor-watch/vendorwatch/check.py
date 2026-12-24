"""Many breaches arrive through a supplier, or through an account nobody closed. This reads two
registers you keep: who holds your data, and who has accounts."""
import csv
from datetime import date

from .alerts import make


def rows(path):
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
        out, reader = [], csv.DictReader(fh)
        while True:
            try:
                r = next(reader, None)
            except csv.Error:                   # one broken row must not hide the rest
                continue
            if r is None:
                return out
            out.append({k.strip().lower(): (v or "").strip() for k, v in r.items() if k and isinstance(v, (str, type(None)))})


def yes(v):
    return v.lower() in ("yes", "y", "true", "1")


def age(text, today):
    try:
        return (today - date.fromisoformat(text)).days
    except ValueError:
        return None


def check(vendors=None, accounts=None, today=None):
    today, out = today or date.today(), []

    def alert(severity, title, tech, entity, step, user=""):
        out.append(make(severity, title, tech, entity=entity, user=user, next_step=step))

    for v in rows(vendors) if vendors else []:
        name, data = v.get("vendor", "?"), v.get("personal_data", "")
        sensitive = data.lower() not in ("", "none", "no")
        if sensitive and not yes(v.get("mfa", "")):
            alert("high", f"Supplier {name} holds personal data with no MFA confirmed", "T1199", name, "Require MFA and get it in writing.")
        if sensitive and not yes(v.get("breach_clause", "")):
            alert("medium", f"No duty to tell you about breaches in the contract with {name}", "T1199", name, "Add a notification clause.")
        d = age(v.get("last_review", ""), today)
        if d is None or d > 365:
            alert("medium", f"Supplier {name} has not been reviewed in the past year", "T1199", name, "Review what they hold and whether they still need it.")
        end = age(v.get("contract_end", ""), today)
        if sensitive and end is not None and end > 0 and not yes(v.get("data_deleted", "")):
            alert("high", f"Contract with {name} has ended and deletion of your data is not confirmed", "T1199", name, "Get written confirmation of deletion.")
    for a in rows(accounts) if accounts else []:
        user = a.get("account", "?")
        if not yes(a.get("enabled", "")):
            continue
        left = age(a.get("left_on", ""), today)
        if left is not None and left >= 0:
            alert("high", f"Account {user} is still enabled after its owner left", "T1078", a.get("system", ""), "Disable it now and check what it did since.", user)
        elif yes(a.get("admin", "")) and not yes(a.get("mfa", "")):
            alert("high", f"Administrator account {user} has no MFA", "T1078", a.get("system", ""), "Turn on MFA.", user)
        idle = age(a.get("last_used", ""), today)
        if (left is None or left < 0) and idle is not None and idle > 90:    # a future leaving date is not "left"
            alert("medium", f"Account {user} has not been used for {idle} days", "T1078", a.get("system", ""), "Disable it unless it is needed.", user)
    return out
