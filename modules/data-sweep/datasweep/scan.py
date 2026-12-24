"""Personal data you do not keep cannot be stolen. Finds Singapore NRIC/FIN numbers and payment card
numbers lying in files, using their check digits so that random numbers are mostly ignored. Values are
never written out in full."""
import os
import re

from .alerts import make

NRIC = re.compile(r"(?<![A-Z0-9])[STFGM]\d{7}[A-Z](?![A-Z0-9])")
CARD = re.compile(r"(?<![\d.])(?:\d[ -]?){12,18}\d(?![\d.])")
SKIP = {".git", "node_modules", "__pycache__", ".venv"}
LETTERS = {"S": "JZIHGFEDCBA", "T": "JZIHGFEDCBA", "F": "XWUTRQPNMLK", "G": "XWUTRQPNMLK", "M": "KLJNPQRTUWX"}
OFFSET = {"S": 0, "T": 4, "F": 0, "G": 4, "M": 3}


def nric_ok(s):
    total = OFFSET[s[0]] + sum(int(d) * w for d, w in zip(s[1:8], (2, 7, 6, 5, 4, 3, 2)))
    i = total % 11
    if s[0] == "M":
        i = 10 - i
    return LETTERS[s[0]][i] == s[8]


def card_ok(s):
    d = [int(c) for c in s if c.isdigit()]
    if not 13 <= len(d) <= 19 or d[0] not in (3, 4, 5, 6) or len(set(d)) == 1:
        return False
    return sum(x if i % 2 == 0 else (x * 2 - 9 if x > 4 else x * 2) for i, x in enumerate(reversed(d))) % 10 == 0


def find(text):
    nric = {m for m in NRIC.findall(text.upper()) if nric_ok(m)}
    cards = {re.sub(r"\D", "", m) for m in CARD.findall(text) if card_ok(m)}
    return nric, cards


def scan(path, host=""):
    out = []
    walk = [(os.path.dirname(path) or ".", [], [os.path.basename(path)])] if os.path.isfile(path) else os.walk(path)
    for base, dirs, names in walk:
        dirs[:] = [d for d in dirs if d not in SKIP]
        for n in names:
            p = os.path.join(base, n)
            try:
                if os.path.islink(p) or os.path.getsize(p) > 5_000_000:
                    continue
                with open(p, "rb") as fh:
                    raw = fh.read()
            except OSError:
                continue
            if b"\0" in raw[:4096]:
                continue
            nric, cards = find(raw.decode("utf-8", "replace"))
            for found, what, mask in ((nric, "NRIC/FIN numbers", lambda v: "*****" + v[-4:]), (cards, "payment card numbers", lambda v: "************" + v[-4:])):
                if found:
                    out.append(make("high" if len(found) > 1 else "medium", f"{len(found)} {what} stored in {n}", "T1005", entity=p, host=host,
                                    evidence="for example " + mask(sorted(found)[0]),
                                    next_step="Delete it if it is not needed. Otherwise encrypt it and limit who can read it."))
    return out
