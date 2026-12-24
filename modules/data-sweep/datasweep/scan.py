"""Personal data you do not keep cannot be stolen. Finds Singapore NRIC/FIN numbers and payment card
numbers lying in files, using their check digits so that random numbers are mostly ignored. Values are
never written out in full."""
import os
import re

from .alerts import make

NRIC = re.compile(r"(?<![A-Z0-9])[STFGM]\d{7}[A-Z](?![A-Z0-9])")
# a run of digit groups; the look-behind and the check in card_numbers leave decimal numbers alone
DIGITS = re.compile(r"(?<!\d)(?<!\d\.)\d+(?:[ -]\d+)*")
SHAPES = {(15,), (16,), (4, 4, 4, 4), (4, 4, 4, 4, 3), (4, 6, 5), (4, 6, 4)}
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


def card_numbers(text):
    """Card numbers in each run of digit groups, even when other digits sit before or after them."""
    found = set()
    for m in DIGITS.finditer(text):
        groups = re.split("[ -]", m.group())
        if re.match(r"\.\d", text[m.end():m.end() + 2]):
            groups.pop()                    # the last group is the whole part of a decimal number
        i = 0
        while i < len(groups):
            tries, digits = [], ""
            for j in range(i, len(groups)):
                digits += groups[j]
                if len(digits) > 19:
                    break
                # the whole run may be grouped in any way; a part of it must be grouped the way cards are printed
                if (i == 0 and j == len(groups) - 1) or tuple(map(len, groups[i:j + 1])) in SHAPES:
                    tries.append((len(digits) not in (16, 15), -len(digits), j, digits))
            hit = next((t for t in sorted(tries) if card_ok(t[3])), None)
            if hit:
                found.add(hit[3])
            i = hit[2] + 1 if hit else i + 1
    return found


def find(text):
    nric = {m for m in NRIC.findall(text.upper()) if nric_ok(m)}
    return nric, card_numbers(text)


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
