"""Watch what leaves the site. Count the personal records in each response and, when too many would
go out, take the smallest step that stops it: withhold one reply, cut off one visitor, or pause
record-bearing replies for everyone while the rest of the site keeps working."""
import re
import threading
import time
import zlib

# The email part is bounded and may only start at a word boundary, so a long run of text cannot stall it.
RECORD = re.compile(r"(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}|\b[STFGM]\d{7}[A-Z]\b|\b(?:\d[ -]?){15}\d\b")
DEFAULTS = {"per_client": 20, "everyone": 100, "window": 3600, "block_for": 3600, "pause_for": 900}


MAX_PLAIN = 20_000_000


def people(found):
    """Fewest people the items could belong to, so one person's email and ID number count once."""
    mails = sum("@" in f for f in found)
    ids = sum(f[0] in "STFGM" and "@" not in f for f in found)
    return max(mails, ids, len(found) - mails - ids)


def records(body, encoding=""):
    """The distinct personal records visible in a reply. None means it could not be read."""
    if encoding in ("gzip", "deflate"):
        unzip = zlib.decompressobj(31 if encoding == "gzip" else 15)
        try:
            body = unzip.decompress(body, MAX_PLAIN)
        except zlib.error:
            return None
        if not unzip.eof or unzip.unused_data:   # too big, cut short, or more hidden behind it
            return None
    elif encoding not in ("", "identity"):
        return None
    return set(RECORD.findall(body.decode("latin-1")))


class Guard:
    def __init__(self, limits=None, clock=time.time):
        self.limit = dict(DEFAULTS, **(limits or {}))
        self.clock, self.lock = clock, threading.Lock()
        self.sent = {}                      # client -> {record: latest time it was let out to them}
        self.recent = {}                    # record -> latest time it was let out to anyone
        self.blocked, self.paused_until = {}, 0
        self.events, self.told, self.swept = [], {}, 0

    def _event(self, now, severity, action, client, reason, withheld, let_out):
        if now - self.told.get((action, client), -60) < 60:   # one alert a minute is enough
            return
        self.told[(action, client)] = now
        self.events.append({"time": now, "severity": severity, "action": action, "client": client,
                            "reason": reason, "withheld": withheld, "let_out_before": let_out})

    def drain(self):
        """Events not yet written out. Each is handed over once."""
        with self.lock:
            out, self.events = self.events, []
            return out

    def _sweep(self, now):
        window = self.limit["window"]
        self.recent = {r: t for r, t in self.recent.items() if now - t < window}
        if now - self.swept < 60:
            return
        self.swept = now
        self.sent = {c: kept for c, rows in self.sent.items()
                     if (kept := {r: t for r, t in rows.items() if now - t < window})}
        self.blocked = {c: t for c, t in self.blocked.items() if t > now}
        self.told = {k: t for k, t in self.told.items() if now - t < 60}

    def decide(self, client, found):
        """True: the reply may go. False: hold it back. `found` is what records() returned."""
        with self.lock:
            now, lim = self.clock(), self.limit
            self._sweep(now)
            if self.blocked.get(client, 0) > now:
                return False
            if found is not None and not found:
                return True
            mine = {r for r, t in self.sent.get(client, {}).items() if now - t < lim["window"]}
            if found is None:
                self._event(now, "medium", "withhold reply", client, "reply could not be read, so it was not sent", 0, people(mine))
                return False
            if people(mine | found) > lim["per_client"]:
                self.blocked[client] = now + lim["block_for"]
                self._event(now, "high", "block visitor", client,
                            f"would have received {people(mine | found)} people's records; the limit is {lim['per_client']}",
                            people(found - mine), people(mine))
                return False
            if self.paused_until > now:
                return False
            everyone = set(self.recent)
            if people(everyone | found) > lim["everyone"]:
                self.paused_until = now + lim["pause_for"]
                self._event(now, "high", "pause record replies", client,
                            f"records leaving the site would pass {lim['everyone']} in the window, across all visitors",
                            people(found - everyone), people(everyone))
                return False
            rows = self.sent.setdefault(client, {})
            for r in found:                 # a record sent again counts as sent now, not when it first left
                rows[r] = self.recent[r] = now
            return True

    def let_out(self):
        with self.lock:
            self._sweep(self.clock())
            return people(set(self.recent))
