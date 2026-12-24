"""Watch what leaves the site. Count the personal records in each response and, when too many would
go out, take the smallest step that stops it: withhold one reply, cut off one visitor, or pause
record-bearing replies for everyone while the rest of the site keeps working."""
import gzip
import re
import threading
import time
import zlib

RECORD = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+|\b[STFGM]\d{7}[A-Z]\b|\b(?:\d[ -]?){15}\d\b")
DEFAULTS = {"per_client": 20, "everyone": 100, "window": 3600, "block_for": 3600, "pause_for": 900}


def people(found):
    """How many people the items belong to: one person's email and ID number count once."""
    mails = sum("@" in f for f in found)
    ids = sum(f[0] in "STFGM" and "@" not in f for f in found)
    return max(mails, ids, len(found) - mails - ids)


def records(body, encoding=""):
    """The distinct personal records visible in a reply. None means it could not be read."""
    try:
        if encoding == "gzip":
            body = gzip.decompress(body)
        elif encoding == "deflate":
            body = zlib.decompress(body)
        elif encoding not in ("", "identity"):
            return None
    except (OSError, EOFError, zlib.error):
        return None
    return set(RECORD.findall(body.decode("latin-1")))


class Guard:
    def __init__(self, limits=None, clock=time.time):
        self.limit = dict(DEFAULTS, **(limits or {}))
        self.clock, self.lock = clock, threading.Lock()
        self.sent = []                      # (time, client, record) for records that were let out
        self.blocked, self.paused_until = {}, 0
        self.events = []

    def _event(self, now, severity, action, client, reason, withheld, let_out):
        self.events.append({"time": now, "severity": severity, "action": action, "client": client,
                            "reason": reason, "withheld": withheld, "let_out_before": let_out})

    def decide(self, client, found):
        """True: the reply may go. False: hold it back. `found` is what records() returned."""
        with self.lock:
            now, lim = self.clock(), self.limit
            self.sent = [s for s in self.sent if now - s[0] < lim["window"]]
            mine = {r for _, c, r in self.sent if c == client}
            if self.blocked.get(client, 0) > now:
                return False
            if found is None:
                self._event(now, "medium", "withhold reply", client, "reply could not be read, so it was not sent", 0, people(mine))
                return False
            if not found:
                return True
            everyone = {r for _, _, r in self.sent}
            if people(mine | found) > lim["per_client"]:
                self.blocked[client] = now + lim["block_for"]
                self._event(now, "high", "block visitor", client,
                            f"would have received {people(mine | found)} people's records; the limit is {lim['per_client']}",
                            people(found - mine), people(mine))
                return False
            if self.paused_until > now:
                return False
            if people(everyone | found) > lim["everyone"]:
                self.paused_until = now + lim["pause_for"]
                self._event(now, "high", "pause record replies", client,
                            f"records leaving the site would pass {lim['everyone']} in the window, across all visitors",
                            people(found - everyone), people(everyone))
                return False
            self.sent += [(now, client, r) for r in found - mine]
            return True

    def let_out(self):
        with self.lock:
            return people({r for _, _, r in self.sent})
