import time

from . import linux, rules
from .alerts import make


class Watcher:
    def __init__(self, emit, allow=()):
        self.emit, self.allow, self.done = emit, tuple(allow), set()
        self.listening = None

    def report(self, p, severity, title, tech, ip=""):
        key = (p["exe"], title, ip, " ".join(p["cmd"]))     # a different command is a new alert
        if key in self.done or (self.allow and p["exe"].startswith(self.allow)):
            return
        self.done.add(key)
        self.emit(make(severity, f"{title}: {p['name']}", tech, entity=p["exe"], user=p["user"], ip=ip,
                       evidence=f"pid {p['pid']}, started by {p['parent'] or '?'}: " + rules.redact(" ".join(p["cmd"]))[:300],
                       next_step="Check who started it. If it is not expected, take the machine off the network and keep a copy of the file."))

    def look(self, pid):
        p = linux.process(pid)
        if p:
            for severity, title, tech in rules.check(p):
                self.report(p, severity, title, tech)
        return p

    def network(self):
        """Connections out from temporary-folder programs, and new listening ports since the start."""
        table = linux.sockets()
        listening = {local[1] for state, local, _, _ in table if state == "0A"}
        by_inode = {inode: (state, local, remote) for state, local, remote, inode in table}
        for pid in linux.pids():
            mine = [by_inode[i] for i in linux.inodes(pid) if i in by_inode]
            if not mine:
                continue
            p = linux.process(pid)
            if not p:
                continue
            odd = p["exe"].startswith(rules.TEMP)
            for state, local, remote in mine:
                if odd and state == "01":
                    self.report(p, "high", f"A temporary-folder program is connected to {remote[0]}:{remote[1]}", "T1071.001", ip=remote[0])
                if state == "0A" and self.listening is not None and local[1] not in self.listening:
                    self.report(p, "high" if odd else "medium", f"A new listening port {local[1]} opened", "T1571")
        self.listening = listening if self.listening is None else self.listening | listening

    def scan(self):
        for pid in linux.pids():
            self.look(pid)
        self.network()

    def watch(self, seconds=None, every=1.0, ready=None):
        try:
            events = linux.ExecEvents()
        except OSError:
            events = None
            print("no process-event feed (needs root); polling /proc instead, which can miss short programs")
        known = set(linux.pids())
        for pid in known:
            self.look(pid)
        self.network()
        if ready:
            ready.set()
        end = time.time() + seconds if seconds else None
        last = time.time()
        while end is None or time.time() < end:
            if events:
                pid = events.next(0.2)
                if pid:
                    self.look(pid)
            else:
                time.sleep(0.2)
                now = set(linux.pids())
                for pid in now - known:
                    self.look(pid)
                known = now
            if time.time() - last >= every:
                self.network()
                last = time.time()
