#!/usr/bin/env python3
"""Drill-Range: do harmless things that look like an attack, then see whether the tools noticed.

The drills work in a temporary folder and on 127.0.0.1, except the renamed-program drill, which
needs an ordinary folder: it makes a short-lived one beside the modules folder (or in your home
folder) and deletes it. It starts only its own short-lived programs and downloads nothing. Run it on a machine you own (root gives the
endpoint drills the kernel's event feed).   sudo python3 drill.py [--report scoreboard.md]
"""
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

MODULES = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for m in ("proc-sentry", "backup-check", "cloud-lint", "live-watch"):
    sys.path.insert(0, os.path.join(MODULES, m))
from backupcheck.check import check as backup_check  # noqa: E402
from cloudlint.lint import lint  # noqa: E402
from livewatch.server import App  # noqa: E402
from procsentry.alerts import line  # noqa: E402
from procsentry.rules import TEMP  # noqa: E402
from procsentry.watch import Watcher  # noqa: E402


def run(argv):
    subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20, check=False)


def ordinary_folder(candidates):
    """The first folder that exists, can be written to and is not a temporary one, else None."""
    for c in candidates:
        real = os.path.realpath(c)
        if os.path.isdir(real) and os.access(real, os.W_OK) and not (real + "/").startswith(TEMP):
            return real
    return None


def endpoint(tmp):
    """(name, technique expected, should the tool see it?, action, text that marks its alerts)."""
    def copy(src, name):
        dst = os.path.join(tmp, name)
        shutil.copy(os.path.realpath(src), dst)
        os.chmod(dst, 0o700)
        return dst

    def dropped_program():
        run([copy("/bin/sleep", "invoice"), "1"])

    def dropped_script():
        path = os.path.join(tmp, "update.sh")
        with open(path, "w") as fh:
            fh.write("sleep 1\n")
        run(["sh", path])

    def web_shell():
        run([copy("/bin/sh", "nginx"), "-c", "sh -c 'sleep 1; true'; true"])

    def pipe_to_shell():
        run(["sh", "-c", "curl -s -m 1 http://127.0.0.1:9/none | sh; sleep 1"])

    def shell_to_network():
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            s.listen()
            run([copy("/bin/bash", "helper"), "-c", f"exec 3<>/dev/tcp/127.0.0.1/{s.getsockname()[1]}; sleep 2.5; true"])

    def new_port():
        run([sys.executable, "-c", "import socket,time;s=socket.socket();s.bind(('127.0.0.1',0));s.listen();time.sleep(2.5)"])

    def inside_interpreter():
        run([sys.executable, "-c", "import os,time;os.listdir('/etc');time.sleep(1)"])

    base = ordinary_folder((os.path.dirname(MODULES), os.path.expanduser("~")))
    home = os.path.join(base, f".drill-tmp-{os.getpid()}") if base else None

    def renamed_in_place():
        os.makedirs(home, exist_ok=True)
        try:
            dst = os.path.join(home, "systemd-helper")
            shutil.copy(os.path.realpath("/bin/sleep"), dst)
            os.chmod(dst, 0o700)
            run([dst, "1"])
        finally:
            shutil.rmtree(home, ignore_errors=True)

    return [("A downloaded program is run from a temporary folder", "T1204.002", True, dropped_program, None),
            ("A script dropped in a temporary folder is run", "T1204.002", True, dropped_script, None),
            ("A web server starts a shell", "T1505.003", True, web_shell, None),
            ("A download is piped into a shell", "T1105", True, pipe_to_shell, None),
            ("A temporary program wires a shell to the network", "T1071.001", True, shell_to_network, None),
            ("A new listening port opens", "T1571", True, new_port, None),
            ("Attacker code runs inside a trusted interpreter", None, False, inside_interpreter, "os.listdir('/etc')"),
            ("A renamed program runs from an ordinary folder", None, False, renamed_in_place if home else None, home)]


def noticed(new, tech, mark):
    """An expected drill needs its technique. A blind spot counts as noticed only if an alert is about
    that drill's own program, not about something else happening on the machine."""
    if tech:
        return any(a["technique"] == tech for a in new)
    return any(mark in a["entity"] + " " + a["evidence"] for a in new)


def summary(rows):
    expected = [r for r in rows if r[2]]
    blind = [r for r in rows if not r[2]]
    text = (f"Caught {sum(bool(r[3]) for r in expected)} of {len(expected)} drills the tools should catch. "
            f"Known blind spots: {len(blind)}; {sum(r[3] is False for r in blind)} missed, {sum(r[3] is True for r in blind)} caught")
    skipped = sum(r[3] is None for r in blind)
    return text + (f", {skipped} not run (no ordinary folder to use)." if skipped else ".")


def backups(tmp):
    src, dst = os.path.join(tmp, "docs"), os.path.join(tmp, "backups")
    os.makedirs(src)
    os.makedirs(dst)
    with open(os.path.join(src, "report.txt"), "wb") as fh:
        fh.write(os.urandom(4096))                       # what a file looks like after ransomware
    time.sleep(0.05)
    with tarfile.open(os.path.join(dst, "nightly.tar.gz"), "w:gz") as t:
        t.add(src, arcname=".")
    return backup_check(src, dst)


def main():
    seen, rows = [], []
    with tempfile.TemporaryDirectory(prefix="drill-", dir="/tmp") as tmp:
        watcher, ready = Watcher(seen.append), threading.Event()
        drills = endpoint(tmp)
        thread = threading.Thread(target=watcher.watch, kwargs={"seconds": 40, "every": 0.5, "ready": ready}, daemon=True)
        thread.start()
        ready.wait(20)
        for name, tech, should, action, mark in drills:
            if action is None:
                rows.append(("proc-sentry", name, should, None))
                continue
            before = len(seen)
            action()
            time.sleep(1)
            rows.append(("proc-sentry", name, should, noticed(seen[before:], tech, mark)))
        thread.join(45)
        found = backups(tmp)
        rows.append(("backup-check", "The backup holds encrypted files", True, any(a["technique"] == "T1486" for a in found)))
    samples = os.path.join(MODULES, "cloud-lint", "samples")
    cloud = []
    for n in sorted(os.listdir(samples)):
        with open(os.path.join(samples, n)) as fh:
            cloud += lint(n, fh.read())
    rows.append(("cloud-lint", "A public bucket and an open SSH port in an export", True, {"T1530", "T1133"} <= {a["technique"] for a in cloud}))
    app = App({}, "unused")
    app.ingest("drill", "".join(line(a) for a in seen + found + cloud).encode())
    incidents = app.incidents()["incidents"]
    biggest = max((len(i["alerts"]) for i in incidents), default=0)
    rows.append(("live-watch", "The alerts from these drills are joined into an incident", True, biggest >= 4))

    out = ["| Tool | Drill | Expected | Result |", "|---|---|---|---|"]
    for tool, name, should, caught in rows:
        out.append(f"| {tool} | {name} | {'caught' if should else 'missed'} | {'not run' if caught is None else 'caught' if caught else 'missed'} |")
    expected = [r for r in rows if r[2]]
    out.append("\n" + summary(rows))
    text = "\n".join(out) + "\n"
    print(text)
    if "--report" in sys.argv:
        with open(sys.argv[sys.argv.index("--report") + 1], "w") as fh:
            fh.write("# Drill scoreboard\n\nWritten by `drill.py`. These drills were written by the same author as the tools, so they show that the tools "
                     "work as designed, not that they would stop a real attacker.\n\n" + text)
    return 0 if all(r[3] for r in expected) else 1


if __name__ == "__main__":
    sys.exit(main())
