import hashlib
import json
import lzma
import math
import os
import random
import tarfile
import time
import zipfile
import zlib
from collections import Counter

from .alerts import make

TEXT = (".txt", ".md", ".csv", ".json", ".py", ".js", ".html", ".xml", ".yml", ".yaml", ".ini", ".conf", ".log", ".sql")
ARCHIVES = (".tar", ".tar.gz", ".tgz", ".tar.xz", ".tar.bz2", ".zip")
MAX_FILE = 20_000_000


def entropy(data):
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values()) if n else 0.0


def newest(folder):
    found = [os.path.join(folder, f) for f in os.listdir(folder) if f.lower().endswith(ARCHIVES)]
    return max(found, key=os.path.getmtime) if found else None


def members(path):
    """{name: (size, read())} without ever writing anything to disk."""
    if path.lower().endswith(".zip"):
        z = zipfile.ZipFile(path)
        return {i.filename: (i.file_size, lambda i=i: z.read(i)) for i in z.infolist() if not i.is_dir()}
    t = tarfile.open(path)
    return {m.name.removeprefix("./"): (m.size, lambda m=m: t.extractfile(m).read()) for m in t.getmembers() if m.isfile()}


def check(source, backups, max_age_hours=26, sample=50, state=None, seed=None):
    out = []

    def alert(severity, title, tech, entity, evidence, step):
        out.append(make(severity, title, tech, entity=entity, evidence=evidence, next_step=step))

    if not os.path.isdir(source):
        alert("high", "The source folder cannot be found, so no files were compared", "T1490", source, "not a folder", "Check the path given to the check.")
    latest = newest(backups) if os.path.isdir(backups) else None
    if not latest:
        alert("high", "There is no backup", "T1490", backups, "no archive found", "Make a backup now and find out why none exists.")
        return out
    made = os.path.getmtime(latest)
    age = (time.time() - made) / 3600
    if age > max_age_hours:
        alert("high", f"The newest backup is {age:.0f} hours old", "T1490", latest, f"limit is {max_age_hours} hours", "Check the backup job.")
    try:
        files = members(latest)
        wanted, unread = {}, []
        walk = os.walk(source, onerror=lambda e: unread.append(os.path.relpath(e.filename, source))) if os.path.isdir(source) else []
        for base, _, names in walk:
            for n in names:
                p = os.path.join(base, n)
                if os.path.isfile(p) and not os.path.islink(p):
                    wanted[os.path.relpath(p, source).replace(os.sep, "/")] = p
        # only files not changed since the backup can be expected to match it
        stable = {k: p for k, p in wanted.items() if os.path.getmtime(p) <= made and os.path.getsize(p) <= MAX_FILE}
        missing = sorted(k for k in stable if k not in files)
        picks = random.Random(seed).sample(sorted(set(stable) & set(files)), min(sample, len(set(stable) & set(files))))
        wrong, scrambled = [], []
        for name in picks:
            if files[name][0] != os.path.getsize(stable[name]):     # do not unpack a member of the wrong (or huge) size
                wrong.append(name)
                continue
            data = files[name][1]()
            try:                                                    # a source problem is not a backup problem
                with open(stable[name], "rb") as fh:
                    original = fh.read()
            except OSError:
                unread.append(name)
            else:
                if hashlib.sha256(original).digest() != hashlib.sha256(data).digest():
                    wrong.append(name)
            if name.lower().endswith(TEXT) and len(data) > 512 and entropy(data) > 7.2:
                scrambled.append(name)
    except (OSError, tarfile.TarError, zipfile.BadZipFile, zlib.error, lzma.LZMAError, EOFError, RuntimeError, ValueError) as e:
        alert("high", "The newest backup cannot be opened or restored", "T1490", latest, type(e).__name__, "Restore from an older copy to test it, then fix the job.")
        return out
    if unread:
        alert("high", f"{len(unread)} source files or folders could not be read, so they were not compared", "T1490", source,
              ", ".join(unread[:5]), "Run the check with an account that can read the originals.")
    if missing:
        alert("high", f"{len(missing)} files are missing from the backup", "T1490", latest, ", ".join(missing[:5]), "Check what the backup job leaves out.")
    if wrong:
        alert("high", f"{len(wrong)} of {len(picks) - len(set(unread) & set(picks))} restored files do not match the originals", "T1490", latest, ", ".join(wrong[:5]), "Do not rely on this backup.")
    if scrambled:
        alert("high", f"{len(scrambled)} text files in the backup look encrypted", "T1486", latest, ", ".join(scrambled[:5]),
              "Ransomware may have reached the files before the backup. Keep the older copies.")
    total = sum(s for s, _ in files.values())
    if state:
        previous = None
        if os.path.exists(state):
            with open(state) as fh:
                previous = json.load(fh).get("bytes")
        if previous and total < previous / 2:
            alert("high", "The backup shrank by more than half", "T1490", latest, f"{previous} -> {total} bytes", "Find out what was removed before old copies expire.")
        with open(state, "w") as fh:
            json.dump({"bytes": total}, fh)
    if os.access(latest, os.W_OK):
        alert("medium", "This account can overwrite the backup, so an intruder using it can too", "T1490", latest, "writable file",
              "Keep one copy offline or in storage that cannot be changed.")
    return out
