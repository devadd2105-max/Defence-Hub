"""Read alerts from every tool in the set.

Newer tools write defence-alert/1 lines themselves (--format alerts). The older ones write their
own JSON (or, for Wire-Watch, text); each reader below turns that into the same fields, using
only what the tool actually wrote. Nothing is guessed: a field the tool did not give stays ''."""
import json
import os
import re
from datetime import datetime, timedelta, timezone

from .alerts import FIELDS, SCHEMA
from .alerts import make as _make
from .correlate import is_ip
from .graph import internal_ip

SGT = timezone(timedelta(hours=8))


def make(*args, time="", **kw):
    """Like alerts.make, but a missing time stays missing instead of becoming 'now'."""
    a = _make(*args, **kw)
    a["time"] = time
    return a

SEVERITIES = ("high", "medium", "low")
LAYERS = ("network", "dns", "email", "endpoint", "host-config", "identity", "code", "dependencies", "web", "intel", "recovery", "response", "cloud", "message", "device")
TECH = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")


def iso(t):
    """Any time a tool writes -> ISO 8601 UTC, or '' if it cannot be read. Times with no zone are taken as UTC."""
    if t in (None, ""):
        return ""
    try:
        if isinstance(t, (int, float)):
            d = datetime.fromtimestamp(float(t), timezone.utc)
        else:
            s = str(t).strip().replace(" UTC", "+00:00").replace("Z", "+00:00")
            d = datetime.fromisoformat(s)
            if d.tzinfo is None:
                d = d.replace(tzinfo=timezone.utc)
        return d.astimezone(timezone.utc).replace(microsecond=0).isoformat()
    except (ValueError, OverflowError, OSError):
        return ""


def sev(s, default="medium"):
    s = str(s or "").lower()
    return {"critical": "high", "info": "low", "informational": "low"}.get(s, s if s in SEVERITIES else default)


def first_tech(*texts):
    for t in texts:
        m = TECH.search(str(t or ""))
        if m:
            return m.group(0)
    return ""


def clean(a, problems, where):
    """Check one defence-alert/1 object; fix what can be fixed and say so."""
    out = {k: a.get(k, "") for k in FIELDS}
    for k in FIELDS:
        if not isinstance(out[k], str):
            out[k] = "" if out[k] is None else str(out[k])
    out["schema"] = SCHEMA
    if out["severity"] not in SEVERITIES:
        problems.append(f"{where}: severity {out['severity']!r} read as medium")
        out["severity"] = sev(out["severity"])
    if out["layer"] not in LAYERS:
        problems.append(f"{where}: unknown layer {out['layer']!r}")
    t = iso(out["time"])
    if out["time"] and not t:
        problems.append(f"{where}: time {out['time']!r} could not be read")
    out["time"] = t
    tech = first_tech(out["technique"])
    out["technique"] = tech
    return out


def from_alert_lines(text, where, problems):
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            a = json.loads(line)
        except (ValueError, RecursionError):
            problems.append(f"{where} line {n}: not JSON")
            continue
        if isinstance(a, dict) and a.get("schema") == SCHEMA:
            out.append(clean(a, problems, f"{where} line {n}"))
        else:
            problems.append(f"{where} line {n}: not a defence-alert/1 line")
    return out


def packet_trail(d, where):
    for f in d.get("findings") or []:
        src, dst = str(f.get("src") or ""), str(f.get("dst") or "")
        yield make("packet-trail", "network", sev(f.get("severity")), str(f.get("summary") or f.get("name") or ""),
                   first_tech(f.get("technique")), host=src, ip=dst, entity=str(f.get("name") or ""),
                   evidence="; ".join(map(str, f.get("evidence") or [])), next_step=str(f.get("next_step") or ""),
                   time=iso(f.get("first")) or "")


def domain_sift(d, where):
    for a in d.get("alerts") or []:
        resolved = a.get("resolved_like_failed") or []
        yield make("domain-sift", "dns", "high" if "infected" in str(a.get("verdict", "")) else "medium",
                   f"{a.get('machine')} looked up {a.get('flagged')} machine-made-looking names ({a.get('verdict')})",
                   first_tech(a.get("next_step")) or "T1568.002", host=str(a.get("machine") or ""),
                   entity=", ".join(resolved[:3]), evidence=str(a.get("reason") or ""), next_step=str(a.get("next_step") or ""),
                   time=iso(a.get("first_seen") or a.get("first")) or "")


def handed_over(route):
    """The address that handed the mail to the receiving side: walking back from the last hop, the first
    one that is not private. Lines further back can be made up by the sender."""
    ips = [str(h.get("ip") or "") for h in reversed(route) if isinstance(h, dict)]
    ips = [ip for ip in ips if is_ip(ip)]
    return next((ip for ip in ips if not internal_ip(ip)), ips[0] if ips else "")


def mail_trace(d, where):
    fs = d.get("findings") or []
    if str(d.get("verdict", "")).lower() in ("", "no strong signs") and not any(sev(f.get("severity"), "low") == "high" for f in fs):
        return
    top = sorted(fs, key=lambda f: SEVERITIES.index(sev(f.get("severity"), "low")))
    route = d.get("route") or []
    to = d.get("to") or []
    yield make("mail-trace", "email", sev(top[0].get("severity")) if top else "medium",
               f"Suspicious email: {d.get('subject', '')!s} from {d.get('from', '')!s}",
               first_tech(*(f.get("attack") for f in top)) or "T1566",
               user=str(to[0] if isinstance(to, list) and to else to or ""), ip=handed_over(route),
               entity=str(d.get("from") or ""), evidence="; ".join(f"{f.get('check')}: {f.get('message')}" for f in top[:3]),
               next_step=str(d.get("next_step") or ""), time=iso(d.get("date")) or "")


def firewall_lint(d, where):
    host = os.path.splitext(os.path.basename(str(d.get("file") or where)))[0]
    for f in d.get("findings") or []:
        yield make("firewall-lint", "network", sev(f.get("severity")), str(f.get("message") or f.get("kind") or ""), "",
                   host=host, entity=str(f.get("where") or ""), evidence=str(f.get("rule") or f.get("kind") or ""),
                   next_step=str(f.get("fix") or ""), time="")


SIGNED_IN = re.compile(r"^(.+?) signed in after \d+ failures")


def log_lens(items, where):
    for a in items:
        att = a.get("attack") or {}
        named = SIGNED_IN.match(str(a.get("detail") or ""))       # Log-Lens names the account only in this sentence
        yield make("log-lens", "web" if str(a.get("technique", "")).startswith(("T1190", "T1595")) else "identity",
                   sev(a.get("severity")), str(a.get("detail") or att.get("name") or ""), first_tech(a.get("technique")),
                   host=str(a.get("host") or ""), user=str(a.get("user") or (named.group(1) if named else "")), ip=str(a.get("src") or ""),
                   entity=str(att.get("name") or ""), evidence=f"{a.get('count', '')} log lines", next_step=str(att.get("next_step") or ""),
                   time=iso(a.get("start")) or "")


def safe_triage(items, where):
    for a in items:
        v = str(a.get("verdict") or "")
        if v.startswith("looks ordinary") or not (a.get("findings") or a.get("matches")):
            continue
        techs = [m.get("technique") for m in a.get("matches") or []] + [f.get("technique") for f in a.get("findings") or []]
        yield make("safe-triage", "endpoint", "high" if v.startswith("suspicious") else "medium",
                   f"Program {a.get('file')} looks suspicious ({v.split(':')[0]})", first_tech(*techs),
                   entity=str(a.get("file") or ""), evidence=f"sha256 {a.get('sha256', '')}; score {a.get('score', '')}; "
                   + "; ".join(str(m.get("rule")) for m in (a.get("matches") or [])[:4]),
                   next_step=v.split(":", 1)[1].strip() if ":" in v else "Examine it in a sandbox before trusting it.", time="")


WIRE = re.compile(r"^\[(\d{1,2} \w{3}) (\d\d:\d\d)(?: ?(Z|UTC|SGT|[+-]\d\d:?\d\d))?\] ([0-9a-fA-F:.]+): (T1\d{3}(?:\.\d{3})?) (.+?) \((.+?)\)\s+\(flagged by (.+)\)$")


def zone(name):
    if name in ("Z", "UTC"):
        return timezone.utc
    if name == "SGT":
        return SGT
    sign = -1 if name[0] == "-" else 1
    return timezone(sign * timedelta(hours=int(name[1:3]), minutes=int(name[-2:])))


def wire_watch(text, where, year):
    """A time with its own offset is used as written. One without is UTC if the report says "Times are UTC.",
    and Singapore time (what older versions printed) if it does not."""
    plain = timezone.utc if any(x.strip() == "Times are UTC." for x in text.splitlines()[:20]) else SGT
    cur = None
    for line in text.splitlines():
        m = WIRE.match(line.strip())
        if m:
            if cur:
                yield cur
            tz = zone(m.group(3)) if m.group(3) else plain
            when = datetime.strptime(f"{m.group(1)} {year} {m.group(2)}", "%d %b %Y %H:%M").replace(tzinfo=tz)
            votes = m.group(8).count(",") + 1
            cur = make("wire-watch", "network", "high" if votes >= 3 else "medium", f"{m.group(6)} ({m.group(7)})", m.group(5),
                       host=m.group(4), evidence=f"flagged by {m.group(8)}", time=when.astimezone(timezone.utc).isoformat())
        elif cur and line.strip().startswith("why:"):
            cur["evidence"] = line.split(":", 1)[1].strip() + "; " + cur["evidence"]
        elif cur and line.strip().startswith("next:"):
            cur["next_step"] = line.split(":", 1)[1].strip()
    if cur:
        yield cur


def read(path, year=None, problems=None):
    """One file -> list of alerts. Problems with the file are added to `problems`."""
    problems = [] if problems is None else problems
    where = os.path.basename(path)
    try:
        with open(path, "rb") as fh:
            raw = fh.read(64 * 1024 * 1024)
        text = raw.decode("utf-8", errors="replace")
    except OSError as e:
        problems.append(f"{where}: {e.strerror}")
        return []
    s = text.lstrip()
    if any(WIRE.match(l.strip()) for l in s.splitlines()[:50]):
        return [clean(a, problems, where) for a in wire_watch(text, where, year or datetime.now(timezone.utc).year)]
    if s.startswith("{") and '"schema"' in s.split("\n", 1)[0]:
        return from_alert_lines(text, where, problems)
    if s.startswith("[") or s.startswith("{"):
        try:
            d = json.loads(s)
        except (ValueError, RecursionError):
            if s.startswith("{"):
                return from_alert_lines(text, where, problems)
            problems.append(f"{where}: JSON could not be read")
            return []
        out = []
        try:
            if isinstance(d, dict) and "packets" in d and "findings" in d:
                out = list(packet_trail(d, where))
            elif isinstance(d, dict) and "lookups" in d and "alerts" in d:
                out = list(domain_sift(d, where))
            elif isinstance(d, dict) and "authentication" in d and "findings" in d:
                out = list(mail_trace(d, where))
            elif isinstance(d, dict) and "policies" in d and "findings" in d:
                out = list(firewall_lint(d, where))
            elif isinstance(d, list) and d and isinstance(d[0], dict) and "sha256" in d[0] and "verdict" in d[0]:
                out = list(safe_triage(d, where))
            elif isinstance(d, list) and d and isinstance(d[0], dict) and "technique" in d[0] and "start" in d[0]:
                out = list(log_lens(d, where))
            elif isinstance(d, list) and not d:
                out = []
            else:
                problems.append(f"{where}: JSON from a tool the hub does not know")
        except (AttributeError, TypeError, ValueError, IndexError, KeyError) as e:
            problems.append(f"{where}: could not read all of it ({type(e).__name__})")
        return [clean(a, problems, where) for a in out]
    problems.append(f"{where}: not a format the hub reads")
    return []


def read_all(paths, year=None):
    problems, out = [], []
    files = []
    for p in paths:
        if os.path.isdir(p):
            for base, _, names in os.walk(p):
                files += [os.path.join(base, n) for n in sorted(names) if n.endswith((".jsonl", ".json", ".txt", ".alerts"))
                          and n not in ("truth.json", "answers.json")]
        else:
            files.append(p)
    for f in sorted(files):
        got = read(f, year, problems)
        for i, a in enumerate(got):
            a["_id"] = f"{os.path.basename(f)}#{i + 1}"
        out += got
    return out, problems, len(files)
