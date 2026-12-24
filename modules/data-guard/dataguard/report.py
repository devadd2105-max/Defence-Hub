"""Turn the ledger into an incident report. It states what the logs show and nothing more."""
import json
from collections import defaultdict
from datetime import datetime, timezone


def when(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def report(lines):
    seen = defaultdict(lambda: {"first": None, "last": 0, "out": 0, "held": 0, "requests": 0, "agents": set(), "paths": set()})
    for line in lines:
        try:
            d = json.loads(line)
            v, t = seen[str(d["client"])], float(d["time"])
            n, sent = int(d["records"]), bool(d["sent"])
        except (ValueError, KeyError, TypeError, RecursionError):
            continue
        v["first"], v["last"] = v["first"] or t, t
        v["requests"] += 1
        v["out" if sent else "held"] += n
        if n or not sent:
            v["agents"].add(str(d.get("agent", "")))
            v["paths"].add(str(d.get("path", "")).split("?")[0])
    bad = {k: v for k, v in seen.items() if v["held"]}
    total = sum(v["out"] for v in seen.values())
    out = ["# Incident report: personal records", "",
           f"- Visitors seen: {len(seen)}. Visitors that had records held back: {len(bad)}.",
           f"- Record sends let through, all visitors: {total} (an upper count of what may have left).",
           f"- Record sends held back: {sum(v['held'] for v in seen.values())}.", "",
           "| Address | First seen | Last seen | Requests | Records sent | Held back | Pages | Browser or program |",
           "|---|---|---|---|---|---|---|---|"]
    clean = lambda items: ", ".join(sorted(items)[:4]).replace("|", "/").replace("<", "&lt;") or "-"
    for who, v in sorted(seen.items(), key=lambda x: -(x[1]["out"] + x[1]["held"])):
        if v["out"] or v["held"]:
            out.append(f"| {clean([who])} | {when(v['first'])} | {when(v['last'])} | {v['requests']} | {v['out']} | "
                       f"{v['held']} | {clean(v['paths'])} | {clean(v['agents'])} |")
    out += ["", "## Who did it", "",
            "The logs show addresses and programs, not people. An address can be a relay, a shared network or a "
            "hijacked machine, so this report does not name anyone. Give it to the police and your provider, who can ask for more.",
            "", "## What to do now", "",
            "1. Keep the logs and this report unchanged.",
            "2. Fix the page that returned the records, and change any password that may have been used.",
            "3. Assess whether the breach must be notified under the PDPA: likely significant harm, or 500 or more people. "
            "If so, tell the PDPC within 3 calendar days of that assessment, and affected people where significant harm is likely.",
            "", "*This report is private until you choose to share it.*"]
    return "\n".join(out) + "\n"
