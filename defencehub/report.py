"""The hub's report: incidents as timelines, weaknesses found on the same machines, the fix list,
and the coverage map with each tool's limits."""
import html
import json

from . import attack

SHOW = 15


def likely(r):
    return sum(1 for i in r['incidents'] if i['label'].startswith('likely'))


def when(t):
    return t.replace("T", " ").replace("+00:00", "Z") if t else "no time"


def line(a):
    tac = a.get("_tactics") or []
    who = " ".join(x for x in (a["host"], a["user"] and f"user {a['user']}", a["ip"] and f"-> {a['ip']}") if x)
    rep = f" (x{a['_count']})" if a.get("_count", 1) > 1 else ""
    tech = f"{a['technique']} {tac[0]}" if a["technique"] and tac else a["technique"] or "-"
    return when(a["time"]), a["layer"], a["tool"], tech, a["title"] + rep, who


def text(r, cov, problems=()):
    out = [f"defence-hub: {r['alerts']} alerts from {len(r.get('tools', []))} tools ({r['events']} events after folding repeats), {len(r['incidents'])} incidents, "
           f"{len(r['posture'])} weaknesses not tied to an incident"]
    if r["common_keys"]:
        out.append("not used for joining (shared by many machines): " + ", ".join(r["common_keys"]))
    for inc in r["incidents"][:SHOW]:
        out.append(f"\n{inc['id']}  [{inc['severity']}] {inc['label']}  score {inc['score']}")
        out.append(f"  {when(inc['start'])} to {when(inc['end'])}; layers: {', '.join(inc['layers'])}; stages: {' > '.join(inc['tactics']) or '-'}")
        for a in inc["alerts"]:
            t, layer, tool, tech, title, who = line(a)
            out.append(f"  {t}  {layer:12} {tool:13} {tech:32} {title}  [{who}]")
        for w in inc["weaknesses"]:
            out.append(f"  weakness on the same machine: {w['tool']}: {w['title']} ({w['host'] or w['entity']})")
    if len(r["incidents"]) > SHOW:
        out.append(f"\n... and {len(r['incidents']) - SHOW} smaller incidents (see --format json)")
    if r["posture"]:
        out.append("\nFix list (weaknesses with no attack seen on them, and findings that carry no time):")
        for p in sorted(r["posture"], key=lambda p: {"high": 0, "medium": 1, "low": 2}[p["severity"]])[:30]:
            out.append(f"  [{p['severity']}] {p['tool']}: {p['title']} ({p['host'] or p['entity']})")
    out.append("\nCoverage: " + "; ".join(f"{l}: {', '.join(t) or 'none'}" + (f" ({n} alerts here)" if n else "") for l, t, n in cov["layers"]))
    gaps = [tac for tac, d, p in cov["tactics"] if not d]
    out.append("ATT&CK stages no tool detects: " + (", ".join(gaps) or "none"))
    out.append("Stops attacks live: " + "; ".join(f"{t} ({w})" for t, w in cov["live"]))
    out.append("Gaps that remain (some are partly covered): " + "; ".join(n for n, _ in cov["not_covered"]))
    if problems:
        out.append("\nProblems reading input:\n  " + "\n  ".join(problems[:20]))
    return "\n".join(out) + "\n"


def markdown(r, cov, problems=()):
    out = ["# Defence-Hub report", "",
           f"{r['alerts']} alerts from {len(r.get('tools', []))} tools "
           f"({r['events']} events after folding repeats) became **{len(r['incidents'])} incidents**; "
           f"{likely(r)} {'looks' if likely(r) == 1 else 'look'} like an attack across several layers.", ""]
    if r["common_keys"]:
        out += ["Left out of the joining because many machines share them: " + ", ".join(f"`{k}`" for k in r["common_keys"]), ""]
    for inc in r["incidents"][:SHOW]:
        out += [f"## {inc['id']}: {inc['label']} ({inc['severity']}, score {inc['score']})", "",
                f"{when(inc['start'])} to {when(inc['end'])}. Layers: {', '.join(inc['layers'])}. Stages: {' → '.join(inc['tactics']) or '-'}.", "",
                "| Time | Layer | Tool | ATT&CK | What | Who |", "|---|---|---|---|---|---|"]
        for a in inc["alerts"]:
            out.append("| " + " | ".join(x.replace("|", "/") for x in line(a)) + " |")
        if inc["weaknesses"]:
            out += ["", "Weaknesses on the same machines that may have helped:", ""]
            out += [f"- {w['tool']}: {w['title']} ({w['host'] or w['entity']})" for w in inc["weaknesses"]]
        nxt = [a["next_step"] for a in inc["alerts"] if a["next_step"]]
        if nxt:
            out += ["", f"First step: {nxt[0]}"]
        out.append("")
    if r["posture"]:
        out += ["## Fix list", "", "| Severity | Tool | Weakness | Where |", "|---|---|---|---|"]
        for p in sorted(r["posture"], key=lambda p: {"high": 0, "medium": 1, "low": 2}[p["severity"]])[:40]:
            out.append(f"| {p['severity']} | {p['tool']} | {p['title'].replace('|', '/')} | {p['host'] or p['entity']} |")
        out.append("")
    out += coverage_md(cov)
    if problems:
        out += ["", "## Problems reading input", ""] + [f"- {p}" for p in problems[:30]]
    return "\n".join(out) + "\n"


def coverage_md(cov):
    out = ["## Coverage", "", "| Layer | Tools | Alerts in this input |", "|---|---|---|"]
    for l, t, n in cov["layers"]:
        out.append(f"| {l} | {', '.join(t) or '**none**'} | {n or ('0' if cov['input_given'] else '')} |")
    out += ["", "| ATT&CK stage | Tools that detect it | Tools that find weaknesses it uses |", "|---|---|---|"]
    for tac, d, p in cov["tactics"]:
        out.append(f"| {tac} | {', '.join(d) or '**none**'} | {', '.join(p) or '-'} |")
    out += ["", "Stops attacks while they happen:", ""] + [f"- **{t}**: {w}" for t, w in cov["live"]]
    out += ["", "Gaps that remain (some are partly covered):", ""] + [f"- **{n}**: {why}" for n, why in cov["not_covered"]]
    out += ["", "| Tool | Layer | Reads | Best result | Says it cannot |", "|---|---|---|---|---|"]
    for t in cov["tools"]:
        out.append(f"| [{t['tool']}](https://github.com/{t['repo']}) | {t['layer']} | {t['sees']} | {t['results'][0] if t['results'] else ''} | "
                   f"{'; '.join(t['limits'][:3])} |")
    return out


def as_json(r, cov, problems=()):
    def strip(a):
        return {k: v for k, v in a.items() if not k.startswith("_")} | {"count": a.get("_count", 1), "last": a.get("_last", ""),
                                                                          "tactics": a.get("_tactics", []), "ids": a.get("_ids", [])}
    return json.dumps({"tool": "defence-hub", "alerts": r["alerts"], "events": r["events"], "common_keys": r["common_keys"],
                       "incidents": [{k: v for k, v in i.items() if not k.startswith("_") and k not in ("alerts", "weaknesses")}
                                     | {"alerts": [strip(a) for a in i["alerts"]], "weaknesses": [strip(w) for w in i["weaknesses"]]}
                                     for i in r["incidents"]],
                       "fix_list": [strip(p) for p in r["posture"]],
                       "coverage": {"layers": cov["layers"], "tactics": cov["tactics"], "not_covered": cov["not_covered"]},
                       "problems": list(problems)}, indent=1) + "\n"


CSS = """body{background:#0b1020;color:#e6edf3;font:14px ui-monospace,Menlo,Consolas,monospace;margin:2em;max-width:1200px}
h1{color:#ffd166}h2{color:#7cc4ff;border-bottom:1px solid #23304d;padding-bottom:4px;margin-top:2em}
table{border-collapse:collapse;width:100%;margin:8px 0}td,th{border:1px solid #23304d;padding:5px;vertical-align:top}
th{background:#12203d;color:#7cc4ff;text-align:left}.high{color:#ff6b6b}.medium{color:#ffd166}.low{color:#7cc4ff}
.chain{display:flex;flex-wrap:wrap;gap:4px;margin:6px 0}.chain span{border:1px solid #23304d;padding:2px 6px;border-radius:3px;color:#8b98a9}
.chain span.on{background:#ffd166;color:#0b1020;border-color:#ffd166}.muted{color:#8b98a9}.none{color:#ff6b6b;font-weight:bold}@media(max-width:700px){body{margin:12px!important;padding:8px!important}table{display:block;overflow-x:auto;max-width:100%}pre{white-space:pre-wrap}}"""


def as_html(r, cov, problems=()):
    e = html.escape
    parts = [f"<!doctype html><html lang='en'><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><meta name='description' content='Defence-Hub report: findings and next steps.'><link rel='icon' href='data:image/svg+xml,%3Csvg%20xmlns%3D%27http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%27%20viewBox%3D%270%200%2032%2032%27%3E%3Crect%20width%3D%2732%27%20height%3D%2732%27%20rx%3D%277%27%20fill%3D%27%23060b1f%27%2F%3E%3Ctext%20x%3D%2716%27%20y%3D%2721.5%27%20font-family%3D%27monospace%27%20font-size%3D%2715%27%20font-weight%3D%27700%27%20text-anchor%3D%27middle%27%20fill%3D%27%23fdc500%27%3EDH%3C%2Ftext%3E%3C%2Fsvg%3E'><title>Defence-Hub report</title><style>{CSS}</style><h1>$ defence-hub</h1>",
             f"<p>{r['alerts']} alerts ({r['events']} events after folding repeats) became <b>{len(r['incidents'])} incidents</b>; "
             f"{likely(r)} {'looks' if likely(r) == 1 else 'look'} like an attack across several layers.</p>"]
    if r["common_keys"]:
        parts.append(f"<p class='muted'>Not used for joining (shared by many machines): {e(', '.join(r['common_keys']))}</p>")
    for inc in r["incidents"][:SHOW]:
        stages = "".join(f"<span class='{'on' if t in inc['tactics'] else ''}'>{e(t)}</span>" for t, _, _ in cov["tactics"])
        rows = "".join(f"<tr><td>{e(t)}</td><td>{e(l)}</td><td>{e(tool)}</td><td>{e(tech)}</td><td class='{a['severity']}'>{e(title)}</td><td>{e(who)}</td></tr>"
                       for a in inc["alerts"] for t, l, tool, tech, title, who in [line(a)])
        weak = "".join(f"<li>{e(w['tool'])}: {e(w['title'])} ({e(w['host'] or w['entity'])})</li>" for w in inc["weaknesses"])
        parts.append(f"<h2>{inc['id']}: <span class='{inc['severity']}'>{e(inc['label'])}</span> <span class='muted'>score {inc['score']}</span></h2>"
                     f"<p>{e(when(inc['start']))} to {e(when(inc['end']))} · layers: {e(', '.join(inc['layers']))}</p><div class='chain'>{stages}</div>"
                     f"<table><tr><th>Time</th><th>Layer</th><th>Tool</th><th>ATT&amp;CK</th><th>What</th><th>Who</th></tr>{rows}</table>"
                     + (f"<p>Weaknesses on the same machines:</p><ul>{weak}</ul>" if weak else ""))
    if r["posture"]:
        rows = "".join(f"<tr><td class='{p['severity']}'>{p['severity']}</td><td>{e(p['tool'])}</td><td>{e(p['title'])}</td><td>{e(p['host'] or p['entity'])}</td></tr>"
                       for p in sorted(r["posture"], key=lambda p: {"high": 0, "medium": 1, "low": 2}[p["severity"]])[:40])
        parts.append(f"<h2>Fix list</h2><table><tr><th>Severity</th><th>Tool</th><th>Weakness</th><th>Where</th></tr>{rows}</table>")
    parts.append(coverage_html(cov))
    if problems:
        parts.append("<h2>Problems reading input</h2><ul>" + "".join(f"<li>{e(p)}</li>" for p in problems[:30]) + "</ul>")
    return "\n".join(parts) + "\n"


def coverage_html(cov):
    e = html.escape
    lay = "".join(f"<tr><td>{e(l)}</td><td>{e(', '.join(t)) or '<span class=none>none</span>'}</td><td>{n or ''}</td></tr>" for l, t, n in cov["layers"])
    tac = "".join(f"<tr><td>{e(t)}</td><td>{e(', '.join(d)) if d else '<span class=none>none</span>'}</td><td class='muted'>{e(', '.join(p)) or '-'}</td></tr>"
                  for t, d, p in cov["tactics"])
    gaps = "".join(f"<li><b>{e(n)}</b>: {e(w)}</li>" for n, w in cov["not_covered"])
    live = "".join(f"<li><b>{e(t)}</b>: {e(w)}</li>" for t, w in cov["live"])
    tools = "".join(f"<tr><td><a style='color:#ffd166' href='https://github.com/{e(t['repo'])}'>{e(t['tool'])}</a></td><td>{e(t['layer'])}</td>"
                    f"<td>{e(t['results'][0] if t['results'] else '')}</td><td>{e('; '.join(t['limits'][:3]))}</td></tr>" for t in cov["tools"])
    return (f"<h2>Coverage</h2><table><tr><th>Layer</th><th>Tools</th><th>Alerts here</th></tr>{lay}</table>"
            f"<table><tr><th>ATT&amp;CK stage</th><th>Detected by</th><th>Weaknesses found by</th></tr>{tac}</table>"
            f"<p>Stops attacks while they happen:</p><ul>{live}</ul>"
            f"<p>Gaps that remain (some are partly covered):</p><ul>{gaps}</ul>"
            f"<table><tr><th>Tool</th><th>Layer</th><th>Best result</th><th>Says it cannot</th></tr>{tools}</table>")


FORMATS = {"text": text, "md": markdown, "json": as_json, "html": as_html}
