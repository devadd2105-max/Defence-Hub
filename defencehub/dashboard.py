"""The Defence-Hub dashboard: one screen for incidents, weaknesses, tools and gaps. It watches a folder;
any tool that writes its report there shows up."""
import json
import os
import secrets
import sys
import threading
import time

from . import adapters, coverage, threats

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "defencehub", "dashboard.html")
sys.path.append(os.path.join(ROOT, "modules", "live-watch"))


def overview(app):
    state = app.incidents()
    counts, last = {}, {}
    for a in app.store.recent():
        t = a.get("tool", "")
        counts[t] = counts.get(t, 0) + 1
        last[t] = max(last.get(t, ""), a.get("time") or "")
    tools = [{"tool": t["tool"], "layer": t["layer"], "alerts": counts.get(t["tool"].lower(), 0), "last": last.get(t["tool"].lower(), "")}
             for t in coverage.tools()]
    return dict(state, tools=tools, threats=[{"name": n, "levels": lv, "tools": tl, "do": d, "gap": g} for n, lv, tl, d, g in threats.THREATS])


def load(app, folder, year=None):
    alerts, problems, _ = adapters.read_all([folder], year)
    lines = "".join(json.dumps({k: v for k, v in a.items() if k != "_id"}) + "\n" for a in alerts)
    for start in range(0, len(alerts), 2000):
        app.ingest("folder", "".join(lines.splitlines(True)[start:start + 2000]).encode())
    return problems


def follow(app, folder, year=None):
    seen = None
    while True:
        try:
            now = sorted((e.path, e.stat().st_mtime, e.stat().st_size) for e in os.scandir(folder) if e.is_file())
            if now != seen:
                for p in load(app, folder, year):
                    print(p)
                seen = now
        except OSError as e:
            print(f"cannot read {folder}: {e}")
        time.sleep(3)


def serve(folder, assets=None, port=8787, keys=None, year=None):
    from livewatch.server import App, make_server
    os.makedirs(folder, exist_ok=True)
    token = os.environ.get("DEFENCEHUB_TOKEN") or secrets.token_urlsafe(24)
    app = App(json.load(open(keys)) if keys else {}, token, assets=assets, page=PAGE, overview=overview)
    threading.Thread(target=follow, args=(app, folder, year), daemon=True).start()
    print(f"Defence-Hub dashboard: http://127.0.0.1:{port}/#{token}\nwatching {os.path.abspath(folder)}")
    make_server(app, port=port).serve_forever()


def demo(folder, assets=None):
    """One self-contained page with a fixed set of alerts, for showing without running anything."""
    from livewatch.server import App
    app = App({}, "unused", assets=assets)
    load(app, folder)
    data = json.dumps(overview(app)).replace("<", "\\u003c")
    with open(PAGE, encoding="utf-8") as fh:
        return fh.read().replace("const DEMO=null;", f"const DEMO={data};")
