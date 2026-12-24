import json
import os
import tempfile
import threading
import unittest
import urllib.request

from defencehub import coverage, dashboard, threats


class Modules(unittest.TestCase):
    def test_threat_map_names_real_tools(self):
        known = {t["tool"] for t in coverage.tools()}
        for name, levels, tools, _, _ in threats.THREATS:
            self.assertTrue(set(tools) <= known, name)
            self.assertEqual(levels == ["none"], not tools, name)

    def test_every_module_alert_shows_on_the_dashboard(self):
        from livewatch.server import App, make_server
        with tempfile.TemporaryDirectory() as d:
            alert = {"schema": "defence-alert/1", "tool": "flood-watch", "layer": "web", "time": "2026-12-24T01:00:00+00:00",
                     "severity": "high", "title": "surge", "technique": "T1498", "host": "web-1", "user": "", "ip": "", "entity": "", "evidence": "", "next_step": ""}
            with open(os.path.join(d, "a.jsonl"), "w") as fh:
                fh.write(json.dumps(alert) + "\n")
            app = App({}, "tok", page=dashboard.PAGE, overview=dashboard.overview)
            dashboard.load(app, d)
            dashboard.load(app, d)
            server = make_server(app, port=0)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                req = urllib.request.Request(f"http://127.0.0.1:{server.server_address[1]}/api/overview", headers={"Authorization": "Bearer tok"})
                with urllib.request.urlopen(req) as r:
                    got = json.load(r)
            finally:
                server.shutdown()
                server.server_close()
                app.store.db.close()
        self.assertEqual(got["alerts"], 1)
        self.assertEqual(next(t for t in got["tools"] if t["tool"] == "Flood-Watch")["alerts"], 1)


if __name__ == "__main__":
    unittest.main()
