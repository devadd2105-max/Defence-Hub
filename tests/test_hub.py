import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from defencehub import adapters, attack, correlate, coverage, hard_cases, simulate  # noqa: E402
from defencehub.__main__ import main  # noqa: E402
from defencehub.alerts import dumps, make  # noqa: E402


def alert(minutes, **kw):
    a = make(kw.pop("tool", "file-sentry"), kw.pop("layer", "endpoint"), kw.pop("severity", "high"), kw.pop("title", "x"),
             kw.pop("technique", "T1053.003"), time=f"2026-11-20T{minutes // 60:02d}:{minutes % 60:02d}:00+00:00", **kw)
    return a


def write(d, name, text):
    p = os.path.join(d, name)
    with open(p, "w") as fh:
        fh.write(text)
    return p


class Readers(unittest.TestCase):
    def test_alert_lines_and_fixes(self):
        with tempfile.TemporaryDirectory() as d:
            bad = dict(alert(5, host="h"), severity="critical", time="not a time")
            p = write(d, "x.jsonl", dumps([alert(0, host="h"), bad]) + "junk\n")
            probs = []
            got = adapters.read(p, problems=probs)
            self.assertEqual(2, len(got))
            self.assertEqual("high", got[1]["severity"])
            self.assertEqual("", got[1]["time"])
            self.assertTrue(any("not JSON" in x for x in probs))

    def test_older_tool_formats(self):
        with tempfile.TemporaryDirectory() as d:
            pt = write(d, "pt.json", json.dumps({"packets": 1, "findings": [{"technique": "T1071.001", "severity": "high", "first": "2026-11-30 01:00:00 UTC",
                                                                             "src": "10.0.0.5", "dst": "203.0.113.9", "summary": "beacon", "evidence": ["a"]}]}))
            ll = write(d, "ll.json", json.dumps([{"technique": "T1078", "src": "198.51.100.1", "start": 1800000000, "severity": "high", "detail": "x", "count": 3}]))
            ww = write(d, "ww.txt", "[20 Jan 08:20] 10.0.0.11: T1046 Network Service Discovery (Discovery)  (flagged by rules, classifier, anomaly)\n"
                                     "    why: many ports\n    next: find it\n")
            mt = write(d, "mt.json", json.dumps({"subject": "s", "from": "a@b.example", "date": "2026-11-09T05:24:00+08:00", "verdict": "suspicious",
                                                 "authentication": {}, "route": [{"ip": "203.0.113.83"}],
                                                 "findings": [{"check": "DMARC fail", "severity": "high", "message": "m", "attack": "T1566 Phishing"}]}))
            out = {os.path.basename(p): adapters.read(p, 2026) for p in (pt, ll, ww, mt)}
            self.assertEqual("2026-11-30T01:00:00+00:00", out["pt.json"][0]["time"])
            self.assertEqual("198.51.100.1", out["ll.json"][0]["ip"])
            self.assertEqual(("T1046", "high", "find it"), (out["ww.txt"][0]["technique"], out["ww.txt"][0]["severity"], out["ww.txt"][0]["next_step"]))
            self.assertEqual("2026-11-08T21:24:00+00:00", out["mt.json"][0]["time"])

    def read_one(self, name, text):
        with tempfile.TemporaryDirectory() as d:
            return adapters.read(write(d, name, text), 2026)

    def test_wire_watch_times_and_zones(self):
        row = "[20 Jan 08:20{}] 10.0.0.11: T1046 Network Service Discovery (Discovery)  (flagged by rules, classifier)\n"
        for head, mark, want in (("", "", "00:20"), ("", " +08:00", "00:20"), ("", "+0800", "00:20"), ("", " SGT", "00:20"),
                                 ("Times are UTC.\n", "", "08:20"), ("", " UTC", "08:20")):
            got = self.read_one("ww.txt", head + row.format(mark))
            self.assertEqual([a["time"] for a in got], [f"2026-01-20T{want}:00+00:00"], (head, mark))

    def test_mail_address_is_the_one_that_reached_the_receiver(self):
        mail = {"verdict": "suspicious", "authentication": {}, "findings": [{"severity": "high", "check": "c"}],
                "to": ["a@acme.example"], "route": [{"ip": "203.0.113.5"}, {"ip": "198.51.100.9"}, {"ip": "10.0.0.2"}]}
        got = self.read_one("mt.json", json.dumps(mail))[0]
        self.assertEqual((got["ip"], got["user"]), ("198.51.100.9", "a@acme.example"))

    def test_log_lens_account_is_read_from_its_sentence(self):
        rows = [{"technique": "T1078", "src": "198.51.100.1", "start": 1800000000, "severity": "high", "detail": "deploy signed in after 52 failures from the same address"},
                {"technique": "T1110.001", "src": "198.51.100.1", "start": 1800000000, "severity": "medium", "detail": "52 failed sign-ins"}]
        self.assertEqual([a["user"] for a in self.read_one("ll.json", json.dumps(rows))], ["deploy", ""])

    def test_safe_triage_severity_follows_its_verdict(self):
        row = {"file": "a.exe", "sha256": "0" * 64, "matches": [{"rule": "r", "technique": "T1055"}], "findings": []}
        rows = [dict(row, verdict="suspicious: examine in a sandbox before trusting it", score=6),
                dict(row, verdict="worth a closer look", score=4), dict(row, verdict="looks ordinary", score=2)]
        self.assertEqual([a["severity"] for a in self.read_one("st.json", json.dumps(rows))], ["high", "medium"])

    def test_domain_sift_time_and_machine(self):
        d = {"lookups": 1, "alerts": [{"machine": "10.0.0.4", "verdict": "likely infected", "flagged": 12,
                                       "first_seen": "2026-11-08T03:25:27+00:00", "next_step": "T1568.002"}]}
        a = self.read_one("ds.json", json.dumps(d))[0]
        self.assertEqual((a["host"], a["severity"], a["time"]), ("10.0.0.4", "high", "2026-11-08T03:25:27+00:00"))

    def test_unknown_file_is_a_problem_not_a_crash(self):
        with tempfile.TemporaryDirectory() as d:
            probs = []
            self.assertEqual([], adapters.read(write(d, "x.txt", "hello"), problems=probs))
            self.assertTrue(probs)


class Joining(unittest.TestCase):
    def run_hub(self, alerts, **kw):
        for i, a in enumerate(alerts):
            a["_id"] = f"a{i}"
        return correlate.run(alerts, **kw)

    def test_shared_key_within_window_joins(self):
        r = self.run_hub([alert(0, host="srv"), alert(600, host="srv", tool="log-lens", layer="identity", technique="T1078")])
        self.assertEqual(1, len(r["incidents"]))
        self.assertEqual(["endpoint", "identity"], r["incidents"][0]["layers"])

    def test_window(self):
        r = self.run_hub([alert(0, host="srv"), alert(600, host="srv")], window=timedelta(hours=2))
        self.assertEqual(2, len(r["incidents"]))

    def test_repeats_fold(self):
        r = self.run_hub([alert(i * 5, host="srv", tool="wire-watch", layer="network") for i in range(10)])
        self.assertEqual(1, r["events"])
        self.assertEqual(10, r["incidents"][0]["alerts"][0]["_count"])

    def test_posture_attaches(self):
        p = make("harden-check", "host-config", "medium", "weak", host="srv", time="")
        p["time"] = ""
        r = self.run_hub([alert(0, host="srv"), p])
        self.assertEqual(1, len(r["incidents"][0]["weaknesses"]))
        self.assertEqual([], r["posture"])

    def test_tactics_in_order(self):
        r = self.run_hub([alert(0, host="s", technique="T1048"), alert(5, host="s", technique="T1566")])
        self.assertEqual(["Initial Access", "Exfiltration"], r["incidents"][0]["tactics"])

    def test_attack_lookup(self):
        self.assertEqual("Phishing", attack.lookup("T1566")[0])
        self.assertIn("Initial Access", attack.lookup("T1566.001")[1])
        self.assertEqual(("", []), attack.lookup("T9999"))


class Whole(unittest.TestCase):
    def test_simulated_week_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            truth = simulate.make_week(d, 3)
            for fmt in ("text", "md", "json", "html"):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    main(["run", d, "--assets", os.path.join(d, "assets.csv"), "--format", fmt])
                self.assertTrue(buf.getvalue())
            self.assertTrue(truth["chains"])

    def test_coverage_names_gaps(self):
        c = coverage.build()
        self.assertIn("recovery", [n for n, _ in c["not_covered"]])
        self.assertNotIn("live response", [n for n, _ in c["not_covered"]])
        self.assertEqual([t for t, _ in c["live"]], ["Front-Gate", "Login-Shield", "Reflex"])
        self.assertEqual(15, len(c["layers"]))

    def test_gap_heading_does_not_say_uncovered(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            main(["coverage", "--format", "text"])
        self.assertIn("Gaps that remain", buf.getvalue())
        self.assertNotIn("Not covered at all", buf.getvalue())

    def test_hard_cases_run(self):
        self.assertEqual(10, len(list(hard_cases.run())))

    def test_damaged_input(self):
        import random
        rnd = random.Random(4)
        with tempfile.TemporaryDirectory() as d:
            simulate.make_week(d, 5)
            for name in os.listdir(d):
                p = os.path.join(d, name)
                with open(p, "rb") as fh:
                    b = bytearray(fh.read())
                for _ in range(30):
                    if b:
                        b[rnd.randrange(len(b))] = rnd.randrange(256)
                with open(p, "wb") as fh:
                    fh.write(bytes(b))
            with redirect_stdout(io.StringIO()):
                main(["run", d, "--format", "json"])


if __name__ == "__main__":
    unittest.main()
