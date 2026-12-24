"""Cases built to show where the joining stops working. Each is a handful of alerts and one
question; 'should' is what a careful analyst would answer."""
import csv
import os
import tempfile
from datetime import datetime, timedelta, timezone

from . import correlate, graph
from .alerts import make

T0 = datetime(2026, 11, 20, 1, 0, tzinfo=timezone.utc)


def at(minutes):
    return (T0 + timedelta(minutes=minutes)).isoformat()


def A(tool, layer, sev, title, tech="", minutes=0, **kw):
    a = make(tool, layer, sev, title, tech, time=at(minutes) if minutes is not None else "", **kw)
    if minutes is None:
        a["time"] = ""
    return a


LAPTOP = [A("file-sentry", "endpoint", "high", "New program in a user folder", "T1204.002", 0, host="lt-07", user="mei"),
          A("packet-trail", "network", "high", "10.10.0.17 contacted 203.0.113.9 every 60 seconds", "T1071.001", 30, host="10.10.0.17", ip="203.0.113.9")]


def cases():
    yield ("Same laptop: name in File-Sentry, address in Packet-Trail, asset list given", "join", LAPTOP, [("lt-07", "10.10.0.17", "mei")], (0, 1))
    yield ("Same laptop, but no asset list", "join", LAPTOP, None, (0, 1))
    yield ("Spray, then the same account approves MFA from a new address", "join",
           [A("access-audit", "identity", "high", "kai signed in during a spray", "T1078", 0, user="kai", ip="192.0.2.10"),
            A("access-audit", "identity", "high", "kai approved an MFA prompt after 9 refusals", "T1621", 200, user="kai", ip="192.0.2.99")], None, (0, 1))
    yield ("Two laptops beacon to the same new outside address (one campaign)", "join",
           [A("packet-trail", "network", "high", "10.10.0.21 contacted 203.0.113.50 every 30 s", "T1071.001", 0, host="10.10.0.21", ip="203.0.113.50"),
            A("packet-trail", "network", "high", "10.10.0.22 contacted 203.0.113.50 every 30 s", "T1071.001", 90, host="10.10.0.22", ip="203.0.113.50")], None, (0, 1))
    proxy = [A("wire-watch", "network", "low", "Steady check-ins (an updater)", "T1071.001", i * 40, host=f"10.10.0.{30 + i}", ip="10.0.0.3") for i in range(8)]
    yield ("Eight unrelated laptops each flagged talking to the office proxy", "apart", proxy, None, (0, 7))
    yield ("Weak SSH settings on the server that was then broken into", "attach",
           [A("log-lens", "identity", "high", "deploy signed in after 300 failures", "T1078", 0, host="srv-02", user="deploy", ip="198.51.100.7"),
            A("harden-check", "host-config", "medium", "SSH allows password sign-in", "T1110", None, host="srv-02")], None, (0, 1))
    yield ("Slow attack: brute force, then a backdoor three days later on the same server", "join",
           [A("log-lens", "identity", "high", "ci signed in after 90 failures", "T1078", 0, host="srv-05", user="ci", ip="198.51.100.40"),
            A("file-sentry", "endpoint", "high", "Cron: new file etc/cron.d/sysupdate", "T1053.003", 3 * 1440 + 60, host="srv-05")], None, (0, 1))
    yield ("Two different attackers hit the same web server on the same day", "apart",
           [A("log-lens", "web", "high", "SQL injection from 198.51.100.8", "T1190", 0, host="web-01", ip="198.51.100.8"),
            A("log-lens", "identity", "medium", "200 failed sign-ins from 203.0.113.77", "T1110.001", 300, host="web-01", ip="203.0.113.77")], None, (0, 1))
    yield ("Same person written two ways: Jun.Patel@acme.example and ACME\\jpatel", "join",
           [A("mail-trace", "email", "high", "Suspicious email to Jun.Patel", "T1566", 0, user="Jun.Patel@acme.example", ip="203.0.113.5"),
            A("access-audit", "identity", "high", "jpatel signed in from a new country", "T1078", 60, user="ACME\\jpatel", ip="192.0.2.77")], None, (0, 1))
    yield ("Two different people called lee: lee@partner.example (outside) and the account lee", "apart",
           [A("mail-trace", "email", "medium", "Suspicious email from a partner", "T1566", 0, user="lee@partner.example", ip="203.0.113.6"),
            A("access-audit", "identity", "medium", "lee signed in from two countries", "T1078", 120, user="lee", ip="192.0.2.8")], None, (0, 1))


def run(engine=graph, which=None):
    for what, want, alerts, assets, (i, j) in (which or cases)():
        for n, a in enumerate(alerts):
            a["_id"] = f"a{n}"
        path = None
        if assets:
            fd, path = tempfile.mkstemp(suffix=".csv")
            with os.fdopen(fd, "w", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(["host", "ips", "users"])
                w.writerows(assets)
        r = engine.run([dict(a) for a in alerts], assets=correlate.Assets(path))
        if path:
            os.unlink(path)
        inc_of = {x: inc["id"] for inc in r["incidents"] for a in inc["alerts"] for x in a["_ids"]}
        if want == "attach":
            got = any(w["_id"] == f"a{j}" for inc in r["incidents"] for w in inc["weaknesses"] if inc_of.get(f"a{i}") == inc["id"])
            said = "attached as a weakness" if got else "listed apart"
            yield what, "attach it", said, got
            continue
        same = inc_of.get(f"a{i}") is not None and inc_of.get(f"a{i}") == inc_of.get(f"a{j}")
        said = "one incident" if same else f"{len({inc_of.get(f'a{k}') for k in range(len(alerts))})} incidents"
        if r["common_keys"] and not same:
            said += f" ({', '.join(r['common_keys'])} left out as shared)"
        yield what, "one incident" if want == "join" else "kept apart", said, same == (want == "join")


def render(engine=graph, which=None):
    out = ["| Case | Should | Defence-Hub said | Right? |", "|---|---|---|---|"]
    for what, should, said, ok in run(engine, which):
        out.append(f"| {what} | {should} | {said} | {'yes' if ok else 'no'} |")
    return "\n".join(out)
