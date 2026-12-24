"""Extra cases, written before the graph engine and not used while tuning it. Same shape as hard_cases."""
from .hard_cases import A


def cases():
    yield ("Same file seen on two machines by hash", "join",
           [A("safe-triage", "endpoint", "high", "Program looks suspicious", "T1105", 0, host="lt-01", evidence="sha256 " + "ab" * 32),
            A("file-sentry", "endpoint", "high", "New program", "T1204.002", 600, host="lt-09", evidence="sha256 " + "ab" * 32)], None, (0, 1))
    yield ("Staff email as first.last, sign-in as flast, organisation domain seen in DOMAIN\\user form", "join",
           [A("mail-trace", "email", "high", "Suspicious email", "T1566", 0, user="priya.nair@globex.example", ip="203.0.113.14"),
            A("access-audit", "identity", "high", "new country", "T1078", 45, user="GLOBEX\\pnair", ip="192.0.2.61")], None, (0, 1))
    yield ("Low-severity noise on a victim machine hours after a real attack", "apart",
           [A("file-sentry", "endpoint", "high", "Ransomware: files rewritten", "T1486", 0, host="pc-07", user="omar"),
            A("file-sentry", "endpoint", "low", "Login: changed .bashrc", "T1546.004", 700, host="pc-07")], None, (0, 1))
    yield ("Outside user sam@vendor.example and staff account sam", "apart",
           [A("mail-trace", "email", "medium", "Suspicious email", "T1566", 0, user="sam@vendor.example", ip="203.0.113.60"),
            A("access-audit", "identity", "medium", "sam signed in at an odd hour", "T1078", 90, user="sam", ip="192.0.2.61")], None, (0, 1))
    yield ("Web attack, web shell, then traffic out two days later from the same server", "join",
           [A("file-sentry", "endpoint", "high", "Web shell: new file x.php", "T1505.003", 0, host="web-03"),
            A("packet-trail", "network", "high", "web-03 contacted 203.0.113.4 every 30 s", "T1071.001", 2880, host="web-03", ip="203.0.113.4")], None, (0, 1))
    yield ("Two unrelated high alerts on one busy server a week apart", "apart",
           [A("log-lens", "identity", "high", "ci signed in after failures", "T1078", 0, host="srv-09", user="ci", ip="198.51.100.9"),
            A("file-sentry", "endpoint", "high", "Cron: new file", "T1053.003", 11000, host="srv-09")], None, (0, 1))
