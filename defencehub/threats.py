"""Every kind of incident the set is measured against, and honestly how far it goes on each.
The kinds come from a list of Singapore cyber incidents, 2022 to 2026, plus common kinds it lacked.
Levels: 'stops' (can block some of it while it happens), 'reduces' (finds weaknesses beforehand),
'detects' (reports it), 'none'. No row means 'solved'."""

THREATS = [
    ("Ransomware", ["detects", "reduces"], ["File-Sentry", "Proc-Sentry", "Host-Watch", "Backup-Check", "Harden-Check", "Reflex"],
     "Keep one backup offline. Practise restoring it.", "It detects encryption after it starts and does not undo it."),
    ("Stolen or guessed passwords", ["stops", "detects"], ["Login-Shield", "Access-Audit", "Log-Lens", "Vendor-Watch", "Leak-Watch", "Reflex"],
     "Turn on MFA everywhere.", "A correct password used slowly from a normal-looking place can pass."),
    ("Phishing and payment fraud", ["detects"], ["Mail-Trace", "Domain-Sift", "Access-Audit"],
     "Confirm any payment change by phone on a known number.", "It checks saved emails and does not stop one arriving."),
    ("Phone and message scams", ["detects"], ["Scam-Check"],
     "Never read out a one-time code. Call back on a number you already have.", "It reads only what you paste in. Calls are not seen, and polite early messages pass."),
    ("Web application attacks", ["stops", "detects", "reduces"], ["Front-Gate", "Web-Guard", "Log-Lens", "Proc-Sentry", "Host-Watch"],
     "Fix the flaw in the code. A filter in front is a second line.", "New or disguised attacks can get through a filter."),
    ("Unpatched software and zero-days", ["reduces", "detects"], ["Dep-Audit", "Harden-Check", "Proc-Sentry", "Host-Watch"],
     "Update quickly and switch off what you do not use.", "An unknown flaw has no entry to match. Only what follows it may be seen."),
    ("Supplier or vendor breach", ["reduces"], ["Vendor-Watch", "Data-Sweep"],
     "Give suppliers less data and require MFA and breach notice.", "Nothing here can see inside a supplier."),
    ("Exposed cloud storage and cloud intrusion", ["reduces"], ["Cloud-Lint"], "Block public access and require MFA.",
     "AWS exports only, checked when you run it. No live cloud monitoring."),
    ("Database intrusion and data theft", ["detects", "reduces"], ["Wire-Watch", "Packet-Trail", "Data-Sweep", "Proc-Sentry"],
     "Keep less data, encrypt it and limit who can read it.", "No tool reads database query logs."),
    ("Network intrusion and lateral movement", ["detects", "reduces"], ["Wire-Watch", "Packet-Trail", "Hop-Watch", "Firewall-Lint"],
     "Split the network and limit admin accounts.", "Encrypted traffic shows only who talked to whom."),
    ("Insiders and leavers", ["detects", "reduces"], ["Access-Audit", "Vendor-Watch"], "Close accounts on the last day.",
     "Someone misusing access they are meant to have looks normal."),
    ("Human error (wrong recipient, published file)", ["reduces"], ["Secret-Sweep", "Data-Sweep", "Cloud-Lint"],
     "Check recipients and use link sharing with expiry.", "Sending the wrong file to a person is not seen."),
    ("Request floods (DDoS)", ["detects"], ["Flood-Watch"], "Use a provider with flood protection.", "It cannot absorb traffic."),
    ("Long-term state-backed intrusion", ["detects"], ["Hop-Watch", "Packet-Trail", "Proc-Sentry", "Host-Watch", "Domain-Sift"],
     "Keep logs for months and review them.", "A careful, well-funded attacker can stay under every threshold."),
    ("Lost, stolen or compromised phones", ["reduces", "detects"], ["Phone-Check"],
     "Screen lock, updates and remote wipe.", "Android only. It does not scan for malware or find a lost phone."),
    ("Theft of physical devices or media", ["reduces"], ["Lock-Check"],
     "Encrypt disks and lock things away.", "It cannot stop a theft, find a device or wipe it."),
    ("Leaked data being sold", ["reduces"], ["Leak-Watch"],
     "Change exposed passwords and watch for scams using the data.", "Passwords only. Nothing watches for your email or personal details."),
]


def markdown():
    out = ["# What the set does against each kind of incident", "",
           "No set of tools makes a system impenetrable. This table says where each kind stands.", "",
           "| Kind of incident | What the set can do | Tools | Also do this | What gets through |", "|---|---|---|---|---|"]
    for name, levels, tools, do, gap in THREATS:
        out.append(f"| {name} | {', '.join(levels)} | {', '.join(tools) or '-'} | {do} | {gap} |")
    none = sum(1 for t in THREATS if t[1] == ["none"])
    out += ["", f"{len(THREATS)} kinds: {len(THREATS) - none} with at least one tool, {none} with none."]
    return "\n".join(out) + "\n"
