"""Reads exports only. It never connects to a cloud account and needs no keys."""
import base64
import csv
import io
import json

from urllib.parse import unquote

from .alerts import make

RISKY_PORTS = {22: "SSH", 3389: "Remote Desktop", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch"}
BLOCKS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def listed(v):
    return v if isinstance(v, list) else [] if v is None else [v]


def statements(doc):
    if isinstance(doc, str):
        doc = json.loads(doc if doc.lstrip().startswith("{") else unquote(doc))   # the raw IAM API URL-encodes it
    return [s for s in listed((doc or {}).get("Statement")) if isinstance(s, dict) and s.get("Effect") == "Allow"]


def lint(name, text):
    """Findings for one export. A file that cannot be read is itself reported, not a crash."""
    try:
        return _lint(name, text)
    except (ValueError, KeyError, RecursionError, AttributeError, TypeError, csv.Error):
        return [make("medium", "An export could not be read, so it was not checked", "", entity=name, evidence=f"from {name}",
                     next_step="Export it again and check nobody altered it.")]


def _lint(name, text):
    out = []

    def alert(severity, title, tech, entity, step):
        out.append(make(severity, title, tech, entity=entity, evidence=f"from {name}", next_step=step))

    def unchecked():
        out.append(make("medium", "An export is not in a layout Cloud-Lint knows, so it was not checked", "", entity=name,
                        evidence=f"from {name}", next_step="See the README for the exports it reads."))

    d = None
    if not name.lower().endswith(".csv"):
        d = json.loads(text)
        if d.get("ReportFormat") == "text/csv":     # the raw reply from get-credential-report holds the CSV in base64
            text, d = base64.b64decode(d.get("Content", ""), validate=True).decode("utf-8-sig"), None
    if d is None:
        reader = csv.DictReader(io.StringIO(text))
        if not {"user", "password_enabled", "mfa_active"} <= set(reader.fieldnames or []):
            unchecked()
        for row in reader:
            user = row.get("user", "")
            if row.get("password_enabled") == "true" and row.get("mfa_active") == "false":
                alert("high", f"{user} signs in with a password and no MFA", "T1078.004", user, "Turn on MFA.")
            if user == "<root_account>" and row.get("password_enabled") != "true" and row.get("mfa_active") == "false":
                alert("high", "The root account has no MFA", "T1078.004", user, "Turn on MFA.")
            if user == "<root_account>" and "true" in (row.get("access_key_1_active"), row.get("access_key_2_active")):
                alert("high", "The root account has an active access key", "T1078.004", user, "Delete the key.")
        return out
    if "PolicyVersion" in d:                         # get-policy-version wraps the policy
        d = {"Policy": d["PolicyVersion"]["Document"]}
    if not {"PublicAccessBlockConfiguration", "Policy", "Statement", "SecurityGroups"} & set(d):
        unchecked()
    cfg = d.get("PublicAccessBlockConfiguration")
    if cfg is not None:
        off = [b for b in BLOCKS if not cfg.get(b)]
        if off:
            alert("medium", "A storage bucket does not block public access", "T1530", ", ".join(off), "Turn on all four blocks.")
    if "Policy" in d or "Statement" in d:
        for s in statements(d.get("Policy", d)):
            actions, resources = listed(s.get("Action")), listed(s.get("Resource"))
            who = s.get("Principal")
            public = who == "*" or isinstance(who, dict) and "*" in listed(who.get("AWS"))
            if public and not s.get("Condition"):
                alert("high", "Anyone on the internet is allowed: " + ", ".join(actions)[:80], "T1530", ", ".join(resources)[:120], "Remove the public statement.")
            elif "*" in actions and "*" in resources:
                alert("high", "A policy allows every action on everything", "T1078.004", s.get("Sid", "statement"), "Give only the actions needed.")
    for g in d.get("SecurityGroups", []):
        for p in g.get("IpPermissions", []):
            world = [r for r in p.get("IpRanges", []) if r.get("CidrIp") == "0.0.0.0/0"] + [r for r in p.get("Ipv6Ranges", []) if r.get("CidrIpv6") == "::/0"]
            if not world:
                continue
            everything = p.get("IpProtocol") == "-1"
            low, high = p.get("FromPort", -1), p.get("ToPort", -1)
            hit = [v for k, v in RISKY_PORTS.items() if everything or low <= k <= high]
            if hit:
                alert("high", f"{', '.join(hit)} is open to the whole internet", "T1133", g.get("GroupId", "?"), "Allow only the addresses that need it.")
    return out
