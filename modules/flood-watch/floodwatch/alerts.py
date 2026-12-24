import json
from datetime import datetime, timezone


def make(severity, title, technique, entity="", evidence="", user="", ip="", next_step="", host=""):
    return {"schema": "defence-alert/1", "tool": "flood-watch", "layer": "web",
            "time": datetime.now(timezone.utc).replace(microsecond=0).isoformat(), "severity": severity, "title": title,
            "technique": technique, "host": host, "user": user, "ip": ip, "entity": entity,
            "evidence": evidence, "next_step": next_step}


def line(a):
    return json.dumps(a) + "\n"
