import json
import socket
from datetime import datetime, timezone


def make(severity, title, technique, entity="", evidence="", user="", ip="", next_step=""):
    return {"schema": "defence-alert/1", "tool": "backup-check", "layer": "recovery",
            "time": datetime.now(timezone.utc).replace(microsecond=0).isoformat(), "severity": severity, "title": title,
            "technique": technique, "host": socket.gethostname(), "user": user, "ip": ip, "entity": entity,
            "evidence": evidence, "next_step": next_step}


def line(a):
    return json.dumps(a) + "\n"
