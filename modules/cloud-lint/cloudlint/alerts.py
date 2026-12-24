import json
import socket


def make(severity, title, technique, entity="", evidence="", user="", ip="", next_step=""):
    return {"schema": "defence-alert/1", "tool": "cloud-lint", "layer": "cloud",
            "time": "", "severity": severity, "title": title,
            "technique": technique, "host": socket.gethostname(), "user": user, "ip": ip, "entity": entity,
            "evidence": evidence, "next_step": next_step}


def line(a):
    return json.dumps(a) + "\n"
