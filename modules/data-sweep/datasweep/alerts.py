import json


def make(severity, title, technique, entity="", evidence="", user="", ip="", next_step="", host=""):
    return {"schema": "defence-alert/1", "tool": "data-sweep", "layer": "code",
            "time": "", "severity": severity, "title": title,
            "technique": technique, "host": host, "user": user, "ip": ip, "entity": entity,
            "evidence": evidence, "next_step": next_step}


def line(a):
    return json.dumps(a) + "\n"
