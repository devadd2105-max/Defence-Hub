"""Check an Android phone's safety settings through adb. Reads only; changes nothing on the phone."""
import re
import subprocess
from datetime import date

from .alerts import make

COMMANDS = {
    "patch": "getprop ro.build.version.security_patch",
    "adb_wifi": "settings get global adb_wifi_enabled",
    "accessibility": "settings get secure enabled_accessibility_services",
    "listeners": "settings get secure enabled_notification_listeners",
    "packages": "pm list packages -3 -i",
    "system": "pm list packages -s",
    "admins": "dumpsys device_policy",
    "lock_disabled": "locksettings get-disabled",
    "encryption": "getprop ro.crypto.state",
    "lock_type": "dumpsys lock_settings",
}
STORES = {"com.android.vending", "com.sec.android.app.samsungapps", "com.huawei.appmarket", "com.xiaomi.mipicks",
          "com.amazon.venezia", "com.heytap.market", "com.oppo.market", "com.vivo.appstore"}
# What each answer must look like. Anything else is "not checked", never "fine".
EXPECTED = {
    "patch": r"\d{4}-\d\d-\d\d", "adb_wifi": r"0|1|null", "lock_disabled": r"true|false",
    "encryption": r"encrypted|unencrypted|unsupported",
    "lock_type": r"NONE|PATTERN|PIN|PASSWORD",
    "accessibility": r"null||[^\s]+/[^\s]+", "listeners": r"null||[^\s]+/[^\s]+",
    "packages": r"(?s)(package:.*)?", "system": r"(?s)package:.*", "admins": r"(?s).*Device Polic.*",
}


def lock_type(dump):
    """User 0's "CredentialType:" line from dumpsys lock_settings, or "" if this Android does not print it.
    The rest of the dump is not kept."""
    user = re.search(r"(?ms)^\s*User 0\s*$(.*?)(?=^\s*User \d+\s*$|\Z)", dump or "")
    found = re.search(r"(?m)^\s*CredentialType:\s*(\w+)\s*$", user.group(1)) if user else None
    return found.group(1).upper() if found else ""


def adb_shell(adb, cmd):
    p = subprocess.run([adb, "shell", cmd], capture_output=True, text=True, errors="replace", timeout=60)
    return p.stdout.strip() if p.returncode == 0 else None


def collect(adb="adb"):
    facts = {key: adb_shell(adb, cmd) for key, cmd in COMMANDS.items()}
    if all(v is None for v in facts.values()):
        raise RuntimeError("adb could not read the phone. Is USB debugging allowed on it?")
    facts["lock_type"] = lock_type(facts["lock_type"]) or None
    facts["model"] = adb_shell(adb, "getprop ro.product.model")     # only used to name the phone in alerts
    return facts


def services(text):
    return [s.split("/")[0] for s in (text or "").split(":") if "/" in s]


def check(facts, today=None):
    today, out = today or date.today(), []
    name_of_phone = (facts.get("model") or "").strip()[:64] or "android-phone"
    bad = [k for k in COMMANDS if facts.get(k) is None or not re.fullmatch(EXPECTED[k], facts[k].strip())]
    facts = {k: v for k, v in facts.items() if k not in bad}
    # Only apps the phone itself lists as part of the system are trusted. A name proves nothing.
    system = set(re.findall(r"^package:(\S+)", facts.get("system") or "", re.M))

    def alert(sev, title, step, entity="phone", tech=""):
        out.append(make(sev, title, tech, entity=entity, next_step=step, host=name_of_phone))

    try:
        days = (today - date.fromisoformat((facts.get("patch") or "").strip())).days
        if days > 180:
            alert("high", f"Security updates are {days // 30} months old", "Update now. If no update is offered, plan to replace the phone.")
        elif days > 90:
            alert("medium", f"Security updates are {days // 30} months old", "Check for a system update.")
    except ValueError:
        pass
    outside = {}
    for m in re.finditer(r"^package:(\S+)\s+installer=(\S+)", facts.get("packages") or "", re.M):
        if m.group(2) not in STORES:
            outside[m.group(1)] = m.group(2)
    powers = {}
    for key, what in (("accessibility", "control the screen"), ("listeners", "read your notifications, including one-time codes")):
        for app in services(facts.get(key)):
            if app not in system:
                powers.setdefault(app, []).append(what)
    for app, what in powers.items():
        sev = "high" if app in outside else "medium"
        alert(sev, "An app can " + " and ".join(what), "Remove that permission unless you chose it and know why.", app, "T1056")
    for app in outside:
        alert("medium", "App was not installed from an app store", "Uninstall it unless you know exactly where it came from.", app)
    for app in dict.fromkeys(re.findall(r"ComponentInfo\{([\w.]+)/|^\s+([a-z][\w]*(?:\.\w+)+)/[\w.$]+:\s*$", facts.get("admins") or "", re.M)):
        name = app[0] or app[1]
        if name not in system:
            alert("medium", "An app is a device administrator", "Remove it unless it is your work or school's.", name)
    if (facts.get("lock_disabled") or "").strip() == "true":
        alert("high", "No screen lock", "Set a PIN or password.")
    elif (facts.get("lock_type") or "").strip() == "NONE":
        alert("high", "The screen lock is only a swipe, so anyone can open the phone", "Set a PIN or password.")
    if (facts.get("adb_wifi") or "").strip() == "1":
        alert("medium", "Wireless debugging is on", "Turn it off in Developer options.")
    if (facts.get("encryption") or "").strip() == "unencrypted":
        alert("high", "Storage is not encrypted", "Turn encryption on in security settings.")
    if (facts.get("encryption") or "").strip() == "unsupported":
        alert("high", "This phone reports that it cannot encrypt its storage", "Keep nothing private on it, or replace it.")
    if bad:
        alert("low", "Not checked: " + ", ".join(bad), "Look at these settings on the phone yourself.")
    return out
