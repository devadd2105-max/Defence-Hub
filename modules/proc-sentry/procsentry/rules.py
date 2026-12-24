"""Rules over one process. A process is a dict: pid, name, exe, cmd (list), parent (name), user."""
import os
import re

TEMP = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/")
SERVERS = {"nginx", "apache2", "httpd", "php-fpm", "mysqld", "postgres", "redis-server", "tomcat"}
SHELLS = {"sh", "bash", "dash", "zsh", "ash"}
INTERPRETERS = SHELLS | {"python", "python3", "perl", "ruby", "node", "php"}
SECRET = re.compile(r"((?:pass(?:word|wd)?|token|secret|api[_-]?key)[=: ]+)\S+|(://[^/:@\s]+:)[^@\s]+@", re.I)
# the rest of one command, up to a pipe: ";" or "&" end it, except inside quotes or in "?a=1&b=2" and "2>&1"
SAME_COMMAND = r"""(?:'[^']*'|"[^"]*"|'(?![^']*')|"(?![^"]*")|&(?![&\s])|[^;&'"])*"""
COMMANDS = [
    (re.compile(r"/dev/(tcp|udp)/|\bn(c|cat)\b[^|;]*\s-e\s|\bsocat\b.*exec:", re.I), "high", "A shell is being wired to the network", "T1059.004"),
    (re.compile(r"\b(curl|wget)\b" + SAME_COMMAND + r"\|\s*(sudo\s+)?(ba|da|z)?sh\b"), "high", "A download is piped straight into a shell", "T1105"),
    (re.compile(r"base64\s+(-d|--decode)" + SAME_COMMAND + r"\|\s*(ba|da|z)?sh\b"), "high", "Hidden (base64) commands are run by a shell", "T1059.004"),
    (re.compile(r"\bhistory\s+-c\b|\bshred\b.*\.bash_history|ln\s+-sf?\s+/dev/null\s+\S*bash_history"), "medium", "Command history is being erased", "T1070.003"),
    (re.compile(r"\brm\s+-\w*[rf]\w*\s+/var/log|\btruncate\b.*\s/var/log/"), "high", "System logs are being erased", "T1685.006"),
]


def redact(s):
    return SECRET.sub(lambda m: (m.group(1) or m.group(2)) + "***" + ("@" if m.group(2) else ""), s)


def check(p):
    """[(severity, title, technique)] for one process."""
    out = []
    exe, cmd, name = p.get("exe") or "", p.get("cmd") or [], p.get("name") or ""
    joined = " ".join(cmd)
    if exe.startswith("/memfd:") or exe.endswith(" (deleted)") and exe.startswith(TEMP + ("/memfd:", "/home/")):
        out.append(("high", "A program is running from memory or from a deleted file", "T1620"))
    elif exe.startswith(TEMP):
        out.append(("medium", "A program is running from a temporary folder", "T1204.002"))
    if os.path.basename(cmd[0] if cmd else "") in INTERPRETERS:
        script = next((c for c in cmd[1:] if not c.startswith("-")), "")
        if script.startswith(TEMP) and "-c" not in cmd[:2]:
            out.append(("medium", "A script in a temporary folder is being run", "T1204.002"))
    parent = p.get("parent") or ""
    if (parent in SERVERS or re.sub(r"\d+(\.\d+)*$", "", parent) in SERVERS) and name in SHELLS:     # php-fpm8.2, tomcat9
        out.append(("high", f"The server program {p['parent']} started a shell", "T1505.003"))
    for pattern, severity, title, tech in COMMANDS:
        if pattern.search(joined):
            out.append((severity, title, tech))
    return out
