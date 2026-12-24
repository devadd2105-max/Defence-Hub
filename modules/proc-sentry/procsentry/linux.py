"""Reading Linux: process details from /proc, new programs from the kernel's process-event feed."""
import os
import pwd
import socket
import struct


def read(path):
    try:
        with open(path, "rb") as fh:
            return fh.read(8192)
    except OSError:
        return b""


def name_of(pid):
    return read(f"/proc/{pid}/comm").decode(errors="replace").strip()


def process(pid):
    """Details of one process, or None if it has already gone."""
    status = read(f"/proc/{pid}/status").decode(errors="replace")
    fields = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
    cmd = [c.decode(errors="replace") for c in read(f"/proc/{pid}/cmdline").split(b"\0") if c]
    if not fields or not cmd:
        return None
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        exe = ""
    uid = int(fields.get("Uid", "0").split()[0])
    try:
        user = pwd.getpwuid(uid).pw_name
    except KeyError:
        user = str(uid)
    ppid = int(fields.get("PPid", "0"))
    return {"pid": pid, "name": fields.get("Name", "").strip(), "exe": exe, "cmd": cmd, "ppid": ppid, "parent": name_of(ppid), "user": user}


def pids():
    return [int(d) for d in os.listdir("/proc") if d.isdigit()]


class ExecEvents:
    """The netlink process connector: the kernel says each time a program starts. Needs root."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, 11)
        self.sock.bind((0, 1))
        body = struct.pack("=IIIIHHI", 1, 1, 0, 0, 4, 0, 1)
        self.sock.send(struct.pack("=IHHII", 16 + len(body), 3, 0, 0, self.sock.getsockname()[0]) + body)

    def next(self, timeout):
        self.sock.settimeout(timeout)
        try:
            data = self.sock.recv(4096)
        except (socket.timeout, OSError):
            return None
        if len(data) >= 56 and struct.unpack_from("=I", data, 36)[0] == 2:      # PROC_EVENT_EXEC
            return struct.unpack_from("=I", data, 52)[0]
        return None


def address(text):
    host, port = text.split(":")
    raw = bytes.fromhex(host)
    raw = b"".join(raw[i:i + 4][::-1] for i in range(0, len(raw), 4))
    return socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw), int(port, 16)


def sockets():
    """[(state, local, remote, inode)] for TCP."""
    out = []
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        for row in read_all(path).splitlines()[1:]:
            f = row.split()
            out.append((f[3], address(f[1]), address(f[2]), f[9]))
    return out


def read_all(path):
    try:
        with open(path) as fh:
            return fh.read()
    except OSError:
        return ""


def inodes(pid):
    found = set()
    try:
        for fd in os.listdir(f"/proc/{pid}/fd"):
            link = os.readlink(f"/proc/{pid}/fd/{fd}")
            if link.startswith("socket:["):
                found.add(link[8:-1])
    except OSError:
        pass
    return found
