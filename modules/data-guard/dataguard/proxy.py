"""A small reverse proxy that puts the guard between visitors (or Front-Gate) and the site."""
import http.client
import json
import re
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .guard import people, records

HOP = {"connection", "keep-alive", "transfer-encoding", "te", "upgrade", "proxy-authorization", "trailer"}
MAX_REPLY = 10_000_000


def alert(e):
    return json.dumps({"schema": "defence-alert/1", "tool": "data-guard", "layer": "response",
                       "time": datetime.fromtimestamp(e["time"], timezone.utc).isoformat(timespec="seconds"),
                       "severity": e["severity"], "title": f"Records held back: {e['action']}", "technique": "T1213",
                       "host": "", "user": "", "ip": e["client"], "entity": e["client"], "evidence": e["reason"],
                       "next_step": "Find how the request reached records it should not, and fix that."}) + "\n"


def serve(guard, listen, backend, alerts_path, ledger_path):
    target, lock = urlsplit(backend), threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        timeout = 20

        def log_message(self, *a):
            pass

        def client(self):
            # Only a proxy on this machine is believed, and only the last address it added.
            peer = self.client_address[0]
            fwd = ",".join(self.headers.get_all("X-Forwarded-For") or []).split(",")[-1].strip()
            return fwd if peer.startswith("127.") and fwd else peer

        def reply(self, status, headers, body):
            self.send_response(status)
            for k, v in headers:
                self.send_header(k, v)
            if self.command != "HEAD":
                self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def forward(self):
            conn = http.client.HTTPConnection(target.hostname, target.port or 80, timeout=20)
            try:
                size = self.headers.get("Content-Length", "0")
                if not re.fullmatch(r"[0-9]{1,8}", size) or int(size) > MAX_REPLY or "Transfer-Encoding" in self.headers:
                    return self.reply(400, [], b"bad request")
                body = self.rfile.read(int(size))
                # Range and compression are stripped so the whole reply can be read before it is sent.
                drop = HOP | {"accept-encoding", "range", "host", "content-length", "x-forwarded-for"}
                conn.putrequest(self.command, self.path, skip_host=True, skip_accept_encoding=True)
                for k, v in self.headers.items():          # repeated headers are all passed on
                    if k.lower() not in drop:
                        conn.putheader(k, v)
                conn.putheader("Host", self.headers.get("Host") or target.netloc)
                conn.putheader("X-Forwarded-For", self.client())
                if body or "Content-Length" in self.headers:
                    conn.putheader("Content-Length", str(len(body)))
                conn.endheaders(body)
                r = conn.getresponse()
                data = r.read(MAX_REPLY + 1)
                if len(data) <= MAX_REPLY and r.length:    # the site promised more than it sent
                    return self.reply(502, [], b"site reply was cut short")
            except (OSError, ValueError, http.client.HTTPException):
                return self.reply(502, [], b"site unavailable")
            finally:
                conn.close()
            who = self.client()
            found = None if len(data) > MAX_REPLY else records(data, r.getheader("Content-Encoding", "").lower())
            if found is not None:                          # redirects and cookies can carry records too
                found |= records("\n".join(v for _, v in r.getheaders()).encode("latin-1", "replace"))
            ok = guard.decide(who, found)
            with lock:
                with open(ledger_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"time": time.time(), "client": who, "records": people(found or ()),
                                         "path": self.path[:200], "agent": self.headers.get("User-Agent", "")[:100],
                                         "sent": ok, "status": r.status}) + "\n")
                new = guard.drain()
                if new:
                    with open(alerts_path, "a", encoding="utf-8") as fh:
                        fh.write("".join(map(alert, new)))
            if not ok:
                return self.reply(403, [], b"This reply was held back.")
            skip = HOP | {"server", "date"} | (set() if self.command == "HEAD" else {"content-length"})
            self.reply(r.status, [(k, v) for k, v in r.getheaders() if k.lower() not in skip], data)

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = forward

    host, _, port = listen.rpartition(":")
    httpd = ThreadingHTTPServer((host or "127.0.0.1", int(port)), Handler)
    httpd.daemon_threads = True
    httpd.serve_forever()
