"""A small reverse proxy that puts the guard between visitors (or Front-Gate) and the site."""
import http.client
import json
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
    target, lock, written = urlsplit(backend), threading.Lock(), [0]

    class Handler(BaseHTTPRequestHandler):
        timeout = 20

        def log_message(self, *a):
            pass

        def client(self):
            peer, fwd = self.client_address[0], self.headers.get("X-Forwarded-For", "")
            return fwd.split(",")[-1].strip() if peer.startswith("127.") and fwd else peer

        def reply(self, status, headers, body):
            self.send_response(status)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def forward(self):
            conn = http.client.HTTPConnection(target.hostname, target.port or 80, timeout=20)
            try:
                size = self.headers.get("Content-Length", "0")
                if not size.isdigit() or int(size) > MAX_REPLY or "Transfer-Encoding" in self.headers:
                    return self.reply(400, [], b"bad request")
                body = self.rfile.read(int(size))
                # Range and compression are stripped so the whole reply can be read before it is sent.
                head = {k: v for k, v in self.headers.items() if k.lower() not in HOP | {"accept-encoding", "range"}}
                if self.client_address[0].startswith("127.") is False:
                    head["X-Forwarded-For"] = self.client_address[0]
                conn.request(self.command, self.path, body, head)
                r = conn.getresponse()
                data = r.read(MAX_REPLY + 1)
            except (OSError, http.client.HTTPException):
                return self.reply(502, [], b"site unavailable")
            finally:
                conn.close()
            who = self.client()
            found = None if len(data) > MAX_REPLY else records(data, r.getheader("Content-Encoding", "").lower())
            ok = guard.decide(who, found)
            with lock:
                with open(ledger_path, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps({"time": time.time(), "client": who, "records": people(found or ()),
                                         "path": self.path[:200], "agent": self.headers.get("User-Agent", "")[:100],
                                         "sent": ok, "status": r.status}) + "\n")
                new, written[0] = guard.events[written[0]:], len(guard.events)
                if new:
                    with open(alerts_path, "a", encoding="utf-8") as fh:
                        fh.write("".join(map(alert, new)))
            if not ok:
                return self.reply(403, [], b"This reply was held back.")
            keep = [(k, v) for k, v in r.getheaders() if k.lower() not in HOP | {"content-length", "server", "date"}]
            self.reply(r.status, keep, data)

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = forward

    host, _, port = listen.rpartition(":")
    httpd = ThreadingHTTPServer((host or "127.0.0.1", int(port)), Handler)
    httpd.daemon_threads = True
    httpd.serve_forever()
