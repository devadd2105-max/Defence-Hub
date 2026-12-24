import gzip
import http.client
import json
import socket
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from dataguard.guard import Guard, records
from dataguard.learn import learn
from dataguard.proxy import serve
from dataguard.report import report


def people(a, b):
    return {f"p{i}@example.com" for i in range(a, b)}


class T(unittest.TestCase):
    def setUp(self):
        self.now = 1000.0
        self.g = Guard(clock=lambda: self.now)

    def test_own_record_passes_and_bulk_is_held(self):
        self.assertTrue(self.g.decide("a", people(0, 1)))
        self.assertFalse(self.g.decide("b", people(0, 500)))
        self.assertFalse(self.g.decide("b", set()))             # now blocked altogether
        self.assertEqual(self.g.let_out(), 1)

    def test_one_by_one_is_cut_off_at_the_limit(self):
        sent = sum(self.g.decide("a", people(i, i + 1)) for i in range(500))
        self.assertEqual(sent, 20)

    def test_many_addresses_pause_records_but_not_pages(self):
        sent = sum(self.g.decide(f"c{i // 15}", people(i, i + 1)) for i in range(500))
        self.assertEqual(sent, 100)
        self.assertTrue(self.g.decide("honest", set()))

    def test_limits_expire(self):
        self.g.decide("a", people(0, 500))
        self.now += 4000
        self.assertTrue(self.g.decide("a", people(0, 1)))

    def test_resent_record_stays_counted(self):
        self.g.decide("a", people(0, 15))
        self.now += 3000
        self.assertTrue(self.g.decide("a", people(0, 15)))      # the same records leave again
        self.now += 1000                                        # over an hour after the first send, not the second
        self.assertEqual(self.g.let_out(), 15)
        self.assertFalse(self.g.decide("a", people(15, 30)))

    def test_unreadable_is_held(self):
        self.assertIsNone(records(b"xx", "br"))
        self.assertFalse(self.g.decide("a", None))
        self.assertEqual(records(gzip.compress(b"a@b.sg"), "gzip"), {"a@b.sg"})

    def test_two_details_of_one_person_count_once(self):
        both = people(0, 15) | {f"S{i:07d}A" for i in range(15)}
        self.assertTrue(self.g.decide("a", both))
        self.assertEqual(self.g.let_out(), 15)

    def test_learn_and_report(self):
        rows = [json.dumps({"time": i * 100, "client": "a", "records": 1, "sent": True}) for i in range(100)]
        self.assertEqual(learn(rows + ["junk"])["window"], 3600)
        self.assertIn("does not name anyone", report(rows + ["{}", "junk"]))

    def test_long_text_does_not_stall(self):
        start = time.time()
        records(b"a" * 400_000 + b" " + b"a." * 200_000)
        self.assertLess(time.time() - start, 2)

    def test_oversized_or_padded_gzip_is_unreadable(self):
        self.assertIsNone(records(gzip.compress(b"x" * 25_000_000), "gzip"))
        self.assertIsNone(records(gzip.compress(b"hi") + gzip.compress(b"a@b.sg"), "gzip"))

    def test_learning_ignores_blocked_visitors(self):
        rows = [json.dumps({"time": 1, "client": "a", "records": 3, "sent": True}),
                json.dumps({"time": 1, "client": "x", "records": 5000, "sent": False})]
        self.assertEqual(learn(rows)["per_client"], 6)

    def test_repeats_do_not_grow_memory_or_alerts(self):
        for _ in range(100):
            self.g.decide("a", None)
        self.assertEqual(len(self.g.drain()), 1)
        self.assertEqual(self.g.drain(), [])


class ProxyT(unittest.TestCase):
    def test_headers_identity_head_and_short_replies(self):
        seen = {}

        class Site(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                seen["xff"], seen["cookie"] = self.headers.get_all("X-Forwarded-For"), self.headers.get_all("Cookie")
                self.send_response(200)
                if self.path == "/leak":
                    for i in range(50):
                        self.send_header("X-User", f"u{i}@example.com")
                self.send_header("Content-Length", "1000" if self.path == "/short" else "2")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(b"ok")
            do_HEAD = do_GET

        site = ThreadingHTTPServer(("127.0.0.1", 0), Site)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        d = tempfile.mkdtemp()
        threading.Thread(target=site.serve_forever, daemon=True).start()
        threading.Thread(target=serve, daemon=True, args=(
            Guard(), f"127.0.0.1:{port}", f"http://127.0.0.1:{site.server_port}", d + "/a", d + "/l")).start()
        time.sleep(0.3)

        def get(path, method="GET", extra=()):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.putrequest(method, path)
            for k, v in extra:
                c.putheader(k, v)
            c.endheaders()
            r = c.getresponse()
            r.read()
            return r.status, r.getheader("Content-Length")

        get("/", extra=[("X-Forwarded-For", "1.1.1.1"), ("x-forwarded-for", "2.2.2.2"), ("Cookie", "a=1"), ("Cookie", "b=2")])
        self.assertEqual((seen["xff"], seen["cookie"]), (["2.2.2.2"], ["a=1", "b=2"]))
        self.assertEqual(get("/", "HEAD"), (200, "2"))
        self.assertEqual(get("/short")[0], 502)
        self.assertEqual(get("/leak")[0], 403)
        site.shutdown()


if __name__ == "__main__":
    unittest.main()
