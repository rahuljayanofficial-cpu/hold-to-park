#!/usr/bin/env python3
"""Hold to Park: a test bench on the host for live demonstrations.

Each GET starts one fault or attack in the background and answers at once (204), so a page or a film can
trigger it at an exact moment:
  /reset                 the car back to the start line (when it stands still)
  /forge?n=300&s=5       a fake phone: n tokens with a fresh nonce and a forged MAC, spread over s seconds
  /flood?s=6&threads=8   fake phones flooding the gateway with forged tokens for s seconds
  /kill-gateway          SIGKILL the gateway (htp-keeper restarts it)
  /kill-supervisor       SIGKILL the supervisor (the car brakes by itself)
  /restart-supervisor    start the supervisor again
Usage: bench.py [--port 4141] [--car-host 127.0.0.1] [--car-port 4140]   (ssh settings as for target.sh)
"""
import argparse
import http.server
import os
import sys
import threading
import time
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from phone import Phone  # noqa: E402
from scenario import target  # noqa: E402

A = None


def fake(seconds, n=None, seq0=95 * 10 ** 7):
    """One fake phone: it can fetch nonces like anyone, but it cannot sign them."""
    f = Phone(A.car_host, A.car_port, os.urandom(32), seq=seq0)
    end, sent = time.time() + seconds, 0
    gap = seconds / n if n else 0
    while time.time() < end and (n is None or sent < n):
        nid, _ = f.nonce()
        if nid is not None:
            f.seq += 1
            f._req("POST", "/t", "%d,%d,%s" % (f.seq, nid, os.urandom(32).hex()))
            sent += 1
        if gap:
            time.sleep(gap)


def flood(seconds, threads):
    for i in range(threads):
        threading.Thread(target=fake, args=(seconds, None, (96 + i) * 10 ** 7), daemon=True).start()


class Bench(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        acts = {
            "/reset": lambda: target("touch /tmp/htp/reset"),
            "/forge": lambda: fake(float(q.get("s", 5)), int(q.get("n", 300))),
            "/flood": lambda: flood(float(q.get("s", 6)), int(q.get("threads", 8))),
            "/kill-gateway": lambda: target("slay -s KILL htp-gateway"),
            "/kill-supervisor": lambda: target("slay -s KILL htp-supervisor"),
            "/restart-supervisor": lambda: target("sh /tmp/htp/restart-supervisor.sh"),
        }
        fn = acts.get(u.path)
        if fn:
            threading.Thread(target=fn, daemon=True).start()
        self.send_response(204 if fn else 404)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        print("%s %s" % (time.strftime("%H:%M:%S"), self.path), flush=True)

    def log_message(self, *args):
        pass


def main():
    global A
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=4141)
    ap.add_argument("--car-host", default="127.0.0.1")
    ap.add_argument("--car-port", type=int, default=4140)
    A = ap.parse_args()
    print("bench on http://127.0.0.1:%d" % A.port, flush=True)
    http.server.ThreadingHTTPServer(("127.0.0.1", A.port), Bench).serve_forever()


if __name__ == "__main__":
    main()
