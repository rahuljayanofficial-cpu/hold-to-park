#!/usr/bin/env python3
"""Hold to Park: the phone, as a script (standard library only).

While the button is held, the phone asks the car for a fresh nonce and answers it with a signed
token, every 80 ms:  GET /c -> {"id", "nonce"};  POST /t "seq,id,mac"
mac = HMAC-SHA256(key, "HTP1" | seq (8 bytes LE) | id (4 bytes LE) | nonce (16 bytes))

Usage:
  phone.py --key KEYFILE [--host 127.0.0.1] [--port 4140] hold SECONDS
  phone.py --key KEYFILE [--host 127.0.0.1] [--port 4140] m1     (the milestone-1 run, with attacks)
"""
import argparse
import collections
import hashlib
import hmac
import http.client
import json
import os
import socket
import struct
import sys
import time

PERIOD = 0.080


class Phone:
    def __init__(self, host, port, key, seq=None):
        self.host, self.port, self.key = host, port, key
        self.conn = None
        self.seq = int(time.time() * 1000) * 1000 if seq is None else seq  # strictly increasing
        self.last = None
        self.stop = False
        self.results = collections.Counter()

    def _req(self, method, path, body=None):
        try:
            if self.conn is None:
                self.conn = http.client.HTTPConnection(self.host, self.port, timeout=2)
                self.conn.connect()
                self.conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            headers = {"Content-Type": "text/plain"} if body is not None else {}
            self.conn.request(method, path, body=body, headers=headers)
            return json.loads(self.conn.getresponse().read())
        except (OSError, http.client.HTTPException, ValueError) as e:
            if self.conn:
                self.conn.close()
            self.conn = None
            return {"ok": 0, "why": "net-" + type(e).__name__}

    def nonce(self):
        j = self._req("GET", "/c")
        return (j["id"], bytes.fromhex(j["nonce"])) if "id" in j else (None, None)

    def mac(self, seq, nid, nonce):
        return hmac.new(self.key, b"HTP1" + struct.pack("<QI", seq, nid) + nonce, hashlib.sha256).hexdigest()

    def send(self, label, seq, nid, mac):
        r = self._req("POST", "/t", "%d,%d,%s" % (seq, nid, mac))
        self.results[(label, r.get("why", "?"))] += 1
        return r

    def honest(self, label="hold"):
        nid, n = self.nonce()
        if nid is None:
            self.results[(label, "no-nonce")] += 1
            return {"ok": 0, "why": "no-nonce"}
        self.seq += 1
        mac = self.mac(self.seq, nid, n)
        r = self.send(label, self.seq, nid, mac)
        if r.get("ok"):
            self.last = (self.seq, nid, mac)
        return r

    def hold(self, seconds, skip=(), hooks=None):
        """Hold the button: one token per 80 ms. 'skip' lists token numbers that are lost."""
        start, n = time.perf_counter(), int(round(seconds / PERIOD))
        self.stop = False
        for i in range(n):
            if self.stop:
                break
            delay = start + i * PERIOD - time.perf_counter()
            if delay > 0:
                time.sleep(delay)
            if hooks and i in hooks:
                hooks[i](self)
            if i not in skip:
                self.honest()
        return time.perf_counter()


def say(msg):
    print("%s  %s" % (time.strftime("%H:%M:%S"), msg), flush=True)


def m1(p):
    def forge(label):
        nid, _ = p.nonce()
        p.seq += 1
        r = p.send(label, p.seq, nid, os.urandom(32).hex())
        say("%s: forged token (fresh nonce, random MAC) -> %s" % (label, r.get("why")))

    def replay_now(ph):
        r = ph.send("replay", *ph.last)
        say("replay: the previous valid token sent again -> %s" % r.get("why"))

    def out_of_order(ph):
        nid, n = ph.nonce()
        seq = ph.seq - 5
        r = ph.send("out-of-order", seq, nid, ph.mac(seq, nid, n))
        say("out-of-order: fresh nonce, older sequence number -> %s" % r.get("why"))

    say("car parked at the start line; forged token while it stands still")
    forge("forge-stationary")
    time.sleep(0.5)
    say("HOLD 3.0 s (30 tokens; a replay at token 10, an out-of-order token at 20)")
    p.hold(3.0, hooks={10: replay_now, 20: out_of_order})
    say("RELEASE (no more tokens); waiting 1.0 s")
    time.sleep(1.0)
    forge("forge-after-release")
    r = p.send("replay-old", *p.last)
    say("replay-old: the last valid token, 1 s later -> %s" % r.get("why"))
    nid, n = p.nonce()
    time.sleep(0.4)
    p.seq += 1
    r = p.send("stale", p.seq, nid, p.mac(p.seq, nid, n))
    say("stale: a nonce answered 400 ms after it was issued -> %s" % r.get("why"))
    time.sleep(0.5)
    say("HOLD 1.0 s, then RELEASE")
    p.hold(1.0)
    time.sleep(1.0)
    say("HOLD 3.0 s with lost tokens: 2 lost after token 10, 3 lost after token 20, then RELEASE")
    p.hold(3.0, skip={11, 12, 21, 22, 23})
    time.sleep(1.0)
    say("done")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--key", required=True, help="pairing key file (hex), kept outside the repository")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=4140)
    ap.add_argument("what", choices=["hold", "m1"])
    ap.add_argument("seconds", nargs="?", type=float, default=3.0)
    a = ap.parse_args()
    key = bytes.fromhex(open(a.key).read().strip())
    p = Phone(a.host, a.port, key)
    say("phone key fingerprint %s, car at %s:%d" % (hashlib.sha256(key).hexdigest()[:8], a.host, a.port))
    if a.what == "hold":
        p.hold(a.seconds)
    else:
        m1(p)
    print("\nresponses (what was sent -> verdict):")
    for (label, why), n in sorted(p.results.items()):
        print("  %-20s %-14s %d" % (label, why, n))


if __name__ == "__main__":
    main()
