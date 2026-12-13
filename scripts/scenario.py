#!/usr/bin/env python3
"""Hold to Park: the full fault and attack run (milestone 2), against a running target.

It plays the phone (scripts/phone.py) and the test bench (ssh to the target), one step after another.
Every token of step N carries a sequence number N*10^7 + n, so the target's own logs show which step
each grant, brake and rejection belongs to. check_run.py reads those logs afterwards.

Usage: scenario.py --key KEYFILE [--host 127.0.0.1] [--port 4140] [--out DIR]
ssh settings as for target.sh: HTP_SSH_HOST, HTP_SSH_PORT, HTP_SSH_KEY, HTP_KNOWN_HOSTS
"""
import argparse
import collections
import os
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from phone import Phone, say  # noqa: E402

SSH = ["ssh", "-o", "StrictHostKeyChecking=no", "-o", "BatchMode=yes", "-o", "ConnectTimeout=20",
       "-p", os.environ.get("HTP_SSH_PORT", "22")]
if os.environ.get("HTP_SSH_KEY"):
    SSH += ["-i", os.environ["HTP_SSH_KEY"]]
if os.environ.get("HTP_KNOWN_HOSTS"):
    SSH += ["-o", "UserKnownHostsFile=" + os.environ["HTP_KNOWN_HOSTS"]]
SSH += ["root@" + os.environ.get("HTP_SSH_HOST", "127.0.0.1")]


def target(cmd):
    r = subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=90)
    return r.stdout.strip()


def background(fn, *args):
    t = threading.Thread(target=fn, args=args)
    t.start()
    return t


class Run:
    def __init__(self, phone, out):
        self.p, self.out = phone, out
        # the car's state is read on a connection of its own, never on the phone's (the hold runs in a thread)
        self.viewer = Phone(phone.host, phone.port, phone.key)

    def step(self, n, title):
        say("STEP %d: %s" % (n, title))
        self.p.seq = max(self.p.seq, n * 10 ** 7)

    def state(self):
        return self.viewer._req("GET", "/state")

    def wait_still(self, timeout=3.0):
        end = time.time() + timeout
        while time.time() < end:
            s = self.state()
            if s.get("v") == 0:
                return s
            time.sleep(0.1)
        return self.state()

    def room(self, need_mm):
        """Put the car back on the start line if the next step needs more room than is left."""
        s = self.wait_still()
        if s.get("x", 0) + need_mm > 4700:
            target("touch /tmp/htp/reset")
            end = time.time() + 5
            while time.time() < end and self.state().get("x", 1) != 0:
                time.sleep(0.1)
            say("  car reset to the start line")

    def forge(self, label):
        nid, _ = self.p.nonce()
        self.p.seq += 1
        r = self.p.send(label, self.p.seq, nid, os.urandom(32).hex())
        say("  %s -> %s" % (label, r.get("why")))

    def flood(self, seconds, threads=8):
        """Other clients hammering the gateway: fresh nonce, forged MAC, as fast as they can."""
        counts, stop, lock = collections.Counter(), time.time() + seconds, threading.Lock()

        def worker():
            f = Phone(self.p.host, self.p.port, os.urandom(32), seq=90 * 10 ** 7)
            while time.time() < stop:
                nid, _ = f.nonce()
                if nid is None:
                    with lock:
                        counts["no-nonce"] += 1
                    continue
                f.seq += 1
                r = f._req("POST", "/t", "%d,%d,%s" % (f.seq, nid, os.urandom(32).hex()))
                with lock:
                    counts[r.get("why", "?")] += 1

        ts = [background(worker) for _ in range(threads)]
        return ts, counts

    def go(self):
        p = self.p
        self.step(1, "hold 2.0 s, then let go")
        p.hold(2.0)
        time.sleep(1.2)

        self.step(2, "hold with two lost tokens in a row (must not stop), then let go")
        p.hold(2.4, skip={10, 11})
        time.sleep(1.2)

        self.room(1500)
        self.step(3, "hold with three lost tokens in a row (must brake and stop), then let go")
        p.hold(2.4, skip={10, 11, 12})
        time.sleep(1.2)

        self.room(1000)
        self.step(4, "hold 1.5 s, let go, then a forged token inside the last grant window")
        p.hold(1.5)
        time.sleep(0.1)
        self.forge("forged-in-window")
        time.sleep(1.2)

        self.room(2000)
        s = self.state()
        box = s.get("x", 0) + 900
        self.step(5, "a box 0.9 m ahead while the button is held; then the box is taken away")
        target("echo %d > /tmp/htp/box" % box)
        time.sleep(0.4)
        p.hold(3.0)
        target("rm -f /tmp/htp/box")
        time.sleep(0.4)
        p.hold(1.2)
        time.sleep(1.2)

        self.room(1500)
        self.step(6, "the gateway holds every token back 150 ms (still valid), then let go")
        target("echo delay 150 > /tmp/htp-gw/fault")
        time.sleep(0.6)
        p.hold(1.6)
        time.sleep(1.2)

        self.step(7, "the gateway holds every token back 400 ms (all stale): the car must not move")
        target("echo delay 400 > /tmp/htp-gw/fault")
        time.sleep(0.6)
        p.hold(2.0)
        target("echo none > /tmp/htp-gw/fault")
        time.sleep(1.0)

        self.room(2000)
        self.step(8, "eight clients flood the gateway with forged tokens while the button is held")
        ts, counts = self.flood(4.0)
        sampler = background(lambda: self.save("pidin_flood.txt", target(
            "for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do pidin | grep -E 'htp-(verifier|supervisor)'; done")))
        time.sleep(0.3)
        p.hold(3.0)
        for t in ts:
            t.join()
        sampler.join()
        say("  flood answers: %s" % dict(counts))
        self.save("flood_counts.txt", repr(dict(counts)))
        time.sleep(1.2)

        self.room(2000)
        self.step(9, "the gateway is killed while the button is held; the keeper restarts it")
        t = background(p.hold, 4.0)
        time.sleep(1.0)
        target("slay -s KILL htp-gateway")
        t.join()
        time.sleep(1.2)

        self.room(2000)
        self.step(10, "the supervisor is frozen (SIGSTOP) while the car creeps, then resumed")
        t = background(p.hold, 3.0)
        time.sleep(1.0)
        target("slay -s STOP htp-supervisor")
        time.sleep(0.5)
        target("slay -s CONT htp-supervisor")
        t.join()
        time.sleep(1.2)

        self.room(2000)
        self.step(11, "the supervisor is killed while the car creeps, then started again")
        t = background(p.hold, 3.0)
        time.sleep(1.0)
        target("slay -s KILL htp-supervisor")
        time.sleep(0.5)
        target("sh /tmp/htp/restart-supervisor.sh")
        t.join()
        time.sleep(0.8)
        p.hold(1.2)
        time.sleep(1.2)

        self.step(12, "a hijacked gateway (its own user ID) tries to move the car around the rules")
        out = target("cd /tmp/htp-gw && ./htp-attack $(cat supervisor.pid)")
        print(out, flush=True)
        self.save("attack.txt", out)

        self.room(6000)
        self.step(13, "hold until the car is parked at the spot")
        t = background(p.hold, 15.0)
        end = time.time() + 15
        while time.time() < end and self.state().get("state") != "PARKED":
            time.sleep(0.2)
        p.stop = True
        t.join()
        time.sleep(1.0)
        say("  final state: %s" % self.state())
        self.save("processes_end.txt", target("pidin | grep -E 'htp-'"))
        say("done")

    def save(self, name, text):
        if self.out:
            with open(os.path.join(self.out, name), "w") as f:
                f.write(text + "\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--key", required=True)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=4140)
    ap.add_argument("--out", default="")
    a = ap.parse_args()
    key = bytes.fromhex(open(a.key).read().strip())
    if a.out:
        os.makedirs(a.out, exist_ok=True)
    Run(Phone(a.host, a.port, key, seq=0), a.out).go()


if __name__ == "__main__":
    main()
