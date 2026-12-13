#!/usr/bin/env python3
"""Hold to Park: read one run's logs from the target (car.log, supervisor.log, verifier.log)
and print what they prove. All times are the target's own CLOCK_MONOTONIC, in ms.
Usage: check_run.py LOGDIR"""
import collections
import os
import re
import sys

if len(sys.argv) != 2:
    sys.exit(__doc__)
d = sys.argv[1]


def lines(name):
    out = []
    with open(os.path.join(d, name)) as f:
        for line in f:
            t, _, rest = line.strip().partition(" ")
            try:
                out.append((float(t), rest))
            except ValueError:
                pass
    return sorted(out)


def kv(rest):
    return {k: v for k, v in re.findall(r"(\w+)=([-\w.]+)", rest)}


sup, ver, car = lines("supervisor.log"), lines("verifier.log"), lines("car.log")
ok = True

granted = [t for t, r in ver if "-> granted" in r]
grants = [t for t, r in sup if r.startswith("GRANT ")]
rejects = collections.Counter(r.split()[1] for t, r in ver if r.startswith("REJECT"))
print("tokens granted by the verifier: %d; grants applied by the supervisor: %d" % (len(granted), len(grants)))
print("tokens rejected: %s" % (", ".join("%s %d" % kv_ for kv_ in sorted(rejects.items())) or "none"))

xs = [int(kv(r)["x_mm"]) for t, r in car if "x_mm=" in r]
print("car moved: %s (furthest point %d mm, %d MOVING events)" %
      ("yes" if xs and max(xs) > 0 else "NO", max(xs) if xs else 0, sum(1 for _, r in car if r.startswith("MOVING"))))

brakes = [(t, kv(r)) for t, r in sup if r.startswith("BRAKE reason=grant-expired")]
within = [b for b in brakes if float(b[1]["arrival_to_brake_ms"]) <= 300 and float(b[1]["issue_to_brake_ms"]) <= 300]
print("brakes because the grant ran out: %d; commanded within 300 ms of the last valid token: %d" % (len(brakes), len(within)))
for t, k in brakes:
    print("  at %.1f: %.1f ms after the last valid token arrived, %.1f ms after its nonce was issued" %
          (t, float(k["arrival_to_brake_ms"]), float(k["issue_to_brake_ms"])))
ok &= bool(brakes) and len(within) == len(brakes)

for t, r in sup:
    if r.startswith(("STOPPED", "RESUME", "BRAKE reason=parked", "BRAKE reason=obstacle")):
        print("  %.1f %s" % (t, r))

# a forged token must cause no motion: no grant may follow it within 300 ms, and the car keeps its state
forged = [t for t, r in ver if r.startswith("REJECT forged")]
for tf in forged:
    after = [t for t in grants if tf <= t <= tf + 300]
    before = [r for t, r in car if t <= tf and r.startswith(("MOVING", "STANDSTILL"))]
    standing = not before or before[-1].startswith("STANDSTILL")
    print("forged token at %.1f: grants in the next 300 ms: %d; car was %s" %
          (tf, len(after), "standing" if standing else "moving"))
    ok &= not after
print("RESULT:", "PASS" if ok and forged else "FAIL")
