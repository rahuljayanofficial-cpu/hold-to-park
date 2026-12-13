#!/usr/bin/env python3
"""Hold to Park: read one run's logs from the target and print what they prove.
Logs: car.log, supervisor.log, verifier.log, keeper.log (times: the target's CLOCK_MONOTONIC, in ms),
plus attack.txt from scenario.py if present. Tokens of scenario step N carry sequence numbers N*10^7 + n.
Usage: check_run.py LOGDIR"""
import collections
import os
import re
import sys

if len(sys.argv) != 2:
    sys.exit(__doc__)
D = sys.argv[1]
STEP = 10 ** 7
failures = []


def lines(name):
    out = []
    path = os.path.join(D, name)
    if not os.path.exists(path):
        return out
    with open(path) as f:
        for line in f:
            t, _, rest = line.strip().partition(" ")
            try:
                out.append((float(t), rest))
            except ValueError:
                pass
    return sorted(out, key=lambda x: x[0])


def kv(rest):
    return dict(re.findall(r"(\w+)=([-\w.]+)", rest))


def expect(ok, what):
    print("  [%s] %s" % ("ok" if ok else "FAIL", what))
    if not ok:
        failures.append(what)


sup, ver, car, keeper = lines("supervisor.log"), lines("verifier.log"), lines("car.log"), lines("keeper.log")
step_of = lambda seq: int(seq) // STEP

grants = [(t, kv(r)) for t, r in sup if r.startswith("GRANT ")]
brakes = [(t, kv(r)) for t, r in sup if r.startswith("BRAKE reason=grant-expired")]
stops = [(t, kv(r)) for t, r in sup if r.startswith("STOPPED")]
granted_by_step = collections.Counter(step_of(k["seq"]) for t, k in grants)
brakes_by_step = collections.defaultdict(list)
for t, k in brakes:
    brakes_by_step[step_of(k["last_seq"])].append((t, k))

print("Releases: every brake the supervisor commanded because the grant ran out while the car was moving")
moving = [(t, k) for t, k in brakes if k.get("moving", "1") == "1"]
within = [k for t, k in moving if float(k["issue_to_brake_ms"]) <= 300 and float(k["arrival_to_brake_ms"]) <= 300]
margins = [float(k["margin_ms"]) for t, k in moving]
expect(moving and len(within) == len(moving),
       "%d of %d brakes commanded within 300 ms of the last valid token (smallest margin %.1f ms)"
       % (len(within), len(moving), min(margins) if margins else 0))
for t, k in brakes:
    if k.get("moving") == "0":
        print("  (a supervisor that had been frozen re-commanded the brake %.0f ms after the last token; the car had "
              "already stopped by itself, see steps 10 and 11)" % float(k["arrival_to_brake_ms"]))
if stops:
    b2s = [float(k["brake_to_stop_ms"]) for t, k in stops]
    dist = [int(k["stop_dist_mm"]) for t, k in stops]
    print("  standstill after the brake command: %.0f to %.0f ms; distance while stopping: %d to %d mm (%d stops)"
          % (min(b2s), max(b2s), min(dist), max(dist), len(stops)))

print("Lost tokens")
expect(len(brakes_by_step[2]) == 1, "two lost in a row: %d brake(s) in step 2 (only the final let-go)" % len(brakes_by_step[2]))
expect(len(brakes_by_step[3]) == 2, "three lost in a row: %d brakes in step 3 (the gap, then the let-go)" % len(brakes_by_step[3]))

print("Forged token inside the last grant window (step 4)")
forged4 = [t for t, r in ver if r.startswith("REJECT forged") and step_of(kv(r)["seq"]) == 4]
b4 = brakes_by_step[4]
if forged4 and b4:
    last_grant = max((g for g in grants if step_of(g[1]["seq"]) == 4), key=lambda g: g[0])
    bt, bk = b4[-1]
    expect(forged4[0] < bt and bk["last_seq"] == last_grant[1]["seq"],
           "forged token at %.1f rejected; the brake at %.1f still answers the last valid token (seq %s), "
           "%.1f ms after its nonce was issued" % (forged4[0], bt, bk["last_seq"], float(bk["issue_to_brake_ms"])))
else:
    expect(False, "forged token in step 4 and its brake found")

print("A box in the path (step 5)")
obst = [k for t, k in [(t, kv(r)) for t, r in sup if r.startswith("BRAKE reason=obstacle")] if step_of(k["last_seq"]) == 5]
contact = [r for t, r in car if r.startswith("BOX contact")]
expect(obst and not contact, "braked for the box %d time(s), %d contacts with it" % (len(obst), len(contact)))

print("A sluggish gateway (steps 6 and 7)")
g6 = [float(k["nonce_age_ms"]) for t, k in grants if step_of(k["seq"]) == 6]
b6 = brakes_by_step[6]
if g6 and b6:
    expect(all(float(k["issue_to_brake_ms"]) <= 300 for t, k in b6),
           "150 ms hold-back: tokens still valid (nonce age %.0f to %.0f ms); the let-go brake came %.0f ms after "
           "the last token arrived (earlier, never later)" % (min(g6), max(g6), float(b6[-1][1]["arrival_to_brake_ms"])))
else:
    expect(False, "step 6 grants and brake found")
stale7 = [r for t, r in ver if r.startswith("REJECT stale") and step_of(kv(r)["seq"]) == 7]
expect(granted_by_step[7] == 0 and stale7,
       "400 ms hold-back: %d tokens rejected as stale, %d granted, so the car could not move" % (len(stale7), granted_by_step[7]))

print("Flood (step 8)")
last_counts = None
for t, r in ver:
    if r.startswith("REJECT"):
        last_counts = kv(r)
drops = [kv(r) for t, r in sup + ver + car if r.startswith("LOGDROP")]
flood_lines = [r for t, r in ver if r.startswith("REJECT") and step_of(kv(r)["seq"]) == 90]
print("  verifier running counters at the end: %s" % (last_counts or {}))
print("  log lines dropped because a ring was full: %s" %
      (", ".join("ring %s: %s" % (d["ring"], d["dropped"]) for d in drops) or "none"))
print("  flood rejections written to the log: %d (the running counters above are the true totals)" % len(flood_lines))
expect(granted_by_step[90] == 0, "flood tokens granted: %d" % granted_by_step[90])
expect(all(float(k["issue_to_brake_ms"]) <= 300 for t, k in brakes_by_step[8]),
       "brakes during the flood on time: %d of %d" % (sum(float(k["issue_to_brake_ms"]) <= 300 for t, k in brakes_by_step[8]),
                                                      len(brakes_by_step[8])))

print("Gateway killed (step 9)")
exits = [r for t, r in keeper if r.startswith("EXIT")]
starts = [r for t, r in keeper if r.startswith("START")]
expect(exits and len(starts) >= 2 and brakes_by_step[9],
       "keeper saw %d exit(s) and started the gateway %d times; %d brake(s) in step 9, all within 300 ms: %s"
       % (len(exits), len(starts), len(brakes_by_step[9]),
          all(float(k["issue_to_brake_ms"]) <= 300 for t, k in brakes_by_step[9])))

print("Supervisor frozen, then killed (steps 10 and 11): the car brakes by itself")
gtimes = sorted(t for t, k in grants)


def since_grant(t):
    prev = [g for g in gtimes if g <= t]
    return t - prev[-1] if prev else 1e9


cto = [(t, kv(r)) for t, r in car if r.startswith("BRAKE reason=command-timeout")]
gone = [(t, kv(r)) for t, r in car if r.startswith("BRAKE reason=supervisor-gone")]
attached = [r for t, r in car if r.startswith("SUPERVISOR attached")]
expect(cto and all(since_grant(t) <= 300 for t, k in cto),
       "frozen supervisor: the car braked by itself %d time(s), %s ms after the last valid grant"
       % (len(cto), ", ".join("%.0f" % since_grant(t) for t, k in cto)))
expect(gone and len(attached) >= 2 and all(since_grant(t) <= 300 for t, k in gone),
       "killed supervisor: the car braked by itself %d time(s), %s ms after the last valid grant; "
       "a new supervisor attached (%d attachments)"
       % (len(gone), ", ".join("%.0f" % since_grant(t) for t, k in gone), len(attached)))

print("Hijacked gateway (step 12)")
refused_car = [r for t, r in car if r.startswith("REFUSED")]
refused_sup = [r for t, r in sup if r.startswith("REFUSED")]
attack = open(os.path.join(D, "attack.txt")).read() if os.path.exists(os.path.join(D, "attack.txt")) else ""
won = re.search(r"attacks that succeeded: (\d+)", attack)
expect(won and won.group(1) == "0" and refused_car and refused_sup,
       "attacks that succeeded: %s; the car refused %d command(s), the supervisor refused %d grant(s)"
       % (won.group(1) if won else "?", len(refused_car), len(refused_sup)))

print("Parked (step 13)")
parked = [kv(r) for t, r in sup if r.startswith("BRAKE reason=parked")]
park_stop = [k for t, k in stops if step_of(k["last_seq"]) == 13]
expect(parked, "parked at x=%s mm; standing at %s mm" % (parked[-1]["x_mm"] if parked else "?",
                                                         park_stop[-1]["x_mm"] if park_stop else "?"))

print("No unwanted motion")
gtimes = [t for t, k in grants]
bad = 0
for t, r in car:
    if r.startswith("CMD CREEP"):
        if not any(t - 300 <= g <= t for g in gtimes):
            bad += 1
expect(bad == 0, "every CREEP the car received came within 300 ms of a valid grant (%d exceptions)" % bad)

print("RESULT:", "PASS" if not failures else "FAIL (%d)" % len(failures))
