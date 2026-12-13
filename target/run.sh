#!/bin/sh
# Start Hold to Park on the QNX target. Each process sets its own SCHED_FIFO priority in code:
# car 60, supervisor 50 (grant thread 40), verifier 30, gateway 10.
# Usage: run.sh [dir] [port]   (dir holds the four programs and key.hex)
D=${1:-/tmp/htp}
PORT=${2:-4140}
cd "$D" || exit 1
for p in htp-gateway htp-verifier htp-supervisor htp-car; do slay -f "$p" >/dev/null 2>&1; done
sleep 1
rm -f car.log supervisor.log verifier.log gateway.log ./*.out
./htp-car </dev/null >car.out 2>&1 &
sleep 1
./htp-supervisor </dev/null >supervisor.out 2>&1 &
sleep 1
./htp-verifier "$D/key.hex" </dev/null >verifier.out 2>&1 &
sleep 1
./htp-gateway "$PORT" </dev/null >gateway.log 2>&1 &
sleep 1
pidin | grep -E "htp-"
