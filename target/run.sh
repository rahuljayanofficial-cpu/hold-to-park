#!/bin/sh
# Start Hold to Park on the QNX target. Each process sets its own SCHED_FIFO priority in code:
# car 60, supervisor 50 (grant thread 40), verifier 30, gateway 10. The gateway runs as uid 1001,
# started and restarted by htp-keeper; it gets a root-owned, read-only directory of its own.
# Usage: run.sh [dir] [port]   (dir holds the programs, phone.html and key.hex; it stays root-only)
D=${1:-/tmp/htp}
G=/tmp/htp-gw
PORT=${2:-4140}
cd "$D" || exit 1
sh "$D/stop.sh"
sleep 1
rm -f ./*.log ./*.out box reset
chmod 700 "$D"
mkdir -p "$G" && chmod 755 "$G"
cp htp-gateway htp-attack phone.html "$G"/ && chmod 755 "$G"/htp-gateway "$G"/htp-attack && chmod 644 "$G"/phone.html
echo none >"$G/fault" && chmod 644 "$G/fault"
./htp-car </dev/null >car.out 2>&1 &
sleep 1
./htp-supervisor </dev/null >supervisor.out 2>&1 &
echo $! >"$G/supervisor.pid"
sleep 1
./htp-verifier "$D/key.hex" </dev/null >verifier.out 2>&1 &
sleep 1
./htp-keeper "$PORT" </dev/null >keeper.out 2>&1 &
sleep 2
pidin | grep -E "htp-"
