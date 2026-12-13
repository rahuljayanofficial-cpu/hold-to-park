#!/bin/sh
# Start the supervisor again (after a fault test killed it). The car re-attaches the first root
# htp-supervisor that connects, and the verifier reconnects on its next token.
D=${1:-/tmp/htp}
cd "$D" || exit 1
./htp-supervisor </dev/null >>supervisor.out 2>&1 &
echo $! >/tmp/htp-gw/supervisor.pid
