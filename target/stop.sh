#!/bin/sh
# Stop Hold to Park on the QNX target (the keeper first, so it does not restart the gateway).
for p in htp-keeper htp-gateway htp-verifier htp-supervisor htp-car; do slay -f "$p" >/dev/null 2>&1; done
exit 0
