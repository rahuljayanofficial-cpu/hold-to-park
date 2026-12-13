#!/bin/sh
# Stop Hold to Park on the QNX target.
for p in htp-gateway htp-verifier htp-supervisor htp-car; do slay -f "$p" >/dev/null 2>&1; done
exit 0
