#!/bin/sh
# Hold to Park: deploy to and drive a QNX 8.0 target over ssh.
#   target.sh deploy        copy the four programs, run.sh, stop.sh and the pairing key to /tmp/htp
#   target.sh start|stop    start or stop the four processes
#   target.sh logs DIR      copy the run's logs into DIR
# Settings (environment): HTP_SSH_HOST (127.0.0.1), HTP_SSH_PORT (22), HTP_SSH_KEY (identity file),
#   HTP_KNOWN_HOSTS (known_hosts file), HTP_KEYFILE (the pairing key, kept outside the repository),
#   HTP_PORT (the gateway's port on the target, 4140).
set -e
H=${HTP_SSH_HOST:-127.0.0.1}
P=${HTP_SSH_PORT:-22}
O="-o StrictHostKeyChecking=no -o BatchMode=yes -o ConnectTimeout=20"
[ -n "$HTP_SSH_KEY" ] && O="$O -i $HTP_SSH_KEY"
[ -n "$HTP_KNOWN_HOSTS" ] && O="$O -o UserKnownHostsFile=$HTP_KNOWN_HOSTS"
D=/tmp/htp
HERE=$(cd "$(dirname "$0")/.." && pwd)
case "$1" in
deploy)
    [ -f "$HTP_KEYFILE" ] || { echo "set HTP_KEYFILE to the pairing key (see scripts/keygen.py)"; exit 2; }
    ssh $O -p "$P" root@"$H" "mkdir -p $D && chmod 700 $D"
    scp -O $O -P "$P" "$HERE"/out/htp-car "$HERE"/out/htp-supervisor "$HERE"/out/htp-verifier \
        "$HERE"/out/htp-gateway "$HERE"/target/run.sh "$HERE"/target/stop.sh root@"$H":$D/
    scp -O $O -P "$P" "$HTP_KEYFILE" root@"$H":$D/key.hex
    ssh $O -p "$P" root@"$H" "chmod 600 $D/key.hex && chmod 755 $D/htp-* $D/run.sh $D/stop.sh"
    ;;
start) ssh $O -p "$P" root@"$H" "sh $D/run.sh $D ${HTP_PORT:-4140}" ;;
stop) ssh $O -p "$P" root@"$H" "sh $D/stop.sh" ;;
logs)
    mkdir -p "$2"
    scp -O $O -P "$P" "root@$H:$D/*.log" "$2"/
    ;;
*)
    echo "usage: target.sh deploy | start | stop | logs DIR"
    exit 2
    ;;
esac
