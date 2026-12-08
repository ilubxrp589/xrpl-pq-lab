#!/usr/bin/env bash
# with-lock.sh <command...>: hold the build machine's shared lock (flock on $LOCK) for the whole command, nodes
# included. A holder process takes the lock and stays up; the command starts only once the holder owns it (read from
# /proc/locks); afterwards the holder and its child are killed by PID, which releases the lock.
#   LOCK=<the shared lock file> bash with-lock.sh bash ~/pq-work/privnet/drill.sh reference
L=${LOCK:?set LOCK to the shared lock file}
flock "$L" sleep 7200 & HP=$!
release() { for c in $(pgrep -P "$HP"); do kill "$c" 2>/dev/null; done; kill "$HP" 2>/dev/null; echo "lock holder $HP released $(date +%T)"; }
trap release EXIT
echo "lock holder $HP waiting $(date +%T)"
until grep -qE "^[0-9]+: FLOCK +ADVISORY +WRITE +$HP " /proc/locks; do kill -0 "$HP" 2>/dev/null || exit 1; sleep 5; done
echo "lock holder $HP owns the lock $(date +%T)"
"$@"
