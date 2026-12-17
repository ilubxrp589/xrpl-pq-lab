#!/usr/bin/env bash
# perf-chain.sh [algo...]: GAP D's 30-minute runs (the engine doc performance-2026-12-17.md §3), one at a time, each
# under the shared lock, the guard and low priority (the lock is let go between runs). A post-quantum run whose
# validators do not form (perf.sh exit 6) runs again with secp256k1 validators, the plan's fallback, and says so.
# A file perf-chain.STOP stops the chain after the run in progress.
cd "$HOME/pq-work/privnet" || exit 2
# WRAP: an optional wrapper for each run (a shared lock, low priority, a memory guard); empty runs perf.sh directly.
WRAP=${WRAP:-}
ALGOS=${*:-base mldsa44 uov falcon shrincs}
for A in $ALGOS; do
  echo "== $(date -u +%FT%TZ) $A: free $(awk '/MemAvailable/{printf "%.1f", $2/1048576}' /proc/meminfo) GiB," \
       "disk $(df -BG --output=avail / | tail -1 | tr -d ' ') on /, $(df -BG --output=avail "$HOME/pq-work/" | tail -1 | tr -d ' ') on the pool"
  $WRAP bash perf.sh "$A" 1800 \
    > "perf-$A.log" 2>&1
  rc=$?
  echo "   $A exit $rc ($(date -u +%FT%TZ))"
  if [ $rc = 6 ] && [ "$A" != base ]; then
    echo "   $A: the $A validators did not form; again with secp256k1 validators (the plan's fallback)"
    VALIDATORS=secp256k1 $WRAP \
      bash perf.sh "$A" 1800 > "perf-$A-fallback.log" 2>&1
    echo "   $A fallback exit $? ($(date -u +%FT%TZ))"
  fi
  [ -e perf-chain.STOP ] && { echo "   stopped by perf-chain.STOP"; break; }
done
echo "CHAIN-DONE $(date -u +%FT%TZ)"
