#!/usr/bin/env bash
# Proposal size check (2026-12-09): run.sh's standard all-ML-DSA-44 networks on one xrpld build, with the
# proposal-flow observer propobs.py at A (three secp256k1 validators), C (all three switched to ML-DSA-44) and F (a
# brand-new all-ML-DSA-44 network with [features] Quantum). Each observation lasts SECS seconds (default 180) and
# records, per node and per closed ledger, last_close.proposers and last_close.converge_time_s, the overlay's traffic
# counters and the debug-log lines that drop a proposal. run.sh itself is unchanged apart from its OBSERVE hook; no
# listener runs; no transaction is submitted. Hold the build machine's shared lock for the whole run:
#   LOCK=<the shared lock file> bash ~/pq-work/privnet/with-lock.sh \
#     bash ~/pq-work/privnet/propsize-runs.sh <label> <xrpld binary> [rolling|fresh|both]
set -uo pipefail
LABEL=${1:?usage: propsize-runs.sh <label> <xrpld binary> [rolling|fresh|both]}
export XRPLD=${2:?xrpld binary}
WHICH=${3:-both}
[ -x "$XRPLD" ] || { echo "no $XRPLD"; exit 2; }
P=$HOME/pq-work/privnet
SECS=${SECS:-180}
T=$(date +%Y-%m-%d-%H%M)
OUT=$P/propsize-out/$LABEL-$T
mkdir -p "$OUT"; cd "$P" || exit 2
echo "== propsize $LABEL $T: $("$XRPLD" --version 2>/dev/null | head -1), sha256 $(sha256sum "$XRPLD" | cut -c1-16)…"
for mode in rolling fresh; do
  [ "$WHICH" = both ] || [ "$WHICH" = "$mode" ] || continue
  echo "=== $mode $(date -Is)"
  touch "$OUT/.start-$mode"
  OBSERVE="python3 -I $P/propobs.py --rpc 15921,15922,15923 --logdir $P/run --secs $SECS --label $LABEL-$mode --out $OUT/propobs-$mode.json" \
    MODE=$mode nice -n 10 bash run.sh 10 2>&1 | grep -v "tcp  \|^\s*$" | tee "$OUT/run-output-$mode.log"
  echo "$mode exit=${PIPESTATUS[0]}" | tee -a "$OUT/run-output-$mode.log"
  for n in 1 2 3 4; do [ -f "run/n$n/debug.log" ] && cp "run/n$n/debug.log" "$OUT/$mode-n$n-debug.log"; done
  [ -f run/results.txt ] && cp run/results.txt "$OUT/$mode-results.txt"
  # run.sh's recorder writes privnet-capture-[fresh-]<stamp>.json into privnet/: keep this run's with the rest.
  find . -maxdepth 1 -name 'privnet-capture-*.json' -newer "$OUT/.start-$mode" -exec mv {} "$OUT/" \;
done
# Only this script's nodes (their configs are under privnet/run/): other agents run their own xrpld on this machine.
sleep 3; pgrep -f "[x]rpld.* --conf $P/run/" >/dev/null && echo "WARNING: a node of this run is still running" || echo "no node of this run left running"
echo "== done $(date -Is); output in $OUT"
