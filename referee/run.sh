#!/usr/bin/env bash
# Proof P4 on the build machine: start the referee xrpld standalone + offline, run the checks, stop it. Never leaves it running.
#   bash ~/pq-work/referee/run.sh          (copy referee/ to ~/pq-work/referee on the build machine first)
set -uo pipefail
R=$HOME/pq-work/referee
XRPLD=${XRPLD:-$HOME/pq-work/bin/xrpld-quantum-ee54310}
# CONF=xrpld-features.cfg also enables WitnessSeparation and OnChainManifests (xrplf/quantum @683bd971f0).
CONF=${CONF:-xrpld.cfg}
TOOL=${TOOL:-$HOME/pq-work/sdk-target/release/examples/pq_referee}
RPC=http://127.0.0.1:15905
STAMP=$(date +%Y-%m-%d)
NAME=${NAME:-transcript}
# Never overwrite an earlier run's record: on 12-08 a same-day re-run replaced two runs' transcripts. A second run on
# the same day gets the time appended (the first keeps the plain date, as every published file does).
if [ -e "$R/$NAME-$STAMP.json" ] || [ -e "$R/sockets-$NAME-$STAMP.txt" ]; then STAMP="$STAMP-$(date +%H%M%S)"; fi

ss -ltn | grep -q ':15905 ' && { echo "port 15905 already in use, refusing"; exit 2; }
rm -rf "$R/db"; mkdir -p "$R/db"; : > "$R/debug.log"
# The configs name their files under /home/user/ (as published); run them with this machine's home, so the copy here
# stays byte-identical to the lab's (12-08: compare with md5sum).
sed "s#/home/user/#$HOME/#g" "$R/$CONF" > "$R/db/xrpld-run.cfg"
"$XRPLD" --conf "$R/db/xrpld-run.cfg" -a --start > "$R/xrpld-stdout.log" 2>&1 &
PID=$!
trap 'kill $PID 2>/dev/null; sleep 3; kill -9 $PID 2>/dev/null; echo "referee xrpld (pid $PID) stopped"' EXIT
for i in $(seq 1 60); do
  curl -s -m 2 -d '{"method":"server_info"}' $RPC 2>/dev/null | grep -q '"status" *: *"success"' && break
  kill -0 $PID 2>/dev/null || { echo "xrpld exited early"; tail -30 "$R/xrpld-stdout.log"; exit 3; }
  sleep 1
done
echo "== xrpld $("$XRPLD" --version 2>/dev/null | head -1), pid $PID, config $CONF"
echo "== its sockets (expect only the 127.0.0.1:15905 listener, no outbound):"
ss -tunap 2>/dev/null | grep "pid=$PID," | tee "$R/sockets-$NAME-$STAMP.txt"
# Optional: LABEL=xrpl.js TOOL="node $R/xrpljs_tool.cjs" runs a–e with xrpl.js; TOOL2/LABEL2 add check x (cross-check).
# NEW=1 adds checks f–k (the SDK only); LEDGERS=<file> keeps the binary ledgers check j (or U7) read.
# UOV=1 runs the UOV suite U0–U7 instead (the SDK's pq/uov pq_referee; XRPLD=…/xrpld-auf-8b755ae
# CONF=xrpld-alphanet.cfg).
# FALCON=1 runs the Falcon suite F0–F8 instead (the SDK's pq/algorithms pq_referee built with --features falcon; the
# same XRPLD and CONF as UOV=1).
# UOVX=1 / FALCONX=1 run the xrpl.js cross-checks UX0–UX6 / FX0–FX7 instead (the same XRPLD, CONF and TOOL as FALCON=1;
# TOOL2="node $R/xrpljs_tool.cjs", which finds xrpl.js in ~/pq-work/xrpljs-uov and ~/pq-work/xrpljs-falcon).
echo "== record: $R/$NAME-$STAMP.json"
python3 -I "$R/referee.py" --rpc $RPC --tool "$TOOL" --label "${LABEL:-SDK}" --out "$R/$NAME-$STAMP.json" \
  ${TOOL2:+--tool2 "$TOOL2" --label2 "${LABEL2:-xrpl.js}"} ${NEW:+--new} ${UOV:+--uov} ${FALCON:+--falcon} \
  ${UOVX:+--uovx} ${FALCONX:+--falconx} ${LEDGERS:+--ledgers-out "$LEDGERS"}
rc=$?
echo "== its sockets after the run:"
ss -tunap 2>/dev/null | grep "pid=$PID," | tee -a "$R/sockets-$NAME-$STAMP.txt"
exit $rc
