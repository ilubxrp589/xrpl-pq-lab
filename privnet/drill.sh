#!/usr/bin/env bash
# The transaction drill (2026-12-08): a private network of three XRPLF xrpld validators (xrplf/quantum @683bd971f0)
# whose validators run on [validator_token]s (a master key + an ML-DSA-44 signing key, made by the SDK), with Quantum,
# WitnessSeparation, OnChainManifests and BatchV1_1 enabled in genesis. Then:
#   1. one validator started on its token WITHOUT [features] Quantum, alone, for 40 s (reference mode only; on
#      2026-12-08 it started and accepted its own manifest: the configured manifest is checked against the compiled
#      algorithms, not the rules);
#   2. the network forms; our engine joins as a listen-only peer that holds the validators' manifests;
#   3. drill.py runs ~75 real transactions (manifests, PQKeySet, payments by F1 reference as master, regular key and
#      multi-signer, a Batch, a payment channel, forgeries, unresolved references, deletes, AccountDelete), then reads
#      every ledger as binary, in both API forms (v1 for the engine, v2 for the SDK), and checks each with the SDK
#      (WitnessSeparation);
#   4. the engine's own transaction-tree check on those ledgers (expected to fail: engine item 1 is not built);
#   5. the summary: when each validator switched to 33-byte references (F2), and back.
# MODE control: the same validators and tokens without OnChainManifests (they must keep sending full keys).
#
# Localhost only, as run.sh: every port on 127.0.0.1, [peer_private] 1, [ips_fixed] = the other local nodes,
# network_id 24199; sockets recorded before and after. Never leaves anything running. Hold the build machine's
# shared lock for the whole run, nodes included (with-lock.sh takes it with a holder process and releases it after):
#   LOCK=<the shared lock file> bash ~/pq-work/privnet/with-lock.sh bash ~/pq-work/privnet/drill.sh reference|control
# Needs in ~/pq-work/privnet/bin: pq_referee (SDK pq/dilithium), pq_peer_listen and pq_tx_tree_check (engine
# pq/verify-dilithium, feature pq). Tokens and seeds stay in ~/pq-work/privnet/drill-keys (mode 700).
set -uo pipefail
MODE=${1:-reference}
case "$MODE" in reference|control) ;; *) echo "mode is reference or control"; exit 2 ;; esac
P=$HOME/pq-work/privnet
XRPLD=${XRPLD:-$HOME/pq-work/bin/xrpld-quantum-683bd97}
TOOL=$P/bin/pq_referee; LISTENER=$P/bin/pq_peer_listen; TREE=$P/bin/pq_tx_tree_check
KEYS=$P/drill-keys
RUN=$P/drill-run-$MODE
STAMP=$(date +%Y-%m-%d-%H%M)
OUT=$P/drill-out/$STAMP-$MODE
NETWORK_ID=24199
declare -A PID

for port in 15911 15912 15913 15921 15922 15923 15931 15932 15933; do
  ss -ltn | grep -q ":$port " && { echo "port $port already in use, refusing"; exit 2; }
done
for b in "$XRPLD" "$TOOL" "$LISTENER" "$TREE"; do [ -x "$b" ] || { echo "missing $b"; exit 2; }; done
stop_all() { for p in "${PID[@]}"; do kill "$p" 2>/dev/null; done; sleep 5
             for p in "${PID[@]}"; do kill -9 "$p" 2>/dev/null; done; }
trap 'stop_all; echo "all xrpld and the listener stopped"' EXIT
rpc() { curl -s -m 5 -d "$2" "http://127.0.0.1:$1"; }
info() { rpc 1592$1 '{"method":"server_info"}' | python3 -I -c '
import json,sys
try: i=json.load(sys.stdin)["result"]["info"]
except Exception: print("down 0 0"); sys.exit()
v=i.get("validated_ledger") or {}
print(i.get("server_state"), i.get("peers",0), v.get("seq",0))'; }
wait_up() { for i in $(seq 1 60); do rpc "$1" '{"method":"server_info"}' | grep -q '"status" *: *"success"' && return 0
            kill -0 "$2" 2>/dev/null || return 1; sleep 1; done; return 1; }
wait_state() { for i in $(seq 1 $4); do read -r st peers seq < <(info $1)
               [ "$st" = "$2" ] && [ "$seq" -ge "$3" ] && { echo "   n$1: $st, $peers peers, validated $seq (${i}s)"; return 0; }
               sleep 1; done; read -r st peers seq < <(info $1); echo "   n$1: TIMEOUT at $st, $peers peers, validated $seq"; return 1; }
sockets() { for p in "${PID[@]}"; do ss -tunap 2>/dev/null | grep "pid=$p,"; done; }
nonlocal() { grep -v -E '127\.0\.0\.1:[0-9]+ +(127\.0\.0\.1:[0-9]+|0\.0\.0\.0:\*|\*:\*)' "$@" | grep -q .; }

mkdir -p "$OUT"
echo "== drill $STAMP, mode $MODE"
echo "   xrpld $("$XRPLD" --version 2>/dev/null | head -1), sha256 $(sha256sum "$XRPLD" | cut -c1-16)…"
for b in "$TOOL" "$LISTENER" "$TREE"; do echo "   $(basename "$b") sha256 $(sha256sum "$b" | cut -c1-16)…"; done

# Keys: three validators, masters ML-DSA-44 / secp256k1 / Ed25519, each with an ML-DSA-44 signing key and a
# manifest at sequence 1, as [validator_token]s. The control reuses the reference run's tokens.
if [ "$MODE" = reference ] || [ ! -s "$KEYS/validators.json" ]; then
  echo "== validator tokens (the SDK's manifest code)"
  python3 -I "$P/drill.py" keys --keys "$KEYS" --tool "$TOOL" || exit 3
fi
python3 -I - "$KEYS/validators.json" "$OUT" <<'PY' || exit 3
import json, sys
vals = json.load(open(sys.argv[1]))
open(f"{sys.argv[2]}/manifests.hex", "w").write("".join(v["manifest"] + "\n" for v in vals))
PY

if [ "$MODE" = reference ]; then
  # 1. Without [features] Quantum a node has no validated ledger yet and judges keys by Rules(config().features)
  #    (LedgerMaster.cpp:1606-1615). Does it refuse its own token's ML-DSA-44 manifest at start
  #    (Application.cpp:1328-1338, "Invalid configured validator manifest")? On 2026-12-08: no. The configured
  #    manifest is checked against the compiled algorithms only (Manifest.cpp:72, 895-913).
  echo "== 1. a validator on a token with an ML-DSA-44 signing key, WITHOUT [features] Quantum"
  rm -rf "$RUN-nofeatures"; mkdir -p "$RUN-nofeatures"
  python3 -I "$P/drill.py" configs --keys "$KEYS" --run "$RUN-nofeatures" --mode "$MODE" --nodes 1 --no-features || exit 3
  "$XRPLD" --conf "$RUN-nofeatures/n1/xrpld.cfg" --start > "$RUN-nofeatures/n1/stdout.log" 2>&1 & PID[pre]=$!
  for i in $(seq 1 40); do kill -0 ${PID[pre]} 2>/dev/null || break; sleep 1; done
  if kill -0 ${PID[pre]} 2>/dev/null; then
    echo "   still running after 40 s: $(info 1)"; kill ${PID[pre]}; sleep 3; kill -9 ${PID[pre]} 2>/dev/null
  else
    wait ${PID[pre]}; echo "   exited (code $?) after ${i} s"
  fi
  unset "PID[pre]"
  grep -h -i -E "manifest|FTL|fatal" "$RUN-nofeatures/n1/stdout.log" "$RUN-nofeatures/n1/debug.log" 2>/dev/null \
    | grep -v -i "token" | cut -c1-220 | sort -u | head -8 | tee "$OUT/no-features-n1.txt" | sed 's/^/   /'
fi

echo "== 2. the network: three validators on tokens, [features] Quantum, fresh genesis (--start)"
rm -rf "$RUN"; mkdir -p "$RUN"
python3 -I "$P/drill.py" configs --keys "$KEYS" --run "$RUN" --mode "$MODE" || exit 3
for n in 1 2 3; do "$XRPLD" --conf "$RUN/n$n/xrpld.cfg" --quorum 2 --start >> "$RUN/n$n/stdout.log" 2>&1 & PID[$n]=$!; done
for n in 1 2 3; do wait_up 1592$n ${PID[$n]} || { echo "n$n did not start"; tail -20 "$RUN/n$n/stdout.log" | cut -c1-200; exit 5; }; done
echo "   sockets at start (expect only 127.0.0.1):"; sockets | tee "$OUT/sockets-before.txt" | sed 's/^/     /'
OK=1; for n in 1 2 3; do wait_state $n proposing 3 300 || OK=0; done
for n in 1 2 3; do
  rpc 1592$n '{"method":"server_info"}' | python3 -I -c 'import json,sys; i=json.load(sys.stdin)["result"]["info"]; print("   n'$n':", i.get("build_version"), "| identity", len(i.get("pubkey_node","")), "chars | validator (master)", i.get("pubkey_validator","")[:10] + "…", len(i.get("pubkey_validator","")), "chars")'
done
[ $OK = 1 ] || { echo "   the network did NOT form"; grep -h -E "fails handshake|WRN|ERR" "$RUN"/n?/debug.log | tail -5 | cut -c1-200; exit 6; }

EXPECT=yes; [ "$MODE" = control ] && EXPECT=no
echo "== the engine joins as a listen-only peer (manifests loaded, --expect-f2 $EXPECT)"
"$LISTENER" --peer 127.0.0.1:15911 --network-id $NETWORK_ID --secs 3600 --stop-file "$OUT/listen.stop" \
  --manifests "$OUT/manifests.hex" --expect-f2 $EXPECT --want-pq-identity --out "$OUT/pq-peer-capture-$MODE.json" \
  > "$OUT/listener-$MODE.log" 2>&1 & PID[l]=$!
sleep 5; grep -h -E "^manifest|references held|connected" "$OUT/listener-$MODE.log" | cut -c1-200 | sed 's/^/   /'
kill -0 ${PID[l]} 2>/dev/null || { echo "   the listener stopped:"; tail -5 "$OUT/listener-$MODE.log"; exit 7; }

echo "== 3. the transaction drill"
python3 -I -u "$P/drill.py" drill --keys "$KEYS" --out "$OUT" --tool "$TOOL" --mode "$MODE" --rpc 15921 2>&1 | tee "$OUT/drill-$MODE.log"
DRILL_RC=${PIPESTATUS[0]}
sockets > "$OUT/sockets-after.txt"

touch "$OUT/listen.stop"
for i in $(seq 1 30); do kill -0 ${PID[l]} 2>/dev/null || break; sleep 1; done
wait ${PID[l]}; LISTEN_RC=$?; unset "PID[l]"
echo "== the listener (exit $LISTEN_RC)"; sed -n '/what arrived/,$p' "$OUT/listener-$MODE.log" | sed 's/^/   /'

echo "== 4. the engine's own transaction-tree check on every ledger"
"$TREE" --out "$OUT/engine-tree-check-$MODE.json" "$OUT"/ledgers/ledger-*.json > "$OUT/engine-tree-check-$MODE.log" 2>&1
TREE_RC=$?
tail -1 "$OUT/engine-tree-check-$MODE.log" | sed 's/^/   /'; echo "   exit $TREE_RC"

echo "== 5. summary"
python3 -I "$P/drill.py" summary --out "$OUT" --mode "$MODE"
python3 -I "$P/drill.py" table --out "$OUT" --mode "$MODE" > /dev/null
for n in 1 2 3; do
  echo "   n$n log: $(grep -c 'Dilithium key before featureQuantum' "$RUN/n$n/debug.log") x 'Dilithium key before featureQuantum'," \
       "$(grep -c -E 'Proposal: malformed' "$RUN/n$n/debug.log") x 'Proposal: malformed'," \
       "$(grep -c -E ':ERR|:FTL' "$RUN/n$n/debug.log") ERR/FTL lines"
done
rc=0; [ $DRILL_RC = 0 ] || rc=10; [ $LISTEN_RC = 0 ] || rc=11
if nonlocal "$OUT/sockets-before.txt" "$OUT/sockets-after.txt"; then echo "NON-LOCAL SOCKET SEEN"; rc=9; fi
echo "== drill rc $DRILL_RC, listener rc $LISTEN_RC, tree check rc $TREE_RC (expected non-zero: engine item 1), out $OUT"
exit $rc
