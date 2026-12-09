#!/usr/bin/env bash
# Test 3: a private 3-validator network that switches its validators from secp256k1 to Dilithium (ML-DSA-44) keys.
# XRPLF's xrpld (xrplf/quantum @ee54310ad4), three copies on ONE build machine, localhost only:
#   peer ports bound to 127.0.0.1, [peer_private] 1, [ips_fixed] = the other two copies only (so xrpld never falls
#   back to its public bootstrap hubs), its own network_id. Sockets are recorded before and after.
#
# Why a rolling switch: on this branch [validator_key_type] dilithium also makes the node's PEER identity Dilithium,
# and a node accepts a Dilithium peer only once Quantum is enabled in a VALIDATED ledger (Handshake.cpp:288-300).
# A brand-new all-Dilithium network has no validated ledger yet, so its nodes refuse each other forever
# (first run 2026-12-04: "fails handshake (Unsupported public key type)"). So, like AlphaNet:
#   A. start on secp256k1 validator keys from one genesis ledger (Quantum voted up, so it is in genesis);
#   B. once ledgers validate, restart each validator in turn on a Dilithium key;
#   C. record LEDGERS validated ledgers of the all-Dilithium network (validations + manifests);
#   D. stop all three and start them together again (--load), to see if an all-Dilithium network can come back.
#   E. a brand-new non-validator node (n4, fresh database) tries to join and sync.
# Options: LISTEN='<command>' runs after C while the all-Dilithium network is up (e.g. the engine's listen-only
#   peer, examples/pq_peer_listen.rs on the validator's pq/verify-dilithium branch); SKIP_DE=1 stops after that.
#   MODE=fresh instead runs only F: a brand-new all-Dilithium network with [features] Quantum (Dilithium peer
#   identities from the start), then the capture and LISTEN.
#   OBSERVE='<command>' (2026-12-09, optional) runs with a phase name appended: after A (all secp256k1), after C's
#   recording and after F's (all Dilithium), before LISTEN; e.g. the proposal-flow observer propobs.py.
# Without a validated ledger a node judges keys by Rules(config().features) (LedgerMaster.cpp:1606-1615), so B's last
# switch, D and E are each tried first WITHOUT and then WITH a [features] Quantum line in the config.
# All six keys are on every node's [validators] list and --quorum 2 keeps consensus going while one node restarts.
# Never leaves anything running.
#   bash ~/pq-work/privnet/run.sh [LEDGERS]      (copy privnet/ to ~/pq-work/privnet first)
set -uo pipefail
P=$HOME/pq-work/privnet
XRPLD=${XRPLD:-$HOME/pq-work/bin/xrpld-quantum-ee54310}
NODE=${NODE:-$HOME/pq-work/node/bin/node}
LEDGERS=${1:-20}
NETWORK_ID=24199
STAMP=$(date +%Y-%m-%d-%H%M)  # one file per run, never overwritten
declare -A PID

for port in 15905 15911 15912 15913 15914 15921 15922 15923 15924 15931 15932 15933 15934; do
  ss -ltn | grep -q ":$port " && { echo "port $port already in use, refusing"; exit 2; }
done
stop_all() { for p in "${PID[@]}"; do kill "$p" 2>/dev/null; done; sleep 5
             for p in "${PID[@]}"; do kill -9 "$p" 2>/dev/null; done; }
trap 'stop_all; echo "all xrpld stopped"' EXIT
rpc() { curl -s -m 5 -d "$2" "http://127.0.0.1:$1"; }
info() { rpc 1592$1 '{"method":"server_info"}' | python3 -I -c '
import json,sys
try: i=json.load(sys.stdin)["result"]["info"]
except Exception: print("down 0 0"); sys.exit()
v=i.get("validated_ledger") or {}
print(i.get("server_state"), i.get("peers",0), v.get("seq",0))'; }
wait_up() { for i in $(seq 1 60); do rpc "$1" '{"method":"server_info"}' | grep -q '"status" *: *"success"' && return 0
            kill -0 "$2" 2>/dev/null || return 1; sleep 1; done; return 1; }
# wait_state N STATE MINSEQ SECS: node N reaches STATE with validated seq >= MINSEQ
wait_state() { for i in $(seq 1 $4); do read -r st peers seq < <(info $1)
               [ "$st" = "$2" ] && [ "$seq" -ge "$3" ] && { echo "   n$1: $st, $peers peers, validated $seq (${i}s)"; return 0; }
               sleep 1; done; read -r st peers seq < <(info $1); echo "   n$1: TIMEOUT at $st, $peers peers, validated $seq"; return 1; }
sockets() { for p in "${PID[@]}"; do ss -tunap 2>/dev/null | grep "pid=$p,"; done; }
observe() { [ -n "${OBSERVE:-}" ] || return 0; echo "== observe $1"; bash -c "$OBSERVE $1"; return 0; }
start_node() { "$XRPLD" --conf "$P/run/n$1/xrpld.cfg" --quorum 2 $2 >> "$P/run/n$1/stdout.log" 2>&1 & PID[$1]=$!; }
stop_node() { kill "${PID[$1]}" 2>/dev/null; for i in $(seq 1 30); do kill -0 "${PID[$1]}" 2>/dev/null || break; sleep 1; done
              kill -9 "${PID[$1]}" 2>/dev/null; unset "PID[$1]"; }

rm -rf "$P/run"; mkdir -p "$P/run/keygen"

# Keys: 3 secp256k1 + 3 Dilithium throwaway validator keys, made by xrpld itself (validation_create), standalone.
cat > "$P/run/keygen/xrpld.cfg" <<EOF
[server]
port_rpc
[port_rpc]
port = 15905
ip = 127.0.0.1
admin = 127.0.0.1
protocol = http
[node_size]
tiny
[node_db]
type=NuDB
path=$P/run/keygen/db/nudb
[database_path]
$P/run/keygen/db
[debug_logfile]
$P/run/keygen/debug.log
EOF
"$XRPLD" --conf "$P/run/keygen/xrpld.cfg" -a --start > "$P/run/keygen/stdout.log" 2>&1 &
PID[k]=$!
wait_up 15905 ${PID[k]} || { echo "keygen xrpld did not start"; exit 3; }
for n in 1 2 3; do
  rpc 15905 '{"method":"validation_create","params":[{"key_type":"secp256k1"}]}' > "$P/run/key${n}s.json"
  rpc 15905 '{"method":"validation_create","params":[{"key_type":"dilithium"}]}' > "$P/run/key${n}d.json"
done
stop_node k
python3 -I - "$P/run" <<'PY' || exit 4
import json, sys
d = sys.argv[1]; out = []
for n in (1, 2, 3):
    for t, ln, pre in (("s", 52, "n"), ("d", 1799, "p")):
        k = json.load(open(f"{d}/key{n}{t}.json"))["result"]
        assert len(k["validation_public_key"]) == ln and k["validation_public_key"][0] == pre, k["validation_public_key"][:20]
        out.append({"name": f"n{n}{t}", "type": "secp256k1" if t == "s" else "dilithium",
                    "seed": k["validation_seed"], "public": k["validation_public_key"]})
json.dump(out, open(f"{d}/keys.json", "w"))
print("keys: " + ", ".join(f"{k['name']} {k['public'][:8]}… ({len(k['public'])} chars)" for k in out))
PY
VALIDATORS=$(python3 -I -c "import json,sys; print('\n'.join(k['public'] for k in json.load(open(sys.argv[1]))))" "$P/run/keys.json")

write_cfg() {  # write_cfg N s|d|t [features]   (t = tracking node, no validator key; features = add [features] Quantum)
  local D=$P/run/n$1 SEED TYPE
  mkdir -p "$D/db"
  [ "$2" != t ] && SEED=$(python3 -I -c "import json,sys; print(next(k['seed'] for k in json.load(open(sys.argv[1])) if k['name']==sys.argv[2]))" "$P/run/keys.json" "n$1$2")
  [ "$2" = d ] && TYPE=dilithium || TYPE=secp256k1
  {
    printf '[server]\nport_peer\nport_rpc\nport_ws\n\n'
    printf '[port_peer]\nport = 1591%s\nip = 127.0.0.1\nprotocol = peer\n\n' $1
    printf '[port_rpc]\nport = 1592%s\nip = 127.0.0.1\nadmin = 127.0.0.1\nprotocol = http\n\n' $1
    printf '[port_ws]\nport = 1593%s\nip = 127.0.0.1\nadmin = 127.0.0.1\nprotocol = ws\n\n' $1
    printf '[network_id]\n%s\n\n[peer_private]\n1\n\n[ips_fixed]\n' $NETWORK_ID
    for m in 1 2 3 4; do [ $m != $1 ] && printf '127.0.0.1 1591%s\n' $m; done
    printf '\n[node_size]\ntiny\n\n[node_db]\ntype=NuDB\npath=%s/db/nudb\n\n[database_path]\n%s/db\n\n' "$D" "$D"
    printf '[debug_logfile]\n%s/debug.log\n\n' "$D"
    [ "$2" != t ] && printf '[validator_key_type]\n%s\n\n[validation_seed]\n%s\n\n' $TYPE "$SEED"
    printf '[validators]\n%s\n' "$VALIDATORS"
    [ "${3:-}" = features ] && printf '\n[features]\nQuantum\n'
    printf '\n[amendments]\n8BDE7A46A94C208C968B694659D99F89D5552A1F89F1879B7315AF2ADB3F390B Quantum\n\n[ssl_verify]\n0\n'
  } > "$D/xrpld.cfg"
}

if [ "${MODE:-rolling}" = fresh ]; then
  # F. A brand-new network whose validators sign with Dilithium keys from genesis, with [features] Quantum in every
  # config: without it run 1 never formed (each node refused the others' Dilithium peer identities). Fresh databases,
  # so each node's peer identity is created as a Dilithium key too (NodeIdentity.cpp: the [validator_key_type]).
  echo "== F. a brand-new all-Dilithium network, [features] Quantum in every config"
  for n in 1 2 3; do write_cfg $n d features; start_node $n --start; done
  for n in 1 2 3; do wait_up 1592$n ${PID[$n]} || { echo "n$n did not start"; tail -20 "$P/run/n$n/stdout.log"; exit 5; }; done
  echo "   xrpld $("$XRPLD" --version 2>/dev/null | head -1)"
  echo "   sockets at start (expect only 127.0.0.1):"; sockets | tee "$P/run/sockets-before.txt" | sed 's/^/     /'
  F_OK=1; for n in 1 2 3; do wait_state $n proposing 5 300 || F_OK=0; done
  for n in 1 2 3; do
    rpc 1592$n '{"method":"server_info"}' | python3 -I -c 'import json,sys; i=json.load(sys.stdin)["result"]["info"]; print("   n'$n' peer identity:", len(i["pubkey_node"]), "chars", i["pubkey_node"][:8] + "…;", "validator key:", len(i["pubkey_validator"]), "chars")'
  done
  [ $F_OK = 1 ] || { echo "   F: the fresh all-Dilithium network did NOT form"; grep -h "fails handshake" "$P"/run/n?/debug.log | tail -3 | cut -c1-200; observe F-not-formed; exit 6; }
  echo "   F: it formed: all three proposing and validating"
  "$NODE" "$P/capture.cjs" --ws 15931 --rpc 15921,15922,15923 --ledgers "$LEDGERS" --network-id $NETWORK_ID \
    --keys "$P/run/keys.json" --expect n1d,n2d,n3d --out "$P/privnet-capture-fresh-$STAMP.json"
  rc=$?
  observe F-fresh-mldsa44
  if [ -n "${LISTEN:-}" ]; then
    echo "== F2. a listen-only peer joins it: $LISTEN"
    bash -c "$LISTEN"; LISTEN_RC=$?
    echo "   listener exit: $LISTEN_RC"; [ $LISTEN_RC = 0 ] || rc=8
  fi
  sockets > "$P/run/sockets-after.txt"
  if grep -v -E '127\.0\.0\.1:[0-9]+ +(127\.0\.0\.1:[0-9]+|0\.0\.0\.0:\*|\*:\*)' "$P/run/sockets-before.txt" "$P/run/sockets-after.txt" | grep -q .; then
    echo "NON-LOCAL SOCKET SEEN"; rc=9
  fi
  exit $rc
fi

echo "== A. three secp256k1 validators from one genesis ledger"
for n in 1 2 3; do write_cfg $n s; start_node $n --start; done
for n in 1 2 3; do wait_up 1592$n ${PID[$n]} || { echo "n$n did not start"; tail -20 "$P/run/n$n/stdout.log"; exit 5; }; done
echo "   xrpld $("$XRPLD" --version 2>/dev/null | head -1)"
echo "   sockets at start (expect only 127.0.0.1):"; sockets | tee "$P/run/sockets-before.txt" | sed 's/^/     /'
for n in 1 2 3; do wait_state $n proposing 5 240 || exit 6; done
q=$(rpc 15921 '{"method":"feature","params":[{"feature":"Quantum"}]}' | python3 -I -c 'import json,sys; r=json.load(sys.stdin)["result"]; print(next(v.get("enabled") for v in r.values() if isinstance(v,dict) and v.get("name")=="Quantum"))')
echo "   Quantum enabled in the validated ledger: $q"; [ "$q" = True ] || exit 6
observe A-secp256k1

declare -A RESULT DESC
# try KEY "description" N MINSEQ SECS [STATE]: wait for node N to reach STATE with validated seq >= MINSEQ; record ok/stuck
try() { DESC[$1]=$2
        if wait_state $3 "${6:-proposing}" $4 $5; then RESULT[$1]=ok; else RESULT[$1]=stuck
          echo "     n$3 log: $(grep -c 'Dilithium key before featureQuantum' "$P/run/n$3/debug.log") x 'Dilithium key before featureQuantum', $(grep -c 'Proposal: malformed' "$P/run/n$3/debug.log") x 'Proposal: malformed', $(grep -c 'Unsupported public key type' "$P/run/n$3/debug.log") x 'Unsupported public key type'"; fi
        echo "   -> $1 ($2): ${RESULT[$1]}"; }
echo "== B. rolling switch to Dilithium validator keys"
for n in 1 2; do
  read -r _ _ seq < <(info 3)
  stop_node $n; write_cfg $n d; start_node $n ""
  wait_up 1592$n ${PID[$n]} || { echo "n$n did not restart"; exit 7; }
  try B$n "switch n$n while a secp256k1 validator is still up" $n $(( seq + 3 )) 300
  [ "${RESULT[B$n]}" = ok ] || { observe B$n-stuck; exit 7; }
done
read -r _ _ seq < <(info 1)
stop_node 3; write_cfg 3 d; start_node 3 ""; wait_up 15923 ${PID[3]} || exit 7
try B3 "switch n3 last, no [features]" 3 $(( seq + 3 )) 120
stop_node 3; write_cfg 3 d features; start_node 3 ""; wait_up 15923 ${PID[3]} || exit 7
read -r _ _ seq < <(info 1)
try B3f "switch n3 last, with [features] Quantum" 3 $(( seq + 3 )) 240
[ "${RESULT[B3f]}" = ok ] || { echo "cannot finish the switch"; observe B3f-stuck; exit 7; }

echo "== C. record $LEDGERS validated ledgers of the all-Dilithium network"
"$NODE" "$P/capture.cjs" --ws 15931 --rpc 15921,15922,15923 --ledgers "$LEDGERS" --network-id $NETWORK_ID \
  --keys "$P/run/keys.json" --expect n1d,n2d,n3d --out "$P/privnet-capture-$STAMP.json"
rc=$?
observe C-mldsa44
echo "   sockets at the end of C:"; sockets | tee "$P/run/sockets-after.txt" | sed 's/^/     /'

if [ -n "${LISTEN:-}" ]; then
  echo "== C2. a listen-only peer joins the all-Dilithium network: $LISTEN"
  bash -c "$LISTEN"; LISTEN_RC=$?
  echo "   listener exit: $LISTEN_RC"; [ $LISTEN_RC = 0 ] || rc=8
  sockets >> "$P/run/sockets-after.txt"
fi
if [ "${SKIP_DE:-0}" = 1 ]; then
  echo "== D, E skipped (SKIP_DE=1)"
  if grep -v -E '127\.0\.0\.1:[0-9]+ +(127\.0\.0\.1:[0-9]+|0\.0\.0\.0:\*|\*:\*)' "$P/run/sockets-before.txt" "$P/run/sockets-after.txt" | grep -q .; then
    echo "NON-LOCAL SOCKET SEEN"; rc=9
  fi
  exit $rc
fi
echo "== D. full restart of the all-Dilithium network: all three stop, then start together"
read -r _ _ before < <(info 1)
for n in 1 2 3; do stop_node $n; write_cfg $n d; done
for n in 1 2 3; do start_node $n --load; done
for n in 1 2 3; do wait_up 1592$n ${PID[$n]} || echo "   n$n did not come up"; done
for n in 1 2 3; do try D$n "full restart, n$n with --load, no [features]" $n $(( before + 3 )) 150; done
for n in 1 2 3; do stop_node $n; write_cfg $n d features; done
for n in 1 2 3; do start_node $n --load; done
for n in 1 2 3; do wait_up 1592$n ${PID[$n]} || echo "   n$n did not come up"; done
for n in 1 2 3; do try D${n}f "full restart, n$n with --load, with [features] Quantum" $n $(( before + 3 )) 240; done
sockets >> "$P/run/sockets-after.txt"

echo "== E. a brand-new tracking node (n4, empty database, no validator key) joins"
read -r _ _ now < <(info 1)
write_cfg 4 t; start_node 4 ""; wait_up 15924 ${PID[4]} || echo "   n4 did not come up"
try E "brand-new tracking node n4, no [features]" 4 $(( now + 1 )) 150 full
stop_node 4; rm -rf "$P/run/n4/db"; write_cfg 4 t features; start_node 4 ""; wait_up 15924 ${PID[4]} || echo "   n4 did not come up"
read -r _ _ now < <(info 1)
try Ef "brand-new tracking node n4, with [features] Quantum" 4 $(( now + 1 )) 240 full
sockets >> "$P/run/sockets-after.txt"

echo "== Results"
for k in "${!RESULT[@]}"; do echo "$k=${RESULT[$k]} | ${DESC[$k]}"; done | sort | tee "$P/run/results.txt"
python3 -I - "$P/run/results.txt" "$P/privnet-capture-$STAMP.json" <<'PY'
import json, sys
res = dict(l.strip().split("=", 1) for l in open(sys.argv[1]) if "=" in l)
try:
    rec = json.load(open(sys.argv[2])); rec["bootstrap_results"] = res; json.dump(rec, open(sys.argv[2], "w"), indent=1)
except FileNotFoundError:
    pass
PY

if grep -v -E '127\.0\.0\.1:[0-9]+ +(127\.0\.0\.1:[0-9]+|0\.0\.0\.0:\*|\*:\*)' "$P/run/sockets-before.txt" "$P/run/sockets-after.txt" | grep -q .; then
  echo "NON-LOCAL SOCKET SEEN:"; grep -v -E '127\.0\.0\.1:[0-9]+ +(127\.0\.0\.1:[0-9]+|0\.0\.0\.0:\*|\*:\*)' "$P/run/sockets-before.txt" "$P/run/sockets-after.txt"
  rc=9
fi
exit $rc
