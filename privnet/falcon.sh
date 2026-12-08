#!/usr/bin/env bash
# Falcon-512 on a private network (2026-12-08): three XRPLF xrpld validators of xrplf/alphanet-uov-falcon @8b755aec22
# (the branch AlphaNet runs) whose validator keys are Falcon-512 (validation_create {key_type: falcon}, then
# [validation_seed] + [validator_key_type] falcon), and the engine's listen-only peer (examples/pq_peer_listen.rs of
# the validator's branch pq/algorithms, feature pq) checking every Falcon proposal and validation it receives.
#   fresh    a brand-new all-Falcon network: QuantumFalcon voted into genesis and [features] QuantumFalcon, so every
#            node's peer identity is Falcon too. The listener with QuantumFalcon off must be refused at the handshake;
#            with it on, every Falcon message Valid and the Falcon identity's session signature verified.
#   rolling  three secp256k1 validators from one genesis (QuantumFalcon in it), then each switched to a Falcon key;
#            their peer identities stay secp256k1. The listener with QuantumFalcon off: every Falcon message
#            Unsupported; on: Valid. The last switch is tried first without [features] QuantumFalcon, as run.sh did.
#   off      what xrpld does WITHOUT QuantumFalcon (nothing in genesis, no [features]): (1) a brand-new all-Falcon
#            network; (2) a secp256k1 network where n1, then n2, switch to Falcon keys (n1 also with [features]).
# Localhost only, as run.sh: every port on 127.0.0.1, [peer_private] 1, [ips_fixed] = the other local nodes,
# network_id 24199; sockets recorded before and after. Never leaves anything running. Hold the build machine's shared
# lock for the whole run, nodes included:
#   LOCK=<the shared lock file> bash ~/pq-work/privnet/with-lock.sh bash ~/pq-work/privnet/falcon.sh fresh|rolling|off
# Needs ~/pq-work/privnet/bin/pq_peer_listen_falcon (pq/algorithms, feature pq). Seeds stay in
# ~/pq-work/privnet/falcon-keys (mode 700); no file this writes elsewhere holds one.
set -uo pipefail
MODE=${1:-fresh}
case "$MODE" in fresh|rolling|off) ;; *) echo "mode is fresh, rolling or off"; exit 2 ;; esac
P=$HOME/pq-work/privnet
XRPLD=${XRPLD:-$HOME/pq-work/bin/xrpld-auf-8b755ae}
NODE=${NODE:-$HOME/pq-work/node/bin/node}
LISTENER=$P/bin/pq_peer_listen_falcon
KEYS=$P/falcon-keys
RUN=$P/falcon-run-$MODE
STAMP=$(date +%Y-%m-%d-%H%M)
OUT=$P/falcon-out/$STAMP-$MODE
LEDGERS=${LEDGERS:-10}
SECS=${SECS:-60}
NETWORK_ID=24199
QF_ID=8D0892BD662880DCB4ADA5A4B5D42C8CB6773E9C2A88FBBE63CBAC55B8CDA72D
declare -A PID

for port in 15905 15911 15912 15913 15921 15922 15923 15931 15932 15933; do
  ss -ltn | grep -q ":$port " && { echo "port $port already in use, refusing"; exit 2; }
done
for b in "$XRPLD" "$LISTENER" "$NODE"; do [ -x "$b" ] || { echo "missing $b"; exit 2; }; done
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
wait_state() { for i in $(seq 1 $4); do read -r st peers seq < <(info $1)
               [ "$st" = "$2" ] && [ "$seq" -ge "$3" ] && { echo "   n$1: $st, $peers peers, validated $seq (${i}s)"; return 0; }
               sleep 1; done; read -r st peers seq < <(info $1); echo "   n$1: TIMEOUT at $st, $peers peers, validated $seq"; return 1; }
sockets() { for p in "${PID[@]}"; do ss -tunap 2>/dev/null | grep "pid=$p,"; done; }
nonlocal() { grep -v -E '127\.0\.0\.1:[0-9]+ +(127\.0\.0\.1:[0-9]+|0\.0\.0\.0:\*|\*:\*)' "$@" | grep -q .; }
start_node() { "$XRPLD" --conf "$RUN/n$1/xrpld.cfg" --quorum 2 $2 >> "$RUN/n$1/stdout.log" 2>&1 & PID[$1]=$!; }
stop_node() { kill "${PID[$1]}" 2>/dev/null; for i in $(seq 1 30); do kill -0 "${PID[$1]}" 2>/dev/null || break; sleep 1; done
              kill -9 "${PID[$1]}" 2>/dev/null; unset "PID[$1]"; }
# What a node's log says about Falcon keys and signing (AUF's messages name Dilithium for Falcon too).
loglines() { local f=$RUN/n$1/debug.log
  echo "n$1 log: $(grep -c 'waits for Quantum' "$f") x 'Not validating: … waits for Quantum' (AUF's signing gate, its label for a Falcon key too)," \
       "$(grep -c 'Not validating incompatible' "$f") x 'Not validating incompatible …' (an ordinary rejoin), $(grep -c 'Unsupported public key type' "$f") x 'Unsupported public key type'," \
       "$(grep -c 'Dilithium key before featureQuantum' "$f") x 'Dilithium key before featureQuantum' (AUF's label for a Falcon validation)," \
       "$(grep -c 'Proposal: malformed' "$f") x 'Proposal: malformed', $(grep -c -E ':ERR|:FTL' "$f") ERR/FTL"
  grep -h -o -E 'Not validating: the [A-Za-z]+ validator key [a-zA-Z0-9]+ waits for [A-Za-z]+' "$f" 2>/dev/null | sed -E 's/(key )([a-zA-Z0-9]{2})[a-zA-Z0-9]+/\1\2…/' | sort | uniq -c | head -3 | sed 's/^/      /'; }
node_keys() { rpc 1592$1 '{"method":"server_info"}' | python3 -I -c 'import json,sys
i=json.load(sys.stdin)["result"]["info"]; print("   n'$1':", i.get("server_state"), "| identity", len(i.get("pubkey_node","")), "chars", i.get("pubkey_node","")[:2] + "… | validator key", len(i.get("pubkey_validator","")), "chars", i.get("pubkey_validator","")[:2] + "…")'; }
feature() { rpc 1592$1 '{"method":"feature","params":[{"feature":"QuantumFalcon"}]}' | python3 -I -c 'import json,sys
r=json.load(sys.stdin)["result"]; print(next((v.get("enabled") for v in r.values() if isinstance(v,dict) and v.get("name")=="QuantumFalcon"), None))'; }
trusted() { rpc 1592$1 '{"method":"validators"}' | python3 -I -c 'import json,sys
r=json.load(sys.stdin)["result"]; t=r.get("trusted_validator_keys") or []
print(len(t), "trusted:", ", ".join(f"{k[:2]}… ({len(k)} chars)" for k in t))'; }

mkdir -p "$OUT" "$KEYS"; chmod 700 "$KEYS"
echo "== falcon $STAMP, mode $MODE"
echo "   xrpld $("$XRPLD" --version 2>/dev/null | head -1), sha256 $(sha256sum "$XRPLD" | cut -c1-16)…"
echo "   pq_peer_listen_falcon sha256 $(sha256sum "$LISTENER" | cut -c1-16)…"

# Keys: three Falcon and three secp256k1 throwaway validator keys, made by this xrpld itself (validation_create),
# standalone; made once and reused by every mode.
if [ ! -s "$KEYS/keys.json" ]; then
  echo "== validator keys (validation_create, standalone xrpld)"
  rm -rf "$KEYS/keygen"; mkdir -p "$KEYS/keygen"
  cat > "$KEYS/keygen/xrpld.cfg" <<EOF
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
path=$KEYS/keygen/db/nudb
[database_path]
$KEYS/keygen/db
[debug_logfile]
$KEYS/keygen/debug.log
EOF
  "$XRPLD" --conf "$KEYS/keygen/xrpld.cfg" -a --start > "$KEYS/keygen/stdout.log" 2>&1 & PID[k]=$!
  wait_up 15905 ${PID[k]} || { echo "keygen xrpld did not start"; exit 3; }
  for n in 1 2 3; do
    rpc 15905 '{"method":"validation_create","params":[{"key_type":"falcon"}]}' > "$KEYS/key${n}f.json"
    rpc 15905 '{"method":"validation_create","params":[{"key_type":"secp256k1"}]}' > "$KEYS/key${n}s.json"
  done
  # validation_create refuses ed25519 (badKeyType, ValidationCreate.cpp:56-60): recorded, no key made.
  rpc 15905 '{"method":"validation_create","params":[{"key_type":"ed25519"}]}' > "$KEYS/key-ed25519-refused.json"
  stop_node k
  python3 -I - "$KEYS" <<'PY' || exit 4
import json, sys
d = sys.argv[1]; out = []
for n in (1, 2, 3):
    for t, ln, pre, kt in (("f", 1232, "hf", "falcon"), ("s", 52, "n", "secp256k1")):
        k = json.load(open(f"{d}/key{n}{t}.json"))["result"]
        assert len(k["validation_public_key"]) == ln and k["validation_public_key"].startswith(pre), k["validation_public_key"][:20]
        assert k.get("key_type", kt) == kt, k.get("key_type")
        out.append({"name": f"n{n}{t}", "type": kt, "seed": k["validation_seed"], "public": k["validation_public_key"]})
json.dump(out, open(f"{d}/keys.json", "w"))
r = json.load(open(f"{d}/key-ed25519-refused.json"))["result"]
print("keys: " + ", ".join(f"{k['name']} {k['public'][:8]}… ({len(k['public'])} chars)" for k in out))
print("validation_create with key_type ed25519:", r.get("error"), "-", r.get("error_message", "")[:80])
PY
fi
# The public side only, for the record and the recorder (no seed).
python3 -I -c "import json,sys; json.dump([{k: v for k, v in x.items() if k != 'seed'} for x in json.load(open(sys.argv[1]))], open(sys.argv[2], 'w'), indent=1)" "$KEYS/keys.json" "$OUT/validator-keys.json"
VALIDATORS=$(python3 -I -c "import json,sys; print('\n'.join(k['public'] for k in json.load(open(sys.argv[1]))))" "$KEYS/keys.json")

# write_cfg N f|s [features] [noqf]: f = a Falcon validator key, s = secp256k1; features = [features] QuantumFalcon;
# noqf = QuantumFalcon not voted (so not in genesis). Every key is on every node's [validators] list.
write_cfg() {
  local D=$RUN/n$1 SEED TYPE
  mkdir -p "$D/db"
  SEED=$(python3 -I -c "import json,sys; print(next(k['seed'] for k in json.load(open(sys.argv[1])) if k['name']==sys.argv[2]))" "$KEYS/keys.json" "n$1$2")
  [ "$2" = f ] && TYPE=falcon || TYPE=secp256k1
  {
    printf '[server]\nport_peer\nport_rpc\nport_ws\n\n'
    printf '[port_peer]\nport = 1591%s\nip = 127.0.0.1\nprotocol = peer\n\n' $1
    printf '[port_rpc]\nport = 1592%s\nip = 127.0.0.1\nadmin = 127.0.0.1\nprotocol = http\n\n' $1
    printf '[port_ws]\nport = 1593%s\nip = 127.0.0.1\nadmin = 127.0.0.1\nprotocol = ws\n\n' $1
    printf '[network_id]\n%s\n\n[peer_private]\n1\n\n[ips_fixed]\n' $NETWORK_ID
    for m in 1 2 3; do [ $m != $1 ] && printf '127.0.0.1 1591%s\n' $m; done
    printf '\n[node_size]\ntiny\n\n[node_db]\ntype=NuDB\npath=%s/db/nudb\n\n[database_path]\n%s/db\n\n' "$D" "$D"
    printf '[debug_logfile]\n%s/debug.log\n\n' "$D"
    printf '[validator_key_type]\n%s\n\n[validation_seed]\n%s\n\n' $TYPE "$SEED"
    printf '[validators]\n%s\n' "$VALIDATORS"
    [ "${3:-}" = features ] && printf '\n[features]\nQuantumFalcon\n'
    [ "${4:-}" = noqf ] || printf '\n[amendments]\n%s QuantumFalcon\n' $QF_ID
    printf '\n[ssl_verify]\n0\n'
  } > "$D/xrpld.cfg"
  chmod 600 "$D/xrpld.cfg"
}

# The listener: listen LABEL ARGS...; its exit code is returned.
listen() { local label=$1; shift
  echo "== listener: $label ($*)"
  "$LISTENER" --peer 127.0.0.1:15911 --network-id $NETWORK_ID --algo falcon --out "$OUT/pq-peer-capture-$label.json" "$@" \
    > "$OUT/listener-$label.log" 2>&1
  local rc=$?
  grep -h -E "^connected|refused|^  (ok|FAIL)|^  (proposal|validation) |^PASS|^FAIL" "$OUT/listener-$label.log" | cut -c1-200 | sed 's/^/   /'
  echo "   listener exit: $rc"; return $rc; }

# The validated ledgers behind the listener's validations (hash and the validated flag, from n1), for the vectors.
ledgers_of() {
  python3 -I - "$OUT/pq-peer-capture-$1.json" > "$OUT/validated-ledgers-$1.json" <<'PY'
import json, sys, urllib.request
rec = json.load(open(sys.argv[1]))
out = []
for seq in sorted({v["ledger_seq"] for v in rec.get("validations", []) if v.get("ledger_seq")}):
    req = urllib.request.Request("http://127.0.0.1:15921", json.dumps({"method": "ledger", "params": [{"ledger_index": seq}]}).encode())
    r = json.load(urllib.request.urlopen(req, timeout=5))["result"]
    out.append({"ledger_index": seq, "ledger_hash": r.get("ledger_hash") or r.get("ledger", {}).get("ledger_hash"), "validated": r.get("validated")})
json.dump(out, sys.stdout, indent=1)
PY
}

capture() {
  "$NODE" "$P/capture.cjs" --ws 15931 --rpc 15921,15922,15923 --ledgers "$LEDGERS" --network-id $NETWORK_ID \
    --keys "$OUT/validator-keys.json" --expect n1f,n2f,n3f --amendment QuantumFalcon --key-chars 1232 --key-prefix hf \
    --sig-bytes 666 --algo Falcon-512 \
    --what "Private 3-validator network of Falcon-512 validators ($MODE); XRPLF xrpld xrplf/alphanet-uov-falcon @8b755aec22" \
    --out "$OUT/privnet-capture-$1.json" 2>&1 | tee "$OUT/capture-$1.log" | sed 's/^/   /'
  return ${PIPESTATUS[0]}; }

rc=0
rm -rf "$RUN"; mkdir -p "$RUN"
if [ "$MODE" = fresh ]; then
  echo "== F. a brand-new all-Falcon network: QuantumFalcon in genesis and [features] QuantumFalcon in every config"
  for n in 1 2 3; do write_cfg $n f features; start_node $n --start; done
  for n in 1 2 3; do wait_up 1592$n ${PID[$n]} || { echo "n$n did not start"; tail -20 "$RUN/n$n/stdout.log" | cut -c1-200; exit 5; }; done
  echo "   sockets at start (expect only 127.0.0.1):"; sockets | tee "$OUT/sockets-before.txt" | sed 's/^/     /'
  OK=1; for n in 1 2 3; do wait_state $n proposing 5 300 || OK=0; done
  for n in 1 2 3; do node_keys $n; done
  echo "   QuantumFalcon enabled (n1): $(feature 1); n1 trusts $(trusted 1)"
  [ $OK = 1 ] || { echo "   the fresh all-Falcon network did NOT form"; for n in 1 2 3; do loglines $n; done; exit 6; }
  capture fresh || rc=7
  listen fresh-quantum-falcon-off --quantum-falcon off --expect-refused --secs 10 || rc=8
  listen fresh --secs "$SECS" --want-pq-identity || rc=8
  ledgers_of fresh
  sockets > "$OUT/sockets-after.txt"
  for n in 1 2 3; do loglines $n; done
elif [ "$MODE" = rolling ]; then
  echo "== A. three secp256k1 validators from one genesis ledger (QuantumFalcon voted in)"
  for n in 1 2 3; do write_cfg $n s; start_node $n --start; done
  for n in 1 2 3; do wait_up 1592$n ${PID[$n]} || { echo "n$n did not start"; exit 5; }; done
  echo "   sockets at start (expect only 127.0.0.1):"; sockets | tee "$OUT/sockets-before.txt" | sed 's/^/     /'
  for n in 1 2 3; do wait_state $n proposing 5 240 || exit 6; done
  echo "   QuantumFalcon enabled in the validated ledger: $(feature 1)"
  echo "== B. switch each validator to its Falcon key (peer identities stay secp256k1)"
  for n in 1 2; do
    read -r _ _ seq < <(info 3)
    stop_node $n; write_cfg $n f; start_node $n ""
    wait_up 1592$n ${PID[$n]} || { echo "n$n did not restart"; exit 7; }
    wait_state $n proposing $(( seq + 3 )) 300 || { loglines $n; exit 7; }
  done
  read -r _ _ seq < <(info 1)
  stop_node 3; write_cfg 3 f; start_node 3 ""; wait_up 15923 ${PID[3]} || exit 7
  echo "   B3: n3 switched last, no [features] QuantumFalcon:"
  if wait_state 3 proposing $(( seq + 3 )) 120; then B3=ok; else B3=stuck; loglines 3; fi
  echo "   -> B3: $B3"
  stop_node 3; write_cfg 3 f features; start_node 3 ""; wait_up 15923 ${PID[3]} || exit 7
  read -r _ _ seq < <(info 1)
  echo "   B3f: n3 switched last, with [features] QuantumFalcon:"
  wait_state 3 proposing $(( seq + 3 )) 240 || { loglines 3; exit 7; }
  for n in 1 2 3; do node_keys $n; done
  echo "== C. record $LEDGERS validated ledgers of the all-Falcon network"
  capture rolling || rc=7
  listen rolling-quantum-falcon-off --quantum-falcon off --secs "$SECS" || rc=8
  listen rolling --secs "$SECS" || rc=8
  ledgers_of rolling
  sockets > "$OUT/sockets-after.txt"
  for n in 1 2 3; do loglines $n; done
else
  echo "== X1. a brand-new all-Falcon network WITHOUT QuantumFalcon (not in genesis, no [features]), 90 s"
  for n in 1 2 3; do write_cfg $n f "" noqf; start_node $n --start; done
  for n in 1 2 3; do wait_up 1592$n ${PID[$n]} || { echo "n$n did not start"; tail -20 "$RUN/n$n/stdout.log" | cut -c1-200; exit 5; }; done
  echo "   sockets at start (expect only 127.0.0.1):"; sockets | tee "$OUT/sockets-before.txt" | sed 's/^/     /'
  sleep 90
  for n in 1 2 3; do read -r st peers seq < <(info $n); echo "   n$n: $st, $peers peers, validated $seq"; node_keys $n; done
  echo "   QuantumFalcon enabled (n1): $(feature 1); n1 trusts $(trusted 1)"
  for n in 1 2 3; do loglines $n; done
  listen off-fresh --quantum-falcon off --expect-refused --secs 10 || rc=8
  sockets > "$OUT/sockets-after.txt"
  for n in 1 2 3; do stop_node $n; done
  mv "$RUN" "$RUN-x1"; mkdir -p "$RUN"
  echo "== X2. three secp256k1 validators WITHOUT QuantumFalcon; then n1 switches to its Falcon key"
  for n in 1 2 3; do write_cfg $n s "" noqf; start_node $n --start; done
  for n in 1 2 3; do wait_up 1592$n ${PID[$n]} || { echo "n$n did not start"; exit 5; }; done
  for n in 1 2 3; do wait_state $n proposing 5 240 || exit 6; done
  echo "   QuantumFalcon enabled: $(feature 1)"
  read -r _ _ seq < <(info 2)
  stop_node 1; write_cfg 1 f "" noqf; start_node 1 ""; wait_up 15921 ${PID[1]} || exit 7
  echo "   X2a: n1 on its Falcon key, no [features], 90 s:"
  wait_state 1 proposing $(( seq + 3 )) 90 || true
  read -r st peers seq1 < <(info 1); read -r _ _ seq2 < <(info 2); echo "   n1: $st, $peers peers, validated $seq1; n2 validated $seq2"
  node_keys 1; echo "   n2 trusts $(trusted 2)"; loglines 1
  listen off-rolling-n1 --quantum-falcon off --secs 30 --expect-no-falcon || rc=8
  stop_node 1; write_cfg 1 f features noqf; start_node 1 ""; wait_up 15921 ${PID[1]} || exit 7
  read -r _ _ seq < <(info 2)
  echo "   X2b: n1 on its Falcon key WITH [features] QuantumFalcon (genesis still without it), 90 s:"
  wait_state 1 proposing $(( seq + 3 )) 90 || true
  read -r st peers seq1 < <(info 1); echo "   n1: $st, $peers peers, validated $seq1"; loglines 1
  read -r _ _ before < <(info 3)
  stop_node 2; write_cfg 2 f "" noqf; start_node 2 ""; wait_up 15922 ${PID[2]} || exit 7
  echo "   X2c: n2 switches too (only n3 still signs, quorum 2), 60 s:"
  sleep 60
  read -r st3 _ after < <(info 3); echo "   n3: $st3, validated $before -> $after"; loglines 2
  sockets >> "$OUT/sockets-after.txt"
fi

if nonlocal "$OUT/sockets-before.txt" "$OUT/sockets-after.txt"; then echo "NON-LOCAL SOCKET SEEN"; rc=9; fi
cp "$RUN"/n1/xrpld.cfg "$OUT/n1-xrpld.cfg.redacted" 2>/dev/null && sed -i -E '/^\[validation_seed\]/{n;s/.*/<redacted>/}' "$OUT/n1-xrpld.cfg.redacted"
echo "== falcon $MODE rc $rc, out $OUT"
exit $rc
