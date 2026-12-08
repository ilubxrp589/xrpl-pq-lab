#!/usr/bin/env bash
# UOV on a private network (2026-12-08): three XRPLF xrpld validators of xrplf/alphanet-uov-falcon @8b755aec22 (the
# post-quantum code AlphaNet runs) whose signing keys are UOV, from validator tokens that carry UOV manifests
# ([validator_token] + [validator_ephemeral_key_type] uov), and the engine's listen-only peer (examples/pq_peer_listen.rs
# of the validator's branch pq/algorithms, feature pq, --algo uov) checking every UOV proposal and validation.
#   on   a brand-new network: QuantumUOV and OnChainManifests voted into genesis, [features] QuantumUOV. Then the setup
#        AlphaNet's rules want on the ledger (uov_onchain.py): the masters' accounts funded and the three manifests put
#        on the ledger (SetManifest 253). The listener, which holds the three manifests (--manifests): every UOV
#        proposal and validation Valid, a flipped byte Invalid, a missing manifest Unsupported; with QuantumUOV off, all
#        Unsupported.
#   off  what xrpld does WITHOUT QuantumUOV: (1) nothing in genesis, no [features]; (2) QuantumUOV and OnChainManifests
#        in genesis but no [features] (a node with no validated ledger judges by its config). No transaction.
# n1's master key is UOV too (the validator is named by its 33-byte F2 reference); n2's is Ed25519, n3's secp256k1.
# Peer identities stay secp256k1: UOV has no base58 form, so it is never a node identity.
# Localhost only, as run.sh: every port on 127.0.0.1, [peer_private] 1, [ips_fixed] = the other local nodes,
# network_id 24199; sockets recorded before and after. Never leaves anything running. Hold the build machine's shared
# lock for the whole run, nodes included:
#   LOCK=<the shared lock file> bash ~/pq-work/privnet/with-lock.sh bash ~/pq-work/privnet/uov.sh on|off
# Needs ~/pq-work/privnet/bin/pq_peer_listen_uov (pq/algorithms, feature pq) and bin/pq_referee_algos (the SDK branch
# pq/algorithms). Seeds and tokens stay in ~/pq-work/privnet/uov-keys (mode 700); no file this writes elsewhere holds one
# (the node configs, which do, are mode 600 and copied out only with the token redacted).
set -uo pipefail
MODE=${1:-on}
case "$MODE" in on|off) ;; *) echo "mode is on or off"; exit 2 ;; esac
P=$HOME/pq-work/privnet
XRPLD=${XRPLD:-$HOME/pq-work/bin/xrpld-auf-8b755ae}
LISTENER=$P/bin/pq_peer_listen_uov
REFEREE=$P/bin/pq_referee_algos
KEYS=$P/uov-keys
RUN=$P/uov-run-$MODE
DATE=$(date +%Y-%m-%d)
STAMP=$(date +%Y-%m-%d-%H%M)
OUT=$P/uov-out/$STAMP-$MODE
SECS=${SECS:-60}
NETWORK_ID=24199
QU_ID=B397C96A6B1C48824278F0D850D0A8C28CFDCFB0C6CB1225E29B2853674D542C
OCM_ID=68348F3451254D4AB206603B962241ADCFC1B22E945B59B5474F5DFBE3A5DE7C
declare -A PID

for port in 15911 15912 15913 15921 15922 15923 15931 15932 15933; do
  ss -ltn | grep -q ":$port " && { echo "port $port already in use, refusing"; exit 2; }
done
for b in "$XRPLD" "$LISTENER" "$REFEREE"; do [ -x "$b" ] || { echo "missing $b"; exit 2; }; done
stop_all() { for p in "${PID[@]}"; do kill "$p" 2>/dev/null; done; sleep 5
             for p in "${PID[@]}"; do kill -9 "$p" 2>/dev/null; done; }
trap 'stop_all; echo "all xrpld stopped"' EXIT
rpc() { curl -s -m 10 -d "$2" "http://127.0.0.1:$1"; }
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
# What a node's log says about UOV keys (AUF's own words).
loglines() { local f=$RUN/n$1/debug.log
  echo "n$1 log: $(grep -c 'waits for QuantumUOV' "$f") x 'Not validating: … waits for QuantumUOV' (AUF's signing gate)," \
       "$(grep -c 'uov reference before featureQuantumUOV' "$f") x 'Validation: uov reference before featureQuantumUOV'," \
       "$(grep -c 'Proposal: malformed' "$f") x 'Proposal: malformed', $(grep -c 'no current manifest for the uov reference' "$f") x 'no current manifest for the uov reference'," \
       "$(grep -c 'Not validating incompatible' "$f") x 'Not validating incompatible …', $(grep -c -E ':ERR|:FTL' "$f") ERR/FTL"
  grep -h -o -E 'Not validating: the [A-Za-z]+ validator key [A-F0-9a-zA-Z]+ waits for [A-Za-z]+' "$f" 2>/dev/null | sed -E 's/(key )([A-Za-z0-9]{4})[A-Za-z0-9]+/\1\2…/' | sort | uniq -c | head -3 | sed 's/^/      /'; }
node_keys() { rpc 1592$1 '{"method":"server_info"}' | python3 -I -c 'import json,sys
i=json.load(sys.stdin)["result"]["info"]; v=i.get("pubkey_validator","")
print("   n'$1':", i.get("server_state"), "| identity", len(i.get("pubkey_node","")), "chars", i.get("pubkey_node","")[:1] + "… | validator key", len(v), "chars", v[:6] + "…")'; }
feature() { rpc 1592$1 "{\"method\":\"feature\",\"params\":[{\"feature\":\"$2\"}]}" | python3 -I -c 'import json,sys
r=json.load(sys.stdin)["result"]; print(next((v.get("enabled") for v in r.values() if isinstance(v,dict) and v.get("name")==sys.argv[1]), None))' "$2"; }
trusted() { rpc 1592$1 '{"method":"validators"}' | python3 -I -c 'import json,sys
r=json.load(sys.stdin)["result"]; t=r.get("trusted_validator_keys") or []
print(len(t), "trusted:", ", ".join(f"{k[:6]}… ({len(k)} chars)" for k in t))'; }

mkdir -p "$OUT"
echo "== uov $STAMP, mode $MODE"
echo "   xrpld $("$XRPLD" --version 2>/dev/null | head -1), sha256 $(sha256sum "$XRPLD" | cut -c1-16)…"
echo "   pq_peer_listen_uov sha256 $(sha256sum "$LISTENER" | cut -c1-16)…; pq_referee_algos sha256 $(sha256sum "$REFEREE" | cut -c1-16)…"

# Keys, made once and reused by every mode: three throwaway validators (uov_keys.py).
if [ ! -s "$KEYS/keys.json" ]; then
  echo "== validator keys and tokens (pq_referee uov-keygen, keys-as, uov-manifest)"
  python3 -I "$P/uov_keys.py" "$REFEREE" "$KEYS" | sed 's/^/   /' || exit 4
fi
cp "$KEYS/public.json" "$OUT/validator-keys.json"
cp "$KEYS/manifests.hex" "$OUT/manifests.hex"

# write_cfg N [features] [genesis]: features = [features] QuantumUOV; genesis = QuantumUOV and OnChainManifests voted
# (so in the genesis ledger). Every validator is on every node's [validators] list: a UOV master by its 66-hex F2
# reference, a classic master by its base58 node key.
write_cfg() {
  local D=$RUN/n$1
  mkdir -p "$D/db"
  {
    printf '[server]\nport_peer\nport_rpc\nport_ws\n\n'
    printf '[port_peer]\nport = 1591%s\nip = 127.0.0.1\nprotocol = peer\n\n' $1
    printf '[port_rpc]\nport = 1592%s\nip = 127.0.0.1\nadmin = 127.0.0.1\nprotocol = http\n\n' $1
    printf '[port_ws]\nport = 1593%s\nip = 127.0.0.1\nadmin = 127.0.0.1\nprotocol = ws\n\n' $1
    printf '[network_id]\n%s\n\n[peer_private]\n1\n\n[ips_fixed]\n' $NETWORK_ID
    for m in 1 2 3; do [ $m != $1 ] && printf '127.0.0.1 1591%s\n' $m; done
    printf '\n[node_size]\ntiny\n\n[node_db]\ntype=NuDB\npath=%s/db/nudb\n\n[database_path]\n%s/db\n\n' "$D" "$D"
    printf '[debug_logfile]\n%s/debug.log\n\n' "$D"
    printf '[validator_token]\n'
    python3 -I -c 'import json,sys,textwrap
k=next(v for v in json.load(open(sys.argv[1])) if v["name"]==sys.argv[2]); print("\n".join(textwrap.wrap(k["token"], 72)))' "$KEYS/keys.json" "n$1"
    printf '\n[validator_ephemeral_key_type]\nuov\n\n[validators]\n'
    python3 -I -c 'import json,sys; print("\n".join(v["master_config"] for v in json.load(open(sys.argv[1]))))' "$KEYS/public.json"
    [ "${2:-}" = features ] && printf '\n[features]\nQuantumUOV\n'
    [ "${3:-}" = genesis ] && printf '\n[amendments]\n%s QuantumUOV\n%s OnChainManifests\n' $QU_ID $OCM_ID
    printf '\n[ssl_verify]\n0\n'
  } > "$D/xrpld.cfg"
  chmod 600 "$D/xrpld.cfg"
}

# The listener: listen LABEL ARGS...; its exit code is returned.
listen() { local label=$1; shift
  echo "== listener: $label ($*)"
  "$LISTENER" --peer 127.0.0.1:15911 --network-id $NETWORK_ID --algo uov --out "$OUT/pq-peer-capture-$label.json" "$@" \
    > "$OUT/listener-$label.log" 2>&1
  local rc=$?
  grep -h -E "^manifest|^validator references|^connected|^  (ok|FAIL)|^  (proposal|validation) |^PASS|^FAIL|Error" "$OUT/listener-$label.log" | cut -c1-220 | sed 's/^/   /'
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

rc=0
rm -rf "$RUN"; mkdir -p "$RUN"
if [ "$MODE" = on ]; then
  echo "== U1. a brand-new network of UOV validators: QuantumUOV and OnChainManifests in genesis, [features] QuantumUOV"
  for n in 1 2 3; do write_cfg $n features genesis; start_node $n --start; done
  for n in 1 2 3; do wait_up 1592$n ${PID[$n]} || { echo "n$n did not start"; tail -20 "$RUN/n$n/stdout.log" | cut -c1-200; exit 5; }; done
  echo "   sockets at start (expect only 127.0.0.1):"; sockets | tee "$OUT/sockets-before.txt" | sed 's/^/     /'
  OK=1; for n in 1 2 3; do wait_state $n proposing 5 300 || OK=0; done
  for n in 1 2 3; do node_keys $n; done
  echo "   QuantumUOV enabled (n1): $(feature 1 QuantumUOV); OnChainManifests: $(feature 1 OnChainManifests); n1 trusts $(trusted 1)"
  [ $OK = 1 ] || { echo "   the network of UOV validators did NOT form"; for n in 1 2 3; do loglines $n; done; exit 6; }
  listen on-quantum-uov-off --quantum-uov off --manifests "$OUT/manifests.hex" --secs 20 || rc=8
  listen on --manifests "$OUT/manifests.hex" --secs "$SECS" || rc=8
  ledgers_of on
  echo "== U2. the manifests on the ledger (AlphaNet's rule): fund the masters' accounts, then SetManifest 253 for each"
  python3 -I "$P/uov_onchain.py" "$KEYS" "$OUT" "$DATE" uov 2>&1 | sed 's/^/   /'; [ "${PIPESTATUS[0]}" = 0 ] || rc=9
  for n in 1 2 3; do read -r st peers seq < <(info $n); echo "   n$n: $st, $peers peers, validated $seq"; done
  listen on-after-setmanifest --manifests "$OUT/manifests.hex" --secs 30 || rc=8
  ledgers_of on-after-setmanifest
  sockets > "$OUT/sockets-after.txt"
  for n in 1 2 3; do loglines $n; done
else
  echo "== X1. a brand-new network of UOV validators WITHOUT QuantumUOV (not in genesis, no [features]), 90 s"
  for n in 1 2 3; do write_cfg $n; start_node $n --start; done
  for n in 1 2 3; do wait_up 1592$n ${PID[$n]} || { echo "n$n did not start"; tail -20 "$RUN/n$n/stdout.log" | cut -c1-200; exit 5; }; done
  echo "   sockets at start (expect only 127.0.0.1):"; sockets | tee "$OUT/sockets-before.txt" | sed 's/^/     /'
  sleep 90
  for n in 1 2 3; do read -r st peers seq < <(info $n); echo "   n$n: $st, $peers peers, validated $seq"; node_keys $n; done
  echo "   QuantumUOV enabled (n1): $(feature 1 QuantumUOV); n1 trusts $(trusted 1)"
  for n in 1 2 3; do loglines $n; done
  listen off-x1 --quantum-uov off --manifests "$OUT/manifests.hex" --secs 30 --expect-no-uov || rc=8
  sockets > "$OUT/sockets-after.txt"
  for n in 1 2 3; do stop_node $n; done
  mv "$RUN" "$RUN-x1"; mkdir -p "$RUN"
  echo "== X2. QuantumUOV and OnChainManifests voted into genesis, but no [features] QuantumUOV, 90 s"
  for n in 1 2 3; do write_cfg $n "" genesis; start_node $n --start; done
  for n in 1 2 3; do wait_up 1592$n ${PID[$n]} || { echo "n$n did not start"; exit 5; }; done
  sleep 90
  for n in 1 2 3; do read -r st peers seq < <(info $n); echo "   n$n: $st, $peers peers, validated $seq"; node_keys $n; done
  echo "   QuantumUOV enabled (n1, its open ledger): $(feature 1 QuantumUOV); n1 trusts $(trusted 1)"
  for n in 1 2 3; do loglines $n; done
  listen off-x2 --manifests "$OUT/manifests.hex" --secs 30 || true
  sockets >> "$OUT/sockets-after.txt"
fi

if nonlocal "$OUT/sockets-before.txt" "$OUT/sockets-after.txt"; then echo "NON-LOCAL SOCKET SEEN"; rc=10; fi
for d in "$RUN" "$RUN-x1"; do
  [ -f "$d/n1/xrpld.cfg" ] && python3 -I -c '
import re,sys
s=open(sys.argv[1]).read()
s=re.sub(r"(\[validator_token\]\n)(?:[A-Za-z0-9+/=]+\n)+", r"\1<redacted: the validator token>\n", s)
open(sys.argv[2],"w").write(s)' "$d/n1/xrpld.cfg" "$OUT/n1-xrpld.cfg.$(basename $d).redacted"
done
echo "== uov $MODE rc $rc, out $OUT"
exit $rc
