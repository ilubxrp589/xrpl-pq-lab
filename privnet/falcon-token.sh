#!/usr/bin/env bash
# Falcon validators on VALIDATOR TOKENS (2026-12-09): does a network with QuantumFalcon alone accept its validators'
# Falcon manifests from peers? Three XRPLF xrpld validators of xrplf/alphanet-uov-falcon @8b755aec22 (the code AlphaNet
# runs), each from a [validator_token] that carries a Falcon/Falcon manifest (3,144 bytes; master and signing key both
# Falcon-512), made by our SDK's pq_referee (falcon-validator-token). [validators] lists the three Falcon masters.
# AUF parses a PEER's manifest within maxManifestBytes(validated rules) = 96,000 with QuantumUOV, 7,616 with Quantum,
# else 358 (Manifest.cpp:276-282, OverlayImpl.cpp:705-711 @8b755aec22), so with QuantumFalcon alone a Falcon manifest
# from a peer would not parse, its validator's signing key would never map to its listed master, and no ledger would
# validate. A node's own token manifest is parsed with the 96,000 default (ValidatorKeys.cpp:165).
#   qf          QuantumFalcon voted into genesis + [features] QuantumFalcon: the case in question
#   qf-uov      control: QuantumUOV as well (genesis + [features])
#   qf-quantum  control: Quantum as well (genesis + [features])
#   qf-seed     control: QuantumFalcon alone, but each node signs with its master key from [validation_seed]: no
#               manifest at all (the 12-08 fresh Falcon run, with these keys)
#   all         the four, in this order
# Each mode: a brand-new network (--start), up to WAIT s for all three to be proposing with validated >= 3, then
# propobs.py for OBS s and falcon_token_state.py (trust, the manifest RPC, log lines); then every node is stopped.
# Localhost only, as run.sh: every port on 127.0.0.1, [peer_private] 1, [ips_fixed] = the other local nodes, network_id
# 24199; sockets recorded before and after. Never leaves anything running. Submits no transaction. Hold the build
# machine's shared lock for the whole run, nodes included:
#   LOCK=<the shared lock file> bash ~/pq-work/privnet/with-lock.sh bash ~/pq-work/privnet/falcon-token.sh all
# Seeds and tokens stay in ~/pq-work/privnet/falcon-token-keys (mode 700); no file this writes elsewhere holds one
# (the node configs, which do, are mode 600 and copied out only with the token or seed redacted).
set -uo pipefail
MODES=${1:-all}
[ "$MODES" = all ] && MODES="qf qf-uov qf-quantum qf-seed"
for m in $MODES; do case "$m" in qf|qf-uov|qf-quantum|qf-seed) ;; *) echo "mode: qf, qf-uov, qf-quantum, qf-seed or all"; exit 2 ;; esac; done
P=$HOME/pq-work/privnet
XRPLD=${XRPLD:-$HOME/pq-work/bin/xrpld-auf-8b755ae}
REFEREE=${REFEREE:-$P/bin/pq_referee_algos}
KEYS=$P/falcon-token-keys
STAMP=$(date +%Y-%m-%d-%H%M)
OUTROOT=$P/falcon-token-out/$STAMP
WAIT=${WAIT:-150}
OBS=${OBS:-60}
NETWORK_ID=24199
QF_ID=8D0892BD662880DCB4ADA5A4B5D42C8CB6773E9C2A88FBBE63CBAC55B8CDA72D
QU_ID=B397C96A6B1C48824278F0D850D0A8C28CFDCFB0C6CB1225E29B2853674D542C
Q_ID=8BDE7A46A94C208C968B694659D99F89D5552A1F89F1879B7315AF2ADB3F390B
declare -A PID

for port in 15911 15912 15913 15921 15922 15923 15931 15932 15933; do
  ss -ltn | grep -q ":$port " && { echo "port $port already in use, refusing"; exit 2; }
done
for b in "$XRPLD" "$REFEREE"; do [ -x "$b" ] || { echo "missing $b"; exit 2; }; done
stop_all() { for p in "${PID[@]}"; do kill "$p" 2>/dev/null; done; sleep 5
             for p in "${PID[@]}"; do kill -9 "$p" 2>/dev/null; done; PID=(); }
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
sockets() { for p in "${PID[@]}"; do ss -tunap 2>/dev/null | grep "pid=$p,"; done; }
nonlocal() { grep -v -E '127\.0\.0\.1:[0-9]+ +(127\.0\.0\.1:[0-9]+|0\.0\.0\.0:\*|\*:\*)' "$@" | grep -q .; }

mkdir -p "$OUTROOT" "$KEYS"; chmod 700 "$KEYS"
echo "== falcon-token $STAMP, modes: $MODES"
echo "   xrpld $("$XRPLD" --version 2>/dev/null | head -1), sha256 $(sha256sum "$XRPLD" | cut -c1-16)…"
echo "   pq_referee_algos sha256 $(sha256sum "$REFEREE" | cut -c1-16)…"

# Keys, made once: for each validator a Falcon master seed and a Falcon signing seed (pq_referee falcon-keygen), and a
# validator token whose manifest (sequence 1) the master signs for the signing key (falcon-validator-token).
if [ ! -s "$KEYS/keys.json" ]; then
  echo "== validator keys and tokens (pq_referee falcon-keygen, falcon-validator-token)"
  python3 -I - "$REFEREE" "$KEYS" <<'PY' || exit 4
import json, subprocess, sys
ref, d = sys.argv[1], sys.argv[2]
run = lambda *a: json.loads(subprocess.run([ref, *a], check=True, capture_output=True, text=True).stdout)
out = []
for n in (1, 2, 3):
    ms, ss = run("falcon-keygen")["seed"], run("falcon-keygen")["seed"]
    t = run("falcon-validator-token", ms, "falcon", ss, "1")
    assert t["verify"] is True and t["manifest_len"] == 3144 and t["validator_key_type"] == "falcon", t.get("manifest_len")
    assert t["master"]["public_key_len"] == 897 and t["signing"]["public_key_len"] == 897
    out.append({"name": f"n{n}", "master_seed": ms, "signing_seed": ss, "token": t["validator_token"],
                "master_node_public": t["master"]["node_public"], "signing_node_public": t["signing"]["node_public"],
                "manifest": t["manifest"], "manifest_len": t["manifest_len"]})
json.dump(out, open(f"{d}/keys.json", "w"))
print("   " + ", ".join(f"{k['name']}: master {k['master_node_public'][:6]}… signing {k['signing_node_public'][:6]}…, manifest {k['manifest_len']} bytes" for k in out))
PY
fi
# The public side only (no seed, no token), for the record.
python3 -I -c "import json,sys; json.dump([{k: v for k, v in x.items() if k not in ('master_seed', 'signing_seed', 'token')} for x in json.load(open(sys.argv[1]))], open(sys.argv[2], 'w'), indent=1)" "$KEYS/keys.json" "$OUTROOT/validator-keys.json"

# write_cfg RUN N MODE
write_cfg() {
  local RUN=$1 n=$2 mode=$3 D=$1/n$2
  mkdir -p "$D/db"
  {
    printf '[server]\nport_peer\nport_rpc\nport_ws\n\n'
    printf '[port_peer]\nport = 1591%s\nip = 127.0.0.1\nprotocol = peer\n\n' $n
    printf '[port_rpc]\nport = 1592%s\nip = 127.0.0.1\nadmin = 127.0.0.1\nprotocol = http\n\n' $n
    printf '[port_ws]\nport = 1593%s\nip = 127.0.0.1\nadmin = 127.0.0.1\nprotocol = ws\n\n' $n
    printf '[network_id]\n%s\n\n[peer_private]\n1\n\n[ips_fixed]\n' $NETWORK_ID
    for m in 1 2 3; do [ $m != $n ] && printf '127.0.0.1 1591%s\n' $m; done
    printf '\n[node_size]\ntiny\n\n[node_db]\ntype=NuDB\npath=%s/db/nudb\n\n[database_path]\n%s/db\n\n' "$D" "$D"
    printf '[debug_logfile]\n%s/debug.log\n\n' "$D"
    printf '[validator_key_type]\nfalcon\n\n'
    if [ "$mode" = qf-seed ]; then
      printf '[validation_seed]\n'
      python3 -I -c 'import json,sys; print(next(v["master_seed"] for v in json.load(open(sys.argv[1])) if v["name"]==sys.argv[2]))' "$KEYS/keys.json" "n$n"
    else
      printf '[validator_token]\n'
      python3 -I -c 'import json,sys,textwrap
k=next(v for v in json.load(open(sys.argv[1])) if v["name"]==sys.argv[2]); print("\n".join(textwrap.wrap(k["token"], 72)))' "$KEYS/keys.json" "n$n"
    fi
    printf '\n[validators]\n'
    python3 -I -c 'import json,sys; print("\n".join(v["master_node_public"] for v in json.load(open(sys.argv[1]))))' "$KEYS/keys.json"
    printf '\n[features]\nQuantumFalcon\n'
    [ "$mode" = qf-uov ] && printf 'QuantumUOV\n'
    [ "$mode" = qf-quantum ] && printf 'Quantum\n'
    printf '\n[amendments]\n%s QuantumFalcon\n' $QF_ID
    [ "$mode" = qf-uov ] && printf '%s QuantumUOV\n' $QU_ID
    [ "$mode" = qf-quantum ] && printf '%s Quantum\n' $Q_ID
    printf '\n[ssl_verify]\n0\n'
  } > "$D/xrpld.cfg"
  chmod 600 "$D/xrpld.cfg"
}

rc=0
for MODE in $MODES; do
  RUN=$P/falcon-token-run-$MODE; OUT=$OUTROOT/$MODE
  rm -rf "$RUN"; mkdir -p "$RUN" "$OUT"
  echo "== $MODE: a brand-new network of three Falcon validators ($( [ $MODE = qf-seed ] && echo '[validation_seed], no manifest' || echo 'validator tokens, Falcon/Falcon manifests'))"
  for n in 1 2 3; do write_cfg "$RUN" $n $MODE; "$XRPLD" --conf "$RUN/n$n/xrpld.cfg" --quorum 2 --start >> "$RUN/n$n/stdout.log" 2>&1 & PID[$n]=$!; done
  for n in 1 2 3; do wait_up 1592$n ${PID[$n]} || { echo "n$n did not start"; tail -20 "$RUN/n$n/stdout.log" | cut -c1-200; exit 5; }; done
  T0=$(date +%s)
  echo "   started $(date -u +%H:%M:%SZ); sockets at start (expect only 127.0.0.1):"; sockets | tee "$OUT/sockets-before.txt" | sed 's/^/     /'
  FORMED=""
  for i in $(seq 1 "$WAIT"); do
    ok=1; for n in 1 2 3; do read -r st _ seq < <(info $n); { [ "$st" = proposing ] && [ "$seq" -ge 3 ]; } || ok=0; done
    [ $ok = 1 ] && { FORMED=$(( $(date +%s) - T0 )); break; }
    sleep 1
  done
  for n in 1 2 3; do read -r st peers seq < <(info $n); echo "   n$n: $st, $peers peers, validated $seq"; done
  if [ -n "$FORMED" ]; then echo "   -> $MODE: FORMED in ${FORMED}s (all three proposing, validated >= 3)"; else echo "   -> $MODE: NOT formed in ${WAIT}s"; fi
  echo "$MODE formed=${FORMED:-no} wait=$WAIT" > "$OUT/formed.txt"
  python3 -I "$P/propobs.py" --rpc 15921,15922,15923 --logdir "$RUN" --secs "$OBS" --label "falcon-token-$MODE" --out "$OUT/propobs.json"
  echo "   state after $(( $(date +%s) - T0 ))s:"
  python3 -I "$P/falcon_token_state.py" "$OUTROOT/validator-keys.json" "$RUN" "$OUT/state.json"
  sockets > "$OUT/sockets-after.txt"
  if nonlocal "$OUT/sockets-before.txt" "$OUT/sockets-after.txt"; then echo "NON-LOCAL SOCKET SEEN"; rc=10; fi
  stop_all
  for n in 1 2 3; do
    cp "$RUN/n$n/debug.log" "$OUT/n$n-debug.log"
    python3 -I -c '
import re,sys
s=open(sys.argv[1]).read()
s=re.sub(r"(\[validator_token\]\n)(?:[A-Za-z0-9+/=]+\n)+", r"\1<redacted: the validator token>\n", s)
s=re.sub(r"(\[validation_seed\]\n)[^\n]+\n", r"\1<redacted: the seed>\n", s)
open(sys.argv[2],"w").write(s)' "$RUN/n$n/xrpld.cfg" "$OUT/n$n-xrpld.cfg.redacted"
  done
  pgrep -f "[x]rpld-auf-8b755ae --conf $RUN" >/dev/null && { echo "an xrpld of $MODE is still running"; exit 11; }
done
echo "== falcon-token rc $rc, out $OUTROOT"
exit $rc
