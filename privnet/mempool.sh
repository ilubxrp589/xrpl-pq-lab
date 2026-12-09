#!/usr/bin/env bash
# The mempool drill (2026-12-08): a private network of three XRPLF xrpld validators of xrplf/alphanet-uov-falcon
# @8b755aec22 (the code AlphaNet runs), then mempool_drill.py: every post-quantum algorithm's transactions, each checked
# by our engine's mempool (examples/pq_mempool_check.rs of the validator's branch pq/algorithms, feature pq) against the
# network's state and submitted to xrpld, verdict against verdict.
#   on   Quantum, QuantumUOV, QuantumFalcon, OnChainManifests and BatchV1_1 voted into genesis and [features] Quantum,
#        QuantumUOV, QuantumFalcon. The validators sign with UOV keys from validator tokens made by the SDK's new
#        `uov-validator-token` (n1 a UOV master, n2 Ed25519, n3 secp256k1), the configuration of the 8 December UOV
#        run; ~70 transactions.
#   off  none of those amendments: three classic secp256k1 validators ([validation_seed], the keys of the Falcon run);
#        a few of the same transactions, refused (or not) before the amendments.
# NAME=mempool-complete (2026-12-09): the second run, against the engine's complete mempool check; the records are
# drill-transactions-<date>-$NAME[-off].json.
# Localhost only: every port on 127.0.0.1, [peer_private] 1, [ips_fixed] = the other local nodes, network_id 24199;
# sockets recorded before and after. Never leaves anything running. Hold the build machine's shared lock for the whole
# run, nodes included:
#   LOCK=<the shared lock file> bash ~/pq-work/privnet/with-lock.sh bash ~/pq-work/privnet/mempool.sh on|off
# Needs in ~/pq-work/privnet/bin: pq_referee_mempool (the SDK's pq/algorithms, --features pq,falcon) and
# pq_mempool_check (the engine's pq/algorithms, feature pq). Seeds and tokens stay in ~/pq-work/privnet/mempool-keys
# (mode 700); no file this writes elsewhere holds one (the node configs, which do, are mode 600 and copied out only with
# the token or seed redacted).
set -uo pipefail
MODE=${1:-on}
case "$MODE" in on|off) ;; *) echo "mode is on or off"; exit 2 ;; esac
P=$HOME/pq-work/privnet
XRPLD=${XRPLD:-$HOME/pq-work/bin/xrpld-auf-8b755ae}
REF=$P/bin/pq_referee_mempool
CHECK=${CHECK:-$P/bin/pq_mempool_check}
KEYS=$P/mempool-keys
SKEYS=$P/falcon-keys/keys.json
RUN=$P/mempool-run-$MODE
DATE=${DATE:-$(date +%Y-%m-%d)}
STAMP=$(date +%Y-%m-%d-%H%M)
OUT=$P/mempool-out/$STAMP-$MODE
NETWORK_ID=24199
Q_ID=8BDE7A46A94C208C968B694659D99F89D5552A1F89F1879B7315AF2ADB3F390B
QU_ID=B397C96A6B1C48824278F0D850D0A8C28CFDCFB0C6CB1225E29B2853674D542C
QF_ID=8D0892BD662880DCB4ADA5A4B5D42C8CB6773E9C2A88FBBE63CBAC55B8CDA72D
OCM_ID=68348F3451254D4AB206603B962241ADCFC1B22E945B59B5474F5DFBE3A5DE7C
B11_ID=9F287AED3CDB50A7BD1ACEC24296A30C9B5230CCD136219317AC790E3B884377
declare -A PID

for port in 15911 15912 15913 15921 15922 15923 15931 15932 15933; do
  ss -ltn | grep -q ":$port " && { echo "port $port already in use, refusing"; exit 2; }
done
for b in "$XRPLD" "$REF" "$CHECK"; do [ -x "$b" ] || { echo "missing $b"; exit 2; }; done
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
start_node() { "$XRPLD" --conf "$RUN/n$1/xrpld.cfg" --quorum 2 --start >> "$RUN/n$1/stdout.log" 2>&1 & PID[$1]=$!; }
node_keys() { rpc 1592$1 '{"method":"server_info"}' | python3 -I -c 'import json,sys
i=json.load(sys.stdin)["result"]["info"]; v=i.get("pubkey_validator","")
print("   n'$1':", i.get("server_state"), "| identity", len(i.get("pubkey_node","")), "chars | validator key", len(v), "chars", v[:6] + "…")'; }
trusted() { rpc 1592$1 '{"method":"validators"}' | python3 -I -c 'import json,sys
r=json.load(sys.stdin)["result"]; t=r.get("trusted_validator_keys") or []
print(len(t), "trusted:", ", ".join(f"{k[:6]}… ({len(k)} chars)" for k in t))'; }
loglines() { local f=$RUN/n$1/debug.log
  echo "   n$1 log: $(grep -c 'Manifest: AcceptedNew' "$f") x 'Manifest: AcceptedNew', $(grep -c 'waits for' "$f") x signing gate," \
       "$(grep -c 'Proposal: malformed' "$f") x 'Proposal: malformed', $(grep -c -E ':ERR|:FTL' "$f") ERR/FTL"; }

mkdir -p "$OUT"
echo "== mempool drill $STAMP, mode $MODE"
echo "   xrpld $("$XRPLD" --version 2>/dev/null | head -1), sha256 $(sha256sum "$XRPLD" | cut -c1-16)…"
echo "   pq_referee_mempool sha256 $(sha256sum "$REF" | cut -c1-16)…; pq_mempool_check sha256 $(sha256sum "$CHECK" | cut -c1-16)…"

if [ "$MODE" = on ]; then
  echo "== validator tokens: the SDK's uov-validator-token (checked against the 8 December hand-built form)"
  python3 -I "$P/mempool_drill.py" keys --ref "$REF" --dir "$KEYS" | sed 's/^/   /'
  [ "${PIPESTATUS[0]}" = 0 ] || { echo "   the tokens did not check out"; exit 4; }
  cp "$KEYS/public.json" "$OUT/validator-keys.json"
else
  [ -s "$SKEYS" ] || { echo "missing $SKEYS (the Falcon run's secp256k1 validator keys)"; exit 4; }
  python3 -I -c 'import json,sys; json.dump([{k: v for k, v in x.items() if k != "seed"} for x in json.load(open(sys.argv[1])) if x["name"].endswith("s")], open(sys.argv[2], "w"), indent=1)' "$SKEYS" "$OUT/validator-keys.json"
fi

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
    if [ "$MODE" = on ]; then
      printf '[validator_token]\n'
      python3 -I -c 'import json,sys,textwrap
k=next(v for v in json.load(open(sys.argv[1])) if v["name"]==sys.argv[2]); print("\n".join(textwrap.wrap(k["token"], 72)))' "$KEYS/keys.json" "n$1"
      printf '\n[validator_ephemeral_key_type]\nuov\n\n[validators]\n'
      python3 -I -c 'import json,sys; print("\n".join(v["master_config"] for v in json.load(open(sys.argv[1]))))' "$KEYS/public.json"
      printf '\n[features]\nQuantum\nQuantumUOV\nQuantumFalcon\n'
      printf '\n[amendments]\n%s Quantum\n%s QuantumUOV\n%s QuantumFalcon\n%s OnChainManifests\n%s BatchV1_1\n' \
        $Q_ID $QU_ID $QF_ID $OCM_ID $B11_ID
    else
      printf '[validation_seed]\n'
      python3 -I -c 'import json,sys; print(next(k["seed"] for k in json.load(open(sys.argv[1])) if k["name"]==sys.argv[2]))' "$SKEYS" "n$1s"
      printf '\n[validators]\n'
      python3 -I -c 'import json,sys; print("\n".join(k["public"] for k in json.load(open(sys.argv[1])) if k["name"].endswith("s")))' "$SKEYS"
    fi
    printf '\n[ssl_verify]\n0\n'
  } > "$D/xrpld.cfg"
  chmod 600 "$D/xrpld.cfg"
}

rc=0
rm -rf "$RUN"; mkdir -p "$RUN"
echo "== the network ($MODE)"
for n in 1 2 3; do write_cfg $n; start_node $n; done
for n in 1 2 3; do wait_up 1592$n ${PID[$n]} || { echo "n$n did not start"; tail -20 "$RUN/n$n/stdout.log" | cut -c1-200; exit 5; }; done
echo "   sockets at start (expect only 127.0.0.1):"; sockets | tee "$OUT/sockets-before.txt" | sed 's/^/     /'
OK=1; for n in 1 2 3; do wait_state $n proposing 3 300 || OK=0; done
for n in 1 2 3; do node_keys $n; done
echo "   n1 trusts $(trusted 1)"
[ $OK = 1 ] || { echo "   the network did NOT form"; for n in 1 2 3; do loglines $n; done; exit 6; }

echo "== the drill (mempool_drill.py run --mode $MODE)"
XRPL_PQ_PROFILE=alphanet python3 -I -u "$P/mempool_drill.py" run --mode "$MODE" --ref "$REF" --check "$CHECK" \
  --out "$OUT" --date "$DATE" --name "${NAME:-mempool}" 2>&1 | tee "$OUT/drill-console.log"
[ "${PIPESTATUS[0]}" = 0 ] || rc=7

for n in 1 2 3; do read -r st peers seq < <(info $n); echo "   n$n: $st, $peers peers, validated $seq"; loglines $n; done
sockets > "$OUT/sockets-after.txt"
if nonlocal "$OUT/sockets-before.txt" "$OUT/sockets-after.txt"; then echo "NON-LOCAL SOCKET SEEN"; rc=10; fi
python3 -I -c '
import re,sys
s=open(sys.argv[1]).read()
s=re.sub(r"(\[validator_token\]\n)(?:[A-Za-z0-9+/=]+\n)+", r"\1<redacted: the validator token>\n", s)
s=re.sub(r"(\[validation_seed\]\n)\S+\n", r"\1<redacted: the validation seed>\n", s)
open(sys.argv[2],"w").write(s)' "$RUN/n1/xrpld.cfg" "$OUT/n1-xrpld.cfg.redacted"
for n in 1 2 3; do cp "$RUN/n$n/debug.log" "$OUT/n$n-debug.log" 2>/dev/null; done
echo "== mempool $MODE rc $rc, out $OUT"
exit $rc
