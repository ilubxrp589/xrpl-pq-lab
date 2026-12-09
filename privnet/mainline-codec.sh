#!/usr/bin/env bash
# The mainline codec drill (2026-12-09): our engine's main branch moved from its old forked SDK codec to the SDK's
# published core (halcyon-xrpl-core 0.9) with the MPT signature fix; this drills it against XRPLF's released xrpld
# 3.5.0 (the binary of its 3.5.0-1 package, the version mainnet runs) on a private network of three validators, then
# mainline_codec_drill.py: each transaction checked by the engine after the switch and by the engine before it
# (examples/mempool_check.rs, built from each tree) and submitted to xrpld; then the engine's peer handshake against a
# node (examples/handshake_check.rs, both trees) and the engine's whole-ledger replay of every ledger of the run
# (state_replay, both trees) against xrpld's account hashes.
# Classic validators: keys from the package's own validator-keys (an Ed25519 master, a secp256k1 signing key), network
# 1000, mainnet's 39 enabled amendments of rippled 3.5.0 (mainnet ledger 107,606,611; the retired ones are on by
# definition) voted into genesis: mainline-codec-amendments.txt.
# Localhost only: every port on 127.0.0.1, [peer_private] 1 (no automatic outbound connections), [ips_fixed] = the
# other local nodes; sockets recorded before and after. Never leaves anything running (each xrpld stopped by its PID).
# Hold the build machine's shared lock for the whole run, nodes included (with-lock.sh).
# Needs, in $BIN: xrpld (the 3.5.0-1 package's), validator-keys (the same package's), and from each engine tree:
# mempool_check_new / mempool_check_old, handshake_check_new / handshake_check_old, state_replay_new /
# state_replay_old. Keys stay in ~/pq-work/privnet/mlcodec-keys (mode 700); no file this writes elsewhere holds one.
set -uo pipefail
P=$HOME/pq-work/privnet
BIN=${BIN:-$P/bin/mlcodec}
XRPLD=$BIN/xrpld
VKEYS=$BIN/validator-keys
KEYS=$P/mlcodec-keys
RUN=$P/mlcodec-run
DATE=${DATE:-$(date -u +%Y-%m-%d)}
STAMP=$(date +%Y-%m-%d-%H%M)
OUT=$P/mlcodec-out/$STAMP
NETWORK_ID=1000
HERE=$(cd "$(dirname "$0")" && pwd)
declare -A PID

for port in 16311 16312 16313 16321 16322 16323 16331 16332 16333; do
  ss -ltn | grep -q ":$port " && { echo "port $port already in use, refusing"; exit 2; }
done
for b in "$XRPLD" "$VKEYS" "$BIN"/mempool_check_new "$BIN"/mempool_check_old "$BIN"/handshake_check_new \
         "$BIN"/handshake_check_old "$BIN"/state_replay_new "$BIN"/state_replay_old; do
  [ -x "$b" ] || { echo "missing $b"; exit 2; }
done
stop_all() { for p in "${PID[@]}"; do kill "$p" 2>/dev/null; done; sleep 5
             for p in "${PID[@]}"; do kill -9 "$p" 2>/dev/null; done; }
trap 'stop_all; echo "all xrpld stopped"' EXIT
rpc() { curl -s -m 10 -d "$2" "http://127.0.0.1:$1"; }
info() { rpc 1632$1 '{"method":"server_info"}' | python3 -I -c '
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
start_node() { "$XRPLD" --conf "$RUN/n$1/xrpld.cfg" --start >> "$RUN/n$1/stdout.log" 2>&1 & PID[$1]=$!; }

mkdir -p "$OUT"
echo "== mainline codec drill $STAMP"
echo "   xrpld $("$XRPLD" --version 2>/dev/null | head -1), sha256 $(sha256sum "$XRPLD" | cut -c1-16)…"
for b in mempool_check handshake_check state_replay; do
  echo "   $b: new $(sha256sum "$BIN/${b}_new" | cut -c1-16)…, old $(sha256sum "$BIN/${b}_old" | cut -c1-16)…"
done

echo "== validator keys (the package's validator-keys): an Ed25519 master and a secp256k1 signing key each"
mkdir -p "$KEYS" && chmod 700 "$KEYS"
for n in 1 2 3; do
  [ -f "$KEYS/n$n.json" ] || "$VKEYS" --keyfile "$KEYS/n$n.json" create_keys > /dev/null || { echo "create_keys n$n failed"; exit 4; }
  "$VKEYS" --keyfile "$KEYS/n$n.json" create_token > "$KEYS/n$n.token" 2>&1 || { echo "create_token n$n failed"; exit 4; }
  chmod 600 "$KEYS/n$n.json" "$KEYS/n$n.token"
done
python3 -I -c '
import json,re,sys
out=[]
for n in (1,2,3):
    t=open(f"{sys.argv[1]}/n{n}.token").read()
    out.append({"name": f"n{n}", "public_key": re.search(r"validator public key: (n\w+)", t).group(1)})
json.dump(out, open(sys.argv[2], "w"), indent=1)
print("   " + ", ".join("%s %s…" % (v["name"], v["public_key"][:12]) for v in out))' "$KEYS" "$OUT/validator-keys.json" \
  || { echo "the validator keys did not read back"; exit 4; }
[ -s "$OUT/validator-keys.json" ] || { echo "no validator-keys.json"; exit 4; }

write_cfg() {
  local D=$RUN/n$1
  mkdir -p "$D/db"
  {
    printf '[server]\nport_peer\nport_rpc\nport_ws\n\n'
    printf '[port_peer]\nport = 1631%s\nip = 127.0.0.1\nprotocol = peer\n\n' $1
    printf '[port_rpc]\nport = 1632%s\nip = 127.0.0.1\nadmin = 127.0.0.1\nprotocol = http\n\n' $1
    printf '[port_ws]\nport = 1633%s\nip = 127.0.0.1\nadmin = 127.0.0.1\nprotocol = ws\n\n' $1
    printf '[network_id]\n%s\n\n[peer_private]\n1\n\n[ips_fixed]\n' $NETWORK_ID
    for m in 1 2 3; do [ $m != $1 ] && printf '127.0.0.1 1631%s\n' $m; done
    printf '\n[node_size]\ntiny\n\n[ledger_history]\nfull\n\n[node_db]\ntype=NuDB\npath=%s/db/nudb\n\n' "$D"
    printf '[database_path]\n%s/db\n\n[debug_logfile]\n%s/debug.log\n\n' "$D" "$D"
    sed -n '/^\[validator_token\]/,/^$/p' "$KEYS/n$1.token"
    printf '\n[validators]\n'
    python3 -I -c 'import json,sys; print("\n".join(v["public_key"] for v in json.load(open(sys.argv[1]))))' "$OUT/validator-keys.json"
    printf '\n[amendments]\n'
    grep -v '^#' "$HERE/mainline-codec-amendments.txt"
    printf '\n[ssl_verify]\n0\n'
  } > "$D/xrpld.cfg"
  chmod 600 "$D/xrpld.cfg"
}

rc=0
rm -rf "$RUN"; mkdir -p "$RUN"
echo "== the network"
for n in 1 2 3; do write_cfg $n; start_node $n; done
for n in 1 2 3; do wait_up 1632$n ${PID[$n]} || { echo "n$n did not start"; tail -20 "$RUN/n$n/stdout.log" | cut -c1-200; exit 5; }; done
echo "   sockets at start (expect only 127.0.0.1):"; sockets | tee "$OUT/sockets-before.txt" | sed 's/^/     /'
OK=1; for n in 1 2 3; do wait_state $n proposing 3 300 || OK=0; done
[ $OK = 1 ] || { echo "   the network did NOT form"; exit 6; }

echo "== the drill (mainline_codec_drill.py run)"
python3 -I -u "$HERE/mainline_codec_drill.py" run --bin "$BIN" --out "$OUT" --date "$DATE" \
  --name "${NAME:-mainline-codec}" --peer 127.0.0.1:16311 --network-id $NETWORK_ID 2>&1 | tee "$OUT/drill-console.log"
[ "${PIPESTATUS[0]}" = 0 ] || rc=7

for n in 1 2 3; do read -r st peers seq < <(info $n); echo "   n$n: $st, $peers peers, validated $seq"; done
sockets > "$OUT/sockets-after.txt"
if nonlocal "$OUT/sockets-before.txt" "$OUT/sockets-after.txt"; then echo "NON-LOCAL SOCKET SEEN"; rc=10; fi
python3 -I -c '
import re,sys
s=open(sys.argv[1]).read()
s=re.sub(r"(\[validator_token\]\n)(?:[A-Za-z0-9+/=]+\n)+", r"\1<redacted: the validator token>\n", s)
open(sys.argv[2],"w").write(s)' "$RUN/n1/xrpld.cfg" "$OUT/n1-xrpld.cfg.redacted"
for n in 1 2 3; do cp "$RUN/n$n/debug.log" "$OUT/n$n-debug.log" 2>/dev/null; done
echo "== mainline codec drill rc $rc, out $OUT"
exit $rc
