#!/usr/bin/env bash
# Catch-up 3 drill (2026-12-09): a validation that reaches our engine before its validator's manifest is counted from a
# later copy (xrplf/quantum @ab285170bf, a5c67f8), and rippled 3.5.0's untrusted manifest tiers on live gossip.
# The private network of uov.sh / uov-learn.sh: three XRPLF xrpld validators of xrplf/alphanet-uov-falcon @8b755aec22
# whose signing keys are UOV (each validation names its key by a 33-byte F2 reference), from the same validator tokens.
#   R1 a brand-new network (QuantumUOV and OnChainManifests in genesis, [features] QuantumUOV);
#   R2 the engine's drill listener (examples/pq_unresolved_listen.rs of pq/algorithms, feature pq) on two paths:
#      n1 now, its TMManifests held back; n2 twelve seconds late, its TMManifests (n2's whole cache) and its copies of
#      the same validations arriving after. Trusted: n1 and n2 (the tally's quorum is 2 of 2); n3 is left untrusted so
#      its manifest goes through the untrusted tiers (--rules tiers: rippled 3.5.0's, which AUF itself does not have).
#      While it listens, the setup's transactions (uov_onchain.py: 3 fundings, 3 SetManifest 253), the first of them
#      in the ledgers whose validations come before the manifests.
#   R3 the network's validated ledgers against the engine's tally.
# Localhost only: every port on 127.0.0.1, [peer_private] 1, network_id 24199; sockets recorded before and after. Never
# leaves anything running. Hold the build machine's shared lock for the whole run, nodes included:
#   LOCK=<the shared lock file> bash ~/pq-work/privnet/with-lock.sh bash ~/pq-work/privnet/uov-unresolved.sh
# Needs ~/pq-work/privnet/bin/pq_unresolved_listen and bin/pq_referee_algos (keys made once by uov_keys.py and kept in
# ~/pq-work/privnet/uov-keys, mode 700; no file this writes elsewhere holds a seed or token: the node configs, which do,
# are mode 600 and copied out only with the token redacted).
set -uo pipefail
P=$HOME/pq-work/privnet
XRPLD=${XRPLD:-$HOME/pq-work/bin/xrpld-auf-8b755ae}
LISTENER=$P/bin/pq_unresolved_listen
REFEREE=$P/bin/pq_referee_algos
KEYS=$P/uov-keys
RUN=$P/uov-run-unresolved
DATE=$(date -u +%Y-%m-%d)
STAMP=$(date -u +%Y-%m-%d-%H%M)
OUT=$P/uov-out/$STAMP-unresolved
DELAY=${DELAY:-12}
SECS=${SECS:-100}
NETWORK_ID=24199
QU_ID=B397C96A6B1C48824278F0D850D0A8C28CFDCFB0C6CB1225E29B2853674D542C
OCM_ID=68348F3451254D4AB206603B962241ADCFC1B22E945B59B5474F5DFBE3A5DE7C
declare -A PID

for port in 15911 15912 15913 15921 15922 15923 15931 15932 15933; do
  ss -ltn | grep -q ":$port " && { echo "port $port already in use, refusing"; exit 2; }
done
for b in "$XRPLD" "$LISTENER" "$REFEREE"; do [ -x "$b" ] || { echo "missing $b"; exit 2; }; done
[ -s "$KEYS/keys.json" ] || { echo "no validator keys in $KEYS (uov.sh makes them)"; exit 2; }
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
start_node() { "$XRPLD" --conf "$RUN/n$1/xrpld.cfg" --quorum 2 ${2:-} >> "$RUN/n$1/stdout.log" 2>&1 & PID[$1]=$!; }
feature() { rpc 1592$1 "{\"method\":\"feature\",\"params\":[{\"feature\":\"$2\"}]}" | python3 -I -c 'import json,sys
r=json.load(sys.stdin)["result"]; print(next((v.get("enabled") for v in r.values() if isinstance(v,dict) and v.get("name")==sys.argv[1]), None))' "$2"; }
trusted() { rpc 1592$1 '{"method":"validators"}' | python3 -I -c 'import json,sys
r=json.load(sys.stdin)["result"]; t=r.get("trusted_validator_keys") or []
print(len(t), "trusted:", ", ".join(f"{k[:6]}… ({len(k)} chars)" for k in t))'; }
# What a node's log says about UOV references and manifests (AUF's own words).
loglines() { local f=$RUN/n$1/debug.log
  echo "n$1 log: $(grep -c 'no current manifest for the uov reference' "$f") x 'no current manifest for the uov reference'," \
       "$(grep -c 'Proposal: malformed' "$f") x 'Proposal: malformed', $(grep -c -E ':ERR|:FTL' "$f") ERR/FTL"; }

# write_cfg N: as uov-learn.sh, every validator on every node's [validators] list (a UOV master by its 66-hex F2
# reference, a classic master by its base58 node key), [features] QuantumUOV, QuantumUOV and OnChainManifests in genesis.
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
    printf '\n[features]\nQuantumUOV\n'
    printf '\n[amendments]\n%s QuantumUOV\n%s OnChainManifests\n' $QU_ID $OCM_ID
    printf '\n[ssl_verify]\n0\n'
  } > "$D/xrpld.cfg"
  chmod 600 "$D/xrpld.cfg"
}

mkdir -p "$OUT"
echo "== uov-unresolved $STAMP (UTC)"
echo "   xrpld $("$XRPLD" --version 2>/dev/null | head -1), sha256 $(sha256sum "$XRPLD" | cut -c1-16)…"
echo "   pq_unresolved_listen sha256 $(sha256sum "$LISTENER" | cut -c1-16)…; pq_referee_algos sha256 $(sha256sum "$REFEREE" | cut -c1-16)…"
cp "$KEYS/public.json" "$OUT/validator-keys.json"
rc=0
rm -rf "$RUN"; mkdir -p "$RUN"
# Trusted by the engine: n1 and n2 (as [validators] names them, hex). n3 stays untrusted: its manifest takes the tiers.
python3 -I -c 'import json,sys; print("\n".join(v["master_name"] for v in json.load(open(sys.argv[1])) if v["name"] in ("n1","n2")))' \
  "$KEYS/public.json" > "$OUT/trusted.hex"
echo "   the engine trusts n1 and n2: $(tr '\n' ' ' < "$OUT/trusted.hex" | cut -c1-100)…"

echo "== R1. a brand-new network of UOV validators: QuantumUOV and OnChainManifests in genesis, [features] QuantumUOV"
for n in 1 2 3; do write_cfg $n; start_node $n --start; done
for n in 1 2 3; do wait_up 1592$n ${PID[$n]} || { echo "n$n did not start"; tail -20 "$RUN/n$n/stdout.log" | cut -c1-200; exit 5; }; done
echo "   sockets at start (expect only 127.0.0.1):"; sockets | tee "$OUT/sockets-before.txt" | sed 's/^/     /'
OK=1; for n in 1 2 3; do wait_state $n proposing 5 300 || OK=0; done
[ $OK = 1 ] || { echo "   the network did NOT form"; for n in 1 2 3; do loglines $n; done; exit 6; }
echo "   QuantumUOV enabled (n1): $(feature 1 QuantumUOV); OnChainManifests: $(feature 1 OnChainManifests); n1 trusts $(trusted 1)"

echo "== R2. the drill listener: n1 now (its TMManifests held back), n2 ${DELAY}s late; the setup's transactions meanwhile"
( "$LISTENER" --now 127.0.0.1:15911 --late 127.0.0.1:15912 --delay "$DELAY" --network-id $NETWORK_ID --algo uov \
    --trusted "$OUT/trusted.hex" --rules tiers --secs "$SECS" --out "$OUT/pq-unresolved-capture.json" \
    > "$OUT/listener.log" 2>&1; echo $? > "$OUT/listener.rc" ) &
LPID=$!
for i in $(seq 1 20); do grep -q '^connected' "$OUT/listener.log" 2>/dev/null && break; sleep 0.5; done
echo "   [$(date -u +%T)] $(grep -m1 '^connected' "$OUT/listener.log" || echo 'listener not connected yet')"
echo "   [$(date -u +%T)] the transactions: fund the masters' accounts, then SetManifest 253 for each (uov_onchain.py)"
python3 -I "$P/uov_onchain.py" "$KEYS" "$OUT" "$DATE" uov-unresolved 2>&1 | sed 's/^/   /'; [ "${PIPESTATUS[0]}" = 0 ] || rc=9
wait $LPID
lrc=$(cat "$OUT/listener.rc")
grep -h -E "^rules|^connected|^\[|^the filter|^  (ok|FAIL)|^PASS|^FAIL|Error" "$OUT/listener.log" | cut -c1-260 | sed 's/^/   /'
echo "   listener exit: $lrc"; [ "$lrc" = 0 ] || rc=8

echo "== R3. the engine's tally against the network's validated ledgers (n1), the transactions' ledgers first"
python3 -I - "$OUT/pq-unresolved-capture.json" "$OUT/drill-transactions-$DATE-uov-unresolved.json" > "$OUT/tally-vs-network.json" <<'PY' || rc=13
import json, sys, urllib.request
cap = json.load(open(sys.argv[1])); txs = json.load(open(sys.argv[2]))["transactions"]
def ledger(seq):
    req = urllib.request.Request("http://127.0.0.1:15921", json.dumps({"method": "ledger", "params": [{"ledger_index": seq}]}).encode())
    r = json.load(urllib.request.urlopen(req, timeout=5))["result"]
    return r.get("ledger_hash") or r.get("ledger", {}).get("ledger_hash"), r.get("validated")
rows, bad = [], 0
for l in cap["ledgers"]:
    h, v = ledger(l["ledger_index"])
    same = (h or "").upper() == l["ledger_hash"]
    row = dict(l, network_hash=h, network_validated=v, same_hash=same)
    rows.append(row)
    # The engine may count a minority hash it heard; it must never put one at quorum.
    if l["validated_new"] and not (same and v):
        bad += 1
tx_ledgers = sorted({t["ledger_index"] for t in txs if t.get("ledger_index")})
by_seq = {}
for r in rows:
    if r["same_hash"]:
        by_seq[r["ledger_index"]] = r
out = {"ledgers": rows, "transaction_ledgers": [
    {"ledger_index": s, "transactions": [t["id"] for t in txs if t.get("ledger_index") == s],
     "engine_new": by_seq.get(s, {}).get("trusted_new"), "engine_old": by_seq.get(s, {}).get("trusted_old"),
     "validated_new": by_seq.get(s, {}).get("validated_new"), "validated_old": by_seq.get(s, {}).get("validated_old")}
    for s in tx_ledgers], "at_quorum_not_the_networks": bad}
json.dump(out, sys.stdout, indent=1)
for t in out["transaction_ledgers"]:
    print(f"   ledger {t['ledger_index']} ({', '.join(t['transactions'])}): the engine's tally {t['engine_new']} of 2 trusted"
          f" (validated: {t['validated_new']}); with the filter until 2026-12-09 {t['engine_old']} (validated: {t['validated_old']})",
          file=sys.stderr)
n_new = sum(1 for r in rows if r["validated_new"]); n_net = sum(1 for r in rows if r["network_validated"] and r["same_hash"])
print(f"   {len(rows)} ledgers heard; the engine validated {n_new}, every one the network's validated ledger: {bad == 0}"
      f" ({n_net} of the network's validated ledgers among them)", file=sys.stderr)
sys.exit(0 if bad == 0 and all(t["validated_new"] for t in out["transaction_ledgers"]) else 1)
PY
sockets > "$OUT/sockets-after.txt"
for n in 1 2 3; do loglines $n; done
if nonlocal "$OUT/sockets-before.txt" "$OUT/sockets-after.txt"; then echo "NON-LOCAL SOCKET SEEN"; rc=10; fi
python3 -I -c '
import re,sys
s=open(sys.argv[1]).read()
s=re.sub(r"(\[validator_token\]\n)(?:[A-Za-z0-9+/=]+\n)+", r"\1<redacted: the validator token>\n", s)
open(sys.argv[2],"w").write(s)' "$RUN/n1/xrpld.cfg" "$OUT/n1-xrpld.cfg.redacted"
echo "== uov-unresolved rc $rc, out $OUT"
exit $rc
