#!/usr/bin/env bash
# The engine learns UOV validators' manifests by itself (2026-12-08, catch-up 2's engine item 5): the private network of
# uov.sh (three XRPLF xrpld validators of xrplf/alphanet-uov-falcon @8b755aec22 whose signing keys are UOV, from the same
# validator tokens), and the engine's listen-only peer (examples/pq_peer_listen.rs of pq/algorithms, feature pq,
# --algo uov) given NO manifest file: it must resolve every validator from peers' TMManifests and from the ledger's
# Manifest entries (OnChainManifests), as xrpld does.
#   learn  L1 a brand-new network (QuantumUOV and OnChainManifests in genesis, [features] QuantumUOV);
#          L2 the listener with gossip only (the ledger holds no manifest yet);
#          L3 the manifests on the ledger (uov_onchain.py: 3 fundings, 3 SetManifest);
#          L4 the listener with gossip OFF and the ledger only;
#          L5 with the listener running (both sources): n2 rotates its UOV signing key (a new token, manifest sequence 2)
#             and n3's master key is revoked on the ledger (uov_rotate.py, uov_rr.py).
# The rest of this header is uov.sh's.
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
MODE=${1:-learn}
case "$MODE" in learn) ;; *) echo "mode is learn"; exit 2 ;; esac
P=$HOME/pq-work/privnet
XRPLD=${XRPLD:-$HOME/pq-work/bin/xrpld-auf-8b755ae}
LISTENER=$P/bin/pq_peer_listen_learn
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
# ${2:-}: n2 restarts without --start. (A bare $2 under set -u failed inside the background subshell on 12-08, and that
# subshell ran the EXIT trap, stopping every node: see the write-up.)
start_node() { "$XRPLD" --conf "$RUN/n$1/xrpld.cfg" --quorum 2 ${2:-} >> "$RUN/n$1/stdout.log" 2>&1 & PID[$1]=$!; }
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
echo "   pq_peer_listen_learn sha256 $(sha256sum "$LISTENER" | cut -c1-16)…; pq_referee_algos sha256 $(sha256sum "$REFEREE" | cut -c1-16)…"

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
    if [ "${ROTATED:-}" = "$1" ]; then
      python3 -I -c 'import json,sys,textwrap; print("\n".join(textwrap.wrap(json.load(open(sys.argv[1]))["n2_token"], 72)))' "$KEYS/rotation.json"
    else
      python3 -I -c 'import json,sys,textwrap
k=next(v for v in json.load(open(sys.argv[1])) if v["name"]==sys.argv[2]); print("\n".join(textwrap.wrap(k["token"], 72)))' "$KEYS/keys.json" "n$1"
    fi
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
  grep -h -E "^manifest|^validator references|^connected|^\[|^the tally|^    \{|^  (ok|FAIL)|^  (proposal|validation) |^PASS|^FAIL|Error" "$OUT/listener-$label.log" | cut -c1-240 | sed 's/^/   /'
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
python3 -I -c 'import json,sys; print("\n".join(v["master_name"] for v in json.load(open(sys.argv[1]))))' "$KEYS/public.json" > "$OUT/trusted.hex"
echo "   trusted masters (as [validators] names them, hex): $(tr '\n' ' ' < "$OUT/trusted.hex" | cut -c1-120)…"
LEARN=(--algo uov --on-chain-manifests on --trusted "$OUT/trusted.hex")

echo "== L1. a brand-new network of UOV validators: QuantumUOV and OnChainManifests in genesis, [features] QuantumUOV"
for n in 1 2 3; do write_cfg $n features genesis; start_node $n --start; done
for n in 1 2 3; do wait_up 1592$n ${PID[$n]} || { echo "n$n did not start"; tail -20 "$RUN/n$n/stdout.log" | cut -c1-200; exit 5; }; done
echo "   sockets at start (expect only 127.0.0.1):"; sockets | tee "$OUT/sockets-before.txt" | sed 's/^/     /'
OK=1; for n in 1 2 3; do wait_state $n proposing 5 300 || OK=0; done
[ $OK = 1 ] || { echo "   the network did NOT form"; for n in 1 2 3; do loglines $n; done; exit 6; }
echo "   QuantumUOV enabled (n1): $(feature 1 QuantumUOV); OnChainManifests: $(feature 1 OnChainManifests); n1 trusts $(trusted 1)"

listen learn-gossip "${LEARN[@]}" --gossip on --ledger-manifests off --expect-source gossip --secs 60 || rc=8

echo "== L3. the manifests on the ledger (AlphaNet's rule): fund the masters' accounts, then SetManifest 253 for each"
python3 -I "$P/uov_onchain.py" "$KEYS" "$OUT" "$DATE" uov-learn 2>&1 | sed 's/^/   /'; [ "${PIPESTATUS[0]}" = 0 ] || rc=9
python3 -I "$P/uov_rr.py" entries "$KEYS" "$OUT/manifest-entries-after-setup.json" | sed 's/^/   /'

listen learn-ledger "${LEARN[@]}" --gossip off --ledger-manifests on --bootstrap-after 15 --expect-source ledger --secs 90 || rc=8

echo "== L5. a rotation and a revocation while the engine listens (gossip and the ledger both on)"
python3 -I "$P/uov_rotate.py" "$REFEREE" "$KEYS" | sed 's/^/   /' || exit 4
rm -f "$OUT/stop"
( "$LISTENER" --peer 127.0.0.1:15911 --network-id $NETWORK_ID "${LEARN[@]}" --gossip on --ledger-manifests on \
    --ledger-read-every 3 --secs 420 --stop-file "$OUT/stop" --out "$OUT/pq-peer-capture-learn-rotation.json" \
    > "$OUT/listener-learn-rotation.log" 2>&1; echo $? > "$OUT/listener-learn-rotation.rc" ) &
LPID=$!
sleep 40
echo "   [$(date +%T)] n2: restart with its rotated token (manifest sequence 2, a new UOV signing key)"
stop_node 2; ROTATED=2 write_cfg 2 features genesis; start_node 2
wait_up 15922 ${PID[2]} || echo "   n2 did not come back up"
wait_state 2 proposing 5 240 || rc=11
echo "   n2 trusts $(trusted 2); n1 trusts $(trusted 1)"
# The validators put the newer manifest on the ledger themselves (publishNewerManifests); give them a few ledgers.
for i in $(seq 1 45); do
  idx=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["n2_rotation"]["signing_entry_index"])' "$KEYS/rotation-public.json")
  rpc 15921 "{\"method\":\"ledger_entry\",\"params\":[{\"index\":\"$idx\",\"ledger_index\":\"validated\"}]}" | grep -q '"node"' && { echo "   [$(date +%T)] n2's sequence-2 manifest is on the ledger (put there by the validators, ${i}s)"; break; }
  sleep 1
done
rpc 15921 "{\"method\":\"ledger_entry\",\"params\":[{\"index\":\"$idx\",\"ledger_index\":\"validated\"}]}" | grep -q '"node"' || {
  echo "   [$(date +%T)] the validators did not publish it in 45 s: submitting it"; python3 -I "$P/uov_rr.py" publish "$KEYS" | sed 's/^/   /'; }
sleep 30
echo "   [$(date +%T)] n3: its master key revoked on the ledger"
python3 -I "$P/uov_rr.py" revoke "$KEYS" | sed 's/^/   /'
sleep 60
for n in 1 2 3; do read -r st peers seq < <(info $n); echo "   n$n: $st, $peers peers, validated $seq"; done
echo "   n1 trusts $(trusted 1)"
touch "$OUT/stop"; wait $LPID
lrc=$(cat "$OUT/listener-learn-rotation.rc")
grep -h -E "^\[|^validator|^the tally|^connected|^  (ok|FAIL)|^    \{|^PASS|^FAIL|Error" "$OUT/listener-learn-rotation.log" | cut -c1-240 | sed 's/^/   /'
echo "   listener exit: $lrc"
python3 -I "$P/uov_rr.py" entries "$KEYS" "$OUT/manifest-entries-after-rotation.json" | sed 's/^/   /'
python3 -I "$P/uov_rr.py" record "$KEYS" "$OUT" "$DATE" uov-rotation | sed 's/^/   /'; [ "${PIPESTATUS[0]}" = 0 ] || rc=12
# What the engine held at the end: n1 at sequence 1, n2 at 2 (its new key), n3 revoked.
python3 -I - "$OUT/pq-peer-capture-learn-rotation.json" "$KEYS/public.json" <<'PY' || rc=13
import json, sys
cap = json.load(open(sys.argv[1])); pub = json.load(open(sys.argv[2]))
held = {h["master"]: h for h in cap["learning"]["held"]}
want = {"n1": (1, False), "n2": (2, False), "n3": (4294967295, True)}
ok = True
for v in pub:
    h = held.get(v["master_name"][:12] + "…") or {}
    got = (h.get("sequence"), h.get("revoked"))
    good = got == want[v["name"]]
    ok &= good
    print(f"   {'ok  ' if good else 'FAIL'} {v['name']}: the engine holds sequence {got[0]}, revoked {got[1]}, from {h.get('source')}")
sys.exit(0 if ok else 1)
PY
[ "$lrc" = 0 ] || rc=8
sockets > "$OUT/sockets-after.txt"
for n in 1 2 3; do loglines $n; done
for n in 1 2 3; do echo "   n$n: $(grep -c 'Manifest: AcceptedUpdate\|AcceptedUpdate' "$RUN/n$n/debug.log") manifest updates, $(grep -c 'Revoked' "$RUN/n$n/debug.log") 'Revoked' lines"; done

if nonlocal "$OUT/sockets-before.txt" "$OUT/sockets-after.txt"; then echo "NON-LOCAL SOCKET SEEN"; rc=10; fi
python3 -I -c '
import re,sys
s=open(sys.argv[1]).read()
s=re.sub(r"(\[validator_token\]\n)(?:[A-Za-z0-9+/=]+\n)+", r"\1<redacted: the validator token>\n", s)
open(sys.argv[2],"w").write(s)' "$RUN/n1/xrpld.cfg" "$OUT/n1-xrpld.cfg.redacted"
echo "== uov $MODE rc $rc, out $OUT"
exit $rc
