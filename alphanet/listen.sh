#!/usr/bin/env bash
# Our validator engine's listen-only peer on XRPLF's public AlphaNet (network 24100), 2026-12-08.
#
# One outbound connection to AlphaNet's public peer port, through the engine's own handshake with a throwaway
# secp256k1 node identity and `Crawl: private` (our address stays out of the hub's public /crawl answer). The
# listener answers pings and sends nothing else: no transaction, proposal, validation, request or relay. It checks
# every proposal and validation with the engine's own code (branch pq/algorithms, feature pq, AlphaNet's profile and
# amendments), counts the six trusted validators' full validations in the engine's own tally against AlphaNet's
# published validator list (verified, publisher pinned), and records everything else that arrives. Afterwards every
# ledger the tally saw reach quorum is held against AlphaNet's public RPC `ledger` answer.
#   bash listen.sh            (SECS=2700 by default: 45 minutes; at most 3 reconnects, 60 s apart)
# Needs ~/pq-work/alphanet-listen/bin/pq_peer_listen (examples/pq_peer_listen.rs of pq/algorithms, feature pq).
# No lock: no xrpld and no build runs here.
set -uo pipefail
SECS=${SECS:-2700}
W=$HOME/pq-work/alphanet-listen
LISTENER=$W/bin/pq_peer_listen
PEER=alphanet.rpc.xrplf.org:51245        # the hub's peer port (server_info "ports", its /crawl answers there)
RPC=https://alphanet.rpc.xrplf.org
UA="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"
# SHA-256 of the list publisher's key (hex text) as AlphaNet served it on 2026-12-08 15:45Z (the engine's
# tests/vectors/pq_falcon_2026-12-08.json): the list must still come from that publisher.
PIN_SHA256=7429b6f6f0e9b31ee309990dd595fa92166da51f83994aba355231cc4ead2582
STAMP=$(date -u +%Y-%m-%d-%H%M)
OUT=$W/out/$STAMP
mkdir -p "$OUT"
[ -x "$LISTENER" ] || { echo "missing $LISTENER"; exit 2; }
get() { curl -sS -m 30 -A "$UA" "$@"; }
rpc() { get -H 'Content-Type: application/json' -d "$1" "$RPC"; }

echo "== AlphaNet listen $STAMP (UTC), $SECS s"
echo "   listener sha256 $(sha256sum "$LISTENER" | cut -c1-16)…"
get https://alphanet.vl.xrplf.org/vl.json -o "$OUT/vl.json"
get https://alphanet.ws.xrplf.org/status/api/network -o "$OUT/status-before.json"
rpc '{"method":"server_info","params":[{}]}' > "$OUT/server-info-before.json"
rpc '{"method":"ledger_entry","params":[{"index":"7DB0788C020F02780A673DC74757F23823FA3014C1866E72CC4CD8B226CD6EF4","ledger_index":"validated"}]}' > "$OUT/amendments.json"
PIN=$(python3 -I - "$OUT/vl.json" "$PIN_SHA256" <<'PY'
import hashlib, json, sys
k = json.load(open(sys.argv[1]))["public_key"]
sys.exit("the list's publisher is not the pinned one") if hashlib.sha256(k.encode()).hexdigest() != sys.argv[2] else print(k)
PY
) || exit 3
python3 -I - "$OUT" <<'PY'
import hashlib, json, sys
out = sys.argv[1]
si = json.load(open(f"{out}/server-info-before.json"))["result"]["info"]
am = json.load(open(f"{out}/amendments.json"))["result"]["node"]["Amendments"]
h = lambda n: hashlib.sha512(n.encode()).hexdigest()[:64].upper()
print(f"   hub: {si['build_version']}, network {si['network_id']}, {si['server_state']}, {si['peers']} peers, validated {si['validated_ledger']['seq']}, quorum {si['validation_quorum']}")
print("   enabled on AlphaNet: " + ", ".join(f"{n} {h(n) in am}" for n in ("Quantum", "QuantumFalcon", "QuantumUOV", "OnChainManifests", "WitnessSeparation")))
st = json.load(open(f"{out}/status-before.json"))
print("   status feed: " + ", ".join(f"{n['name']} {n['role']} {n['server_state']}" for n in st["nodes"]))
PY

echo "== the listener"
"$LISTENER" --peer "$PEER" --network-id 24100 --algo falcon --profile alphanet \
  --quantum on --quantum-falcon on --quantum-uov on --on-chain-manifests on \
  --vl "$OUT/vl.json" --vl-pin "$PIN" --want-keys 6 --crawl private --reconnects 3 --reconnect-wait 60 \
  --secs "$SECS" --stop-file "$W/STOP" --out "$OUT/capture.json" > "$OUT/listener.log" 2>&1
rc=$?
grep -v -E '^    ' "$OUT/listener.log" | cut -c1-240 | sed 's/^/   /'
echo "   listener exit: $rc"

echo "== every ledger the tally validated, against AlphaNet's RPC"
python3 -I "$W/compare_ledgers.py" "$OUT/capture.json" "$RPC" "$OUT/ledger-agreement.json" | sed 's/^/   /'
crc=${PIPESTATUS[0]}
get https://alphanet.ws.xrplf.org/status/api/network -o "$OUT/status-after.json"
echo "== out $OUT, listener rc $rc, compare rc $crc"
exit $(( rc != 0 || crc != 0 ))
