#!/usr/bin/env bash
# Our validator engine on XRPLF's public AlphaNet (network 24100) for hours, read-only: a soak, 2026-12-09.
#
# The same listen-only peer as listen.sh (one outbound connection to the hub's peer port, the engine's own handshake,
# a throwaway secp256k1 node identity, `Crawl: private`, pongs and nothing else), for SECS seconds (default 8 hours).
# It streams what it sees: every relayed transaction (tx.jsonl), every event (events.jsonl: connections, each ledger the
# engine's tally saw reach quorum, each validation, list and manifest messages, anything from an unlisted key) and its
# counts every minute (progress.json). A newer list from the pinned publisher is applied as xrpld would apply it.
# Reconnects are polite: at most 12, the wait doubling from 60 s to 15 min after a short-lived connection, never more
# than 3 in an hour.
#
# Every 10 minutes soak_check.py holds the engine's ledgers against AlphaNet's RPC (skip list + spot checks), watches
# the status feed (last_deploy, keys, amendments), and runs each new relayed transaction through the engine's mempool
# check against AlphaNet's state at that moment, then looks up what AlphaNet did with the sampled ones. Every RPC request
# goes through rpc_proxy.py on 127.0.0.1: one at a time, at least 2 s apart, cached where the answer cannot change.
#   bash soak.sh            (SECS=28800 by default)
# Needs $W/bin/pq_peer_listen and $W/bin/pq_mempool_check (branch pq/alphanet-live, feature pq), and the engine codec's
# definitions.json at $W/engine_definitions.json. No build lock: no build runs here.
set -uo pipefail
SECS=${SECS:-28800}
W=${W:-$HOME/pq-work/alphanet-soak}
HERE=$(cd "$(dirname "$0")" && pwd)
PEER=alphanet.rpc.xrplf.org:51245
RPC=https://alphanet.rpc.xrplf.org
PORT=${PORT:-15999}
UA="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"
# SHA-256 of the list publisher's key (hex text) as AlphaNet served it on 2026-12-08 15:45Z.
PIN_SHA256=7429b6f6f0e9b31ee309990dd595fa92166da51f83994aba355231cc4ead2582
STAMP=$(date -u +%Y-%m-%d-%H%M)
OUT=$W/out/$STAMP
mkdir -p "$OUT/status"
for b in pq_peer_listen pq_mempool_check; do [ -x "$W/bin/$b" ] || { echo "missing $W/bin/$b"; exit 2; }; done
export PROXY=http://127.0.0.1:$PORT MEMPOOL_CHECK=$W/bin/pq_mempool_check
rm -f "$W/STOP"

echo "== AlphaNet soak $STAMP (UTC), $SECS s"
sha256sum "$W/bin/pq_peer_listen" "$W/bin/pq_mempool_check" | sed 's|  .*/| |' | tee "$OUT/binaries.sha256"
python3 -I "$HERE/rpc_proxy.py" "$RPC" "$PORT" "$OUT/rpc-requests.jsonl" 2.0 > "$OUT/proxy.log" 2>&1 &
PROXY_PID=$!
for _ in $(seq 20); do curl -s -m 2 "$PROXY/stats" > /dev/null && break; sleep 0.5; done
rpc() { curl -sS -m 300 -H 'Content-Type: application/json' -d "$1" "$PROXY"; }
curl -sS -m 30 -A "$UA" https://alphanet.vl.xrplf.org/vl.json -o "$OUT/vl.json"
curl -sS -m 30 -A "$UA" https://alphanet.ws.xrplf.org/status/api/network -o "$OUT/status-before.json"
rpc '{"method":"server_info","params":[{}]}' > "$OUT/server-info-before.json"
rpc '{"method":"server_definitions","params":[{}]}' > "$OUT/server_definitions.json"
rpc '{"method":"ledger_entry","params":[{"index":"7DB0788C020F02780A673DC74757F23823FA3014C1866E72CC4CD8B226CD6EF4","ledger_index":"validated"}]}' > "$OUT/amendments-before.json"
cp "$W/engine_definitions.json" "$OUT/engine_definitions.json"
PIN=$(python3 -I - "$OUT/vl.json" "$PIN_SHA256" <<'PY'
import hashlib, json, sys
k = json.load(open(sys.argv[1]))["public_key"]
sys.exit("the list's publisher is not the pinned one") if hashlib.sha256(k.encode()).hexdigest() != sys.argv[2] else print(k)
PY
) || { kill "$PROXY_PID"; exit 3; }
python3 -I - "$OUT" <<'PY'
import hashlib, json, sys
out = sys.argv[1]
si = json.load(open(f"{out}/server-info-before.json"))["result"]["info"]
am = json.load(open(f"{out}/amendments-before.json"))["result"]["node"]["Amendments"]
h = lambda n: hashlib.sha512(n.encode()).hexdigest()[:64].upper()
print(f"   hub: {si['build_version']}, network {si['network_id']}, {si['server_state']}, {si['peers']} peers, validated {si['validated_ledger']['seq']}, complete {si['complete_ledgers']}")
print("   enabled: " + ", ".join(f"{n} {h(n) in am}" for n in ("Quantum", "QuantumFalcon", "QuantumUOV", "OnChainManifests", "WitnessSeparation")) + f"; {len(am)} in all")
st = json.load(open(f"{out}/status-before.json"))
print(f"   status feed: last_deploy {st['network']['last_deploy']['date']} {st['network']['last_deploy']['sha'][:10]}; " + ", ".join(f"{n['name']} {n['server_state']}" for n in st["nodes"]))
PY

echo "== the listener ($SECS s)"
"$W/bin/pq_peer_listen" --peer "$PEER" --network-id 24100 --algo falcon --profile alphanet \
  --quantum on --quantum-falcon on --quantum-uov on --on-chain-manifests on \
  --vl "$OUT/vl.json" --vl-pin "$PIN" --want-keys 6 --crawl private \
  --reconnects 12 --reconnect-wait 60 --reconnect-max-wait 900 --reconnects-per-hour 3 --apply-lists on \
  --keep 3000 --tx-out "$OUT/tx.jsonl" --events-out "$OUT/events.jsonl" --progress-out "$OUT/progress.json" --progress-every 60 \
  --secs "$SECS" --stop-file "$W/STOP" --out "$OUT/capture.json" > "$OUT/listener.log" 2>&1 &
LPID=$!
echo "   listener pid $LPID, proxy pid $PROXY_PID, out $OUT"
echo "$LPID $PROXY_PID" > "$OUT/pids"

# Every 10 minutes while the listener runs, a check (the first after 10 minutes).
next=$(( $(date +%s) + 600 ))
while kill -0 "$LPID" 2>/dev/null; do
  sleep 5
  if [ "$(date +%s)" -ge "$next" ]; then
    python3 -I "$HERE/soak_check.py" batch "$OUT" >> "$OUT/check.log" 2>&1 || echo "check failed at $(date -u +%H:%M)" >> "$OUT/check.log"
    tail -1 "$OUT/check.log" | cut -c1-300
    next=$(( $(date +%s) + 600 ))
  fi
done
wait "$LPID"; rc=$?
grep -v -E '^    ' "$OUT/listener.log" | cut -c1-240 | tail -40 | sed 's/^/   /'
echo "   listener exit: $rc"

echo "== the last checks (outcomes of the sampled transactions, the last ledgers)"
python3 -I "$HERE/soak_check.py" final "$OUT" >> "$OUT/check.log" 2>&1
tail -3 "$OUT/check.log"
curl -sS -m 30 -A "$UA" https://alphanet.ws.xrplf.org/status/api/network -o "$OUT/status-after.json"
curl -s "$PROXY/stats" > "$OUT/proxy-stats.json"
kill "$PROXY_PID" 2>/dev/null
echo "== out $OUT, listener rc $rc"
exit $(( rc != 0 ))
