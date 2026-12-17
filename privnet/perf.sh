#!/usr/bin/env bash
# perf.sh <algo> [secs]: GAP D (2026-12-17), the performance runs (the engine doc performance-2026-12-17.md §3).
#   algo: base (secp256k1 validators and accounts), mldsa44, uov, falcon or shrincs (that key type's validators and
#   accounts). secs: the load's length (1800; 180 for the shakedown). VALIDATORS=secp256k1 keeps classic validators
#   under a post-quantum run (the fallback the plan names, used only if that key type's validators cannot form).
# Four xrpld 5f17c29 nodes on 127.0.0.1: n1-n3 validators (quorum 2), n4 a non-validating peer and the submission
# server; AlphaNet's 78 enabled amendments in every run; logging at warning. Then perf_drill.py run: accounts, our SDK
# signing every transaction (pq_referee bulk-sign), the paced load, the engine's checker and listener, the samplers,
# the record. Never leaves anything running (the trap stops this script's xrpld PIDs only).
# Seeds and tokens stay in ~/pq-work/privnet/{falcon-keys,three-keys,perf-keys} (mode 700); configs are mode 600 and
# copied out only redacted; no record holds a seed or a secret key.
# Run it as: bash perf.sh <algo>, best under a lock, low priority and a memory guard (perf-chain.sh takes one as WRAP).
set -uo pipefail
ALGO=${1:-}
SECS=${2:-1800}
case "$ALGO" in base|mldsa44|uov|falcon|shrincs) ;; *) echo "algo is base, mldsa44, uov, falcon or shrincs"; exit 2 ;; esac
P=$HOME/pq-work/privnet
XRPLD=${XRPLD:-$HOME/pq-work/bin/xrpld-alphanet-5f17c29}
VK=${VK:-$HOME/pq-work/bin/validator-keys-shrincs-3bcfc37}
PREF=${PREF:-$P/bin/pq_referee_perf}
CHECK=${CHECK:-$P/bin/pq_mempool_check_rel}    # release builds of the engine at c695721d (the
#   shakedown showed the L10 and GAP B binaries were debug builds: 16 checks a second)
LISTEN=${LISTEN:-$P/bin/pq_peer_listen_rel}
SKEYS=$P/falcon-keys/keys.json
RUN=$P/perf-run-$ALGO
WORK=$P/perf-work-$ALGO
DATE=${DATE:-$(date +%Y-%m-%d)}
STAMP=$(date -u +%Y-%m-%d-%H%M)
OUT=$P/perf-out/$STAMP-$ALGO-$SECS
NETWORK_ID=24199
# The validators' keys: classic for the baseline (or VALIDATORS=secp256k1), else the run's key type.
VT=${VALIDATORS:-}
[ "$ALGO" = base ] && VT=secp256k1
if [ -z "$VT" ]; then case "$ALGO" in mldsa44) VT=dilithium ;; *) VT=$ALGO ;; esac; fi
case "$VT" in secp256k1|dilithium|uov|falcon|shrincs) ;; *) echo "VALIDATORS is secp256k1 or empty"; exit 2 ;; esac
id_of() { python3 -I -c 'import hashlib,sys; print(hashlib.sha512(sys.argv[1].encode()).hexdigest()[:64].upper())' "$1"; }
# AlphaNet's 80 enabled amendments (its public RPC, 16 Dec 2026) less XChainBridge and fixXChainRewardRounding, obsolete
# in 5f17c29: the account-matrix drill's set (three.sh am).
AMENDS="AMMClawback AMMCurves BatchV1_1 Beneficiary ConfidentialMPTKeyRotation ConfidentialTransfer ConfidentialTransferLattice ConfidentialVoting Cosign CouponPayments Credentials DID DeepFreeze DynamicMPT DynamicNFT Firewall LendingProtocol LendingProtocolV1_1 LendingProtocolV1_2 LoanCollateral MPTStructuredData MPTokensV1 MPTokensV2 ManagedVault NFTokenMintOffer OfferQualifiers OnChainManifests Options Passkey PermissionDelegationV1_1 PermissionedDEX PermissionedDomains PerpetualFutures PriceOracle Quantum QuantumFalcon QuantumMLDSA65 QuantumShrincs QuantumSphincs QuantumUOV Repo SingleAssetVault SmartContract SmartEscrow Sponsor StructuredCredit Subscription TokenEscrow TokenIssuance TokenPaychan VaultContinuousAccrual fixAMMClawbackRounding fixAMMv1_2 fixAMMv1_3 fixBatchV1_2 fixCleanup3_1_3 fixCleanup3_2_0 fixCleanup3_3_0 fixCleanup3_4_0 fixCleanup3_5_0 fixCleanup3_6_0 fixDirectoryLimit fixEmptyDID fixEnforceNFTokenTrustline fixEnforceNFTokenTrustlineV2 fixFrozenLPTokenTransfer fixIncludeKeyletFields fixInnerObjTemplate2 fixInvalidTxFlags fixMPTDeliveredAmount fixNFTokenPageLinks fixPayChanCancelAfter fixPreviousTxnID fixPriceOracleOrder fixReducedOffersV2 fixRemoveNFTokenAutoTrustLine fixTokenEscrowV1 fixTokenEscrowV1_1"
declare -A PID

[ "$(echo $AMENDS | wc -w)" = 78 ] || { echo "amendments: not 78"; exit 2; }
[ "$(id_of Quantum)" = 8BDE7A46A94C208C968B694659D99F89D5552A1F89F1879B7315AF2ADB3F390B ] || { echo "amendment IDs?"; exit 2; }
for port in 15911 15912 15913 15914 15921 15922 15923 15924 15931 15932 15933 15934; do
  ss -ltn | grep -q ":$port " && { echo "port $port already in use, refusing"; exit 2; }
done
for b in "$XRPLD" "$VK" "$PREF" "$CHECK" "$LISTEN"; do [ -x "$b" ] || { echo "missing $b"; exit 2; }; done
pgrep -f "[s]epa backtest" > /dev/null && { echo "a SEPA backtest is running: not starting"; exit 2; }
[ "$(awk '/MemAvailable/{print int($2/1048576)}' /proc/meminfo)" -ge 7 ] || { echo "less than 7 GB free: not starting"; exit 2; }
stop_all() { for p in "${PID[@]}"; do kill "$p" 2>/dev/null; done; sleep 5
             for p in "${PID[@]}"; do kill -9 "$p" 2>/dev/null; done; }
trap 'stop_all; echo "all xrpld of this run stopped"' EXIT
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
               case " $2 " in *" $st "*) [ "$seq" -ge "$3" ] && { echo "   n$1: $st, $peers peers, validated $seq (${i}s)"; return 0; } ;; esac
               sleep 1; done; read -r st peers seq < <(info $1); echo "   n$1: TIMEOUT at $st, $peers peers, validated $seq"; return 1; }
sockets() { for p in "${PID[@]}"; do ss -tunap 2>/dev/null | grep "pid=$p,"; done; }
nonlocal() { grep -v -E '127\.0\.0\.1:[0-9]+ +(127\.0\.0\.1:[0-9]+|0\.0\.0\.0:\*|\*:\*)' "$@" | grep -q .; }
start_node() { "$XRPLD" --conf "$RUN/n$1/xrpld.cfg" --quorum 2 --start >> "$RUN/n$1/stdout.log" 2>&1 & PID[$1]=$!; }
node_keys() { rpc 1592$1 '{"method":"server_info"}' | python3 -I -c 'import json,sys
i=json.load(sys.stdin)["result"]["info"]; v=i.get("pubkey_validator","")
print("   n'$1':", i.get("server_state"), "| identity", len(i.get("pubkey_node","")), "chars | validator key", len(v), "chars", v[:6] + "…")'; }

mkdir -p "$OUT"
echo "== perf $STAMP (UTC): $ALGO, $SECS s; validators: $VT"
{
  echo "xrpld $("$XRPLD" --version 2>/dev/null | head -1) sha256 $(sha256sum "$XRPLD" | cut -c1-16)"
  for b in "$VK" "$PREF" "$CHECK" "$LISTEN"; do echo "$(basename "$b") sha256 $(sha256sum "$b" | cut -c1-16)"; done
} | tee "$OUT/versions.txt" | sed 's/^/   /'

# ---- the validators' keys --------------------------------------------------------------------------------------------
if [ "$VT" = secp256k1 ]; then
  [ -s "$SKEYS" ] || { echo "missing the classic validator keys"; exit 4; }
  KEYS=""
elif [ "$VT" = shrincs ]; then
  KEYS=$P/three-keys          # the SHRINCS tokens of the three-algorithm drill (XRPLF's tool @3bcfc37)
else
  KEYS=$P/perf-keys/$VT
  mkdir -p "$KEYS"; chmod 700 "$P/perf-keys" "$KEYS"
  case "$VT" in dilithium) TKT="--token-key-type dilithium" ;; *) TKT="" ;; esac
  for n in 1 2 3; do
    D=$KEYS/v$n
    if [ ! -s "$D/token.txt" ]; then
      mkdir -p "$D"; chmod 700 "$D"
      "$VK" create_keys --key-type "$VT" --keyfile "$D/validator-keys.json" > "$D/create_keys.log" 2>&1 \
        || { echo "   create_keys failed:"; sed 's/^/     /' "$D/create_keys.log" | grep -v -i secret; exit 4; }
      "$VK" create_token $TKT --keyfile "$D/validator-keys.json" > "$D/token.txt" 2> "$D/create_token.stderr" \
        || { echo "   create_token failed:"; sed 's/^/     /' "$D/create_token.stderr"; exit 4; }
      chmod 600 "$D"/*.json "$D/token.txt"
    fi
  done
  python3 -I - "$KEYS" <<'PY' || { echo "   the tokens did not check out"; exit 4; }
import base64, json, os, re, sys
K = sys.argv[1]
pub, hexes = [], []
for n in (1, 2, 3):
    D = os.path.join(K, f"v{n}")
    t = open(os.path.join(D, "token.txt")).read()
    key = re.search(r"validator public key:\s*(\S+)", t).group(1)
    tok = "".join(t.split("[validator_token]", 1)[1].strip().split("\n\n", 1)[0].split())
    m = base64.b64decode(json.loads(base64.b64decode(tok))["manifest"])
    pub.append({"name": f"n{n}", "validator_public_key": key, "manifest_len": len(m)})
    hexes.append(m.hex().upper())
    print(f"   n{n}: {key[:8]}… ({len(key)} chars), manifest {len(m):,} bytes")
json.dump(pub, open(os.path.join(K, "public.json"), "w"), indent=1)
open(os.path.join(K, "manifests.hex"), "w").write("".join(h + "\n" for h in hexes))
PY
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
    for m in 1 2 3 4; do [ $m != $1 ] && printf '127.0.0.1 1591%s\n' $m; done
    printf '\n[node_size]\ntiny\n\n[node_db]\ntype=NuDB\npath=%s/db/nudb\n\n[database_path]\n%s/db\n\n' "$D" "$D"
    printf '[debug_logfile]\n%s/debug.log\n\n' "$D"
    printf '[rpc_startup]\n{ "command": "log_level", "severity": "warning" }\n\n'
    if [ "$1" -le 3 ]; then
      if [ "$VT" = secp256k1 ]; then
        printf '[validation_seed]\n'
        python3 -I -c 'import json,sys; print(next(k["seed"] for k in json.load(open(sys.argv[1])) if k["name"]==sys.argv[2]))' "$SKEYS" "n$1s"
      else
        printf '[validator_token]\n'
        awk '/^\[validator_token\]/ { f = 1; next } f && /^[[:space:]]*$/ { exit } f' "$KEYS/v$1/token.txt"
        if [ "$VT" = uov ]; then printf '\n[validator_ephemeral_key_type]\nuov\n'
        else printf '\n[validator_key_type]\n%s\n' "$VT"; fi
      fi
      printf '\n'
    fi
    printf '[validators]\n'
    if [ "$VT" = secp256k1 ]; then
      python3 -I -c 'import json,sys; print("\n".join(k["public"] for k in json.load(open(sys.argv[1])) if k["name"].endswith("s")))' "$SKEYS"
    else
      python3 -I -c 'import json,sys; print("\n".join(v["validator_public_key"] for v in json.load(open(sys.argv[1]))))' "$KEYS/public.json"
    fi
    printf '\n[features]\n'
    for a in $AMENDS; do printf '%s\n' "$a"; done
    printf '\n[amendments]\n'
    for a in $AMENDS; do printf '%s %s\n' "$(id_of $a)" "$a"; done
    printf '\n[ssl_verify]\n0\n'
  } > "$D/xrpld.cfg"
  chmod 600 "$D/xrpld.cfg"
}

rc=0
rm -rf "$RUN" "$WORK"; mkdir -p "$RUN" "$WORK"; chmod 700 "$WORK"
echo "== the network: n1-n3 validators ($VT), n4 the submission server"
for n in 1 2 3 4; do write_cfg $n; start_node $n; done
for n in 1 2 3 4; do wait_up 1592$n ${PID[$n]} || { echo "n$n did not start"; tail -20 "$RUN/n$n/stdout.log" | cut -c1-200; exit 5; }; done
echo "   xrpld PIDs (this run's): ${PID[*]}"
sockets > "$OUT/sockets-before.txt"
nonlocal "$OUT/sockets-before.txt" && { echo "   a socket not on 127.0.0.1: stopping"; cat "$OUT/sockets-before.txt"; exit 5; }
OK=1; for n in 1 2 3; do wait_state $n proposing 3 ${FORM_SECS:-300} || OK=0; done
wait_state 4 "full tracking" 3 120 || OK=0
for n in 1 2 3 4; do node_keys $n; done
if [ $OK != 1 ]; then
  echo "   the network did NOT form with $VT validators"
  for n in 1 2 3; do grep -hE "FTL|ERR|anifest" "$RUN/n$n/debug.log" 2>/dev/null | sed -E 's/^\S+ \S+ \S+ //' \
    | sed -E 's/[0-9A-Fa-f]{16,}/<hex>/g' | sort | uniq -c | sort -rn | head -5 | cut -c1-200 | sed 's/^/     /'; done
  echo "{\"formed\": false, \"validators\": \"$VT\"}" > "$OUT/formed.json"
  exit 6
fi
echo "{\"formed\": true, \"validators\": \"$VT\"}" > "$OUT/formed.json"

MAN=""; [ -n "$KEYS" ] && MAN=$KEYS/manifests.hex
python3 -I -u "$P/perf_drill.py" run --algo "$ALGO" --secs "$SECS" --ref "$PREF" --check "$CHECK" --listen "$LISTEN" \
  --out "$OUT" --work "$WORK" --pids "1:${PID[1]},2:${PID[2]},3:${PID[3]},4:${PID[4]}" --manifests "$MAN" \
  --validators "$VT" --threads ${THREADS:-10} --in-flight "${IN_FLIGHT:-overlay}" --date "$DATE" 2>&1 | tee "$OUT/drill-console.log"
[ "${PIPESTATUS[0]}" = 0 ] || rc=7

echo "== after the run"
sockets > "$OUT/sockets-after.txt"
nonlocal "$OUT/sockets-after.txt" && { echo "   a socket not on 127.0.0.1"; rc=8; }
for n in 1 2 3 4; do
  rpc 1592$n '{"method":"server_info"}' | python3 -I -c 'import json,sys
i=json.load(sys.stdin)["result"]["info"]
print(json.dumps({k: i.get(k) for k in ("server_state","peers","complete_ledgers","load_factor","uptime","io_latency_ms","jq_trans_overflow","peer_disconnects","peer_disconnects_resources")}))' > "$OUT/n$n-server_info-end.json" 2>/dev/null
  echo "   n$n: $(cat "$OUT/n$n-server_info-end.json" 2>/dev/null | cut -c1-200)"
  # (two FTL lines are [rpc_startup]'s own echo of the log_level command: "Startup RPC:", "Result: {}")
  echo "   n$n: $(grep -E ':(ERR|FTL)' "$RUN/n$n/debug.log" 2>/dev/null | grep -c -v -E 'Startup RPC|Result: \{\}') ERR/FTL lines (not the startup RPC's); db $(du -sh "$RUN/n$n/db" | cut -f1)"
  grep -hE ':(ERR|FTL)' "$RUN/n$n/debug.log" 2>/dev/null | grep -v -E 'Startup RPC|Result: \{\}' | sed -E 's/^\S+ \S+ \S+ //; s/[0-9A-Fa-f]{16,}/<hex>/g' | sort | uniq -c \
    | sort -rn | head -4 | cut -c1-200 | sed 's/^/      /'
done > "$OUT/after.txt"
cat "$OUT/after.txt"
for n in 1 4; do
  sed -E "/^\[validation_seed\]/{n;s/.*/<redacted: the validation seed>/}; /^\[validator_token\]/,/^\[/{/^\[/!s/.+/<redacted: the token>/}; s#$RUN/n$n#<node dir>#g" \
    "$RUN/n$n/xrpld.cfg" > "$OUT/n$n-xrpld.cfg.redacted"
done
exit $rc
