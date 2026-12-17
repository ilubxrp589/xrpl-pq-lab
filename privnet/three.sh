#!/usr/bin/env bash
# The three-algorithm private-network drill (2026-12-14): three validators of XRPLF xrpld 5f17c29 (AlphaNet's build,
# 3.5.0-alphanet.3+5f17c29, built here with OnChainManifests forced supported) and our engine beside them.
#   on    net 1: QuantumMLDSA65, QuantumSphincs, QuantumShrincs, Quantum, QuantumUOV, QuantumFalcon, OnChainManifests,
#         BatchV1_1 voted into genesis. SHRINCS validators from XRPLF's validator-keys tool (alphanet-shrincs-validator-
#         keys @3bcfc371), [validator_key_type] shrincs. Then three_drill.py run --mode on, with the engine's listener
#         (pq_peer_listen --algo shrincs) on n1 for ten minutes beside it.
#   off   net 2: the three off, the five others on; three classic secp256k1 validators ([validation_seed], the keys of
#         the Falcon run). Then three_drill.py run --mode off.
#   q3a   net 3a: QuantumShrincs alone, the SHRINCS validators. q3b: + Quantum. q3c: + QuantumUOV. Whether the network
#         forms, what each node trusts, and every log line that names a manifest; in q3a the engine's listener too.
#   kt-off, kt-on, kt-mix   open question Q4 (the engine doc's §10): three classic secp256k1 validators (the off run's
#         keys); the key-type amendments (Quantum, QuantumUOV, QuantumFalcon, QuantumMLDSA65, QuantumSphincs,
#         QuantumShrincs, Passkey) all off, all on, or mixed (Quantum, QuantumMLDSA65, QuantumShrincs on); every one
#         not on is also vetoed, so none can come on at genesis by its default vote. Then three_drill.py run --mode
#         kt-*: every key type as a channel key (create, claim) and as a MessageKey.
#   pk-on, pk-off   P-256 keys and passkey signatures (2026-12-14, the engine doc passkey-2026-12-14.md §8): three
#         classic secp256k1 validators; Passkey and BatchV1_1 at genesis (pk-on), or BatchV1_1 with Passkey vetoed
#         (pk-off). Then three_drill.py run --mode pk-*, the driver acting as the authenticator; the engine's checker
#         is pq_mempool_check_pk.
#   ps-on   GAP C (2026-12-17, the engine doc passkey-signing-2026-12-17.md §4): pk-on's network (Passkey and
#         BatchV1_1 at genesis), every P-256 signature made by OUR SDK (pq_referee built with pq,passkey: PSREF); the
#         engine's checker is pq_mempool_check_l10 with --signing-authority on.
#   lt-on, lt-off, ct-off   Lether L2 (2026-12-14, the engine doc lether-l2-2026-12-14.md §7): the confidential MPT
#         rows that need no proof. Three classic secp256k1 validators; MPTokensV1, Credentials, ConfidentialTransfer and
#         ConfidentialTransferLattice at genesis (lt-on), the lattice vetoed (lt-off), or ConfidentialTransfer and the
#         lattice vetoed (ct-off). Then three_drill.py run --mode lt-*|ct-off; the engine's checker is
#         pq_mempool_check_lattice (with its predicted result).
#   lp-on, lp-off, lp-ctoff   Lether L4 (2026-12-15, the engine doc lether-l4-2026-12-15.md §5): the same networks as
#         lt-on, lt-off and ct-off, with GENUINE lattice proofs made by XRPLF's C prover through the test-only driver
#         lattice-proof-driver.c (DRIVER, built on the build machine; its secrets stay in its memory). Then
#         three_drill.py run --mode lp-*; the engine's checker is pq_mempool_check_lattice_l4 (it verifies the proofs).
#   lo-on, lo-off, lo-ctoff   Lether L6 (2026-12-15, the engine doc lether-l4-2026-12-15.md §7): the same networks, with
#         every lattice proof made by OUR SDK's prover through pq_referee's lattice-* commands (LREF: a referee built
#         with the `lattice` feature; the drill keeps the lattice secrets in its memory and gives them on standard
#         input); the same L4 checker, unchanged.
#   lc-on   Lether L7 (2026-12-15, the engine doc lether-l4-2026-12-15.md §9): a confidential Send's CredentialIDs, our
#         prover's proofs (LREF), the engine's checker built from the L7 code (pq_mempool_check_lattice_l7).
#   sa-on   L8 (2026-12-15, the engine doc signing-authority-2026-12-15.md §4): who may sign. The lc-on amendments and
#         QuantumMLDSA65; our prover (LREF) and the three-algorithm referee (REF, for ML-DSA-65); the engine's checker
#         built from the L8 code (pq_mempool_check_l8), run with --signing-authority on.
#   ol-on   L9 (2026-12-15, the engine doc open-ledger-2026-12-15.md §6): the open ledger, back to back. The lc-on
#         amendments; our prover (LREF); the engine's checker built from the L9 code (pq_mempool_check_l9), run with
#         --signing-authority on --in-flight on, and a second instance with --in-flight off.
# Localhost only: every port on 127.0.0.1, [peer_private] 1, [ips_fixed] = the other local nodes, network_id 24199;
# sockets recorded before and after. Never leaves anything running (the trap stops this script's xrpld PIDs only).
# Seeds and tokens stay in ~/pq-work/privnet/three-keys (mode 700); node configs are mode 600 and copied out only with
# the token or seed redacted; no record holds a seed or a secret key.
set -uo pipefail
MODE=${1:-on}
#   ol-b    L10b (2026-12-15, open-ledger-2026-12-15.md §8): ol-on again, the checker built from the L10b code
#         (pq_mempool_check_l10) run with --in-flight overlay: who may sign judged on the in-flight changes too.
#   am      L11 (2026-12-16, the engine doc account-matrix-2026-12-16.md §3): XRPLF's "Every place a key signs" matrix
#         with our SDK signing (pq_referee_matrix: every key type and the lattice prover) and L10's checker
#         (--signing-authority on --in-flight overlay); AlphaNet's enabled amendments less the two obsolete in 5f17c29 (78).
#   am-lether  L11's second record (account-matrix-2026-12-16.md §5): the Lether rows alone, DepositAuth set.
#   pl      GAP A (2026-12-17, the engine doc publisher-keys-2026-12-17.md §2): validator-list publisher keys of every
#         type. The am network (AlphaNet's 78), then four servers that do not validate and read lists from files:
#         n4 (peers, no [validators]), n5, n6 (no key-type amendment) and n7 (an ML-DSA-65 publisher) alone, each
#         with [ips_fixed] on a closed local port. publisher_drill.py make signs the lists with our SDK
#         (pq_referee_vl: vl-sign), collect reads each server's view and runs the engine's pq_vl_check (CHECK).
#   vk      GAP B (2026-12-17, the engine doc validators-mldsa65-slhdsa-2026-12-17.md §2): validators on ML-DSA-65 and
#         SLH-DSA, AlphaNet's 78 amendments. Phase 1: a key server (standalone xrpld, logging at warning) and
#         validator_drill.py keys make three SLH-DSA tokens (manifest by our SDK's vl-sign, signing secret by xrpld's
#         validation_create) and ask validation_create for ml-dsa-65. Phase 2: three ML-DSA-65 validators
#         ([validation_seed], [validator_key_type] ml-dsa-65), each alone, given 60 s. Phase 3: three SLH-DSA validators
#         ([validator_key_type] sphincs) with the engine's listener (pq_peer_listen_gb --algo sphincs) and the watch,
#         600 s; validator_drill.py collect writes the record.
#   vl      GAP E (2026-12-17, the engine doc vote-lock-2026-12-17.md §5): ConfidentialVoting's vote lock. The am
#         network (AlphaNet's 78); a ballot created and voted on (its proofs by the test-only ballot-proof-driver.c,
#         VDRIVER), then confidential converts by the voter while locked and after the ballot closes; our SDK signing
#         (pq_referee_matrix) and the engine's checker built from the GAP E code (pq_mempool_check_ge).
#   bl      Ballots (2026-12-17, the engine doc ballots-2026-12-17.md §5): ConfidentialVoting's four ballot types in the
#         engine. The am network; forgeries, the ledger reads before each type's first proof, a Convert while the
#         vote is in flight, a ballot finalized and deleted (its proofs by VDRIVER); the engine's checker built from
#         the ballots code (pq_mempool_check_bl), a second one with the in-flight record off.
#   bl-off  the same network less ConfidentialVoting (vetoed): each ballot type refused.
#   bo      Ballot options (2026-12-17, ballots-2026-12-17.md §7): bl's network; ballots of 2, 3, 4 and 8 options and a
#         vote on each, built as xrpld's test helper builds a cast (VDRIVER's X command).
case "$MODE" in on|off|q3a|q3b|q3c|kt-off|kt-on|kt-mix|pk-on|pk-off|ps-on|lt-on|lt-off|ct-off|lp-on|lp-off|lp-ctoff|lo-on|lo-off|lo-ctoff|lc-on|sa-on|ol-on|ol-b|am|am-lether|pl|vk|vl|bl|bl-off|bo) ;;
  *) echo "mode is on, off, q3a, q3b, q3c, kt-off|on|mix, pk-on|off, ps-on, lt-on|lt-off|ct-off, lp-on|lp-off|lp-ctoff, lo-on|lo-off|lo-ctoff, lc-on, sa-on, ol-on, ol-b, am, am-lether, pl, vk, vl, bl, bl-off or bo"; exit 2 ;; esac
case "$MODE" in off|kt-*|pk-*|ps-*|lt-*|ct-off|lp-*|lo-*|lc-*|sa-*|ol-*|am|am-lether|pl|vl|bl|bl-off|bo) CLASSIC=1 ;; *) CLASSIC=0 ;; esac
P=$HOME/pq-work/privnet
XRPLD=${XRPLD:-$HOME/pq-work/bin/xrpld-alphanet-5f17c29}
VK=${VK:-$HOME/pq-work/bin/validator-keys-shrincs-3bcfc37}
REF=$P/bin/pq_referee_three
case "$MODE" in pk-*) CHECK=${CHECK:-$P/bin/pq_mempool_check_pk} ;; lt-*|ct-off) CHECK=${CHECK:-$P/bin/pq_mempool_check_lattice} ;;
  lp-*|lo-*) CHECK=${CHECK:-$P/bin/pq_mempool_check_lattice_l4} ;;
  lc-*) CHECK=${CHECK:-$P/bin/pq_mempool_check_lattice_l7} ;;
  sa-*) CHECK=${CHECK:-$P/bin/pq_mempool_check_l8} ;;
  ol-b|am|am-lether|ps-*) CHECK=${CHECK:-$P/bin/pq_mempool_check_l10} ;;
  vl) CHECK=${CHECK:-$P/bin/pq_mempool_check_ge} ;;
  bl|bl-off|bo) CHECK=${CHECK:-$P/bin/pq_mempool_check_bl} ;;
  pl) CHECK=${CHECK:-$P/bin/pq_vl_check} ;;
  vk) CHECK=${CHECK:-$P/bin/pq_peer_listen_gb} ;;
  ol-*) CHECK=${CHECK:-$P/bin/pq_mempool_check_l9} ;;
  *) CHECK=${CHECK:-$P/bin/pq_mempool_check_three} ;; esac
[ "$MODE" = vk ] && LISTEN=${LISTEN:-$P/bin/pq_peer_listen_gb}
LISTEN=${LISTEN:-$HOME/pq-work/alphanet-listen/bin/pq_peer_listen_shrincs}
KEYS=$P/three-keys
# The validators' key type ([validator_key_type]) and keys: SHRINCS from XRPLF's tool, or (vk) SLH-DSA tokens.
VKT=shrincs
[ "$MODE" = vk ] && { VKT=sphincs; KEYS=$P/three-keys-vk; RUN0=$P/three-run-vk0; }
SKEYS=$P/falcon-keys/keys.json
RUN=$P/three-run-$MODE
DATE=${DATE:-$(date +%Y-%m-%d)}
STAMP=$(date -u +%Y-%m-%d-%H%M)
OUT=$P/three-out/$STAMP-$MODE
NETWORK_ID=24199
id_of() { python3 -I -c 'import hashlib,sys; print(hashlib.sha512(sys.argv[1].encode()).hexdigest()[:64].upper())' "$1"; }
case "$MODE" in
  on)  AMENDS="Quantum QuantumUOV QuantumFalcon QuantumMLDSA65 QuantumSphincs QuantumShrincs OnChainManifests BatchV1_1" ;;
  off) AMENDS="Quantum QuantumUOV QuantumFalcon OnChainManifests BatchV1_1" ;;
  q3a) AMENDS="QuantumShrincs" ;;
  q3b) AMENDS="QuantumShrincs Quantum" ;;
  q3c) AMENDS="QuantumShrincs QuantumUOV" ;;
  kt-off) AMENDS="" ;;
  kt-on) AMENDS="Quantum QuantumUOV QuantumFalcon QuantumMLDSA65 QuantumSphincs QuantumShrincs Passkey" ;;
  kt-mix) AMENDS="Quantum QuantumMLDSA65 QuantumShrincs" ;;
  pk-on|ps-on) AMENDS="Passkey BatchV1_1" ;;
  pk-off) AMENDS="BatchV1_1" ;;
  lt-on) AMENDS="MPTokensV1 Credentials ConfidentialTransfer ConfidentialTransferLattice" ;;
  lt-off) AMENDS="MPTokensV1 Credentials ConfidentialTransfer" ;;
  ct-off) AMENDS="MPTokensV1 Credentials" ;;
  lp-on) AMENDS="MPTokensV1 Credentials ConfidentialTransfer ConfidentialTransferLattice" ;;
  lp-off) AMENDS="MPTokensV1 Credentials ConfidentialTransfer" ;;
  lp-ctoff) AMENDS="MPTokensV1 Credentials" ;;
  lo-on) AMENDS="MPTokensV1 Credentials ConfidentialTransfer ConfidentialTransferLattice" ;;
  lo-off) AMENDS="MPTokensV1 Credentials ConfidentialTransfer" ;;
  lo-ctoff) AMENDS="MPTokensV1 Credentials" ;;
  lc-on) AMENDS="MPTokensV1 Credentials ConfidentialTransfer ConfidentialTransferLattice" ;;
  sa-on) AMENDS="MPTokensV1 Credentials ConfidentialTransfer ConfidentialTransferLattice QuantumMLDSA65" ;;
  ol-on|ol-b) AMENDS="MPTokensV1 Credentials ConfidentialTransfer ConfidentialTransferLattice" ;;
  # am: AlphaNet's 80 enabled amendments (its public RPC, 16 Dec 2026) less XChainBridge and fixXChainRewardRounding,
  # VoteBehavior::Obsolete in 5f17c29: the server vetoes an obsolete amendment, so no genesis vote enables it. The
  # Supported::No ones are supported in this build (as on AlphaNet), so they are on.
  am|am-lether|pl|vk|vl|bl|bl-off|bo) AMENDS="AMMClawback AMMCurves BatchV1_1 Beneficiary ConfidentialMPTKeyRotation ConfidentialTransfer ConfidentialTransferLattice ConfidentialVoting Cosign CouponPayments Credentials DID DeepFreeze DynamicMPT DynamicNFT Firewall LendingProtocol LendingProtocolV1_1 LendingProtocolV1_2 LoanCollateral MPTStructuredData MPTokensV1 MPTokensV2 ManagedVault NFTokenMintOffer OfferQualifiers OnChainManifests Options Passkey PermissionDelegationV1_1 PermissionedDEX PermissionedDomains PerpetualFutures PriceOracle Quantum QuantumFalcon QuantumMLDSA65 QuantumShrincs QuantumSphincs QuantumUOV Repo SingleAssetVault SmartContract SmartEscrow Sponsor StructuredCredit Subscription TokenEscrow TokenIssuance TokenPaychan VaultContinuousAccrual fixAMMClawbackRounding fixAMMv1_2 fixAMMv1_3 fixBatchV1_2 fixCleanup3_1_3 fixCleanup3_2_0 fixCleanup3_3_0 fixCleanup3_4_0 fixCleanup3_5_0 fixCleanup3_6_0 fixDirectoryLimit fixEmptyDID fixEnforceNFTokenTrustline fixEnforceNFTokenTrustlineV2 fixFrozenLPTokenTransfer fixIncludeKeyletFields fixInnerObjTemplate2 fixInvalidTxFlags fixMPTDeliveredAmount fixNFTokenPageLinks fixPayChanCancelAfter fixPreviousTxnID fixPriceOracleOrder fixReducedOffersV2 fixRemoveNFTokenAutoTrustLine fixTokenEscrowV1 fixTokenEscrowV1_1" ;;
esac
VETO=""
case "$MODE" in kt-*) for a in Quantum QuantumUOV QuantumFalcon QuantumMLDSA65 QuantumSphincs QuantumShrincs Passkey; do
  case " $AMENDS " in *" $a "*) ;; *) VETO="$VETO $a" ;; esac; done ;;
  pk-off) VETO=" Passkey" ;;
  bl-off) AMENDS=$(echo " $AMENDS " | sed 's/ ConfidentialVoting / /; s/^ //; s/ $//'); VETO=" ConfidentialVoting" ;;
  lt-off) VETO=" ConfidentialTransferLattice" ;;
  ct-off) VETO=" ConfidentialTransfer ConfidentialTransferLattice" ;;
  lp-off) VETO=" ConfidentialTransferLattice" ;;
  lp-ctoff) VETO=" ConfidentialTransfer ConfidentialTransferLattice" ;;
  lo-off) VETO=" ConfidentialTransferLattice" ;;
  lo-ctoff) VETO=" ConfidentialTransfer ConfidentialTransferLattice" ;; esac
declare -A PID

[ "$(id_of Quantum)" = 8BDE7A46A94C208C968B694659D99F89D5552A1F89F1879B7315AF2ADB3F390B ] || { echo "amendment IDs?"; exit 2; }
for port in 15911 15912 15913 15914 15915 15916 15917 15919 15921 15922 15923 15924 15925 15926 15927 15931 15932 15933 15934 15935 15936 15937; do
  ss -ltn | grep -q ":$port " && { echo "port $port already in use, refusing"; exit 2; }
done
for b in "$XRPLD" "$REF" "$CHECK" "$LISTEN"; do [ -x "$b" ] || { echo "missing $b"; exit 2; }; done
pgrep -f "[s]epa backtest" > /dev/null && { echo "a SEPA backtest is running: not starting"; exit 2; }
[ "$(awk '/MemAvailable/{print int($2/1048576)}' /proc/meminfo)" -ge 4 ] || { echo "less than 4 GB free"; exit 2; }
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
               [ "$st" = "$2" ] && [ "$seq" -ge "$3" ] && { echo "   n$1: $st, $peers peers, validated $seq (${i}s)"; return 0; }
               sleep 1; done; read -r st peers seq < <(info $1); echo "   n$1: TIMEOUT at $st, $peers peers, validated $seq"; return 1; }
sockets() { for p in "${PID[@]}"; do ss -tunap 2>/dev/null | grep "pid=$p,"; done; }
nonlocal() { grep -v -E '127\.0\.0\.1:[0-9]+ +(127\.0\.0\.1:[0-9]+|0\.0\.0\.0:\*|\*:\*)' "$@" | grep -q .; }
start_node() { "$XRPLD" --conf "$RUN/n$1/xrpld.cfg" --quorum 2 --start >> "$RUN/n$1/stdout.log" 2>&1 & PID[$1]=$!; }
node_keys() { rpc 1592$1 '{"method":"server_info"}' | python3 -I -c 'import json,sys
i=json.load(sys.stdin)["result"]["info"]; v=i.get("pubkey_validator","")
print("   n'$1':", i.get("server_state"), "| identity", len(i.get("pubkey_node","")), "chars | validator key", len(v), "chars", v[:6] + "…")'; }
trusted() { rpc 1592$1 '{"method":"validators"}' | python3 -I -c 'import json,sys
r=json.load(sys.stdin)["result"]; t=r.get("trusted_validator_keys") or []; s=r.get("signing_keys") or {}
print(len(t), "trusted,", len(s), "signing keys known:", ", ".join(f"{k[:6]}…" for k in t))'; }
manifest_lines() { # every debug.log line that names a manifest: counted, hex runs folded, first example kept
  python3 -I - "$RUN/n$1/debug.log" <<'PY'
import re, sys, collections
c, ex = collections.Counter(), {}
for line in open(sys.argv[1], errors="replace"):
    if "anifest" not in line:
        continue
    body = re.sub(r"^\S+ \S+ \S+ ", "", line.rstrip())
    key = re.sub(r"[0-9A-Fa-f]{16,}", "<hex>", re.sub(r"\b\d+\b", "<n>", body))
    c[key] += 1
    ex.setdefault(key, body[:300])
for k, n in c.most_common(12):
    print(f"     {n:5} x {ex[k]}")
PY
}

mkdir -p "$OUT"
echo "== three-algorithm drill $STAMP (UTC), mode $MODE: amendments at genesis: ${AMENDS:-none}${VETO:+; vetoed:$VETO}"
echo "   xrpld $("$XRPLD" --version 2>/dev/null | head -1), sha256 $(sha256sum "$XRPLD" | cut -c1-16)…"
echo "   pq_referee_three sha256 $(sha256sum "$REF" | cut -c1-16)…; $(basename "$CHECK") sha256 $(sha256sum "$CHECK" | cut -c1-16)…;" \
     "pq_peer_listen sha256 $(sha256sum "$LISTEN" | cut -c1-16)…"

if [ "$MODE" = vk ]; then
  VREF=${VREF:-$P/bin/pq_referee_vl}
  [ -x "$VREF" ] || { echo "missing $VREF"; exit 2; }
  rm -rf "$RUN0" "$KEYS"; mkdir -p "$RUN0/kg/db" "$KEYS"; chmod 700 "$KEYS"
  D=$RUN0/kg
  { printf '[server]\nport_rpc\n\n[port_rpc]\nport = 15924\nip = 127.0.0.1\nadmin = 127.0.0.1\nprotocol = http\n\n'
    printf '[network_id]\n%s\n\n[node_size]\ntiny\n\n[node_db]\ntype=NuDB\npath=%s/db/nudb\n\n[database_path]\n%s/db\n\n' \
      $NETWORK_ID "$D" "$D"
    printf '[debug_logfile]\n%s/debug.log\n\n' "$D"
    printf '[rpc_startup]\n{ "command": "log_level", "severity": "warning" }\n\n[ssl_verify]\n0\n'
  } > "$D/xrpld.cfg"; chmod 600 "$D/xrpld.cfg"
  "$XRPLD" --conf "$D/xrpld.cfg" -a --start >> "$D/stdout.log" 2>&1 & PID[4]=$!
  wait_up 15924 ${PID[4]} || { echo "the key server did not start"; tail -20 "$D/stdout.log" | cut -c1-200; exit 5; }
  echo "== phase 1: keys (validator_drill.py keys; our SDK: $(basename "$VREF") sha256 $(sha256sum "$VREF" | cut -c1-16)…;" \
       "the key server: standalone xrpld PID ${PID[4]}, logging at warning)"
  python3 -I -u "$P/validator_drill.py" keys --ref "$VREF" --keys "$KEYS" --run0 "$RUN0" 2>&1 | tee "$OUT/keys-console.log"
  krc=${PIPESTATUS[0]}
  kill ${PID[4]} 2>/dev/null; wait ${PID[4]} 2>/dev/null; unset 'PID[4]'
  [ "$krc" = 0 ] || { echo "   keys failed"; exit 4; }
  cp "$KEYS/public.json" "$OUT/validator-keys-full.json"
  echo "== phase 2: three ML-DSA-65 validators ([validation_seed], [validator_key_type] ml-dsa-65), each alone, 60 s"
  for i in 1 2 3; do
    D=$RUN0/m$i; mkdir -p "$D/db"; p=$((4 + i))
    S65=$("$VREF" uov-keygen | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["seed"])')
    { printf '[server]\nport_peer\nport_rpc\n\n'
      printf '[port_peer]\nport = 1591%s\nip = 127.0.0.1\nprotocol = peer\n\n' $p
      printf '[port_rpc]\nport = 1592%s\nip = 127.0.0.1\nadmin = 127.0.0.1\nprotocol = http\n\n' $p
      printf '[network_id]\n%s\n\n[peer_private]\n1\n\n[ips_fixed]\n127.0.0.1 15919\n\n' $NETWORK_ID
      printf '[node_size]\ntiny\n\n[node_db]\ntype=NuDB\npath=%s/db/nudb\n\n[database_path]\n%s/db\n\n' "$D" "$D"
      printf '[debug_logfile]\n%s/debug.log\n\n' "$D"
      printf '[validation_seed]\n%s\n\n[validator_key_type]\nml-dsa-65\n\n[features]\n' "$S65"
      for a in $AMENDS; do printf '%s\n' "$a"; done
      printf '\n[ssl_verify]\n0\n'
    } > "$D/xrpld.cfg"; chmod 600 "$D/xrpld.cfg"; S65=""
    "$XRPLD" --conf "$D/xrpld.cfg" --start >> "$D/stdout.log" 2>&1 & PID[$p]=$!
  done
  for i in 1 2 3; do
    p=$((4 + i)); X=running
    for s in $(seq 1 60); do kill -0 ${PID[$p]} 2>/dev/null || { wait ${PID[$p]}; X=$?; break; }; sleep 1; done
    echo "$X" > "$RUN0/m$i/exit"
    if [ "$X" = running ]; then echo "   m$i: STILL RUNNING after 60 s, stopped"; kill ${PID[$p]}; wait ${PID[$p]} 2>/dev/null
    else echo "   m$i: exited with $X"; fi
    unset "PID[$p]"
    grep -hE "FTL|validator_key_type" "$RUN0/m$i/debug.log" "$RUN0/m$i/stdout.log" 2>/dev/null | sed -E 's/^\S+ \S+ \S+ //' \
      | sort | uniq -c | head -4 | cut -c1-200 | sed 's/^/     /'
  done
  echo "== phase 3: three SLH-DSA validators ([validator_key_type] sphincs, the tokens of phase 1)"
elif [ $CLASSIC = 0 ]; then
  [ -x "$VK" ] || { echo "missing $VK"; exit 2; }
  echo "== SHRINCS validator keys: XRPLF validator-keys @3bcfc37, sha256 $(sha256sum "$VK" | cut -c1-16)…"
  mkdir -p "$KEYS"; chmod 700 "$KEYS"
  for n in 1 2 3; do
    D=$KEYS/v$n
    if [ ! -s "$D/token.txt" ]; then
      mkdir -p "$D/state"; chmod 700 "$D" "$D/state"
      "$VK" create_keys --key-type shrincs --keyfile "$D/validator-keys.json" --shrincs-state "$D/state" \
        > "$D/create_keys.log" 2>&1 || { echo "   create_keys failed:"; sed 's/^/     /' "$D/create_keys.log"; exit 4; }
      "$VK" create_token --keyfile "$D/validator-keys.json" --shrincs-state "$D/state" \
        > "$D/token.txt" 2> "$D/create_token.stderr" || { echo "   create_token failed:"; sed 's/^/     /' "$D/create_token.stderr"; exit 4; }
      chmod 600 "$D"/*.json "$D/token.txt" 2>/dev/null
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
    inner = json.loads(base64.b64decode(tok))
    m = base64.b64decode(inner["manifest"])
    def fields(b):
        """The manifest's fields, by (type, field): UInt16, UInt32 and VL only, as a manifest has."""
        i, out = 0, {}
        while i < len(b):
            t, f = b[i] >> 4, b[i] & 15
            i += 1
            if t == 0:
                t, i = b[i], i + 1
            if f == 0:
                f, i = b[i], i + 1
            if t in (1, 2):
                n = 2 if t == 1 else 4
            elif t == 7:
                n0, i = b[i], i + 1
                if n0 <= 192:
                    n = n0
                elif n0 <= 240:
                    n, i = 193 + ((n0 - 193) << 8) + b[i], i + 1
                else:
                    n, i = 12481 + ((n0 - 241) << 16) + (b[i] << 8) + b[i + 1], i + 2
            else:
                raise ValueError(f"field type {t}")
            out[(t, f)] = b[i:i + n]
            i += n
        return out
    fl = fields(m)
    mk, sk = fl[(7, 1)], fl[(7, 3)]
    sig, msig = fl.get((7, 6), b""), fl.get((7, 18), b"")
    stderr = open(os.path.join(D, "create_token.stderr")).read().strip()
    pub.append({"name": f"n{n}", "validator_public_key": key, "manifest_len": len(m), "master_key": mk.hex().upper(),
                "master_key_len": len(mk), "signing_key": sk.hex().upper(), "signing_key_len": len(sk),
                "master_signature_len": len(msig), "signing_signature_len": len(sig), "token_fields": sorted(inner),
                "create_token_said": stderr[:300]})
    hexes.append(m.hex().upper())
    print(f"n{n}: {key[:10]}…, master {len(mk)} bytes ({mk[:1].hex().upper()}), signing key {len(sk)} bytes "
          f"({sk[:1].hex().upper()}), master signature {len(msig):,} B, signing signature {len(sig):,} B, "
          f"manifest {len(m):,} bytes; "
          f"token fields {sorted(inner)}; the tool said: {stderr[:160]!r}")
json.dump(pub, open(os.path.join(K, "public.json"), "w"), indent=1)
open(os.path.join(K, "manifests.hex"), "w").write("".join(h + "\n" for h in hexes))
PY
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
    if [ $CLASSIC = 0 ]; then
      printf '[validator_token]\n'
      # Only the token: the tool prints a note after it (with its own [validator_key_type] example), so stop at the
      # first blank line.
      awk '/^\[validator_token\]/ { f = 1; next } f && /^[[:space:]]*$/ { exit } f' "$KEYS/v$1/token.txt"
      printf '\n[validator_key_type]\n%s\n\n[validators]\n' "$VKT"
      python3 -I -c 'import json,sys; print("\n".join(v["validator_public_key"] for v in json.load(open(sys.argv[1]))))' "$KEYS/public.json"
    else
      printf '[validation_seed]\n'
      python3 -I -c 'import json,sys; print(next(k["seed"] for k in json.load(open(sys.argv[1])) if k["name"]==sys.argv[2]))' "$SKEYS" "n$1s"
      printf '\n[validators]\n'
      python3 -I -c 'import json,sys; print("\n".join(k["public"] for k in json.load(open(sys.argv[1])) if k["name"].endswith("s")))' "$SKEYS"
    fi
    # [features]: the rules a node uses before it has a validated ledger (LedgerMaster::getValidatedRules,
    # LedgerMaster.cpp:1606-1616, Rules(config().features)); without it a peer's manifest is held to 358 bytes until
    # then, and SHRINCS validators never learn each other's signing keys. [amendments]: the votes, so genesis holds them.
    # Both, as the Falcon run of 2026-12-09.
    printf '\n[features]\n'
    for a in $AMENDS; do printf '%s\n' "$a"; done
    printf '\n[amendments]\n'
    for a in $AMENDS; do printf '%s %s\n' "$(id_of $a)" "$a"; done
    if [ -n "$VETO" ]; then
      printf '\n[veto_amendments]\n'
      for a in $VETO; do printf '%s %s\n' "$(id_of $a)" "$a"; done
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
echo "   xrpld PIDs (this run's): ${PID[*]}"
echo "   sockets at start (expect only 127.0.0.1):"; sockets | tee "$OUT/sockets-before.txt" | sed 's/^/     /'
OK=1; for n in 1 2 3; do wait_state $n proposing 3 ${FORM_SECS:-240} || OK=0; done
for n in 1 2 3; do node_keys $n; echo "   n$n trusts $(trusted $n)"; done
python3 -I -c 'import json,sys; print(json.dumps({"formed": sys.argv[1] == "1"}))' $OK > "$OUT/formed.json"
for n in 1 2 3; do rpc 1592$n '{"method":"validators"}' > "$OUT/n$n-validators.json"; rpc 1592$n '{"method":"server_info"}' > "$OUT/n$n-server_info.json"; done

case "$MODE" in
  on)
    [ $OK = 1 ] || { echo "   the network did NOT form"; for n in 1 2 3; do manifest_lines $n; done; exit 6; }
    echo "== the engine's listener on n1, 600 s, beside the drill"
    nice -n 19 "$LISTEN" --peer 127.0.0.1:15911 --network-id $NETWORK_ID --algo shrincs --profile alphanet \
      --quantum-shrincs on --on-chain-manifests on --want-keys 3 --manifests "$KEYS/manifests.hex" --crawl private \
      --secs 600 --stop-file "$OUT/STOP" --out "$OUT/listen-on.json" > "$OUT/listen-on.log" 2>&1 &
    LPID=$!
    echo "   listener PID $LPID"
    echo "== the drill (three_drill.py run --mode on)"
    XRPL_PQ_PROFILE=alphanet python3 -I -u "$P/three_drill.py" run --mode on --ref "$REF" --check "$CHECK" \
      --out "$OUT" --keys "$KEYS/leaves" --date "$DATE" 2>&1 | tee "$OUT/drill-console.log"
    [ "${PIPESTATUS[0]}" = 0 ] || rc=7
    wait $LPID; lrc=$?
    echo "   listener exit $lrc"; tail -40 "$OUT/listen-on.log" | sed 's/^/     /'
    [ $lrc = 0 ] || rc=8
    ;;
  off)
    [ $OK = 1 ] || { echo "   the network did NOT form"; exit 6; }
    echo "== the drill (three_drill.py run --mode off)"
    XRPL_PQ_PROFILE=alphanet python3 -I -u "$P/three_drill.py" run --mode off --ref "$REF" --check "$CHECK" \
      --out "$OUT" --keys "$KEYS/leaves" --date "$DATE" 2>&1 | tee "$OUT/drill-console.log"
    [ "${PIPESTATUS[0]}" = 0 ] || rc=7
    ;;
  kt-off|kt-on|kt-mix)
    [ $OK = 1 ] || { echo "   the network did NOT form"; exit 6; }
    echo "== the drill (three_drill.py run --mode $MODE --name keytypes)"
    XRPL_PQ_PROFILE=alphanet python3 -I -u "$P/three_drill.py" run --mode "$MODE" --name keytypes --ref "$REF" \
      --check "$CHECK" --out "$OUT" --keys "$KEYS/leaves" --date "$DATE" 2>&1 | tee "$OUT/drill-console.log"
    [ "${PIPESTATUS[0]}" = 0 ] || rc=7
    ;;
  pk-on|pk-off)
    [ $OK = 1 ] || { echo "   the network did NOT form"; exit 6; }
    echo "== the drill (three_drill.py run --mode $MODE --name passkey)"
    XRPL_PQ_PROFILE=alphanet python3 -I -u "$P/three_drill.py" run --mode "$MODE" --name passkey --ref "$REF" \
      --check "$CHECK" --out "$OUT" --keys "$KEYS/leaves" --date "$DATE" 2>&1 | tee "$OUT/drill-console.log"
    [ "${PIPESTATUS[0]}" = 0 ] || rc=7
    ;;
  ps-on)
    [ $OK = 1 ] || { echo "   the network did NOT form"; exit 6; }
    PSREF=${PSREF:-$P/bin/pq_referee_passkey}
    [ -x "$PSREF" ] || { echo "missing $PSREF"; exit 2; }
    echo "== the drill (three_drill.py run --mode ps-on, our SDK signing: $(basename "$PSREF") sha256 $(sha256sum "$PSREF" | cut -c1-16)…)"
    XRPL_PQ_PROFILE=alphanet python3 -I -u "$P/three_drill.py" run --mode ps-on --name passkey-sdk --ref "$PSREF" \
      --check "$CHECK" --out "$OUT" --keys "$KEYS/leaves" --date "$DATE" 2>&1 | tee "$OUT/drill-console.log"
    [ "${PIPESTATUS[0]}" = 0 ] || rc=7
    ;;
  lt-on|lt-off|ct-off)
    [ $OK = 1 ] || { echo "   the network did NOT form"; exit 6; }
    echo "== the drill (three_drill.py run --mode $MODE)"
    XRPL_PQ_PROFILE=alphanet python3 -I -u "$P/three_drill.py" run --mode "$MODE" --ref "$REF" \
      --check "$CHECK" --out "$OUT" --keys "$KEYS/leaves" --date "$DATE" 2>&1 | tee "$OUT/drill-console.log"
    [ "${PIPESTATUS[0]}" = 0 ] || rc=7
    ;;
  lp-on|lp-off|lp-ctoff)
    [ $OK = 1 ] || { echo "   the network did NOT form"; exit 6; }
    DRIVER=${DRIVER:-$HOME/pq-work/lattice-eng/driver/lattice-proof-driver}
    echo "== the drill (three_drill.py run --mode $MODE --driver, the test-only proof driver)"
    XRPL_PQ_PROFILE=alphanet python3 -I -u "$P/three_drill.py" run --mode "$MODE" --ref "$REF" --driver "$DRIVER" \
      --check "$CHECK" --out "$OUT" --keys "$KEYS/leaves" --date "$DATE" 2>&1 | tee "$OUT/drill-console.log"
    [ "${PIPESTATUS[0]}" = 0 ] || rc=7
    ;;
  lo-on|lo-off|lo-ctoff|lc-on|ol-on|ol-b)
    [ $OK = 1 ] || { echo "   the network did NOT form"; exit 6; }
    LREF=${LREF:-$P/bin/pq_referee_lattice}
    [ -x "$LREF" ] || { echo "missing $LREF"; exit 2; }
    echo "== the drill (three_drill.py run --mode $MODE, our prover: $(basename "$LREF") sha256 $(sha256sum "$LREF" | cut -c1-16)…)"
    XRPL_PQ_PROFILE=alphanet python3 -I -u "$P/three_drill.py" run --mode "$MODE" --ref "$LREF" \
      --check "$CHECK" --out "$OUT" --keys "$KEYS/leaves" --date "$DATE" 2>&1 | tee "$OUT/drill-console.log"
    [ "${PIPESTATUS[0]}" = 0 ] || rc=7
    ;;
  am|am-lether)
    [ $OK = 1 ] || { echo "   the network did NOT form"; exit 6; }
    MREF=${MREF:-$P/bin/pq_referee_matrix}
    [ -x "$MREF" ] || { echo "missing $MREF"; exit 2; }
    echo "== the drill (three_drill.py run --mode $MODE, every key type and our prover: $(basename "$MREF") sha256 $(sha256sum "$MREF" | cut -c1-16)…)"
    XRPL_PQ_PROFILE=alphanet python3 -I -u "$P/three_drill.py" run --mode "$MODE" --ref "$MREF" \
      --check "$CHECK" --out "$OUT" --keys "$KEYS/leaves" --date "$DATE" 2>&1 | tee "$OUT/drill-console.log"
    [ "${PIPESTATUS[0]}" = 0 ] || rc=7
    ;;
  vl|bl|bl-off|bo)
    [ $OK = 1 ] || { echo "   the network did NOT form"; exit 6; }
    MREF=${MREF:-$P/bin/pq_referee_matrix}
    VDRIVER=${VDRIVER:-$P/bin/ballot-proof-driver}
    for x in "$MREF" "$VDRIVER"; do [ -x "$x" ] || { echo "missing $x"; exit 2; }; done
    echo "== the drill (three_drill.py run --mode $MODE, our SDK: $(basename "$MREF") sha256 $(sha256sum "$MREF" | cut -c1-16)…; the ballot driver sha256 $(sha256sum "$VDRIVER" | cut -c1-16)…)"
    XRPL_PQ_PROFILE=alphanet python3 -I -u "$P/three_drill.py" run --mode "$MODE" --ref "$MREF" --driver "$VDRIVER" \
      --check "$CHECK" --out "$OUT" --keys "$KEYS/leaves" --date "$DATE" 2>&1 | tee "$OUT/drill-console.log"
    [ "${PIPESTATUS[0]}" = 0 ] || rc=7
    ;;
  pl)
    [ $OK = 1 ] || { echo "   the network did NOT form"; exit 6; }
    VREF=${VREF:-$P/bin/pq_referee_vl}
    [ -x "$VREF" ] || { echo "missing $VREF"; exit 2; }
    VALS=$(for n in 1 2 3; do rpc 1592$n '{"method":"server_info"}' | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["result"]["info"]["pubkey_validator"])'; done | paste -sd, -)
    echo "== the lists (publisher_drill.py make; our SDK: $(basename "$VREF") sha256 $(sha256sum "$VREF" | cut -c1-16)…)"
    python3 -I -u "$P/publisher_drill.py" make --ref "$VREF" --run "$RUN" --validators "$VALS" --amends "$AMENDS" \
      --network-id $NETWORK_ID 2>&1 | tee "$OUT/make-console.log"
    [ "${PIPESTATUS[0]}" = 0 ] || { echo "   make failed"; exit 7; }
    echo "== n4 (peers, lists only), n5 (expiry publishers), n6 (no key-type amendment), n7 (an ML-DSA-65 publisher)"
    for n in 4 5 6 7; do "$XRPLD" --conf "$RUN/n$n/xrpld.cfg" >> "$RUN/n$n/stdout.log" 2>&1 & PID[$n]=$!; done
    echo "   xrpld PIDs (this run's): ${PID[*]}"
    N7=""; for i in $(seq 1 60); do kill -0 ${PID[7]} 2>/dev/null || { wait ${PID[7]}; N7=$?; break; }; sleep 1; done
    if [ -n "$N7" ]; then echo "   n7: exited with $N7"; else echo "   n7: still running after 60 s"; fi
    for n in 4 5 6; do wait_up 1592$n ${PID[$n]} || { echo "n$n did not start"; tail -20 "$RUN/n$n/stdout.log" | cut -c1-200; exit 5; }; done
    echo "== collect (publisher_drill.py collect; the engine: $(basename "$CHECK") sha256 $(sha256sum "$CHECK" | cut -c1-16)…)"
    python3 -I -u "$P/publisher_drill.py" collect --ref "$VREF" --run "$RUN" --check "$CHECK" --out "$OUT" \
      --date "$DATE" --xrpld-version "$("$XRPLD" --version 2>/dev/null | head -1)" \
      --ref-sha "$(sha256sum "$VREF" | cut -c1-64)" --check-sha "$(sha256sum "$CHECK" | cut -c1-64)" \
      ${N7:+--n7-exit $N7} 2>&1 | tee "$OUT/drill-console.log"
    [ "${PIPESTATUS[0]}" = 0 ] || rc=7
    mkdir -p "$OUT/lists"; cp "$RUN"/lists/*.json "$OUT/lists/"
    ;;
  vk)
    LPID=""
    if [ $OK = 1 ]; then
      echo "== the engine's listener on n1 (--algo sphincs) and the watch, 600 s"
      nice -n 19 "$LISTEN" --peer 127.0.0.1:15911 --network-id $NETWORK_ID --algo sphincs --profile alphanet \
        --quantum-sphincs on --on-chain-manifests on --want-keys 3 --manifests "$KEYS/manifests.hex" --crawl private \
        --secs 600 --stop-file "$OUT/STOP" --out "$OUT/listen-vk.json" > "$OUT/listen-vk.log" 2>&1 &
      LPID=$!
      echo "   listener PID $LPID"
    else
      echo "   the network did NOT form within ${FORM_SECS:-240} s: the watch runs alone"
    fi
    python3 -I -u "$P/validator_drill.py" watch --secs 600 --stop-file "$OUT/STOP" --out-file "$OUT/watch.json"
    lrc=""
    if [ -n "$LPID" ]; then wait $LPID; lrc=$?; echo "   listener exit $lrc"; tail -45 "$OUT/listen-vk.log" | cut -c1-220 | sed 's/^/     /'; fi
    echo "== collect (validator_drill.py collect)"
    python3 -I -u "$P/validator_drill.py" collect --keys "$KEYS" --run "$RUN" --run0 "$RUN0" --out "$OUT" --date "$DATE" \
      --amends "$AMENDS" --xrpld-version "$("$XRPLD" --version 2>/dev/null | head -1)" \
      --ref-sha "$(sha256sum "$VREF" | cut -c1-64)" --listen-sha "$(sha256sum "$LISTEN" | cut -c1-64)" \
      ${lrc:+--listen-exit $lrc} 2>&1 | tee "$OUT/drill-console.log"
    [ "${PIPESTATUS[0]}" = 0 ] || rc=7
    ;;
  sa-on)
    [ $OK = 1 ] || { echo "   the network did NOT form"; exit 6; }
    LREF=${LREF:-$P/bin/pq_referee_lattice}
    [ -x "$LREF" ] || { echo "missing $LREF"; exit 2; }
    echo "== the drill (three_drill.py run --mode $MODE, our prover: $(basename "$LREF") sha256 $(sha256sum "$LREF" | cut -c1-16)…; ML-DSA-65: $(basename "$REF"))"
    XRPL_PQ_PROFILE=alphanet python3 -I -u "$P/three_drill.py" run --mode "$MODE" --ref "$LREF" --pq-ref "$REF" \
      --check "$CHECK" --out "$OUT" --keys "$KEYS/leaves" --date "$DATE" 2>&1 | tee "$OUT/drill-console.log"
    [ "${PIPESTATUS[0]}" = 0 ] || rc=7
    ;;
  q3a|q3b|q3c)
    [ $OK = 1 ] && echo "   the network FORMED" || echo "   the network did NOT form within ${FORM_SECS:-240} s"
    if [ "$MODE" = q3a ]; then
      echo "== the engine's listener on n1, 120 s, with q3a's switches (QuantumShrincs on; QuantumUOV, Quantum off)"
      nice -n 19 "$LISTEN" --peer 127.0.0.1:15911 --network-id $NETWORK_ID --algo shrincs --profile alphanet \
        --quantum-shrincs on --quantum-uov off --quantum off --quantum-falcon off --quantum-sphincs off \
        --quantum-mldsa65 off --on-chain-manifests off --crawl private --secs 120 --out "$OUT/listen-q3a.json" \
        > "$OUT/listen-q3a.log" 2>&1
      echo "   listener exit $? (its checks need proposals it can verify; what matters here is its gossip record)"
      grep -E "TMManifests|refused" "$OUT/listen-q3a.log" | head -8 | sed 's/^/     /'
    fi
    sleep ${SETTLE_SECS:-30}
    ;;
esac

for n in 1 2 3; do read -r st peers seq < <(info $n); echo "   n$n: $st, $peers peers, validated $seq"; echo "   n$n log lines naming a manifest:"; manifest_lines $n; done
sockets > "$OUT/sockets-after.txt"
if nonlocal "$OUT/sockets-before.txt" "$OUT/sockets-after.txt"; then echo "NON-LOCAL SOCKET SEEN"; rc=10; fi
python3 -I -c '
import re,sys
s=open(sys.argv[1]).read()
s=re.sub(r"(\[validator_token\]\n)(?:[A-Za-z0-9+/=]+\n)+", r"\1<redacted: the validator token>\n", s)
s=re.sub(r"(\[validation_seed\]\n)\S+\n", r"\1<redacted: the validation seed>\n", s)
open(sys.argv[2],"w").write(s)' "$RUN/n1/xrpld.cfg" "$OUT/n1-xrpld.cfg.redacted"
# The check: no line of any token or seed is left (a SHRINCS validator's public key is a 74-character base58 line, so a
# check by shape alone fails on the [validators] section).
secrets=$(mktemp); chmod 600 "$secrets"
for n in 1 2 3; do [ -s "$KEYS/v$n/token.txt" ] && awk '/^\[validator_token\]/ { f = 1; next } f && /^[[:space:]]*$/ { exit } f' "$KEYS/v$n/token.txt"; done > "$secrets"
python3 -I -c 'import json,sys; [print(k["seed"]) for k in json.load(open(sys.argv[1]))]' "$SKEYS" >> "$secrets" 2>/dev/null
if [ -s "$secrets" ] && grep -rqF -f "$secrets" "$OUT"; then echo "REDACTION FAILED"; rm -f "$OUT/n1-xrpld.cfg.redacted"; rc=11; else echo "   redaction checked: no token or seed line in $OUT"; fi
rm -f "$secrets"
for n in 1 2 3; do cp "$RUN/n$n/debug.log" "$OUT/n$n-debug.log" 2>/dev/null; done
echo "== three $MODE rc $rc, out $OUT"
exit $rc
