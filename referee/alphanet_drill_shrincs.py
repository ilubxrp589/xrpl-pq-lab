#!/usr/bin/env python3
"""The SHRINCS transaction drill on XRPLF's public AlphaNet (2026-12-13).

XRPLF enabled QuantumShrincs on AlphaNet on 11 December and moved every validator's master and signing key to SHRINCS
(KeyType 7: a 49-byte key `F7` ‖ pk_seed ‖ sl_root ‖ sf_root; signatures 548 to 4,619 bytes stateful or exactly
5,777 bytes stateless). Our Rust SDK (the `pq_referee` example of the `pq/shrincs` branch, built with
--features falcon,mldsa65,slhdsa,shrincs) signs every transaction here, stateless only; AlphaNet's public JSON-RPC
server judges them. Account-level transactions only, from five accounts the public faucet funds; no validator
manifest is submitted. The byte rules are in the SDK's docs/post-quantum/shrincs-2026-12-13.md.

    python3 -I alphanet_drill_shrincs.py --sdk <pq_referee> --smoke          # offline: every SDK command once
    python3 -I alphanet_drill_shrincs.py --sdk <pq_referee> --out <record.json> --secrets <file>
    python3 -I alphanet_drill_shrincs.py --sdk <pq_referee> --out <record.json> --delete <that file>   # Z*

Before anything is submitted it checks that AlphaNet runs a build in KNOWN_BUILDS (server_definitions recomputed by the
SDK, only the named differences from its bundled AlphaNet set) and that QuantumShrincs, QuantumMLDSA65,
QuantumSphincs, QuantumFalcon and BatchV1_1 are enabled; and the SDK verifies every SHRINCS signature of AlphaNet's
live validator list (the validators' and the publisher's manifests, and the list's own signature). If not, it stops
before the faucet.

Accounts: HA, HB (SHRINCS), MA (ML-DSA-65), SA (SLH-DSA), FA (Falcon-512); key without an account: K1 (SHRINCS).
Steps (each waits for its result before the next, a few seconds apart; every transaction carries LastLedgerSequence):
  P1-P2  SHRINCS payments (49-byte key, 5,777-byte stateless signature)
  D1     the same payment as P2 signed again offline: SHRINCS stateless signing is deterministic (same bytes, same
         ID); only P2 is submitted
  R1-R2  a Falcon account takes a SHRINCS regular key and pays with it
  M1-M2  a SignerList of a SHRINCS, an ML-DSA-65 and an SLH-DSA signer on the Falcon account; a payment signed by all
         three
  B1-B2  a Batch signed with SHRINCS with an ML-DSA-65 BatchSigner; a Batch signed with SLH-DSA with a SHRINCS
         BatchSigner
  C1-C4  a payment channel with a SHRINCS key: created, a forged claim (refused), a claim, closed by the destination
  X1-X3  forgeries, each refused at submit: a SHRINCS signature with one byte flipped, cut by one byte, and the key's
         header byte changed
  X4     the genuine payment the forgeries were made from
  Z*     optional (--delete): AccountDelete of all five accounts back to the faucet's account, once 256 ledgers have
         passed since their creation (the Falcon account's signed by its SHRINCS regular key)

The record keeps, for each transaction: the intent, who signed it with which key type, the hash, the blob, the
preliminary and final results, the validated ledger and its close time, the explorer URL and xrpld's `tx` answer (with
the metadata). It keeps no seed and no secret key. Seeds go only to --secrets (mode 600, outside any repository), so the
AccountDelete step can be run later; delete that file afterwards.
"""
import argparse, hashlib, json, os, shlex, subprocess, sys, tempfile, time, urllib.error, urllib.request

RPC = "https://alphanet.rpc.xrplf.org"
FAUCET = "https://alphanet.faucet.xrplf.org/accounts"
EXPLORER = "https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/"
NETWORK_ID = 24100
DEFS_HASH = "3E5A4A09365B9F7D3E2DC5186A946FF891F9E2566F2B308C769229EA1D8D8E2B"   # the SDK's bundled AlphaNet set
BUILD = "3.5.0-alphanet.3+3d9b1ab"
# The AlphaNet builds this drill accepts: build -> (its server_definitions hash, the FIELDS it has beyond the SDK's
# bundled set). Anything else stops the drill before the faucet. 2026-12-13: AlphaNet runs 5f17c29 (adds the lattice
# ConfidentialTransferLattice, QuantumMLDSA65 and QuantumSphincs work); its only definitions change against the bundled
# set is the field ConfidentialAdds (UInt8 245), which no transaction of this drill carries.
KNOWN_BUILDS = {BUILD: (DEFS_HASH, []),
                "3.5.0-alphanet.3+5f17c29": ("42FEACC3E793389C5C866D7F34DB4B4BF6486468591DFA4AC634C9F43E64AEA7",
                                             ["ConfidentialAdds"]),
                # 2026-12-21: AlphaNet runs c755b98, whose answer the SDK now bundles (only additions
                # to 5f17c29's: PaymentChannelRotate, QuantumRecover, ConfidentialMPTMigrate, two
                # PayChannel fields, tefKEY_RETIRED).
                "3.5.0-alphanet.3+c755b98": ("2E6A6538037E37F408722A0553C1A120C6E38DFBB927886E1B99A0D1C1824065",
                                             [])}
PQ_AMENDMENT_NAMES = ("Quantum", "QuantumUOV", "QuantumFalcon", "QuantumShrincs", "QuantumMLDSA65", "QuantumSphincs",
                      "OnChainManifests", "ConfidentialTransferLattice")
AMENDMENTS = {"Quantum": "8BDE7A46A94C208C968B694659D99F89D5552A1F89F1879B7315AF2ADB3F390B",
              "QuantumUOV": "B397C96A6B1C48824278F0D850D0A8C28CFDCFB0C6CB1225E29B2853674D542C",
              "QuantumFalcon": "8D0892BD662880DCB4ADA5A4B5D42C8CB6773E9C2A88FBBE63CBAC55B8CDA72D",
              "OnChainManifests": "68348F3451254D4AB206603B962241ADCFC1B22E945B59B5474F5DFBE3A5DE7C",
              "BatchV1_1": "9F287AED3CDB50A7BD1ACEC24296A30C9B5230CCD136219317AC790E3B884377"}
XRP = 1_000_000
UOV_FORM_LEN = 46_593
TF_INNER_BATCH_TXN, TF_ALL_OR_NOTHING = 0x40000000, 0x00010000
FEE = 20            # drops per signature-unit: twice AlphaNet's base fee of 10, so a little load does not stop a step
PAUSE = 4           # seconds between submissions

TXS = []            # the record's transactions, in submission order
ACCOUNTS = {}       # label -> public parts
SECRETS = {}        # label -> seed (only to --secrets)
SDK = [None]


def post(url, body, timeout=60):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json",
                                                                              "User-Agent": "xrpl-pq-lab drill"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def rpc(method, **params):
    for attempt in range(4):
        try:
            return post(RPC, {"method": method, "params": [params]})["result"]
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            if attempt == 3:
                raise
            print(f"  (rpc {method}: {e}; retrying)", flush=True)
            time.sleep(5)


BIG_ARG = 100_000
ARGDIR = []


def tool(*args):
    argv = []
    for a in args:
        if len(a) > BIG_ARG:
            if not ARGDIR:
                ARGDIR.append(tempfile.mkdtemp(prefix="drill-args-"))
            path = os.path.join(ARGDIR[0], f"arg-{len(os.listdir(ARGDIR[0]))}.txt")
            with open(path, "w") as fh:
                fh.write(a)
            argv.append("@" + path)
        else:
            argv.append(a)
    p = subprocess.run([*shlex.split(SDK[0]), *argv], capture_output=True, text=True, timeout=300)
    out = json.loads(p.stdout) if p.stdout.strip() else {"error": p.stderr}
    if p.returncode != 0:
        raise SystemExit(f"STOP: pq_referee {args[0]} failed: {str(out)[:400]}")
    return out


def need(cond, what):
    print(("  ok    " if cond else "  FAIL  ") + what, flush=True)
    if not cond:
        save()
        raise SystemExit(f"STOP: {what}")


def validated_seq():
    return int(rpc("server_state")["state"]["validated_ledger"]["seq"])


def account(addr):
    r = rpc("account_info", account=addr, ledger_index="validated")
    return r.get("account_data")


def seq_of(addr):
    return int(account(addr)["Sequence"])


def base(src, ttype, n_sig=1, **fields):
    """A transaction from `src`: its Sequence, a fee of FEE per signature-unit, NetworkID, LastLedgerSequence."""
    tx = {"TransactionType": ttype, "Account": src, "Sequence": seq_of(src), "Fee": str(FEE * n_sig), "Flags": 0,
          "NetworkID": NETWORK_ID, "LastLedgerSequence": validated_seq() + 20}
    tx.update(fields)
    return tx


def wait_validated(h, last_ledger=None, secs=150):
    """xrpld's `tx` answer once the transaction is in a validated ledger, or None once it cannot be any more."""
    t0 = time.time()
    while time.time() - t0 < secs:
        r = rpc("tx", transaction=h, binary=False)
        if r.get("validated"):
            return r
        if last_ledger is not None and validated_seq() > last_ledger:
            r = rpc("tx", transaction=h, binary=False)
            return r if r.get("validated") else None
        time.sleep(3)
    return None


def submit(step, group, intent, signed, signed_by, expect_prelim, expect_final, blob=None, note="", tx_json=None):
    """Submit a blob, wait for its fate, record it. `expect_final` None: it must never reach a ledger."""
    blob = (blob or signed["tx_blob"]).upper()
    h = (signed.get("hash") or "").upper()
    tj = tx_json or signed.get("tx_json") or {}
    r = rpc("submit", tx_blob=blob)
    prelim = r.get("engine_result") or r.get("error") or ""
    detail = r.get("engine_result_message") or r.get("error_exception") or r.get("error_message") or ""
    if r.get("tx_json", {}).get("hash"):
        need(r["tx_json"]["hash"].upper() == h, f"{step}: AlphaNet's ID of the submitted blob = the SDK's ({h[:16]}…)")
    rec = {"id": step, "group": group, "intent": intent, "tx_type": tj.get("TransactionType", ""),
           "signed_by": signed_by, "hash": h, "blob": blob, "prelim": prelim, "prelim_detail": detail,
           "submit_answer": {k: r.get(k) for k in ("engine_result", "engine_result_code", "engine_result_message",
                                                   "error", "error_exception", "error_message", "applied",
                                                   "broadcast", "kept", "queued", "accepted") if k in r},
           "expected_prelim": expect_prelim, "expected_final": expect_final or "never in a validated ledger",
           "explorer": EXPLORER + h if h else "", "note": note}
    ok_prelim = prelim in (expect_prelim if isinstance(expect_prelim, list) else [expect_prelim])
    if expect_final is None:
        # refused: never in a ledger. Checked after LastLedgerSequence (or a few ledgers) has passed.
        rec.update(final="not in a validated ledger", validated=False, ledger_index=None)
        rec["match"] = ok_prelim and prelim != "tesSUCCESS"
        print(f"  {'ok  ' if rec['match'] else 'FAIL'}  {step}: {prelim} {detail} (refused as expected: {rec['match']})",
              flush=True)
    else:
        last = tj.get("LastLedgerSequence")
        t = wait_validated(h, last) if prelim.startswith(("tes", "tec", "ter")) else None
        if t:
            rec.update(final=t["meta"]["TransactionResult"], validated=True, ledger_index=int(t["ledger_index"]),
                       tx=t)
            led = rpc("ledger", ledger_index=t["ledger_index"], transactions=False, expand=False)["ledger"]
            rec["ledger_header"] = led
            rb = rpc("tx", transaction=h, binary=True)
            rec["ledger_blob_equal"] = str(rb.get("tx_blob") or rb.get("tx") or "").upper() == blob
        else:
            rec.update(final="not in a validated ledger", validated=False, ledger_index=None)
        rec["match"] = ok_prelim and rec["final"] == expect_final and rec.get("ledger_blob_equal", True)
        print(f"  {'ok  ' if rec['match'] else 'FAIL'}  {step}: {prelim} → {rec['final']} "
              f"(ledger {rec['ledger_index']}) {h}", flush=True)
    TXS.append(rec)
    save()
    time.sleep(PAUSE)
    return rec


def faucet(label, addr):
    try:
        f = post(FAUCET, {"destination": addr}, timeout=90)
    except urllib.error.HTTPError as e:
        raise SystemExit(f"STOP: faucet for {label}: HTTP {e.code} {e.read()[:300]!r}")
    ACCOUNTS[label]["faucet"] = f
    print(f"  faucet → {label} {addr}: {json.dumps(f)[:200]}", flush=True)
    time.sleep(PAUSE)


HEX_TABLE = {}


def compact(v, at=4096):
    if isinstance(v, dict):
        return {k: compact(x, at) for k, x in v.items()}
    if isinstance(v, list):
        return [compact(x, at) for x in v]
    if isinstance(v, str) and len(v) >= at and len(v) % 2 == 0 and all(c in "0123456789ABCDEFabcdef" for c in v):
        v = v.upper()
        h = hashlib.sha256(bytes.fromhex(v)).hexdigest().upper()
        HEX_TABLE[h] = v
        return f"hex-blob:sha256:{h}"
    return v


OUT = {}


def save():
    if not OUT.get("path"):
        return
    rec = dict(OUT["head"], finished=time.strftime("%Y-%m-%dT%H:%M:%S%z"), accounts=ACCOUNTS,
               transactions=compact(TXS), notes=OUT.get("notes", {}))
    rec["hex_blobs"] = dict(sorted(HEX_TABLE.items()))
    with open(OUT["path"] + ".tmp", "w") as fh:
        json.dump(rec, fh, indent=1)
    os.replace(OUT["path"] + ".tmp", OUT["path"])
    if OUT.get("secrets"):
        fd = os.open(OUT["secrets"], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump({"seeds": SECRETS, "accounts": {k: v["address"] for k, v in ACCOUNTS.items()}}, fh)


def flip_byte(blob, field_hex, at):
    i = blob.find(field_hex)
    need(i >= 0, "the field to forge is in the blob")
    pos = i + 2 * at
    return blob[:pos] + f"{int(blob[pos:pos + 2], 16) ^ 1:02X}" + blob[pos + 2:]


SIGN = {"shrincs": "shrincs-sign", "ml-dsa-65": "mldsa65-sign", "sphincs": "slhdsa-sign", "falcon": "falcon-sign"}
KEYGEN = {"shrincs": "shrincs-keygen", "ml-dsa-65": "mldsa65-keygen", "sphincs": "slhdsa-keygen",
          "falcon": "falcon-keygen"}
SIG_LEN = {"shrincs": 5777, "ml-dsa-65": 3309, "sphincs": 7856, "falcon": 666}
KEY_LEN = {"shrincs": 49, "ml-dsa-65": 1952, "sphincs": 33, "falcon": 897}
NAME = {"shrincs": "SHRINCS", "ml-dsa-65": "ML-DSA-65", "sphincs": "SLH-DSA", "falcon": "Falcon-512"}
TF_CLOSE = 0x00020000
VL_URL = "https://alphanet.vl.xrplf.org/vl.json"
SIGN_SECONDS = {}


def signed(kind, seed, tx, step, key_pub=None):
    """Sign `tx` with `kind`'s key from `seed`; the SDK must verify its own signature, under AlphaNet's numbers."""
    t0 = time.monotonic()
    s = tool(SIGN[kind], seed, json.dumps(tx))
    SIGN_SECONDS[step] = round(time.monotonic() - t0, 2)
    ok = s["verify"] is True and s["signature_len"] == SIG_LEN[kind] and s["numbering"] == "alphanet"
    if key_pub:
        ok = ok and s["signing_pub_key"].upper() == key_pub.upper()
    need(ok, f"{step}: the SDK verifies its {SIG_LEN[kind]:,}-byte {NAME[kind]} signature (AlphaNet's numbers)")
    return s


def inner_results(rec, s):
    rec["inner_transactions"] = [{"hash": i["hash"].upper()} for i in s["inner_transactions"]]
    for i in rec["inner_transactions"]:
        t = rpc("tx", transaction=i["hash"], binary=False)
        i.update(validated=t.get("validated"), final=(t.get("meta") or {}).get("TransactionResult"),
                 ledger_index=t.get("ledger_index"), explorer=EXPLORER + i["hash"], tx=t)
    save()


def channel_of(rec):
    return next(n["CreatedNode"]["LedgerIndex"] for n in rec["tx"]["meta"]["AffectedNodes"]
                if n.get("CreatedNode", {}).get("LedgerEntryType") == "PayChannel")


def check_vl():
    """The SDK verifies every SHRINCS signature of AlphaNet's live validator list (read-only GET)."""
    req = urllib.request.Request(VL_URL, headers={"User-Agent": "xrpl-pq-lab drill"})
    body = urllib.request.urlopen(req, timeout=60).read()
    tmp = tempfile.mkdtemp(prefix="drill-vl-")
    path = os.path.join(tmp, "vl.json")
    with open(path, "wb") as fh:
        fh.write(body)
    v = tool("shrincs-vl", path)
    v["fetched"] = {"url": VL_URL, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "bytes": len(body),
                    "sha256": hashlib.sha256(body).hexdigest()}
    v["summary"] = (f"{v.get('valid')} of {v.get('signatures')} signatures valid: {v.get('stateless')} stateless, "
                    f"{v.get('stateful')} stateful; list sequence {v.get('sequence')}")
    return v


def smoke():
    """Offline: every SDK command and argument shape the drill uses, once, with fresh keys; nothing is submitted."""
    kinds = {"HA": "shrincs", "HB": "shrincs", "MA": "ml-dsa-65", "SA": "sphincs", "FA": "falcon", "K1": "shrincs"}
    k = {lab: tool(KEYGEN[kind]) for lab, kind in kinds.items()}
    for lab, kind in kinds.items():
        if kind != "falcon":
            need(k[lab]["key_type"] == kind and k[lab]["public_key_len"] == KEY_LEN[kind], f"smoke: {lab} is a {kind} key")
    a = {x: v["address"] for x, v in k.items()}

    def tx(src, ttype, n_sig=1, **f):
        t = {"TransactionType": ttype, "Account": a[src], "Sequence": 1000, "Fee": str(FEE * n_sig), "Flags": 0,
             "NetworkID": NETWORK_ID, "LastLedgerSequence": 2000}
        t.update(f)
        return t
    p = tx("HB", "Payment", Destination=a["SA"], Amount="1")
    s1 = signed("shrincs", k["HB"]["seed"], p, "smoke P2")
    s2 = signed("shrincs", k["HB"]["seed"], p, "smoke D1")
    need(s1["tx_blob"] == s2["tx_blob"], "smoke D1: signing the same payment twice gives the same bytes")
    signed("falcon", k["FA"]["seed"], tx("FA", "SetRegularKey", RegularKey=a["K1"]), "smoke R1")
    signed("shrincs", k["K1"]["seed"], tx("FA", "Payment", Destination=a["MA"], Amount="1"), "smoke R2 (regular key)",
           k["K1"]["public_key"])
    s = tool("shrincs-multisign", json.dumps(tx("FA", "Payment", 4, Destination=a["HB"], Amount="1")),
             f"{k['HA']['seed']}:shrincs", f"{k['MA']['seed']}:ml-dsa-65", f"{k['SA']['seed']}:sphincs")
    lens = sorted(len(e["Signer"]["SigningPubKey"]) // 2 for e in s["tx_json"]["Signers"])
    need(s["verify"] is True and lens == [33, 49, 1952], f"smoke M2: three Signers ({lens}) verify")
    inn = lambda src, seq: {"RawTransaction": {"TransactionType": "Payment", "Account": a[src], "Destination": a["FA"],
                                               "Amount": "1", "Sequence": seq, "Fee": "0", "SigningPubKey": "",
                                               "Flags": TF_INNER_BATCH_TXN, "NetworkID": NETWORK_ID}}
    s = tool("shrincs-batch", k["HA"]["seed"], "shrincs", json.dumps(tx("HA", "Batch", 5, Flags=TF_ALL_OR_NOTHING,
             RawTransactions=[inn("HA", 1001), inn("MA", 1000)])), f"{k['MA']['seed']}:ml-dsa-65:{a['MA']}")
    need(s["verify"] is True and s["batch_signers_verify"] is True and len(s["inner_transactions"]) == 2,
         "smoke B1: SHRINCS outer + ML-DSA-65 BatchSigner verify")
    s = tool("shrincs-batch", k["SA"]["seed"], "sphincs", json.dumps(tx("SA", "Batch", 5, Flags=TF_ALL_OR_NOTHING,
             RawTransactions=[inn("SA", 1001), inn("HB", 1000)])), f"{k['HB']['seed']}:shrincs:{a['HB']}")
    need(s["verify"] is True and s["batch_signers_verify"] is True, "smoke B2: SLH-DSA outer + SHRINCS BatchSigner")
    chan = "5DB01B7FFED6B67E6B0414DED11E051D2EE2B7619CE0EAA6286D67A3A4D5BDB3"
    cl = tool("shrincs-claim", k["HA"]["seed"], chan, str(2 * XRP))
    need(cl["verify"] is True and cl["signature_len"] == 5777, "smoke: shrincs-claim verifies")
    signed("shrincs", k["HA"]["seed"], tx("HA", "PaymentChannelCreate", Destination=a["MA"], Amount="1",
           SettleDelay=3600, PublicKey=k["HA"]["public_key"]), "smoke C1: a channel create carrying a 49-byte key")
    signed("ml-dsa-65", k["MA"]["seed"], tx("MA", "PaymentChannelClaim", Channel=chan, Flags=TF_CLOSE), "smoke C4")
    g = signed("shrincs", k["HB"]["seed"], tx("HB", "Payment", Destination=a["MA"], Amount="1"), "smoke genuine")
    for kd in ("flip", "truncate", "key-header"):
        fg = tool("shrincs-forge", g["tx_blob"], kd)
        need(fg["sdk_verify"] is not True and fg["hash"] != g["hash"], f"smoke: shrincs-forge {kd} is refused by the SDK")
    v = check_vl()
    need(v.get("all_valid") is True, f"smoke: the SDK verifies AlphaNet's live validator list ({v.get('summary')})")
    print("SMOKE OK: every SDK command the drill uses ran and checked out; sign times (s):", SIGN_SECONDS, flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sdk", required=True)
    ap.add_argument("--out")
    ap.add_argument("--secrets", help="where the throwaway seeds go (mode 600; never into a repository)")
    ap.add_argument("--delete", help="only run the AccountDelete step, with the seeds in this --secrets file")
    ap.add_argument("--smoke", action="store_true", help="offline: run every SDK command once; submit nothing")
    a = ap.parse_args()
    SDK[0] = a.sdk
    if a.smoke:
        return smoke()
    need(bool(a.out), "--out is given")
    if a.delete:
        return delete_accounts(a)

    # ---- 0. AlphaNet is still the network the SDK's profile describes
    si = rpc("server_info")["info"]
    need(si.get("network_id") == NETWORK_ID, f"AlphaNet: network_id {si.get('network_id')}")
    build = si.get("build_version")
    need(build in KNOWN_BUILDS, f"AlphaNet runs a build this drill knows: {build} in {sorted(KNOWN_BUILDS)}")
    want_hash, extra_fields = KNOWN_BUILDS[build]
    sd = rpc("server_definitions")
    tmp = tempfile.mkdtemp(prefix="drill-defs-")
    with open(os.path.join(tmp, "server_definitions.json"), "w") as fh:
        json.dump(sd, fh)
    dd = tool("uov-defs", "@" + os.path.join(tmp, "server_definitions.json"))
    secs = dd.get("sections") or {}
    only_server = sorted(f["name"] for f in secs.get("FIELDS", {}).get("only_server", []))
    rest_equal = all(not v.get("differ") and not v.get("only_alphanet") and (k == "FIELDS" or not v.get("only_server"))
                     for k, v in secs.items())
    need(sd.get("hash") == want_hash and dd["sdk_reads_it"] and dd["sdk_hash"] == want_hash
         and dd["sdk_profile"] == "AlphaNet" and dd["post_quantum_equal"]
         and (dd["whole_hash_equal"] if not extra_fields else (only_server == sorted(extra_fields) and rest_equal)),
         f"server_definitions hash {str(sd.get('hash'))[:8]}…: the SDK recomputes it ({want_hash[:8]}…), profile "
         f"AlphaNet, the post-quantum numbers equal, the only difference from its bundled set {extra_fields or 'none'}")
    allf = rpc("feature").get("features", {})
    feats = {v.get("name"): {"id": k, "enabled": v.get("enabled")} for k, v in allf.items()
             if v.get("name") in PQ_AMENDMENT_NAMES + ("BatchV1_1",)}
    need(all((feats.get(n) or {}).get("enabled") is True for n in ("QuantumShrincs", "QuantumMLDSA65", "QuantumSphincs",
                                                                    "QuantumFalcon", "BatchV1_1")),
         "QuantumShrincs, QuantumMLDSA65, QuantumSphincs, QuantumFalcon and BatchV1_1 enabled on AlphaNet")
    vl = check_vl()
    need(vl.get("all_valid") is True, f"the SDK verifies every SHRINCS signature of AlphaNet's live validator list "
         f"({vl.get('summary')})")
    st = rpc("server_state")["state"]
    vlg = st["validated_ledger"]
    sha = hashlib.sha256(open(shlex.split(a.sdk)[-1], "rb").read()).hexdigest()
    OUT.update(path=a.out, secrets=a.secrets, head={
        "what": "transactions signed by our Rust SDK on XRPLF's public AlphaNet with SHRINCS keys (stateless "
                "signatures), beside ML-DSA-65, SLH-DSA-SHA2-128s and Falcon-512 keys, each with its intent, results, "
                "validated ledger and explorer URL; and the SDK's check of AlphaNet's live validator list; no seed or "
                "secret key is kept",
        "when": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "network": "XRPLF AlphaNet", "network_id": NETWORK_ID,
        "numbering": "AlphaNet", "rpc": RPC, "faucet": FAUCET, "explorer": EXPLORER,
        "server": build, "server_definitions_hash": sd.get("hash"),
        "sdk_reads_definitions": {k: dd[k] for k in ("sdk_hash", "sdk_profile", "whole_hash_equal", "post_quantum_equal")},
        "definitions_beyond_sdk_set": extra_fields,
        "amendments": {n: v["enabled"] for n, v in feats.items()}, "pq_amendments_on_alphanet": feats,
        "validator_list_check": vl,
        "base_fee": vlg.get("base_fee"), "reserve_base": vlg.get("reserve_base"), "reserve_inc": vlg.get("reserve_inc"),
        "validated_ledger_at_start": vlg.get("seq"), "load_factor_at_start": st.get("load_factor"),
        "pq_referee_sha256": sha,
        "fee_policy": f"{FEE} drops per signature-unit (AlphaNet's base fee is {vlg.get('base_fee')}); every "
                      f"transaction carries LastLedgerSequence = the validated ledger + 20"})

    # ---- keys (made here, by the SDK) and the faucet
    kinds = {"HA": "shrincs", "HB": "shrincs", "MA": "ml-dsa-65", "SA": "sphincs", "FA": "falcon"}
    made = {lab: tool(KEYGEN[kind]) for lab, kind in kinds.items()}
    made["K1"] = tool(KEYGEN["shrincs"])
    K = {}
    for label, kind in kinds.items():
        k = made[label]
        ACCOUNTS[label] = {"address": k["address"], "key_type": kind,
                           **{f: k[f] for f in ("public_key", "public_key_len", "public_key_hash") if f in k}}
        SECRETS[label] = k["seed"]
        K[label] = k
    K["K1"] = made["K1"]
    SECRETS["K1"] = made["K1"]["seed"]
    OUT["notes"] = {"keys_without_accounts": {
        "K1": {"key_type": "shrincs", "address": K["K1"]["address"], "public_key": K["K1"]["public_key"]}},
        "sign_seconds": SIGN_SECONDS}
    print("accounts:", {k: v["address"] for k, v in ACCOUNTS.items()}, flush=True)
    save()
    for label in kinds:
        faucet(label, ACCOUNTS[label]["address"])
    for label in kinds:
        for _ in range(40):
            d = account(ACCOUNTS[label]["address"])
            if d:
                ACCOUNTS[label]["funded"] = {"Balance": d["Balance"], "Sequence": d["Sequence"],
                                             "PreviousTxnID": d.get("PreviousTxnID"),
                                             "PreviousTxnLgrSeq": d.get("PreviousTxnLgrSeq")}
                break
            time.sleep(3)
        need(account(ACCOUNTS[label]["address"]) is not None, f"{label} funded by the faucet")
        ft = rpc("tx", transaction=ACCOUNTS[label]["funded"]["PreviousTxnID"], binary=False)
        ACCOUNTS[label]["funded"].update(by=ft.get("Account"), result=(ft.get("meta") or {}).get("TransactionResult"),
                                         amount=ft.get("Amount") or ft.get("DeliverMax"), ledger_index=ft.get("ledger_index"))
    save()
    addr = {k: v["address"] for k, v in ACCOUNTS.items()}
    seed = {k: SECRETS[k] for k in SECRETS}

    # ---- P. SHRINCS payments; D1: stateless signing is deterministic
    s = signed("shrincs", seed["HA"], base(addr["HA"], "Payment", Destination=addr["MA"], Amount=str(10 * XRP)), "P1")
    submit("P1", "SHRINCS", "SHRINCS Payment (10 XRP), 49-byte key, 5,777-byte stateless signature, signed by our SDK",
           s, "our SDK `shrincs-sign`", "tesSUCCESS", "tesSUCCESS")
    p2 = base(addr["HB"], "Payment", Destination=addr["SA"], Amount=str(3 * XRP))
    s = signed("shrincs", seed["HB"], p2, "P2")
    again = signed("shrincs", seed["HB"], p2, "D1")
    OUT["notes"]["deterministic_D1"] = {"same_blob": again["tx_blob"] == s["tx_blob"], "hash": again["hash"],
                                        "of": "P2"}
    need(again["tx_blob"] == s["tx_blob"], "D1: P2 signed twice gives the same bytes (deterministic stateless signing)")
    submit("P2", "SHRINCS", "SHRINCS Payment (3 XRP), 5,777-byte stateless signature, signed by our SDK (signed twice "
           "first: the same bytes both times)", s, "our SDK `shrincs-sign`", "tesSUCCESS", "tesSUCCESS")

    # ---- R. a Falcon account with a SHRINCS regular key
    s = signed("falcon", seed["FA"], base(addr["FA"], "SetRegularKey", RegularKey=K["K1"]["address"]), "R1")
    r1 = submit("R1", "regular key", "SetRegularKey (Falcon-signed) to a SHRINCS key's account (K1, no account of its "
                "own)", s, "our SDK `falcon-sign`", "tesSUCCESS", "tesSUCCESS")
    if r1["final"] == "tesSUCCESS":
        s = signed("shrincs", seed["K1"], base(addr["FA"], "Payment", Destination=addr["MA"], Amount=str(1 * XRP)),
                   "R2", K["K1"]["public_key"])
        submit("R2", "regular key", "Payment (1 XRP) from the Falcon account, signed by its SHRINCS regular key", s,
               "our SDK `shrincs-sign` (regular key)", "tesSUCCESS", "tesSUCCESS")

    # ---- M. multi-sign: SHRINCS + ML-DSA-65 + SLH-DSA on the Falcon account
    s = signed("falcon", seed["FA"], base(addr["FA"], "SignerListSet", SignerQuorum=3, SignerEntries=[
        {"SignerEntry": {"Account": addr[x], "SignerWeight": 1}} for x in ("HA", "MA", "SA")]), "M1")
    m1 = submit("M1", "multi-sign", "SignerListSet (Falcon-signed): a SHRINCS, an ML-DSA-65 and an SLH-DSA signer, "
                "quorum 3", s, "our SDK `falcon-sign`", "tesSUCCESS", "tesSUCCESS")
    if m1["final"] == "tesSUCCESS":
        tx = base(addr["FA"], "Payment", n_sig=4, Destination=addr["HB"], Amount=str(4 * XRP))
        s = tool("shrincs-multisign", json.dumps(tx), f"{seed['HA']}:shrincs", f"{seed['MA']}:ml-dsa-65",
                 f"{seed['SA']}:sphincs")
        lens = sorted(len(e["Signer"]["SigningPubKey"]) // 2 for e in s["tx_json"]["Signers"])
        need(s["verify"] is True and lens == [33, 49, 1952], "M2: three Signers (SLH-DSA 33 B, SHRINCS 49 B, "
             "ML-DSA-65 1,952 B) verify")
        submit("M2", "multi-sign", "Payment (4 XRP) multi-signed by a SHRINCS, an ML-DSA-65 and an SLH-DSA key", s,
               "our SDK `shrincs-multisign`", "tesSUCCESS", "tesSUCCESS")

    # ---- B. Batch
    def inner(src, seq, dst, amt):
        return {"RawTransaction": {"TransactionType": "Payment", "Account": addr[src], "Destination": addr[dst],
                                   "Amount": str(amt * XRP), "Sequence": seq, "Fee": "0", "SigningPubKey": "",
                                   "Flags": TF_INNER_BATCH_TXN, "NetworkID": NETWORK_ID}}
    sq_h, sq_m = seq_of(addr["HA"]), seq_of(addr["MA"])
    bt = base(addr["HA"], "Batch", n_sig=5, Flags=TF_ALL_OR_NOTHING, Sequence=sq_h,
              RawTransactions=[inner("HA", sq_h + 1, "FA", 1), inner("MA", sq_m, "FA", 1)])
    s = tool("shrincs-batch", seed["HA"], "shrincs", json.dumps(bt), f"{seed['MA']}:ml-dsa-65:{addr['MA']}")
    need(s["verify"] is True and s["batch_signers_verify"] is True, "B1: the SHRINCS outer signature and the "
         "ML-DSA-65 BatchSigner verify")
    b1 = submit("B1", "Batch", "Batch (all or nothing) signed with SHRINCS, with an ML-DSA-65 BatchSigner; 2 inner "
                "payments", s, "our SDK `shrincs-batch`", "tesSUCCESS", "tesSUCCESS")
    inner_results(b1, s)
    sq_s, sq_h = seq_of(addr["SA"]), seq_of(addr["HB"])
    bt = base(addr["SA"], "Batch", n_sig=5, Flags=TF_ALL_OR_NOTHING, Sequence=sq_s,
              RawTransactions=[inner("SA", sq_s + 1, "FA", 1), inner("HB", sq_h, "FA", 1)])
    s = tool("shrincs-batch", seed["SA"], "sphincs", json.dumps(bt), f"{seed['HB']}:shrincs:{addr['HB']}")
    need(s["verify"] is True and s["batch_signers_verify"] is True, "B2: the SLH-DSA outer signature and the "
         "SHRINCS BatchSigner verify")
    b2 = submit("B2", "Batch", "Batch (all or nothing) signed with SLH-DSA, with a SHRINCS BatchSigner; 2 inner "
                "payments", s, "our SDK `shrincs-batch`", "tesSUCCESS", "tesSUCCESS")
    inner_results(b2, s)

    # ---- C. a payment channel with a SHRINCS key, closed by its destination
    s = signed("shrincs", seed["HA"], base(addr["HA"], "PaymentChannelCreate", Destination=addr["MA"],
               Amount=str(10 * XRP), SettleDelay=3600, PublicKey=K["HA"]["public_key"]), "C1")
    c1 = submit("C1", "channel", "PaymentChannelCreate (10 XRP) with the 49-byte SHRINCS key as the channel key", s,
                "our SDK `shrincs-sign`", "tesSUCCESS", "tesSUCCESS")
    if c1["final"] == "tesSUCCESS":
        chan = channel_of(c1)
        OUT["notes"]["channel_shrincs"] = chan
        cl = tool("shrincs-claim", seed["HA"], chan, str(2 * XRP))
        need(cl["verify"] is True and cl["signature_len"] == 5777, "C2: the SDK's 5,777-byte claim signature verifies")
        at = 2888
        bad = cl["signature"][:2 * at] + f"{int(cl['signature'][2 * at:2 * at + 2], 16) ^ 1:02X}" + cl["signature"][2 * at + 2:]
        claim = lambda sig: base(addr["MA"], "PaymentChannelClaim", Channel=chan, Balance=str(2 * XRP),
                                 Amount=str(2 * XRP), Signature=sig, PublicKey=K["HA"]["public_key"])
        s = signed("ml-dsa-65", seed["MA"], claim(bad), "C2")
        submit("C2", "forgery", "forgery: PaymentChannelClaim whose SHRINCS claim signature has one byte flipped", s,
               "our SDK `mldsa65-sign` (claim signature from `shrincs-claim`, one byte flipped)",
               ["temBAD_SIGNATURE", "invalidTransaction"], None, note=f"the claim signature's byte {at} XOR 0x01")
        s = signed("ml-dsa-65", seed["MA"], claim(cl["signature"]), "C3")
        submit("C3", "channel", "PaymentChannelClaim (2 XRP) with our SDK's 5,777-byte SHRINCS claim signature, "
               "submitted by the ML-DSA-65 destination", s, "our SDK `mldsa65-sign` (claim signature from "
               "`shrincs-claim`)", "tesSUCCESS", "tesSUCCESS")
        s = signed("ml-dsa-65", seed["MA"], base(addr["MA"], "PaymentChannelClaim", Channel=chan, Flags=TF_CLOSE), "C4")
        c4 = submit("C4", "channel", "PaymentChannelClaim with tfClose by the destination: the SHRINCS channel closed, "
                    "its remaining XRP back to the owner", s, "our SDK `mldsa65-sign`", "tesSUCCESS", "tesSUCCESS")
        if c4["final"] == "tesSUCCESS":
            c4["channel_after"] = rpc("ledger_entry", payment_channel=chan, ledger_index="validated").get("error")

    # ---- X. forgeries: refused at submit, never in a ledger; then the genuine one they were made from
    g = signed("shrincs", seed["HB"], base(addr["HB"], "Payment", Destination=addr["HA"], Amount=str(1 * XRP)), "X4")
    for step, kd, expect in (("X1", "flip", "invalidTransaction"), ("X2", "truncate", "invalidTransaction"),
                             ("X3", "key-header", ["invalidTransaction", "temBAD_SIGNATURE", "temMALFORMED"])):
        fg = tool("shrincs-forge", g["tx_blob"], kd)
        need(fg["sdk_verify"] is not True, f"{step}: the SDK refuses the SHRINCS {kd} forgery ({fg['sdk_verify']})")
        what = {"flip": "one signature byte flipped", "truncate": f"signature cut to {fg['signature_len']:,} bytes",
                "key-header": "the key's header byte F7 changed to F6"}[kd]
        submit(step, "forgery", f"forgery: SHRINCS Payment, {what}", fg, f"our SDK `shrincs-sign`, then "
               f"`shrincs-forge {kd}`", expect, None, note=f"shrincs-forge {kd}")
    submit("X4", "SHRINCS", "the genuine SHRINCS Payment (1 XRP) X1-X3 were made from", g, "our SDK `shrincs-sign`",
           "tesSUCCESS", "tesSUCCESS")

    # ---- the refused ones never reached a ledger
    wait_to = validated_seq() + 25
    print(f"  waiting for ledger {wait_to} (every forged transaction's LastLedgerSequence passed)", flush=True)
    while validated_seq() <= wait_to:
        time.sleep(5)
    absent = []
    for t in TXS:
        if t["validated"] is False and t["hash"]:
            r = rpc("tx", transaction=t["hash"], binary=False)
            t["tx_status"] = r.get("error") or ("validated" if r.get("validated") else "not validated")
            absent.append({"id": t["id"], "hash": t["hash"], "tx": t["tx_status"]})
            t["match"] = t["match"] and not r.get("validated")
    OUT["notes"]["refused_never_validated"] = {"checked_at_ledger": validated_seq(), "transactions": absent}
    for label in ACCOUNTS:
        d = account(ACCOUNTS[label]["address"])
        ACCOUNTS[label]["at_end"] = {"Balance": d["Balance"], "Sequence": d["Sequence"], "OwnerCount": d.get("OwnerCount")}
    save()
    n_ok = sum(1 for t in TXS if t["match"])
    print(f"\n{len(TXS)} submissions, {n_ok} as expected; record {a.out}; sign times (s): {SIGN_SECONDS}")
    for t in TXS:
        print(f"  {t['id']:3} {t['prelim']:20} {t['final']:28} {t['ledger_index'] or '':>8} {t['explorer'] or t['hash']}")
    sys.exit(0 if n_ok == len(TXS) else 1)


def delete_accounts(a):
    """AccountDelete of all five accounts back to the faucet's account (FA's signed by its SHRINCS regular key)."""
    rec = json.load(open(a.out))
    sec = json.load(open(a.delete))
    OUT.update(path=a.out, head={k: v for k, v in rec.items() if k not in ("accounts", "transactions", "notes",
                                                                         "hex_blobs", "finished")},
               notes=rec.get("notes", {}))
    ACCOUNTS.update(rec["accounts"])
    HEX_TABLE.update(rec.get("hex_blobs", {}))

    def inflate(v):
        if isinstance(v, dict):
            return {k: inflate(x) for k, x in v.items()}
        if isinstance(v, list):
            return [inflate(x) for x in v]
        if isinstance(v, str) and v.startswith("hex-blob:sha256:"):
            return HEX_TABLE[v[16:]]
        return v
    TXS.extend(inflate(rec["transactions"]))
    for label, kind, key in (("HA", "shrincs", "HA"), ("HB", "shrincs", "HB"), ("MA", "ml-dsa-65", "MA"),
                             ("SA", "sphincs", "SA"), ("FA", "shrincs", "K1")):
        acc = ACCOUNTS[label]
        dest = acc["funded"].get("by")          # the faucet's account that funded this one
        need(dest, f"{label}: the faucet's sending account is known")
        d = account(acc["address"])
        if d is None:
            continue
        vseq = validated_seq()
        if vseq <= int(d["Sequence"]) + 256:     # AccountDelete: Sequence + 256 must be below the ledger index
            print(f"  {label}: not yet deletable (ledger {vseq}, Sequence {d['Sequence']} + 256)")
            continue
        tx = base(acc["address"], "AccountDelete", Destination=dest)
        tx["Fee"] = str(int(rec.get("reserve_inc") or 200000))
        s = signed(kind, sec["seeds"][key], tx, f"Z{label}")
        how = "its SHRINCS regular key K1" if key != label else f"its {NAME[kind]} key"
        submit(f"Z{label}", "AccountDelete", f"AccountDelete (signed by {how}): the account's XRP back to the faucet's "
               f"account", s, f"our SDK `{SIGN[kind]}`" + (" (regular key)" if key != label else ""),
               "tesSUCCESS", "tesSUCCESS")
    OUT["notes"].setdefault("sign_seconds", {}).update(SIGN_SECONDS)
    save()


if __name__ == "__main__":
    main()
