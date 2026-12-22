#!/usr/bin/env python3
"""The post-quantum transaction drill on XRPLF's public AlphaNet (2026-12-08, run again 2026-12-13): ML-DSA-44, UOV
and Falcon-512.

Our Rust SDK (the `pq_referee` example of the pq/algorithms branch, built with --features falcon) signs every
transaction; AlphaNet's public JSON-RPC server judges them. Account-level transactions only, from five accounts the
public faucet funds; no validator manifest and no SetManifest (we run no validators there).

    python3 -I alphanet_drill.py --sdk <pq_referee> --out <record.json> [--secrets <file>]

Before anything is submitted it checks that AlphaNet still runs the build the SDK's AlphaNet profile was made for
(server_definitions hash 3E5A4A09..., recomputed by the SDK from the live answer; build 3d9b1ab; or a build in
KNOWN_BUILDS whose only difference is named there) and that Quantum,
QuantumUOV, QuantumFalcon and BatchV1_1 are enabled. If not, it stops before the faucet.

Steps (each waits for its result before the next, a few seconds apart; every transaction carries LastLedgerSequence):
  D1-D2  ML-DSA-44 payments, raw 1,312-byte keys (AlphaNet's ML-DSA-44 is xrplf/quantum @d3b91dc: no references)
  F1-F2  Falcon-512 payments (897-byte keys, 666-byte signatures)
  U1-U5  UOV: PQKeySet (242) proof (a) at the exact fee; a payment by the 21-byte F1 reference (master key); another
         UOV key published by a Falcon account with a PQKeySignature (proof b), made that account's regular key, and
         a payment signed by it (F1 as regular key)
  M1-M2  a SignerList of a Falcon, a UOV (F1) and an ML-DSA-44 signer; a payment signed by all three
  B1-B2  a Batch signed by UOV F1 with a Falcon BatchSigner; a Batch signed with Falcon with an ML-DSA-44 BatchSigner
  C1-C3  a payment channel with a Falcon key: created; a claim with one claim-signature byte flipped (refused); the claim
  X1-X8  forgeries, each refused at submit: ML-DSA-44 signature flipped; UOV signature flipped; a UOV signature under
         another published key's F1; a flipped PQKeySignature; Falcon flip, unpadded, nonzero padding, header
  X9     the genuine Falcon payment the four Falcon forgeries were made from
  Z*     optional (--delete): AccountDelete of the accounts that own nothing that blocks it, back to the faucet's
         account, once 256 ledgers have passed since their creation

The record keeps, for each transaction: the intent, who signed it with which key type, the hash, the blob, the
preliminary and final results, the validated ledger and its close time, the explorer URL and xrpld's `tx` answer (with
the metadata). It keeps no seed and no secret key. Long hex strings (UOV key forms) are kept once, in `hex_blobs`, by
the SHA-256 of their bytes. Seeds go only to --secrets (mode 600, outside any repository), so the AccountDelete step can
be run later; delete that file afterwards.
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sdk", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--secrets", help="where the throwaway seeds go (mode 600; never into a repository)")
    ap.add_argument("--delete", help="only run the AccountDelete step, with the seeds in this --secrets file")
    ap.add_argument("--resume", action="store_true", help="reuse the accounts in --secrets and the --out record (funded, "
                    "nothing submitted yet): no new faucet request")
    a = ap.parse_args()
    SDK[0] = a.sdk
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
         f"server_definitions hash {str(sd.get('hash'))[:8]}…: the SDK recomputes it from the live answer "
         f"({want_hash[:8]}…), profile AlphaNet, the post-quantum numbers equal, and the only difference from the "
         f"SDK's bundled AlphaNet set ({DEFS_HASH[:8]}…) is {extra_fields or 'none'}")
    allf = rpc("feature").get("features", {})
    pq_amendments = {v.get("name"): {"id": k, "enabled": v.get("enabled")} for k, v in allf.items()
                     if v.get("name") in PQ_AMENDMENT_NAMES}
    feats = {}
    for name, fid in AMENDMENTS.items():
        v = rpc("feature", feature=name).get(fid) or {}
        feats[name] = v.get("enabled") is True
    need(all(feats[n] for n in ("Quantum", "QuantumUOV", "QuantumFalcon", "BatchV1_1")),
         f"Quantum, QuantumUOV, QuantumFalcon and BatchV1_1 enabled on AlphaNet ({feats})")
    st = rpc("server_state")["state"]
    vl = st["validated_ledger"]
    sha = hashlib.sha256(open(shlex.split(a.sdk)[-1], "rb").read()).hexdigest()
    OUT.update(path=a.out, secrets=a.secrets, head={
        "what": "transactions signed by our Rust SDK on XRPLF's public AlphaNet (ML-DSA-44, UOV, Falcon-512), each "
                "with its intent, results, validated ledger and explorer URL; no seed or secret key is kept",
        "when": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "network": "XRPLF AlphaNet", "network_id": NETWORK_ID,
        "numbering": "AlphaNet", "rpc": RPC, "faucet": FAUCET, "explorer": EXPLORER,
        "server": si.get("build_version"), "server_definitions_hash": sd.get("hash"),
        "sdk_reads_definitions": {k: dd[k] for k in ("sdk_hash", "sdk_profile", "whole_hash_equal", "post_quantum_equal")},
        "amendments": feats, "pq_amendments_on_alphanet": pq_amendments,
        "definitions_beyond_sdk_set": extra_fields, "base_fee": vl.get("base_fee"), "reserve_base": vl.get("reserve_base"),
        "reserve_inc": vl.get("reserve_inc"), "validated_ledger_at_start": vl.get("seq"),
        "load_factor_at_start": st.get("load_factor"), "pq_referee_sha256": sha,
        "fee_policy": f"{FEE} drops per signature-unit (AlphaNet's base fee is {vl.get('base_fee')}); PQKeySet at "
                      f"exactly base + 1 drop per byte of the key form; every transaction carries "
                      f"LastLedgerSequence = the validated ledger + 20"})
    base_fee = int(vl.get("base_fee"))

    # ---- keys (made here, by the SDK) and the faucet
    def keep(label, k, key_type, extra=()):
        ACCOUNTS[label] = {"address": k["address"], "key_type": key_type,
                           **{f: k[f] for f in ("public_key", "public_key_len", *extra) if f in k}}
        SECRETS[label] = k["seed"]
        return k

    old = {}
    if a.resume:   # the accounts the faucet already funded; their seeds from --secrets
        sec = json.load(open(a.secrets))["seeds"]
        old = json.load(open(a.out))
        need(not old.get("transactions"), "resume: the earlier attempt submitted nothing")
        gen = {"DA": ("derive",), "UA": ("uov-derive",), "FA": ("falcon-derive",), "FB": ("falcon-derive",),
               "MS": ("falcon-derive",), "K2": ("uov-derive",), "K3": ("uov-derive",)}
        made = {k: tool(gen[k][0], sec[k]) for k in gen}
        for k in made:
            need(k not in old["accounts"] or made[k]["address"] == old["accounts"][k]["address"],
                 f"resume: {k}'s seed gives its recorded address")
        OUT["head"]["resumed"] = {"first_attempt_started": old.get("when"), "stopped_before_any_submission":
                                  "pq_referee `sign` refused NetworkID 24100 under develop's numbering; the tool "
                                  "now encodes such a transaction under AlphaNet's", "first_attempt_pq_referee_sha256":
                                  old.get("pq_referee_sha256")}
    else:
        made = {"DA": tool("keygen"), "UA": tool("uov-keygen"), "FA": tool("falcon-keygen"),
                "FB": tool("falcon-keygen"), "MS": tool("falcon-keygen"), "K2": tool("uov-keygen"),
                "K3": tool("uov-keygen")}
    DA = keep("DA", made["DA"], "dilithium")
    UA = keep("UA", made["UA"], "uov", ("key_id", "reference", "key_form_sha256", "pq_entry_index"))
    FA = keep("FA", made["FA"], "falcon", ("public_key_hash",))
    FB = keep("FB", made["FB"], "falcon", ("public_key_hash",))
    MS = keep("MS", made["MS"], "falcon", ("public_key_hash",))
    K2 = made["K2"]            # a UOV key FB publishes (proof b) and makes its regular key; no account
    K3 = made["K3"]            # a UOV key for the forged PQKeySignature; never published
    SECRETS["K2"], SECRETS["K3"] = K2["seed"], K3["seed"]
    OUT["notes"] = {"keys_without_accounts": {
        "K2": {k: K2[k] for k in ("key_id", "reference", "key_form_sha256", "address")},
        "K3": {k: K3[k] for k in ("key_id", "reference", "key_form_sha256", "address")}}}
    print("accounts:", {k: v["address"] for k, v in ACCOUNTS.items()}, flush=True)
    for label in ("DA", "UA", "FA", "FB", "MS"):
        if old:
            ACCOUNTS[label]["faucet"] = old["accounts"][label].get("faucet")
    save()
    for label in ("DA", "UA", "FA", "FB", "MS"):
        if not old:
            faucet(label, ACCOUNTS[label]["address"])
    for label in ("DA", "UA", "FA", "FB", "MS"):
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

    # ---- D. ML-DSA-44, raw keys
    for step, dst, amt in (("D1", "FA", 10), ("D2", "UA", 5)):
        tx = base(addr["DA"], "Payment", Destination=addr[dst], Amount=str(amt * XRP))
        s = tool("sign", DA["seed"], json.dumps(tx))
        need(s["self_verify"] and s["signature_len"] == 2420, f"{step}: the SDK self-verifies a 2,420-byte ML-DSA-44 signature")
        submit(step, "ML-DSA-44", f"ML-DSA-44 Payment ({amt} XRP), raw 1,312-byte key, signed by our SDK", s,
               "our SDK `sign` (ML-DSA-44, raw key)", "tesSUCCESS", "tesSUCCESS")

    # ---- F. Falcon-512
    for step, src, dst, amt, k in (("F1", "FA", "FB", 10, FA), ("F2", "FB", "FA", 3, FB)):
        tx = base(addr[src], "Payment", Destination=addr[dst], Amount=str(amt * XRP))
        s = tool("falcon-sign", k["seed"], json.dumps(tx))
        need(s["verify"] is True and s["signature_len"] == 666 and s["numbering"] == "alphanet",
             f"{step}: the SDK verifies its 666-byte Falcon signature (AlphaNet's numbers)")
        submit(step, "Falcon-512", f"Falcon-512 Payment ({amt} XRP), 897-byte key, signed by our SDK", s,
               "our SDK `falcon-sign`", "tesSUCCESS", "tesSUCCESS")

    # ---- U. UOV: PQKeySet at the exact fee; F1 as master and as regular key
    fee_u = tool("uov-fee", str(base_fee), json.dumps({"TransactionType": "PQKeySet", "PQPublicKey": UA["key_form"],
                                                       "NetworkID": NETWORK_ID}))["fee_drops"]
    need(fee_u == base_fee + UOV_FORM_LEN, f"the SDK's PQKeySet fee = base + 1 drop per byte of the key form = {fee_u}")
    f = base(addr["UA"], "PQKeySet")
    pa = tool("uov-pqkeyset-a", UA["seed"], json.dumps({k: f[k] for k in ("Account", "Sequence", "Flags", "NetworkID",
                                                                          "LastLedgerSequence")} | {"Fee": str(fee_u)}))
    need(pa["check_without_keys"] == "Valid" and pa["tx_blob"].startswith("1200F2"),
         "U1: proof (a) verifies with the key it carries; PQKeySet = 242")
    u1 = submit("U1", "UOV", f"PQKeySet (242) proof (a): a UOV key signed by its own F1 reference, at exactly "
                f"{fee_u:,} drops (base + 1 per byte of the 46,593-byte key form)", pa, "our SDK `uov-pqkeyset-a`",
                "tesSUCCESS", "tesSUCCESS")
    if u1["final"] == "tesSUCCESS":
        node = rpc("ledger_entry", pq_public_key=UA["key_id"], ledger_index="validated")
        need("node" in node and node["node"].get("Owner") == addr["UA"], "U1: the PQPublicKey entry, Owner = UA")
        OUT["notes"]["UA_entry_index"] = node["node"].get("index")
        tx = base(addr["UA"], "Payment", Destination=addr["FA"], Amount=str(2 * XRP))
        s = tool("uov-sign", UA["seed"], json.dumps(tx))
        need(s["signing_pub_key"] == UA["reference"] and s["check_with_own_key"] == "Valid",
             "U2: SigningPubKey = the 21-byte F1 reference; valid with the key")
        need(tool("uov-verify", s["tx_blob"], json.dumps(node["node"]))["check"] == "Valid",
             "U2: the SDK verifies it with AlphaNet's own PQPublicKey entry")
        submit("U2", "UOV", "Payment (2 XRP) signed by a UOV F1 reference as the master key", s, "our SDK `uov-sign`",
               "tesSUCCESS", "tesSUCCESS")
    f = base(addr["FB"], "PQKeySet")
    pb = tool("uov-pqkeyset-b", K2["seed"], FB["seed"], "falcon", json.dumps(
        {k: f[k] for k in ("Account", "Sequence", "Flags", "NetworkID", "LastLedgerSequence")} | {"Fee": str(fee_u)}))
    need(pb["verify"] is True and pb["pq_key_signature_verifies"] and pb["pq_key_signature_len"] == 135,
         "U3: the Falcon sender's signature and the 135-byte PQKeySignature verify")
    u3 = submit("U3", "UOV", "PQKeySet proof (b): a Falcon account publishes a UOV key with a 135-byte PQKeySignature",
                pb, "our SDK `uov-pqkeyset-b` (Falcon sender)", "tesSUCCESS", "tesSUCCESS")
    if u3["final"] == "tesSUCCESS":
        tx = base(addr["FB"], "SetRegularKey", RegularKey=K2["address"])
        s = tool("falcon-sign", FB["seed"], json.dumps(tx))
        u4 = submit("U4", "UOV", "SetRegularKey (Falcon-signed) to the published UOV key's account (its key id)", s,
                    "our SDK `falcon-sign`", "tesSUCCESS", "tesSUCCESS")
        if u4["final"] == "tesSUCCESS":
            tx = base(addr["FB"], "Payment", Destination=addr["DA"], Amount=str(1 * XRP))
            s = tool("uov-sign", K2["seed"], json.dumps(tx))
            need(s["signing_pub_key"] == K2["reference"], "U5: signed by K2's F1 reference")
            submit("U5", "UOV", "Payment (1 XRP) from the Falcon account, signed by its UOV regular key's F1 reference",
                   s, "our SDK `uov-sign` (regular key)", "tesSUCCESS", "tesSUCCESS")

    # ---- M. multi-sign: Falcon, UOV (F1), ML-DSA-44
    tx = base(addr["MS"], "SignerListSet", SignerQuorum=3, SignerEntries=[
        {"SignerEntry": {"Account": addr[x], "SignerWeight": 1}} for x in ("FA", "UA", "DA")])
    s = tool("falcon-sign", MS["seed"], json.dumps(tx))
    m1 = submit("M1", "multi-sign", "SignerListSet (Falcon-signed): a Falcon, a UOV and an ML-DSA-44 signer, quorum 3",
                s, "our SDK `falcon-sign`", "tesSUCCESS", "tesSUCCESS")
    if m1["final"] == "tesSUCCESS" and u1["final"] == "tesSUCCESS":
        tx = base(addr["MS"], "Payment", n_sig=4, Destination=addr["FB"], Amount=str(4 * XRP))
        s = tool("falcon-multisign", json.dumps(tx), f"{FA['seed']}:falcon", f"{UA['seed']}:uov",
                 f"{DA['seed']}:dilithium")
        kinds = sorted(len(e["Signer"]["SigningPubKey"]) // 2 for e in s["tx_json"]["Signers"])
        need(kinds == [21, 897, 1312] and s["check_with_own_key"] == "Valid",
             f"M2: three Signers (F1 21 B, Falcon 897 B, ML-DSA-44 1,312 B), valid with the UOV key ({kinds})")
        submit("M2", "multi-sign", "Payment (4 XRP) multi-signed by a Falcon key, a UOV F1 reference and an ML-DSA-44 key",
               s, "our SDK `falcon-multisign`", "tesSUCCESS", "tesSUCCESS")

    # ---- B. Batch
    def inner(src, seq, dst, amt):
        return {"RawTransaction": {"TransactionType": "Payment", "Account": addr[src], "Destination": addr[dst],
                                   "Amount": str(amt * XRP), "Sequence": seq, "Fee": "0", "SigningPubKey": "",
                                   "Flags": TF_INNER_BATCH_TXN, "NetworkID": NETWORK_ID}}
    if u1["final"] == "tesSUCCESS":
        sq_u, sq_f = seq_of(addr["UA"]), seq_of(addr["FA"])
        bt = base(addr["UA"], "Batch", n_sig=5, Flags=TF_ALL_OR_NOTHING, Sequence=sq_u,
                  RawTransactions=[inner("UA", sq_u + 1, "DA", 1), inner("FA", sq_f, "DA", 1)])
        s = tool("uov-batch", UA["seed"], "uov", json.dumps(bt), f"{FA['seed']}:falcon:{addr['FA']}")
        need(s["check_with_own_key"] == "Valid" and s["signing_pub_key"] == UA["reference"],
             "B1: the Batch signed by UA's F1 reference, a Falcon BatchSigner; valid")
        b1 = submit("B1", "Batch", "Batch (all or nothing) signed by a UOV F1 reference, with a Falcon BatchSigner; "
                    "2 inner payments", s, "our SDK `uov-batch`", "tesSUCCESS", "tesSUCCESS")
        b1["inner_transactions"] = [{"hash": i["hash"].upper()} for i in s["inner_transactions"]]
        for i in b1["inner_transactions"]:
            t = rpc("tx", transaction=i["hash"], binary=False)
            i.update(validated=t.get("validated"), final=(t.get("meta") or {}).get("TransactionResult"),
                     ledger_index=t.get("ledger_index"), explorer=EXPLORER + i["hash"], tx=t)
        save()
    sq_f, sq_d = seq_of(addr["FA"]), seq_of(addr["DA"])
    bt = base(addr["FA"], "Batch", n_sig=5, Flags=TF_ALL_OR_NOTHING, Sequence=sq_f,
              RawTransactions=[inner("FA", sq_f + 1, "FB", 1), inner("DA", sq_d, "FB", 1)])
    s = tool("falcon-batch", FA["seed"], "falcon", json.dumps(bt), f"{DA['seed']}:dilithium:{addr['DA']}")
    need(s["verify"] is True and s["batch_signers_verify"] is True, "B2: the Falcon outer signature and the ML-DSA-44 "
         "BatchSigner verify")
    b2 = submit("B2", "Batch", "Batch (all or nothing) signed with Falcon, with an ML-DSA-44 BatchSigner; 2 inner "
                "payments", s, "our SDK `falcon-batch`", "tesSUCCESS", "tesSUCCESS")
    b2["inner_transactions"] = [{"hash": i["hash"].upper()} for i in s["inner_transactions"]]
    for i in b2["inner_transactions"]:
        t = rpc("tx", transaction=i["hash"], binary=False)
        i.update(validated=t.get("validated"), final=(t.get("meta") or {}).get("TransactionResult"),
                 ledger_index=t.get("ledger_index"), explorer=EXPLORER + i["hash"], tx=t)
    save()

    # ---- C. a payment channel with a Falcon key
    tx = base(addr["FA"], "PaymentChannelCreate", Destination=addr["FB"], Amount=str(10 * XRP), SettleDelay=3600,
              PublicKey=FA["public_key"])
    s = tool("falcon-sign", FA["seed"], json.dumps(tx))
    c1 = submit("C1", "channel", "PaymentChannelCreate (10 XRP) with the 897-byte Falcon key as the channel key", s,
                "our SDK `falcon-sign`", "tesSUCCESS", "tesSUCCESS")
    if c1["final"] == "tesSUCCESS":
        chan = next(n["CreatedNode"]["LedgerIndex"] for n in c1["tx"]["meta"]["AffectedNodes"]
                    if n.get("CreatedNode", {}).get("LedgerEntryType") == "PayChannel")
        OUT["notes"]["channel"] = chan
        cl = tool("falcon-claim", FA["seed"], chan, str(2 * XRP))
        need(cl["verify"] is True and cl["signature_len"] == 666, "C2: the SDK's 666-byte claim signature verifies")
        bad = cl["signature"][:666] + f"{int(cl['signature'][666:668], 16) ^ 1:02X}" + cl["signature"][668:]
        claim = lambda sig: base(addr["FB"], "PaymentChannelClaim", Channel=chan, Balance=str(2 * XRP),
                                 Amount=str(2 * XRP), Signature=sig, PublicKey=FA["public_key"])
        s = tool("falcon-sign", FB["seed"], json.dumps(claim(bad)))
        submit("C2", "forgery", "forgery: PaymentChannelClaim whose Falcon claim signature has one byte flipped", s,
               "our SDK `falcon-sign` (claim signature from `falcon-claim`, one byte flipped)",
               ["temBAD_SIGNATURE", "invalidTransaction"], None, note="the claim signature's byte 333 XOR 0x01")
        s = tool("falcon-sign", FB["seed"], json.dumps(claim(cl["signature"])))
        submit("C3", "channel", "PaymentChannelClaim (2 XRP) with our SDK's 666-byte Falcon claim signature", s,
               "our SDK `falcon-sign` (claim signature from `falcon-claim`)", "tesSUCCESS", "tesSUCCESS")

    # ---- X. forgeries: refused at submit, never in a ledger
    tx = base(addr["DA"], "Payment", Destination=addr["FA"], Amount=str(1 * XRP))
    s = tool("sign", DA["seed"], json.dumps(tx))
    bad = flip_byte(s["tx_blob"], s["tx_json"]["TxnSignature"], 1000)
    v = tool("verify", bad)
    need(v["verify"] is False, "X1: the SDK refuses the flipped ML-DSA-44 signature")
    submit("X1", "forgery", "forgery: ML-DSA-44 Payment with one signature byte flipped", dict(s, hash=v["hash"]),
           "our SDK `sign`, then one byte flipped", "invalidTransaction", None, blob=bad,
           note="TxnSignature byte 1000 XOR 0x01")
    if u1["final"] == "tesSUCCESS":
        node = rpc("ledger_entry", pq_public_key=UA["key_id"], ledger_index="validated")["node"]
        tx = base(addr["UA"], "Payment", Destination=addr["FA"], Amount=str(1 * XRP))
        s = tool("uov-sign", UA["seed"], json.dumps(tx))
        bad = flip_byte(s["tx_blob"], s["tx_json"]["TxnSignature"], 60)
        v = tool("uov-verify", bad, json.dumps(node))
        need(v["check"] == "Invalid", "X2: the SDK calls the flipped UOV signature Invalid with AlphaNet's entry")
        submit("X2", "forgery", "forgery: Payment by UOV F1 reference with one signature byte flipped",
               dict(s, hash=v["hash"]), "our SDK `uov-sign`, then one byte flipped", "invalidTransaction", None,
               blob=bad, note="TxnSignature byte 60 XOR 0x01")
        if u3["final"] == "tesSUCCESS":
            fr = tool("uov-forge-ref", s["tx_blob"], K2["seed"])
            node2 = rpc("ledger_entry", pq_public_key=K2["key_id"], ledger_index="validated")["node"]
            v = tool("uov-verify", fr["tx_blob"], json.dumps(node), json.dumps(node2))
            need(v["check"] == "Invalid", "X3: UA's signature under K2's published F1 is Invalid")
            submit("X3", "forgery", "forgery: that UOV Payment naming another published UOV key's F1 reference", fr,
                   "our SDK `uov-sign`, then `uov-forge-ref`", "invalidTransaction", None,
                   note="SigningPubKey swapped for K2's F1 reference; the signature kept")
    f = base(addr["FB"], "PQKeySet")
    p3 = tool("uov-pqkeyset-b", K3["seed"], FB["seed"], "falcon", json.dumps(
        {k: f[k] for k in ("Account", "Sequence", "Flags", "NetworkID", "LastLedgerSequence")} | {"Fee": str(fee_u)}))
    bad = flip_byte(p3["tx_blob"], p3["tx_json"]["PQKeySignature"], 60)
    v = tool("uov-verify", bad)
    submit("X4", "forgery", "forgery: PQKeySet proof (b) with one PQKeySignature byte flipped", dict(p3, hash=v["hash"]),
           "our SDK `uov-pqkeyset-b`, then one byte flipped", ["tefBAD_SIGNATURE", "invalidTransaction"], None,
           blob=bad, note="PQKeySignature byte 60 XOR 0x01")
    tx = base(addr["FA"], "Payment", Destination=addr["FB"], Amount=str(1 * XRP))
    g = None
    for _ in range(8):
        g = tool("falcon-sign", FA["seed"], json.dumps(tx))
        if g["tx_json"]["TxnSignature"].endswith("00"):
            break
    need(g["tx_json"]["TxnSignature"].endswith("00"), "X5-X8: a genuine Falcon signature with zero padding at its end")
    for step, kind in (("X5", "flip"), ("X6", "unpadded"), ("X7", "nonzero-padding"), ("X8", "header")):
        fg = tool("falcon-forge", g["tx_blob"], kind)
        need(fg["sdk_verify"] is not True, f"{step}: the SDK refuses the {kind} forgery ({fg['sdk_verify']})")
        submit(step, "forgery", f"forgery: Falcon Payment, signature {kind} ({fg['signature_len']} bytes)", fg,
               "our SDK `falcon-sign`, then `falcon-forge " + kind + "`", "invalidTransaction", None,
               note=f"falcon-forge {kind}")
    submit("X9", "Falcon-512", "the genuine Falcon Payment (1 XRP) the four Falcon forgeries were made from", g,
           "our SDK `falcon-sign`", "tesSUCCESS", "tesSUCCESS")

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
    print(f"\n{len(TXS)} submissions, {n_ok} as expected; record {a.out}")
    for t in TXS:
        print(f"  {t['id']:3} {t['prelim']:20} {t['final']:28} {t['ledger_index'] or '':>8} {t['explorer'] or t['hash']}")
    sys.exit(0 if n_ok == len(TXS) else 1)


def delete_accounts(a):
    """AccountDelete of DA, UA and MS (they own nothing that blocks it) back to the faucet's account."""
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
    for label, kt, cmd in (("DA", "dilithium", "sign"), ("MS", "falcon", "falcon-sign"), ("UA", "uov", "uov-sign")):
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
        s = tool(cmd, sec["seeds"][label], json.dumps(tx))
        submit(f"Z{label}", "AccountDelete", f"AccountDelete ({kt}-signed): the account's XRP back to the faucet's "
               f"account", s, f"our SDK `{cmd}`", "tesSUCCESS", "tesSUCCESS")
    save()


if __name__ == "__main__":
    main()
