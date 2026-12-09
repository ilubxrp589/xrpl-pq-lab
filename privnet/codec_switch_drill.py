#!/usr/bin/env python3
"""The codec-switch drill (2026-12-09): our validator engine's post-quantum test branch (pq/algorithms) moved onto the
SDK's own codec (halcyon-xrpl-core 0.9.1 of the SDK's pq/algorithms, one numbering per profile), drilled the way the
soak-findings drill was: real transactions on local xrpld nodes, each checked by the engine's mempool
(examples/pq_mempool_check.rs, feature pq) before it goes to xrpld, verdict against verdict.

Two phases, one after the other, in one hold of the build machine's lock (codec-switch.sh):

  auf      the soak-findings drill's network again: three validators of XRPLF's xrpld of xrplf/alphanet-uov-falcon
           @8b755aec22 (AUF, the code AlphaNet runs), network 24199, the same 27 rows, now with the engine reading
           every transaction with AUF's own numbering (its server_definitions, which the checker reads from n1 at
           start: --definitions server). The soak's findings 2 and 3, documented differences before (a field the old
           codec did not know: IssuerEncryptionKey, Blob 35; VaultCreate's dates, SubscriptionDate UInt32 75), are
           expected to AGREE now: Valid where xrpld applies, and their forgeries refused for the signature, as xrpld
           refuses them. Two rows more (X1, X2): a field AlphaNet's composed build has and AUF does not
           (VoteLockedAmount, UInt64 253), which AUF refuses as an unknown field; with AUF's numbering, so does the
           engine.
  quantum  a standalone xrpld of xrplf/quantum @683bd971f0 (the engine's Quantum profile), network 24199, ledgers
           closed by ledger_accept: secp256k1 controls, ML-DSA-44 rows (a MaximumAmount, its forgery, a PQKeySet
           96, a payment by F1 reference), findings 2 and 3 on this profile, and an AlphaNet-numbered PQKeySet (242)
           that this numbering cannot read (PQPublicKey is VL 246 on AlphaNet's numbers, no field here).

Every expected result (xrpld's and the engine's) is written below, before the run; the record carries this file's
sha256. It reuses the mempool drill's plumbing (mempool_drill.py) and the soak-findings drill's helpers.

    python3 -I codec_switch_drill.py smoke --ref <pq_referee> --batch <pq_batch_pq_key_set>
    python3 -I -u codec_switch_drill.py run --phase auf|quantum --ref <pq_referee> --check <pq_mempool_check> \
        --batch <pq_batch_pq_key_set> --out <dir> [--date 2026-12-09] [--name codec-switch]
"""
import argparse
import json
import os
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mempool_drill as M  # noqa: E402  (the mempool drill's plumbing, in this folder)
import soak_findings_drill as SF  # noqa: E402  (its Batch builder, seeds and inner rows)

UNKNOWN_253 = "Invalid:invalidTransaction: Unknown field (type 3, field 253)"   # VoteLockedAmount (UInt64 253)
UNKNOWN_246 = "Invalid:invalidTransaction: Unknown field (type 7, field 246)"   # AlphaNet's PQPublicKey (VL 246)
BAD_SIG = "Invalid:signature verification failed"
QUANTUM_EXTRA = ("MPTokensV1", "SingleAssetVault", "LendingProtocol", "LendingProtocolV1_1", "ConfidentialTransfer")
ML_DSA_FORM_LEN = 1314   # F0 02 ‖ the 1312-byte ML-DSA-44 key
# The mempool drill's mapping, version 2: no documented class is expected in this drill.
M.judge = SF._judge


def phase_auf(a):
    """The soak-findings drill's rows (soak_findings_drill.py drill()), with the expectations of the switched engine."""
    made = M.make_accounts([("S", "secp256k1"), ("FA", "falcon"), ("DA", "dilithium"), ("UA", "uov")])
    K, K2 = M.tool("uov-keygen"), M.tool("uov-keygen")
    M.OUT["notes"]["keys_without_accounts"] = {n: {f: k.get(f) for f in ("key_id", "reference", "address")}
                                              for n, k in (("K", K), ("K2", K2))}
    print("accounts:", {k: v["address"] for k, v in M.ACCOUNTS.items()}, flush=True)
    M.fund(made, ["S", "FA", "DA", "UA"])
    ad = {k: v["address"] for k, v in made.items()}
    S, FA, DA, UA = (made[k] for k in ("S", "FA", "DA", "UA"))
    base_fee = int(M.OUT["head"]["fees"]["base_fee"] or 10)
    fee_u = base_fee + M.UOV_FORM_LEN
    tool, base, sub, need = M.tool, M.base, M.submit, M.need

    f = base(ad["UA"], "PQKeySet")
    s = tool("uov-pqkeyset-a", UA["seed"], json.dumps({x: f[x] for x in ("Account", "Sequence", "Flags", "NetworkID",
                                                                          "LastLedgerSequence")} | {"Fee": str(fee_u)}))
    sub("P1", "setup", f"PQKeySet (242) proof (a): UA publishes its UOV key, {fee_u:,} drops", s,
        "UOV, its own F1 reference", ["UOV"], "tesSUCCESS", "tesSUCCESS", "Valid")

    # ---- M. finding 1 (fixed on 2026-12-09 morning, d7286d7e): unchanged expectations
    def mpt(src, amount):
        return base(ad[src], "MPTokenIssuanceCreate", MaximumAmount=amount)

    for step, src, cmd, kind, amount, algo in (
            ("M1", "S", ("sign-as", S["seed"], "secp256k1"), "secp256k1", "1000000", "secp256k1"),
            ("M2", "S", ("sign-as", S["seed"], "secp256k1"), "secp256k1", "1000000000000000", "secp256k1"),
            ("M3", "FA", ("falcon-sign", FA["seed"]), "Falcon-512, our SDK `falcon-sign`", "1000000000000000",
             "Falcon-512"),
            ("M4", "DA", ("sign", DA["seed"]), "ML-DSA-44 raw, our SDK `sign`", "1000000", "ML-DSA-44"),
            ("M5", "UA", ("uov-sign", UA["seed"]), "UOV F1 (master key)", "1234567", "UOV")):
        s = tool(*cmd, json.dumps(mpt(src, amount)))
        need(f"3018{int(amount):016X}" in s["tx_blob"], f"{step}: MaximumAmount {amount} written as its 8 bytes")
        sub(step, "finding 1", f"MPTokenIssuanceCreate with MaximumAmount {int(amount):,} ({len(amount)} digits)", s,
            kind, [algo], "tesSUCCESS", "tesSUCCESS", "Valid",
            note="soak-findings drill (d7286d7e): Valid, agree; the engine now also reads it with the SDK's codec")
    s = tool("sign-as", S["seed"], "secp256k1", json.dumps(mpt("S", "1000000")))
    bad = M.flip(s["tx_blob"], s["tx_json"]["TxnSignature"], 10)
    sub("M6", "finding 1", "forgery: an MPTokenIssuanceCreate with MaximumAmount 1,000,000, one signature byte flipped",
        dict(s, hash=M.txid(bad)), "secp256k1, forged", ["secp256k1"], "invalidTransaction", None, BAD_SIG, blob=bad,
        note="the TxnSignature's byte 10 XOR 0x01")

    # ---- F. finding 2: IssuerEncryptionKey (Blob 35), now in the engine's numbering: expected to AGREE
    s = tool("sign-as", S["seed"], "secp256k1", json.dumps(base(ad["S"], "MPTokenIssuanceCreate",
                                                                Flags=SF.TF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE)))
    issuance = f"{s['tx_json']['Sequence']:08X}{SF.account_hex(ad['S'])}"
    sub("F0", "finding 2", "MPTokenIssuanceCreate that can hold confidential balances (flag 0x80)", s, "secp256k1",
        ["secp256k1"], "tesSUCCESS", "tesSUCCESS", "Valid")
    M.OUT["notes"]["F0_issuance_id"] = issuance
    s = tool("sign-as", S["seed"], "secp256k1", json.dumps(base(ad["S"], "MPTokenIssuanceSet", MPTokenIssuanceID=issuance,
                                                                IssuerEncryptionKey=S["public_key"])))
    need("7023" in s["tx_blob"], "F1: IssuerEncryptionKey (Blob 35, header 70 23) is in the blob")
    bad = M.flip(s["tx_blob"], s["tx_json"]["TxnSignature"], 10)
    sub("F2", "finding 2", "forgery: F1 (below) with one signature byte flipped", dict(s, hash=M.txid(bad)),
        "secp256k1, forged", ["secp256k1"], "invalidTransaction", None, BAD_SIG, blob=bad,
        note="soak-findings drill: the engine refused the field first (Unknown field, type 7, field 35); now it reads "
             "the field and refuses the signature, as xrpld does")
    sub("F1", "finding 2", "MPTokenIssuanceSet setting IssuerEncryptionKey (a 33-byte compressed point: S's public key) "
        "on F0's issuance", s, "secp256k1", ["secp256k1"], "tesSUCCESS", "tesSUCCESS", "Valid",
        note="soak-findings drill: documented difference (Unknown field, type 7, field 35); live (38bb3f31): "
             "\"signature verification failed\"")

    # ---- V. finding 3: VaultCreate's VaultKind, SubscriptionDate, RedemptionDate: expected to AGREE
    s = tool("sign-as", S["seed"], "secp256k1", json.dumps(base(ad["S"], "VaultCreate", Asset={"currency": "XRP"})))
    sub("V2", "finding 3", "VaultCreate (XRP, open-ended, none of the new fields): the control", s, "secp256k1",
        ["secp256k1"], "tesSUCCESS", "tesSUCCESS", "Valid")
    close = int(M.rpc("ledger", ledger_index="validated")["ledger"]["close_time"])
    sub_date, red_date = close + 600, close + 600 + 3600
    M.OUT["notes"]["V1_dates"] = {"validated_close_time": close, "SubscriptionDate": sub_date, "RedemptionDate": red_date}
    s = tool("sign-as", S["seed"], "secp256k1", json.dumps(base(ad["S"], "VaultCreate", Asset={"currency": "XRP"},
                                                                VaultKind=1, SubscriptionDate=sub_date,
                                                                RedemptionDate=red_date)))
    bad = M.flip(s["tx_blob"], s["tx_json"]["TxnSignature"], 10)
    sub("V3", "finding 3", "forgery: V1 (below) with one signature byte flipped", dict(s, hash=M.txid(bad)),
        "secp256k1, forged", ["secp256k1"], "invalidTransaction", None, BAD_SIG, blob=bad,
        note="soak-findings drill: the engine refused the field first (Unknown field, type 2, field 75); now the "
             "signature, as xrpld")
    sub("V1", "finding 3", "VaultCreate (XRP), closed-ended: VaultKind 1, SubscriptionDate in 10 minutes, "
        "RedemptionDate an hour after it", s, "secp256k1", ["secp256k1"], "tesSUCCESS", "tesSUCCESS", "Valid",
        note="soak-findings drill: documented difference (Unknown field, type 2, field 75); live (38bb3f31): "
             "\"decode failed\"")

    # ---- X. a field of AlphaNet's composed build that AUF does not have: refused by both as an unknown field
    pay = base(ad["S"], "Payment", Destination=ad["FA"], Amount=str(M.XRP), VoteLockedAmount=5)
    s = tool("sign-as", S["seed"], "secp256k1", json.dumps(pay))
    need("30FD" in s["tx_blob"].upper(), "X1: VoteLockedAmount (UInt64 253, header 30 FD) is in the blob")
    sub("X1", "numbering", "Payment carrying VoteLockedAmount (UInt64 253): a field of AlphaNet's composed build "
        "(3d9b1ab), not of AUF; signed with AlphaNet's numbering", s, "secp256k1", ["secp256k1"], "invalidTransaction",
        None, UNKNOWN_253, note="the engine reads with AUF's own server_definitions (--definitions server); with the "
        "bundled AlphaNet numbering it would know the field")
    bad = M.flip(s["tx_blob"], s["tx_json"]["TxnSignature"], 10)
    sub("X2", "numbering", "forgery: X1 with one signature byte flipped", dict(s, hash=M.txid(bad)), "secp256k1, forged",
        ["secp256k1"], "invalidTransaction", None, UNKNOWN_253, blob=bad,
        note="both refuse the field first, before the signature")

    # ---- B. finding 4 (fixed in d7286d7e): unchanged expectations
    seq = M.seq_of(ad["S"])
    floor = base_fee + base_fee + (base_fee + M.UOV_FORM_LEN) + base_fee
    common = dict(outer_seed=SF.seed16(S["seed"]), uov_seed=SF.seed16(K["seed"]), sequence=seq, network_id=M.NETWORK_ID,
                  last_ledger=M.validated_seq() + 60, regular_key=K["address"])
    algos = ["secp256k1", "UOV"]
    by = "secp256k1; inner PQKeySet: PQKeySignature (UOV)"
    rows = (
        ("B2", dict(fee=floor - 1), f"Batch (PQKeySet + SetRegularKey) at {floor - 1:,} drops, one under 10 + 10 + "
         f"(10 + {M.UOV_FORM_LEN:,}) + 10", "telINSUF_FEE_P", "Held:telINSUF_FEE_P"),
        ("B3", dict(fee=floor, pks_seed="none"), "Batch whose inner PQKeySet carries no PQKeySignature",
         "temINVALID_INNER_BATCH", "Invalid:temINVALID_INNER_BATCH"),
        ("B4", dict(fee=floor, pks_seed=SF.seed16(K2["seed"])), "Batch whose inner PQKeySet's PQKeySignature is made by "
         "another UOV key (K2)", "temINVALID_INNER_BATCH", "Invalid:temINVALID_INNER_BATCH"),
        ("B5", dict(fee=floor, forge="inner-pks"), "forgery: the inner PQKeySignature with one byte flipped, the outer "
         "signed over it", "temINVALID_INNER_BATCH", "Invalid:temINVALID_INNER_BATCH"),
        ("B6", dict(fee=floor, forge="short-pks"), "the inner PQKeySignature cut to 134 bytes, the outer signed over it",
         "temINVALID_INNER_BATCH", "Invalid:temINVALID_INNER_BATCH"),
        ("B7", dict(fee=floor, forge="outer"), "forgery: the genuine Batch with one byte of its outer signature flipped",
         "invalidTransaction", BAD_SIG),
    )
    for step, kw, intent, prelim, eng in rows:
        s = SF.batch_tool(**common, **kw)
        need(s["account"] == ad["S"] and s["published_key_account"] == K["address"],
             f"{step}: the example's account and published key are S's and K's")
        sub(step, "finding 4", intent, s, by, algos, prelim, None, eng,
            signing_tool="the engine's example pq_batch_pq_key_set")
    s = SF.batch_tool(**common, fee=floor)
    need(s["pq_key_signature_len"] == 135 and s["key_form_len"] == M.UOV_FORM_LEN, "B1: a 135-byte PQKeySignature")
    v = tool("uov-verify", s["tx_blob"])
    need(v["reencodes_to_same_blob"] is True and v["hash"].upper() == s["hash"].upper(),
         "B1: the SDK decodes the engine example's Batch and writes back the same bytes, the same ID")
    M.OUT["notes"]["B1_sdk_check"] = {k: v.get(k) for k in ("check", "reencodes_to_same_blob", "hash")}
    r = sub("B1", "finding 4", f"Batch (all or nothing) by S: a PQKeySet publishing UOV key K with its PQKeySignature, "
            f"and a SetRegularKey (S's regular key = K's account); {floor:,} drops, the floor", s, by, algos,
            "tesSUCCESS", "tesSUCCESS", "Valid", signing_tool="the engine's example pq_batch_pq_key_set")
    SF.inner_rows(r, s, [("S publishes UOV key K (PQKeySet 242, PQKeySignature)", "PQKeySet"),
                         ("S's regular key becomes K's account (SetRegularKey)", "SetRegularKey")])
    s = tool("uov-sign", K["seed"], json.dumps(base(ad["S"], "Payment", Destination=ad["FA"], Amount=str(M.XRP))))
    sub("B8", "finding 4", "Payment (1 XRP) from S signed by K's F1 reference as S's regular key: the key the Batch "
        "published signs", s, "UOV F1 (regular key)", ["UOV"], "tesSUCCESS", "tesSUCCESS", "Valid")


def phase_quantum(a):
    """xrplf/quantum @683bd971f0, standalone: the Quantum profile's rows."""
    made = M.make_accounts([("SQ", "secp256k1"), ("DQ", "dilithium")])
    UQ = M.keep("UQ", M.tool("--profile", "alphanet", "--network-id", str(M.NETWORK_ID), "uov-keygen", numbering=False),
                "uov")
    print("accounts:", {k: v["address"] for k, v in M.ACCOUNTS.items()}, flush=True)
    M.fund(made, ["SQ", "DQ"], group="QA funding")
    ad = {k: v["address"] for k, v in made.items()}
    SQ, DQ = made["SQ"], made["DQ"]
    base_fee = int(M.OUT["head"]["fees"]["base_fee"] or 10)
    tool, base, sub, need = M.tool, M.base, M.submit, M.need

    s = tool("sign-as", SQ["seed"], "secp256k1", json.dumps(base(ad["SQ"], "Payment", Destination=ad["DQ"],
                                                                 Amount=str(M.XRP))))
    sub("QC1", "control", "Payment (1 XRP) SQ to DQ: a secp256k1 control", s, "secp256k1", ["secp256k1"], "tesSUCCESS",
        "tesSUCCESS", "Valid")
    s = tool("sign", DQ["seed"], json.dumps(base(ad["DQ"], "MPTokenIssuanceCreate", MaximumAmount="1000000")))
    need("3018" + f"{1000000:016X}" in s["tx_blob"], "QM1: MaximumAmount 1,000,000 written as its 8 bytes")
    sub("QM1", "finding 1", "MPTokenIssuanceCreate with MaximumAmount 1,000,000, signed by an ML-DSA-44 key", s,
        "ML-DSA-44 raw, our SDK `sign`", ["ML-DSA-44"], "tesSUCCESS", "tesSUCCESS", "Valid")
    s = tool("sign", DQ["seed"], json.dumps(base(ad["DQ"], "MPTokenIssuanceCreate", MaximumAmount="1000000000000000")))
    bad = M.flip(s["tx_blob"], s["tx_json"]["TxnSignature"], 100)
    sub("QM2", "finding 1", "forgery: an ML-DSA-44-signed MPTokenIssuanceCreate (MaximumAmount 10^15), one signature "
        "byte flipped", dict(s, hash=M.txid(bad)), "ML-DSA-44, forged", ["ML-DSA-44"], "invalidTransaction", None,
        BAD_SIG, blob=bad, note="the TxnSignature's byte 100 XOR 0x01")
    fee_q = tool("fee", str(base_fee), json.dumps({"TransactionType": "PQKeySet",
                                                   "PQPublicKey": "F002" + DQ["public_key"]}))["fee_drops"]
    M.OUT["notes"]["pq_key_set_fee"] = fee_q
    f = base(ad["DQ"], "PQKeySet")
    s = tool("pqkeyset-a", DQ["seed"], json.dumps({x: f[x] for x in ("Account", "Sequence", "Flags", "NetworkID",
                                                                     "LastLedgerSequence")} | {"Fee": str(fee_q)}))
    need(s["tx_blob"].upper().startswith("120060"), "QP1: PQKeySet is transaction type 96 here")
    sub("QP1", "profile", f"PQKeySet (96) proof (a): DQ publishes its ML-DSA-44 key, {fee_q:,} drops", s,
        "ML-DSA-44, its own F1 reference", ["ML-DSA-44"], "tesSUCCESS", "tesSUCCESS", "Valid")
    s = tool("sign-ref", DQ["seed"], json.dumps(base(ad["DQ"], "Payment", Destination=ad["SQ"], Amount=str(M.XRP))))
    sub("QR1", "profile", "Payment (1 XRP) DQ to SQ signed by DQ's F1 reference (the key QP1 published)", s,
        "ML-DSA-44 F1 reference", ["ML-DSA-44"], "tesSUCCESS", "tesSUCCESS", "Valid")

    s = tool("sign-as", SQ["seed"], "secp256k1", json.dumps(base(ad["SQ"], "MPTokenIssuanceCreate",
                                                                 Flags=SF.TF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE)))
    issuance = f"{s['tx_json']['Sequence']:08X}{SF.account_hex(ad['SQ'])}"
    sub("QF0", "finding 2", "MPTokenIssuanceCreate that can hold confidential balances (flag 0x80)", s, "secp256k1",
        ["secp256k1"], "tesSUCCESS", "tesSUCCESS", "Valid")
    s = tool("sign-as", SQ["seed"], "secp256k1", json.dumps(base(ad["SQ"], "MPTokenIssuanceSet",
                                                                 MPTokenIssuanceID=issuance,
                                                                 IssuerEncryptionKey=SQ["public_key"])))
    need("7023" in s["tx_blob"], "QF1: IssuerEncryptionKey (Blob 35) is in the blob")
    sub("QF1", "finding 2", "MPTokenIssuanceSet setting IssuerEncryptionKey on QF0's issuance", s, "secp256k1",
        ["secp256k1"], "tesSUCCESS", "tesSUCCESS", "Valid")
    close = int(M.rpc("ledger", ledger_index="validated")["ledger"]["close_time"])
    s = tool("sign-as", SQ["seed"], "secp256k1", json.dumps(base(ad["SQ"], "VaultCreate", Asset={"currency": "XRP"},
                                                                 VaultKind=1, SubscriptionDate=close + 600,
                                                                 RedemptionDate=close + 4200)))
    sub("QV1", "finding 3", "VaultCreate (XRP), closed-ended: VaultKind 1, SubscriptionDate in 10 minutes, "
        "RedemptionDate an hour after it", s, "secp256k1", ["secp256k1"], "tesSUCCESS", "tesSUCCESS", "Valid")

    x = {"Account": UQ["address"], "Sequence": 1, "Flags": 0, "NetworkID": M.NETWORK_ID,
         "LastLedgerSequence": M.validated_seq() + 15, "Fee": str(base_fee + M.UOV_FORM_LEN)}
    s = tool("--profile", "alphanet", "--network-id", str(M.NETWORK_ID), "uov-pqkeyset-a", UQ["seed"], json.dumps(x),
             numbering=False)
    need(s["tx_blob"].upper().startswith("1200F2"), "QX1: PQKeySet 242, AlphaNet's numbers")
    sub("QX1", "numbering", "an AlphaNet-numbered PQKeySet (242, a UOV key form in VL 246) sent to xrplf/quantum: no "
        "field here", s, "UOV, its own F1 reference (AlphaNet's numbering)", ["UOV"], "invalidTransaction", None,
        UNKNOWN_246, note="xrplf/quantum's PQPublicKey is VL 52; VL 246 is no field in its numbering")


def closer(stop):
    """Standalone: close a ledger every second (ledger_accept), as the network would."""
    while not stop.is_set():
        try:
            M.rpc("ledger_accept")
        except Exception as e:  # noqa: BLE001 (the node going away at the end)
            print(f"  ledger_accept: {e}", flush=True)
        stop.wait(1.0)


def server_definitions_note():
    d = M.rpc("server_definitions")
    return {"hash": d.get("hash"), "fields": len(d.get("FIELDS", [])), "transaction_types": len(d.get("TRANSACTION_TYPES",
            {})), "PQKeySet": d.get("TRANSACTION_TYPES", {}).get("PQKeySet"),
            "VoteLockedAmount": next((f[1] for f in d.get("FIELDS", []) if f[0] == "VoteLockedAmount"), None)}


def run(a):
    M.REF[0], SF.BATCH[0] = a.ref, a.batch
    os.makedirs(a.out, exist_ok=True)
    profile = "alphanet" if a.phase == "auf" else "quantum"
    M.NUMBERING[:] = ["--profile", "alphanet" if a.phase == "auf" else "develop", "--network-id", str(M.NETWORK_ID)]
    env = dict(os.environ, XRPL_PQ_PROFILE=profile)
    for v in ("XRPL_FEATURE_QUANTUM", "XRPL_FEATURE_QUANTUM_UOV", "XRPL_FEATURE_QUANTUM_FALCON",
              "XRPL_FEATURE_ON_CHAIN_MANIFESTS", "XRPL_DEFINITIONS"):
        env.pop(v, None)
    stop = threading.Event()
    if a.phase == "quantum":
        threading.Thread(target=closer, args=(stop,), daemon=True).start()
        M.wait_ledgers(2)
    errlog = open(os.path.join(a.out, f"engine-checker-{a.phase}.stderr.log"), "w")
    M.CHECKER[0] = subprocess.Popen([a.check, "--rpc", M.RPC, "--network-id", str(M.NETWORK_ID), "--profile", profile,
                                     "--definitions", "server"],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errlog, text=True, env=env)
    si = M.rpc("server_info")["info"]
    vl = M.rpc("server_state")["state"].get("validated_ledger", {})
    names = (("Quantum", "QuantumUOV", "QuantumFalcon", "OnChainManifests", "BatchV1_1", *SF.EXTRA) if a.phase == "auf"
             else ("Quantum", *QUANTUM_EXTRA))
    feats = {}
    for name in names:
        r = M.rpc("feature", feature=name)
        feats[name] = bool(next((v.get("enabled") for v in r.values() if isinstance(v, dict) and v.get("name") == name),
                                False))
    date, mode = a.date, f"{a.name}-{a.phase}"
    M.OUT.update(path=os.path.join(a.out, f"drill-transactions-{date}-{mode}.json"), head={
        "what": "the codec-switch drill: the engine's post-quantum branch on the SDK's codec (one numbering per "
                "profile), each transaction through XRPLF's xrpld and through the engine's mempool check "
                "(pq_mempool_check), verdict by verdict",
        "mode": mode, "phase": a.phase, "network_id": M.NETWORK_ID,
        "numbering": "AlphaNet" if a.phase == "auf" else "develop",
        "network": "private network" if a.phase == "auf" else "standalone (local, 127.0.0.1)",
        "label": ("private network, AlphaNet's code (AUF), the engine on the SDK's codec reading AUF's own numbering"
                  if a.phase == "auf" else
                  "standalone xrpld of xrplf/quantum, the engine on the SDK's codec reading that build's numbering"),
        "when": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "mapping": [{"xrpld": x, "engine": y} for x, y in M.MAPPING],
        "fees": {k: vl.get(k) for k in ("base_fee", "reserve_base", "reserve_inc")},
        "expected_results_written_before_the_run": "every row's expected xrpld result and engine verdict are in "
                                                   "codec_switch_drill.py, whose sha256 is driver_sha256",
        "driver_sha256": SF.sha256_file(os.path.abspath(__file__)),
        "pq_referee_sha256": SF.sha256_file(a.ref), "pq_mempool_check_sha256": SF.sha256_file(a.check),
        "pq_batch_pq_key_set_sha256": SF.sha256_file(a.batch)})
    amendments = M.rpc("ledger_entry", index=M.AMENDMENTS_KEY, ledger_index="validated").get("node", {})
    M.OUT["notes"] = {"server_info_start": {"n1": {"build_version": si.get("build_version"),
                                                   "server_state": si.get("server_state"),
                                                   "validated_ledger": vl.get("seq")}},
                      "features": feats, "amendments_object": amendments.get("Amendments", []),
                      "server_definitions": server_definitions_note(),
                      "engine_numbering": "the node's own server_definitions (pq_mempool_check --definitions server); "
                                          "the checker's first stderr line names it"}
    print(f"== codec-switch drill, {a.phase}: {si.get('build_version')}, validated {vl.get('seq')}, features {feats}, "
          f"server_definitions {M.OUT['notes']['server_definitions']}", flush=True)
    M.need(all(feats.values()), "every amendment the rows need is enabled: " + ", ".join(names))
    try:
        phase_auf(a) if a.phase == "auf" else phase_quantum(a)
        M.settle()
    finally:
        M.CHECKER[0].stdin.close()
        M.CHECKER[0].wait(timeout=30)
        errlog.close()
        with open(os.path.join(a.out, f"engine-checker-{a.phase}.stderr.log")) as fh:
            head = fh.readline().strip()
        try:
            M.OUT["notes"]["engine_checker_header"] = json.loads(head)
        except ValueError:
            M.OUT["notes"]["engine_checker_header"] = head
    SF.ledgers(a, date, mode)
    stop.set()
    M.summary()


def smoke(a):
    """The commands this drill adds to the soak-findings drill's (which its own smoke covers), offline."""
    M.REF[0], SF.BATCH[0] = a.ref, a.batch
    tool, need = M.tool, M.need
    s = tool("uov-keygen")["seed"]
    S = dict(tool("keys-as", s, "secp256k1"), seed=s)
    tx = dict({"TransactionType": "Payment", "Account": S["address"], "Destination": S["address"], "Amount": "1000000",
               "Fee": "20", "Sequence": 3, "Flags": 0, "NetworkID": M.NETWORK_ID, "LastLedgerSequence": 99,
               "VoteLockedAmount": 5})
    r = tool("sign-as", S["seed"], "secp256k1", json.dumps(tx))
    need("30FD" in r["tx_blob"].upper(), "sign-as (AlphaNet's numbering): VoteLockedAmount, header 30 FD")
    dev = ["--profile", "develop", "--network-id", str(M.NETWORK_ID)]
    d = tool(*dev, "keygen", numbering=False)
    need(tool(*dev, "fee", "10", json.dumps({"TransactionType": "PQKeySet", "PQPublicKey": "F002" + d["public_key"]}),
              numbering=False)["fee_drops"] == 10 + ML_DSA_FORM_LEN, "fee: PQKeySet 96 with an ML-DSA-44 key form")
    q = tool(*dev, "pqkeyset-a", d["seed"], json.dumps({"Account": d["address"], "Sequence": 3, "Flags": 0,
                                                        "NetworkID": M.NETWORK_ID, "LastLedgerSequence": 99,
                                                        "Fee": "1324"}), numbering=False)
    need(q["tx_blob"].upper().startswith("120060"), "pqkeyset-a (develop): PQKeySet 96")
    r = tool(*dev, "sign", d["seed"], json.dumps({"TransactionType": "MPTokenIssuanceCreate", "Account": d["address"],
                                                  "Fee": "20", "Sequence": 3, "Flags": 0, "NetworkID": M.NETWORK_ID,
                                                  "LastLedgerSequence": 99, "MaximumAmount": "1000000"}),
             numbering=False)
    need(f"3018{1000000:016X}" in r["tx_blob"], "sign (develop, ML-DSA-44): MaximumAmount")
    r = tool(*dev, "sign-ref", d["seed"], json.dumps({"TransactionType": "Payment", "Account": d["address"],
                                                      "Destination": S["address"], "Amount": "1000000", "Fee": "20",
                                                      "Sequence": 4, "Flags": 0, "NetworkID": M.NETWORK_ID,
                                                      "LastLedgerSequence": 99}), numbering=False)
    need(bool(r.get("tx_blob")), "sign-ref (develop): a payment by F1 reference")
    u = tool("uov-keygen")
    r = tool("uov-pqkeyset-a", u["seed"], json.dumps({"Account": u["address"], "Sequence": 1, "Flags": 0,
                                                      "NetworkID": M.NETWORK_ID, "LastLedgerSequence": 99,
                                                      "Fee": "46603"}))
    need(r["tx_blob"].upper().startswith("1200F2"), "uov-pqkeyset-a (AlphaNet's numbering): PQKeySet 242")
    print("smoke: every command the codec-switch drill adds answered as expected", flush=True)


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    sm = sp.add_parser("smoke")
    sm.add_argument("--ref", required=True)
    sm.add_argument("--batch", required=True)
    r = sp.add_parser("run")
    r.add_argument("--phase", required=True, choices=("auf", "quantum"))
    r.add_argument("--ref", required=True)
    r.add_argument("--check", required=True)
    r.add_argument("--batch", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--date", default=time.strftime("%Y-%m-%d"))
    r.add_argument("--name", default="codec-switch")
    a = ap.parse_args()
    if a.cmd == "smoke":
        smoke(a)
    else:
        try:
            run(a)
        finally:
            if M.CHECKER[0] and M.CHECKER[0].poll() is None:
                M.CHECKER[0].kill()
            M.save()


if __name__ == "__main__":
    main()
