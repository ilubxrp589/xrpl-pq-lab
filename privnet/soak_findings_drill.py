#!/usr/bin/env python3
"""The soak-findings drill (2026-12-09): the AlphaNet soak's four findings, live, on a private network of XRPLF's xrpld of
xrplf/alphanet-uov-falcon @8b755aec22 (the code AlphaNet runs), each transaction checked by our engine's mempool
(branch pq/algorithms, examples/pq_mempool_check.rs, feature pq) before it goes to xrpld, verdict against verdict.

The soak (alphanet/soak-2026-12-09.md) found four places where the engine's mempool judged AlphaNet's real transactions
otherwise than AlphaNet did; the engine branch now handles them (docs/post-quantum/soak-findings-2026-12-09.md there):
  1. an MPTokenIssuanceCreate with a MaximumAmount: the signature was checked over the codec's re-encoding, which
     writes that base-10 field as hex. Now checked over the transaction's bytes: expected Valid (rows M);
  2. a field the engine's codec does not know (IssuerEncryptionKey, rippled 3.5.0's): skipped, and the genuine signature
     "failed". Now refused as xrpld refuses a field it does not know: "invalidTransaction: Unknown field". xrpld of AUF
     knows the field and applies it: a documented difference, the codec being behind (rows F);
  3. a VaultCreate with rippled 3.5.0's VaultKind, SubscriptionDate and RedemptionDate: "decode failed", now the same
     Unknown-field refusal at SubscriptionDate (rows V);
  4. a Batch holding a PQKeySet: called forged. Now the outer signature over the bytes and the inner PQKeySet's own
     preflight and PQKeySignature, as xrpld (AUF Batch.cpp:375-391, PQKeySet.cpp:62-128): expected Valid, and a
     forged, missing, short or other key's PQKeySignature temINVALID_INNER_BATCH (rows B). AUF's PQKeySet takes UOV
     key forms only, so UOV is the one key type an inner PQKeySet can publish there.

Every expected result (xrpld's and the engine's) is written below, before the run. It reuses the mempool drill's
plumbing (mempool_drill.py: the SDK tool, the engine's checker, submit, settle, the record), its mapping, and adds one
documented class (an accepted transaction carrying a field the engine's codec does not know).

    python3 -I soak_findings_drill.py smoke --ref <pq_referee> --batch <pq_batch_pq_key_set>
    python3 -I -u soak_findings_drill.py run --ref <pq_referee> --check <pq_mempool_check> --batch <pq_batch_pq_key_set> \
        --out <dir> [--date 2026-12-09] [--name soak-findings]

The Batch with an inner PQKeySet is built by the engine branch's examples/pq_batch_pq_key_set.rs (the SDK's tool signs
a PQKeySet only at the top level). Seeds stay in memory; no record holds one.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mempool_drill as M  # noqa: E402  (the mempool drill's plumbing, in this folder)

BATCH = [None]
# Enabled in genesis beside the mempool drill's five (soak-findings.sh): what the rows' transaction types need.
EXTRA = ("MPTokensV1", "SingleAssetVault", "LendingProtocol", "LendingProtocolV1_1", "ConfidentialTransfer")
TF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE = 0x0000_0080
UNKNOWN_35 = "Invalid:invalidTransaction: Unknown field (type 7, field 35)"   # IssuerEncryptionKey (Blob 35)
UNKNOWN_75 = "Invalid:invalidTransaction: Unknown field (type 2, field 75)"   # SubscriptionDate (UInt32 75)
DOCUMENTED_UNKNOWN = ("DOCUMENTED: accepted, carrying a field the engine's codec does not know (one rippled 3.5.0 and "
                      "AUF have)", "Invalid (\"invalidTransaction: Unknown field (type T, field F)\"): refused as an "
                      "xrpld without the field refuses it, before any signature; the codec is behind")

_judge = M.judge


def judge(rec):
    """The mempool drill's comparison, and the documented class of this drill."""
    if rec.get("known") == "unknown-field":
        cls = M.xrpld_class(rec["prelim"], rec["final"], rec.get("prelim_detail"))
        e = rec["engine"]["validated"]
        if cls == "accepted" and e.get("verdict") == "Invalid" and \
                (e.get("reason") or "").startswith("invalidTransaction: Unknown field ("):
            return "documented", ("a field the engine's codec does not know (xrpld of AUF does): refused as an xrpld "
                                  "without it refuses it, Unknown field, not as a forged signature")
    return _judge(rec)


M.judge = judge


def batch_tool(**kw):
    argv = [BATCH[0]]
    for k, v in kw.items():
        argv += ["--" + k.replace("_", "-"), str(v)]
    p = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        raise SystemExit(f"STOP: pq_batch_pq_key_set failed: {p.stderr[:400]}")
    return json.loads(p.stdout)


def seed16(seed):
    """A family seed's 16 bytes, hex (the SDK's seeds are base58 `s…`: version 0x21 ‖ 16 bytes ‖ checksum)."""
    raw = M.b58decode(seed)
    M.need(len(raw) == 21 and raw[0] == 0x21, "a family seed")
    return raw[1:17].hex()


def account_hex(address):
    raw = M.b58decode(address)
    return raw[1:21].hex().upper()


def sha256_file(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest().upper()


def inner_rows(parent, signed, labels):
    """One row per inner transaction of a Batch that applied (its own ledger record, no signature of its own)."""
    for n, (label, tx_type) in enumerate(labels, 1):
        it = signed["inner_transactions"][n - 1]
        h = it["hash"].upper()
        t = M.rpc("tx", transaction=h, binary=False)
        meta = M.rpc("tx", transaction=h, binary=True).get("meta") if t.get("validated") else None
        M.TXS.append({
            "id": f"{parent['id']}.{n}", "group": parent["group"], "intent": f"inner: {label}", "tx_type": tx_type,
            "signed_by": "none (the Batch's signers)", "algorithms": [], "hash": h, "blob": it["tx_blob"].upper(),
            "prelim": f"(inside {parent['id']})", "prelim_detail": "", "expected_prelim": f"(inside {parent['id']})",
            "expected_final": "tesSUCCESS",
            "final": (t.get("meta") or {}).get("TransactionResult") if t.get("validated") else "not in a validated ledger",
            "validated": bool(t.get("validated")),
            "ledger_index": t.get("ledger_index") if t.get("validated") else None,
            "submitted_as": f"inner transaction of {parent['id']} (Batch)",
            "signing_tool": "none (inner; the Batch's signers cover it)",
            "note": "not checked by the engine on its own: an inner transaction never travels alone (the Batch's check "
                    "covers it)", "engine": {}, "comparison": "n/a",
            "match": bool(t.get("validated")) and (t.get("meta") or {}).get("TransactionResult") == "tesSUCCESS",
            "meta": meta})
    M.save()


def drill(a):
    made = M.make_accounts([("S", "secp256k1"), ("FA", "falcon"), ("DA", "dilithium"), ("UA", "uov")])
    K, K2 = M.tool("uov-keygen"), M.tool("uov-keygen")   # the UOV key the Batch publishes, and another
    M.OUT["notes"]["keys_without_accounts"] = {n: {f: k.get(f) for f in ("key_id", "reference", "address")}
                                              for n, k in (("K", K), ("K2", K2))}
    print("accounts:", {k: v["address"] for k, v in M.ACCOUNTS.items()}, flush=True)
    M.fund(made, ["S", "FA", "DA", "UA"])
    ad = {k: v["address"] for k, v in made.items()}
    S, FA, DA, UA = (made[k] for k in ("S", "FA", "DA", "UA"))
    base_fee = int(M.OUT["head"]["fees"]["base_fee"] or 10)
    fee_u = base_fee + M.UOV_FORM_LEN
    tool, base, sub, need = M.tool, M.base, M.submit, M.need

    # ---- setup: UA publishes its UOV key (the UOV-signed MaximumAmount row signs by its reference)
    f = base(ad["UA"], "PQKeySet")
    s = tool("uov-pqkeyset-a", UA["seed"], json.dumps({x: f[x] for x in ("Account", "Sequence", "Flags", "NetworkID",
                                                                          "LastLedgerSequence")} | {"Fee": str(fee_u)}))
    sub("P1", "setup", f"PQKeySet (242) proof (a): UA publishes its UOV key, {fee_u:,} drops", s,
        "UOV, its own F1 reference", ["UOV"], "tesSUCCESS", "tesSUCCESS", "Valid")

    # ---- M. finding 1: MPTokenIssuanceCreate with a MaximumAmount, every key type; and a forgery
    def mpt(src, amount):
        return base(ad[src], "MPTokenIssuanceCreate", MaximumAmount=amount)

    live = {7: "live (38bb3f31): Invalid, \"encode_for_signing failed: invalid hex: Odd number of digits\"",
            16: "live (38bb3f31): Invalid, \"signature verification failed\" (16 digits read back as hex: another "
                "number)"}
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
            kind, [algo], "tesSUCCESS", "tesSUCCESS", "Valid", note=live[7 if len(amount) % 2 else 16])
    s = tool("sign-as", S["seed"], "secp256k1", json.dumps(mpt("S", "1000000")))
    bad = M.flip(s["tx_blob"], s["tx_json"]["TxnSignature"], 10)
    sub("M6", "finding 1", "forgery: an MPTokenIssuanceCreate with MaximumAmount 1,000,000, one signature byte flipped",
        dict(s, hash=M.txid(bad)), "secp256k1, forged", ["secp256k1"], "invalidTransaction", None,
        "Invalid:signature verification failed", blob=bad, note="the TxnSignature's byte 10 XOR 0x01")

    # ---- F. finding 2: a field the engine's codec does not know (IssuerEncryptionKey), which xrpld of AUF applies
    s = tool("sign-as", S["seed"], "secp256k1", json.dumps(base(ad["S"], "MPTokenIssuanceCreate",
                                                                Flags=TF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE)))
    issuance = f"{s['tx_json']['Sequence']:08X}{account_hex(ad['S'])}"
    sub("F0", "finding 2", "MPTokenIssuanceCreate that can hold confidential balances (flag 0x80)", s, "secp256k1",
        ["secp256k1"], "tesSUCCESS", "tesSUCCESS", "Valid")
    M.OUT["notes"]["F0_issuance_id"] = issuance
    s = tool("sign-as", S["seed"], "secp256k1", json.dumps(base(ad["S"], "MPTokenIssuanceSet", MPTokenIssuanceID=issuance,
                                                                IssuerEncryptionKey=S["public_key"])))
    need("7023" in s["tx_blob"], "F1: IssuerEncryptionKey (Blob 35, header 70 23) is in the blob")
    bad = M.flip(s["tx_blob"], s["tx_json"]["TxnSignature"], 10)
    sub("F2", "finding 2", "forgery: F1 (below) with one signature byte flipped", dict(s, hash=M.txid(bad)),
        "secp256k1, forged", ["secp256k1"], "invalidTransaction", None, UNKNOWN_35, blob=bad,
        note="xrpld refuses the signature; the engine refuses the field first, as an xrpld without it would")
    sub("F1", "finding 2", "MPTokenIssuanceSet setting IssuerEncryptionKey (a 33-byte compressed point: S's public key) "
        "on F0's issuance", s, "secp256k1", ["secp256k1"], "tesSUCCESS", "tesSUCCESS", UNKNOWN_35, known="unknown-field",
        note="live (38bb3f31): Invalid, \"signature verification failed\" (the codec skipped the field)")

    # ---- V. finding 3: VaultCreate with rippled 3.5.0's VaultKind, SubscriptionDate, RedemptionDate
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
        "secp256k1, forged", ["secp256k1"], "invalidTransaction", None, UNKNOWN_75, blob=bad,
        note="xrpld refuses the signature; the engine refuses the field first, as an xrpld without it would")
    sub("V1", "finding 3", "VaultCreate (XRP), closed-ended: VaultKind 1, SubscriptionDate in 10 minutes, "
        "RedemptionDate an hour after it", s, "secp256k1", ["secp256k1"], "tesSUCCESS", "tesSUCCESS", UNKNOWN_75,
        known="unknown-field", note="live (38bb3f31): Invalid, \"decode failed\" (the codec stopped at VaultKind)")

    # ---- B. finding 4: a Batch holding a PQKeySet (a UOV key form, its PQKeySignature) and a SetRegularKey, as the
    # five AlphaNet transactions of the soak; the refusals first (none consumes a sequence), then the genuine one.
    seq = M.seq_of(ad["S"])
    floor = base_fee + base_fee + (base_fee + M.UOV_FORM_LEN) + base_fee
    # Each Batch is built when it is sent (the example derives the UOV keys each time): a wider LastLedgerSequence
    # window than the mempool drill's 15 ledgers.
    common = dict(outer_seed=seed16(S["seed"]), uov_seed=seed16(K["seed"]), sequence=seq, network_id=M.NETWORK_ID,
                  last_ledger=M.validated_seq() + 60, regular_key=K["address"])
    algos = ["secp256k1", "UOV"]
    by = "secp256k1; inner PQKeySet: PQKeySignature (UOV)"
    rows = (
        ("B2", dict(fee=floor - 1), f"Batch (PQKeySet + SetRegularKey) at {floor - 1:,} drops, one under 10 + 10 + "
         f"(10 + {M.UOV_FORM_LEN:,}) + 10", "telINSUF_FEE_P", "Held:telINSUF_FEE_P"),
        ("B3", dict(fee=floor, pks_seed="none"), "Batch whose inner PQKeySet carries no PQKeySignature (an inner "
         "transaction has no key of its own to prove it)", "temINVALID_INNER_BATCH", "Invalid:temINVALID_INNER_BATCH"),
        ("B4", dict(fee=floor, pks_seed=seed16(K2["seed"])), "Batch whose inner PQKeySet's PQKeySignature is made by "
         "another UOV key (K2)", "temINVALID_INNER_BATCH", "Invalid:temINVALID_INNER_BATCH"),
        ("B5", dict(fee=floor, forge="inner-pks"), "forgery: the inner PQKeySignature with one byte flipped, the outer "
         "signed over it", "temINVALID_INNER_BATCH", "Invalid:temINVALID_INNER_BATCH"),
        ("B6", dict(fee=floor, forge="short-pks"), "the inner PQKeySignature cut to 134 bytes, the outer signed over it",
         "temINVALID_INNER_BATCH", "Invalid:temINVALID_INNER_BATCH"),
        ("B7", dict(fee=floor, forge="outer"), "forgery: the genuine Batch with one byte of its outer signature flipped",
         "invalidTransaction", "Invalid:signature verification failed"),
    )
    for step, kw, intent, prelim, eng in rows:
        s = batch_tool(**common, **kw)
        need(s["account"] == ad["S"] and s["published_key_account"] == K["address"],
             f"{step}: the example's account and published key are S's and K's")
        sub(step, "finding 4", intent, s, by, algos, prelim, None, eng)
    s = batch_tool(**common, fee=floor)
    need(s["pq_key_signature_len"] == 135 and s["key_form_len"] == M.UOV_FORM_LEN, "B1: a 135-byte PQKeySignature")
    v = tool("uov-verify", s["tx_blob"])
    need(v["reencodes_to_same_blob"] is True and v["hash"].upper() == s["hash"].upper(),
         "B1: the SDK decodes the engine example's Batch and writes back the same bytes, the same ID")
    M.OUT["notes"]["B1_sdk_check"] = {k: v.get(k) for k in ("check", "reencodes_to_same_blob", "hash")}
    r = sub("B1", "finding 4", f"Batch (all or nothing) by S: a PQKeySet publishing UOV key K with its PQKeySignature, "
            f"and a SetRegularKey (S's regular key = K's account); {floor:,} drops, the floor", s, by, algos,
            "tesSUCCESS", "tesSUCCESS", "Valid",
            note="live (38bb3f31): Invalid, \"signature verification failed\" (the codec skipped the inner PQKeySet's "
                 "PQPublicKey and PQKeySignature)")
    inner_rows(r, s, [("S publishes UOV key K (PQKeySet 242, PQKeySignature)", "PQKeySet"),
                      ("S's regular key becomes K's account (SetRegularKey)", "SetRegularKey")])
    s = tool("uov-sign", K["seed"], json.dumps(base(ad["S"], "Payment", Destination=ad["FA"], Amount=str(M.XRP))))
    sub("B8", "finding 4", "Payment (1 XRP) from S signed by K's F1 reference as S's regular key: the key the Batch "
        "published signs", s, "UOV F1 (regular key)", ["UOV"], "tesSUCCESS", "tesSUCCESS", "Valid")


def ledgers(a, date, mode):
    out = []
    for li in sorted({t["ledger_index"] for t in M.TXS if t.get("ledger_index")}):
        r = M.rpc("ledger", ledger_index=li, binary=True, transactions=True, expand=True, api_version=2)
        led = r.get("ledger") or {}
        M.compact_ledger(led)
        out.append({"ledger_index": li, "ledger_hash": r.get("ledger_hash"), "validated": r.get("validated"),
                    "ledger": led})
    json.dump({"what": "the validated ledgers that hold the soak-findings drill's transactions (n1, binary, API v2); a "
                       "blob or metadata over 10 kB is kept once, in the transactions record", "verdicts": {},
               "ledgers_with_transactions": out},
              open(os.path.join(a.out, f"drill-ledgers-{date}-{mode}.json"), "w"), indent=1)


def run(a):
    M.REF[0], BATCH[0] = a.ref, a.batch
    os.makedirs(a.out, exist_ok=True)
    env = dict(os.environ, XRPL_PQ_PROFILE="alphanet")
    for v in ("XRPL_FEATURE_QUANTUM", "XRPL_FEATURE_QUANTUM_UOV", "XRPL_FEATURE_QUANTUM_FALCON",
              "XRPL_FEATURE_ON_CHAIN_MANIFESTS"):
        env.pop(v, None)
    errlog = open(os.path.join(a.out, "engine-checker.stderr.log"), "w")
    M.CHECKER[0] = subprocess.Popen([a.check, "--rpc", M.RPC, "--network-id", str(M.NETWORK_ID), "--profile", "alphanet"],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errlog, text=True, env=env)
    si = M.rpc("server_info")["info"]
    vl = M.rpc("server_state")["state"].get("validated_ledger", {})
    feats = {}
    for name in ("Quantum", "QuantumUOV", "QuantumFalcon", "OnChainManifests", "BatchV1_1", *EXTRA, "WitnessSeparation"):
        r = M.rpc("feature", feature=name)
        feats[name] = bool(next((v.get("enabled") for v in r.values() if isinstance(v, dict) and v.get("name") == name),
                                False))
    date, mode = a.date, a.name
    M.OUT.update(path=os.path.join(a.out, f"drill-transactions-{date}-{mode}.json"), head={
        "what": "the soak-findings drill: the AlphaNet soak's four findings live, each transaction through XRPLF's xrpld "
                "of AlphaNet's code and through our engine's mempool check (pq_mempool_check), verdict by verdict",
        "mode": mode, "network_id": M.NETWORK_ID, "numbering": "AlphaNet",
        "label": "private network, AlphaNet's code, the soak's findings: xrpld vs the engine's mempool",
        "when": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "mapping": [{"xrpld": x, "engine": y} for x, y in (*M.MAPPING, DOCUMENTED_UNKNOWN)],
        "fees": {k: vl.get(k) for k in ("base_fee", "reserve_base", "reserve_inc")},
        "expected_results_written_before_the_run": "every row's expected xrpld result and engine verdict are in "
                                                   "soak_findings_drill.py, whose sha256 is driver_sha256",
        "driver_sha256": sha256_file(os.path.abspath(__file__)),
        "pq_referee_sha256": sha256_file(a.ref), "pq_mempool_check_sha256": sha256_file(a.check),
        "pq_batch_pq_key_set_sha256": sha256_file(a.batch)})
    amendments = M.rpc("ledger_entry", index=M.AMENDMENTS_KEY, ledger_index="validated").get("node", {})
    M.OUT["notes"] = {"server_info_start": {"n1": {"build_version": si.get("build_version"),
                                                   "server_state": si.get("server_state"),
                                                   "validated_ledger": vl.get("seq")}},
                      "features": feats, "amendments_object": amendments.get("Amendments", [])}
    print(f"== soak-findings drill: {si.get('build_version')}, validated {vl.get('seq')}, features {feats}", flush=True)
    M.need(all(feats[n] for n in ("Quantum", "QuantumUOV", "QuantumFalcon", "OnChainManifests", "BatchV1_1", *EXTRA)),
           "the post-quantum amendments, BatchV1_1 and " + ", ".join(EXTRA) + " enabled")
    drill(a)
    M.settle()
    M.CHECKER[0].stdin.close()
    M.CHECKER[0].wait(timeout=30)
    ledgers(a, date, mode)
    M.summary()


def smoke(a):
    """Every SDK command and every form of the engine example the drill uses, offline, on the exact builds."""
    M.REF[0], BATCH[0] = a.ref, a.batch
    tool, need = M.tool, M.need
    s = tool("uov-keygen")["seed"]
    S = dict(tool("keys-as", s, "secp256k1"), seed=s)
    f, d, u, k, k2 = (tool("falcon-keygen"), tool("keygen"), tool("uov-keygen"), tool("uov-keygen"), tool("uov-keygen"))
    tx = lambda ttype, src, **x: dict({"TransactionType": ttype, "Account": src, "Fee": "20", "Sequence": 3, "Flags": 0,
                                       "NetworkID": M.NETWORK_ID, "LastLedgerSequence": 99}, **x)
    for cmd, src, amount in ((("sign-as", S["seed"], "secp256k1"), S["address"], "1000000"),
                             (("sign-as", S["seed"], "secp256k1"), S["address"], "1000000000000000"),
                             (("falcon-sign", f["seed"]), f["address"], "1000000000000000"),
                             (("sign", d["seed"]), d["address"], "1000000"),
                             (("uov-sign", u["seed"]), u["address"], "1234567")):
        r = tool(*cmd, json.dumps(tx("MPTokenIssuanceCreate", src, MaximumAmount=amount)))
        need(f"3018{int(amount):016X}" in r["tx_blob"] and bool(r.get("hash")), f"{cmd[0]}: MaximumAmount {amount}")
    r = tool("sign-as", S["seed"], "secp256k1", json.dumps(tx("MPTokenIssuanceSet", S["address"],
                                                              MPTokenIssuanceID="00000003" + account_hex(S["address"]),
                                                              IssuerEncryptionKey=S["public_key"])))
    need("7023" in r["tx_blob"], "sign-as: IssuerEncryptionKey")
    r = tool("sign-as", S["seed"], "secp256k1", json.dumps(tx("VaultCreate", S["address"], Asset={"currency": "XRP"},
                                                              VaultKind=1, SubscriptionDate=850000000,
                                                              RedemptionDate=850003600)))
    need("204B" in r["tx_blob"] and r["tx_json"].get("VaultKind") == 1, "sign-as: VaultCreate with VaultKind and dates")
    need(tool("uov-pqkeyset-a", u["seed"], json.dumps({"Account": u["address"], "Sequence": 3, "Flags": 0,
                                                       "NetworkID": M.NETWORK_ID, "LastLedgerSequence": 99,
                                                       "Fee": "46603"}))["tx_blob"].startswith("1200F2"),
         "uov-pqkeyset-a")
    common = dict(outer_seed=seed16(S["seed"]), uov_seed=seed16(k["seed"]), sequence=3, network_id=M.NETWORK_ID,
                  last_ledger=99, regular_key=k["address"], fee=46633)
    good = batch_tool(**common)
    need(good["account"] == S["address"] and good["published_key_account"] == k["address"]
         and good["pq_key_signature_len"] == 135, "pq_batch_pq_key_set: S's account, K's key, a 135-byte PQKeySignature")
    v = tool("uov-verify", good["tx_blob"])
    need(v["reencodes_to_same_blob"] is True and v["hash"].upper() == good["hash"].upper() and v["check"] == "Valid",
         f"the SDK decodes the example's Batch, writes back the same bytes and verifies its outer signature ({v['check']})")
    inner_types = [t["TransactionType"] for t in (x["RawTransaction"] for x in v["tx_json"]["RawTransactions"])]
    need(inner_types == ["PQKeySet", "SetRegularKey"], f"the inner transactions as the SDK reads them: {inner_types}")
    for kw, want in ((dict(pks_seed="none"), 0), (dict(pks_seed=seed16(k2["seed"])), 135), (dict(forge="inner-pks"), 135),
                     (dict(forge="short-pks"), 134), (dict(forge="outer"), 135)):
        r = batch_tool(**common, **kw)
        need(r["pq_key_signature_len"] == want and r["tx_blob"] != good["tx_blob"], f"pq_batch_pq_key_set {kw}")
    bad = batch_tool(**common, forge="outer")
    need(tool("uov-verify", bad["tx_blob"])["check"] != "Valid", "the forged outer signature does not verify (SDK)")
    print("smoke: every command and form the drill uses answered as expected", flush=True)


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    sm = sp.add_parser("smoke")
    sm.add_argument("--ref", required=True)
    sm.add_argument("--batch", required=True)
    r = sp.add_parser("run")
    r.add_argument("--ref", required=True)
    r.add_argument("--check", required=True)
    r.add_argument("--batch", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--date", default=time.strftime("%Y-%m-%d"))
    r.add_argument("--name", default="soak-findings")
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
