#!/usr/bin/env python3
"""The mainline codec drill (2026-12-09): our validator engine's main branch, moved from its old forked SDK codec to the
SDK's published core (halcyon-xrpl-core 0.9) with the MPT signature fix, against XRPLF's released xrpld 3.5.0 on a
private network (mainline-codec.sh).

Each transaction is signed by xrpld itself (its `sign` method, admin, on 127.0.0.1), checked by the engine after the
switch and by the engine before it (each tree's examples/mempool_check.rs: the mempool's verdict, what the live feed
shows, and what the engine's RPC `submit` answers), then submitted to xrpld, verdict against verdict. Then:
  - the engine's peer handshake (each tree's examples/handshake_check.rs) against node n1: each side checks the
    other's session signature, so a handshake that completes, and xrpld's messages after it, mean both verified;
  - the engine's whole-ledger replay (each tree's state_replay) of every ledger of the run, from n1's state just before
    the first transaction, against the account hash xrpld gives each ledger: MATCH means the engine computed the whole
    ledger state byte for byte, MPT objects included.

The rows, and every expected result (xrpld's, the engine's after the switch, the engine's before it), are below,
written before the run:
  controls  Payments (fundings, XRP, an IOU), a TrustSet, two OfferCreates: applied; both engines Valid.
  M1-M4     MPTokenIssuanceCreate with a MaximumAmount of 7 digits (1,234,567), 16 (10^15), 19 (2^63 - 1, the largest
            xrpld allows) and 3 (100, the value the old canon turned into 64), signed with secp256k1 and Ed25519:
            applied; after the switch Valid (RPC tesSUCCESS, feed sig=OK); before it Invalid, as the AlphaNet soak saw
            on the same engine code: an odd number of digits does not encode ("encode_for_signing failed: invalid
            hex"), 16 digits encode as another number ("signature verification failed"); RPC temMALFORMED, sig=FAIL.
  Z1-Z2     MPTokenAuthorize (holder opt-in): applied; both Valid.
  P1-P3     MPT Payments: 1,000 of M1; 1,233,567 more, which brings M1's OutstandingAmount to its MaximumAmount exactly;
            M3's whole maximum (2^63 - 1) to one holder: applied; both Valid.
  X1-X3     forged copies: a MaximumAmount byte flipped after signing (secp256k1), a byte of an Ed25519 signature, a
            byte of an MPT Payment's amount: xrpld invalidTransaction (its local check of the signature), never in a
            ledger; after the switch Invalid "signature verification failed" (RPC temMALFORMED, sig=FAIL); before it
            the same.
  U1-U2     a field no rippled defines (Blob 99) put into a signed Payment, at the top level and inside a Memo: xrpld
            invalidTransaction ("Unknown field"), never in a ledger; after the switch Invalid "invalidTransaction:
            Unknown field (type 7, field 99)" (RPC error invalidTransaction, feed "undecoded"); before it Valid: the
            old codec skipped a field it could size, so the signature over the rest still verified.
  D1        MPTokenIssuanceDestroy of M4 (no holders): applied; both Valid.

    python3 -I -u mainline_codec_drill.py run --bin <dir> --out <dir> [--date 2026-12-09] [--name mainline-codec]
        [--peer 127.0.0.1:16311] [--network-id 1000]

Seeds stay in memory (xrpld's wallet_propose; the genesis account's is the public test seed); no record holds one.
"""
import argparse
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.request

RPC = "http://127.0.0.1:16321"
AMENDMENTS_KEY = "7DB0788C020F02780A673DC74757F23823FA3014C1866E72CC4CD8B226CD6EF4"   # keylet::amendments
GENESIS_SEED = "snoPBrXtMeMyMHUVTgbuqAfg1SUTb"      # the public "masterpassphrase" seed of every rippled test network
GENESIS = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
XRP = 1_000_000
MAX_MPT = 2**63 - 1
TF_MPT_CAN_TRANSFER, TF_MPT_CAN_LOCK = 0x20, 0x02
UNKNOWN_99 = "invalidTransaction: Unknown field (type 7, field 99)"
BAD_SIG = "signature verification failed"
OLD_ODD = "encode_for_signing failed: invalid hex"

TXS, ACCOUNTS, OUT = [], {}, {"notes": {}}
CHECK = {}     # "new" / "old": the engines' mempool_check processes


# ---- plumbing -----------------------------------------------------------------------------------------------------
def rpc(method, **params):
    req = urllib.request.Request(RPC, data=json.dumps({"method": method, "params": [params]}).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)["result"]


def need(cond, what):
    print(("  ok    " if cond else "  FAIL  ") + what, flush=True)
    if not cond:
        save()
        raise SystemExit(f"STOP: {what}")


def validated_seq():
    return int((rpc("server_info")["info"].get("validated_ledger") or {}).get("seq", 0))


def seq_of(addr):
    return int(rpc("account_info", account=addr, ledger_index="current")["account_data"]["Sequence"])


def txid(blob_hex):
    """The transaction ID: SHA-512Half of "TXN\\0" and the blob."""
    return hashlib.sha512(b"TXN\x00" + bytes.fromhex(blob_hex)).hexdigest()[:64].upper()


def sha256_file(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest().upper()


def save():
    if not OUT.get("path"):
        return
    rec = dict(OUT["head"], finished=time.strftime("%Y-%m-%dT%H:%M:%S%z"), accounts=ACCOUNTS, transactions=TXS,
               notes=OUT["notes"])
    with open(OUT["path"] + ".tmp", "w") as fh:
        json.dump(rec, fh, indent=1)
    os.replace(OUT["path"] + ".tmp", OUT["path"])


def engine(which, blob):
    p = CHECK[which]
    p.stdin.write(json.dumps({"id": len(TXS), "blob": blob}) + "\n")
    p.stdin.flush()
    line = p.stdout.readline()
    need(bool(line), f"the {which} engine's checker answered")
    return json.loads(line)


def sign(tx, secret, key_type):
    # With key_type, xrpld takes the key as `seed` ("The secret field is not allowed if key_type is used").
    r = rpc("sign", tx_json=tx, seed=secret, key_type=key_type)
    need(r.get("status") == "success" and bool(r.get("tx_blob")), f"xrpld signed {tx['TransactionType']}: "
         f"{r.get('error_message') or r.get('error') or 'ok'}")
    return r["tx_blob"].upper(), r["tx_json"]


def base(acct, ttype, **fields):
    a = ACCOUNTS[acct]
    tx = {"TransactionType": ttype, "Account": a["address"], "Sequence": seq_of(a["address"]), "Fee": "12",
          "Flags": 0, "LastLedgerSequence": validated_seq() + 20}
    tx.update(fields)
    return tx


def flip(blob, at):
    """The blob with one byte (offset `at`, in bytes) XOR 0x01."""
    pos = 2 * at
    return blob[:pos] + f"{int(blob[pos:pos + 2], 16) ^ 1:02X}" + blob[pos + 2:]


def wait_final(h, last_ledger, secs=90):
    t0 = time.time()
    while time.time() - t0 < secs:
        r = rpc("tx", transaction=h, binary=False)
        if r.get("validated"):
            return r
        if last_ledger is not None and validated_seq() > last_ledger:
            r = rpc("tx", transaction=h, binary=False)
            return r if r.get("validated") else None
        time.sleep(1)
    return None


def answer_of(e):
    """The engine's RPC submit answer in one word: its engine_result, or its error."""
    s = e.get("rpc_submit") or {}
    return s.get("engine_result") or s.get("error") or "?"


def judge(rec):
    """xrpld's class against the switched engine's verdict: accepted (applied) ↔ Valid, refused ↔ Invalid."""
    accepted = rec["final"] == "tesSUCCESS" or str(rec["final"]).startswith("tec")
    v = rec["engine_new"]["verdict"]
    if accepted:
        return "agree" if v == "Valid" else "MISMATCH"
    refused = rec["prelim"] == "invalidTransaction" or rec["prelim"].startswith(("tem", "tef"))
    return "agree" if refused and v == "Invalid" else "MISMATCH"


def W(verdict, rpc_answer, feed, reason=""):
    """An expected engine answer: its verdict, the start of its reason, its RPC submit answer, what the feed shows."""
    return {"verdict": verdict, "reason_starts": reason, "rpc_submit": rpc_answer, "feed": feed}


VALID = W("Valid", "tesSUCCESS", "sig=OK")
BAD_SIG_W = W("Invalid", "temMALFORMED", "sig=FAIL", BAD_SIG)
OLD_ODD_W = W("Invalid", "temMALFORMED", "sig=FAIL", OLD_ODD)
UNKNOWN_W = W("Invalid", "invalidTransaction", "undecoded", UNKNOWN_99)


def as_expected(e, want):
    return (e["verdict"] == want["verdict"] and (e.get("reason") or "").startswith(want["reason_starts"])
            and answer_of(e) == want["rpc_submit"] and e.get("feed") == want["feed"])


def show(w):
    return f"{w['verdict']}" + (f" ({w['reason_starts']}…)" if w["reason_starts"] else "") + \
        f", RPC {w['rpc_submit']}, {w['feed']}"


def at(blob, pattern, start=0):
    """The byte offset of `pattern` (hex) in `blob` (hex), searched on byte boundaries only."""
    i = blob.find(pattern, start)
    while i >= 0 and i % 2:
        i = blob.find(pattern, i + 1)
    need(i >= 0, f"{pattern[:24]} is in the blob")
    return i // 2


def submit(step, group, intent, blob, tx_json, signed_by, expect_prelim, expect_final, want_new, want_old, note=""):
    """Both engines first, then xrpld; record all three. `expect_final` None: it must never reach a validated ledger.
    `want_*`: W(verdict, RPC submit answer, feed, reason start)."""
    blob = blob.upper()
    h = txid(blob)
    new, old = engine("new", blob), engine("old", blob)
    need(new["tx_hash"] == h and old["tx_hash"] == h, f"{step}: both engines name the transaction {h[:16]}…")
    r = rpc("submit", tx_blob=blob)
    prelim = r.get("engine_result") or r.get("error") or ""
    detail = r.get("engine_result_message") or r.get("error_exception") or r.get("error_message") or ""
    if r.get("tx_json", {}).get("hash"):
        need(r["tx_json"]["hash"].upper() == h, f"{step}: xrpld's ID of the submitted transaction = the blob's")
    rec = {"id": step, "group": group, "intent": intent, "tx_type": tx_json.get("TransactionType", ""),
           "signed_by": signed_by, "algorithms": [signed_by.split(",")[0]], "hash": h, "blob": blob,
           "prelim": prelim, "prelim_detail": detail,
           "submit_answer": {k: r.get(k) for k in ("engine_result", "engine_result_code", "engine_result_message",
                                                   "error", "error_exception", "error_message", "applied",
                                                   "broadcast", "kept", "queued", "accepted") if k in r},
           "expected_prelim": expect_prelim, "expected_final": expect_final or "not in a validated ledger",
           "expected_engine_new": want_new, "expected_engine_old": want_old, "note": note,
           "submitted_as": "submit (tx_blob)", "signing_tool": "xrpld (its sign method)",
           "engine_new": new, "engine_old": old, "last_ledger_sequence": tx_json.get("LastLedgerSequence")}
    if expect_final is None:
        rec.update(final="not in a validated ledger", validated=False, ledger_index=None)
    else:
        t = wait_final(h, tx_json.get("LastLedgerSequence")) if prelim.startswith(("tes", "tec", "ter")) else None
        if t:
            rec.update(final=t["meta"]["TransactionResult"], validated=True, ledger_index=int(t["ledger_index"]))
            rb = rpc("tx", transaction=h, binary=True)
            rec["meta"] = rb.get("meta")
            rec["ledger_blob_equal"] = str(rb.get("tx") or rb.get("tx_blob") or "").upper() == blob
            rec["mpt_issuance_id"] = (t.get("meta") or {}).get("mpt_issuance_id")
        else:
            rec.update(final="not in a validated ledger", validated=False, ledger_index=None)
    finish(rec)
    TXS.append(rec)
    save()
    return rec


def finish(rec):
    xrpld_ok = rec["prelim"] == rec["expected_prelim"] and rec["final"] == rec["expected_final"] and \
        rec.get("ledger_blob_equal", True)
    new_ok = as_expected(rec["engine_new"], rec["expected_engine_new"])
    old_ok = as_expected(rec["engine_old"], rec["expected_engine_old"])
    cmp_ = judge(rec)
    n, o = rec["engine_new"], rec["engine_old"]
    rec.update(xrpld_as_expected=xrpld_ok, engine_new_as_expected=new_ok, engine_old_as_expected=old_ok,
               comparison=cmp_, match=bool(xrpld_ok and new_ok and cmp_ == "agree"))
    why = lambda e: f" ({e['reason']})" if e.get("reason") else ""
    rec["note"] = "; ".join(x for x in (
        rec.get("note"),
        f"engine after the switch (halcyon-xrpl-core 0.9): {n['verdict']}{why(n)}, RPC submit {answer_of(n)}, "
        f"feed {n.get('feed')}; against xrpld: {cmp_}",
        f"engine before (faffe5e, the old codec): {o['verdict']}{why(o)}, RPC submit {answer_of(o)}, feed "
        f"{o.get('feed')}" + ("" if old_ok else " (not the expected " + show(rec["expected_engine_old"]) + ")")) if x)
    print(f"  {'ok  ' if rec['match'] else 'FAIL'}  {rec['id']:4} xrpld {rec['prelim']:20} → {rec['final']:26} "
          f"new {n['verdict']:7} {answer_of(n):18} old {o['verdict']:7} {answer_of(o):12} [{cmp_}] "
          f"{(n.get('reason') or '')[:50]}", flush=True)


# ---- the drill ----------------------------------------------------------------------------------------------------
def account(label, key_type):
    w = rpc("wallet_propose", key_type=key_type)
    ACCOUNTS[label] = {"address": w["account_id"], "key_type": key_type, "public_key": w["public_key_hex"]}
    return w["master_seed"]


def drill(a):
    secrets = {"G": (GENESIS_SEED, "secp256k1")}
    ACCOUNTS["G"] = {"address": GENESIS, "key_type": "secp256k1", "note": "the genesis account"}
    for label, kt in (("A", "secp256k1"), ("B", "ed25519"), ("C", "secp256k1"), ("D", "ed25519")):
        secrets[label] = (account(label, kt), kt)
    print("accounts:", {k: v["address"] for k, v in ACCOUNTS.items()}, flush=True)
    ad = {k: v["address"] for k, v in ACCOUNTS.items()}

    def signed(label, tx):
        s, kt = secrets[label]
        return sign(tx, s, kt)

    def row(step, group, intent, label, tx, want_new, want_old, prelim="tesSUCCESS", final="tesSUCCESS", note="",
            mutate=None):
        blob, tj = signed(label, tx)
        if mutate:
            blob = mutate(blob)
        kt = secrets[label][1]
        by = f"{kt}, forged" if mutate and group == "forgery" else kt
        return submit(step, group, intent, blob, tj, by, prelim, final, want_new, want_old, note=note)

    # ---- controls: fundings, then the IOU and the offers
    for step, dst in (("F1", "A"), ("F2", "B"), ("F3", "C"), ("F4", "D")):
        row(step, "control", f"Payment: 1,000 XRP from the genesis account to {dst} ({ACCOUNTS[dst]['key_type']})",
            "G", base("G", "Payment", Destination=ad[dst], Amount=str(1000 * XRP)), VALID, VALID)
    usd = lambda v: {"currency": "USD", "issuer": ad["C"], "value": v}
    row("T1", "control", "TrustSet: B trusts C for 1,000 USD", "B", base("B", "TrustSet", LimitAmount=usd("1000")),
        VALID, VALID)
    row("I1", "control", "Payment: 100 USD (an IOU) from its issuer C to B", "C",
        base("C", "Payment", Destination=ad["B"], Amount=usd("100")), VALID, VALID)
    row("O1", "control", "OfferCreate: D offers 10 XRP for 10 USD.C", "D",
        base("D", "OfferCreate", TakerGets=str(10 * XRP), TakerPays=usd("10")), VALID, VALID)
    row("O2", "control", "OfferCreate: C offers 10 USD.C for 20 XRP (no crossing: D pays 1 XRP a USD, C asks 2)", "C",
        base("C", "OfferCreate", TakerGets=usd("10"), TakerPays=str(20 * XRP)), VALID, VALID)
    row("C1", "control", "Payment: 5 XRP from A to D", "A", base("A", "Payment", Destination=ad["D"],
                                                                   Amount=str(5 * XRP)), VALID, VALID)

    # ---- M: MPTokenIssuanceCreate with a MaximumAmount
    ids = {}
    for step, label, amount, old in (("M1", "A", 1_234_567, OLD_ODD_W), ("M2", "A", 10**15, BAD_SIG_W),
                                     ("M3", "B", MAX_MPT, OLD_ODD_W), ("M4", "C", 100, OLD_ODD_W)):
        tx = base(label, "MPTokenIssuanceCreate", MaximumAmount=str(amount), AssetScale=2,
                  Flags=TF_MPT_CAN_TRANSFER | TF_MPT_CAN_LOCK)
        r = row(step, "MaximumAmount", f"MPTokenIssuanceCreate by {label} ({secrets[label][1]}), MaximumAmount "
                f"{amount:,} ({len(str(amount))} digits)", label, tx, VALID, old)
        at(r["blob"], f"3018{amount:016X}")
        print(f"  ok    {step}: MaximumAmount {amount} on the wire as its 8 bytes", flush=True)
        want_id = f"{tx['Sequence']:08X}" + addr_hex(ad[label])
        got = (r.get("mpt_issuance_id") or "").upper()
        if not got and rpc("ledger_entry", mpt_issuance=want_id, ledger_index="validated").get("node"):
            got = want_id      # xrpld's tx answer named none; the issuance is at Sequence ‖ issuer
        need(got == want_id, f"{step}: the issuance ID is Sequence ‖ issuer ({want_id[:16]}…)")
        ids[step] = want_id
    OUT["notes"]["mpt_issuance_ids"] = ids

    # ---- Z: holders opt in
    row("Z1", "MPT", "MPTokenAuthorize: B holds M1 (A's issuance)", "B",
        base("B", "MPTokenAuthorize", MPTokenIssuanceID=ids["M1"]), VALID, VALID)
    row("Z2", "MPT", "MPTokenAuthorize: D holds M3 (B's issuance)", "D",
        base("D", "MPTokenAuthorize", MPTokenIssuanceID=ids["M3"]), VALID, VALID)

    # ---- P: MPT Payments
    mpt = lambda i, v: {"mpt_issuance_id": ids[i], "value": str(v)}
    row("P1", "MPT", "Payment: 1,000 of M1 from its issuer A to B", "A",
        base("A", "Payment", Destination=ad["B"], Amount=mpt("M1", 1000)), VALID, VALID)
    row("P2", "MPT", "Payment: 1,233,567 more of M1 from A to B: M1's OutstandingAmount reaches its MaximumAmount "
        "(1,234,567) exactly", "A", base("A", "Payment", Destination=ad["B"], Amount=mpt("M1", 1_233_567)), VALID,
        VALID)
    row("P3", "MPT", "Payment: 9,223,372,036,854,775,807 of M3 (its whole maximum, 19 digits) from its issuer B "
        "(ed25519) to D", "B", base("B", "Payment", Destination=ad["D"], Amount=mpt("M3", MAX_MPT)), VALID, VALID)
    out = rpc("ledger_entry", mpt_issuance=ids["M1"], ledger_index="validated").get("node", {})
    OUT["notes"]["M1_after_P2"] = {k: out.get(k) for k in ("MaximumAmount", "OutstandingAmount")}
    need(out.get("OutstandingAmount") == "1234567" == out.get("MaximumAmount"),
         "M1: xrpld's OutstandingAmount = MaximumAmount = 1234567")

    # ---- X: forgeries (each a fresh transaction, never applied; the next real one reuses its sequence)
    def last_byte_of(field_hex):
        return lambda blob: flip(blob, at(blob, field_hex) + len(field_hex) // 2 - 1)

    row("X1", "forgery", "MPTokenIssuanceCreate by A, MaximumAmount 10^15, the amount's last byte flipped after "
        "signing", "A", base("A", "MPTokenIssuanceCreate", MaximumAmount=str(10**15)),
        BAD_SIG_W, BAD_SIG_W, prelim="invalidTransaction", final=None, mutate=last_byte_of(f"3018{10**15:016X}"))
    row("X2", "forgery", "MPTokenIssuanceCreate by B (ed25519), MaximumAmount 2^63 - 1, a byte of the signature "
        "flipped", "B", base("B", "MPTokenIssuanceCreate", MaximumAmount=str(MAX_MPT)),
        BAD_SIG_W, OLD_ODD_W, prelim="invalidTransaction", final=None, mutate=lambda b: flip(b, at(b, "7440", 2 * (at(b, "7321ED") + 35)) + 12))
    row("X3", "forgery", "Payment: 1,000 of M1 from A to B, the MPT amount's last value byte flipped after signing",
        "A", base("A", "Payment", Destination=ad["B"], Amount=mpt("M1", 1000)),
        BAD_SIG_W, BAD_SIG_W, prelim="invalidTransaction", final=None, mutate=last_byte_of(f"6160{1000:016X}"))

    # ---- U: a field no rippled defines, put into a signed Payment
    def insert(pattern, new):
        return lambda blob: blob[:2 * at(blob, pattern)] + new + blob[2 * at(blob, pattern):]

    row("U1", "unknown field", "Payment: 1 XRP from A to D, with a Blob 99 (7063 02 ABCD) put in at the top level "
        "after signing", "A", base("A", "Payment", Destination=ad["D"], Amount=str(XRP)), UNKNOWN_W, VALID,
        prelim="invalidTransaction", final=None, mutate=insert("8114" + addr_hex(ad["A"]), "706302ABCD"))
    memo = {"Memo": {"MemoData": "ABCD"}}

    def in_last_memo(blob):
        # Memos (STArray 9) is the Payment's last field: its Memo's end (E1) and the array's end (F1) close the blob.
        need(blob.endswith("7D02ABCDE1F1"), "U2: the blob ends with the Memo's MemoData, E1, F1")
        return blob[:-4] + "706301CD" + blob[-4:]
    row("U2", "unknown field", "Payment: 1 XRP from A to D with a Memo, a Blob 99 (7063 01 CD) put inside the Memo "
        "after signing", "A", base("A", "Payment", Destination=ad["D"], Amount=str(XRP), Memos=[memo]), UNKNOWN_W,
        VALID, prelim="invalidTransaction", final=None, mutate=in_last_memo)

    # ---- D: the 100 issuance destroyed (no holders)
    row("D1", "MPT", "MPTokenIssuanceDestroy: C destroys M4 (MaximumAmount 100, no holders)", "C",
        base("C", "MPTokenIssuanceDestroy", MPTokenIssuanceID=ids["M4"]), VALID, VALID)


def addr_hex(address):
    B58 = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
    n = 0
    for c in address:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes(25, "big")
    return raw[1:21].hex().upper()


def settle():
    """Every refused row: after its LastLedgerSequence has passed, confirm it never reached a ledger."""
    lls = [t.get("last_ledger_sequence") or 0 for t in TXS if not t.get("validated")]
    if not lls:
        return
    target = max(lls) + 2
    print(f"  waiting for ledger {target} (every refused row's LastLedgerSequence passed)", flush=True)
    while validated_seq() <= target:
        time.sleep(2)
    for t in TXS:
        if t.get("validated"):
            continue
        r = rpc("tx", transaction=t["hash"], binary=False)
        t["tx_status"] = r.get("error") or ("validated" if r.get("validated") else "not validated")
        if r.get("validated"):
            t.update(final=r["meta"]["TransactionResult"], validated=True, ledger_index=int(r["ledger_index"]))
            finish(t)
    save()


def snapshot(seq, d):
    """n1's whole state at ledger `seq`, binary, as state_replay reads a snapshot: JSON pages of {index, data}."""
    os.makedirs(d, exist_ok=True)
    marker, n, page = None, 0, 0
    while True:
        p = {"ledger_index": seq, "binary": True, "limit": 2048}
        if marker:
            p["marker"] = marker
        r = rpc("ledger_data", **p)
        state = r.get("state") or []
        json.dump([{"index": o["index"], "data": o["data"]} for o in state],
                  open(os.path.join(d, f"page-{page:04d}.json"), "w"))
        n, page = n + len(state), page + 1
        marker = r.get("marker")
        if not marker:
            return n


def replay(a, which, snap, base_seq, count):
    log = os.path.join(a.out, f"state-replay-{which}.log")
    env = dict(os.environ, XRPL_FLOW_ENGINE="port")    # the flow engine the live validator runs
    with open(log, "w") as fh:
        p = subprocess.run([os.path.join(a.bin, f"state_replay_{which}"), snap, str(base_seq), "--count", str(count),
                            "--rpc", RPC, "--keep-going"], stdout=fh, stderr=subprocess.STDOUT, env=env, timeout=1800)
    text = open(log).read()
    rep = re.findall(r"^REPLAY #(\d+) (MATCH|MISMATCH) \((\d+) txs", text, re.M)
    loaded = re.search(r"Loaded (\d+) objects.*?decode-errors (\d+), census-mismatches (\d+)", text)
    res = {"exit": p.returncode, "replayed": len(rep), "match": sum(1 for r in rep if r[1] == "MATCH"),
           "mismatch": sum(1 for r in rep if r[1] == "MISMATCH"), "transactions": sum(int(r[2]) for r in rep),
           "base_root": "MATCH" if "BASE ROOT MATCH" in text else "MISMATCH",
           "loaded_objects": int(loaded.group(1)) if loaded else None,
           "decode_errors": int(loaded.group(2)) if loaded else None,
           "census_mismatches": int(loaded.group(3)) if loaded else None,
           "lazy_decode_fail": text.count("LAZY DECODE FAIL"), "log": os.path.basename(log)}
    print(f"  state_replay {which}: base root {res['base_root']}, {res['replayed']} ledgers replayed, {res['match']} "
          f"MATCH, {res['mismatch']} MISMATCH ({res['transactions']} transactions); census {res['loaded_objects']} "
          f"objects, {res['census_mismatches']} mismatches; exit {res['exit']}", flush=True)
    return res


def handshake(a, which):
    p = subprocess.run([os.path.join(a.bin, f"handshake_check_{which}"), a.peer, str(a.network_id), "8"],
                       capture_output=True, text=True, timeout=120)
    try:
        r = json.loads(p.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        r = {"handshake": f"no answer (exit {p.returncode}): {p.stderr[-300:]}"}
    r["exit"] = p.returncode
    print(f"  handshake {which}: {r.get('handshake')}, {r.get('messages')} messages {r.get('kinds')}", flush=True)
    return r


def ledgers(a, date, mode):
    out = []
    for li in sorted({t["ledger_index"] for t in TXS if t.get("ledger_index")}):
        r = rpc("ledger", ledger_index=li, binary=True, transactions=True, expand=True, api_version=2)
        out.append({"ledger_index": li, "ledger_hash": r.get("ledger_hash"), "validated": r.get("validated"),
                    "ledger": r.get("ledger") or {}})
    json.dump({"what": "the validated ledgers that hold the mainline codec drill's transactions (n1, binary, API v2)",
               "verdicts": {}, "ledgers_with_transactions": out},
              open(os.path.join(a.out, f"drill-ledgers-{date}-{mode}.json"), "w"), indent=1)


def run(a):
    global RPC
    os.makedirs(a.out, exist_ok=True)
    for which in ("new", "old"):
        CHECK[which] = subprocess.Popen([os.path.join(a.bin, f"mempool_check_{which}")], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=open(os.path.join(
                                            a.out, f"mempool-check-{which}.stderr.log"), "w"), text=True)
    si = rpc("server_info")["info"]
    vl = rpc("server_state")["state"].get("validated_ledger", {})
    feats = {}
    for name in ("MPTokensV1", "TokenEscrow", "fixMPTDeliveredAmount", "fixCleanup3_5_0"):
        r = rpc("feature", feature=name)
        feats[name] = bool(next((v.get("enabled") for v in r.values() if isinstance(v, dict) and v.get("name") == name),
                                False))
    amendments = rpc("ledger_entry", index=AMENDMENTS_KEY, ledger_index="validated").get("node", {})
    date, mode = a.date, a.name
    bins = {f"{b}_{w}": sha256_file(os.path.join(a.bin, f"{b}_{w}")) for b in ("mempool_check", "handshake_check",
                                                                              "state_replay") for w in ("new", "old")}
    OUT.update(path=os.path.join(a.out, f"drill-transactions-{date}-{mode}.json"), head={
        "what": "the mainline codec drill: our engine's main branch after its move to the SDK's published core "
                "(halcyon-xrpl-core 0.9), and before it, against XRPLF's released xrpld 3.5.0, transaction by "
                "transaction; then the engine's peer handshake and its whole-ledger replay of the run",
        "mode": mode, "network_id": a.network_id, "numbering": None,
        "label": "private network, xrpld 3.5.0 (release), our engine's codec switch: xrpld vs the engine after and "
                 "before",
        "when": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "expected_results_written_before_the_run": "every row's expected xrpld result and both engines' verdicts are "
                                                   "in mainline_codec_drill.py, whose sha256 is driver_sha256",
        "driver_sha256": sha256_file(os.path.abspath(__file__)), "binaries_sha256": bins,
        "fees": {k: vl.get(k) for k in ("base_fee", "reserve_base", "reserve_inc")}})
    OUT["notes"] = {"server_info_start": {"n1": {"build_version": si.get("build_version"),
                                                 "server_state": si.get("server_state"),
                                                 "validated_ledger": vl.get("seq")}},
                    "features": feats, "amendments_object": amendments.get("Amendments", [])}
    print(f"== mainline codec drill: xrpld {si.get('build_version')}, validated {vl.get('seq')}, {feats}, "
          f"{len(amendments.get('Amendments', []))} amendments in the ledger", flush=True)
    need(si.get("build_version") == "3.5.0", "xrpld 3.5.0")
    need(feats["MPTokensV1"], "MPTokensV1 enabled")
    base_seq = validated_seq()
    snap = os.path.join(a.out, f"snapshot-{base_seq}")
    n = snapshot(base_seq, snap)
    OUT["notes"]["replay_base"] = {"ledger": base_seq, "objects": n}
    print(f"  snapshot of n1's state at ledger {base_seq}: {n} objects", flush=True)
    drill(a)
    settle()
    for w in ("new", "old"):
        CHECK[w].stdin.close()
        CHECK[w].wait(timeout=30)
    OUT["notes"]["handshake"] = {w: handshake(a, w) for w in ("new", "old")}
    end = validated_seq()
    OUT["notes"]["state_replay"] = {w: replay(a, w, snap, base_seq, end - base_seq) for w in ("new", "old")}
    ledgers(a, date, mode)
    from collections import Counter
    c = Counter(t["comparison"] for t in TXS)
    OUT["notes"]["comparison_counts"] = dict(c)
    OUT["notes"]["as_expected"] = {"rows": sum(1 for t in TXS if t["match"]), "of": len(TXS),
                                   "engine_old_as_expected": sum(1 for t in TXS if t["engine_old_as_expected"])}
    save()
    print(f"\n{len(TXS)} rows, xrpld vs the engine after the switch: {dict(c)}; as expected "
          f"{OUT['notes']['as_expected']['rows']}/{len(TXS)}; the engine before the switch as expected "
          f"{OUT['notes']['as_expected']['engine_old_as_expected']}/{len(TXS)}", flush=True)
    for t in TXS:
        print(f"  {t['id']:4} {t['prelim']:20} {t['final']:26} new {t['engine_new']['verdict']:7} old "
              f"{t['engine_old']['verdict']:7} {t['comparison']:9} {t['hash'][:16]}", flush=True)


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    r = sp.add_parser("run")
    r.add_argument("--bin", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--date", default=time.strftime("%Y-%m-%d"))
    r.add_argument("--name", default="mainline-codec")
    r.add_argument("--peer", default="127.0.0.1:16311")
    r.add_argument("--network-id", type=int, default=1000)
    a = ap.parse_args()
    try:
        run(a)
    finally:
        for p in CHECK.values():
            if p.poll() is None:
                p.kill()
        save()


if __name__ == "__main__":
    main()
