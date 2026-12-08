#!/usr/bin/env python3
"""Proof P4, the referee: a standalone xrpld of XRPLF `xrplf/quantum` judges the SDK, and the SDK judges xrpld.

Runs on the build machine against an xrpld already started standalone and offline (see run.sh), at 127.0.0.1 only.
The SDK side is the `pq_referee` example (crates/xrpl-core/examples/pq_referee.rs, feature `pq`).

  python3 -I referee.py --rpc http://127.0.0.1:15905 --tool <pq_referee> --out <transcript.json>

Checks
  0  Quantum is enabled in the referee's ledger (`feature`).
  a  The genesis account funds a dilithium account the SDK made from a random seed.
  b  The SDK signs a Payment from it (hedged ML-DSA-44); xrpld: tesSUCCESS, validated, right balances.
  c  A second SDK payment: a copy with one signature byte flipped is submitted first and must be refused,
     then the genuine one must succeed.
  d  xrpld signs (`sign`, key_type dilithium, a seed from `wallet_propose`): the SDK derives the same account
     and key from that seed, decodes the blob and verifies the signature; the blob is then applied too.
  e  Multisign: a SignerList with one dilithium signer (the SDK's account); the SDK signs as that signer;
     xrpld's `submit_multisigned` must accept it.

With --new (the SDK only; xrplf/quantum @683bd971f0, best with xrpld-features.cfg):
  f  PQKeySet: proof (a), the key signs its own PQKeySet by reference, one drop under the fee first (refused);
     proof (b), a secp256k1 account publishes a key with its PQKeySignature. The PQPublicKey entries.
  g  A Payment signed by account reference (F1 + key id): as master key, as regular key, as a multi-signer.
  h  A reference signature with one byte flipped, and a PQKeySignature with one byte flipped, are refused and
     change nothing; a reference to a key no entry holds is not applied (terNO_PQ_KEY).
  i  PQKeySet by PQKeyID: another account may not delete the entry (tecNO_PERMISSION); its owner deletes it;
     then a payment signed by that reference is not applied.
  k  OnChainManifests: `submit {"manifest": hex}` of an SDK-made ML-DSA-44 manifest writes both Manifest copies
     (refused with notEnabled when the amendment is off).
  j  WitnessSeparation: every ledger of the run, as `ledger` binary, rebuilds its transaction_hash in the SDK
     (verify_ledger_response); with the amendment, the stored blobs lack their signatures and are keyed by
     the `hash` beside them (without it, they are the full blobs).
Under WitnessSeparation (detected in check 0), a transaction read back with `tx` binary is compared by its
hash, and its blob is accepted as the submitted blob or as that blob without its signatures (item 4).

It stops at the first failed expectation and writes the transcript up to that point. Expected results are fixed
here, before the run. The keys are throwaway test keys on a throwaway standalone ledger.
"""
import argparse, json, os, shlex, subprocess, sys, tempfile, time, urllib.request

GENESIS = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
GENESIS_SECRET = "snoPBrXtMeMyMHUVTgbuqAfg1SUTb"  # push-guard: allow (public test vector) the well-known standalone genesis seed ("masterpassphrase")
QUANTUM_ID = "8BDE7A46A94C208C968B694659D99F89D5552A1F89F1879B7315AF2ADB3F390B"
XRP = 1_000_000

log = []          # every request/response, in order
checks = []       # (id, description, verdict, detail)


class Fail(Exception):
    pass


def rpc(step, method, params, rpc_url):
    body = json.dumps({"method": method, "params": [params]}).encode()
    req = urllib.request.Request(rpc_url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        resp = json.load(r)
    log.append({"step": step, "kind": "xrpld", "method": method, "request": params, "response": resp.get("result", resp)})
    return resp.get("result", resp)


def sdk(step, tool, *args, label=None):
    """Runs a signing tool (the SDK's pq_referee, or xrpljs_tool.cjs; `tool` may be "node /path/x.cjs")."""
    label = label or LABELS[0]
    p = subprocess.run([*shlex.split(tool), *args], capture_output=True, text=True, timeout=120)
    out = json.loads(p.stdout) if p.stdout.strip() else {"error": p.stderr}
    log.append({"step": step, "kind": label, "command": [label, *args], "exit": p.returncode, "output": out})
    if p.returncode != 0:
        raise Fail(f"{step}: {label} tool failed: {out}")
    return out


LABELS = ["SDK", None]   # the tool under test, and the cross-check tool (set from --label/--label2)
TOOL = [None]            # the tool under test (for the WitnessSeparation comparison in tx_validated)
WS = {"on": False, "ocm": False}   # WitnessSeparation / OnChainManifests enabled on the referee
FORMS = []               # under WitnessSeparation: how `tx` binary answered for each transaction compared


def expect(step, cond, what):
    log.append({"step": step, "kind": "expect", "what": what, "ok": bool(cond)})
    if not cond:
        raise Fail(f"{step}: expected {what}")


def check(cid, desc, detail):
    checks.append({"id": cid, "check": desc, "verdict": "PASS", "detail": detail})


def balance(step, rpc_url, account):
    r = rpc(step, "account_info", {"account": account, "ledger_index": "validated"}, rpc_url)
    d = r["account_data"]
    return int(d["Balance"]), d["Sequence"]


def accept(step, rpc_url):
    r = rpc(step, "ledger_accept", {}, rpc_url)
    expect(step, r.get("status") == "success", "ledger_accept success")
    return r["ledger_current_index"]


def tx_validated(step, rpc_url, h, full=None, result="tesSUCCESS"):
    """The validated transaction `h` and its blob. With `full` (the blob that was submitted), the ledger's copy
    must be that blob or, under WitnessSeparation, that blob without its signatures (compared by the hash, and
    by the SDK's own stripping); `full` is then returned, so later checks verify the signed transaction."""
    r = rpc(step, "tx", {"transaction": h, "binary": False}, rpc_url)
    expect(step, r.get("validated") is True, f"tx {h} validated")
    res = r["meta"]["TransactionResult"]
    expect(step, res == result, f"tx {h} meta TransactionResult {result} (got {res})")
    rb = rpc(step, "tx", {"transaction": h, "binary": True}, rpc_url)
    blob = rb["tx_blob"] if "tx_blob" in rb else rb.get("tx")
    if full is None:
        return r, blob
    expect(step, str(rb.get("hash", h)).upper() == h.upper(), f"tx binary names the hash {h}")
    if blob.upper() == full.upper():
        form = "the submitted blob"
    else:
        expect(step, WS["on"], "the ledger's copy differs from the submitted blob while WitnessSeparation is off")
        st = sdk(step, TOOL[0], "strip", full)
        expect(step, st["hash"] == h.upper(), "the submitted blob hashes to the transaction's ID")
        expect(step, blob.upper() == st["stored_blob"],
               "the ledger's copy is the submitted blob without its signatures (SDK witness_separated_blob)")
        form = "without its signatures"
    FORMS.append({"step": step, "hash": h, "tx_binary": form,
                  "signatures_omitted": r.get("signatures_omitted"), "rb_signatures_omitted": rb.get("signatures_omitted")})
    return r, full


def submit_ok(step, rpc_url, blob, what):
    r = rpc(step, "submit", {"tx_blob": blob}, rpc_url)
    expect(step, r.get("engine_result") == "tesSUCCESS",
           f"{what}: tesSUCCESS (got {r.get('engine_result')}: {r.get('engine_result_message') or r.get('error_exception') or r.get('error_message') or r.get('error')})")
    accept(step, rpc_url)
    return r


def refused(step, rpc_url, blob, what, account, expect_result=None):
    """`blob` is not applied and changes nothing for `account` (Sequence, balance) once a ledger closes."""
    bal0, seq0 = balance(step, rpc_url, account)
    r = rpc(step, "submit", {"tx_blob": blob}, rpc_url)
    got = r.get("engine_result") or r.get("error")
    expect(step, r.get("engine_result") != "tesSUCCESS" and r.get("applied") is not True,
           f"{what}: refused (got {json.dumps(r)[:400]})")
    if expect_result:
        expect(step, got == expect_result, f"{what}: {expect_result} (got {got})")
    accept(step, rpc_url)
    bal1, seq1 = balance(step, rpc_url, account)
    expect(step, (bal1, seq1) == (bal0, seq0), f"{what}: changed nothing (Sequence, balance)")
    return r, got, r.get("error_exception") or r.get("engine_result_message") or r.get("error_message")


def feature_enabled(step, rpc_url, name):
    f = rpc(step, "feature", {"feature": name}, rpc_url)
    v = next(iter(v for k, v in f.items() if isinstance(v, dict) and v.get("name") == name), {})
    return v.get("enabled") is True, next(iter(k for k, v in f.items() if isinstance(v, dict)), None)


def entry(step, rpc_url, params):
    """`ledger_entry` (validated ledger): the node, or None for entryNotFound."""
    r = rpc(step, "ledger_entry", dict(params, ledger_index="validated"), rpc_url)
    if r.get("error") == "entryNotFound":
        return None
    expect(step, "node" in r, f"ledger_entry answers a node or entryNotFound (got {json.dumps(r)[:300]})")
    return r["node"]


def flip_hex_field(blob_hex, field_hex, at):
    """`blob_hex` with one byte of `field_hex` (found in it) XOR 0x01."""
    i = blob_hex.find(field_hex)
    if i < 0:
        raise Fail("field not found in blob")
    pos = i + 2 * at
    b = int(blob_hex[pos:pos + 2], 16) ^ 0x01
    return blob_hex[:pos] + f"{b:02X}" + blob_hex[pos + 2:]


def fund(step, rpc_url, dest, drops):
    r = rpc(step, "submit", {"secret": GENESIS_SECRET, "tx_json": {
        "TransactionType": "Payment", "Account": GENESIS, "Destination": dest, "Amount": str(drops)}}, rpc_url)
    expect(step, r.get("engine_result") == "tesSUCCESS", f"funding {dest}: tesSUCCESS (got {r.get('engine_result')})")
    accept(step, rpc_url)
    tx_validated(step, rpc_url, r["tx_json"]["hash"])
    return r


def flip_signature_byte(blob_hex, sig_hex, at=1000):
    i = blob_hex.find(sig_hex)
    if i < 0:
        raise Fail("signature not found in blob")
    pos = i + 2 * at
    b = int(blob_hex[pos:pos + 2], 16) ^ 0x01
    return blob_hex[:pos] + f"{b:02X}" + blob_hex[pos + 2:], at


def owner_count(step, rpc_url, account):
    r = rpc(step, "account_info", {"account": account, "ledger_index": "validated"}, rpc_url)
    return int(r["account_data"].get("OwnerCount", 0)), r["account_data"]


def new_checks(U, T, A, D, M, base_fee, reserve, ledgers_out):
    """Checks f-k: xrplf/quantum @683bd971f0's PQKeySet, account references, WitnessSeparation, OnChainManifests."""
    pay_fee = str(base_fee + 2)

    # ---- f. PQKeySet: both proofs, the fee, the entry
    probe = {"TransactionType": "PQKeySet", "PQPublicKey": "F002" + A["public_key"]}
    fee = sdk("f", T, "fee", str(base_fee), json.dumps(probe))["fee_drops"]
    expect("f", fee == base_fee + base_fee * 1314 // 10, f"SDK fee of a publishing PQKeySet = base + floor(base x 1314 / 10) (got {fee})")
    _, seq_a = balance("f", U, A["address"])
    short = sdk("f", T, "pqkeyset-a", A["seed"], json.dumps(
        {"Account": A["address"], "Sequence": seq_a, "Fee": str(fee - 1), "Flags": 0}))
    expect("f", short["check_without_keys"] == "Valid", "SDK: proof (a) verifies with the key the PQKeySet carries, no lookup")
    expect("f", short["signing_pub_key"] == short["reference"] and len(short["reference"]) == 42 and short["reference"].startswith("F1"),
           "SDK: proof (a) is signed by the 21-byte reference F1 + key id")
    _, got_short, _ = refused("f", U, short["tx_blob"], "PQKeySet one drop under the fee", A["address"])
    expect("f", entry("f", U, {"pq_public_key": short["pq_entry_index"]}) is None, "no PQPublicKey entry after the refused one")
    pa = sdk("f", T, "pqkeyset-a", A["seed"], json.dumps(
        {"Account": A["address"], "Sequence": seq_a, "Fee": str(fee), "Flags": 0}))
    bal0, _ = balance("f", U, A["address"])
    own0, _ = owner_count("f", U, A["address"])
    ra = submit_ok("f", U, pa["tx_blob"], "PQKeySet proof (a)")
    expect("f", ra["tx_json"]["hash"] == pa["hash"], "xrpld's hash of the PQKeySet = the SDK's")
    r, _ = tx_validated("f", U, pa["hash"], full=pa["tx_blob"])
    created = [n["CreatedNode"] for n in r["meta"]["AffectedNodes"]
               if n.get("CreatedNode", {}).get("LedgerEntryType") == "PQPublicKey"]
    expect("f", len(created) == 1 and "PQPublicKeyData" not in created[0].get("NewFields", {}),
           "metadata creates one PQPublicKey entry and never copies PQPublicKeyData (sfields.macro:340)")
    node_a = entry("f", U, {"pq_public_key": pa["pq_entry_index"]})
    expect("f", node_a is not None and node_a.get("index", "").upper() == pa["pq_entry_index"], "the entry sits at the SDK's keylet::pq_public_key(key id)")
    expect("f", node_a.get("PQPublicKeyType") == 2 and node_a.get("PQPublicKeyData", "").upper() == A["public_key"]
           and node_a.get("Owner") == A["address"], "the entry holds type 2, the 1312-byte key, Owner = the account")
    bal1, _ = balance("f", U, A["address"])
    own1, _ = owner_count("f", U, A["address"])
    expect("f", bal0 - bal1 == fee and own1 == own0 + 1, f"charged exactly {fee} drops, OwnerCount +1 (got {bal0 - bal1}, {own0}->{own1})")
    wpr = rpc("f", "wallet_propose", {"key_type": "secp256k1"}, U)
    R = wpr["account_id"]
    fund("f", U, R, 1000 * XRP)
    K2 = sdk("f", T, "keygen")
    _, seq_r = balance("f", U, R)
    pb = sdk("f", T, "pqkeyset-b", K2["seed"], wpr["master_seed"], "secp256k1", json.dumps(
        {"Account": R, "Sequence": seq_r, "Fee": str(fee), "Flags": 0}))
    expect("f", pb["verify"] and pb["pq_key_signature_verifies"], "SDK: the sender's signature and the PQKeySignature verify")
    rb_ = submit_ok("f", U, pb["tx_blob"], "PQKeySet proof (b)")
    tx_validated("f", U, pb["hash"], full=pb["tx_blob"])
    node_b = entry("f", U, {"pq_public_key": pb["pq_entry_index"]})
    expect("f", node_b is not None and node_b.get("Owner") == R and node_b.get("PQPublicKeyData", "").upper() == K2["public_key"],
           "proof (b): the entry holds K2's key, Owner = the secp256k1 sender")
    check("f", "PQKeySet: proof (a) by reference and proof (b) by PQKeySignature; fee base + floor(base x 1314 / 10)",
          f"fee {fee} drops at base {base_fee}; {fee - 1} drops refused ({got_short}), nothing changed; proof (a) "
          f"{pa['hash']} tesSUCCESS, charged {bal0 - bal1}, OwnerCount {own0}->{own1}, entry {pa['pq_entry_index']} "
          f"type 2 / 1312 bytes / Owner {A['address']}, no PQPublicKeyData in metadata; proof (b) {pb['hash']} by "
          f"secp256k1 {R}: {rb_['engine_result']}, entry Owner {R}")

    # ---- g. Payments signed by account reference
    _, seq_a = balance("g", U, A["address"])
    bal_d0, _ = balance("g", U, D["address"])
    txg = {"TransactionType": "Payment", "Account": A["address"], "Destination": D["address"],
           "Amount": str(1 * XRP), "Fee": pay_fee, "Sequence": seq_a, "Flags": 0}
    g1 = sdk("g", T, "sign-ref", A["seed"], json.dumps(txg))
    expect("g", g1["signing_pub_key"] == g1["reference"], "SDK: SigningPubKey = the 21-byte reference")
    expect("g", g1["check_with_own_key"] == "Valid" and g1["check_without_keys"].startswith("Unresolved"),
           "SDK: valid with the key, unresolved without it")
    ve = sdk("g", T, "verify-entry", g1["tx_blob"], json.dumps(node_a))
    expect("g", ve["check"] == "Valid", "SDK verifies the reference with xrpld's own PQPublicKey entry")
    submit_ok("g", U, g1["tx_blob"], "Payment by reference, master key")
    tx_validated("g", U, g1["hash"], full=g1["tx_blob"])
    bal_d1, _ = balance("g", U, D["address"])
    expect("g", bal_d1 == bal_d0 + XRP, "destination +1 XRP")
    rs = rpc("g", "submit", {"secret": wpr["master_seed"], "tx_json": {
        "TransactionType": "SetRegularKey", "Account": R, "RegularKey": K2["address"]}}, U)
    expect("g", rs.get("engine_result") == "tesSUCCESS", f"SetRegularKey to K2's address (its key id) (got {rs.get('engine_result')})")
    accept("g", U)
    tx_validated("g", U, rs["tx_json"]["hash"])
    _, seq_r = balance("g", U, R)
    txr = {"TransactionType": "Payment", "Account": R, "Destination": D["address"], "Amount": str(2 * XRP),
           "Fee": pay_fee, "Sequence": seq_r, "Flags": 0}
    g2 = sdk("g", T, "sign-ref", K2["seed"], json.dumps(txr))
    submit_ok("g", U, g2["tx_blob"], "Payment by reference, regular key")
    tx_validated("g", U, g2["hash"], full=g2["tx_blob"])
    _, seq_m = balance("g", U, M)
    fee_ms = base_fee * 2 + 4
    tx4 = {"TransactionType": "Payment", "Account": M, "Destination": D["address"], "Amount": str(3 * XRP),
           "Fee": str(fee_ms), "Sequence": seq_m, "Flags": 0, "SigningPubKey": ""}
    sg = sdk("g", T, "msign-ref", A["seed"], json.dumps(tx4))
    expect("g", len(sg["Signer"]["SigningPubKey"]) == 42, "SDK: the Signers entry's SigningPubKey is the reference")
    r4 = rpc("g", "submit_multisigned", {"tx_json": dict(tx4, Signers=[sg])}, U)
    expect("g", r4.get("engine_result") == "tesSUCCESS", f"submit_multisigned with a reference signer (got {json.dumps(r4)[:300]})")
    accept("g", U)
    tx_validated("g", U, r4["tx_json"]["hash"], full=r4.get("tx_blob"))
    check("g", "Payments signed by account reference (F1 + key id): master key, regular key, multi-signer",
          f"master: {g1['hash']} tesSUCCESS, SDK verifies it with xrpld's entry; regular key (SetRegularKey to "
          f"{K2['address']}): {g2['hash']} tesSUCCESS; multi-signer {A['address']} by reference for {M}: "
          f"{r4['tx_json']['hash']} tesSUCCESS")

    # ---- h. forgeries and an unresolved reference
    _, seq_a = balance("h", U, A["address"])
    h1 = sdk("h", T, "sign-ref", A["seed"], json.dumps(dict(txg, Sequence=seq_a)))
    bad1 = flip_hex_field(h1["tx_blob"], h1["tx_json"]["TxnSignature"], 1000)
    vb = sdk("h", T, "verify-entry", bad1, json.dumps(node_a))
    expect("h", vb["check"] == "Invalid", "SDK: the flipped reference signature is Invalid with xrpld's entry")
    _, got1, msg1 = refused("h", U, bad1, "reference signature with one byte flipped", A["address"])
    K3 = sdk("h", T, "keygen")
    _, seq_r = balance("h", U, R)
    p3 = sdk("h", T, "pqkeyset-b", K3["seed"], wpr["master_seed"], "secp256k1", json.dumps(
        {"Account": R, "Sequence": seq_r, "Fee": str(fee), "Flags": 0}))
    bad3 = flip_hex_field(p3["tx_blob"], p3["tx_json"]["PQKeySignature"], 1000)
    _, got2, msg2 = refused("h", U, bad3, "PQKeySignature with one byte flipped", R)
    expect("h", entry("h", U, {"pq_public_key": p3["pq_entry_index"]}) is None, "no entry for the forged proof")
    V = sdk("h", T, "keygen")
    fund("h", U, V["address"], 100 * XRP)
    _, seq_v = balance("h", U, V["address"])
    cur = int(rpc("h", "ledger_current", {}, U)["ledger_current_index"])
    h3 = sdk("h", T, "sign-ref", V["seed"], json.dumps(
        {"TransactionType": "Payment", "Account": V["address"], "Destination": D["address"], "Amount": str(XRP),
         "Fee": pay_fee, "Sequence": seq_v, "Flags": 0, "LastLedgerSequence": cur + 3}))
    _, got3, msg3 = refused("h", U, h3["tx_blob"], "a reference no entry holds", V["address"], expect_result="terNO_PQ_KEY")
    check("h", "Forged reference signature and forged PQKeySignature refused; an unresolved reference not applied",
          f"flipped reference signature → {got1}: {msg1}; SDK: Invalid. Flipped PQKeySignature → {got2}: {msg2}; no "
          f"entry. Reference to an unpublished key ({V['address']}) → {got3}: {msg3}. Each changed nothing")

    # ---- i. delete by PQKeyID
    _, seq_a = balance("i", U, A["address"])
    di = sdk("i", T, "pqdelete", A["seed"], "dilithium", json.dumps(
        {"Account": A["address"], "Sequence": seq_a, "Fee": str(base_fee), "Flags": 0}), pb["key_id"])
    rdi = rpc("i", "submit", {"tx_blob": di["tx_blob"]}, U)
    expect("i", rdi.get("engine_result") == "tecNO_PERMISSION", f"another account's delete → tecNO_PERMISSION (got {rdi.get('engine_result')})")
    accept("i", U)
    tx_validated("i", U, di["hash"], full=di["tx_blob"], result="tecNO_PERMISSION")
    expect("i", entry("i", U, {"pq_public_key": pb["pq_entry_index"]}) is not None, "the entry is still there")
    _, seq_r = balance("i", U, R)
    own_r0, _ = owner_count("i", U, R)
    dr = sdk("i", T, "pqdelete", wpr["master_seed"], "secp256k1", json.dumps(
        {"Account": R, "Sequence": seq_r, "Fee": str(base_fee), "Flags": 0}), pb["key_id"])
    submit_ok("i", U, dr["tx_blob"], "PQKeySet delete by its owner")
    tx_validated("i", U, dr["hash"], full=dr["tx_blob"])
    expect("i", entry("i", U, {"pq_public_key": pb["pq_entry_index"]}) is None, "the entry is gone")
    own_r1, _ = owner_count("i", U, R)
    expect("i", own_r1 == own_r0 - 1, f"owner's OwnerCount -1 ({own_r0}->{own_r1})")
    _, seq_r = balance("i", U, R)
    cur = int(rpc("i", "ledger_current", {}, U)["ledger_current_index"])
    i2 = sdk("i", T, "sign-ref", K2["seed"], json.dumps(dict(txr, Sequence=seq_r, LastLedgerSequence=cur + 3)))
    _, got_i2, _ = refused("i", U, i2["tx_blob"], "a payment by the deleted key's reference", R, expect_result="terNO_PQ_KEY")
    check("i", "PQKeySet by PQKeyID: a non-owner is refused, the owner deletes, the reference stops working",
          f"{A['address']} deleting {R}'s entry → tecNO_PERMISSION (in a ledger); {R} deletes it: {dr['hash']} "
          f"tesSUCCESS, entry gone, OwnerCount {own_r0}->{own_r1}; then a payment by K2's reference → {got_i2}")

    # ---- k. OnChainManifests: submit {"manifest": hex}
    MK, SK = sdk("k", T, "keygen"), sdk("k", T, "keygen")
    mf = sdk("k", T, "manifest", MK["seed"], SK["seed"], "1")
    expect("k", mf["verify"] and mf["manifest_len"] == 7482, f"SDK manifest verifies, 7482 bytes for two ML-DSA-44 keys (got {mf['manifest_len']})")
    if not WS["ocm"]:
        rk = rpc("k", "submit", {"manifest": mf["manifest"]}, U)
        expect("k", rk.get("error") == "notEnabled", f"without OnChainManifests: notEnabled (got {json.dumps(rk)[:300]})")
        check("k", "submit {manifest} without OnChainManifests is refused", f"{rk.get('error')}: {rk.get('error_message')}")
    else:
        fund("k", U, MK["address"], 1000 * XRP)
        bal0, _ = balance("k", U, MK["address"])
        rk = rpc("k", "submit", {"manifest": mf["manifest"]}, U)
        expect("k", rk.get("engine_result") == "tesSUCCESS", f"submit manifest tesSUCCESS (got {json.dumps(rk)[:400]})")
        env = rk["tx_json"]
        want_fee = base_fee * (100 + 10 * mf["manifest_len"])
        expect("k", env["TransactionType"] == "SetManifest" and env["Account"] == mf["master_account"]
               and env.get("SigningPubKey", "") == "" and env.get("TxnSignature", "") == ""
               and int(env["Fee"]) == want_fee, f"the envelope: SetManifest from the master's account, empty "
               f"SigningPubKey and TxnSignature, Fee base x (100 + 10 x {mf['manifest_len']}) = {want_fee} (got {env.get('Fee')})")
        accept("k", U)
        tx_validated("k", U, env["hash"], full=rk.get("tx_blob"))
        m1 = entry("k", U, {"manifest_entry": {"public_key": mf["master_public_key"]}})
        m2 = entry("k", U, {"manifest_entry": {"public_key": mf["signing_public_key"]}})
        expect("k", m1 is not None and m2 is not None, "both Manifest copies exist")
        expect("k", m1.get("index", "").upper() == mf["master_entry_index"] and m2.get("index", "").upper() == mf["signing_entry_index"],
               "they sit at the SDK's keylet::manifest(master) and keylet::manifest(signing key)")
        for m in (m1, m2):
            expect("k", m.get("PublicKey", "").upper() == mf["master_public_key"] and m.get("SigningPubKey", "").upper() == mf["signing_public_key"]
                   and m.get("Sequence") == 1 and m.get("Account") == mf["master_account"], "each copy holds the manifest's fields")
        expect("k", m1.get("ManifestID", "").upper() == mf["signing_entry_index"] and m2.get("ManifestID", "").upper() == mf["master_entry_index"],
               "each copy's ManifestID names the other")
        own, data = owner_count("k", U, MK["address"])
        bal1 = int(data["Balance"])
        expect("k", str(data.get("ManifestID", "")).upper() == mf["master_entry_index"] and own == 2,
               f"AccountRoot.ManifestID = the master copy, OwnerCount 2 (got {data.get('ManifestID')}, {own})")
        expect("k", bal0 - bal1 == want_fee, f"charged {want_fee} drops (got {bal0 - bal1})")
        check("k", "submit {manifest} of an SDK-made ML-DSA-44 manifest writes both Manifest copies",
              f"{mf['manifest_len']}-byte manifest, master {MK['address']}: SetManifest {env['hash']} tesSUCCESS, fee "
              f"{want_fee}; copies at {mf['master_entry_index']} and {mf['signing_entry_index']}, each naming the other; "
              f"AccountRoot.ManifestID set, OwnerCount {own}")

    # ---- j. every ledger of the run through the SDK's verify_ledger_response
    last = int(rpc("j", "ledger", {"ledger_index": "validated"}, U)["ledger_index"])
    keep, summary, n_txs, n_omitted = [], [], 0, 0
    tmp = tempfile.mkdtemp(prefix="referee-ledgers-")
    for i in range(2, last + 1):
        lg = rpc("j", "ledger", {"ledger_index": i, "binary": True, "transactions": True, "expand": True,
                                 "api_version": 2}, U)
        if not lg.get("ledger", {}).get("transactions"):
            continue
        path = os.path.join(tmp, f"ledger-{i}.json")
        with open(path, "w") as fh:
            json.dump(lg, fh)
        vr = sdk("j", T, "ledger-verify", path)
        signed = [t for t in vr["transactions"] if t["type"] not in ("EnableAmendment", "SetFee", "UNLModify")]
        if WS["on"]:
            expect("j", all(t["signatures_omitted"] and not t["blob_hashes_to_id"] and not t["has_TxnSignature"]
                            and not t["has_Signers"] for t in signed),
                   f"ledger {i}: every signed transaction is stored without its signatures, keyed by its hash")
            expect("j", not signed or not vr["old_rule_matches"], f"ledger {i}: the old leaf rule no longer rebuilds the root")
        else:
            expect("j", vr["omitted"] == 0 and vr["old_rule_matches"], f"ledger {i}: full blobs, the old leaf rule holds")
        n_txs += len(vr["transactions"])
        n_omitted += vr["omitted"]
        summary.append({"ledger": i, "txs": len(vr["transactions"]), "omitted": vr["omitted"],
                        "types": sorted({t["type"] for t in vr["transactions"]})})
        keep.append(lg)
    if ledgers_out:
        with open(ledgers_out, "w") as fh:
            json.dump({"source": "xrpld xrplf/quantum @683bd971f0, standalone referee, `ledger` binary expand api_version 2",
                       "witness_separation": WS["on"], "ledgers": keep}, fh)
    types = sorted({t for x in summary for t in x["types"]})
    check("j", "Every ledger of the run rebuilds its transaction_hash in the SDK (verify_ledger_response)",
          f"{len(summary)} ledgers, {n_txs} transactions ({', '.join(types)}); WitnessSeparation "
          f"{'on: ' + str(n_omitted) + ' stored without signatures, keyed by the hash beside them; the old rule fails' if WS['on'] else 'off: full blobs, the old rule holds'}; "
          f"tx binary answered: {sorted({f['tx_binary'] for f in FORMS}) or 'n/a'}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc", default="http://127.0.0.1:15905")
    ap.add_argument("--tool", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--label", default="SDK", help="name of --tool in the report (e.g. xrpl.js)")
    ap.add_argument("--tool2", help="optional second tool for check x (cross-check: derive, verify, sign both ways)")
    ap.add_argument("--label2", default="xrpl.js")
    ap.add_argument("--new", action="store_true", help="also run checks f-k (the SDK's pq_referee only)")
    ap.add_argument("--ledgers-out", help="write the binary ledgers check j read to this file")
    a = ap.parse_args()
    LABELS[:] = [a.label, a.label2]
    U, T = a.rpc, a.tool
    TOOL[0] = T
    ok = True
    try:
        # ---- 0. the referee itself
        si = rpc("0", "server_info", {}, U)["info"]
        expect("0", si.get("peers", 0) == 0, "0 peers")
        f = rpc("0", "feature", {"feature": "Quantum"}, U)
        q = f.get(QUANTUM_ID) or next(iter(v for k, v in f.items() if isinstance(v, dict) and v.get("name") == "Quantum"), {})
        expect("0", q.get("enabled") is True, "feature Quantum enabled: true")
        WS["on"], _ = feature_enabled("0", U, "WitnessSeparation")
        WS["ocm"], _ = feature_enabled("0", U, "OnChainManifests")
        check("0", "Quantum enabled on the standalone referee", f"feature → {QUANTUM_ID} enabled:{q.get('enabled')}, "
              f"supported:{q.get('supported')}; build_version {si.get('build_version')}; peers {si.get('peers')}; "
              f"WitnessSeparation enabled:{WS['on']}, OnChainManifests enabled:{WS['ocm']}")
        st = rpc("0", "server_state", {}, U)["state"]["validated_ledger"]
        base_fee, reserve = int(st["base_fee"]), int(st["reserve_base"])

        # ---- a. fund a fresh dilithium account the SDK made from a random seed
        A = sdk("a", T, "keygen")
        expect("a", A["public_key_len"] == 1312, "SDK dilithium public key is 1312 bytes")
        wp = rpc("a", "wallet_propose", {"seed": A["seed"], "key_type": "dilithium"}, U)
        expect("a", wp["account_id"] == A["address"], "xrpld derives the SDK's address from the SDK's seed")
        expect("a", wp["public_key_hex"].upper() == A["public_key"], "xrpld derives the SDK's 1312-byte public key")
        r = fund("a", U, A["address"], 1000 * XRP)
        bal_a, seq_a = balance("a", U, A["address"])
        expect("a", bal_a == 1000 * XRP, "dilithium account holds 1000 XRP")
        check("a", "Genesis (secp256k1) funds a dilithium account made by the SDK from a random seed",
              f"{A['address']}: funding {r['tx_json']['hash']} tesSUCCESS, validated; balance {bal_a} drops; "
              f"xrpld wallet_propose(seed, dilithium) gives the same address and key")

        # ---- b. the SDK signs a Payment from the dilithium account
        D = sdk("b", T, "keygen")   # destination: another fresh SDK account
        amt1 = 100 * XRP
        tx1 = {"TransactionType": "Payment", "Account": A["address"], "Destination": D["address"],
               "Amount": str(amt1), "Fee": str(base_fee + 2), "Sequence": seq_a, "Flags": 0}
        s1 = sdk("b", T, "sign", A["seed"], json.dumps(tx1))
        expect("b", s1["self_verify"] and s1["signature_len"] == 2420, "SDK self-verifies a 2420-byte signature")
        r1 = rpc("b", "submit", {"tx_blob": s1["tx_blob"]}, U)
        expect("b", r1.get("engine_result") == "tesSUCCESS", f"engine_result tesSUCCESS (got {r1.get('engine_result')}: {r1.get('engine_result_message') or r1.get('error_exception') or r1.get('error')})")
        expect("b", r1["tx_json"]["hash"] == s1["hash"], "xrpld's tx hash = the SDK's")
        accept("b", U)
        _, blob1 = tx_validated("b", U, s1["hash"], full=s1["tx_blob"])
        expect("b", blob1.upper() == s1["tx_blob"], "the ledger holds the SDK's exact blob (under WitnessSeparation: "
               "the same transaction, by hash, stored without its signatures)")
        bal_a1, seq_a1 = balance("b", U, A["address"])
        bal_d1, _ = balance("b", U, D["address"])
        expect("b", bal_a1 == bal_a - amt1 - (base_fee + 2), "sender balance = before - amount - fee")
        expect("b", bal_d1 == amt1, "destination balance = amount")
        expect("b", seq_a1 == seq_a + 1, "sender Sequence advanced by 1")
        check("b", "SDK-signed dilithium Payment accepted and validated",
              f"submit → {r1['engine_result']}; hash {s1['hash']}; validated in a closed ledger, meta tesSUCCESS; "
              f"balances {bal_a}→{bal_a1} (−{amt1}−{base_fee + 2}), dest 0→{bal_d1}")

        # ---- c. a second SDK payment; its tampered copy first, then the genuine one
        amt2 = 5 * XRP
        tx2 = dict(tx1, Amount=str(amt2), Sequence=seq_a1)
        s2 = sdk("c", T, "sign", A["seed"], json.dumps(tx2))
        bad_blob, at = flip_signature_byte(s2["tx_blob"], s2["tx_json"]["TxnSignature"])
        vbad = sdk("c", T, "verify", bad_blob)
        expect("c", vbad["verify"] is False, "the SDK itself rejects the tampered copy")
        rbad = rpc("c", "submit", {"tx_blob": bad_blob}, U)
        bad_verdict = rbad.get("engine_result") or rbad.get("error")
        expect("c", rbad.get("engine_result") != "tesSUCCESS" and rbad.get("applied") is not True,
               f"tampered copy refused (got {json.dumps(rbad)[:400]})")
        _, seq_after_bad = balance("c", U, A["address"])
        accept("c", U)
        bal_a_bad, seq_after_bad2 = balance("c", U, A["address"])
        expect("c", seq_after_bad2 == seq_a1 and bal_a_bad == bal_a1, "tampered copy changed nothing (Sequence, balance)")
        r2 = rpc("c", "submit", {"tx_blob": s2["tx_blob"]}, U)
        expect("c", r2.get("engine_result") == "tesSUCCESS", f"genuine 2nd payment tesSUCCESS (got {r2.get('engine_result')})")
        accept("c", U)
        tx_validated("c", U, s2["hash"])
        bal_a2, seq_a2 = balance("c", U, A["address"])
        bal_d2, _ = balance("c", U, D["address"])
        expect("c", bal_a2 == bal_a1 - amt2 - (base_fee + 2) and bal_d2 == bal_d1 + amt2, "balances after 2nd payment")
        check("c", "Second SDK payment accepted; a copy with one signature byte flipped refused",
              f"tampered (signature byte {at} XOR 0x01) → {bad_verdict}: "
              f"{rbad.get('error_exception') or rbad.get('engine_result_message') or rbad.get('error_message')}; "
              f"SDK verify of it: false; genuine → {r2['engine_result']}, validated, hash {s2['hash']}")

        # ---- d. xrpld signs; the SDK verifies
        wpe = rpc("d", "wallet_propose", {"key_type": "dilithium"}, U)
        E = sdk("d", T, "derive", wpe["master_seed"])
        expect("d", E["address"] == wpe["account_id"], "SDK derives xrpld's address from xrpld's seed")
        expect("d", E["public_key"] == wpe["public_key_hex"].upper(), "SDK derives xrpld's 1312-byte public key")
        fund("d", U, E["address"], 1000 * XRP)
        _, seq_e = balance("d", U, E["address"])
        tx3 = {"TransactionType": "Payment", "Account": E["address"], "Destination": D["address"],
               "Amount": str(7 * XRP), "Fee": str(base_fee + 2), "Sequence": seq_e, "Flags": 0}
        r3 = rpc("d", "sign", {"tx_json": tx3, "seed": wpe["master_seed"], "key_type": "dilithium"}, U)
        expect("d", "tx_blob" in r3, f"xrpld sign returns a blob (got {json.dumps(r3)[:300]})")
        v3 = sdk("d", T, "verify", r3["tx_blob"])
        expect("d", v3["verify"] is True, "SDK verifies xrpld's dilithium signature")
        expect("d", v3["is_dilithium_key"] and v3["tx_json"]["SigningPubKey"] == E["public_key"], "blob's key = the SDK-derived key")
        expect("d", v3["reencodes_to_same_blob"], "SDK decode → encode reproduces xrpld's blob")
        expect("d", v3["hash"] == r3["tx_json"]["hash"], "SDK's tx hash = xrpld's")
        bad3, _ = flip_signature_byte(r3["tx_blob"], r3["tx_json"]["TxnSignature"])
        v3bad = sdk("d", T, "verify", bad3)
        expect("d", v3bad["verify"] is False, "SDK rejects xrpld's blob with one signature byte flipped")
        r3s = rpc("d", "submit", {"tx_blob": r3["tx_blob"]}, U)
        expect("d", r3s.get("engine_result") == "tesSUCCESS", "xrpld's own dilithium blob applies")
        accept("d", U)
        tx_validated("d", U, r3["tx_json"]["hash"])
        check("d", "xrpld-signed dilithium Payment verified by the SDK",
              f"wallet_propose(dilithium) seed → SDK derives {E['address']} and the same key; "
              f"xrpld sign → SDK decode/verify true, re-encodes byte-exact, same hash {v3['hash']}; "
              f"flipped byte → SDK verify false; blob then submitted → tesSUCCESS, validated")

        # ---- e. multisign with one dilithium signer
        wpm = rpc("e", "wallet_propose", {"key_type": "secp256k1"}, U)
        M = wpm["account_id"]
        fund("e", U, M, 1000 * XRP)
        rs = rpc("e", "submit", {"secret": wpm["master_seed"], "tx_json": {
            "TransactionType": "SignerListSet", "Account": M, "SignerQuorum": 1,
            "SignerEntries": [{"SignerEntry": {"Account": A["address"], "SignerWeight": 1}}]}}, U)
        expect("e", rs.get("engine_result") == "tesSUCCESS", f"SignerListSet tesSUCCESS (got {rs.get('engine_result')})")
        accept("e", U)
        tx_validated("e", U, rs["tx_json"]["hash"])
        bal_m, seq_m = balance("e", U, M)
        fee_ms = base_fee * 2 + 4
        tx4 = {"TransactionType": "Payment", "Account": M, "Destination": D["address"], "Amount": str(3 * XRP),
               "Fee": str(fee_ms), "Sequence": seq_m, "Flags": 0, "SigningPubKey": ""}
        sg = sdk("e", T, "msign", A["seed"], json.dumps(tx4))
        tx4m = dict(tx4, Signers=[sg])
        r4 = rpc("e", "submit_multisigned", {"tx_json": tx4m}, U)
        expect("e", r4.get("engine_result") == "tesSUCCESS", f"submit_multisigned tesSUCCESS (got {json.dumps(r4)[:400]})")
        accept("e", U)
        _, blob4 = tx_validated("e", U, r4["tx_json"]["hash"], full=r4.get("tx_blob"))
        v4 = sdk("e", T, "verify", blob4)
        expect("e", v4["verify"] is True, "SDK verifies the multisigned blob from the ledger")
        bal_m2, _ = balance("e", U, M)
        expect("e", bal_m2 == bal_m - 3 * XRP - fee_ms, "multisig account balance")
        check("e", "Multisigned Payment with one dilithium signer (SDK) accepted",
              f"{M} SignerList [{A['address']} weight 1, quorum 1]; submit_multisigned → {r4['engine_result']}, "
              f"validated, hash {r4['tx_json']['hash']}; SDK verifies the ledger's blob")

        if a.new:
            new_checks(U, T, A, D, M, base_fee, reserve, a.ledgers_out)

        # ---- x. cross-check against a second implementation, both ways (only with --tool2)
        if a.tool2:
            T2, L2 = a.tool2, a.label2
            X = sdk("x", T2, "derive", A["seed"], label=L2)
            expect("x", X["address"] == A["address"] and X["public_key"] == A["public_key"],
                   f"{L2} derives the same address and 1312-byte key from SDK's seed")
            vx = sdk("x", T2, "verify", s1["tx_blob"], label=L2)
            expect("x", vx["verify"] is True and vx["reencodes_to_same_blob"] and vx["hash"] == s1["hash"],
                   f"{L2} verifies SDK's signed payment from check b, re-encodes it byte-exact, same hash")
            vxb = sdk("x", T2, "verify", bad_blob, label=L2)
            expect("x", vxb["verify"] is False, f"{L2} rejects the tampered copy from check c")
            vx4 = sdk("x", T2, "verify", blob4, label=L2)
            expect("x", vx4["verify"] is True, f"{L2} verifies the multisigned blob from check e")
            _, seq_ax = balance("x", U, A["address"])
            tx5 = dict(tx1, Amount=str(2 * XRP), Sequence=seq_ax)
            s5 = sdk("x", T2, "sign", A["seed"], json.dumps(tx5), label=L2)
            v5 = sdk("x", T, "verify", s5["tx_blob"])
            expect("x", v5["verify"] is True and v5["reencodes_to_same_blob"] and v5["hash"] == s5["hash"],
                   f"SDK verifies {L2}'s signed payment, re-encodes it byte-exact, same hash")
            r5 = rpc("x", "submit", {"tx_blob": s5["tx_blob"]}, U)
            expect("x", r5.get("engine_result") == "tesSUCCESS", f"{L2}-signed payment tesSUCCESS (got {r5.get('engine_result')})")
            accept("x", U)
            tx_validated("x", U, s5["hash"])
            check("x", f"SDK and {L2} agree both ways on the same dilithium account",
                  f"{L2} derives {A['address']} and the same key from SDK's seed; {L2} verifies SDK's payment (b) and "
                  f"multisign (e), rejects the tampered copy (c); SDK verifies {L2}'s payment {s5['hash']}, "
                  f"which xrpld then applies: {r5['engine_result']}, validated")
    except Fail as e:
        ok = False
        checks.append({"id": "STOP", "check": "stopped", "verdict": "FAIL", "detail": str(e)})
    except Exception as e:  # noqa: BLE001
        ok = False
        checks.append({"id": "STOP", "check": "error", "verdict": "FAIL", "detail": f"{type(e).__name__}: {e}"})
    with open(a.out, "w") as fh:
        json.dump({"when": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "ok": ok, "witness_separation": WS["on"],
                   "on_chain_manifests": WS["ocm"], "tx_binary_forms": FORMS, "checks": checks, "log": log}, fh, indent=1)
    if LABELS[0] != "SDK":   # the tool under test is not the SDK: name it in the report
        for c in checks:
            if c["id"] != "x":
                c["check"], c["detail"] = (c[k].replace("SDK", LABELS[0]) for k in ("check", "detail"))
    for c in checks:
        print(f"{c['id']:5} {c['verdict']:4} {c['check']}\n      {c['detail']}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
