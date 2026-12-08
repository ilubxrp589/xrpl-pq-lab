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

On a server with a network ID above 1024 (xrpld-alphanet.cfg: 24100, AlphaNet's), checks a-e put that NetworkID
into every transaction the referee builds; xrpld adds it itself to the ones it signs.

With --uov (the SDK only; XRPLF xrplf/alphanet-uov-falcon @8b755aec22, the post-quantum code AlphaNet runs, with
xrpld-alphanet.cfg): the UOV suite, under AlphaNet's numbers. Checks 0, a-e are not run.
  U0  Quantum, QuantumUOV, QuantumFalcon, OnChainManifests and BatchV1_1 are enabled; network 24100; the SDK reads
      xrpld's server_definitions (recomputing its hash) and holds the same post-quantum numbers as AlphaNet.
  U1  wallet_propose and validation_create with key_type uov give the SDK's keys (address, F1, F2, key form, the
      32-byte seed by its SHA-256) for SDK seeds, for xrpld's own seeds, and for XRPLF's published wallet vector.
  U2  PQKeySet (242) publishing a UOV key: the fee base + 1 drop per byte of the key form, one drop under it first
      (refused); the PQPublicKey entry at the SDK's keylet, found by key id, address and F1 reference; the key in
      the metadata; tecDUPLICATE for a second publication; proof (b) by a secp256k1 account (135-byte
      PQKeySignature).
  U3  Payments signed by the 21-byte F1 reference: master key, regular key, multi-signer; one xrpld signs (`sign`,
      key_type uov) that the SDK verifies with xrpld's entry; a Batch signed by F1 with an F1 BatchSigner.
  U4  A forged signature, a forged reference (another published key's F1) and a forged PQKeySignature are refused
      and change nothing; a reference to an unpublished key is terNO_PQ_KEY (-1) and is not applied.
  U5  Delete by PQKeyID: a non-owner gets tecNO_PERMISSION; the owner deletes, then the reference is terNO_PQ_KEY;
      an account deletes its own key (signing by it), is locked out (terNO_PQ_KEY), publishes it again with proof
      (a) and pays again.
  U6  submit {"manifest": hex}: a UOV master + UOV signing manifest (93,474 bytes; fee base x (100 + 10 x bytes) =
      9,348,400 drops at base 10), after a forged one and an SDK-built envelope one drop under the fee (both refused);
      xrpld's envelope = the SDK's byte for byte; both Manifest entries (0x021A, space '&') rebuild the manifest in the
      SDK; the master's revocation; Ed25519 + UOV and secp256k1 + UOV manifests.
  U7  Every ledger of the run hashes in the SDK (verify_ledger_response, AlphaNet's numbers).
The UOV transcript keeps each long hex string (keys, blobs) once, in `hex_blobs` by the SHA-256 of its bytes, and
writes "hex-blob:sha256:<digest>" where it occurred.

With --falcon (the SDK's pq/algorithms pq_referee, feature `falcon`; the same xrpld and config as --uov): the Falcon-512
suite, under AlphaNet's numbers. Checks 0, a-e are not run.
  F0  Quantum, QuantumUOV, QuantumFalcon, OnChainManifests and BatchV1_1 are enabled; network 24100; no
      WitnessSeparation.
  F1  wallet_propose and validation_create with key_type falcon give the SDK's keys (address, the 897-byte key, its
      ht... and hf... tokens, the L9... secret token by its SHA-256) for SDK seeds, xrpld's own seeds and rippled's
      seeded vector (seed 00..0F, key hash 0415C929...).
  F2  Payments signed with Falcon: the SDK's (exact base fee, the ID xrpld reports = the SDK's, the ledger's blob = the
      SDK's); a signature made twice from the same --random stream is the same bytes and applies; xrpld signs one
      (`sign`, key_type falcon) that the SDK verifies and re-encodes byte for byte.
  F3  Multi-sign: Falcon, secp256k1, ML-DSA-44 (raw key) and UOV (F1 reference) signers together, as one blob from
      the SDK and through submit_multisigned.
  F4  Batch: a Falcon outer signature with a Falcon and an ML-DSA-44 BatchSigner; three inner payments.
  F5  A payment channel with a Falcon key: xrpld's channel_verify of the SDK's claim signature; a flipped claim
      signature refused; the claim applied.
  F6  Forged Falcon signatures (flip, unpadded/compressed, nonzero padding, header) are refused and change nothing;
      the genuine one then applies.
  F7  submit {"manifest": hex} of validator manifests with Falcon keys (SetManifest, 253): Falcon + Falcon (3,144
      bytes), after a forged one and the SDK's envelope one drop under the fee; the fee base x (100 + 10 x bytes);
      both Manifest entries rebuilt by the SDK; the master's revocation; Falcon + Falcon with a 22-byte domain,
      secp256k1 + Falcon, Ed25519 + Falcon and Falcon + UOV.
  F8  Every ledger of the run hashes in the SDK (AlphaNet's numbers); no refused blob is in any of them.

With --uovx or --falconx and --tool2 (xrpljs_tool.cjs: xrpl.js xrplf/alphanet-quantum-uov @cfd6d692ab for UOV,
xrplf/falcon @3522e88f8f for Falcon-512): our SDK and XRPLF's xrpl.js against each other, both ways, with the same xrpld
and config as --uov as the referee. Every comparison (SDK / xrpl.js / xrpld) goes into the record's `comparisons`,
agreeing or not; a check ends by expecting that all of its comparisons agree. Checks 0, a-e are not run.
  UX0 The referee as in U0; xrpld's server_definitions read by the SDK (all 16 post-quantum items) and by xrpl.js
      (the 8 UOV items equal, the 8 on-chain manifest items absent; no shared name numbered otherwise).
  UX1 The same UOV keys from the same seeds in the SDK, xrpl.js and xrpld (wallet_propose, validation_create): 50
      seeds from a public label, 3 edge seeds, 4 each drawn by the SDK and xrpl.js, 2 by xrpld, XRPLF's wallet vector;
      address, F1, key form (SHA-256), F2, node ID, the 32-byte seed (SHA-256).
  UX2 PQKeySet 242 from xrpl.js: one drop under the fee (refused), then, with one salt given to both libraries, the
      same blob from both, applied; the entry decoded by xrpl.js = xrpld's JSON; the SDK's PQKeySet read by xrpl.js
      and xrpl.js's read by the SDK, both applied; the SDK's proof (b) read and re-encoded by xrpl.js, applied.
  UX3 F1 payments: one salt, the same blob from both, applied; the SDK's verified by xrpl.js, xrpl.js's by the SDK
      (with xrpld's entries), each applied; xrpld's `sign` verified by both.
  UX4 Multi-sign with an xrpl.js signer and an SDK signer (submit_multisigned, and xrpl.js's `multisign`); a Batch
      with xrpl.js's outer signature and the SDK's BatchSigner; each verified by both, applied.
  UX5 Forgeries (a signature byte, a salt byte, another key's F1, a PQKeySet signature byte; an unpublished F1):
      both libraries say Invalid (Unresolved for the last), xrpld refuses each.
  UX6 Every ledger of the run: the SDK rebuilds its hashes, xrpl.js decodes and encodes back every transaction with
      xrpld's ID; no refused blob in any; a delete by PQKeyID encoded by xrpl.js from the SDK's JSON.
  FX0 The referee; xrpl.js xrplf/falcon numbers every name it shares with xrpld as xrpld does (it has no
      post-quantum item: Falcon adds none).
  FX1 The same Falcon keys from the same seeds in the SDK (PQClean), xrpl.js (noble) and xrpld: 100 seeds from a
      public label, 3 edge seeds (one is the published vector 00..0F), 8 each drawn by the SDK and xrpl.js, 4 by xrpld;
      address, the 897-byte key, its SHA-512Half, the secret key (SHA-256), and the SDK's and xrpld's tokens.
  FX2 Payments: the same 88 random bytes give PQClean (SDK) and noble (xrpl.js) the same signature; the SDK's
      verified by xrpl.js, xrpl.js's (Wallet.sign) by the SDK, xrpld's by both; all applied.
  FX3 Multi-sign: Falcon and UOV signers, two signed by each library (each UOV key published by the library that
      signs with it), through submit_multisigned and through xrpl.js's `multisign`.
  FX4 Batch: xrpl.js's outer signature with the SDK's BatchSigner, and the other way round.
  FX5 A Falcon payment channel: the same random bytes give the same claim signature; each library's claim
      signature checked by the other and by xrpld's channel_verify; a flipped one refused by all; a claim applied.
  FX6 Forged Falcon signatures (flip, unpadded, nonzero padding, header) on an xrpl.js payment: both libraries say
      false, xrpld refuses each; the genuine one applies.
  FX7 Every ledger of the run, as UX6.

It stops at the first failed expectation and writes the transcript up to that point. Expected results are fixed
here, before the run. The keys are throwaway test keys on a throwaway standalone ledger.
"""
import argparse, hashlib, json, os, re, shlex, subprocess, sys, tempfile, time, urllib.request

GENESIS = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
GENESIS_SECRET = "snoPBrXtMeMyMHUVTgbuqAfg1SUTb"  # push-guard: allow (public test vector) the well-known standalone genesis seed ("masterpassphrase")
QUANTUM_ID = "8BDE7A46A94C208C968B694659D99F89D5552A1F89F1879B7315AF2ADB3F390B"
XRP = 1_000_000
NET = [0]         # the server's network ID; above 1024 every transaction carries it

log = []          # every request/response, in order
checks = []       # (id, description, verdict, detail)


class Fail(Exception):
    pass


class Done(Exception):
    """The UOV or Falcon suite finished: skip checks 0, a-e."""


def brief(v, at=4096):
    """`v` with each hex string of `at` or more digits replaced by the SHA-256 of its bytes, for the log of the bulk
    key derivations (UX1): a UOV key form is 93,186 hex digits, and those keys are compared by that digest."""
    if isinstance(v, dict):
        return {k: brief(x, at) for k, x in v.items()}
    if isinstance(v, list):
        return [brief(x, at) for x in v]
    if isinstance(v, str) and len(v) >= at and len(v) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f]+", v):
        return f"sha256:{hashlib.sha256(bytes.fromhex(v)).hexdigest().upper()} ({len(v) // 2:,} bytes, not kept)"
    return v


def rpc(step, method, params, rpc_url, brief_log=False):
    body = json.dumps({"method": method, "params": [params]}).encode()
    req = urllib.request.Request(rpc_url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        resp = json.load(r)
    out = resp.get("result", resp)
    log.append({"step": step, "kind": "xrpld", "method": method, "request": params,
                "response": brief(out) if brief_log else out})
    return out


BIG_ARG = 100_000    # longer arguments go through a file (`@path`): Linux caps one argument at 128 KiB
ARGDIR = []


def sdk(step, tool, *args, label=None, brief_log=False):
    """Runs a signing tool (the SDK's pq_referee, or xrpljs_tool.cjs; `tool` may be "node /path/x.cjs").
    The log keeps the arguments themselves, also those passed through a file (with `brief_log`, long hex strings in
    the answer are kept by their SHA-256 only)."""
    label = label or LABELS[0]
    argv = []
    for a in args:
        if len(a) > BIG_ARG:
            if not ARGDIR:
                ARGDIR.append(tempfile.mkdtemp(prefix="referee-args-"))
            path = os.path.join(ARGDIR[0], f"arg-{len(os.listdir(ARGDIR[0]))}.txt")
            with open(path, "w") as fh:
                fh.write(a)
            argv.append("@" + path)
        else:
            argv.append(a)
    p = subprocess.run([*shlex.split(tool), *argv], capture_output=True, text=True, timeout=300)
    out = json.loads(p.stdout) if p.stdout.strip() else {"error": p.stderr}
    log.append({"step": step, "kind": label, "command": [label, *args], "exit": p.returncode,
                "output": brief(out) if brief_log else out})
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


def net():
    """The NetworkID a transaction must carry on this server (none at or below 1024)."""
    return {"NetworkID": NET[0]} if NET[0] > 1024 else {}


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


# ---- the UOV suite (--uov): XRPLF xrplf/alphanet-uov-falcon @8b755aec22, AlphaNet's numbers ----------------------
UOV_AMENDMENTS = {   # ID = SHA-512Half(name); AlphaNet's `feature` lists each enabled (2026-12-08)
    "Quantum": QUANTUM_ID,
    "QuantumUOV": "B397C96A6B1C48824278F0D850D0A8C28CFDCFB0C6CB1225E29B2853674D542C",
    "QuantumFalcon": "8D0892BD662880DCB4ADA5A4B5D42C8CB6773E9C2A88FBBE63CBAC55B8CDA72D",
    "OnChainManifests": "68348F3451254D4AB206603B962241ADCFC1B22E945B59B5474F5DFBE3A5DE7C",
    "BatchV1_1": "9F287AED3CDB50A7BD1ACEC24296A30C9B5230CCD136219317AC790E3B884377",
}
ALPHANET_NETWORK = 24100
ALPHANET_DEFS_HASH = "3E5A4A09365B9F7D3E2DC5186A946FF891F9E2566F2B308C769229EA1D8D8E2B"
UOV_FORM_LEN, UOV_KEY_LEN, UOV_SIG_LEN = 46_593, 46_591, 135
TF_INNER_BATCH_TXN, TF_ALL_OR_NOTHING = 0x40000000, 0x00010000
# XRPLF's published UOV wallet vector (xrplf/uov UOVVectors.h:64-85 "from pqov fac2ec1"; research/rippled-uov-spec.md L4)
VEC_SEED = "snMwVWs2hZzfDUF3p2tHZ3EgmyhFs"  # push-guard: allow (XRPLF's own public UOV test vector)
VEC_SK = "77AAED2698D56D6676323629160F4EEF21CFD9EE3D0745CC78FA291461F98278"  # push-guard: allow (the same vector's sk_seed)
VEC_ID = "B828679F57F8DD6C7B3AC9672C7BACF3985CD473"
VEC_F2 = "F24F4AB92DC0CFD20EFA6E75655861C6CAF9F7DFAF444ACC7E18308A112AE1D4F4"


def sha256_hex(hexstr):
    return hashlib.sha256(bytes.fromhex(hexstr)).hexdigest().upper()


def submit_tec(step, rpc_url, blob, what, result):
    """`blob` is applied with the tec `result` (its fee charged) in the next ledger."""
    r = rpc(step, "submit", {"tx_blob": blob}, rpc_url)
    expect(step, r.get("engine_result") == result, f"{what}: {result} (got {r.get('engine_result')})")
    accept(step, rpc_url)
    return r


def uov_checks(U, T, ledgers_out):
    # ---- U0. the referee: amendments, network, definitions
    si = rpc("U0", "server_info", {}, U)["info"]
    expect("U0", si.get("peers", 0) == 0, "0 peers")
    NET[0] = int(si.get("network_id") or 0)
    expect("U0", NET[0] == ALPHANET_NETWORK, f"network_id {ALPHANET_NETWORK}, AlphaNet's (got {NET[0]})")
    for name, fid in UOV_AMENDMENTS.items():
        v = rpc("U0", "feature", {"feature": name}, U).get(fid) or {}
        expect("U0", v.get("name") == name and v.get("enabled") is True,
               f"feature {name} ({fid[:8]}…) enabled (got {json.dumps(v)[:200]})")
    WS["on"], _ = feature_enabled("U0", U, "WitnessSeparation")
    WS["ocm"] = True
    expect("U0", not WS["on"], "no WitnessSeparation (AlphaNet's build has none)")
    st = rpc("U0", "server_state", {}, U)["state"]["validated_ledger"]
    base_fee, reserve = int(st["base_fee"]), int(st["reserve_base"])
    sd = rpc("U0", "server_definitions", {}, U)
    tmp = tempfile.mkdtemp(prefix="referee-uov-")
    path = os.path.join(tmp, "server_definitions.json")
    with open(path, "w") as fh:
        json.dump(sd, fh)
    dd = sdk("U0", T, "uov-defs", "@" + path)
    expect("U0", dd["sdk_reads_it"] and dd["sdk_hash"] == sd.get("hash"),
           f"the SDK reads xrpld's server_definitions and recomputes its hash (got {dd.get('sdk_hash')}, "
           f"{dd.get('sdk_error')})")
    expect("U0", dd["sdk_profile"] == "AlphaNet", f"the SDK reads AlphaNet's rules from it (got {dd['sdk_profile']})")
    expect("U0", dd["post_quantum_equal"], "every post-quantum number (2 transactions, 2 entries, 7 fields, 5 results) "
           "equals the SDK's bundled AlphaNet set (got " + json.dumps([p for p in dd["post_quantum"] if not p["equal"]])[:300] + ")")
    sec = dd["sections"]
    differ = {k: [x["name"] for x in v["differ"]] for k, v in sec.items() if v["differ"]}
    check("U0", "The referee: AlphaNet's post-quantum amendments and network; its server_definitions read by the SDK",
          f"build_version {si.get('build_version')}; peers 0; network_id {NET[0]}; enabled: "
          f"{', '.join(UOV_AMENDMENTS)}; base fee {base_fee}, reserve {reserve}; server_definitions hash "
          f"{sd.get('hash')} recomputed by the SDK, profile AlphaNet; the {len(dd['post_quantum'])} post-quantum items "
          f"equal the bundled AlphaNet set; whole hash equal to AlphaNet's {ALPHANET_DEFS_HASH[:8]}…: "
          f"{dd['whole_hash_equal']}; per section (same / differ / only here / only AlphaNet): "
          + "; ".join(f"{k} {v['same']}/{len(v['differ'])}/{len(v['only_server'])}/{v['only_alphanet']}" for k, v in sec.items())
          + (f"; names numbered otherwise than on AlphaNet: {differ}" if differ else "; no shared name is numbered otherwise"))

    # ---- U1. key derivation, both ways
    def same_keys(K, wp, vc, who):
        expect("U1", wp.get("key_type") == "uov" and wp.get("account_id") == K["address"],
               f"{who}: wallet_propose(uov) gives the SDK's address {K['address']}")
        expect("U1", str(wp.get("public_key", "")).upper() == K["public_key"] == str(wp.get("public_key_hex", "")).upper()
               and len(K["public_key"]) == 42 and K["public_key"].startswith("F1"), f"{who}: public_key = the SDK's F1 reference")
        expect("U1", str(wp.get("key_form", "")).upper() == K["key_form"] and K["key_form_len"] == UOV_FORM_LEN,
               f"{who}: key_form = the SDK's 46,593-byte key form")
        expect("U1", str(vc.get("validation_public_key", "")).upper() == K["validator_reference"],
               f"{who}: validation_create(uov) gives the SDK's F2 reference")
        expect("U1", sha256_hex(vc.get("validation_private_key", "")) == K["private_key_sha256"] and K["private_key_len"] == 32,
               f"{who}: validation_create's 32-byte UOV seed = the SDK's (compared by SHA-256)")
        expect("U1", str(vc.get("key_form", "")).upper() == K["key_form"], f"{who}: validation_create's key form = the SDK's")

    sdk_made, xrpld_made = [], []
    for _ in range(4):
        K = sdk("U1", T, "uov-keygen")
        same_keys(K, rpc("U1", "wallet_propose", {"seed": K["seed"], "key_type": "uov"}, U),
                  rpc("U1", "validation_create", {"secret": K["seed"], "key_type": "uov"}, U), "SDK seed")
        sdk_made.append(K)
    for _ in range(3):
        wp = rpc("U1", "wallet_propose", {"key_type": "uov"}, U)
        K = sdk("U1", T, "uov-derive", wp["master_seed"])
        same_keys(K, wp, rpc("U1", "validation_create", {"secret": wp["master_seed"], "key_type": "uov"}, U), "xrpld seed")
        xrpld_made.append(K)
    K = sdk("U1", T, "uov-derive", VEC_SEED)
    same_keys(K, rpc("U1", "wallet_propose", {"seed": VEC_SEED, "key_type": "uov"}, U),
              rpc("U1", "validation_create", {"secret": VEC_SEED, "key_type": "uov"}, U), "XRPLF wallet vector")
    expect("U1", K["key_id"] == VEC_ID and K["reference"] == "F1" + VEC_ID and K["validator_reference"] == VEC_F2
           and K["private_key_sha256"] == sha256_hex(VEC_SK), "XRPLF's wallet vector: key id, F1, F2 and seed as published")
    check("U1", "wallet_propose and validation_create (key_type uov) give the SDK's keys",
          f"{len(sdk_made)} SDK seeds, {len(xrpld_made)} xrpld seeds and XRPLF's wallet vector (F1{VEC_ID[:8]}…): "
          f"address, F1 (21 bytes), F2 (33 bytes), key form (46,593 bytes) and the 32-byte seed (by SHA-256) equal "
          f"on both sides; the vector's published values hold")

    # ---- U2. PQKeySet 242: fee, entry, proofs
    A, D = sdk_made[0], sdk_made[1]
    fund("U2", U, A["address"], 1000 * XRP)
    fund("U2", U, D["address"], 1000 * XRP)
    probe = {"TransactionType": "PQKeySet", "PQPublicKey": A["key_form"], **net()}
    fee = sdk("U2", T, "uov-fee", str(base_fee), json.dumps(probe))["fee_drops"]
    expect("U2", fee == base_fee + UOV_FORM_LEN, f"SDK fee of a publishing PQKeySet = base + 1 drop per byte of the "
           f"key form = {base_fee} + {UOV_FORM_LEN} (got {fee})")
    _, seq_a = balance("U2", U, A["address"])
    pqf = lambda acct, seq, f: json.dumps({"Account": acct, "Sequence": seq, "Fee": str(f), "Flags": 0, **net()})
    short = sdk("U2", T, "uov-pqkeyset-a", A["seed"], pqf(A["address"], seq_a, fee - 1))
    expect("U2", short["check_without_keys"] == "Valid", "SDK: proof (a) verifies with the key the PQKeySet carries, no lookup")
    expect("U2", short["signing_pub_key"] == short["reference"] == A["public_key"],
           "SDK: proof (a) is signed by the 21-byte reference F1 + key id")
    expect("U2", short["tx_blob"].startswith("1200F2"), "the blob starts 12 00 F2 (PQKeySet = 242)")
    _, got_short, msg_short = refused("U2", U, short["tx_blob"], "PQKeySet one drop under the fee", A["address"],
                                      expect_result="telINSUF_FEE_P")
    expect("U2", entry("U2", U, {"pq_public_key": A["key_id"]}) is None, "no PQPublicKey entry after the refused one")
    pa = sdk("U2", T, "uov-pqkeyset-a", A["seed"], pqf(A["address"], seq_a, fee))
    bal0, _ = balance("U2", U, A["address"])
    own0, _ = owner_count("U2", U, A["address"])
    ra = submit_ok("U2", U, pa["tx_blob"], "PQKeySet proof (a) at the exact fee")
    expect("U2", ra["tx_json"]["hash"] == pa["hash"], "xrpld's hash of the PQKeySet = the SDK's")
    r, _ = tx_validated("U2", U, pa["hash"], full=pa["tx_blob"])
    created = [n["CreatedNode"] for n in r["meta"]["AffectedNodes"]
               if n.get("CreatedNode", {}).get("LedgerEntryType") == "PQPublicKey"]
    expect("U2", len(created) == 1 and created[0].get("LedgerIndex", "").upper() == pa["pq_entry_index"],
           "metadata creates one PQPublicKey entry, at the SDK's keylet (space '8')")
    in_meta = str(created[0].get("NewFields", {}).get("PQPublicKeyData", "")).upper()
    expect("U2", in_meta == A["key_form"][4:], "the metadata carries the whole 46,591-byte key "
           "(PQPublicKeyData has no kSmdNever at 8b755ae, sfields.macro:340)")
    node_a = entry("U2", U, {"pq_public_key": A["key_id"]})
    expect("U2", node_a is not None and node_a.get("index", "").upper() == pa["pq_entry_index"],
           "ledger_entry pq_public_key <40-hex key id> finds it at the SDK's keylet")
    expect("U2", node_a.get("LedgerEntryType") == "PQPublicKey" and node_a.get("PQPublicKeyType") == 1
           and node_a.get("PQPublicKeyData", "").upper() == A["key_form"][4:] and node_a.get("Owner") == A["address"],
           "the entry holds type 1, the 46,591-byte key, Owner = the account")
    by_addr = entry("U2", U, {"pq_public_key": A["address"]})
    by_ref = entry("U2", U, {"pq_public_key": A["reference"]})
    by_index = entry("U2", U, {"index": pa["pq_entry_index"]})
    expect("U2", all(n is not None and n.get("index", "").upper() == pa["pq_entry_index"] for n in (by_addr, by_ref, by_index)),
           "the same entry by the key id's address, by the 42-hex F1 reference and by its index")
    r64 = rpc("U2", "ledger_entry", {"pq_public_key": pa["pq_entry_index"], "ledger_index": "validated"}, U)
    expect("U2", "node" not in r64, f"pq_public_key with the 64-hex entry ID is not a key id: no node (got {r64.get('error')})")
    bal1, _ = balance("U2", U, A["address"])
    own1, _ = owner_count("U2", U, A["address"])
    expect("U2", bal0 - bal1 == fee and own1 == own0 + 1,
           f"charged exactly {fee} drops, OwnerCount +1 (got {bal0 - bal1}, {own0}->{own1})")
    _, seq_a = balance("U2", U, A["address"])
    dup = sdk("U2", T, "uov-pqkeyset-a", A["seed"], pqf(A["address"], seq_a, fee))
    submit_tec("U2", U, dup["tx_blob"], "the same key published again", "tecDUPLICATE")
    tx_validated("U2", U, dup["hash"], full=dup["tx_blob"], result="tecDUPLICATE")
    bal2, _ = balance("U2", U, A["address"])
    expect("U2", bal1 - bal2 == fee, f"tecDUPLICATE charged the fee, {fee} drops (got {bal1 - bal2})")
    wpr = rpc("U2", "wallet_propose", {"key_type": "secp256k1"}, U)
    R = wpr["account_id"]
    fund("U2", U, R, 1000 * XRP)
    K2 = sdk_made[2]
    _, seq_r = balance("U2", U, R)
    pb = sdk("U2", T, "uov-pqkeyset-b", K2["seed"], wpr["master_seed"], "secp256k1", pqf(R, seq_r, fee))
    expect("U2", pb["verify"] and pb["pq_key_signature_verifies"] and pb["pq_key_signature_len"] == UOV_SIG_LEN,
           "SDK: the sender's signature and the 135-byte PQKeySignature verify")
    rb_ = submit_ok("U2", U, pb["tx_blob"], "PQKeySet proof (b)")
    tx_validated("U2", U, pb["hash"], full=pb["tx_blob"])
    node_b = entry("U2", U, {"pq_public_key": K2["key_id"]})
    expect("U2", node_b is not None and node_b.get("Owner") == R and node_b.get("PQPublicKeyData", "").upper() == K2["key_form"][4:]
           and node_b.get("index", "").upper() == pb["pq_entry_index"], "proof (b): the entry holds K2's key, Owner = the secp256k1 sender")
    check("U2", "PQKeySet (242) publishes a UOV key: fee base + 1 drop per byte, both proofs, the entry",
          f"fee {fee} drops at base {base_fee} (= {base_fee} + {UOV_FORM_LEN}); {fee - 1} drops refused ({got_short}: "
          f"{msg_short}), nothing changed; proof (a) {pa['hash']} tesSUCCESS, charged {bal0 - bal1}, OwnerCount "
          f"{own0}->{own1}; entry {pa['pq_entry_index']} type 1 / 46,591 bytes / Owner {A['address']}, found by key id, "
          f"address, F1 and index (64-hex ID under pq_public_key: {r64.get('error')}); the key is in the metadata; "
          f"a second publication tecDUPLICATE (fee charged); proof (b) {pb['hash']} by secp256k1 {R}: "
          f"{rb_['engine_result']}, entry Owner {R}")

    # ---- U3. payments by F1 reference
    pay_fee = str(base_fee + 2)
    _, seq_a = balance("U3", U, A["address"])
    bal_d0, _ = balance("U3", U, D["address"])
    txg = {"TransactionType": "Payment", "Account": A["address"], "Destination": D["address"],
           "Amount": str(1 * XRP), "Fee": pay_fee, "Sequence": seq_a, "Flags": 0, **net()}
    g1 = sdk("U3", T, "uov-sign", A["seed"], json.dumps(txg))
    expect("U3", g1["signing_pub_key"] == A["reference"] and g1["signature_len"] == UOV_SIG_LEN,
           "SDK: SigningPubKey = the 21-byte reference, a 135-byte signature")
    expect("U3", g1["check_with_own_key"] == "Valid" and g1["check_without_keys"].startswith("Unresolved"),
           "SDK: valid with the key, unresolved without it")
    ve = sdk("U3", T, "uov-verify", g1["tx_blob"], json.dumps(node_a))
    expect("U3", ve["check"] == "Valid", "SDK verifies the reference with xrpld's own PQPublicKey entry")
    submit_ok("U3", U, g1["tx_blob"], "Payment by F1 reference, master key")
    tx_validated("U3", U, g1["hash"], full=g1["tx_blob"])
    bal_d1, _ = balance("U3", U, D["address"])
    expect("U3", bal_d1 == bal_d0 + XRP, "destination +1 XRP")
    rs = rpc("U3", "submit", {"secret": wpr["master_seed"], "tx_json": {
        "TransactionType": "SetRegularKey", "Account": R, "RegularKey": K2["address"]}}, U)
    expect("U3", rs.get("engine_result") == "tesSUCCESS", f"SetRegularKey to K2's address (its key id) (got {rs.get('engine_result')})")
    accept("U3", U)
    tx_validated("U3", U, rs["tx_json"]["hash"])
    _, seq_r = balance("U3", U, R)
    txr = {"TransactionType": "Payment", "Account": R, "Destination": D["address"], "Amount": str(2 * XRP),
           "Fee": pay_fee, "Sequence": seq_r, "Flags": 0, **net()}
    g2 = sdk("U3", T, "uov-sign", K2["seed"], json.dumps(txr))
    expect("U3", sdk("U3", T, "uov-verify", g2["tx_blob"], json.dumps(node_b))["check"] == "Valid",
           "SDK verifies the regular-key payment with xrpld's entry")
    submit_ok("U3", U, g2["tx_blob"], "Payment by F1 reference, regular key")
    tx_validated("U3", U, g2["hash"], full=g2["tx_blob"])
    wpm = rpc("U3", "wallet_propose", {"key_type": "secp256k1"}, U)
    M = wpm["account_id"]
    fund("U3", U, M, 1000 * XRP)
    rsl = rpc("U3", "submit", {"secret": wpm["master_seed"], "tx_json": {
        "TransactionType": "SignerListSet", "Account": M, "SignerQuorum": 1,
        "SignerEntries": [{"SignerEntry": {"Account": A["address"], "SignerWeight": 1}}]}}, U)
    expect("U3", rsl.get("engine_result") == "tesSUCCESS", f"SignerListSet [{A['address']}] (got {rsl.get('engine_result')})")
    accept("U3", U)
    tx_validated("U3", U, rsl["tx_json"]["hash"])
    _, seq_m = balance("U3", U, M)
    fee_ms = base_fee * 2 + 4
    tx4 = {"TransactionType": "Payment", "Account": M, "Destination": D["address"], "Amount": str(3 * XRP),
           "Fee": str(fee_ms), "Sequence": seq_m, "Flags": 0, "SigningPubKey": "", **net()}
    sg = sdk("U3", T, "uov-msign", A["seed"], json.dumps(tx4))
    expect("U3", sg["Signer"]["SigningPubKey"] == A["reference"] and len(sg["Signer"]["TxnSignature"]) == 2 * UOV_SIG_LEN,
           "SDK: the Signers entry is the F1 reference with a 135-byte signature")
    r4 = rpc("U3", "submit_multisigned", {"tx_json": dict(tx4, Signers=[sg])}, U)
    expect("U3", r4.get("engine_result") == "tesSUCCESS", f"submit_multisigned with an F1 signer (got {json.dumps(r4)[:300]})")
    accept("U3", U)
    _, blob4 = tx_validated("U3", U, r4["tx_json"]["hash"], full=r4.get("tx_blob"))
    expect("U3", sdk("U3", T, "uov-verify", blob4, json.dumps(node_a))["check"] == "Valid",
           "SDK verifies the multi-signed blob from the ledger with xrpld's entry")
    X = xrpld_made[0]
    fund("U3", U, X["address"], 1000 * XRP)
    _, seq_x = balance("U3", U, X["address"])
    px = sdk("U3", T, "uov-pqkeyset-a", X["seed"], pqf(X["address"], seq_x, fee))
    submit_ok("U3", U, px["tx_blob"], "PQKeySet proof (a) for the key of xrpld's seed")
    tx_validated("U3", U, px["hash"], full=px["tx_blob"])
    node_x = entry("U3", U, {"pq_public_key": X["key_id"]})
    expect("U3", node_x is not None, "the entry of xrpld's key")
    _, seq_x = balance("U3", U, X["address"])
    txx = {"TransactionType": "Payment", "Account": X["address"], "Destination": D["address"],
           "Amount": str(7 * XRP), "Fee": pay_fee, "Sequence": seq_x, "Flags": 0, **net()}
    r3 = rpc("U3", "sign", {"tx_json": txx, "seed": X["seed"], "key_type": "uov"}, U)
    expect("U3", "tx_blob" in r3, f"xrpld sign (key_type uov) returns a blob (got {json.dumps(r3)[:300]})")
    v3 = sdk("U3", T, "uov-verify", r3["tx_blob"], json.dumps(node_x))
    expect("U3", v3["check"] == "Valid" and v3["tx_json"]["SigningPubKey"] == X["reference"]
           and len(v3["tx_json"]["TxnSignature"]) == 2 * UOV_SIG_LEN,
           "SDK verifies xrpld's 135-byte signature by xrpld's F1 reference, with xrpld's entry")
    expect("U3", v3["reencodes_to_same_blob"] and v3["hash"] == r3["tx_json"]["hash"], "SDK decode → encode = xrpld's blob, same hash")
    bad_x = flip_hex_field(r3["tx_blob"], r3["tx_json"]["TxnSignature"], 60)
    expect("U3", sdk("U3", T, "uov-verify", bad_x, json.dumps(node_x))["check"] == "Invalid",
           "SDK: xrpld's blob with one signature byte flipped is Invalid")
    submit_ok("U3", U, r3["tx_blob"], "the xrpld-signed UOV payment")
    tx_validated("U3", U, r3["tx_json"]["hash"], full=r3["tx_blob"])
    _, seq_a = balance("U3", U, A["address"])
    _, seq_x = balance("U3", U, X["address"])
    bal_d2, _ = balance("U3", U, D["address"])
    inner = lambda src, seq: {"TransactionType": "Payment", "Account": src, "Destination": D["address"],
                              "Amount": str(XRP), "Sequence": seq, "Fee": "0", "SigningPubKey": "",
                              "Flags": TF_INNER_BATCH_TXN, **net()}
    outer = {"TransactionType": "Batch", "Account": A["address"], "Sequence": seq_a, "Flags": TF_ALL_OR_NOTHING,
             "Fee": str(base_fee * (2 + 2 + 1)), **net(),
             "RawTransactions": [{"RawTransaction": inner(A["address"], seq_a + 1)},
                                 {"RawTransaction": inner(X["address"], seq_x)}]}
    bt = sdk("U3", T, "uov-batch", A["seed"], "uov", json.dumps(outer), f"{X['seed']}:uov:{X['address']}")
    expect("U3", bt["check_with_own_key"] == "Valid" and bt["signing_pub_key"] == A["reference"]
           and bt["tx_json"]["BatchSigners"][0]["BatchSigner"]["SigningPubKey"] == X["reference"],
           "SDK: the Batch is signed by A's F1 reference and its BatchSigner by X's, both valid")
    expect("U3", [i["hash"] for i in bt["inner_transactions"]] == bt["inner_transaction_ids"],
           "SDK: the inner transactions' IDs two ways agree")
    submit_ok("U3", U, bt["tx_blob"], "Batch signed by F1, with an F1 BatchSigner")
    tx_validated("U3", U, bt["hash"], full=bt["tx_blob"])
    for i in bt["inner_transactions"]:
        tx_validated("U3", U, i["hash"])
    bal_d3, _ = balance("U3", U, D["address"])
    expect("U3", bal_d3 == bal_d2 + 2 * XRP, "both inner payments applied: destination +2 XRP")
    check("U3", "Payments signed by the 21-byte F1 reference: master, regular key, multi-signer, xrpld-signed, Batch",
          f"master: {g1['hash']} tesSUCCESS, SDK verifies it with xrpld's entry; regular key (SetRegularKey of {R} "
          f"to {K2['address']}): {g2['hash']} tesSUCCESS; multi-signer {A['address']} by F1 for {M}: "
          f"{r4['tx_json']['hash']} tesSUCCESS; xrpld `sign` (key_type uov, seed from its wallet_propose) "
          f"{r3['tx_json']['hash']}: SDK verifies it with xrpld's entry, re-encodes it byte-exact, rejects a flipped byte; "
          f"applied; Batch {bt['hash']} (all or nothing) signed by A's F1 with BatchSigner {X['address']} by F1: "
          f"tesSUCCESS, inner {', '.join(i['hash'][:16] + '…' for i in bt['inner_transactions'])} tesSUCCESS")

    # ---- U4. forgeries and an unpublished reference
    _, seq_a = balance("U4", U, A["address"])
    h1 = sdk("U4", T, "uov-sign", A["seed"], json.dumps(dict(txg, Sequence=seq_a)))
    bad1 = flip_hex_field(h1["tx_blob"], h1["tx_json"]["TxnSignature"], 60)
    vb = sdk("U4", T, "uov-verify", bad1, json.dumps(node_a))
    expect("U4", vb["check"] == "Invalid", "SDK: the flipped signature is Invalid with xrpld's entry")
    _, got1, msg1 = refused("U4", U, bad1, "F1 payment with one signature byte flipped", A["address"])
    fr = sdk("U4", T, "uov-forge-ref", h1["tx_blob"], K2["seed"])
    vf = sdk("U4", T, "uov-verify", fr["tx_blob"], json.dumps(node_a), json.dumps(node_b))
    expect("U4", fr["tx_json"]["SigningPubKey"] == K2["reference"] and vf["check"] == "Invalid",
           "SDK: A's signature under K2's (published) F1 reference is Invalid with xrpld's entries")
    _, got2, msg2 = refused("U4", U, fr["tx_blob"], "A's payment naming another published key's F1", A["address"])
    K3 = sdk_made[3]
    _, seq_r = balance("U4", U, R)
    p3 = sdk("U4", T, "uov-pqkeyset-b", K3["seed"], wpr["master_seed"], "secp256k1", pqf(R, seq_r, fee))
    bad3 = flip_hex_field(p3["tx_blob"], p3["tx_json"]["PQKeySignature"], 60)
    _, got3, msg3 = refused("U4", U, bad3, "PQKeySignature with one byte flipped", R)
    expect("U4", entry("U4", U, {"pq_public_key": K3["key_id"]}) is None, "no entry for the forged proof")
    V = xrpld_made[1]
    fund("U4", U, V["address"], 100 * XRP)
    _, seq_v = balance("U4", U, V["address"])
    cur = int(rpc("U4", "ledger_current", {}, U)["ledger_current_index"])
    h3 = sdk("U4", T, "uov-sign", V["seed"], json.dumps(
        {"TransactionType": "Payment", "Account": V["address"], "Destination": D["address"], "Amount": str(XRP),
         "Fee": pay_fee, "Sequence": seq_v, "Flags": 0, "LastLedgerSequence": cur + 3, **net()}))
    r4u, got4, msg4 = refused("U4", U, h3["tx_blob"], "a reference no entry holds", V["address"], expect_result="terNO_PQ_KEY")
    expect("U4", r4u.get("engine_result_code") == -1, f"terNO_PQ_KEY is -1 on AlphaNet's numbers (got {r4u.get('engine_result_code')})")
    check("U4", "A forged signature, a forged reference and a forged PQKeySignature are refused; an unpublished reference is terNO_PQ_KEY (-1)",
          f"signature byte 60 flipped → {got1}: {msg1}; SDK: Invalid. A's signature under K2's F1 → {got2}: {msg2}; "
          f"SDK: Invalid. PQKeySignature byte 60 flipped → {got3}: {msg3}; no entry. Reference to an unpublished key "
          f"({V['address']}) → {got4} (code {r4u.get('engine_result_code')}): {msg4}. Each changed nothing")

    # ---- U5. delete by PQKeyID; an account deletes its own key and publishes it again
    _, seq_a = balance("U5", U, A["address"])
    delf = lambda acct, seq: json.dumps({"Account": acct, "Sequence": seq, "Fee": str(base_fee + 2), "Flags": 0, **net()})
    di = sdk("U5", T, "uov-pqdelete", A["seed"], "uov", delf(A["address"], seq_a), K2["key_id"])
    submit_tec("U5", U, di["tx_blob"], "another account deletes R's entry", "tecNO_PERMISSION")
    tx_validated("U5", U, di["hash"], full=di["tx_blob"], result="tecNO_PERMISSION")
    expect("U5", entry("U5", U, {"pq_public_key": K2["key_id"]}) is not None, "the entry is still there")
    _, seq_r = balance("U5", U, R)
    own_r0, _ = owner_count("U5", U, R)
    dr = sdk("U5", T, "uov-pqdelete", wpr["master_seed"], "secp256k1", delf(R, seq_r), K2["key_id"])
    submit_ok("U5", U, dr["tx_blob"], "PQKeySet delete by its owner")
    tx_validated("U5", U, dr["hash"], full=dr["tx_blob"])
    expect("U5", entry("U5", U, {"pq_public_key": K2["key_id"]}) is None, "the entry is gone")
    own_r1, _ = owner_count("U5", U, R)
    expect("U5", own_r1 == own_r0 - 1, f"owner's OwnerCount -1 ({own_r0}->{own_r1})")
    _, seq_r = balance("U5", U, R)
    cur = int(rpc("U5", "ledger_current", {}, U)["ledger_current_index"])
    i2 = sdk("U5", T, "uov-sign", K2["seed"], json.dumps(dict(txr, Sequence=seq_r, LastLedgerSequence=cur + 3)))
    _, got_i2, _ = refused("U5", U, i2["tx_blob"], "a payment by the deleted key's reference", R, expect_result="terNO_PQ_KEY")
    _, seq_a = balance("U5", U, A["address"])
    own_a0, _ = owner_count("U5", U, A["address"])
    da = sdk("U5", T, "uov-pqdelete", A["seed"], "uov", delf(A["address"], seq_a), A["key_id"])
    expect("U5", da["signing_pub_key"] == A["reference"], "SDK: A deletes its own entry, signing by that very key's F1")
    submit_ok("U5", U, da["tx_blob"], "A deletes its own key's entry")
    tx_validated("U5", U, da["hash"], full=da["tx_blob"])
    own_a1, _ = owner_count("U5", U, A["address"])
    expect("U5", entry("U5", U, {"pq_public_key": A["key_id"]}) is None and own_a1 == own_a0 - 1,
           f"A's entry is gone, OwnerCount {own_a0}->{own_a1}")
    _, seq_a = balance("U5", U, A["address"])
    cur = int(rpc("U5", "ledger_current", {}, U)["ledger_current_index"])
    lock = sdk("U5", T, "uov-sign", A["seed"], json.dumps(dict(txg, Sequence=seq_a, LastLedgerSequence=cur + 3)))
    _, got_lock, _ = refused("U5", U, lock["tx_blob"], "A's payment while its key is unpublished", A["address"],
                             expect_result="terNO_PQ_KEY")
    while int(rpc("U5", "ledger_current", {}, U)["ledger_current_index"]) <= cur + 4:   # let it expire
        accept("U5", U)
    lk = rpc("U5", "tx", {"transaction": lock["hash"]}, U)
    expect("U5", lk.get("validated") is not True, "the held payment expired unapplied (LastLedgerSequence passed)")
    _, seq_a = balance("U5", U, A["address"])
    pa2 = sdk("U5", T, "uov-pqkeyset-a", A["seed"], pqf(A["address"], seq_a, fee))
    submit_ok("U5", U, pa2["tx_blob"], "A publishes its key again, proof (a)")
    tx_validated("U5", U, pa2["hash"], full=pa2["tx_blob"])
    node_a = entry("U5", U, {"pq_public_key": A["key_id"]})
    expect("U5", node_a is not None and node_a.get("Owner") == A["address"], "A's entry is back")
    _, seq_a = balance("U5", U, A["address"])
    back = sdk("U5", T, "uov-sign", A["seed"], json.dumps(dict(txg, Sequence=seq_a)))
    submit_ok("U5", U, back["tx_blob"], "A pays again by F1")
    tx_validated("U5", U, back["hash"], full=back["tx_blob"])
    check("U5", "Delete by PQKeyID: non-owner refused, owner deletes, the reference stops; an account's own key deleted and published again",
          f"{A['address']} deleting {R}'s entry → tecNO_PERMISSION (in a ledger); {R} deletes it: {dr['hash']} "
          f"tesSUCCESS, entry gone, OwnerCount {own_r0}->{own_r1}; then a payment by K2's reference → {got_i2}. "
          f"{A['address']} deletes its own entry signing by it ({da['hash']} tesSUCCESS); its next payment → {got_lock}, "
          f"expired unapplied; proof (a) publishes it again ({pa2['hash']}), and the payment {back['hash']} applies")

    # ---- U6. on-chain manifests with UOV keys
    MK, SK = xrpld_made[2], sdk("U6", T, "uov-keygen")
    mf = sdk("U6", T, "uov-manifest", MK["seed"], "uov", SK["seed"], "1")
    want_fee = base_fee * (100 + 10 * mf["manifest_len"])
    expect("U6", mf["verify"] and mf["manifest_len"] == 93_474, f"SDK: a UOV + UOV manifest of 93,474 bytes that verifies (got {mf['manifest_len']})")
    expect("U6", mf["master_key_name"] == MK["validator_reference"] and mf["signing_key_name"] == SK["validator_reference"],
           "xrpld names each UOV key by its F2 reference")
    expect("U6", mf["fee_at_base_10"] == 9_348_400 and (base_fee != 10 or want_fee == 9_348_400),
           f"fee base x (100 + 10 x 93,474) = {want_fee} drops (the SDK: 9,348,400 at base 10)")
    MA = mf["master_account"]
    fund("U6", U, MA, 1000 * XRP)
    raw = mf["manifest"]
    bad_m = raw[:-20] + f"{int(raw[-20:-18], 16) ^ 1:02X}" + raw[-18:]   # a byte of the master's signature
    rbad = rpc("U6", "submit", {"manifest": bad_m}, U)
    expect("U6", rbad.get("engine_result") != "tesSUCCESS" and rbad.get("error"),
           f"a manifest with one MasterSignature byte flipped is refused (got {json.dumps(rbad)[:300]})")
    expect("U6", entry("U6", U, {"manifest_entry": {"public_key": MK["validator_reference"]}}) is None, "nothing written for it")
    env_short = sdk("U6", T, "uov-envelope", raw, str(want_fee - 1))
    _, got_env, msg_env = refused("U6", U, env_short["tx_blob"], "the SDK's envelope one drop under the canonical fee", MA)
    expect("U6", entry("U6", U, {"manifest_entry": {"public_key": MK["validator_reference"]}}) is None, "nothing written for it")
    env_ok = sdk("U6", T, "uov-envelope", raw, str(want_fee))
    bal0, _ = balance("U6", U, MA)
    rk = rpc("U6", "submit", {"manifest": raw}, U)
    expect("U6", rk.get("engine_result") == "tesSUCCESS", f"submit manifest tesSUCCESS (got {json.dumps(rk)[:400]})")
    env = rk["tx_json"]
    expect("U6", env["TransactionType"] == "SetManifest" and env["Account"] == MA and env.get("Sequence") == 0
           and env.get("SigningPubKey", "") == "" and env.get("TxnSignature", "") == "" and int(env["Fee"]) == want_fee
           and int(env.get("NetworkID", 0)) == ALPHANET_NETWORK,
           f"the envelope: SetManifest from the master's F2 account, Sequence 0, empty SigningPubKey and TxnSignature, "
           f"NetworkID {ALPHANET_NETWORK}, Fee {want_fee} (got {json.dumps({k: v for k, v in env.items() if k != 'Manifest'})[:300]})")
    expect("U6", env["hash"] == env_ok["hash"] and str(rk.get("tx_blob", "")).upper() == env_ok["tx_blob"],
           "xrpld's envelope = the SDK's canonical envelope, byte for byte")
    accept("U6", U)
    tx_validated("U6", U, env["hash"], full=rk.get("tx_blob"))
    m1 = entry("U6", U, {"manifest_entry": {"public_key": MK["validator_reference"]}})
    m2 = entry("U6", U, {"manifest_entry": {"public_key": SK["validator_reference"]}})
    expect("U6", m1 is not None and m2 is not None, "both Manifest copies exist, found by their F2 references")
    expect("U6", m1.get("index", "").upper() == mf["master_entry_index"] and m2.get("index", "").upper() == mf["signing_entry_index"],
           "they sit at the SDK's keylet::manifest(F2) (space '&')")
    for m in (m1, m2):
        expect("U6", m.get("LedgerEntryType") == "Manifest" and m.get("PublicKey", "").upper() == MK["key_form"]
               and m.get("SigningPubKey", "").upper() == SK["key_form"] and m.get("Sequence") == 1 and m.get("Account") == MA,
               "each copy holds the full key forms (46,593 bytes each), the sequence and the account")
    expect("U6", m1.get("ManifestID", "").upper() == mf["signing_entry_index"] and m2.get("ManifestID", "").upper() == mf["master_entry_index"],
           "each copy's ManifestID names the other")
    for m in (m1, m2):
        rb = sdk("U6", T, "uov-manifest-entry", json.dumps(m))
        expect("U6", rb["manifest"] == raw and rb["verify"], "the SDK rebuilds the submitted manifest from the copy, byte for byte")
    own, data = owner_count("U6", U, MA)
    bal1 = int(data["Balance"])
    expect("U6", str(data.get("ManifestID", "")).upper() == mf["master_entry_index"] and own == 0,
           f"AccountRoot.ManifestID = the master copy; OwnerCount 0: no reserve on AlphaNet (got {data.get('ManifestID')}, {own})")
    expect("U6", bal0 - bal1 == want_fee, f"charged {want_fee} drops (got {bal0 - bal1})")
    rv = sdk("U6", T, "uov-revoke", MK["seed"], "uov")
    rv_fee = base_fee * (100 + 10 * rv["manifest_len"])
    expect("U6", rv["verify"] and rv["sequence"] == 4294967295 and rv["signing_public_key"] is None,
           f"SDK: the UOV master's revocation ({rv['manifest_len']} bytes) verifies")
    rr = rpc("U6", "submit", {"manifest": rv["manifest"]}, U)
    expect("U6", rr.get("engine_result") == "tesSUCCESS" and int(rr["tx_json"]["Fee"]) == rv_fee,
           f"the revocation applies at base x (100 + 10 x {rv['manifest_len']}) = {rv_fee} drops (got {json.dumps(rr)[:300]})")
    accept("U6", U)
    tx_validated("U6", U, rr["tx_json"]["hash"], full=rr.get("tx_blob"))
    m1r = entry("U6", U, {"manifest_entry": {"public_key": MK["validator_reference"]}})
    m2r = entry("U6", U, {"manifest_entry": {"public_key": SK["validator_reference"]}})
    expect("U6", m1r is not None and m1r.get("Sequence") == 4294967295 and "SigningPubKey" not in m1r
           and "ManifestID" not in m1r and m2r is None,
           "the revocation is stored once, at the master, with no signing key; the signing key's copy is gone")
    rbr = sdk("U6", T, "uov-manifest-entry", json.dumps(m1r))
    expect("U6", rbr["manifest"] == rv["manifest"], "the SDK rebuilds the revocation from the ledger")
    sizes = []
    for kind, lens in (("ed25519", (46_841,)), ("secp256k1", (46_847, 46_848, 46_849))):
        wk = rpc("U6", "wallet_propose", {"key_type": kind}, U)
        SKk = sdk("U6", T, "uov-keygen")
        mk = sdk("U6", T, "uov-manifest", wk["master_seed"], kind, SKk["seed"], "1")
        fk = base_fee * (100 + 10 * mk["manifest_len"])
        expect("U6", mk["verify"] and mk["manifest_len"] in lens and mk["master_account"] == wk["account_id"],
               f"SDK: a {kind} master + UOV signing manifest, {lens} bytes, paid by the master's own account (got {mk['manifest_len']})")
        fund("U6", U, wk["account_id"], 1000 * XRP)
        b0, _ = balance("U6", U, wk["account_id"])
        rk2 = rpc("U6", "submit", {"manifest": mk["manifest"]}, U)
        expect("U6", rk2.get("engine_result") == "tesSUCCESS" and int(rk2["tx_json"]["Fee"]) == fk,
               f"{kind} + UOV: tesSUCCESS at {fk} drops (got {json.dumps(rk2)[:300]})")
        accept("U6", U)
        tx_validated("U6", U, rk2["tx_json"]["hash"], full=rk2.get("tx_blob"))
        c1 = entry("U6", U, {"manifest_entry": {"public_key": mk["master_public_key"]}})
        c2 = entry("U6", U, {"manifest_entry": {"public_key": SKk["validator_reference"]}})
        expect("U6", c1 is not None and c2 is not None and c1.get("index", "").upper() == mk["master_entry_index"]
               and c2.get("index", "").upper() == mk["signing_entry_index"] and c2.get("SigningPubKey", "").upper() == SKk["key_form"],
               f"{kind} + UOV: both copies, at the SDK's keylets (the {kind} key, the UOV key's F2)")
        b1, _ = balance("U6", U, wk["account_id"])
        expect("U6", b0 - b1 == fk, f"{kind} + UOV: charged {fk} (got {b0 - b1})")
        sizes.append(f"{kind} + UOV {mk['manifest_len']} bytes, fee {fk}, {rk2['tx_json']['hash']}")
    check("U6", "submit {manifest}: UOV validator manifests on the ledger, the fee base x (100 + 10 x bytes)",
          f"UOV + UOV manifest, {mf['manifest_len']} bytes, master {MK['validator_reference'][:10]}… (account {MA}): "
          f"a forged copy → {rbad.get('error')}: {rbad.get('error_message')}; the SDK's envelope at {want_fee - 1} drops → "
          f"{got_env}: {msg_env}; submit → SetManifest {env['hash']} tesSUCCESS = the SDK's envelope byte for byte, "
          f"fee {want_fee}, Sequence 0, NetworkID {ALPHANET_NETWORK}; copies at {mf['master_entry_index'][:16]}… and "
          f"{mf['signing_entry_index'][:16]}… with the full key forms, each naming the other, each rebuilding the "
          f"manifest in the SDK; AccountRoot.ManifestID set, OwnerCount 0; the revocation ({rv['manifest_len']} bytes, "
          f"fee {rv_fee}, {rr['tx_json']['hash']}) leaves one copy at the master; " + "; ".join(sizes))

    # ---- U7. every ledger of the run in the SDK
    last = int(rpc("U7", "ledger", {"ledger_index": "validated"}, U)["ledger_index"])
    keep, n_ledgers, n_txs, types = [], 0, 0, set()
    tmp = tempfile.mkdtemp(prefix="referee-ledgers-")
    for i in range(2, last + 1):
        lg = rpc("U7", "ledger", {"ledger_index": i, "binary": True, "transactions": True, "expand": True,
                                  "api_version": 2}, U)
        if not lg.get("ledger", {}).get("transactions"):
            continue
        path = os.path.join(tmp, f"ledger-{i}.json")
        with open(path, "w") as fh:
            json.dump(lg, fh)
        vr = sdk("U7", T, "uov-ledger-verify", path)
        expect("U7", vr.get("verified") and all(t["blob_hashes_to_id"] for t in vr["transactions"]),
               f"ledger {i}: the SDK rebuilds its hashes, every blob hashes to its ID")
        n_ledgers += 1
        n_txs += len(vr["transactions"])
        types |= {t["type"] for t in vr["transactions"]}
        keep.append(lg)
    if ledgers_out:
        with open(ledgers_out, "w") as fh:
            json.dump({"source": "xrpld xrplf/alphanet-uov-falcon @8b755aec22, standalone referee, `ledger` binary expand "
                                 "api_version 2", "ledgers": keep}, fh)
    check("U7", "Every ledger of the run hashes in the SDK under AlphaNet's numbers (verify_ledger_response)",
          f"{n_ledgers} ledgers with transactions, {n_txs} transactions ({', '.join(sorted(types))}): each header "
          f"hashes to its ledger_hash and the transactions with their metadata rebuild its transaction_hash in the "
          f"SDK; every blob hashes to its ID")


# ---- the Falcon suite (--falcon): XRPLF xrplf/alphanet-uov-falcon @8b755aec22, AlphaNet's numbers -------------------
FALCON_KEY_LEN, FALCON_SIG_LEN, FALCON_SECRET_LEN, FALCON_TOKEN_LEN = 897, 666, 1281, 1232
# rippled's seeded vector (Falcon.cpp; the xrpl.js fixture's seed): seed 00..0F
FALCON_VEC_SEED_HEX = "000102030405060708090A0B0C0D0E0F"
FALCON_VEC_KEY_HASH = "0415C929CDCA57C24F0B33C35A9B21D51EB7F524C196ED2457DA2475C823A0DE"
FALCON_VEC_ADDRESS = "rEhdoydvjTGJ5L3UQE2vn9Du2nQDNt1gtK"
FALCON_DOMAIN = "falcon-referee.example"   # 22 bytes, as long as each AlphaNet validator's domain
FALCON_MANIFEST_LENS = {"falcon": (3_144,), "falcon+domain": (3_168,), "secp256k1": (1_682, 1_683, 1_684),
                        "ed25519": (1_676,), "falcon+uov": (48_309,)}   # spec E4; the SDK's falcon_alphanet tests


def text_sha256(s):
    return hashlib.sha256(str(s).encode()).hexdigest().upper()


def falcon_checks(U, T, ledgers_out):
    # ---- F0. the referee: amendments, network
    si = rpc("F0", "server_info", {}, U)["info"]
    expect("F0", si.get("peers", 0) == 0, "0 peers")
    NET[0] = int(si.get("network_id") or 0)
    expect("F0", NET[0] == ALPHANET_NETWORK, f"network_id {ALPHANET_NETWORK}, AlphaNet's (got {NET[0]})")
    for name, fid in UOV_AMENDMENTS.items():
        v = rpc("F0", "feature", {"feature": name}, U).get(fid) or {}
        expect("F0", v.get("name") == name and v.get("enabled") is True,
               f"feature {name} ({fid[:8]}…) enabled (got {json.dumps(v)[:200]})")
    WS["on"], _ = feature_enabled("F0", U, "WitnessSeparation")
    WS["ocm"] = True
    expect("F0", not WS["on"], "no WitnessSeparation (AlphaNet's build has none)")
    st = rpc("F0", "server_state", {}, U)["state"]["validated_ledger"]
    base_fee, reserve = int(st["base_fee"]), int(st["reserve_base"])
    check("F0", "The referee: AlphaNet's post-quantum amendments and network",
          f"build_version {si.get('build_version')}; peers 0; network_id {NET[0]}; enabled: "
          f"{', '.join(UOV_AMENDMENTS)}; no WitnessSeparation; base fee {base_fee}, reserve {reserve}")

    # ---- F1. key derivation, both ways
    def same_keys(K, wp, vc, who):
        expect("F1", wp.get("key_type") == "falcon" and wp.get("account_id") == K["address"],
               f"{who}: wallet_propose(falcon) gives the SDK's address {K['address']}")
        expect("F1", str(wp.get("public_key_hex", "")).upper() == K["public_key"] and K["public_key_len"] == FALCON_KEY_LEN
               and K["public_key"].startswith("09"), f"{who}: public_key_hex = the SDK's 897-byte key (header 09)")
        expect("F1", wp.get("public_key") == K["account_public"] and len(K["account_public"]) == FALCON_TOKEN_LEN
               and K["account_public"].startswith("ht"), f"{who}: public_key = the SDK's ht… token (1,232 characters)")
        expect("F1", vc.get("key_type") == "falcon" and vc.get("validation_public_key") == K["node_public"]
               and len(K["node_public"]) == FALCON_TOKEN_LEN and K["node_public"].startswith("hf"),
               f"{who}: validation_create(falcon) gives the SDK's hf… token (1,232 characters)")
        expect("F1", text_sha256(vc.get("validation_private_key", "")) == K["node_private_sha256"]
               and K["private_key_len"] == FALCON_SECRET_LEN and str(vc.get("validation_private_key", "")).startswith("L9"),
               f"{who}: validation_create's L9… secret = the SDK's token of its 1,281-byte secret key (compared by SHA-256)")

    sdk_made, xrpld_made = [], []
    for _ in range(6):
        K = sdk("F1", T, "falcon-keygen")
        same_keys(K, rpc("F1", "wallet_propose", {"seed": K["seed"], "key_type": "falcon"}, U),
                  rpc("F1", "validation_create", {"secret": K["seed"], "key_type": "falcon"}, U), "SDK seed")
        sdk_made.append(K)
    for _ in range(3):
        wp = rpc("F1", "wallet_propose", {"key_type": "falcon"}, U)
        K = sdk("F1", T, "falcon-derive", wp["master_seed"])
        same_keys(K, wp, rpc("F1", "validation_create", {"secret": wp["master_seed"], "key_type": "falcon"}, U),
                  "xrpld seed")
        xrpld_made.append(K)
    wv = rpc("F1", "wallet_propose", {"seed_hex": FALCON_VEC_SEED_HEX, "key_type": "falcon"}, U)
    K = sdk("F1", T, "falcon-derive", wv["master_seed"])
    same_keys(K, wv, rpc("F1", "validation_create", {"secret": wv["master_seed"], "key_type": "falcon"}, U),
              "rippled's seeded vector")
    expect("F1", K["seed_hex"] == FALCON_VEC_SEED_HEX and K["public_key_hash"] == FALCON_VEC_KEY_HASH
           and K["address"] == FALCON_VEC_ADDRESS, "the seeded vector: seed 00..0F, key hash 0415C929…A0DE, "
           f"{FALCON_VEC_ADDRESS}, as rippled and xrpl.js publish")
    check("F1", "wallet_propose and validation_create (key_type falcon) give the SDK's keys",
          f"{len(sdk_made)} SDK seeds, {len(xrpld_made)} xrpld seeds and rippled's seeded vector (key hash "
          f"{FALCON_VEC_KEY_HASH[:8]}…, {FALCON_VEC_ADDRESS}): address, the 897-byte key (header 09), the ht… and hf… "
          f"tokens (1,232 characters) and the L9… secret token (by SHA-256) equal on both sides")

    # ---- F2. Falcon-signed payments
    A, D, B, MK = sdk_made[0], sdk_made[1], sdk_made[2], sdk_made[3]
    X = xrpld_made[0]
    fund("F2", U, A["address"], 1000 * XRP)
    fund("F2", U, D["address"], 1000 * XRP)
    bal_a0, seq_a = balance("F2", U, A["address"])
    bal_d0, _ = balance("F2", U, D["address"])
    pay = lambda src, dst, xrp, seq, fee=None: {"TransactionType": "Payment", "Account": src, "Destination": dst,
                                                "Amount": str(xrp * XRP), "Fee": str(fee or base_fee),
                                                "Sequence": seq, "Flags": 0, **net()}
    s1 = sdk("F2", T, "falcon-sign", A["seed"], json.dumps(pay(A["address"], D["address"], 10, seq_a)))
    expect("F2", s1["verify"] is True and s1["signature_len"] == FALCON_SIG_LEN and s1["numbering"] == "alphanet"
           and s1["signing_pub_key"] == A["public_key"], "SDK: an 897-byte SigningPubKey, a 666-byte signature that "
           "verifies, encoded under AlphaNet's numbers")
    r1 = submit_ok("F2", U, s1["tx_blob"], "Falcon payment signed by the SDK, base fee")
    expect("F2", r1["tx_json"]["hash"] == s1["hash"], "xrpld's ID of the payment = the SDK's")
    tx_validated("F2", U, s1["hash"], full=s1["tx_blob"])
    bal_a1, seq_a1 = balance("F2", U, A["address"])
    bal_d1, _ = balance("F2", U, D["address"])
    expect("F2", bal_a1 == bal_a0 - 10 * XRP - base_fee and seq_a1 == seq_a + 1 and bal_d1 == bal_d0 + 10 * XRP,
           f"sender −10 XRP −{base_fee} drops (the base fee: Falcon adds none), Sequence +1; destination +10 XRP")
    stream = hashlib.shake_256(b"xrpl-pq-lab falcon referee F2").hexdigest(88).upper()
    tx2 = pay(A["address"], D["address"], 2, seq_a1)
    ra = sdk("F2", T, "falcon-sign", "--random", stream, A["seed"], json.dumps(tx2))
    rb = sdk("F2", T, "falcon-sign", "--random", stream, A["seed"], json.dumps(tx2))
    rc = sdk("F2", T, "falcon-sign", A["seed"], json.dumps(tx2))
    expect("F2", ra["tx_blob"] == rb["tx_blob"] and ra["random_used"] == 88 and ra["random_left"] == 0
           and ra["tx_json"]["TxnSignature"][2:82] == stream[:80],
           "SDK: the same --random stream gives the same signature byte for byte (88 bytes drawn; its first 40 are "
           "the nonce after the 0x39 header)")
    expect("F2", rc["tx_blob"] != ra["tx_blob"] and rc["verify"] is True and ra["verify"] is True,
           "SDK: the operating system's randomness gives another signature of the same payment; both verify")
    submit_ok("F2", U, ra["tx_blob"], "the payment signed from the --random stream")
    tx_validated("F2", U, ra["hash"], full=ra["tx_blob"])
    fund("F2", U, X["address"], 1000 * XRP)
    _, seq_x = balance("F2", U, X["address"])
    tx3 = pay(X["address"], D["address"], 7, seq_x)
    r3 = rpc("F2", "sign", {"tx_json": tx3, "seed": X["seed"], "key_type": "falcon"}, U)
    expect("F2", "tx_blob" in r3, f"xrpld sign (key_type falcon) returns a blob (got {json.dumps(r3)[:300]})")
    v3 = sdk("F2", T, "falcon-verify", r3["tx_blob"])
    expect("F2", v3["verify"] is True and v3["is_falcon_key"] and v3["signature_len"] == FALCON_SIG_LEN
           and v3["tx_json"]["SigningPubKey"] == X["public_key"],
           "SDK verifies xrpld's 666-byte Falcon signature, by the key it derives from xrpld's seed")
    expect("F2", v3["reencodes_to_same_blob"] and v3["hash"] == r3["tx_json"]["hash"],
           "SDK decode → encode = xrpld's blob, same ID")
    fx = sdk("F2", T, "falcon-forge", r3["tx_blob"], "flip")
    expect("F2", fx["sdk_verify"] is False, "SDK: xrpld's blob with one signature bit flipped does not verify")
    submit_ok("F2", U, r3["tx_blob"], "the xrpld-signed Falcon payment")
    tx_validated("F2", U, r3["tx_json"]["hash"], full=r3["tx_blob"])
    check("F2", "Falcon payments: the SDK's (base fee) and xrpld's, both verified the other way, applied",
          f"SDK-signed {s1['hash']}: tesSUCCESS, xrpld's ID = the SDK's, the ledger holds the SDK's blob, charged "
          f"10 XRP + {base_fee} drops; from a fixed --random stream {ra['hash']}: the same bytes twice, the OS's "
          f"randomness another signature, applied; xrpld `sign` (key_type falcon, its own seed) "
          f"{r3['tx_json']['hash']}: the SDK verifies it, re-encodes it byte for byte, refuses it with a bit flipped; applied")

    # ---- F3. multi-sign: Falcon with secp256k1, ML-DSA-44 (raw) and UOV (F1)
    wpm = rpc("F3", "wallet_propose", {"key_type": "secp256k1"}, U)
    M = wpm["account_id"]
    fund("F3", U, M, 1000 * XRP)
    wps = rpc("F3", "wallet_propose", {"key_type": "secp256k1"}, U)
    E = sdk("F3", T, "keygen")
    Q = sdk("F3", T, "uov-keygen")
    fund("F3", U, Q["address"], 1000 * XRP)
    fee_q = base_fee + UOV_FORM_LEN
    _, seq_q = balance("F3", U, Q["address"])
    pq = sdk("F3", T, "uov-pqkeyset-a", Q["seed"], json.dumps(
        {"Account": Q["address"], "Sequence": seq_q, "Fee": str(fee_q), "Flags": 0, **net()}))
    submit_ok("F3", U, pq["tx_blob"], "PQKeySet publishing the UOV signer's key")
    tx_validated("F3", U, pq["hash"], full=pq["tx_blob"])
    node_q = entry("F3", U, {"pq_public_key": Q["key_id"]})
    expect("F3", node_q is not None and node_q.get("Owner") == Q["address"], "the UOV signer's PQPublicKey entry")
    signers = [A["address"], wps["account_id"], E["address"], Q["address"]]
    rsl = rpc("F3", "submit", {"secret": wpm["master_seed"], "tx_json": {
        "TransactionType": "SignerListSet", "Account": M, "SignerQuorum": 4,
        "SignerEntries": [{"SignerEntry": {"Account": a, "SignerWeight": 1}} for a in signers]}}, U)
    expect("F3", rsl.get("engine_result") == "tesSUCCESS",
           f"SignerListSet [Falcon, secp256k1, ML-DSA-44, UOV], quorum 4 (got {rsl.get('engine_result')})")
    accept("F3", U)
    tx_validated("F3", U, rsl["tx_json"]["hash"])
    bal_m0, seq_m = balance("F3", U, M)
    bal_d2, _ = balance("F3", U, D["address"])
    specs = [f"{A['seed']}:falcon", f"{wps['master_seed']}:secp256k1", f"{E['seed']}:dilithium", f"{Q['seed']}:uov"]
    fee_ms = base_fee * (1 + len(specs))
    ms = sdk("F3", T, "falcon-multisign", json.dumps(dict(pay(M, D["address"], 3, seq_m, fee_ms))), *specs)
    kinds = sorted(len(e["Signer"]["SigningPubKey"]) // 2 for e in ms["tx_json"]["Signers"])
    expect("F3", kinds == [21, 33, FALCON_KEY_LEN, 1312] and ms["check_with_own_key"] == "Valid",
           f"SDK: four Signers (a 21-byte F1 reference, a 33-byte secp256k1 key, the 897-byte Falcon key, the "
           f"1,312-byte ML-DSA-44 key), valid once the UOV key is known (got {kinds}, {ms['check_with_own_key']})")
    vq = sdk("F3", T, "uov-verify", ms["tx_blob"], json.dumps(node_q))
    expect("F3", vq["check"] == "Valid", "SDK verifies the multi-signed blob with xrpld's own PQPublicKey entry")
    rm = submit_ok("F3", U, ms["tx_blob"], "the four-signer payment, one blob from the SDK")
    expect("F3", rm["tx_json"]["hash"] == ms["hash"], "xrpld's ID = the SDK's")
    tx_validated("F3", U, ms["hash"], full=ms["tx_blob"])
    bal_m1, seq_m1 = balance("F3", U, M)
    expect("F3", bal_m1 == bal_m0 - 3 * XRP - fee_ms, f"the account paid 3 XRP + {fee_ms} drops (base x 5)")
    ms2 = sdk("F3", T, "falcon-multisign", json.dumps(pay(M, D["address"], 4, seq_m1, fee_ms)), *specs)
    tx5 = dict(pay(M, D["address"], 4, seq_m1, fee_ms), SigningPubKey="", Signers=ms2["tx_json"]["Signers"])
    r5 = rpc("F3", "submit_multisigned", {"tx_json": tx5}, U)
    expect("F3", r5.get("engine_result") == "tesSUCCESS" and r5["tx_json"]["hash"] == ms2["hash"],
           f"submit_multisigned with the same four kinds of Signers: tesSUCCESS, the SDK's ID (got {json.dumps(r5)[:300]})")
    accept("F3", U)
    tx_validated("F3", U, ms2["hash"], full=r5.get("tx_blob"))
    bal_d3, _ = balance("F3", U, D["address"])
    expect("F3", bal_d3 == bal_d2 + 7 * XRP, "destination +3 XRP and +4 XRP")
    check("F3", "Multi-sign: Falcon, secp256k1, ML-DSA-44 and UOV signers on one transaction",
          f"{M} SignerList [{', '.join(signers)}], quorum 4; one blob from the SDK {ms['hash']}: tesSUCCESS (fee "
          f"{fee_ms}), the SDK verifies it with xrpld's UOV entry; the same Signers through submit_multisigned "
          f"{ms2['hash']}: tesSUCCESS, the SDK's ID")

    # ---- F4. Batch: Falcon outer signature, Falcon and ML-DSA-44 BatchSigners
    fund("F4", U, B["address"], 1000 * XRP)
    fund("F4", U, E["address"], 1000 * XRP)
    _, seq_a = balance("F4", U, A["address"])
    _, seq_b = balance("F4", U, B["address"])
    _, seq_e = balance("F4", U, E["address"])
    bal_d4, _ = balance("F4", U, D["address"])
    inner = lambda src, seq: {"RawTransaction": {"TransactionType": "Payment", "Account": src, "Destination": D["address"],
                                                 "Amount": str(XRP), "Sequence": seq, "Fee": "0", "SigningPubKey": "",
                                                 "Flags": TF_INNER_BATCH_TXN, **net()}}
    outer = {"TransactionType": "Batch", "Account": A["address"], "Sequence": seq_a, "Flags": TF_ALL_OR_NOTHING,
             "Fee": str(base_fee * (2 + 3 + 2)), **net(),
             "RawTransactions": [inner(A["address"], seq_a + 1), inner(B["address"], seq_b), inner(E["address"], seq_e)]}
    bt = sdk("F4", T, "falcon-batch", A["seed"], "falcon", json.dumps(outer),
             f"{B['seed']}:falcon:{B['address']}", f"{E['seed']}:dilithium:{E['address']}")
    bsk = {e["BatchSigner"]["Account"]: len(e["BatchSigner"]["SigningPubKey"]) // 2 for e in bt["tx_json"]["BatchSigners"]}
    expect("F4", bt["verify"] is True and bt["batch_signers_verify"] is True and bt["signing_pub_key"] == A["public_key"]
           and bsk == {B["address"]: FALCON_KEY_LEN, E["address"]: 1312},
           f"SDK: the outer Falcon signature and both BatchSigners (Falcon 897 bytes, ML-DSA-44 1,312) verify (got {bsk})")
    expect("F4", [i["hash"] for i in bt["inner_transactions"]] == bt["inner_transaction_ids"],
           "SDK: the inner transactions' IDs two ways agree")
    submit_ok("F4", U, bt["tx_blob"], "Batch signed with Falcon, a Falcon and an ML-DSA-44 BatchSigner")
    tx_validated("F4", U, bt["hash"], full=bt["tx_blob"])
    for i in bt["inner_transactions"]:
        tx_validated("F4", U, i["hash"])
    bal_d5, _ = balance("F4", U, D["address"])
    expect("F4", bal_d5 == bal_d4 + 3 * XRP, "the three inner payments applied: destination +3 XRP")
    check("F4", "Batch: a Falcon outer signature, Falcon and ML-DSA-44 BatchSigners",
          f"Batch {bt['hash']} (all or nothing, fee {base_fee * 7}) from {A['address']}, BatchSigners {B['address']} "
          f"(Falcon) and {E['address']} (ML-DSA-44): tesSUCCESS; inner "
          f"{', '.join(i['hash'][:16] + '…' for i in bt['inner_transactions'])} tesSUCCESS")

    # ---- F5. a payment channel with a Falcon key
    _, seq_a = balance("F5", U, A["address"])
    pc = sdk("F5", T, "falcon-sign", A["seed"], json.dumps({
        "TransactionType": "PaymentChannelCreate", "Account": A["address"], "Destination": D["address"],
        "Amount": str(10 * XRP), "SettleDelay": 86400, "PublicKey": A["public_key"], "Fee": str(base_fee),
        "Sequence": seq_a, "Flags": 0, **net()}))
    submit_ok("F5", U, pc["tx_blob"], "PaymentChannelCreate with the 897-byte Falcon PublicKey")
    tc, _ = tx_validated("F5", U, pc["hash"], full=pc["tx_blob"])
    chan = next((n["CreatedNode"]["LedgerIndex"] for n in tc["meta"]["AffectedNodes"]
                 if n.get("CreatedNode", {}).get("LedgerEntryType") == "PayChannel"), None)
    expect("F5", chan is not None, "the metadata creates a PayChannel")
    node_c = entry("F5", U, {"payment_channel": chan})
    expect("F5", node_c is not None and str(node_c.get("PublicKey", "")).upper() == A["public_key"],
           "the channel holds the 897-byte Falcon key")
    cl = sdk("F5", T, "falcon-claim", A["seed"], chan, str(3 * XRP))
    expect("F5", cl["verify"] is True and cl["signature_len"] == FALCON_SIG_LEN, "SDK: a 666-byte claim signature that verifies")
    cv = rpc("F5", "channel_verify", {"channel_id": chan, "amount": str(3 * XRP), "public_key": A["public_key"],
                                      "signature": cl["signature"]}, U)
    expect("F5", cv.get("signature_verified") is True, f"xrpld channel_verify: the SDK's claim signature verifies (got {json.dumps(cv)[:300]})")
    bad_sig = cl["signature"][:666] + f"{int(cl['signature'][666:668], 16) ^ 1:02X}" + cl["signature"][668:]
    cvb = rpc("F5", "channel_verify", {"channel_id": chan, "amount": str(3 * XRP), "public_key": A["public_key"],
                                       "signature": bad_sig}, U)
    expect("F5", cvb.get("signature_verified") is not True, "xrpld channel_verify: the claim signature with one byte flipped does not")
    _, seq_d = balance("F5", U, D["address"])
    claim = lambda sig, seq: {"TransactionType": "PaymentChannelClaim", "Account": D["address"], "Channel": chan,
                              "Balance": str(3 * XRP), "Amount": str(3 * XRP), "Signature": sig,
                              "PublicKey": A["public_key"], "Fee": str(base_fee), "Sequence": seq, "Flags": 0, **net()}
    cb = sdk("F5", T, "falcon-sign", D["seed"], json.dumps(claim(bad_sig, seq_d)))
    _, got_c, msg_c = refused("F5", U, cb["tx_blob"], "a claim with one claim-signature byte flipped", D["address"])
    expect("F5", int(entry("F5", U, {"payment_channel": chan}).get("Balance", 0)) == 0, "the channel paid nothing")
    bal_d6, _ = balance("F5", U, D["address"])
    cg = sdk("F5", T, "falcon-sign", D["seed"], json.dumps(claim(cl["signature"], seq_d)))
    submit_ok("F5", U, cg["tx_blob"], "PaymentChannelClaim with the SDK's Falcon claim signature")
    tx_validated("F5", U, cg["hash"], full=cg["tx_blob"])
    bal_d7, _ = balance("F5", U, D["address"])
    node_c2 = entry("F5", U, {"payment_channel": chan})
    expect("F5", int(node_c2.get("Balance", 0)) == 3 * XRP and bal_d7 == bal_d6 + 3 * XRP - base_fee,
           "the channel's Balance is 3 XRP; the destination +3 XRP less its fee")
    check("F5", "A payment channel with a Falcon key: claim signature checked both ways, a forged claim refused",
          f"PaymentChannelCreate {pc['hash']} (PublicKey the 897-byte Falcon key) → channel {chan[:16]}…; the SDK's "
          f"666-byte claim signature: xrpld channel_verify true, with a byte flipped false; the claim with the flipped "
          f"signature → {got_c}: {msg_c}, nothing changed; the claim {cg['hash']} → tesSUCCESS, channel Balance 3 XRP")

    # ---- F6. forged Falcon signatures
    _, seq_a = balance("F6", U, A["address"])
    txf = pay(A["address"], D["address"], 1, seq_a)
    g = None
    for _ in range(8):   # a signature that ends in padding, so the unpadded and nonzero-padding forgeries exist
        g = sdk("F6", T, "falcon-sign", A["seed"], json.dumps(txf))
        if g["tx_json"]["TxnSignature"].endswith("00"):
            break
    expect("F6", g["tx_json"]["TxnSignature"].endswith("00"), "a genuine signature with zero padding at its end")
    forged = []
    for kind in ("flip", "unpadded", "nonzero-padding", "header"):
        fg = sdk("F6", T, "falcon-forge", g["tx_blob"], kind)
        expect("F6", fg["sdk_verify"] is not True and fg["hash"] != g["hash"],
               f"SDK: the {kind} forgery does not verify (got {fg['sdk_verify']})")
        _, got, msg = refused("F6", U, fg["tx_blob"], f"Falcon signature forged ({kind})", A["address"])
        forged.append((kind, fg["signature_len"], got, msg, fg["hash"]))
    submit_ok("F6", U, g["tx_blob"], "the genuine payment, after its four forgeries")
    tx_validated("F6", U, g["hash"], full=g["tx_blob"])
    check("F6", "Forged Falcon signatures (flip, unpadded, nonzero padding, header) are refused and change nothing",
          "; ".join(f"{k} ({n} bytes) → {got}: {msg}" for k, n, got, msg, _ in forged)
          + f"; each changed nothing; the genuine payment {g['hash']} then applied")

    # ---- F7. validator manifests with Falcon keys on the ledger (SetManifest 253)
    fee_of = lambda n: base_fee * (100 + 10 * n)
    SK = sdk("F7", T, "falcon-keygen")
    mf = sdk("F7", T, "falcon-manifest", MK["seed"], "falcon", SK["seed"], "1")
    want_fee = fee_of(mf["manifest_len"])
    expect("F7", mf["verify"] and mf["manifest_len"] in FALCON_MANIFEST_LENS["falcon"]
           and mf["master_public_key"] == MK["public_key"] and mf["signing_public_key"] == SK["public_key"]
           and mf["master_account"] == MK["address"],
           f"SDK: a Falcon + Falcon manifest of 3,144 bytes that verifies, paid by the master's account (got {mf['manifest_len']})")
    expect("F7", mf["fee_at_base_10"] == 315_400 and (base_fee != 10 or want_fee == 315_400),
           f"fee base x (100 + 10 x 3,144) = {want_fee} drops (the SDK: 315,400 at base 10)")
    MA = mf["master_account"]
    fund("F7", U, MA, 1000 * XRP)
    raw = mf["manifest"]
    at = len(raw) // 2 - 333                       # a byte in the middle of the MasterSignature (the last field)
    bad_m = raw[:2 * at] + f"{int(raw[2 * at:2 * at + 2], 16) ^ 1:02X}" + raw[2 * at + 2:]
    rbad = rpc("F7", "submit", {"manifest": bad_m}, U)
    expect("F7", rbad.get("engine_result") != "tesSUCCESS" and rbad.get("error"),
           f"a manifest with one MasterSignature byte flipped is refused (got {json.dumps(rbad)[:300]})")
    expect("F7", entry("F7", U, {"manifest_entry": {"public_key": MK["public_key"]}}) is None, "nothing written for it")
    env_short = sdk("F7", T, "uov-envelope", raw, str(want_fee - 1))
    _, got_env, msg_env = refused("F7", U, env_short["tx_blob"], "the SDK's envelope one drop under the canonical fee", MA)
    env_ok = sdk("F7", T, "uov-envelope", raw, str(want_fee))
    bal0, _ = balance("F7", U, MA)
    rk = rpc("F7", "submit", {"manifest": raw}, U)
    expect("F7", rk.get("engine_result") == "tesSUCCESS", f"submit manifest tesSUCCESS (got {json.dumps(rk)[:400]})")
    env = rk["tx_json"]
    expect("F7", env["TransactionType"] == "SetManifest" and env["Account"] == MA and env.get("Sequence") == 0
           and env.get("SigningPubKey", "") == "" and env.get("TxnSignature", "") == "" and int(env["Fee"]) == want_fee
           and int(env.get("NetworkID", 0)) == ALPHANET_NETWORK,
           f"the envelope: SetManifest from the Falcon master's account, Sequence 0, empty SigningPubKey and "
           f"TxnSignature, NetworkID {ALPHANET_NETWORK}, Fee {want_fee} "
           f"(got {json.dumps({k: v for k, v in env.items() if k != 'Manifest'})[:300]})")
    expect("F7", env["hash"] == env_ok["hash"] and str(rk.get("tx_blob", "")).upper() == env_ok["tx_blob"],
           "xrpld's envelope = the SDK's canonical envelope, byte for byte")
    accept("F7", U)
    tx_validated("F7", U, env["hash"], full=rk.get("tx_blob"))
    m1 = entry("F7", U, {"manifest_entry": {"public_key": MK["public_key"]}})
    m2 = entry("F7", U, {"manifest_entry": {"public_key": SK["public_key"]}})
    expect("F7", m1 is not None and m2 is not None, "both Manifest copies exist, found by the 897-byte keys")
    # falcon-manifest carries no NetworkID, so it reports its entry indexes under develop's numbering (space 'M');
    # uov-manifest-entry runs under AlphaNet's, where a Manifest entry is in space '&'.
    rbs = [sdk("F7", T, "uov-manifest-entry", json.dumps(m)) for m in (m1, m2)]
    for rb in rbs:
        expect("F7", rb["manifest"] == raw and rb["verify"], "the SDK rebuilds the submitted manifest from the copy, byte for byte")
    ix_m, ix_s = rbs[0]["master_entry_index"], rbs[0]["signing_entry_index"]
    expect("F7", m1.get("index", "").upper() == ix_m and m2.get("index", "").upper() == ix_s,
           "they sit at the SDK's keylet::manifest(key) under AlphaNet's numbers (space '&')")
    expect("F7", mf["master_entry_index"] != ix_m, "falcon-manifest's own answer names develop's keylet (space 'M'): "
           "it carries no NetworkID to choose AlphaNet's numbers")
    for m in (m1, m2):
        expect("F7", m.get("LedgerEntryType") == "Manifest" and m.get("PublicKey", "").upper() == MK["public_key"]
               and m.get("SigningPubKey", "").upper() == SK["public_key"] and m.get("Sequence") == 1 and m.get("Account") == MA,
               "each copy holds both 897-byte keys, the sequence and the account")
    expect("F7", m1.get("ManifestID", "").upper() == ix_s and m2.get("ManifestID", "").upper() == ix_m,
           "each copy's ManifestID names the other")
    own, data = owner_count("F7", U, MA)
    bal1 = int(data["Balance"])
    expect("F7", str(data.get("ManifestID", "")).upper() == ix_m and own == 0,
           f"AccountRoot.ManifestID = the master copy; OwnerCount 0 (got {data.get('ManifestID')}, {own})")
    expect("F7", bal0 - bal1 == want_fee, f"charged {want_fee} drops (got {bal0 - bal1})")
    rv = sdk("F7", T, "falcon-revoke", MK["seed"], "falcon")
    rv_fee = fee_of(rv["manifest_len"])
    expect("F7", rv["verify"] and rv["sequence"] == 4294967295 and rv["signing_public_key"] is None,
           f"SDK: the Falcon master's revocation ({rv['manifest_len']} bytes) verifies")
    b0, _ = balance("F7", U, MA)
    rr = rpc("F7", "submit", {"manifest": rv["manifest"]}, U)
    expect("F7", rr.get("engine_result") == "tesSUCCESS" and int(rr["tx_json"]["Fee"]) == rv_fee,
           f"the revocation applies at base x (100 + 10 x {rv['manifest_len']}) = {rv_fee} drops (got {json.dumps(rr)[:300]})")
    accept("F7", U)
    tx_validated("F7", U, rr["tx_json"]["hash"], full=rr.get("tx_blob"))
    m1r = entry("F7", U, {"manifest_entry": {"public_key": MK["public_key"]}})
    m2r = entry("F7", U, {"manifest_entry": {"public_key": SK["public_key"]}})
    expect("F7", m1r is not None and m1r.get("Sequence") == 4294967295 and "SigningPubKey" not in m1r and m2r is None,
           "the revocation is stored once, at the master, with no signing key; the signing key's copy is gone")
    expect("F7", sdk("F7", T, "uov-manifest-entry", json.dumps(m1r))["manifest"] == rv["manifest"],
           "the SDK rebuilds the revocation from the ledger")
    b1, _ = balance("F7", U, MA)
    expect("F7", b0 - b1 == rv_fee, f"the revocation charged {rv_fee} (got {b0 - b1})")
    sizes = []
    MK2, SK2, SKs, SKe, MK3 = (sdk_made[4], sdk_made[5], xrpld_made[1], xrpld_made[2],
                               sdk("F7", T, "falcon-keygen"))
    wsec = rpc("F7", "wallet_propose", {"key_type": "secp256k1"}, U)
    wed = rpc("F7", "wallet_propose", {"key_type": "ed25519"}, U)
    QS = sdk("F7", T, "uov-keygen")
    cases = [("falcon+domain", "Falcon + Falcon, 22-byte domain", ("falcon-manifest", MK2["seed"], "falcon", SK2["seed"], "1", FALCON_DOMAIN),
              MK2["public_key"], SK2["public_key"]),
             ("secp256k1", "secp256k1 + Falcon", ("falcon-manifest", wsec["master_seed"], "secp256k1", SKs["seed"], "1"),
              None, SKs["public_key"]),
             ("ed25519", "Ed25519 + Falcon", ("falcon-manifest", wed["master_seed"], "ed25519", SKe["seed"], "1"),
              None, SKe["public_key"]),
             ("falcon+uov", "Falcon + UOV", ("uov-manifest", MK3["seed"], "falcon", QS["seed"], "1"),
              MK3["public_key"], QS["validator_reference"])]
    for kind, what, cmd, master_name, signing_name in cases:
        mk = sdk("F7", T, *cmd)
        fk = fee_of(mk["manifest_len"])
        expect("F7", mk["verify"] and mk["manifest_len"] in FALCON_MANIFEST_LENS[kind],
               f"SDK: a {what} manifest of {FALCON_MANIFEST_LENS[kind]} bytes that verifies (got {mk['manifest_len']})")
        fund("F7", U, mk["master_account"], 1000 * XRP)
        b0, _ = balance("F7", U, mk["master_account"])
        rk2 = rpc("F7", "submit", {"manifest": mk["manifest"]}, U)
        expect("F7", rk2.get("engine_result") == "tesSUCCESS" and int(rk2["tx_json"]["Fee"]) == fk,
               f"{what}: tesSUCCESS at {fk} drops (got {json.dumps(rk2)[:300]})")
        accept("F7", U)
        tx_validated("F7", U, rk2["tx_json"]["hash"], full=rk2.get("tx_blob"))
        c1 = entry("F7", U, {"manifest_entry": {"public_key": master_name or mk["master_public_key"]}})
        c2 = entry("F7", U, {"manifest_entry": {"public_key": signing_name}})
        expect("F7", c1 is not None and c2 is not None, f"{what}: both copies exist")
        rc2 = sdk("F7", T, "uov-manifest-entry", json.dumps(c2))
        expect("F7", rc2["manifest"] == mk["manifest"] and rc2["verify"],
               f"{what}: the SDK rebuilds the manifest from the signing key's copy")
        expect("F7", c1.get("index", "").upper() == rc2["master_entry_index"]
               and c2.get("index", "").upper() == rc2["signing_entry_index"],
               f"{what}: both copies at the SDK's keylets under AlphaNet's numbers")
        b1, _ = balance("F7", U, mk["master_account"])
        expect("F7", b0 - b1 == fk, f"{what}: charged {fk} (got {b0 - b1})")
        sizes.append(f"{what} {mk['manifest_len']:,} bytes, fee {fk:,}, {rk2['tx_json']['hash']}")
    check("F7", "submit {manifest}: validator manifests with Falcon keys on the ledger, the fee base x (100 + 10 x bytes)",
          f"Falcon + Falcon manifest, {mf['manifest_len']:,} bytes, master {MK['address']}: a forged copy → "
          f"{rbad.get('error')}: {rbad.get('error_message')}; the SDK's envelope at {want_fee - 1} drops → {got_env}: "
          f"{msg_env}; submit → SetManifest {env['hash']} tesSUCCESS = the SDK's envelope byte for byte, fee {want_fee:,}, "
          f"Sequence 0, NetworkID {ALPHANET_NETWORK}; both copies at the SDK's keylets, each naming the other, each "
          f"rebuilding the manifest; AccountRoot.ManifestID set, OwnerCount 0; the revocation ({rv['manifest_len']:,} "
          f"bytes, fee {rv_fee:,}, {rr['tx_json']['hash']}) leaves one copy at the master; " + "; ".join(sizes))

    # ---- F8. every ledger of the run in the SDK; no refused blob in any of them
    refused_ids = {s["output"].get("hash", "").upper() for s in log
                   if s.get("kind") == LABELS[0] and isinstance(s.get("output"), dict) and s["command"][1] == "falcon-forge"}
    refused_ids |= {cb["hash"].upper(), env_short["hash"].upper()}   # the forged claim; the envelope one drop under
    last = int(rpc("F8", "ledger", {"ledger_index": "validated"}, U)["ledger_index"])
    keep, n_ledgers, n_txs, types, seen = [], 0, 0, set(), set()
    tmp = tempfile.mkdtemp(prefix="referee-ledgers-")
    for i in range(2, last + 1):
        lg = rpc("F8", "ledger", {"ledger_index": i, "binary": True, "transactions": True, "expand": True,
                                  "api_version": 2}, U)
        if not lg.get("ledger", {}).get("transactions"):
            continue
        path = os.path.join(tmp, f"ledger-{i}.json")
        with open(path, "w") as fh:
            json.dump(lg, fh)
        vr = sdk("F8", T, "uov-ledger-verify", path)
        expect("F8", vr.get("verified") and all(t["blob_hashes_to_id"] for t in vr["transactions"]),
               f"ledger {i}: the SDK rebuilds its hashes, every blob hashes to its ID")
        n_ledgers += 1
        n_txs += len(vr["transactions"])
        types |= {t["type"] for t in vr["transactions"]}
        seen |= {t["id"].upper() for t in vr["transactions"]}
        keep.append(lg)
    expect("F8", not (refused_ids & seen), "no forged blob's ID is in any ledger of the run")
    if ledgers_out:
        with open(ledgers_out, "w") as fh:
            json.dump({"source": "xrpld xrplf/alphanet-uov-falcon @8b755aec22, standalone referee (Falcon suite), "
                                 "`ledger` binary expand api_version 2", "ledgers": keep}, fh)
    check("F8", "Every ledger of the run hashes in the SDK under AlphaNet's numbers; no forgery in any of them",
          f"{n_ledgers} ledgers with transactions, {n_txs} transactions ({', '.join(sorted(types))}): each header "
          f"hashes to its ledger_hash and the transactions with their metadata rebuild its transaction_hash in the "
          f"SDK; every blob hashes to its ID; none of the {len(refused_ids)} forged blobs' IDs is among them")


# ---- the xrpl.js cross-checks (--uovx, --falconx): our SDK and XRPLF's xrpl.js, both ways, xrpld as the referee -----
COMPARISONS = []   # every comparison of the cross-checks (SDK / xrpl.js / xrpld), agreeing or not, in the record
# xrpl.js xrplf/alphanet-quantum-uov @cfd6d692ab has AlphaNet's UOV numbers and none of the on-chain manifest items
# (research/rippled-uov-spec.md I.1); xrplf/falcon @3522e88f8f has no post-quantum item at all (Falcon adds none).
XJS_UOV_ABSENT = {"TRANSACTION_TYPES/SetManifest", "LEDGER_ENTRY_TYPES/Manifest",
                  "TRANSACTION_RESULTS/telMANIFEST_FEE_MISMATCH", "TRANSACTION_RESULTS/tefPAST_MANIFEST_SEQ",
                  "TRANSACTION_RESULTS/tefREVOKED_MANIFEST", "TRANSACTION_RESULTS/tefMANIFEST_KEY_IN_USE",
                  "FIELDS/ManifestID", "FIELDS/Manifest"}
XJS_FALCON_ABSENT = XJS_UOV_ABSENT | {"TRANSACTION_TYPES/PQKeySet", "LEDGER_ENTRY_TYPES/PQPublicKey",
                                      "TRANSACTION_RESULTS/terNO_PQ_KEY", "FIELDS/PQPublicKeyType", "FIELDS/PQKeyID",
                                      "FIELDS/PQPublicKeyData", "FIELDS/PQPublicKey", "FIELDS/PQKeySignature"}
# Seeds compared in UX1 / FX1 besides random ones: the 16 bytes of seed i are SHAKE256("<label> <i>"), first 16 bytes
# (public by construction, so anyone can derive the same keys again), and three edge seeds (00..00, FF..FF, 00..0F;
# 00..0F is rippled's and xrpl.js's seeded Falcon vector).
UOVX_LABEL, UOVX_SEEDS = "xrpl-pq-lab UOV xrpl.js cross-check seed", 50
FALCONX_LABEL, FALCONX_SEEDS = "xrpl-pq-lab Falcon xrpl.js cross-check seed", 100
EDGE_SEEDS = ("00" * 16, "FF" * 16, FALCON_VEC_SEED_HEX)
B58_ALPHABET = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
UINT64_FIELDS = {"OwnerNode", "DestinationNode", "BookNode", "LowNode", "HighNode"}   # hex text in JSON, both sides


def label_entropy(label, i):
    return hashlib.shake_256(f"{label} {i}".encode()).hexdigest(16).upper()


def stream_hex(label, n):
    """`n` bytes for a test signature's randomness (UOV salts, Falcon draws), from a public label."""
    return hashlib.shake_256(label.encode()).hexdigest(n).upper()


def account_id(address):
    """The 20-byte account ID of a classic address (Signers go in ascending account-ID order)."""
    n = 0
    for c in address:
        n = n * 58 + B58_ALPHABET.index(c)
    raw = n.to_bytes(25, "big")
    if raw[0] != 0 or hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] != raw[21:]:
        raise Fail(f"not a classic address: {address}")
    return raw[1:21]


def sorted_signers(entries):
    return sorted(entries, key=lambda e: account_id(e["Signer"]["Account"]))


def agree(step, what, values, bad):
    """One comparison: `values` maps each side to its answer; they agree when all are equal. Long answers are kept
    in the record by the SHA-256 of their text (the answers themselves are in the log)."""
    vals = list(values.values())
    ok = all(v == vals[0] for v in vals)
    kept = {k: (v if len(json.dumps(v)) <= 160 else "sha256 of the text " + text_sha256(json.dumps(v)))
            for k, v in values.items()}
    COMPARISONS.append({"step": step, "what": what, "values": kept, "agree": ok})
    if not ok:
        bad.append(f"{what}: " + "; ".join(f"{k} = {json.dumps(v)[:90]}" for k, v in values.items()))
    return ok


def agreed(step, bad, what):
    """The end of a cross-check: every comparison in it agreed."""
    n = sum(1 for c in COMPARISONS if c["step"] == step)
    expect(step, not bad, f"{what}: all {n} comparisons agree (disagreements: {bad[:6]})")
    return n


def defs_check(step, U, T, T2, absent):
    """The referee's server_definitions read by the SDK and by xrpl.js: no name both know is numbered otherwise."""
    sd = rpc(step, "server_definitions", {}, U)
    tmp = tempfile.mkdtemp(prefix="referee-x-")
    path = os.path.join(tmp, "server_definitions.json")
    with open(path, "w") as fh:
        json.dump(sd, fh)
    dd = sdk(step, T, "uov-defs", "@" + path)
    expect(step, dd["sdk_reads_it"] and dd["sdk_hash"] == sd.get("hash") and dd["post_quantum_equal"],
           "the SDK reads xrpld's server_definitions, recomputes its hash and holds its post-quantum numbers")
    cmd = "uov-defs" if step.startswith("U") else "falcon-defs"
    jd = sdk(step, T2, cmd, "@" + path, label=LABELS[1])
    pq = {f"{p['section']}/{p['name']}": p for p in jd["post_quantum"]}
    missing = {k for k, p in pq.items() if p["xrpljs"] is None}
    expect(step, all(p["equal"] for k, p in pq.items() if k not in missing),
           "every post-quantum item xrpl.js defines is numbered as xrpld numbers it")
    expect(step, missing == absent, f"xrpl.js lacks exactly the items it is known to lack (got {sorted(missing)})")
    differ = {k: [x["name"] for x in v["differ"]] for k, v in jd["sections"].items() if v["differ"]}
    expect(step, not differ, f"no name xrpl.js and xrpld both know is numbered otherwise (got {differ})")
    return sd, jd, sorted(k for k in pq if k not in missing)


def uovx_checks(U, T, T2, ledgers_out):
    L2 = LABELS[1]

    def xj(step, *a, brief_log=False):
        return sdk(step, T2, *a, label=L2, brief_log=brief_log)

    # ---- UX0. the referee and both libraries' numbering
    si = rpc("UX0", "server_info", {}, U)["info"]
    expect("UX0", si.get("peers", 0) == 0, "0 peers")
    NET[0] = int(si.get("network_id") or 0)
    expect("UX0", NET[0] == ALPHANET_NETWORK, f"network_id {ALPHANET_NETWORK}, AlphaNet's (got {NET[0]})")
    for name, fid in UOV_AMENDMENTS.items():
        v = rpc("UX0", "feature", {"feature": name}, U).get(fid) or {}
        expect("UX0", v.get("name") == name and v.get("enabled") is True, f"feature {name} enabled (got {json.dumps(v)[:200]})")
    WS["on"], _ = feature_enabled("UX0", U, "WitnessSeparation")
    WS["ocm"] = True
    expect("UX0", not WS["on"], "no WitnessSeparation (AlphaNet's build has none)")
    st = rpc("UX0", "server_state", {}, U)["state"]["validated_ledger"]
    base_fee = int(st["base_fee"])
    sd, jd, same_pq = defs_check("UX0", U, T, T2, XJS_UOV_ABSENT)
    check("UX0", "The referee, and AlphaNet's numbers in the SDK and in xrpl.js xrplf/alphanet-quantum-uov",
          f"build_version {si.get('build_version')}; network_id {NET[0]}; {', '.join(UOV_AMENDMENTS)} enabled; base fee "
          f"{base_fee}; server_definitions {sd.get('hash')[:16]}…: the SDK recomputes it and holds all 16 post-quantum "
          f"items; xrpl.js holds {len(same_pq)} of them, each numbered as xrpld numbers it ({', '.join(same_pq)}), and "
          f"lacks the {len(XJS_UOV_ABSENT)} on-chain manifest items; per section (same / differ / only xrpld / only "
          f"xrpl.js): " + "; ".join(f"{k} {v['same']}/{len(v['differ'])}/{len(v['only_server'])}/{len(v['only_xrpljs'])}"
                                     for k, v in jd["sections"].items()))

    # ---- UX1. keys from seeds, three ways
    bad, seeds = [], []
    for i in range(UOVX_SEEDS):
        wp = rpc("UX1", "wallet_propose", {"seed_hex": label_entropy(UOVX_LABEL, i), "key_type": "uov"}, U, brief_log=True)
        seeds.append((f"label {i}", wp["master_seed"], wp))
    for e in EDGE_SEEDS:
        wp = rpc("UX1", "wallet_propose", {"seed_hex": e, "key_type": "uov"}, U, brief_log=True)
        seeds.append((f"edge {e[:4]}…", wp["master_seed"], wp))
    sdk_made = [sdk("UX1", T, "uov-keygen", brief_log=True) for _ in range(4)]
    xjs_made = [xj("UX1", "uov-keygen", brief_log=True) for _ in range(4)]
    xrpld_made = [rpc("UX1", "wallet_propose", {"key_type": "uov"}, U, brief_log=True) for _ in range(2)]
    seeds += [("SDK random", K["seed"], None) for K in sdk_made] + [("xrpl.js random", K["seed"], None) for K in xjs_made]
    seeds += [("xrpld random", wp["master_seed"], wp) for wp in xrpld_made] + [("XRPLF wallet vector", VEC_SEED, None)]
    many = xj("UX1", "uov-derive-many", *[s for _, s, _ in seeds], brief_log=True)["keys"]
    expect("UX1", len(many) == len(seeds), "xrpl.js derives every seed")
    keys = {}
    for (who, seed, wp), X in zip(seeds, many):
        S = sdk("UX1", T, "uov-derive", seed, brief_log=True)
        wp = wp or rpc("UX1", "wallet_propose", {"seed": seed, "key_type": "uov"}, U, brief_log=True)
        vc = rpc("UX1", "validation_create", {"secret": seed, "key_type": "uov"}, U, brief_log=True)
        agree("UX1", f"{who}: address", {"SDK": S["address"], L2: X["address"], "xrpld": wp.get("account_id")}, bad)
        agree("UX1", f"{who}: F1 reference", {"SDK": S["reference"], L2: X["reference"],
                                              "xrpld": str(wp.get("public_key", "")).upper()}, bad)
        agree("UX1", f"{who}: key form (SHA-256)", {"SDK": S["key_form_sha256"], L2: X["key_form_sha256"],
                                                    "xrpld wallet_propose": sha256_hex(wp.get("key_form", "")),
                                                    "xrpld validation_create": sha256_hex(vc.get("key_form", ""))}, bad)
        agree("UX1", f"{who}: key form length", {"SDK": S["key_form_len"], L2: X["key_form_len"], "expected": UOV_FORM_LEN}, bad)
        agree("UX1", f"{who}: F2 validator reference", {"SDK": S["validator_reference"], L2: X["validator_reference"],
                                                        "xrpld": str(vc.get("validation_public_key", "")).upper()}, bad)
        agree("UX1", f"{who}: node ID of the F2 reference", {"SDK": S["node_id"], L2: X["node_id"]}, bad)
        agree("UX1", f"{who}: the 32-byte UOV seed (SHA-256)", {"SDK": S["private_key_sha256"], L2: X["private_key_sha256"],
                                                               "xrpld": sha256_hex(vc.get("validation_private_key", ""))}, bad)
        agree("UX1", f"{who}: xrpl.js's private key is F0 01 ‖ that seed", {L2: [X["private_key_prefix"], X["private_key_len"]],
                                                                          "expected": ["F001", 34]}, bad)
        agree("UX1", f"{who}: xrpl.js deriveAddress(key form) = the key id's address",
              {L2: X["address_of_key_form"], "SDK address": S["address"]}, bad)
        keys[seed] = S
    V = keys[VEC_SEED]
    agree("UX1", "XRPLF's wallet vector: key id, F2, seed as published",
          {"SDK": [V["key_id"], V["validator_reference"], V["private_key_sha256"]],
           L2: [many[-1]["key_id"], many[-1]["validator_reference"], many[-1]["private_key_sha256"]],
           "published": [VEC_ID, VEC_F2, sha256_hex(VEC_SK)]}, bad)
    n1 = agreed("UX1", bad, "the keys of every seed")
    check("UX1", "The same UOV keys from the same seeds in the SDK, in xrpl.js and in xrpld",
          f"{len(seeds)} seeds: {UOVX_SEEDS} from the label \"{UOVX_LABEL} <i>\", 3 edge seeds, 4 the SDK drew, 4 xrpl.js "
          f"drew, 2 xrpld drew, and XRPLF's wallet vector; for each, address, F1, key form (by SHA-256; 46,593 bytes), F2, "
          f"node ID and the 32-byte seed (by SHA-256) agree in the SDK, xrpl.js and xrpld (wallet_propose, "
          f"validation_create): {n1} comparisons. xrpl.js keeps its private key as F0 01 ‖ the seed (34 bytes), xrpld "
          f"and the SDK the bare 32-byte seed: local only, not on the wire")

    # ---- UX2. PQKeySet (242) built by xrpl.js, and the SDK's read by xrpl.js
    bad = []
    # The accounts: A and Y drawn by xrpl.js, B, D and K by the SDK, X by xrpld (their keys, equal on every side, as the
    # SDK's uov-derive gave them in UX1).
    A, Y = keys[xjs_made[0]["seed"]], keys[xjs_made[1]["seed"]]
    B, D, K = sdk_made[0], sdk_made[1], sdk_made[2]
    X = keys[xrpld_made[0]["master_seed"]]
    for who in (A, B, D, X):
        fund("UX2", U, who["address"], 1000 * XRP)
    probe = {"TransactionType": "PQKeySet", "PQPublicKey": A["key_form"], **net()}
    fee = sdk("UX2", T, "uov-fee", str(base_fee), json.dumps(probe))["fee_drops"]
    expect("UX2", fee == base_fee + UOV_FORM_LEN, f"the publishing fee, base + 1 drop per byte = {base_fee + UOV_FORM_LEN} (got {fee})")
    pqf = lambda acct, seq, f: json.dumps({"Account": acct, "Sequence": seq, "Fee": str(f), "Flags": 0, **net()})
    _, seq_a = balance("UX2", U, A["address"])
    short = xj("UX2", "uov-pqkeyset-a", A["seed"], pqf(A["address"], seq_a, fee - 1))
    expect("UX2", short["tx_blob"].startswith("1200F2") and short["signing_pub_key"] == A["reference"]
           and short["verify_with_carried_key"] is True, "xrpl.js: a PQKeySet 242 signed by the key's F1, valid with the key it carries")
    vs = sdk("UX2", T, "uov-verify", short["tx_blob"])
    agree("UX2", "xrpl.js's PQKeySet (one drop under): the signature by the key it carries",
          {"SDK": vs["check"], L2: "Valid" if short["verify_with_carried_key"] else "Invalid"}, bad)
    agree("UX2", "xrpl.js's PQKeySet (one drop under): ID; the SDK re-encodes it byte for byte",
          {"SDK": [vs["hash"], vs["reencodes_to_same_blob"]], L2: [short["hash"], True]}, bad)
    _, got_short, _ = refused("UX2", U, short["tx_blob"], "xrpl.js's PQKeySet one drop under the fee", A["address"],
                              expect_result="telINSUF_FEE_P")
    salt1 = stream_hex("xrpl-pq-lab UX2 salt", 16)
    px = xj("UX2", "uov-pqkeyset-a", "--salt", salt1, A["seed"], pqf(A["address"], seq_a, fee))
    ps = sdk("UX2", T, "uov-pqkeyset-a", "--salt", salt1, A["seed"], pqf(A["address"], seq_a, fee))
    expect("UX2", px["salt_used"] == ps["salt_used"] == 16, "each library took the one 16-byte salt")
    agree("UX2", "PQKeySet proof (a), one salt given to both: the whole blob", {"SDK": ps["tx_blob"], L2: px["tx_blob"]}, bad)
    agree("UX2", "PQKeySet proof (a), one salt: the ID", {"SDK": ps["hash"], L2: px["hash"]}, bad)
    bal0, _ = balance("UX2", U, A["address"])
    r = submit_ok("UX2", U, px["tx_blob"], "the PQKeySet both libraries built byte for byte, exact fee")
    agree("UX2", "that PQKeySet's ID", {"xrpld": r["tx_json"]["hash"], "SDK": ps["hash"], L2: px["hash"]}, bad)
    tx_validated("UX2", U, px["hash"], full=px["tx_blob"])
    node_a = entry("UX2", U, {"pq_public_key": A["key_id"]})
    expect("UX2", node_a is not None and node_a.get("index", "").upper() == ps["pq_entry_index"]
           and node_a.get("Owner") == A["address"] and node_a.get("PQPublicKeyType") == 1
           and node_a.get("PQPublicKeyData", "").upper() == A["key_form"][4:],
           "the entry: at the SDK's keylet, type 1, xrpl.js's 46,591-byte key, Owner = the account")
    bal1, _ = balance("UX2", U, A["address"])
    expect("UX2", bal0 - bal1 == fee, f"charged {fee} drops (got {bal0 - bal1})")
    eb = rpc("UX2", "ledger_entry", {"pq_public_key": A["key_id"], "binary": True, "ledger_index": "validated"}, U)
    de = xj("UX2", "uov-decode", eb["node_binary"])
    expect("UX2", de["reencodes_to_same_blob"], "xrpl.js decodes the PQPublicKey entry (532) and encodes it back byte for byte")
    # JSON writes a UInt64 differently on each side (xrpld "0", xrpl.js "0000000000000000"; the first run of
    # 8 December compared the text and stopped here): compare it as a number, every other string as upper-case text.
    norm = lambda k, v: int(v, 16) if k in UINT64_FIELDS else v.upper() if isinstance(v, str) else v
    agree("UX2", "the PQPublicKey entry: xrpl.js's decoding of its bytes = xrpld's JSON",
          {"xrpld": {k: norm(k, v) for k, v in node_a.items() if k != "index"},
           L2: {k: norm(k, v) for k, v in de["json"].items()}}, bad)
    _, seq_b = balance("UX2", U, B["address"])
    pb = sdk("UX2", T, "uov-pqkeyset-a", B["seed"], pqf(B["address"], seq_b, fee))
    vb = xj("UX2", "uov-verify", pb["tx_blob"])
    agree("UX2", "the SDK's PQKeySet: the signature by the key it carries", {"SDK": pb["check_without_keys"], L2: vb["check"]}, bad)
    agree("UX2", "the SDK's PQKeySet: ID; xrpl.js re-encodes it", {"SDK": [pb["hash"], True], L2: [vb["hash"], vb["reencodes_to_same_blob"]]}, bad)
    submit_ok("UX2", U, pb["tx_blob"], "the SDK's PQKeySet (its own salt)")
    tx_validated("UX2", U, pb["hash"], full=pb["tx_blob"])
    node_b = entry("UX2", U, {"pq_public_key": B["key_id"]})
    expect("UX2", node_b is not None and node_b.get("Owner") == B["address"], "B's entry")
    _, seq_x = balance("UX2", U, X["address"])
    pxx = xj("UX2", "uov-pqkeyset-a", X["seed"], pqf(X["address"], seq_x, fee))
    vxx = sdk("UX2", T, "uov-verify", pxx["tx_blob"])
    agree("UX2", "xrpl.js's PQKeySet for the key of xrpld's seed: signature, ID, re-encoding",
          {"SDK": [vxx["check"], vxx["hash"], vxx["reencodes_to_same_blob"]], L2: ["Valid" if pxx["verify_with_carried_key"] else "Invalid", pxx["hash"], True]}, bad)
    submit_ok("UX2", U, pxx["tx_blob"], "xrpl.js's PQKeySet for the key of xrpld's seed")
    tx_validated("UX2", U, pxx["hash"], full=pxx["tx_blob"])
    node_x = entry("UX2", U, {"pq_public_key": X["key_id"]})
    expect("UX2", node_x is not None and node_x.get("PQPublicKeyData", "").upper() == X["key_form"][4:], "the entry of xrpld's key")
    wpr = rpc("UX2", "wallet_propose", {"key_type": "secp256k1"}, U)
    R = wpr["account_id"]
    fund("UX2", U, R, 1000 * XRP)
    _, seq_r = balance("UX2", U, R)
    p2 = sdk("UX2", T, "uov-pqkeyset-b", K["seed"], wpr["master_seed"], "secp256k1", pqf(R, seq_r, fee))
    v2 = xj("UX2", "uov-verify", p2["tx_blob"])
    agree("UX2", "the SDK's proof (b): the sender's secp256k1 signature (PQKeySignature, field 247, is not signed)",
          {"SDK": p2["verify"], L2: v2.get("signature")}, bad)
    agree("UX2", "the SDK's proof (b): ID, re-encoding", {"SDK": [p2["hash"], True], L2: [v2["hash"], v2["reencodes_to_same_blob"]]}, bad)
    e2 = xj("UX2", "uov-encode", json.dumps(p2["tx_json"]))
    agree("UX2", "the SDK's proof (b) JSON encoded by xrpl.js", {"SDK": p2["tx_blob"], L2: e2["tx_blob"]}, bad)
    submit_ok("UX2", U, p2["tx_blob"], "the SDK's PQKeySet proof (b)")
    tx_validated("UX2", U, p2["hash"], full=p2["tx_blob"])
    n2 = agreed("UX2", bad, "PQKeySet across the libraries")
    check("UX2", "PQKeySet (242) from xrpl.js, byte for byte the SDK's with one salt; each library reads the other's",
          f"fee {fee} drops; xrpl.js's PQKeySet at {fee - 1} → {got_short}, nothing changed; with the salt {salt1[:8]}… both "
          f"libraries built the same {len(px['tx_blob']) // 2:,}-byte blob, {px['hash']}, applied (charged {fee}); the entry "
          f"at the SDK's keylet holds xrpl.js's key, and xrpl.js decodes the entry's bytes to xrpld's JSON; the SDK's "
          f"PQKeySet {pb['hash']} verified by xrpl.js, applied; xrpl.js's PQKeySet for xrpld's seed {pxx['hash']} verified "
          f"by the SDK, applied; the SDK's proof (b) {p2['hash']}: xrpl.js verifies the secp256k1 signature and encodes the "
          f"same bytes from its JSON (xrpl.js cannot check the PQKeySignature: no helper), applied; {n2} comparisons agree")

    # ---- UX3. payments by F1 reference, both ways
    bad = []
    pay = lambda src, dst, xrp, seq, fee=None: {"TransactionType": "Payment", "Account": src, "Destination": dst,
                                                "Amount": str(xrp * XRP), "Fee": str(fee or base_fee + 2),
                                                "Sequence": seq, "Flags": 0, **net()}
    bal_d0, _ = balance("UX3", U, D["address"])
    _, seq_a = balance("UX3", U, A["address"])
    salt2 = stream_hex("xrpl-pq-lab UX3 salt", 16)
    t1 = json.dumps(pay(A["address"], D["address"], 1, seq_a))
    s1 = sdk("UX3", T, "uov-sign", "--salt", salt2, A["seed"], t1)
    x1 = xj("UX3", "uov-sign", "--salt", salt2, A["seed"], t1)
    agree("UX3", "an F1 payment, one salt given to both: the whole blob", {"SDK": s1["tx_blob"], L2: x1["tx_blob"]}, bad)
    agree("UX3", "that payment: the ID", {"SDK": s1["hash"], L2: x1["hash"]}, bad)
    agree("UX3", "that payment, verified with xrpld's entry by the other library",
          {"SDK (xrpl.js's blob)": sdk("UX3", T, "uov-verify", x1["tx_blob"], json.dumps(node_a))["check"],
           f"{L2} (the SDK's blob)": xj("UX3", "uov-verify", s1["tx_blob"], json.dumps(node_a))["check"], "expected": "Valid"}, bad)
    r1 = submit_ok("UX3", U, s1["tx_blob"], "the F1 payment both libraries signed byte for byte")
    agree("UX3", "its ID in xrpld", {"xrpld": r1["tx_json"]["hash"], "SDK": s1["hash"]}, bad)
    tx_validated("UX3", U, s1["hash"], full=s1["tx_blob"])
    _, seq_b = balance("UX3", U, B["address"])
    s2 = sdk("UX3", T, "uov-sign", B["seed"], json.dumps(pay(B["address"], D["address"], 2, seq_b)))
    v2 = xj("UX3", "uov-verify", s2["tx_blob"], json.dumps(node_b))
    agree("UX3", "the SDK's F1 payment (its own salt) in xrpl.js: signature with xrpld's entry, ID, re-encoding",
          {"SDK": [s2["check_with_own_key"], s2["hash"], True], L2: [v2["check"], v2["hash"], v2["reencodes_to_same_blob"]]}, bad)
    submit_ok("UX3", U, s2["tx_blob"], "the SDK's F1 payment")
    tx_validated("UX3", U, s2["hash"], full=s2["tx_blob"])
    _, seq_a = balance("UX3", U, A["address"])
    x3 = xj("UX3", "uov-sign", A["seed"], json.dumps(pay(A["address"], D["address"], 3, seq_a)))
    v3 = sdk("UX3", T, "uov-verify", x3["tx_blob"], json.dumps(node_a))
    agree("UX3", "xrpl.js's F1 payment (its own salt) in the SDK: signature with xrpld's entry, ID, re-encoding",
          {L2: ["Valid" if x3["self_verify"] else "Invalid", x3["hash"], True], "SDK": [v3["check"], v3["hash"], v3["reencodes_to_same_blob"]]}, bad)
    expect("UX3", x3["signature_len"] == UOV_SIG_LEN and x3["signing_pub_key"] == A["reference"], "xrpl.js: a 135-byte signature by the 21-byte F1")
    r3 = submit_ok("UX3", U, x3["tx_blob"], "xrpl.js's F1 payment")
    agree("UX3", "xrpl.js's payment: ID in xrpld", {"xrpld": r3["tx_json"]["hash"], L2: x3["hash"]}, bad)
    tx_validated("UX3", U, x3["hash"], full=x3["tx_blob"])
    _, seq_x = balance("UX3", U, X["address"])
    r4 = rpc("UX3", "sign", {"tx_json": pay(X["address"], D["address"], 7, seq_x), "seed": X["seed"], "key_type": "uov"}, U)
    expect("UX3", "tx_blob" in r4, f"xrpld sign (key_type uov) returns a blob (got {json.dumps(r4)[:300]})")
    v4s = sdk("UX3", T, "uov-verify", r4["tx_blob"], json.dumps(node_x))
    v4x = xj("UX3", "uov-verify", r4["tx_blob"], json.dumps(node_x))
    agree("UX3", "xrpld's F1 payment: signature with xrpld's entry", {"SDK": v4s["check"], L2: v4x["check"], "expected": "Valid"}, bad)
    agree("UX3", "xrpld's F1 payment: ID, re-encoding", {"xrpld": [r4["tx_json"]["hash"], True],
                                                        "SDK": [v4s["hash"], v4s["reencodes_to_same_blob"]],
                                                        L2: [v4x["hash"], v4x["reencodes_to_same_blob"]]}, bad)
    bad4 = flip_hex_field(r4["tx_blob"], r4["tx_json"]["TxnSignature"], 60)
    agree("UX3", "xrpld's payment, one signature byte flipped",
          {"SDK": sdk("UX3", T, "uov-verify", bad4, json.dumps(node_x))["check"],
           L2: xj("UX3", "uov-verify", bad4, json.dumps(node_x))["check"], "expected": "Invalid"}, bad)
    submit_ok("UX3", U, r4["tx_blob"], "the xrpld-signed UOV payment")
    tx_validated("UX3", U, r4["tx_json"]["hash"], full=r4["tx_blob"])
    bal_d1, _ = balance("UX3", U, D["address"])
    expect("UX3", bal_d1 == bal_d0 + 13 * XRP, "the destination received 1 + 2 + 3 + 7 XRP")
    n3 = agreed("UX3", bad, "F1 payments across the libraries")
    check("UX3", "F1 payments: byte for byte the same with one salt; each library verifies the other's and xrpld's",
          f"one salt: SDK and xrpl.js signed the same blob {s1['hash']}, applied; the SDK's {s2['hash']} verified by "
          f"xrpl.js with xrpld's entry, applied; xrpl.js's {x3['hash']} verified by the SDK, applied; xrpld's `sign` "
          f"{r4['tx_json']['hash']} verified by both, refused by both with a byte flipped, applied; {n3} comparisons agree")

    # ---- UX4. multi-sign and Batch, the two libraries' signatures together
    bad = []
    wpm = rpc("UX4", "wallet_propose", {"key_type": "secp256k1"}, U)
    M = wpm["account_id"]
    fund("UX4", U, M, 1000 * XRP)
    rsl = rpc("UX4", "submit", {"secret": wpm["master_seed"], "tx_json": {
        "TransactionType": "SignerListSet", "Account": M, "SignerQuorum": 2,
        "SignerEntries": [{"SignerEntry": {"Account": a, "SignerWeight": 1}} for a in (A["address"], B["address"])]}}, U)
    expect("UX4", rsl.get("engine_result") == "tesSUCCESS", f"SignerListSet [A (xrpl.js), B (SDK)], quorum 2 (got {rsl.get('engine_result')})")
    accept("UX4", U)
    tx_validated("UX4", U, rsl["tx_json"]["hash"])
    bal_d2, seq_m = balance("UX4", U, D["address"])[0], balance("UX4", U, M)[1]
    t5 = dict(pay(M, D["address"], 4, seq_m, base_fee * 3), SigningPubKey="")
    salt3 = stream_hex("xrpl-pq-lab UX4 salt", 16)
    es = sdk("UX4", T, "uov-msign", "--salt", salt3, A["seed"], json.dumps(t5))
    ex = xj("UX4", "uov-msign", "--salt", salt3, A["seed"], json.dumps(t5))
    agree("UX4", "a Signers entry, one salt given to both", {"SDK": es["Signer"], L2: ex["Signer"]}, bad)
    ea = xj("UX4", "uov-msign", A["seed"], json.dumps(t5))
    eb_ = sdk("UX4", T, "uov-msign", B["seed"], json.dumps(t5))
    r5 = rpc("UX4", "submit_multisigned", {"tx_json": dict(t5, Signers=sorted_signers([{"Signer": ea["Signer"]}, {"Signer": eb_["Signer"]}]))}, U)
    expect("UX4", r5.get("engine_result") == "tesSUCCESS", f"submit_multisigned: xrpl.js signs for A, the SDK for B (got {json.dumps(r5)[:300]})")
    accept("UX4", U)
    _, blob5 = tx_validated("UX4", U, r5["tx_json"]["hash"], full=r5.get("tx_blob"))
    v5s = sdk("UX4", T, "uov-verify", blob5, json.dumps(node_a), json.dumps(node_b))
    v5x = xj("UX4", "uov-verify", blob5, json.dumps(node_a), json.dumps(node_b))
    agree("UX4", "the two-library multi-signed payment from the ledger: every signer", {"SDK": v5s["check"], L2: v5x["check"], "expected": "Valid"}, bad)
    agree("UX4", "its ID", {"xrpld": r5["tx_json"]["hash"], "SDK": v5s["hash"], L2: v5x["hash"]}, bad)
    _, seq_m = balance("UX4", U, M)
    t6 = dict(pay(M, D["address"], 5, seq_m, base_fee * 3), SigningPubKey="")
    ea6 = xj("UX4", "uov-msign", A["seed"], json.dumps(t6))
    eb6 = sdk("UX4", T, "uov-msign", B["seed"], json.dumps(t6))
    cb = xj("UX4", "uov-combine", json.dumps(dict(t6, Signers=[{"Signer": ea6["Signer"]}])),
            json.dumps(dict(t6, Signers=[{"Signer": eb6["Signer"]}])))
    v6 = sdk("UX4", T, "uov-verify", cb["tx_blob"], json.dumps(node_a), json.dumps(node_b))
    agree("UX4", "xrpl.js's multisign of the two entries, in the SDK: signers, ID, re-encoding",
          {"SDK": [v6["check"], v6["hash"], v6["reencodes_to_same_blob"]], L2: ["Valid", cb["hash"], True]}, bad)
    submit_ok("UX4", U, cb["tx_blob"], "the multi-signed payment xrpl.js combined")
    tx_validated("UX4", U, cb["hash"], full=cb["tx_blob"])
    _, seq_a = balance("UX4", U, A["address"])
    _, seq_b = balance("UX4", U, B["address"])
    inner = lambda src, seq: {"RawTransaction": {"TransactionType": "Payment", "Account": src, "Destination": D["address"],
                                                 "Amount": str(XRP), "Sequence": seq, "Fee": "0", "SigningPubKey": "",
                                                 "Flags": TF_INNER_BATCH_TXN, **net()}}
    outer = {"TransactionType": "Batch", "Account": A["address"], "Sequence": seq_a, "Flags": TF_ALL_OR_NOTHING,
             "Fee": str(base_fee * (2 + 2 + 1)), **net(),
             "RawTransactions": [inner(A["address"], seq_a + 1), inner(B["address"], seq_b)]}
    bs = sdk("UX4", T, "batch-signers", json.dumps(outer), f"{B['seed']}:uov:{B['address']}:key", "--profile", "alphanet")
    bt = xj("UX4", "uov-sign", A["seed"], json.dumps(bs["tx_json"]))
    vbs = sdk("UX4", T, "uov-verify", bt["tx_blob"], json.dumps(node_a), json.dumps(node_b))
    vbx = xj("UX4", "uov-verify", bt["tx_blob"], json.dumps(node_a), json.dumps(node_b))
    agree("UX4", "a Batch signed by xrpl.js (A, F1) with the SDK's BatchSigner (B, F1): every signature",
          {"SDK": vbs["check"], L2: vbx["check"], "expected": "Valid"}, bad)
    agree("UX4", "that Batch: ID, re-encoding", {"SDK": [vbs["hash"], vbs["reencodes_to_same_blob"]], L2: [bt["hash"], True]}, bad)
    submit_ok("UX4", U, bt["tx_blob"], "the Batch: xrpl.js's outer signature, the SDK's BatchSigner")
    tx_validated("UX4", U, bt["hash"], full=bt["tx_blob"])
    for i in bt["inner_transactions"]:
        tx_validated("UX4", U, i["hash"])
    bal_d3, _ = balance("UX4", U, D["address"])
    expect("UX4", bal_d3 == bal_d2 + 11 * XRP, "the destination received 4 + 5 XRP and the two inner payments")
    n4 = agreed("UX4", bad, "the two libraries' signatures on one transaction")
    check("UX4", "Multi-sign and Batch with an xrpl.js signer and an SDK signer together",
          f"{M} SignerList [{A['address']} (xrpl.js), {B['address']} (SDK)], quorum 2; one salt: the same Signers entry "
          f"from both; submit_multisigned {r5['tx_json']['hash']} tesSUCCESS, both libraries verify the ledger's blob; "
          f"xrpl.js `multisign` of the two entries {cb['hash']} verified by the SDK, applied; Batch {bt['hash']} (xrpl.js "
          f"outer, SDK BatchSigner) verified by both, applied with its inner payments "
          f"{', '.join(i['hash'][:16] + '…' for i in bt['inner_transactions'])}; {n4} comparisons agree")

    # ---- UX5. forgeries, refused by both libraries and by xrpld
    bad, refused_ids = [], {short["hash"].upper()}

    def judged(what, blob, nodes, want):
        vs_ = sdk("UX5", T, "uov-verify", blob, *[json.dumps(n) for n in nodes])
        vx_ = xj("UX5", "uov-verify", blob, *[json.dumps(n) for n in nodes])
        agree("UX5", what, {"SDK": vs_["check"], L2: vx_["check"], "expected": want}, bad)
        refused_ids.add(vs_["hash"].upper())
        return vs_

    _, seq_a = balance("UX5", U, A["address"])
    f1 = xj("UX5", "uov-sign", A["seed"], json.dumps(pay(A["address"], D["address"], 1, seq_a)))
    bad1 = flip_hex_field(f1["tx_blob"], f1["tx_json"]["TxnSignature"], 60)
    judged("xrpl.js's F1 payment, signature byte 60 flipped", bad1, [node_a], "Invalid")
    _, got1, msg1 = refused("UX5", U, bad1, "xrpl.js's payment with a signature byte flipped", A["address"])
    _, seq_b = balance("UX5", U, B["address"])
    f2 = sdk("UX5", T, "uov-sign", B["seed"], json.dumps(pay(B["address"], D["address"], 1, seq_b)))
    bad2 = flip_hex_field(f2["tx_blob"], f2["tx_json"]["TxnSignature"], 130)
    judged("the SDK's F1 payment, salt byte 130 flipped", bad2, [node_b], "Invalid")
    _, got2, msg2 = refused("UX5", U, bad2, "the SDK's payment with a salt byte flipped", B["address"])
    fr = sdk("UX5", T, "uov-forge-ref", f1["tx_blob"], B["seed"])
    judged("xrpl.js's signature of A's payment under B's (published) F1", fr["tx_blob"], [node_a, node_b], "Invalid")
    _, got3, msg3 = refused("UX5", U, fr["tx_blob"], "A's payment naming B's F1", A["address"])
    fund("UX5", U, Y["address"], 1000 * XRP)
    _, seq_y = balance("UX5", U, Y["address"])
    py = xj("UX5", "uov-pqkeyset-a", Y["seed"], pqf(Y["address"], seq_y, fee))
    bad4 = flip_hex_field(py["tx_blob"], py["tx_json"]["TxnSignature"], 60)
    judged("xrpl.js's PQKeySet proof (a), signature byte 60 flipped (the key it carries)", bad4, [], "Invalid")
    _, got4, msg4 = refused("UX5", U, bad4, "xrpl.js's PQKeySet with a signature byte flipped", Y["address"])
    expect("UX5", entry("UX5", U, {"pq_public_key": Y["key_id"]}) is None, "no entry for it")
    cur = int(rpc("UX5", "ledger_current", {}, U)["ledger_current_index"])
    h5 = xj("UX5", "uov-sign", Y["seed"], json.dumps(dict(pay(Y["address"], D["address"], 1, seq_y), LastLedgerSequence=cur + 3)))
    judged("xrpl.js's payment by the F1 of a key no entry holds", h5["tx_blob"], [], f"Unresolved({Y['key_id']})")
    r5u, got5, msg5 = refused("UX5", U, h5["tx_blob"], "a reference no entry holds", Y["address"], expect_result="terNO_PQ_KEY")
    expect("UX5", r5u.get("engine_result_code") == -1, f"terNO_PQ_KEY is -1 (got {r5u.get('engine_result_code')})")
    n5 = agreed("UX5", bad, "forgeries")
    check("UX5", "Forgeries refused by the SDK, by xrpl.js and by xrpld",
          f"xrpl.js's payment with signature byte 60 flipped → {got1}: {msg1}; the SDK's with salt byte 130 flipped → "
          f"{got2}: {msg2}; xrpl.js's signature under another published key's F1 → {got3}: {msg3}; xrpl.js's PQKeySet "
          f"with a byte flipped → {got4}: {msg4}, no entry; a reference to an unpublished key → {got5} (-1): both "
          f"libraries answer Unresolved({Y['key_id'][:8]}…); each changed nothing; {n5} comparisons agree")

    # ---- UX6. the same bytes: every ledger of the run in both libraries; the SDK's other transactions in xrpl.js
    bad = []
    _, seq_a = balance("UX6", U, A["address"])
    dl = sdk("UX6", T, "uov-pqdelete", A["seed"], "uov", json.dumps({"Account": A["address"], "Sequence": seq_a,
             "Fee": str(base_fee + 2), "Flags": 0, **net()}), B["key_id"])
    agree("UX6", "a PQKeySet deleting by PQKeyID (254), the SDK's JSON encoded by xrpl.js (not submitted)",
          {"SDK": dl["tx_blob"], L2: xj("UX6", "uov-encode", json.dumps(dl["tx_json"]))["tx_blob"]}, bad)
    last = int(rpc("UX6", "ledger", {"ledger_index": "validated"}, U)["ledger_index"])
    keep, n_ledgers, n_txs, types, seen = [], 0, 0, set(), set()
    tmp = tempfile.mkdtemp(prefix="referee-ledgers-")
    for i in range(2, last + 1):
        lg = rpc("UX6", "ledger", {"ledger_index": i, "binary": True, "transactions": True, "expand": True,
                                   "api_version": 2}, U)
        txs = lg.get("ledger", {}).get("transactions") or []
        if not txs:
            continue
        path = os.path.join(tmp, f"ledger-{i}.json")
        with open(path, "w") as fh:
            json.dump(lg, fh)
        vr = sdk("UX6", T, "uov-ledger-verify", path)
        expect("UX6", vr.get("verified") and all(t["blob_hashes_to_id"] for t in vr["transactions"]),
               f"ledger {i}: the SDK rebuilds its hashes, every blob hashes to its ID")
        rx = xj("UX6", "uov-reencode", *[t["tx_blob"] for t in txs])
        sdk_ids = sorted(t["id"].upper() for t in vr["transactions"])
        agree("UX6", f"ledger {i}: the transaction IDs", {"xrpld": sorted(t["hash"].upper() for t in txs), "SDK": sdk_ids,
                                                          L2: sorted(r["hash"] for r in rx["transactions"])}, bad)
        agree("UX6", f"ledger {i}: xrpl.js decodes and encodes back every transaction byte for byte",
              {L2: [r["reencodes"] for r in rx["transactions"]], "expected": [True] * len(txs)}, bad)
        n_ledgers += 1
        n_txs += len(txs)
        types |= {t["type"] for t in vr["transactions"]}
        seen |= set(sdk_ids)
        keep.append(lg)
    expect("UX6", not (refused_ids & seen), "no refused blob's ID is in any ledger of the run")
    if ledgers_out:
        with open(ledgers_out, "w") as fh:
            json.dump({"source": "xrpld xrplf/alphanet-uov-falcon @8b755aec22, standalone referee (UOV xrpl.js "
                                 "cross-check), `ledger` binary expand api_version 2", "ledgers": keep}, fh)
    n6 = agreed("UX6", bad, "the same bytes")
    check("UX6", "Every ledger of the run: the same transactions, IDs and bytes in xrpld, the SDK and xrpl.js",
          f"{n_ledgers} ledgers with transactions, {n_txs} transactions ({', '.join(sorted(types))}): the SDK rebuilds "
          f"each ledger's hashes; xrpl.js decodes every transaction and encodes it back byte for byte with xrpld's ID; "
          f"none of the {len(refused_ids)} refused blobs is in any of them; a PQKeySet by PQKeyID: the SDK's JSON "
          f"encodes to the SDK's bytes in xrpl.js; {n6} comparisons agree")


def falconx_checks(U, T, T2, ledgers_out):
    L2 = LABELS[1]

    def xj(step, *a, brief_log=False):
        return sdk(step, T2, *a, label=L2, brief_log=brief_log)

    # ---- FX0. the referee and xrpl.js xrplf/falcon's numbering
    si = rpc("FX0", "server_info", {}, U)["info"]
    expect("FX0", si.get("peers", 0) == 0, "0 peers")
    NET[0] = int(si.get("network_id") or 0)
    expect("FX0", NET[0] == ALPHANET_NETWORK, f"network_id {ALPHANET_NETWORK}, AlphaNet's (got {NET[0]})")
    for name, fid in UOV_AMENDMENTS.items():
        v = rpc("FX0", "feature", {"feature": name}, U).get(fid) or {}
        expect("FX0", v.get("name") == name and v.get("enabled") is True, f"feature {name} enabled (got {json.dumps(v)[:200]})")
    WS["on"], _ = feature_enabled("FX0", U, "WitnessSeparation")
    WS["ocm"] = True
    expect("FX0", not WS["on"], "no WitnessSeparation (AlphaNet's build has none)")
    st = rpc("FX0", "server_state", {}, U)["state"]["validated_ledger"]
    base_fee = int(st["base_fee"])
    sd, jd, _ = defs_check("FX0", U, T, T2, XJS_FALCON_ABSENT)
    check("FX0", "The referee, and xrpl.js xrplf/falcon's numbering against xrpld's",
          f"build_version {si.get('build_version')}; network_id {NET[0]}; {', '.join(UOV_AMENDMENTS)} enabled; base fee "
          f"{base_fee}; server_definitions {sd.get('hash')[:16]}…: xrpl.js xrplf/falcon numbers every name it shares with "
          f"xrpld as xrpld does and has none of the 16 post-quantum items (Falcon adds none; the UOV signers below are "
          f"signed through xrpl.js xrplf/alphanet-quantum-uov); per section (same / differ / only xrpld / only xrpl.js): "
          + "; ".join(f"{k} {v['same']}/{len(v['differ'])}/{len(v['only_server'])}/{len(v['only_xrpljs'])}"
                      for k, v in jd["sections"].items()))

    # ---- FX1. keys from seeds, three ways (the spec's one-seed gap: noble's keygen against PQClean's)
    bad, seeds = [], []
    for i in range(FALCONX_SEEDS):
        wp = rpc("FX1", "wallet_propose", {"seed_hex": label_entropy(FALCONX_LABEL, i), "key_type": "falcon"}, U)
        seeds.append((f"label {i}", wp["master_seed"], wp))
    for e in EDGE_SEEDS:
        wp = rpc("FX1", "wallet_propose", {"seed_hex": e, "key_type": "falcon"}, U)
        seeds.append((f"edge {e[:4]}…", wp["master_seed"], wp))
    sdk_made = [sdk("FX1", T, "falcon-keygen") for _ in range(8)]
    xjs_made = [xj("FX1", "falcon-keygen") for _ in range(8)]
    xrpld_made = [rpc("FX1", "wallet_propose", {"key_type": "falcon"}, U) for _ in range(4)]
    seeds += [("SDK random", K["seed"], None) for K in sdk_made] + [("xrpl.js random", K["seed"], None) for K in xjs_made]
    seeds += [("xrpld random", wp["master_seed"], wp) for wp in xrpld_made]
    many = xj("FX1", "falcon-derive-many", *[s for _, s, _ in seeds])["keys"]
    expect("FX1", len(many) == len(seeds), "xrpl.js derives every seed")
    keys, token_errors = {}, set()
    for (who, seed, wp), X in zip(seeds, many):
        S = sdk("FX1", T, "falcon-derive", seed)
        wp = wp or rpc("FX1", "wallet_propose", {"seed": seed, "key_type": "falcon"}, U)
        vc = rpc("FX1", "validation_create", {"secret": seed, "key_type": "falcon"}, U)
        xk = str(wp.get("public_key_hex", "")).upper()
        agree("FX1", f"{who}: address", {"SDK": S["address"], L2: X["address"], "xrpld": wp.get("account_id")}, bad)
        agree("FX1", f"{who}: the 897-byte public key", {"SDK": S["public_key"], L2: X["public_key"], "xrpld": xk}, bad)
        agree("FX1", f"{who}: its SHA-512Half", {"SDK": S["public_key_hash"], L2: X["public_key_hash"],
                                                 "xrpld (computed)": hashlib.sha512(bytes.fromhex(xk)).hexdigest()[:64].upper()}, bad)
        agree("FX1", f"{who}: the 1,281-byte secret key (SHA-256)", {"SDK": S["private_key_sha256"], L2: X["private_key_sha256"]}, bad)
        agree("FX1", f"{who}: the ht… account public token", {"SDK": S["account_public"], "xrpld": wp.get("public_key")}, bad)
        agree("FX1", f"{who}: the hf… node public token", {"SDK": S["node_public"], "xrpld": vc.get("validation_public_key")}, bad)
        agree("FX1", f"{who}: the L9… secret token (SHA-256)", {"SDK": S["node_private_sha256"],
                                                               "xrpld": text_sha256(vc.get("validation_private_key", ""))}, bad)
        agree("FX1", f"{who}: xrpl.js has no 1,232-character token (ripple-address-codec takes 33-byte keys)",
              {L2: [X["account_public"], X["node_public"]], "expected": [None, None]}, bad)
        token_errors |= {X["account_public_error"], X["node_public_error"]}
        keys[seed] = S
    iv = next(n for n, (w, _, _) in enumerate(seeds) if w.startswith("edge 0001"))
    vec = keys[seeds[iv][1]]
    agree("FX1", "the seeded vector 00..0F: key hash and address as rippled and xrpl.js publish",
          {"SDK": [vec["public_key_hash"], vec["address"]], L2: [many[iv]["public_key_hash"], many[iv]["address"]],
           "published": [FALCON_VEC_KEY_HASH, FALCON_VEC_ADDRESS]}, bad)
    n1 = agreed("FX1", bad, "the keys of every seed")
    check("FX1", "The same Falcon-512 keys from the same seeds in the SDK (PQClean), xrpl.js (noble) and xrpld",
          f"{len(seeds)} seeds: {FALCONX_SEEDS} from the label \"{FALCONX_LABEL} <i>\", 3 edge seeds (00..00, FF..FF and "
          f"the published vector 00..0F), 8 the SDK drew, 8 xrpl.js drew, 4 xrpld drew; for each, the address, the "
          f"897-byte key, its SHA-512Half and the 1,281-byte secret key (by SHA-256) agree in the SDK and xrpl.js, and "
          f"with xrpld (wallet_propose, validation_create), with the ht…, hf… and L9… tokens of the SDK and xrpld; "
          f"xrpl.js cannot write those tokens ({'; '.join(sorted(e for e in token_errors if e))}); {n1} comparisons agree")

    # ---- FX2. Falcon payments both ways
    bad = []
    # The accounts: A drawn by xrpl.js, B and D by the SDK, X by xrpld (their keys as the SDK's falcon-derive gave them).
    A, B, D = keys[xjs_made[0]["seed"]], sdk_made[0], sdk_made[1]
    X = keys[xrpld_made[0]["master_seed"]]
    for who in (A, B, D, X):
        fund("FX2", U, who["address"], 1000 * XRP)
    pay = lambda src, dst, xrp, seq, fee=None: {"TransactionType": "Payment", "Account": src, "Destination": dst,
                                                "Amount": str(xrp * XRP), "Fee": str(fee or base_fee),
                                                "Sequence": seq, "Flags": 0, **net()}
    bal_d0, _ = balance("FX2", U, D["address"])
    _, seq_a = balance("FX2", U, A["address"])
    r1 = stream_hex("xrpl-pq-lab FX2 random", 88)
    t1 = json.dumps(pay(A["address"], D["address"], 10, seq_a))
    s1 = sdk("FX2", T, "falcon-sign", "--random", r1, A["seed"], t1)
    x1 = xj("FX2", "falcon-sign", "--random", r1, A["seed"], t1)
    expect("FX2", s1["random_used"] == x1["random_used"] == 88, "each library drew the 88 bytes: the 40-byte nonce, then the 48-byte sampler seed")
    agree("FX2", "a Falcon payment, the same 88 random bytes to PQClean (SDK) and noble (xrpl.js): the signature",
          {"SDK": s1["tx_json"]["TxnSignature"], L2: x1["tx_json"]["TxnSignature"]}, bad)
    agree("FX2", "that payment: the whole blob and its ID", {"SDK": [s1["tx_blob"], s1["hash"]], L2: [x1["tx_blob"], x1["hash"]]}, bad)
    ra = submit_ok("FX2", U, s1["tx_blob"], "the Falcon payment both libraries signed byte for byte")
    agree("FX2", "its ID in xrpld", {"xrpld": ra["tx_json"]["hash"], "SDK": s1["hash"]}, bad)
    tx_validated("FX2", U, s1["hash"], full=s1["tx_blob"])
    _, seq_b = balance("FX2", U, B["address"])
    s2 = sdk("FX2", T, "falcon-sign", B["seed"], json.dumps(pay(B["address"], D["address"], 2, seq_b)))
    v2 = xj("FX2", "falcon-verify", s2["tx_blob"])
    agree("FX2", "the SDK's payment (OS randomness) in xrpl.js: verifySignature, ID, re-encoding",
          {"SDK": [s2["verify"], s2["hash"], True], L2: [v2["verify_signature"], v2["hash"], v2["reencodes_to_same_blob"]]}, bad)
    submit_ok("FX2", U, s2["tx_blob"], "the SDK's Falcon payment")
    tx_validated("FX2", U, s2["hash"], full=s2["tx_blob"])
    _, seq_a = balance("FX2", U, A["address"])
    x3 = xj("FX2", "falcon-sign", A["seed"], json.dumps(pay(A["address"], D["address"], 3, seq_a)))
    v3 = sdk("FX2", T, "falcon-verify", x3["tx_blob"])
    agree("FX2", "xrpl.js's payment (Wallet.sign) in the SDK: signature, ID, re-encoding",
          {L2: [x3["verify"], x3["hash"], x3["reencodes_to_same_blob"]], "SDK": [v3["verify"], v3["hash"], v3["reencodes_to_same_blob"]]}, bad)
    expect("FX2", x3["signature_len"] == FALCON_SIG_LEN and x3["wallet_verify"] is True, "xrpl.js: a 666-byte signature its Wallet verifies")
    r3 = submit_ok("FX2", U, x3["tx_blob"], "xrpl.js's Falcon payment")
    agree("FX2", "xrpl.js's payment: ID in xrpld", {"xrpld": r3["tx_json"]["hash"], L2: x3["hash"]}, bad)
    tx_validated("FX2", U, x3["hash"], full=x3["tx_blob"])
    _, seq_x = balance("FX2", U, X["address"])
    r4 = rpc("FX2", "sign", {"tx_json": pay(X["address"], D["address"], 7, seq_x), "seed": X["seed"], "key_type": "falcon"}, U)
    expect("FX2", "tx_blob" in r4, f"xrpld sign (key_type falcon) returns a blob (got {json.dumps(r4)[:300]})")
    v4s = sdk("FX2", T, "falcon-verify", r4["tx_blob"])
    v4x = xj("FX2", "falcon-verify", r4["tx_blob"])
    agree("FX2", "xrpld's Falcon payment: signature, ID, re-encoding",
          {"SDK": [v4s["verify"], v4s["hash"], v4s["reencodes_to_same_blob"]],
           L2: [v4x["verify_signature"], v4x["hash"], v4x["reencodes_to_same_blob"]], "xrpld": [True, r4["tx_json"]["hash"], True]}, bad)
    submit_ok("FX2", U, r4["tx_blob"], "the xrpld-signed Falcon payment")
    tx_validated("FX2", U, r4["tx_json"]["hash"], full=r4["tx_blob"])
    bal_d1, _ = balance("FX2", U, D["address"])
    expect("FX2", bal_d1 == bal_d0 + 22 * XRP, "the destination received 10 + 2 + 3 + 7 XRP")
    n2 = agreed("FX2", bad, "Falcon payments across the libraries")
    check("FX2", "Falcon payments: PQClean and noble sign the same bytes from the same randomness; each verifies the other",
          f"the same 88 random bytes: SDK and xrpl.js made the same 666-byte signature and blob {s1['hash']}, applied; "
          f"the SDK's {s2['hash']} verified by xrpl.js's verifySignature, applied; xrpl.js Wallet.sign {x3['hash']} "
          f"verified by the SDK, applied; xrpld `sign` {r4['tx_json']['hash']} verified by both, applied; {n2} comparisons agree")

    # ---- FX3. multi-sign: Falcon and UOV signers, each library signing for its own
    bad = []
    Qx = xj("FX3", "uov-keygen")
    Qs = sdk("FX3", T, "uov-keygen")
    for q in (Qx, Qs):
        fund("FX3", U, q["address"], 1000 * XRP)
    fee_q = base_fee + UOV_FORM_LEN
    pqf = lambda acct, seq, f: json.dumps({"Account": acct, "Sequence": seq, "Fee": str(f), "Flags": 0, **net()})
    _, seq_q = balance("FX3", U, Qx["address"])
    pq1 = xj("FX3", "uov-pqkeyset-a", Qx["seed"], pqf(Qx["address"], seq_q, fee_q))
    submit_ok("FX3", U, pq1["tx_blob"], "xrpl.js publishes its UOV signer's key")
    tx_validated("FX3", U, pq1["hash"], full=pq1["tx_blob"])
    _, seq_q = balance("FX3", U, Qs["address"])
    pq2 = sdk("FX3", T, "uov-pqkeyset-a", Qs["seed"], pqf(Qs["address"], seq_q, fee_q))
    submit_ok("FX3", U, pq2["tx_blob"], "the SDK publishes its UOV signer's key")
    tx_validated("FX3", U, pq2["hash"], full=pq2["tx_blob"])
    node_qx = entry("FX3", U, {"pq_public_key": Qx["key_id"]})
    node_qs = entry("FX3", U, {"pq_public_key": Qs["key_id"]})
    expect("FX3", node_qx is not None and node_qs is not None, "both UOV signers' entries")
    wpm = rpc("FX3", "wallet_propose", {"key_type": "secp256k1"}, U)
    M = wpm["account_id"]
    fund("FX3", U, M, 1000 * XRP)
    signers = [A["address"], B["address"], Qx["address"], Qs["address"]]
    rsl = rpc("FX3", "submit", {"secret": wpm["master_seed"], "tx_json": {
        "TransactionType": "SignerListSet", "Account": M, "SignerQuorum": 4,
        "SignerEntries": [{"SignerEntry": {"Account": a, "SignerWeight": 1}} for a in signers]}}, U)
    expect("FX3", rsl.get("engine_result") == "tesSUCCESS", f"SignerListSet [Falcon (xrpl.js), Falcon (SDK), UOV (xrpl.js), "
           f"UOV (SDK)], quorum 4 (got {rsl.get('engine_result')})")
    accept("FX3", U)
    tx_validated("FX3", U, rsl["tx_json"]["hash"])
    ms_fee = base_fee * (1 + len(signers))
    nodes = [json.dumps(node_qx), json.dumps(node_qs)]

    def four(t):
        return [{"Signer": xj("FX3", "falcon-msign", A["seed"], t)["Signer"]},
                {"Signer": sdk("FX3", T, "falcon-msign", B["seed"], t)["Signer"]},
                {"Signer": xj("FX3", "uov-msign", Qx["seed"], t)["Signer"]},
                {"Signer": sdk("FX3", T, "uov-msign", Qs["seed"], t)["Signer"]}]

    def judge(what, blob):
        vs_ = sdk("FX3", T, "uov-verify", blob, *nodes)
        vu = xj("FX3", "uov-verify", blob, *nodes)       # xrpl.js xrplf/alphanet-quantum-uov: its UOV signers
        vf = xj("FX3", "falcon-verify", blob)            # xrpl.js xrplf/falcon: its Falcon signers
        own = [(s["verify"] if s["key_len"] == FALCON_KEY_LEN else u["verify"]) for s, u in zip(vf["signers"], vu["signers"])]
        agree("FX3", f"{what}: every signer (xrpl.js: each by the branch of its algorithm)",
              {"SDK": vs_["check"] == "Valid", L2: all(own), "expected": True}, bad)
        agree("FX3", f"{what}: ID, re-encoding", {"SDK": [vs_["hash"], vs_["reencodes_to_same_blob"]],
                                                  L2: [vf["hash"], vf["reencodes_to_same_blob"]]}, bad)
        foreign = sorted({str(s["error"]) for s in vf["signers"] if s["key_len"] != FALCON_KEY_LEN}
                         | {str(u["error"]) for u in vu["signers"] if u["key_len"] == FALCON_KEY_LEN})
        return vs_, foreign

    bal_m0, seq_m = balance("FX3", U, M)
    bal_d2, _ = balance("FX3", U, D["address"])
    t5 = dict(pay(M, D["address"], 4, seq_m, ms_fee), SigningPubKey="")
    r5 = rpc("FX3", "submit_multisigned", {"tx_json": dict(t5, Signers=sorted_signers(four(json.dumps(t5))))}, U)
    expect("FX3", r5.get("engine_result") == "tesSUCCESS", f"submit_multisigned, four signers from two libraries (got {json.dumps(r5)[:300]})")
    accept("FX3", U)
    _, blob5 = tx_validated("FX3", U, r5["tx_json"]["hash"], full=r5.get("tx_blob"))
    _, foreign = judge("the four-signer payment from the ledger", blob5)
    _, seq_m = balance("FX3", U, M)
    t6 = dict(pay(M, D["address"], 5, seq_m, ms_fee), SigningPubKey="")
    parts = [json.dumps(dict(t6, Signers=[e])) for e in four(json.dumps(t6))]
    cb = xj("FX3", "uov-combine", *parts)
    judge("xrpl.js's multisign of the four entries", cb["tx_blob"])
    submit_ok("FX3", U, cb["tx_blob"], "the four-signer payment xrpl.js combined")
    tx_validated("FX3", U, cb["hash"], full=cb["tx_blob"])
    bal_m1, _ = balance("FX3", U, M)
    bal_d3, _ = balance("FX3", U, D["address"])
    expect("FX3", bal_m0 - bal_m1 == 9 * XRP + 2 * ms_fee and bal_d3 == bal_d2 + 9 * XRP,
           f"the account paid 4 + 5 XRP and two fees of {ms_fee} drops")
    n3 = agreed("FX3", bad, "four signers from two libraries")
    check("FX3", "Multi-sign: Falcon and UOV signers, each library signing for its own, on one transaction",
          f"{M} SignerList [{', '.join(signers)}] (Falcon by xrpl.js, Falcon by the SDK, UOV by xrpl.js, UOV by the SDK; "
          f"each UOV key published by the library that signs with it), quorum 4; submit_multisigned "
          f"{r5['tx_json']['hash']} and xrpl.js's `multisign` {cb['hash']}: tesSUCCESS; the SDK verifies all four; "
          f"xrpl.js verifies each signer in the branch of its algorithm (no xrpl.js branch here has both: the other one "
          f"answers {'; '.join(foreign)}); {n3} comparisons agree")

    # ---- FX4. Batch: one library's outer signature, the other's BatchSigner
    bad = []
    bal_d4, _ = balance("FX4", U, D["address"])
    inner = lambda src, seq: {"RawTransaction": {"TransactionType": "Payment", "Account": src, "Destination": D["address"],
                                                 "Amount": str(XRP), "Sequence": seq, "Fee": "0", "SigningPubKey": "",
                                                 "Flags": TF_INNER_BATCH_TXN, **net()}}
    batches = []
    for outer_lib in (L2, "SDK"):
        _, seq_a = balance("FX4", U, A["address"])
        _, seq_b = balance("FX4", U, B["address"])
        first, other = (A, B) if outer_lib == L2 else (B, A)
        seq_first, seq_other = (seq_a, seq_b) if outer_lib == L2 else (seq_b, seq_a)
        outer = {"TransactionType": "Batch", "Account": first["address"], "Sequence": seq_first, "Flags": TF_ALL_OR_NOTHING,
                 "Fee": str(base_fee * (2 + 2 + 1)), **net(),
                 "RawTransactions": [inner(first["address"], seq_first + 1), inner(other["address"], seq_other)]}
        if outer_lib == L2:
            bs = sdk("FX4", T, "batch-signers", json.dumps(outer), f"{B['seed']}:falcon:{B['address']}:key", "--profile", "alphanet")
            bt = xj("FX4", "falcon-sign", A["seed"], json.dumps(bs["tx_json"]))
        else:
            e = xj("FX4", "falcon-batch-signer", A["seed"], "falcon", json.dumps(outer), A["address"])
            bt = sdk("FX4", T, "falcon-batch", B["seed"], "falcon", json.dumps(dict(outer, BatchSigners=[{"BatchSigner": e["BatchSigner"]}])))
        vs_ = sdk("FX4", T, "falcon-verify", bt["tx_blob"])
        vx_ = xj("FX4", "falcon-verify", bt["tx_blob"])
        what = f"a Batch, outer signature by {outer_lib}, BatchSigner by {'the SDK' if outer_lib == L2 else L2}"
        agree("FX4", f"{what}: outer signature and BatchSigner",
              {"SDK": [vs_["verify"], vs_["check"]], L2: [vx_.get("signature"), vx_["batch_signers"][0]["verify"] and vx_["check"]],
               "expected": [True, "Valid"]}, bad)
        agree("FX4", f"{what}: ID, re-encoding, inner IDs", {"SDK": [vs_["hash"], vs_["reencodes_to_same_blob"]],
                                                             L2: [vx_["hash"], vx_["reencodes_to_same_blob"]]}, bad)
        submit_ok("FX4", U, bt["tx_blob"], what)
        tx_validated("FX4", U, bt["hash"], full=bt["tx_blob"])
        for i in bt["inner_transactions"]:
            tx_validated("FX4", U, i["hash"])
        batches.append((outer_lib, bt))
    bal_d5, _ = balance("FX4", U, D["address"])
    expect("FX4", bal_d5 == bal_d4 + 4 * XRP, "the four inner payments applied: destination +4 XRP")
    n4 = agreed("FX4", bad, "Batches across the libraries")
    check("FX4", "Batch: a Falcon outer signature from one library, a Falcon BatchSigner from the other, both ways",
          "; ".join(f"outer by {lib}: {bt['hash']} tesSUCCESS, inner {', '.join(i['hash'][:16] + '…' for i in bt['inner_transactions'])}"
                    for lib, bt in batches) + f"; both libraries verify every signature; {n4} comparisons agree")

    # ---- FX5. a payment channel with a Falcon key: claims across the libraries
    bad = []
    _, seq_a = balance("FX5", U, A["address"])
    pc = xj("FX5", "falcon-sign", A["seed"], json.dumps({
        "TransactionType": "PaymentChannelCreate", "Account": A["address"], "Destination": D["address"],
        "Amount": str(10 * XRP), "SettleDelay": 86400, "PublicKey": A["public_key"], "Fee": str(base_fee),
        "Sequence": seq_a, "Flags": 0, **net()}))
    vpc = sdk("FX5", T, "falcon-verify", pc["tx_blob"])
    agree("FX5", "xrpl.js's PaymentChannelCreate in the SDK", {L2: [pc["verify"], pc["hash"]], "SDK": [vpc["verify"], vpc["hash"]]}, bad)
    submit_ok("FX5", U, pc["tx_blob"], "xrpl.js's PaymentChannelCreate with the 897-byte Falcon key")
    tc, _ = tx_validated("FX5", U, pc["hash"], full=pc["tx_blob"])
    chan = next((n["CreatedNode"]["LedgerIndex"] for n in tc["meta"]["AffectedNodes"]
                 if n.get("CreatedNode", {}).get("LedgerEntryType") == "PayChannel"), None)
    expect("FX5", chan is not None, "the metadata creates a PayChannel")
    amount = str(3 * XRP)
    rr = stream_hex("xrpl-pq-lab FX5 random", 88)
    cs = sdk("FX5", T, "falcon-claim", "--random", rr, A["seed"], chan, amount)
    cx = xj("FX5", "falcon-claim", "--random", rr, A["seed"], chan, amount)
    agree("FX5", "a claim signature from the same 88 random bytes", {"SDK": cs["signature"], L2: cx["signature"]}, bad)
    cxo = xj("FX5", "falcon-claim", A["seed"], chan, amount)
    cso = sdk("FX5", T, "falcon-claim", A["seed"], chan, amount)
    cvx = lambda sig: rpc("FX5", "channel_verify", {"channel_id": chan, "amount": amount, "public_key": A["public_key"],
                                                    "signature": sig}, U).get("signature_verified")
    agree("FX5", "xrpl.js's claim signature (signPaymentChannelClaim)",
          {L2: cxo["verify"], "SDK": sdk("FX5", T, "claim-verify", chan, amount, cxo["signature"], A["public_key"])["verify"],
           "xrpld channel_verify": cvx(cxo["signature"])}, bad)
    agree("FX5", "the SDK's claim signature",
          {"SDK": cso["verify"], L2: xj("FX5", "falcon-claim-verify", chan, amount, cso["signature"], A["public_key"])["verify"],
           "xrpld channel_verify": cvx(cso["signature"])}, bad)
    flipped = cxo["signature"][:666] + f"{int(cxo['signature'][666:668], 16) ^ 1:02X}" + cxo["signature"][668:]
    agree("FX5", "xrpl.js's claim signature with one byte flipped",
          {L2: xj("FX5", "falcon-claim-verify", chan, amount, flipped, A["public_key"])["verify"],
           "SDK": sdk("FX5", T, "claim-verify", chan, amount, flipped, A["public_key"])["verify"],
           "xrpld channel_verify": bool(cvx(flipped)), "expected": False}, bad)
    _, seq_d = balance("FX5", U, D["address"])
    claim = lambda sig, seq: json.dumps({"TransactionType": "PaymentChannelClaim", "Account": D["address"], "Channel": chan,
                                         "Balance": amount, "Amount": amount, "Signature": sig, "PublicKey": A["public_key"],
                                         "Fee": str(base_fee), "Sequence": seq, "Flags": 0, **net()})
    cb = sdk("FX5", T, "falcon-sign", D["seed"], claim(flipped, seq_d))
    _, got_c, msg_c = refused("FX5", U, cb["tx_blob"], "a claim with xrpl.js's claim signature, one byte flipped", D["address"])
    cg = xj("FX5", "falcon-sign", D["seed"], claim(cxo["signature"], seq_d))
    vcg = sdk("FX5", T, "falcon-verify", cg["tx_blob"])
    agree("FX5", "xrpl.js's PaymentChannelClaim in the SDK", {L2: [cg["verify"], cg["hash"]], "SDK": [vcg["verify"], vcg["hash"]]}, bad)
    bal_d6, _ = balance("FX5", U, D["address"])
    submit_ok("FX5", U, cg["tx_blob"], "the claim with xrpl.js's claim signature, signed by xrpl.js")
    tx_validated("FX5", U, cg["hash"], full=cg["tx_blob"])
    bal_d7, _ = balance("FX5", U, D["address"])
    node_c = entry("FX5", U, {"payment_channel": chan})
    expect("FX5", int(node_c.get("Balance", 0)) == 3 * XRP and bal_d7 == bal_d6 + 3 * XRP - base_fee,
           "the channel paid 3 XRP to the destination")
    n5 = agreed("FX5", bad, "claims across the libraries")
    check("FX5", "A Falcon payment channel: claim signatures made by each library, checked by the other and by xrpld",
          f"xrpl.js's PaymentChannelCreate {pc['hash']} → channel {chan[:16]}…; the same 88 random bytes: the same "
          f"666-byte claim signature from both; xrpl.js's claim signature: the SDK and channel_verify true; the SDK's: "
          f"xrpl.js and channel_verify true; one byte flipped: false in all three, and a claim with it → {got_c}: {msg_c}; "
          f"the claim {cg['hash']} (xrpl.js's claim signature) tesSUCCESS, Balance 3 XRP; {n5} comparisons agree")

    # ---- FX6. forged Falcon signatures, judged by both libraries and refused by xrpld
    bad, refused_ids = [], {cb["hash"].upper()}
    _, seq_a = balance("FX6", U, A["address"])
    txf = json.dumps(pay(A["address"], D["address"], 1, seq_a))
    g = None
    for _ in range(8):   # a signature that ends in padding, so the unpadded and nonzero-padding forgeries exist
        g = xj("FX6", "falcon-sign", A["seed"], txf)
        if g["tx_json"]["TxnSignature"].endswith("00"):
            break
    expect("FX6", g["tx_json"]["TxnSignature"].endswith("00"), "an xrpl.js signature with zero padding at its end")
    forged = []
    for kind in ("flip", "unpadded", "nonzero-padding", "header"):
        fg = sdk("FX6", T, "falcon-forge", g["tx_blob"], kind)
        vx_ = xj("FX6", "falcon-verify", fg["tx_blob"])
        agree("FX6", f"xrpl.js's payment, forged ({kind})",
              {"SDK": fg["sdk_verify"] is True, f"{L2} verifySignature": vx_.get("verify_signature"),
               f"{L2} keypairs.verify": vx_["verify"], "expected": False}, bad)
        _, got, msg = refused("FX6", U, fg["tx_blob"], f"Falcon signature forged ({kind})", A["address"])
        refused_ids.add(fg["hash"].upper())
        forged.append((kind, fg["signature_len"], got, msg))
    submit_ok("FX6", U, g["tx_blob"], "xrpl.js's genuine payment, after its four forgeries")
    tx_validated("FX6", U, g["hash"], full=g["tx_blob"])
    n6 = agreed("FX6", bad, "forgeries")
    check("FX6", "Forged Falcon signatures (flip, unpadded, nonzero padding, header) refused by the SDK, xrpl.js and xrpld",
          "; ".join(f"{k} ({n} bytes) → {got}: {msg}" for k, n, got, msg in forged)
          + f"; both libraries answer false for each; each changed nothing; xrpl.js's genuine payment {g['hash']} then "
          f"applied; {n6} comparisons agree")

    # ---- FX7. the same bytes: every ledger of the run in both libraries
    bad = []
    last = int(rpc("FX7", "ledger", {"ledger_index": "validated"}, U)["ledger_index"])
    keep, n_ledgers, n_txs, types, seen = [], 0, 0, set(), set()
    tmp = tempfile.mkdtemp(prefix="referee-ledgers-")
    for i in range(2, last + 1):
        lg = rpc("FX7", "ledger", {"ledger_index": i, "binary": True, "transactions": True, "expand": True,
                                   "api_version": 2}, U)
        txs = lg.get("ledger", {}).get("transactions") or []
        if not txs:
            continue
        path = os.path.join(tmp, f"ledger-{i}.json")
        with open(path, "w") as fh:
            json.dump(lg, fh)
        vr = sdk("FX7", T, "uov-ledger-verify", path)
        expect("FX7", vr.get("verified") and all(t["blob_hashes_to_id"] for t in vr["transactions"]),
               f"ledger {i}: the SDK rebuilds its hashes, every blob hashes to its ID")
        kind = {t["id"].upper(): t["type"] for t in vr["transactions"]}
        # xrpl.js xrplf/falcon has no PQKeySet (242): the UOV signers' PQKeySets go to xrplf/alphanet-quantum-uov
        uov_ = [t["tx_blob"] for t in txs if kind.get(t["hash"].upper()) == "PQKeySet"]
        rest = [t["tx_blob"] for t in txs if kind.get(t["hash"].upper()) != "PQKeySet"]
        rx = (xj("FX7", "falcon-reencode", *rest)["transactions"] if rest else []) + \
             (xj("FX7", "uov-reencode", *uov_)["transactions"] if uov_ else [])
        agree("FX7", f"ledger {i}: the transaction IDs", {"xrpld": sorted(t["hash"].upper() for t in txs),
                                                          "SDK": sorted(kind), L2: sorted(r["hash"] for r in rx)}, bad)
        agree("FX7", f"ledger {i}: xrpl.js decodes and encodes back every transaction byte for byte",
              {L2: [r["reencodes"] for r in rx], "expected": [True] * len(txs)}, bad)
        n_ledgers += 1
        n_txs += len(txs)
        types |= set(kind.values())
        seen |= set(kind)
        keep.append(lg)
    expect("FX7", not (refused_ids & seen), "no refused blob's ID is in any ledger of the run")
    if ledgers_out:
        with open(ledgers_out, "w") as fh:
            json.dump({"source": "xrpld xrplf/alphanet-uov-falcon @8b755aec22, standalone referee (Falcon xrpl.js "
                                 "cross-check), `ledger` binary expand api_version 2", "ledgers": keep}, fh)
    n7 = agreed("FX7", bad, "the same bytes")
    check("FX7", "Every ledger of the run: the same transactions, IDs and bytes in xrpld, the SDK and xrpl.js",
          f"{n_ledgers} ledgers with transactions, {n_txs} transactions ({', '.join(sorted(types))}): the SDK rebuilds "
          f"each ledger's hashes; xrpl.js decodes every transaction and encodes it back byte for byte with xrpld's ID "
          f"(xrplf/falcon, and xrplf/alphanet-quantum-uov for the PQKeySets); none of the {len(refused_ids)} refused "
          f"blobs is in any of them; {n7} comparisons agree")


HEX = re.compile(r"[0-9A-F]+")


def compact(v, table, at=4096):
    """`v` with each uppercase hex string of `at` or more digits kept once in `table`, by its bytes' SHA-256."""
    if isinstance(v, dict):
        return {k: compact(x, table, at) for k, x in v.items()}
    if isinstance(v, list):
        return [compact(x, table, at) for x in v]
    if isinstance(v, str) and len(v) >= at and len(v) % 2 == 0 and HEX.fullmatch(v):
        h = hashlib.sha256(bytes.fromhex(v)).hexdigest().upper()
        table[h] = v
        return f"hex-blob:sha256:{h}"
    return v


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc", default="http://127.0.0.1:15905")
    ap.add_argument("--tool", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--label", default="SDK", help="name of --tool in the report (e.g. xrpl.js)")
    ap.add_argument("--tool2", help="optional second tool for check x (cross-check: derive, verify, sign both ways)")
    ap.add_argument("--label2", default="xrpl.js")
    ap.add_argument("--new", action="store_true", help="also run checks f-k (the SDK's pq_referee only)")
    ap.add_argument("--ledgers-out", help="write the binary ledgers check j (or U7) read to this file")
    ap.add_argument("--uov", action="store_true", help="run the UOV suite U0-U7 instead (the SDK's pq_referee only)")
    ap.add_argument("--falcon", action="store_true", help="run the Falcon suite F0-F8 instead (pq_referee, feature falcon)")
    ap.add_argument("--uovx", action="store_true", help="run the UOV cross-check UX0-UX6 instead (--tool2: xrpljs_tool.cjs)")
    ap.add_argument("--falconx", action="store_true", help="run the Falcon cross-check FX0-FX7 instead (--tool2: xrpljs_tool.cjs)")
    a = ap.parse_args()
    LABELS[:] = [a.label, a.label2]
    U, T = a.rpc, a.tool
    TOOL[0] = T
    if (a.uovx or a.falconx) and not a.tool2:
        ap.error("--uovx and --falconx need --tool2 (the xrpl.js driver)")
    ok = True
    try:
        if a.uov:
            uov_checks(U, T, a.ledgers_out)
            raise Done   # the UOV suite replaces checks 0, a-e
        if a.falcon:
            falcon_checks(U, T, a.ledgers_out)
            raise Done   # so does the Falcon suite
        if a.uovx:
            uovx_checks(U, T, a.tool2, a.ledgers_out)
            raise Done   # and the cross-checks
        if a.falconx:
            falconx_checks(U, T, a.tool2, a.ledgers_out)
            raise Done

        # ---- 0. the referee itself
        si = rpc("0", "server_info", {}, U)["info"]
        expect("0", si.get("peers", 0) == 0, "0 peers")
        NET[0] = int(si.get("network_id") or 0)
        f = rpc("0", "feature", {"feature": "Quantum"}, U)
        q = f.get(QUANTUM_ID) or next(iter(v for k, v in f.items() if isinstance(v, dict) and v.get("name") == "Quantum"), {})
        expect("0", q.get("enabled") is True, "feature Quantum enabled: true")
        WS["on"], _ = feature_enabled("0", U, "WitnessSeparation")
        WS["ocm"], _ = feature_enabled("0", U, "OnChainManifests")
        check("0", "Quantum enabled on the standalone referee", f"feature → {QUANTUM_ID} enabled:{q.get('enabled')}, "
              f"supported:{q.get('supported')}; build_version {si.get('build_version')}; peers {si.get('peers')}; "
              f"WitnessSeparation enabled:{WS['on']}, OnChainManifests enabled:{WS['ocm']}"
              + (f"; network_id {NET[0]}: every transaction carries it" if net() else ""))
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
               "Amount": str(amt1), "Fee": str(base_fee + 2), "Sequence": seq_a, "Flags": 0, **net()}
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
               "Amount": str(7 * XRP), "Fee": str(base_fee + 2), "Sequence": seq_e, "Flags": 0, **net()}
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
               "Fee": str(fee_ms), "Sequence": seq_m, "Flags": 0, "SigningPubKey": "", **net()}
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
    except Done:
        pass
    except Fail as e:
        ok = False
        checks.append({"id": "STOP", "check": "stopped", "verdict": "FAIL", "detail": str(e)})
    except Exception as e:  # noqa: BLE001
        ok = False
        checks.append({"id": "STOP", "check": "error", "verdict": "FAIL", "detail": f"{type(e).__name__}: {e}"})
    record = {"when": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "ok": ok, "witness_separation": WS["on"],
              "on_chain_manifests": WS["ocm"], "tx_binary_forms": FORMS, "checks": checks, "log": log}
    if a.uovx or a.falconx:
        record = dict(record, comparisons=COMPARISONS)
    if a.uov or a.falcon or a.uovx or a.falconx:
        blobs = {}
        record = dict(record, numbering="AlphaNet", network_id=NET[0], log=compact(log, blobs), hex_blobs=blobs)
    with open(a.out, "w") as fh:
        json.dump(record, fh, indent=1)
    if LABELS[0] != "SDK":   # the tool under test is not the SDK: name it in the report
        for c in checks:
            if c["id"] != "x":
                c["check"], c["detail"] = (c[k].replace("SDK", LABELS[0]) for k in ("check", "detail"))
    for c in checks:
        print(f"{c['id']:5} {c['verdict']:4} {c['check']}\n      {c['detail']}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
