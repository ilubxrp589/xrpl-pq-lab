#!/usr/bin/env python3
"""The mempool drill (2026-12-08): every post-quantum algorithm's transactions through XRPLF's xrpld and through our
engine's mempool check, compared verdict by verdict.

A private network of xrpld built from XRPLF's xrplf/alphanet-uov-falcon @8b755aec22 (the code AlphaNet runs), on
localhost, network ID 24199, with AlphaNet's numbering. Every transaction is signed by our SDK's pq_referee (branch
pq/algorithms, told the network with `--profile alphanet --network-id 24199`), then:
  1. checked by the engine's mempool (`mempool::validate_transaction`, feature pq, via the engine's example
     pq_mempool_check) against the network's state at that moment: the newest validated ledger (the state the engine
     would hold) and, for the record, xrpld's open ledger ("current", which the engine does not have);
  2. submitted to xrpld (n1's admin JSON-RPC on 127.0.0.1), and followed to its final result.
The two verdicts are compared by the mapping below (MAPPING), written before the run.

    python3 -I mempool_drill.py smoke --ref <pq_referee>                         every SDK command used, offline
    python3 -I mempool_drill.py keys --ref <pq_referee> --dir <keys dir>        validator tokens (uov-validator-token)
    python3 -I -u mempool_drill.py run --mode on|off --ref <pq_referee> --check <pq_mempool_check> --out <dir> \
        [--keys <keys dir>]

`on`: Quantum, QuantumUOV, QuantumFalcon, OnChainManifests and BatchV1_1 enabled from genesis (the validators sign with
UOV keys from the SDK's validator tokens). `off`: none of them (classic validators), a few of the same transactions.

2026-12-09 (`--name mempool-complete`): the same transactions, judged by the engine's complete mempool check (engine
docs/post-quantum/mempool-complete-2026-12-09.md), with the mapping above (version 2) and added rows: multi-signatures
and batch signers of every key type with a forgery of each (MK, BK), Batch's rules (BK7-BK10), and the classic refusals
the engine now decides (Q1-Q8; off network O8).
Seeds stay in memory and in the mode-700 keys dir; no record holds one.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request

RPC = "http://127.0.0.1:15921"
AMENDMENTS_KEY = "7DB0788C020F02780A673DC74757F23823FA3014C1866E72CC4CD8B226CD6EF4"   # keylet::amendments
NETWORK_ID = 24199
NUMBERING = ["--profile", "alphanet", "--network-id", str(NETWORK_ID)]
GENESIS_SEED = "snoPBrXtMeMyMHUVTgbuqAfg1SUTb"      # the public "masterpassphrase" seed of every rippled test network
GENESIS = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
XRP = 1_000_000
UOV_FORM_LEN = 46_593
TF_INNER_BATCH_TXN, TF_ALL_OR_NOTHING = 0x40000000, 0x00010000
UNIT = 20            # drops per signature-unit (twice the base fee) except where a fee is the point
B58 = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"

# ---- the mapping, written before the run ---------------------------------------------------------------------
# What xrpld answered (its class) -> the engine verdict that agrees. The engine's mempool answers Valid, Invalid(reason)
# or Held(reason) (ValidationResult). Since 2026-12-09 (engine docs/post-quantum/mempool-complete-2026-12-09.md) it runs
# xrpld's whole signature check (every multi-signer, counterparty, sponsor and batch signer, every key type), the local
# checks, a preflight subset (the type's amendment, NetworkID, flags, fields, Batch's inner rules, a channel claim's
# signature, PQKeySet) and a preclaim subset (the account, a used sequence, the fee floor at the base load, the
# balance), against the validated ledger. Its reasons start with xrpld's code where xrpld has one ("temDISABLED: ...").
# Version 1 (2026-12-08, run drill-2026-12-08-mempool) had ten known differences; see MAPPING_V1 in git history.
MAPPING = [
    ("applied (tesSUCCESS, tec) or queued (terQUEUED)", "Valid"),
    ("invalidTransaction at ingress: a bad signature, the local checks, an inner Batch transaction alone, an "
     "amendment gate", "Invalid"),
    ("tem (preflight) or tef", "Invalid, with the same code when the engine names one"),
    ("ter or tel (terNO_PQ_KEY, terNO_ACCOUNT, terINSUF_FEE_B, telINSUF_FEE_P, the NetworkID codes)",
     "Held, with the same code"),
    ("a SetManifest envelope refused for now (\"Fee is not the canonical SetManifest fee\", \"An amendment this "
     "SetManifest needs is not enabled.\": invalidTransaction, no verdict cached)", "Held"),
    ("DOCUMENTED: accepted because xrpld's open ledger holds an entry the validated ledger does not yet",
     "Held (terNO_PQ_KEY): the engine has no open ledger; its check against the open ledger says Valid"),
    ("DOCUMENTED: accepted with a fee above the mempool's cap (10 XRP)",
     "Invalid (\"fee too high ... local policy\"): a deliberate local policy, XRPL_MEMPOOL_MAX_FEE_DROPS"),
]
AMENDMENT_WORDS = ("before Quantum", "QuantumUOV", "QuantumFalcon", "not enabled", "OnChainManifests")
NOT_FINAL = ("canonical SetManifest", "amendment this SetManifest")


def code_of(reason):
    """The xrpld code a reason starts with ("temDISABLED: ..." -> temDISABLED), or None."""
    m = re.match(r"(te[lmfr][A-Z_]+):", reason or "")
    return m.group(1) if m else None


def xrpld_class(prelim, final, detail):
    if final == "tesSUCCESS" or str(final).startswith("tec") or prelim == "terQUEUED":
        return "accepted"
    if prelim == "invalidTransaction" and any(w in (detail or "") for w in NOT_FINAL):
        return "held"
    if prelim == "invalidTransaction" or prelim.startswith(("tem", "tef")) or prelim == "notEnabled":
        return "refused"
    if prelim.startswith(("ter", "tel")):
        return "held"
    if prelim.startswith(("tes", "tec")):
        return "accepted-not-validated"
    return "other"


def judge(rec):
    """agree | agree (another code) | documented | MISMATCH, for the engine's verdict on the validated ledger."""
    cls = xrpld_class(rec["prelim"], rec["final"], rec.get("prelim_detail"))
    e = rec["engine"]["validated"]
    v, why = e.get("verdict"), e.get("reason", "") or ""
    known = rec.get("known") or ""
    if cls == "accepted":
        if v == "Valid":
            return "agree", ""
        if v == "Held" and known == "open-ledger":
            return "documented", "no open ledger: the entry is in xrpld's open ledger, not yet in a validated one"
        if v == "Invalid" and why.startswith("fee too high") and known == "fee-cap":
            return "documented", "a local policy: the mempool's 10 XRP fee cap (XRPL_MEMPOOL_MAX_FEE_DROPS)"
        return "MISMATCH", ""
    want = {"refused": "Invalid", "held": "Held"}.get(cls)
    if want is None or v != want:
        return "MISMATCH", f"xrpld class {cls}"
    code = code_of(why)
    if code is None or not rec["prelim"].startswith("te") or code == rec["prelim"]:
        return "agree", ""
    return "agree (another code)", f"both {want}; xrpld {rec['prelim']}, the engine {code}"


# ---- plumbing -----------------------------------------------------------------------------------------------------
def post(body, timeout=60):
    req = urllib.request.Request(RPC, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def rpc(method, **params):
    return post({"method": method, "params": [params]})["result"]


REF = [None]
ARGDIR = []


def tool(*args, numbering=True):
    argv = []
    for a in args:
        if len(a) > 100_000:
            if not ARGDIR:
                ARGDIR.append(tempfile.mkdtemp(prefix="mempool-args-"))
            path = os.path.join(ARGDIR[0], f"arg-{len(os.listdir(ARGDIR[0]))}.txt")
            with open(path, "w") as fh:
                fh.write(a)
            argv.append("@" + path)
        else:
            argv.append(a)
    p = subprocess.run([REF[0], *(NUMBERING if numbering else []), *argv], capture_output=True, text=True,
                       timeout=300)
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
    return int((rpc("server_info")["info"].get("validated_ledger") or {}).get("seq", 0))


def seq_of(addr):
    return int(rpc("account_info", account=addr, ledger_index="current")["account_data"]["Sequence"])


def wait_ledgers(n=1):
    target = validated_seq() + n
    while validated_seq() < target:
        time.sleep(0.5)


def base(src, ttype, n_sig=1, seq=None, **fields):
    tx = {"TransactionType": ttype, "Account": src, "Sequence": seq if seq is not None else seq_of(src),
          "Fee": str(UNIT * n_sig), "Flags": 0, "NetworkID": NETWORK_ID, "LastLedgerSequence": validated_seq() + 15}
    tx.update(fields)
    return tx


def flip(blob, field_hex, at):
    i = blob.find(field_hex.upper())
    need(i >= 0, "the field to forge is in the blob")
    pos = i + 2 * at
    return blob[:pos] + f"{int(blob[pos:pos + 2], 16) ^ 1:02X}" + blob[pos + 2:]


def sha256(b):
    return hashlib.sha256(b).hexdigest().upper()


def txid(blob_hex):
    """The transaction ID: SHA-512Half of "TXN\\0" and the blob."""
    return hashlib.sha512(b"TXN\x00" + bytes.fromhex(blob_hex)).hexdigest()[:64].upper()


def b58decode(s):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\0" * (len(s) - len(s.lstrip(B58[0]))) + raw


# ---- keys: the validators' tokens, made by the SDK's new uov-validator-token -------------------------------------
def keys(a):
    REF[0] = a.ref
    os.makedirs(a.dir, mode=0o700, exist_ok=True)
    os.chmod(a.dir, 0o700)
    vals, public = [], []
    for name, master_type in (("n1", "uov"), ("n2", "ed25519"), ("n3", "secp256k1")):
        master_seed, signing_seed = tool("uov-keygen")["seed"], tool("uov-keygen")["seed"]
        signing = tool("uov-derive", signing_seed)
        t = tool("uov-validator-token", master_seed, master_type, signing_seed, "1")
        # The checks uov_keys.py made by hand on 8 December, now on the SDK's token.
        need(t["verify"] is True, f"{name}: the manifest's two signatures verify")
        inner = json.loads(base64.b64decode(t["validator_token"], validate=True))
        need(sorted(inner) == ["manifest", "validation_secret_key"], f"{name}: the token holds manifest and secret only")
        need(base64.b64decode(inner["manifest"]).hex().upper() == t["manifest"], f"{name}: the token's manifest")
        raw = b58decode(signing_seed)
        need(len(raw) == 21 and raw[0] == 0x21, f"{name}: a family seed")
        secret = hashlib.sha512(raw[1:17]).digest()[:32]
        need(inner["validation_secret_key"] == secret.hex().upper(),
             f"{name}: the secret is SHA-512Half of the family seed's 16 bytes (as uov_keys.py derived it)")
        need(sha256(secret) == signing["private_key_sha256"] == t["validation_secret_key_sha256"],
             f"{name}: its SHA-256 is uov-derive's")
        need(t["signing_key_name"] == signing["validator_reference"], f"{name}: the signing key is the seed's UOV key")
        need(t["master_entry_index"] != "" and t["signing_entry_index"] != "", f"{name}: entry indexes reported")
        compact = json.dumps(inner, separators=(",", ":")).encode()
        need(base64.b64decode(t["validator_token"]) == compact, f"{name}: compact JSON, as xrpld's own tokens")
        pub = {"name": name, "master_type": master_type, "master_name": t["master_key_name"],
               "master_config": t["validators_entry"], "master_account": t["master_account"],
               "signing_reference": t["signing_key_name"], "manifest_len": t["manifest_len"],
               "manifest_sha256": t["manifest_sha256"], "master_entry_index": t["master_entry_index"],
               "signing_entry_index": t["signing_entry_index"], "token_chars": len(t["validator_token"])}
        public.append(pub)
        vals.append(dict(pub, token=t["validator_token"], manifest=t["manifest"]))
        print(f"{name}: {master_type} master {t['master_key_name'][:12]}…, UOV signing key "
              f"{t['signing_key_name'][:12]}…, manifest {t['manifest_len']} bytes, token {len(t['validator_token'])} "
              f"characters", flush=True)
    with open(os.path.join(a.dir, "keys.json"), "w") as f:
        json.dump(vals, f)
    os.chmod(os.path.join(a.dir, "keys.json"), 0o600)
    json.dump(public, open(os.path.join(a.dir, "public.json"), "w"), indent=1)
    with open(os.path.join(a.dir, "manifests.hex"), "w") as f:
        f.write("".join(v["manifest"] + "\n" for v in vals))


# ---- the run ------------------------------------------------------------------------------------------------------
TXS, ACCOUNTS, OUT = [], {}, {}
CHECKER = [None]


def engine(blob, ledgers=("validated", "current")):
    """The engine's mempool verdict on `blob`, against each ledger named, before the blob goes to xrpld."""
    p = CHECKER[0]
    p.stdin.write(json.dumps({"id": len(TXS), "blob": blob, "ledgers": list(ledgers)}) + "\n")
    p.stdin.flush()
    line = p.stdout.readline()
    need(bool(line), "the engine's checker answered")
    ans = json.loads(line)
    return {c.get("ledger"): c for c in ans.get("checks", [])}


def save():
    if not OUT.get("path"):
        return
    rec = dict(OUT["head"], finished=time.strftime("%Y-%m-%dT%H:%M:%S%z"), accounts=ACCOUNTS, transactions=TXS,
               notes=OUT.get("notes", {}))
    with open(OUT["path"] + ".tmp", "w") as fh:
        json.dump(rec, fh, indent=1)
    os.replace(OUT["path"] + ".tmp", OUT["path"])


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


def submit(step, group, intent, signed, signed_by, algorithms, expect_prelim, expect_final, expect_engine,
           blob=None, note="", known="", wait=True, manifest=None, submitted_as=None, signing_tool="our SDK"):
    """Engine check first (the state at this moment), then xrpld; record both. `expect_final` None: it must never
    reach a validated ledger. `manifest`: submit {"manifest": hex} instead (xrpld builds the envelope; `blob` is the
    SDK's identical envelope, which the engine checks)."""
    blob = (blob or signed["tx_blob"]).upper()
    h = (signed.get("hash") or "").upper()
    tj = signed.get("tx_json") or {}
    eng = engine(blob)
    if manifest:
        r = rpc("submit", manifest=manifest)
    else:
        r = rpc("submit", tx_blob=blob)
    prelim = r.get("engine_result") or r.get("error") or ""
    detail = r.get("engine_result_message") or r.get("error_exception") or r.get("error_message") or ""
    if r.get("tx_json", {}).get("hash"):
        need(r["tx_json"]["hash"].upper() == h, f"{step}: xrpld's ID of the submitted transaction = the SDK's")
    if manifest and r.get("tx_blob"):
        need(r["tx_blob"].upper() == blob, f"{step}: xrpld's SetManifest envelope = the SDK's, byte for byte")
    rec = {"id": step, "group": group, "intent": intent, "tx_type": tj.get("TransactionType", ""),
           "signed_by": signed_by, "algorithms": algorithms, "hash": h, "blob": blob, "prelim": prelim,
           "prelim_detail": detail, "submit_answer": {k: r.get(k) for k in (
               "engine_result", "engine_result_code", "engine_result_message", "error", "error_exception",
               "error_message", "applied", "broadcast", "kept", "queued", "accepted") if k in r},
           "expected_prelim": expect_prelim, "expected_final": expect_final or "not in a validated ledger",
           "expected_engine": expect_engine, "known": known, "note": note,
           "submitted_as": submitted_as or ("submit {manifest}" if manifest else "submit (tx_blob)"),
           "signing_tool": signing_tool, "engine": eng,
           "last_ledger_sequence": tj.get("LastLedgerSequence")}
    ok_prelim = prelim in (expect_prelim if isinstance(expect_prelim, list) else [expect_prelim])
    if expect_final is not None and not wait:
        # followed later (the fundings, U9): judged once its final result is known
        rec.update(final="(pending)", validated=False, ledger_index=None)
        print(f"  ..    {step:5} xrpld {prelim:20} (final result followed later) engine "
              f"{eng.get('validated', {}).get('verdict')}/{eng.get('current', {}).get('verdict')}", flush=True)
        TXS.append(rec)
        save()
        return rec
    if expect_final is None:
        rec.update(final="not in a validated ledger", validated=False, ledger_index=None)
    else:
        t = wait_final(h, tj.get("LastLedgerSequence")) if prelim.startswith(("tes", "tec", "ter")) else None
        if t:
            rec.update(final=t["meta"]["TransactionResult"], validated=True, ledger_index=int(t["ledger_index"]))
            rb = rpc("tx", transaction=h, binary=True)
            rec["meta"] = rb.get("meta")
            rec["ledger_blob_equal"] = str(rb.get("tx") or rb.get("tx_blob") or "").upper() == blob
        else:
            rec.update(final="not in a validated ledger", validated=False, ledger_index=None)
    finish(rec, ok_prelim)
    TXS.append(rec)
    save()
    return rec


def finish(rec, ok_prelim=None):
    if ok_prelim is None:
        ep = rec["expected_prelim"]
        ok_prelim = rec["prelim"] in (ep if isinstance(ep, list) else [ep])
    ef = rec["expected_final"]
    xrpld_ok = ok_prelim and rec["final"] == ef and rec.get("ledger_blob_equal", True)
    verdict, why = judge(rec)
    e = rec["engine"].get("validated", {})
    # "Held" or "Held:telINSUF_FEE_P": the verdict, and the start of its reason when one is written.
    want_v, _, want_r = rec["expected_engine"].partition(":")
    eng_ok = e.get("verdict") == want_v and (e.get("reason") or "").startswith(want_r)
    rec.update(xrpld_as_expected=xrpld_ok, engine_verdict=e.get("verdict"), engine_reason=e.get("reason"),
               engine_current=rec["engine"].get("current", {}).get("verdict"), comparison=verdict,
               comparison_note=why, engine_as_expected=eng_ok, match=bool(xrpld_ok and eng_ok))
    print(f"  {'ok  ' if rec['match'] else 'FAIL'}  {rec['id']:5} xrpld {rec['prelim']:20} → {rec['final']:26} "
          f"engine {e.get('verdict')}/{rec['engine'].get('current', {}).get('verdict')} "
          f"[{verdict}{': ' + why if why else ''}] {e.get('reason', '')[:70]}", flush=True)


def inner_rows(parent, signed, label):
    """One row per inner transaction of a Batch that applied (in its ledger, no signature of its own)."""
    for n, it in enumerate(signed.get("inner_transactions", []), 1):
        h = it["hash"].upper()
        t = rpc("tx", transaction=h, binary=False)
        meta = rpc("tx", transaction=h, binary=True).get("meta") if t.get("validated") else None
        rec = {"id": f"{parent['id']}.{n}", "group": parent["group"], "intent": f"inner: {label[n - 1]}",
               "tx_type": "Payment", "signed_by": "none (the Batch's signers)", "algorithms": [], "hash": h,
               "blob": it["tx_blob"].upper(), "prelim": f"(inside {parent['id']})", "prelim_detail": "",
               "expected_prelim": f"(inside {parent['id']})", "expected_final": "tesSUCCESS",
               "final": (t.get("meta") or {}).get("TransactionResult") if t.get("validated") else "not in a validated ledger",
               "validated": bool(t.get("validated")), "ledger_index": t.get("ledger_index") if t.get("validated") else None,
               "submitted_as": f"inner transaction of {parent['id']} (Batch)",
               "signing_tool": "none (inner; the Batch's signers cover it)", "note": "not checked by the engine on "
               "its own: an inner transaction never travels alone (the Batch's check covers it)",
               "engine": {}, "comparison": "n/a", "match": bool(t.get("validated")), "meta": meta}
        TXS.append(rec)
    save()


def run(a):
    REF[0] = a.ref
    os.makedirs(a.out, exist_ok=True)
    env = dict(os.environ, XRPL_PQ_PROFILE="alphanet")
    for v in ("XRPL_FEATURE_QUANTUM", "XRPL_FEATURE_QUANTUM_UOV", "XRPL_FEATURE_QUANTUM_FALCON",
              "XRPL_FEATURE_ON_CHAIN_MANIFESTS"):
        env.pop(v, None)
    errlog = open(os.path.join(a.out, "engine-checker.stderr.log"), "w")
    CHECKER[0] = subprocess.Popen([a.check, "--rpc", RPC, "--network-id", str(NETWORK_ID), "--profile", "alphanet"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errlog, text=True, env=env)
    si = rpc("server_info")["info"]
    vl = rpc("server_state")["state"].get("validated_ledger", {})
    feats = {}
    for name in ("Quantum", "QuantumUOV", "QuantumFalcon", "OnChainManifests", "BatchV1_1", "WitnessSeparation"):
        r = rpc("feature", feature=name)
        feats[name] = bool(next((v.get("enabled") for v in r.values() if isinstance(v, dict) and v.get("name") == name),
                                False))
    date = a.date
    mode = a.name if a.mode == "on" else f"{a.name}-off"
    OUT.update(path=os.path.join(a.out, f"drill-transactions-{date}-{mode}.json"), head={
        "what": "the mempool drill: every post-quantum algorithm's transactions through XRPLF's xrpld and through "
                "our engine's mempool check (pq_mempool_check), verdict by verdict",
        "mode": mode, "network_id": NETWORK_ID, "numbering": "AlphaNet",
        "label": ("private network, AlphaNet's code, all post-quantum amendments on: xrpld vs the engine's mempool"
                  if a.mode == "on" else
                  "private network, AlphaNet's code, post-quantum amendments off: xrpld vs the engine's mempool"),
        "when": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "mapping": [{"xrpld": x, "engine": y} for x, y in MAPPING],
        "fees": {k: vl.get(k) for k in ("base_fee", "reserve_base", "reserve_inc")},
        "pq_referee_sha256": sha256(open(a.ref, "rb").read()),
        "pq_mempool_check_sha256": sha256(open(a.check, "rb").read())})
    amendments = rpc("ledger_entry", index=AMENDMENTS_KEY, ledger_index="validated").get("node", {})
    OUT["notes"] = {"server_info_start": {"n1": {"build_version": si.get("build_version"),
                                                 "server_state": si.get("server_state"),
                                                 "validated_ledger": vl.get("seq")}},
                    "features": feats,
                    "amendments_object": amendments.get("Amendments", [])}
    print(f"== mempool drill ({a.mode}): {si.get('build_version')}, validated {vl.get('seq')}, features {feats}",
          flush=True)
    if a.mode == "on":
        need(all(feats[n] for n in ("Quantum", "QuantumUOV", "QuantumFalcon", "OnChainManifests", "BatchV1_1")),
             "Quantum, QuantumUOV, QuantumFalcon, OnChainManifests and BatchV1_1 enabled")
        drill_on(a)
    else:
        need(not any(feats[n] for n in ("Quantum", "QuantumUOV", "QuantumFalcon", "OnChainManifests")),
             "Quantum, QuantumUOV, QuantumFalcon and OnChainManifests all off")
        drill_off(a)
    settle()
    CHECKER[0].stdin.close()
    CHECKER[0].wait(timeout=30)
    ledgers(a, date, mode)
    summary()


def keep(label, k, key_type):
    ACCOUNTS[label] = {"address": k["address"], "key_type": key_type,
                       **{f: k[f] for f in ("public_key", "reference", "key_id", "validator_reference",
                                            "key_form_sha256", "pq_entry_index") if f in k}}
    return k


def make_accounts(labels):
    made = {}
    for label, kind in labels:
        if kind == "dilithium":
            made[label] = keep(label, tool("keygen"), kind)
        elif kind == "uov":
            made[label] = keep(label, tool("uov-keygen"), kind)
        elif kind == "falcon":
            made[label] = keep(label, tool("falcon-keygen"), kind)
        else:
            s = tool("uov-keygen")["seed"]              # a fresh family seed, read as a classic seed
            k = tool("keys-as", s, kind)
            k["seed"] = s
            made[label] = keep(label, k, kind)
    return made


def fund(made, labels, drops=1000 * XRP, group="A funding"):
    seq = seq_of(GENESIS)
    recs = []
    for i, label in enumerate(labels):
        tx = base(GENESIS, "Payment", seq=seq + i, Destination=made[label]["address"], Amount=str(drops))
        s = tool("sign-as", GENESIS_SEED, "secp256k1", json.dumps(tx))
        recs.append(submit(f"A{len(TXS) + 1}", group, f"fund {label} ({ACCOUNTS[label]['key_type']}) with "
                           f"{drops // XRP} XRP", s, "secp256k1 (genesis), our SDK `sign-as`", ["secp256k1"],
                           "tesSUCCESS", "tesSUCCESS", "Valid", wait=False))
    for r in recs:
        t = wait_final(r["hash"], r["last_ledger_sequence"])
        r.update(final=t["meta"]["TransactionResult"] if t else "not in a validated ledger", validated=bool(t),
                 ledger_index=int(t["ledger_index"]) if t else None)
        if t:
            rb = rpc("tx", transaction=r["hash"], binary=True)
            r["meta"] = rb.get("meta")
            r["ledger_blob_equal"] = str(rb.get("tx") or "").upper() == r["blob"]
        finish(r)
    save()


def drill_on(a):
    made = make_accounts([("DA", "dilithium"), ("UA", "uov"), ("UX", "uov"), ("UY", "uov"), ("FA", "falcon"),
                          ("FB", "falcon"), ("MS", "falcon"), ("S", "secp256k1"), ("E", "ed25519"),
                          # 2026-12-09: the accounts of the multi-signature rows (MK), each secp256k1
                          ("MKS", "secp256k1"), ("MKE", "secp256k1"), ("MKD", "secp256k1"), ("MKU", "secp256k1"),
                          ("MKF", "secp256k1")])
    K2, K3 = tool("uov-keygen"), tool("uov-keygen")          # UOV keys without accounts of their own
    Q, QS = tool("uov-keygen"), tool("uov-keygen")            # a non-validator UOV master and its signing key
    QF, QFS = tool("falcon-keygen"), tool("falcon-keygen")    # a Falcon master and signing key
    Q2, Q2S = tool("uov-keygen"), tool("uov-keygen")          # a UOV master whose account is never funded
    man_q = tool("uov-manifest", Q["seed"], "uov", QS["seed"], "1")
    man_qf = tool("falcon-manifest", QF["seed"], "falcon", QFS["seed"], "1")
    man_q2 = tool("uov-manifest", Q2["seed"], "uov", Q2S["seed"], "1")
    need(man_q["verify"] and man_qf["verify"] and man_q2["verify"], "the three SetManifest manifests verify")
    dev = tool("falcon-manifest", QF["seed"], "falcon", QFS["seed"], "1", numbering=False)
    need(man_qf["numbering"] == "alphanet" and dev["numbering"] == "develop"
         and man_qf["master_entry_index"] != dev["master_entry_index"],
         "falcon-manifest: AlphaNet's numbering ('&') under the options, develop's ('M') without them")
    OUT["notes"]["falcon_manifest_numbering"] = {"with_options": man_qf["master_entry_index"],
                                                 "without": dev["master_entry_index"]}
    ACCOUNTS["QA"] = {"address": man_q["master_account"], "key_type": "uov master (its F2 reference's account)"}
    ACCOUNTS["QFA"] = {"address": man_qf["master_account"], "key_type": "falcon master"}
    OUT["notes"]["keys_without_accounts"] = {k: {f: v.get(f) for f in ("key_id", "reference", "validator_reference")}
                                             for k, v in (("K2", K2), ("K3", K3))}
    OUT["notes"]["manifests"] = {n: {f: m.get(f) for f in ("manifest_len", "master_key_name", "signing_key_name",
                                                            "master_account", "master_entry_index",
                                                            "signing_entry_index", "numbering")}
                                 for n, m in (("Q", man_q), ("QF", man_qf), ("Q2", man_q2))}
    print("accounts:", {k: v["address"] for k, v in ACCOUNTS.items()}, flush=True)
    made["QA"] = {"address": man_q["master_account"]}
    made["QFA"] = {"address": man_qf["master_account"]}
    fund(made, ["DA", "UA", "UX", "UY", "FA", "FB", "MS", "S", "E", "QA", "QFA", "MKS", "MKE", "MKD", "MKU", "MKF"])
    ad = {k: v["address"] for k, v in made.items()}
    DA, UA, UX, UY, FA, FB, MS, S, E = (made[k] for k in ("DA", "UA", "UX", "UY", "FA", "FB", "MS", "S", "E"))
    base_fee = int(OUT["head"]["fees"]["base_fee"] or 10)
    fee_u = base_fee + UOV_FORM_LEN
    sub = submit

    # ---- B. ML-DSA-44, raw 1,312-byte keys
    for step, dst, amt in (("B1", "FA", 10), ("B2", "UA", 5)):
        s = tool("sign", DA["seed"], json.dumps(base(ad["DA"], "Payment", Destination=ad[dst], Amount=str(amt * XRP))))
        sub(step, "ML-DSA-44", f"ML-DSA-44 Payment ({amt} XRP), raw 1,312-byte key", s, "ML-DSA-44 raw, our SDK `sign`",
            ["ML-DSA-44"], "tesSUCCESS", "tesSUCCESS", "Valid")

    # ---- U. UOV: PQKeySet (both proofs, the fee edge), F1 as master, regular key; unpublished; the open ledger
    def pqa(label, k, fee):
        f = base(ad[label], "PQKeySet")
        return tool("uov-pqkeyset-a", k["seed"], json.dumps({x: f[x] for x in ("Account", "Sequence", "Flags",
                                                                               "NetworkID", "LastLedgerSequence")}
                                                            | {"Fee": str(fee)}))
    s = pqa("UA", UA, fee_u - 1)
    sub("U1", "fee edge", f"PQKeySet (242) proof (a) at {fee_u - 1:,} drops, one under base + 1 per key-form byte", s,
        "UOV, its own F1 reference", ["UOV"], "telINSUF_FEE_P", None, "Held:telINSUF_FEE_P")
    s = pqa("UA", UA, fee_u)
    sub("U2", "UOV", f"PQKeySet (242) proof (a) at exactly {fee_u:,} drops: UA publishes its UOV key", s,
        "UOV, its own F1 reference", ["UOV"], "tesSUCCESS", "tesSUCCESS", "Valid")
    s = tool("uov-sign", UA["seed"], json.dumps(base(ad["UA"], "Payment", Destination=ad["FA"], Amount=str(2 * XRP))))
    sub("U3", "UOV", "Payment (2 XRP) signed by UA's F1 reference as its master key", s, "UOV F1 (master key)", ["UOV"],
        "tesSUCCESS", "tesSUCCESS", "Valid")
    f = base(ad["S"], "PQKeySet")
    s = tool("uov-pqkeyset-b", K2["seed"], S["seed"], "secp256k1", json.dumps(
        {x: f[x] for x in ("Account", "Sequence", "Flags", "NetworkID", "LastLedgerSequence")} | {"Fee": str(fee_u)}))
    need(s["pq_key_signature_verifies"] is True, "U4: the 135-byte PQKeySignature verifies")
    sub("U4", "UOV", "PQKeySet proof (b): S (secp256k1) publishes UOV key K2 with a 135-byte PQKeySignature", s,
        "secp256k1 + PQKeySignature (UOV)", ["UOV"], "tesSUCCESS", "tesSUCCESS", "Valid")
    s = tool("sign-as", E["seed"], "ed25519", json.dumps(base(ad["E"], "SetRegularKey", RegularKey=K2["address"])))
    sub("U5", "UOV", "SetRegularKey (Ed25519-signed): E's regular key = K2's account", s, "Ed25519", ["ed25519"],
        "tesSUCCESS", "tesSUCCESS", "Valid")
    s = tool("uov-sign", K2["seed"], json.dumps(base(ad["E"], "Payment", Destination=ad["DA"], Amount=str(1 * XRP))))
    sub("U6", "UOV", "Payment (1 XRP) from E signed by K2's F1 reference as E's regular key", s, "UOV F1 (regular key)",
        ["UOV"], "tesSUCCESS", "tesSUCCESS", "Valid")
    s = tool("uov-sign", UX["seed"], json.dumps(base(ad["UX"], "Payment", Destination=ad["FA"], Amount=str(1 * XRP))))
    sub("U7", "UOV", "Payment (1 XRP) by UX's F1 reference, a key never published", s, "UOV F1, unpublished", ["UOV"],
        "terNO_PQ_KEY", None, "Held")
    s = pqa("UA", UA, fee_u)
    sub("U8", "UOV", "UA publishes the same UOV key again (its entry exists)", s, "UOV, its own F1 reference", ["UOV"],
        "tecDUPLICATE", "tecDUPLICATE", "Valid")
    s9 = pqa("UY", UY, fee_u)
    s10 = tool("uov-sign", UY["seed"], json.dumps(base(ad["UY"], "Payment", seq=s9["tx_json"]["Sequence"] + 1,
                                                       Destination=ad["FA"], Amount=str(1 * XRP))))
    sub("U9", "UOV", "PQKeySet proof (a): UY publishes its UOV key (U10 follows at once)", s9,
        "UOV, its own F1 reference", ["UOV"], "tesSUCCESS", "tesSUCCESS", "Valid", wait=False)
    r10 = sub("U10", "UOV", "Payment by UY's F1 reference, sent right after U9: the entry is in xrpld's open ledger, "
              "not yet in a validated one", s10, "UOV F1 (master key)", ["UOV"], "tesSUCCESS", "tesSUCCESS", "Held",
              known="open-ledger")
    r9 = TXS[-2]
    t = wait_final(r9["hash"], r9["last_ledger_sequence"])
    r9.update(final=t["meta"]["TransactionResult"] if t else "not in a validated ledger", validated=bool(t),
              ledger_index=int(t["ledger_index"]) if t else None)
    if t:
        r9["meta"] = rpc("tx", transaction=r9["hash"], binary=True).get("meta")
    finish(r9)
    r10["note"] = f"U9 in ledger {r9['ledger_index']}, U10 in ledger {r10['ledger_index']}"
    save()

    # ---- D. Falcon-512
    for step, src, dst, amt in (("D1", "FA", "FB", 10), ("D2", "FB", "FA", 3)):
        s = tool("falcon-sign", made[src]["seed"], json.dumps(base(ad[src], "Payment", Destination=ad[dst],
                                                                   Amount=str(amt * XRP))))
        need(s["numbering"] == "alphanet" and s["verify"] is True, f"{step}: the SDK verifies its Falcon signature")
        sub(step, "Falcon-512", f"Falcon-512 Payment ({amt} XRP)", s, "Falcon-512, our SDK `falcon-sign`",
            ["Falcon-512"], "tesSUCCESS", "tesSUCCESS", "Valid")

    # ---- M. multi-sign: Falcon, UOV (F1), ML-DSA-44, secp256k1
    s = tool("falcon-sign", MS["seed"], json.dumps(base(ad["MS"], "SignerListSet", SignerQuorum=4, SignerEntries=[
        {"SignerEntry": {"Account": ad[x], "SignerWeight": 1}} for x in ("FA", "UA", "DA", "S")])))
    sub("M1", "multi-sign", "SignerListSet (Falcon-signed): Falcon, UOV, ML-DSA-44 and secp256k1 signers, quorum 4", s,
        "Falcon-512", ["Falcon-512"], "tesSUCCESS", "tesSUCCESS", "Valid")
    specs = (f"{FA['seed']}:falcon", f"{UA['seed']}:uov", f"{DA['seed']}:dilithium", f"{S['seed']}:secp256k1")
    s = tool("falcon-multisign", json.dumps(base(ad["MS"], "Payment", n_sig=5, Destination=ad["FB"],
                                                 Amount=str(4 * XRP))), *specs)
    kinds = sorted(len(e["Signer"]["SigningPubKey"]) // 2 for e in s["tx_json"]["Signers"])
    need(kinds == [21, 33, 897, 1312], f"M2: four Signers ({kinds})")
    sub("M2", "multi-sign", "Payment (4 XRP) multi-signed by Falcon, UOV F1, ML-DSA-44 and secp256k1 signers", s,
        "multi-sign: Falcon-512 + UOV F1 + ML-DSA-44 + secp256k1", ["Falcon-512", "UOV", "ML-DSA-44", "secp256k1"],
        "tesSUCCESS", "tesSUCCESS", "Valid")
    s = tool("falcon-multisign", json.dumps(base(ad["MS"], "Payment", n_sig=5, Destination=ad["FB"],
                                                 Amount=str(1 * XRP))), *specs)
    fsig = next(e["Signer"]["TxnSignature"] for e in s["tx_json"]["Signers"] if len(e["Signer"]["SigningPubKey"]) == 1794)
    bad = flip(s["tx_blob"], fsig, 333)
    sub("M3", "forgery", "forgery: that multi-signed Payment with one byte of the Falcon signer's signature flipped",
        dict(s, hash=txid(bad)), "multi-sign, Falcon signer forged",
        ["Falcon-512", "UOV", "ML-DSA-44", "secp256k1"], "invalidTransaction", None, "Invalid:Invalid signature on account", blob=bad,
        note="the Falcon Signer's TxnSignature byte 333 XOR 0x01")
    s = tool("falcon-multisign", json.dumps(base(ad["MS"], "Payment", n_sig=5, Destination=ad["FB"],
                                                 Amount=str(1 * XRP), Fee=str(base_fee * 5 - 1))), *specs)
    sub("F1", "fee edge", f"multi-signed Payment (4 signers) at {base_fee * 5 - 1} drops, one under base × (1 + 4)", s,
        "multi-sign: Falcon-512 + UOV F1 + ML-DSA-44 + secp256k1", ["Falcon-512", "UOV", "ML-DSA-44", "secp256k1"],
        "telINSUF_FEE_P", None, "Held:telINSUF_FEE_P")

    # ---- Bt. Batch with mixed signers: outer UOV F1, BatchSigners Falcon and ML-DSA-44
    def inner(src, seq, dst, amt):
        return {"RawTransaction": {"TransactionType": "Payment", "Account": ad[src], "Destination": ad[dst],
                                   "Amount": str(amt * XRP), "Sequence": seq, "Fee": "0", "SigningPubKey": "",
                                   "Flags": TF_INNER_BATCH_TXN, "NetworkID": NETWORK_ID}}
    sq_u, sq_f, sq_d = seq_of(ad["UA"]), seq_of(ad["FA"]), seq_of(ad["DA"])
    bt = base(ad["UA"], "Batch", n_sig=6, seq=sq_u, Flags=TF_ALL_OR_NOTHING,
              RawTransactions=[inner("UA", sq_u + 1, "DA", 1), inner("FA", sq_f, "DA", 1), inner("DA", sq_d, "FB", 1)])
    s = tool("uov-batch", UA["seed"], "uov", json.dumps(bt), f"{FA['seed']}:falcon:{ad['FA']}",
             f"{DA['seed']}:dilithium:{ad['DA']}")
    need(s["check_with_own_key"] == "Valid", "Bt1: the Batch is valid with UA's key")
    r = sub("Bt1", "Batch", "Batch (all or nothing) signed by UA's UOV F1 reference, BatchSigners Falcon (FA) and "
            "ML-DSA-44 (DA); 3 inner payments", s, "UOV F1; BatchSigners Falcon-512 + ML-DSA-44",
            ["UOV", "Falcon-512", "ML-DSA-44"], "tesSUCCESS", "tesSUCCESS", "Valid")
    inner_rows(r, s, ["UA pays DA 1 XRP", "FA pays DA 1 XRP", "DA pays FB 1 XRP"])
    sq_f, sq_d = seq_of(ad["FA"]), seq_of(ad["DA"])
    bt = base(ad["FA"], "Batch", n_sig=6, seq=sq_f, Flags=TF_ALL_OR_NOTHING,
              RawTransactions=[inner("FA", sq_f + 1, "FB", 1), inner("DA", sq_d, "FB", 1)])
    s = tool("falcon-batch", FA["seed"], "falcon", json.dumps(bt), f"{DA['seed']}:dilithium:{ad['DA']}")
    bsig = s["tx_json"]["BatchSigners"][0]["BatchSigner"]["TxnSignature"]
    bad = flip(s["tx_blob"], bsig, 1000)
    sub("Bt2", "forgery", "forgery: a Batch (outer Falcon) whose ML-DSA-44 BatchSigner signature has one byte flipped",
        dict(s, hash=txid(bad)), "Falcon-512; BatchSigner ML-DSA-44 forged",
        ["Falcon-512", "ML-DSA-44"], "invalidTransaction", None, "Invalid:Invalid signature.", blob=bad,
        note="the BatchSigner's TxnSignature byte 1000 XOR 0x01")

    # ---- C. a payment channel with a Falcon key
    s = tool("falcon-sign", FA["seed"], json.dumps(base(ad["FA"], "PaymentChannelCreate", Destination=ad["FB"],
                                                        Amount=str(10 * XRP), SettleDelay=3600,
                                                        PublicKey=FA["public_key"])))
    c1 = sub("C1", "channel", "PaymentChannelCreate (10 XRP), channel key FA's 897-byte Falcon key", s, "Falcon-512",
             ["Falcon-512"], "tesSUCCESS", "tesSUCCESS", "Valid")
    chan = next(n["CreatedNode"]["LedgerIndex"] for n in rpc("tx", transaction=c1["hash"])["meta"]["AffectedNodes"]
                if n.get("CreatedNode", {}).get("LedgerEntryType") == "PayChannel")
    OUT["notes"]["channel"] = chan
    cl = tool("falcon-claim", FA["seed"], chan, str(2 * XRP))
    need(cl["verify"] is True and cl["signature_len"] == 666, "C2: a 666-byte Falcon claim signature")
    bad_sig = cl["signature"][:666] + f"{int(cl['signature'][666:668], 16) ^ 1:02X}" + cl["signature"][668:]
    claim = lambda sig: base(ad["FB"], "PaymentChannelClaim", Channel=chan, Balance=str(2 * XRP), Amount=str(2 * XRP),
                             Signature=sig, PublicKey=FA["public_key"])
    s = tool("falcon-sign", FB["seed"], json.dumps(claim(bad_sig)))
    sub("C2", "forgery", "forgery: PaymentChannelClaim whose Falcon claim signature has one byte flipped", s,
        "Falcon-512; claim signature Falcon-512 forged", ["Falcon-512"], "temBAD_SIGNATURE", None,
        "Invalid:temBAD_SIGNATURE", note="the claim signature's byte 333 XOR 0x01")
    s = tool("falcon-sign", FB["seed"], json.dumps(claim(cl["signature"])))
    sub("C3", "channel", "PaymentChannelClaim (2 XRP) with FA's 666-byte Falcon claim signature", s,
        "Falcon-512; claim signature Falcon-512", ["Falcon-512"], "tesSUCCESS", "tesSUCCESS", "Valid")

    # ---- X. forgeries of every kind, each algorithm; then the genuine ones they came from
    def reencode(tx_json, **changes):
        tj = dict(tx_json, **changes)
        return dict(tool("encode", json.dumps(tj)), tx_json=tj)

    g = tool("sign", DA["seed"], json.dumps(base(ad["DA"], "Payment", Destination=ad["FA"], Amount=str(1 * XRP))))
    sig = g["tx_json"]["TxnSignature"]
    bad = flip(g["tx_blob"], sig, 1000)
    sub("X1", "forgery", "forgery: ML-DSA-44 Payment, one signature byte flipped", dict(g, hash=txid(bad)),
        "ML-DSA-44 raw, forged", ["ML-DSA-44"], "invalidTransaction", None, "Invalid", blob=bad,
        note="TxnSignature byte 1000 XOR 0x01")
    w = reencode(g["tx_json"], TxnSignature=sig[:-2])
    sub("X2", "forgery", "forgery: ML-DSA-44 Payment, signature cut to 2,419 bytes (wrong length)", w,
        "ML-DSA-44 raw, 2,419-byte signature", ["ML-DSA-44"], "invalidTransaction", None, "Invalid",
        note="the last signature byte removed")
    sub("X3", "ML-DSA-44", "the genuine ML-DSA-44 Payment X1 and X2 were made from", g, "ML-DSA-44 raw", ["ML-DSA-44"],
        "tesSUCCESS", "tesSUCCESS", "Valid")
    g = tool("uov-sign", UA["seed"], json.dumps(base(ad["UA"], "Payment", Destination=ad["FA"], Amount=str(1 * XRP))))
    sig = g["tx_json"]["TxnSignature"]
    bad = flip(g["tx_blob"], sig, 60)
    sub("X4", "forgery", "forgery: UOV F1 Payment, one signature byte flipped", dict(g, hash=txid(bad)),
        "UOV F1, forged", ["UOV"], "invalidTransaction", None, "Invalid", blob=bad, note="TxnSignature byte 60 XOR 0x01")
    w = reencode(g["tx_json"], TxnSignature=sig[:-2])
    sub("X5", "forgery", "forgery: UOV F1 Payment, signature cut to 134 bytes (wrong length)", w,
        "UOV F1, 134-byte signature", ["UOV"], "invalidTransaction", None, "Invalid", note="the last signature byte removed")
    fr = tool("uov-forge-ref", g["tx_blob"], K2["seed"])
    sub("X6", "forgery", "forgery: that UOV Payment naming another published key's F1 reference (K2's), signature kept",
        fr, "UOV F1 swapped", ["UOV"], "invalidTransaction", None, "Invalid",
        note="SigningPubKey swapped for K2's F1 reference")
    f = base(ad["S"], "PQKeySet")
    p3 = tool("uov-pqkeyset-b", K3["seed"], S["seed"], "secp256k1", json.dumps(
        {x: f[x] for x in ("Account", "Sequence", "Flags", "NetworkID", "LastLedgerSequence")} | {"Fee": str(fee_u)}))
    bad = flip(p3["tx_blob"], p3["tx_json"]["PQKeySignature"], 60)
    sub("X7", "forgery", "forgery: PQKeySet proof (b) (S publishes K3), one PQKeySignature byte flipped",
        dict(p3, hash=txid(bad)), "secp256k1 + PQKeySignature (UOV) forged", ["UOV"],
        "tefBAD_SIGNATURE", None, "Invalid", blob=bad, note="PQKeySignature byte 60 XOR 0x01")
    tx = base(ad["UA"], "Payment", Destination=ad["FA"], Amount=str(1 * XRP), SigningPubKey=UA["validator_reference"])
    s = tool("sign-raw", UA["seed"], "uov", json.dumps(tx))
    sub("X8", "forgery", "UA's 33-byte F2 validator reference as SigningPubKey, signed by its UOV key", s,
        "F2 validator reference (33 bytes)", ["UOV"], "invalidTransaction", None, "Invalid")
    tx = base(ad["UA"], "Payment", Destination=ad["FA"], Amount=str(1 * XRP), SigningPubKey=UA["key_form"])
    s = tool("sign-raw", UA["seed"], "uov", json.dumps(tx))
    sub("X9", "forgery", "UA's 46,593-byte UOV key form as SigningPubKey, signed by its key", s,
        "UOV key form (46,593 bytes)", ["UOV"], "invalidTransaction", None, "Invalid")
    sub("X10", "UOV", "the genuine UOV F1 Payment X4-X6 were made from", g, "UOV F1 (master key)", ["UOV"],
        "tesSUCCESS", "tesSUCCESS", "Valid")
    tx = base(ad["FA"], "Payment", Destination=ad["FB"], Amount=str(1 * XRP))
    g = None
    for _ in range(12):
        g = tool("falcon-sign", FA["seed"], json.dumps(tx))
        if g["tx_json"]["TxnSignature"].endswith("00"):
            break
    need(g["tx_json"]["TxnSignature"].endswith("00"), "X11-X15: a genuine Falcon signature with zero padding")
    for step, kind in (("X11", "flip"), ("X12", "unpadded"), ("X13", "nonzero-padding"), ("X14", "header")):
        fg = tool("falcon-forge", g["tx_blob"], kind)
        sub(step, "forgery", f"forgery: Falcon Payment, signature {kind} ({fg['signature_len']} bytes)", fg,
            f"Falcon-512, `falcon-forge {kind}`", ["Falcon-512"], "invalidTransaction", None, "Invalid",
            note=f"falcon-forge {kind}")
    w = reencode(g["tx_json"], TxnSignature=g["tx_json"]["TxnSignature"] + "00")
    sub("X15", "forgery", "forgery: Falcon Payment, signature 667 bytes (a zero byte appended: wrong length)", w,
        "Falcon-512, 667-byte signature", ["Falcon-512"], "invalidTransaction", None, "Invalid")
    sub("X16", "Falcon-512", "the genuine Falcon Payment X11-X15 were made from", g, "Falcon-512", ["Falcon-512"],
        "tesSUCCESS", "tesSUCCESS", "Valid")
    g = tool("sign-as", S["seed"], "secp256k1", json.dumps(base(ad["S"], "Payment", Destination=ad["FA"],
                                                                Amount=str(1 * XRP))))
    bad = flip(g["tx_blob"], g["tx_json"]["TxnSignature"], 20)
    sub("X17", "forgery", "control: secp256k1 Payment, one signature byte flipped", dict(g, hash=txid(bad)),
        "secp256k1, forged", ["secp256k1"], "invalidTransaction", None, "Invalid", blob=bad,
        note="TxnSignature byte 20 XOR 0x01")

    # ---- F. fee edges (U1 and F1 above): base - 1, above the mempool's cap; SetManifest at and off its fee
    s = tool("falcon-sign", FB["seed"], json.dumps(base(ad["FB"], "Payment", Destination=ad["FA"], Amount=str(XRP),
                                                        Fee=str(base_fee - 1))))
    sub("F2", "fee edge", f"Falcon Payment at {base_fee - 1} drops, one under the base fee", s, "Falcon-512",
        ["Falcon-512"], "telINSUF_FEE_P", None, "Held:telINSUF_FEE_P")
    s = tool("falcon-sign", FB["seed"], json.dumps(base(ad["FB"], "Payment", Destination=ad["FA"], Amount=str(XRP),
                                                        Fee="10000001")))
    sub("F3", "fee edge", "Falcon Payment with a fee of 10,000,001 drops, above the mempool's 10 XRP cap", s,
        "Falcon-512", ["Falcon-512"], "tesSUCCESS", "tesSUCCESS", "Invalid", known="fee-cap")
    fee_q = base_fee * (100 + 10 * man_q["manifest_len"])
    env = tool("uov-envelope", man_q["manifest"], str(fee_q - 1))
    sub("F4", "fee edge", f"SetManifest envelope (UOV master + UOV signing key, {man_q['manifest_len']:,}-byte "
        f"manifest) built by our SDK at {fee_q - 1:,} drops, one under base × (100 + 10 × bytes)", env,
        "none (SetManifest envelope); the manifest's UOV keys", ["UOV"], "invalidTransaction", None, "Held",
        signing_tool="our SDK (`uov-envelope`)")
    env = tool("uov-envelope", man_q["manifest"], str(fee_q))
    sub("F5", "SetManifest", f"submit {{manifest}}: a UOV + UOV manifest ({man_q['manifest_len']:,} bytes) at "
        f"{fee_q:,} drops; the engine checks our SDK's identical envelope", env,
        "none (SetManifest envelope); the manifest's UOV keys", ["UOV"], "tesSUCCESS", "tesSUCCESS", "Valid",
        manifest=man_q["manifest"], signing_tool="none on the envelope (xrpld builds SetManifest)")
    fee_f = base_fee * (100 + 10 * man_qf["manifest_len"])
    env = tool("uov-envelope", man_qf["manifest"], str(fee_f))
    sub("F6", "SetManifest", f"submit {{manifest}}: a Falcon + Falcon manifest ({man_qf['manifest_len']:,} bytes) at "
        f"{fee_f:,} drops", env, "none (SetManifest envelope); the manifest's Falcon keys", ["Falcon-512"],
        "tesSUCCESS", "tesSUCCESS", "Valid", manifest=man_qf["manifest"],
        signing_tool="none on the envelope (xrpld builds SetManifest)")
    fee_2 = base_fee * (100 + 10 * man_q2["manifest_len"])
    env = tool("uov-envelope", man_q2["manifest"], str(fee_2))
    sub("F7", "SetManifest", "submit {manifest}: a UOV + UOV manifest whose master's account does not exist", env,
        "none (SetManifest envelope); the manifest's UOV keys", ["UOV"], "terNO_ACCOUNT", None, "Held:terNO_ACCOUNT", manifest=man_q2["manifest"], signing_tool="none on the envelope (xrpld builds SetManifest)")
    # The Manifest entries the two applied envelopes made, at the keylets the SDK reports (space '&').
    ents = {}
    for n, m in (("Q", man_q), ("QF", man_qf)):
        for key, idx in ((m["master_key_name"], m["master_entry_index"]), (m["signing_key_name"], m["signing_entry_index"])):
            r = rpc("ledger_entry", index=idx, ledger_index="validated")
            ents[f"{n} {key[:8]}"] = {"index": idx, "found": "node" in r, "type": (r.get("node") or {}).get("LedgerEntryType")}
    OUT["notes"]["manifest_entries_at_sdk_keylets"] = ents
    need(all(v["found"] for v in ents.values()), "the Manifest entries sit at the indexes the SDK reported "
         "(falcon-manifest under AlphaNet's numbering: space '&')")
    drill_on_2(made, ad, base_fee)


ALGO = {"secp256k1": "secp256k1", "Ed25519": "ed25519", "ML-DSA-44": "ML-DSA-44", "UOV (F1)": "UOV",
        "Falcon-512": "Falcon-512"}


def drill_on_2(made, ad, base_fee):
    """2026-12-09: the rows added for the engine's complete mempool check: multi-signatures and batch signers of every
    key type (valid and forged), Batch's inner rules and fee, and the classic refusals the engine now decides (a used
    sequence, a missing account, the NetworkID rule, the local checks, the universal flag mask, the balance, the owner
    reserve fee)."""
    sub = submit
    DA, UA, UY, FA, FB, S, E = (made[k] for k in ("DA", "UA", "UY", "FA", "FB", "S", "E"))
    extra = make_accounts([("S2", "secp256k1"), ("E2", "ed25519"), ("DB", "dilithium")])   # signers, no account

    # ---- MK. an account (secp256k1) whose signer list holds two signers of one key type (quorum 2); the payment they
    # sign; the same payment with one signer's signature byte flipped. The UOV signers sign by their F1 references,
    # whose keys UA (U2) and UY (U9) published.
    sets = [("MKS", "secp256k1", [(S, "secp256k1"), (extra["S2"], "secp256k1")]),
            ("MKE", "Ed25519", [(E, "ed25519"), (extra["E2"], "ed25519")]),
            ("MKD", "ML-DSA-44", [(DA, "dilithium"), (extra["DB"], "dilithium")]),
            ("MKU", "UOV (F1)", [(UA, "uov"), (UY, "uov")]),
            ("MKF", "Falcon-512", [(FA, "falcon"), (FB, "falcon")])]
    for n, (label, algo, pair) in enumerate(sets, 1):
        s = tool("sign-as", made[label]["seed"], "secp256k1", json.dumps(base(ad[label], "SignerListSet", SignerQuorum=2,
                 SignerEntries=[{"SignerEntry": {"Account": k["address"], "SignerWeight": 1}} for k, _ in pair])))
        sub(f"MK{n}.1", "multi-sign", f"SignerListSet: {label}'s signers are two {algo} keys, quorum 2", s, "secp256k1",
            ["secp256k1"], "tesSUCCESS", "tesSUCCESS", "Valid")
        specs = [f"{k['seed']}:{t}" for k, t in pair]
        pay = lambda: json.dumps(base(ad[label], "Payment", n_sig=3, Destination=ad["FB"], Amount=str(XRP)))
        s = tool("falcon-multisign", pay(), *specs)
        sub(f"MK{n}.2", "multi-sign", f"Payment (1 XRP) from {label}, multi-signed by its two {algo} signers", s,
            f"multi-sign: {algo} + {algo}", [ALGO[algo]], "tesSUCCESS", "tesSUCCESS", "Valid")
        s = tool("falcon-multisign", pay(), *specs)
        first = s["tx_json"]["Signers"][0]["Signer"]
        bad = flip(s["tx_blob"], first["TxnSignature"], 20)
        sub(f"MK{n}.3", "forgery", f"forgery: that payment, one byte of a {algo} signer's signature flipped",
            dict(s, hash=txid(bad)), f"multi-sign: {algo} + {algo}, one signer forged", [ALGO[algo]],
            "invalidTransaction", None, f"Invalid:Invalid signature on account {first['Account']}.", blob=bad,
            note=f"Signers[0] ({first['Account']}) TxnSignature byte 20 XOR 0x01")

    # ---- BK. Batch with batch signers of every key type (the outer and the inner accounts' signers), forgeries of
    # each, and Batch's rules: a missing batch signer, one drop under the fee, an inner fee, an inner transaction alone.
    def inner(src, seq, dst, amt=1, fee="0"):
        return {"RawTransaction": {"TransactionType": "Payment", "Account": ad[src], "Destination": ad[dst],
                                   "Amount": str(amt * XRP), "Sequence": seq, "Fee": fee, "SigningPubKey": "",
                                   "Flags": TF_INNER_BATCH_TXN, "NetworkID": NETWORK_ID}}

    def batch_of(outer, outer_type, inners, signers, n_sig, fee=None):
        """A Batch (all or nothing) by `outer`; `inners` are (source, destination, inner fee); each source's inner
        payments take its next sequences (the outer's start after the Batch's own)."""
        sq = seq_of(ad[outer])
        nxt = {}
        raw = []
        for src, dst, ifee in inners:
            nxt[src] = nxt.get(src, sq + 1 if src == outer else seq_of(ad[src]))
            raw.append(inner(src, nxt[src], dst, fee=ifee))
            nxt[src] += 1
        tx = base(ad[outer], "Batch", n_sig=n_sig, seq=sq, Flags=TF_ALL_OR_NOTHING, RawTransactions=raw)
        if fee is not None:
            tx["Fee"] = str(fee)
        specs = [f"{made[k]['seed']}:{t}:{ad[k]}" for k, t in signers]
        return tool("falcon-batch", made[outer]["seed"], outer_type, json.dumps(tx), *specs)

    def forge_signer(s, account):
        bs = next(b["BatchSigner"] for b in s["tx_json"]["BatchSigners"] if b["BatchSigner"]["Account"] == account)
        bad = flip(s["tx_blob"], bs["TxnSignature"], 20)
        return dict(s, hash=txid(bad)), bad

    # BK1: outer secp256k1 (S); BatchSigners Ed25519 (E) and UOV F1 (UA). The floor: 10 + 10 + 3 × 10 + 2 × 10 = 70.
    b1 = batch_of("S", "secp256k1", [("S", "FB", "0"), ("E", "FB", "0"), ("UA", "FB", "0")],
                  [("E", "ed25519"), ("UA", "uov")], 7)
    for step, who, algo in (("BK3", "E", "Ed25519"), ("BK4", "UA", "UOV F1")):
        f, bad = forge_signer(b1, ad[who])
        sub(step, "forgery", f"forgery: BK1 with its {algo} BatchSigner's signature byte 20 flipped", f,
            f"secp256k1; BatchSigner {algo} forged", ["secp256k1", "ed25519" if who == "E" else "UOV"],
            "invalidTransaction", None, "Invalid:Invalid signature.", blob=bad)
    r = sub("BK1", "Batch", "Batch (all or nothing) by S (secp256k1), BatchSigners Ed25519 (E) and UOV F1 (UA); 3 inner "
            "payments", b1, "secp256k1; BatchSigners Ed25519 + UOV F1", ["secp256k1", "ed25519", "UOV"], "tesSUCCESS",
            "tesSUCCESS", "Valid")
    inner_rows(r, b1, ["S pays FB 1 XRP", "E pays FB 1 XRP", "UA pays FB 1 XRP"])
    # BK2: outer ML-DSA-44 (DA); BatchSigners secp256k1 (S) and Falcon-512 (FB).
    b2 = batch_of("DA", "dilithium", [("DA", "FB", "0"), ("S", "FB", "0"), ("FB", "FA", "0")],
                  [("S", "secp256k1"), ("FB", "falcon")], 7)
    for step, who, algo in (("BK5", "S", "secp256k1"), ("BK6", "FB", "Falcon-512")):
        f, bad = forge_signer(b2, ad[who])
        sub(step, "forgery", f"forgery: BK2 with its {algo} BatchSigner's signature byte 20 flipped", f,
            f"ML-DSA-44; BatchSigner {algo} forged", ["ML-DSA-44", "secp256k1" if who == "S" else "Falcon-512"],
            "invalidTransaction", None, "Invalid:Invalid signature.", blob=bad)
    r = sub("BK2", "Batch", "Batch (all or nothing) by DA (ML-DSA-44), BatchSigners secp256k1 (S) and Falcon-512 (FB); "
            "3 inner payments", b2, "ML-DSA-44; BatchSigners secp256k1 + Falcon-512",
            ["ML-DSA-44", "secp256k1", "Falcon-512"], "tesSUCCESS", "tesSUCCESS", "Valid")
    inner_rows(r, b2, ["DA pays FB 1 XRP", "S pays FB 1 XRP", "FB pays FA 1 XRP"])
    # BK7: E's inner payment without E's BatchSigner; BK8: one drop under the floor (70); BK9: an inner fee of 1 drop.
    s = batch_of("S", "secp256k1", [("S", "FB", "0"), ("E", "FB", "0")], [], 6)
    sub("BK7", "Batch rules", "Batch by S with an inner payment from E but no BatchSigner for E", s, "secp256k1",
        ["secp256k1"], "temBAD_SIGNER", None, "Invalid:temBAD_SIGNER")
    s = batch_of("S", "secp256k1", [("S", "FB", "0"), ("E", "FB", "0"), ("UA", "FB", "0")],
                 [("E", "ed25519"), ("UA", "uov")], 7, fee=base_fee * 7 - 1)
    sub("BK8", "fee edge", f"Batch like BK1 at {base_fee * 7 - 1} drops, one under 10 + 10 + 3 × 10 + 2 × 10", s,
        "secp256k1; BatchSigners Ed25519 + UOV F1", ["secp256k1", "ed25519", "UOV"], "telINSUF_FEE_P", None,
        "Held:telINSUF_FEE_P")
    s = batch_of("S", "secp256k1", [("S", "FB", "1"), ("S", "FA", "0")], [], 6)
    sub("BK9", "Batch rules", "Batch by S whose first inner payment carries a fee of 1 drop", s, "secp256k1",
        ["secp256k1"], ["temBAD_FEE", "temINVALID_INNER_BATCH"], None, "Invalid:temBAD_FEE")
    alone = b1["inner_transactions"][0]
    sub("BK10", "Batch rules", "BK1's first inner transaction (S pays FB) submitted on its own", {"tx_blob": alone["tx_blob"],
        "hash": alone["hash"], "tx_json": {"TransactionType": "Payment"}}, "none (an inner transaction)", [],
        "invalidTransaction", None, "Invalid:Batch inner transactions are never considered validly signed.",
        signing_tool="none (the inner transaction of BK1)")

    # ---- Q. classic refusals the engine now decides, each from xrpld's ingress, preflight or preclaim.
    s = tool("sign-as", S["seed"], "secp256k1", json.dumps(base(ad["S"], "Payment", seq=seq_of(ad["S"]) - 1,
                                                                Destination=ad["FA"], Amount=str(XRP))))
    sub("Q1", "classic", "S pays with the sequence its last transaction used", s, "secp256k1", ["secp256k1"],
        "tefPAST_SEQ", None, "Invalid:tefPAST_SEQ")
    na = make_accounts([("NA", "secp256k1")])["NA"]
    s = tool("sign-as", na["seed"], "secp256k1", json.dumps(base(na["address"], "Payment", seq=1, Destination=ad["FA"],
                                                                 Amount=str(XRP))))
    sub("Q2", "classic", "a payment from an account that was never funded (NA)", s, "secp256k1", ["secp256k1"],
        "terNO_ACCOUNT", None, "Held:terNO_ACCOUNT")
    # The SDK's tool refuses to sign for another network under the run's numbering options, so these two are signed
    # without them: a Payment encodes the same under either numbering (no post-quantum field).
    s = tool("sign-as", S["seed"], "secp256k1", json.dumps(base(ad["S"], "Payment", Destination=ad["FA"],
                                                                Amount=str(XRP), NetworkID=24100)), numbering=False)
    sub("Q3", "classic", "S pays with NetworkID 24100 on network 24199", s, "secp256k1", ["secp256k1"],
        "telWRONG_NETWORK", None, "Held:telWRONG_NETWORK")
    tx = base(ad["S"], "Payment", Destination=ad["FA"], Amount=str(XRP))
    tx.pop("NetworkID")
    s = tool("sign-as", S["seed"], "secp256k1", json.dumps(tx), numbering=False)
    sub("Q4", "classic", "S pays with no NetworkID on network 24199", s, "secp256k1", ["secp256k1"],
        "telREQUIRES_NETWORK_ID", None, "Held:telREQUIRES_NETWORK_ID")
    s = tool("sign-as", S["seed"], "secp256k1", json.dumps(base(ad["S"], "Payment", Destination=ad["FA"],
             Amount=str(XRP), Memos=[{"Memo": {"MemoData": "AB" * 1100}}])))
    sub("Q5", "classic", "S pays with a 1,100-byte memo (the limit is 1,024 bytes serialized)", s, "secp256k1",
        ["secp256k1"], "invalidTransaction", None, "Invalid:The memo exceeds the maximum allowed size.")
    s = tool("sign-as", S["seed"], "secp256k1", json.dumps(base(ad["S"], "OfferCancel", OfferSequence=1,
                                                                Flags=0x00010000)))
    sub("Q6", "classic", "OfferCancel with flag 0x00010000, which no OfferCancel takes (the universal mask)", s,
        "secp256k1", ["secp256k1"], "temINVALID_FLAG", None, "Invalid:temINVALID_FLAG")
    lb = make_accounts([("LB", "secp256k1")])["LB"]
    seq = seq_of(GENESIS)
    s = tool("sign-as", GENESIS_SEED, "secp256k1", json.dumps(base(GENESIS, "Payment", seq=seq, Destination=lb["address"],
                                                                   Amount=str(XRP + 5))))
    sub("Q7.1", "classic", "fund LB with 1.000005 XRP (the reserve and 5 drops)", s, "secp256k1 (genesis), our SDK "
        "`sign-as`", ["secp256k1"], "tesSUCCESS", "tesSUCCESS", "Valid")
    s = tool("sign-as", lb["seed"], "secp256k1", json.dumps(base(lb["address"], "Payment", Destination=ad["FA"],
                                                                 Amount="1", Fee=str(2 * XRP))))
    sub("Q7.2", "classic", "LB pays a fee of 2 XRP, more than its balance", s, "secp256k1", ["secp256k1"],
        "terINSUF_FEE_B", None, "Held:terINSUF_FEE_B")
    for step, fee, prelim, final, want in (("Q8.1", 199_999, "telINSUF_FEE_P", None, "Held:telINSUF_FEE_P"),
                                           ("Q8.2", 200_000, ["tecTOO_SOON", "tesSUCCESS"], "tecTOO_SOON", "Valid")):
        s = tool("sign-as", made["MKS"]["seed"], "secp256k1", json.dumps(base(ad["MKS"], "AccountDelete",
                 Destination=ad["FA"], Fee=str(fee))))
        sub(step, "fee edge", f"AccountDelete of MKS at {fee:,} drops (one owner reserve is 200,000)", s, "secp256k1",
            ["secp256k1"], prelim, final, want)


def drill_off(a):
    made = make_accounts([("DA", "dilithium"), ("UA", "uov"), ("FA", "falcon"), ("S", "secp256k1")])
    Q, QS = tool("uov-keygen"), tool("uov-keygen")
    man_q = tool("uov-manifest", Q["seed"], "uov", QS["seed"], "1")
    fund(made, ["DA", "UA", "FA", "S"])
    ad = {k: v["address"] for k, v in made.items()}
    DA, UA, FA, S = (made[k] for k in ("DA", "UA", "FA", "S"))
    base_fee = int(OUT["head"]["fees"]["base_fee"] or 10)
    fee_u = base_fee + UOV_FORM_LEN
    sub = submit
    s = tool("sign", DA["seed"], json.dumps(base(ad["DA"], "Payment", Destination=ad["FA"], Amount=str(XRP))))
    sub("O1", "before Quantum", "ML-DSA-44 Payment, raw key, Quantum off", s, "ML-DSA-44 raw", ["ML-DSA-44"],
        ["invalidTransaction", "temDISABLED"], None, "Invalid")
    s = tool("falcon-sign", FA["seed"], json.dumps(base(ad["FA"], "Payment", Destination=ad["DA"], Amount=str(XRP))))
    sub("O2", "before QuantumFalcon", "Falcon-512 Payment, QuantumFalcon off", s, "Falcon-512", ["Falcon-512"],
        ["invalidTransaction", "temDISABLED"], None, "Invalid")
    f = base(ad["UA"], "PQKeySet")
    s = tool("uov-pqkeyset-a", UA["seed"], json.dumps({x: f[x] for x in ("Account", "Sequence", "Flags", "NetworkID",
                                                                         "LastLedgerSequence")} | {"Fee": str(fee_u)}))
    sub("O3", "before QuantumUOV", "PQKeySet proof (a), signed by its own UOV F1 reference, QuantumUOV off", s,
        "UOV, its own F1 reference", ["UOV"], ["invalidTransaction", "temDISABLED"], None, "Invalid")
    s = tool("uov-sign", UA["seed"], json.dumps(base(ad["UA"], "Payment", Destination=ad["FA"], Amount=str(XRP))))
    sub("O4", "before QuantumUOV", "Payment by a UOV F1 reference, QuantumUOV off", s, "UOV F1", ["UOV"],
        ["invalidTransaction", "temDISABLED"], None, "Invalid")
    K = tool("uov-keygen")
    f = base(ad["S"], "PQKeySet")
    s = tool("uov-pqkeyset-b", K["seed"], S["seed"], "secp256k1", json.dumps(
        {x: f[x] for x in ("Account", "Sequence", "Flags", "NetworkID", "LastLedgerSequence")} | {"Fee": str(fee_u)}))
    sub("O5", "before QuantumUOV", "PQKeySet proof (b), secp256k1 sender + UOV PQKeySignature, QuantumUOV off", s,
        "secp256k1 + PQKeySignature (UOV)", ["UOV"], ["temDISABLED", "invalidTransaction"], None,
        "Invalid:temDISABLED")
    fee_q = base_fee * (100 + 10 * man_q["manifest_len"])
    env = tool("uov-envelope", man_q["manifest"], str(fee_q))
    r = rpc("submit", manifest=man_q["manifest"])
    OUT["notes"]["submit_manifest_off"] = {k: r.get(k) for k in ("error", "error_message", "engine_result")}
    sub("O6", "before OnChainManifests", "SetManifest envelope (UOV + UOV manifest) built by our SDK, submitted as a "
        "blob with OnChainManifests and QuantumUOV off", env, "none (SetManifest envelope); the manifest's UOV keys",
        ["UOV"], ["invalidTransaction", "temDISABLED", "notEnabled"], None, "Held",
        signing_tool="our SDK (`uov-envelope`)",
        note=f"submit {{manifest}} for the same manifest answered {r.get('error') or r.get('engine_result')}")
    s = tool("sign-as", S["seed"], "secp256k1", json.dumps(base(ad["S"], "Payment", Destination=ad["FA"],
                                                                Amount=str(XRP))))
    sub("O7", "control", "secp256k1 Payment (control)", s, "secp256k1", ["secp256k1"], "tesSUCCESS", "tesSUCCESS",
        "Valid")
    # 2026-12-09: a Batch before BatchV1_1 (two inner payments of its own account, so no BatchSigner).
    sq = seq_of(ad["S"])
    inner = lambda seq, dst: {"RawTransaction": {"TransactionType": "Payment", "Account": ad["S"], "Destination": ad[dst],
                                                 "Amount": str(XRP), "Sequence": seq, "Fee": "0", "SigningPubKey": "",
                                                 "Flags": TF_INNER_BATCH_TXN, "NetworkID": NETWORK_ID}}
    tx = base(ad["S"], "Batch", n_sig=4, seq=sq, Flags=TF_ALL_OR_NOTHING,
              RawTransactions=[inner(sq + 1, "FA"), inner(sq + 2, "DA")])
    s = tool("falcon-batch", S["seed"], "secp256k1", json.dumps(tx))
    sub("O8", "before BatchV1_1", "Batch (secp256k1, two inner payments of its own) with BatchV1_1 off", s, "secp256k1",
        ["secp256k1"], ["temDISABLED", "invalidTransaction"], None, "Invalid:temDISABLED")


def settle():
    """Every refused or held row: after its LastLedgerSequence has passed, confirm it never reached a ledger."""
    lls = [t.get("last_ledger_sequence") or 0 for t in TXS if not t.get("validated")]
    if not lls:
        return
    target = max(lls) + 2
    print(f"  waiting for ledger {target} (every refused row's LastLedgerSequence passed)", flush=True)
    while validated_seq() <= target:
        time.sleep(2)
    inner = {t["hash"] for t in TXS if t.get("comparison") == "n/a" and t.get("hash")}
    for t in TXS:
        if t.get("validated") or not t.get("hash"):
            continue
        if t["hash"] in inner:
            # The ID of an inner transaction that applied inside its Batch (BK10 sends BK1's first inner alone): `tx`
            # finds that application, not this refused submission.
            t["tx_status"] = "the ID is an inner transaction that applied inside its Batch; this submission was refused"
            continue
        r = rpc("tx", transaction=t["hash"], binary=False)
        t["tx_status"] = r.get("error") or ("validated" if r.get("validated") else "not validated")
        if r.get("validated"):
            t.update(final=r["meta"]["TransactionResult"], validated=True, ledger_index=int(r["ledger_index"]))
            finish(t)
    save()


def compact_ledger(led):
    """A UOV blob, or metadata that holds UOV key forms (a SetManifest's Manifest entries), over 10 kB: kept once, in
    the transactions record (its `blob` and `meta`), and named here by length."""
    for t in led.get("transactions") or []:
        for f in ("tx_blob", "meta_blob", "meta"):
            if isinstance(t.get(f), str) and len(t[f]) > 20000:
                t[f] = f"(in the transactions record: {len(t[f]) // 2} bytes)"
    return led


def ledgers(a, date, mode):
    out = []
    for li in sorted({t["ledger_index"] for t in TXS if t.get("ledger_index")}):
        r = rpc("ledger", ledger_index=li, binary=True, transactions=True, expand=True, api_version=2)
        led = r.get("ledger") or {}
        compact_ledger(led)
        out.append({"ledger_index": li, "ledger_hash": r.get("ledger_hash"), "validated": r.get("validated"),
                    "ledger": led})
    json.dump({"what": "the validated ledgers that hold the mempool drill's transactions (n1, binary, API v2); a blob "
                       "or metadata over 10 kB is kept once, in the transactions record", "verdicts": {},
               "ledgers_with_transactions": out},
              open(os.path.join(a.out, f"drill-ledgers-{date}-{mode}.json"), "w"), indent=1)


def summary():
    rows = [t for t in TXS if t.get("comparison") != "n/a"]
    from collections import Counter
    c = Counter(t["comparison"] for t in rows)
    n_ok = sum(1 for t in TXS if t["match"])
    print(f"\n{len(TXS)} rows ({len(rows)} checked by both), xrpld vs engine: {dict(c)}; as expected {n_ok}/{len(TXS)}",
          flush=True)
    for t in TXS:
        print(f"  {t['id']:6} {t['prelim']:22} {t['final']:26} engine {str(t.get('engine_verdict')):8} "
              f"{t.get('comparison', ''):9} {t['hash'][:16]}", flush=True)
    OUT["notes"]["comparison_counts"] = dict(c)
    save()


def smoke(a):
    """Every pq_referee command the drill uses, offline, on the exact build (the AlphaNet drill's lesson)."""
    REF[0] = a.ref
    acct = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
    tx = lambda src, **f: dict({"TransactionType": "Payment", "Account": src, "Destination": acct, "Amount": "1000000",
                                "Fee": "20", "Sequence": 3, "Flags": 0, "NetworkID": NETWORK_ID,
                                "LastLedgerSequence": 99}, **f)
    d, u, u2, f1, f2 = tool("keygen"), tool("uov-keygen"), tool("uov-keygen"), tool("falcon-keygen"), tool("falcon-keygen")
    s = tool("uov-keygen")["seed"]
    sk = dict(tool("keys-as", s, "secp256k1"), seed=s)
    ek = dict(tool("keys-as", tool("uov-keygen")["seed"], "ed25519"))
    need(bool(ek["address"]), "keys-as ed25519")
    r = tool("sign", d["seed"], json.dumps(tx(d["address"])))
    need(r["tx_blob"].startswith("12") and r["self_verify"] is True, "sign (ML-DSA-44) under the options")
    need(tool("encode", json.dumps(dict(r["tx_json"], TxnSignature=r["tx_json"]["TxnSignature"][:-2])))["tx_blob"] != "",
         "encode (a 2,419-byte signature)")
    r = tool("uov-sign", u["seed"], json.dumps(tx(u["address"])))
    need(r["check_with_own_key"] == "Valid", "uov-sign")
    need(tool("uov-forge-ref", r["tx_blob"], u2["seed"])["tx_blob"] != r["tx_blob"], "uov-forge-ref")
    for k in (u["validator_reference"], u["key_form"]):
        need(bool(tool("sign-raw", u["seed"], "uov", json.dumps(tx(u["address"], SigningPubKey=k)))["tx_blob"]),
             f"sign-raw uov with a {len(k) // 2}-byte SigningPubKey")
    r = tool("uov-pqkeyset-a", u["seed"], json.dumps({"Account": u["address"], "Sequence": 3, "Flags": 0,
                                                       "NetworkID": NETWORK_ID, "LastLedgerSequence": 99,
                                                       "Fee": "46603"}))
    need(r["tx_blob"].startswith("1200F2"), "uov-pqkeyset-a (242)")
    r = tool("uov-pqkeyset-b", u2["seed"], sk["seed"], "secp256k1", json.dumps(
        {"Account": sk["address"], "Sequence": 3, "Flags": 0, "NetworkID": NETWORK_ID, "LastLedgerSequence": 99,
         "Fee": "46603"}))
    need(r["pq_key_signature_verifies"] is True, "uov-pqkeyset-b (secp256k1 sender)")
    r = tool("falcon-sign", f1["seed"], json.dumps(tx(f1["address"])))
    need(r["verify"] is True and r["numbering"] == "alphanet", "falcon-sign")
    for kind in ("flip", "header"):
        need(bool(tool("falcon-forge", r["tx_blob"], kind)["tx_blob"]), f"falcon-forge {kind}")
    r = tool("falcon-multisign", json.dumps(tx(f2["address"], Fee="100")), f"{f1['seed']}:falcon", f"{u['seed']}:uov",
             f"{d['seed']}:dilithium", f"{sk['seed']}:secp256k1")
    need(sorted(len(e["Signer"]["SigningPubKey"]) // 2 for e in r["tx_json"]["Signers"]) == [21, 33, 897, 1312],
         "falcon-multisign with four key types")
    inner = lambda src, seq: {"RawTransaction": {"TransactionType": "Payment", "Account": src, "Destination": acct,
                                                 "Amount": "1000000", "Sequence": seq, "Fee": "0", "SigningPubKey": "",
                                                 "Flags": TF_INNER_BATCH_TXN, "NetworkID": NETWORK_ID}}
    bt = tx(u["address"], TransactionType="Batch", Flags=TF_ALL_OR_NOTHING, Fee="120",
            RawTransactions=[inner(u["address"], 4), inner(f1["address"], 3), inner(d["address"], 3)])
    bt.pop("Destination"), bt.pop("Amount")
    r = tool("uov-batch", u["seed"], "uov", json.dumps(bt), f"{f1['seed']}:falcon:{f1['address']}",
             f"{d['seed']}:dilithium:{d['address']}")
    need(r["check_with_own_key"] == "Valid" and len(r["inner_transactions"]) == 3, "uov-batch, three inner")
    bt2 = dict(bt, Account=f1["address"], RawTransactions=[inner(f1["address"], 4), inner(d["address"], 3)])
    r = tool("falcon-batch", f1["seed"], "falcon", json.dumps(bt2), f"{d['seed']}:dilithium:{d['address']}")
    need(r["batch_signers_verify"] is True and "BatchSigners" in r["tx_json"], "falcon-batch")
    cl = tool("falcon-claim", f1["seed"], "AB" * 32, "2000000")
    need(cl["verify"] is True and cl["signature_len"] == 666, "falcon-claim")
    m = tool("uov-manifest", u["seed"], "uov", u2["seed"], "1")
    e = tool("uov-envelope", m["manifest"], "100")
    need(e["tx_json"]["NetworkID"] == NETWORK_ID and e["tx_blob"].startswith("1200FD"), "uov-envelope (253, 24199)")
    fm = tool("falcon-manifest", f1["seed"], "falcon", f2["seed"], "1")
    fd = tool("falcon-manifest", f1["seed"], "falcon", f2["seed"], "1", numbering=False)
    need(fm["numbering"] == "alphanet" and fd["numbering"] == "develop"
         and fm["master_entry_index"] != fd["master_entry_index"], "falcon-manifest: '&' with the options, 'M' without")
    need(bool(tool("uov-envelope", fm["manifest"], "100")["tx_blob"]), "uov-envelope of a Falcon manifest")
    # 2026-12-09: the commands of the added rows.
    eseed = [tool("uov-keygen")["seed"] for _ in range(2)]
    for seeds, t, n in ((eseed, "ed25519", 33), ([sk["seed"], tool("uov-keygen")["seed"]], "secp256k1", 33),
                        ([d["seed"], tool("keygen")["seed"]], "dilithium", 1312), ([u["seed"], u2["seed"]], "uov", 21),
                        ([f1["seed"], f2["seed"]], "falcon", 897)):
        r = tool("falcon-multisign", json.dumps(tx(sk["address"], Fee="60")), *[f"{x}:{t}" for x in seeds])
        need([len(e["Signer"]["SigningPubKey"]) // 2 for e in r["tx_json"]["Signers"]] == [n, n],
             f"falcon-multisign with two {t} signers")
    ek = dict(tool("keys-as", eseed[0], "ed25519"), seed=eseed[0])
    bt3 = tx(sk["address"], TransactionType="Batch", Flags=TF_ALL_OR_NOTHING, Fee="140",
             RawTransactions=[inner(sk["address"], 4), inner(ek["address"], 3), inner(u["address"], 3)])
    bt3.pop("Destination"), bt3.pop("Amount")
    r = tool("falcon-batch", sk["seed"], "secp256k1", json.dumps(bt3), f"{eseed[0]}:ed25519:{ek['address']}",
             f"{u['seed']}:uov:{u['address']}")
    need(sorted(len(b["BatchSigner"]["SigningPubKey"]) // 2 for b in r["tx_json"]["BatchSigners"]) == [21, 33]
         and len(r["inner_transactions"]) == 3, "falcon-batch: secp256k1 outer, Ed25519 and UOV batch signers")
    bt4 = dict(bt3, Account=d["address"], RawTransactions=[inner(d["address"], 4), inner(sk["address"], 3),
                                                            inner(f1["address"], 3)])
    r = tool("falcon-batch", d["seed"], "dilithium", json.dumps(bt4), f"{sk['seed']}:secp256k1:{sk['address']}",
             f"{f1['seed']}:falcon:{f1['address']}")
    need(sorted(len(b["BatchSigner"]["SigningPubKey"]) // 2 for b in r["tx_json"]["BatchSigners"]) == [33, 897],
         "falcon-batch: ML-DSA-44 outer, secp256k1 and Falcon batch signers")
    r = tool("falcon-batch", sk["seed"], "secp256k1", json.dumps(dict(bt3, RawTransactions=bt3["RawTransactions"][:1] * 2)))
    need("BatchSigners" not in r["tx_json"], "falcon-batch with no batch signer")
    r = tool("sign-as", sk["seed"], "secp256k1", json.dumps(tx(sk["address"], NetworkID=24100)), numbering=False)
    need("2100005E24" in r["tx_blob"][:16], "sign-as keeps another network's NetworkID (24100)")
    t0 = tx(sk["address"])
    t0.pop("NetworkID")
    r = tool("sign-as", sk["seed"], "secp256k1", json.dumps(t0), numbering=False)
    need(r["tx_blob"][6:8] != "21", "sign-as with no NetworkID")
    print("smoke: every command the drill uses answered as expected", flush=True)


def rejudge(a):
    """Correct a record the way settle() now settles it, and judge every row again (2026-12-09: BK10's refused
    submission of an inner transaction was settled as the inner transaction's own application inside BK1)."""
    d = json.load(open(a.record))
    TXS[:] = d["transactions"]
    inner = {t["hash"]: t for t in TXS if t.get("comparison") == "n/a" and t.get("hash")}
    fixed = []
    for t in TXS:
        if t.get("comparison") == "n/a" or t["hash"] not in inner or not t["prelim"].startswith("invalid"):
            continue
        app = inner[t["hash"]]
        t.update(final="not in a validated ledger", validated=False, ledger_index=None, meta=None,
                 tx_status=f"the ID is {app['id']}, which applied inside its Batch in ledger {app['ledger_index']}; "
                           "this submission was refused at submit and applied nothing")
        finish(t)
        fixed.append(t["id"])
    from collections import Counter
    d["notes"]["comparison_counts"] = dict(Counter(t["comparison"] for t in TXS if t.get("comparison") != "n/a"))
    d["notes"]["corrected_after_the_run"] = {
        "rows": fixed, "by": "mempool_drill.py rejudge",
        "why": "the run's last step looked each refused row up by its ID; a row that submitted an inner transaction "
               "alone has the ID of that inner transaction, which had applied inside its Batch, so the lookup found "
               "the Batch's application and the row was judged as applied. Its own submission was refused "
               "(invalidTransaction) and applied nothing; settle() now skips such IDs"}
    with open(a.record + ".tmp", "w") as fh:
        json.dump(d, fh, indent=1)
    os.replace(a.record + ".tmp", a.record)
    print("corrected:", fixed, "counts:", d["notes"]["comparison_counts"],
          "as expected:", sum(1 for t in TXS if t["match"]), "/", len(TXS))


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    rj = sp.add_parser("rejudge")
    rj.add_argument("record")
    k = sp.add_parser("keys")
    k.add_argument("--ref", required=True)
    k.add_argument("--dir", required=True)
    sm = sp.add_parser("smoke")
    sm.add_argument("--ref", required=True)
    r = sp.add_parser("run")
    r.add_argument("--mode", choices=("on", "off"), required=True)
    r.add_argument("--ref", required=True)
    r.add_argument("--check", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--date", default=time.strftime("%Y-%m-%d"))
    r.add_argument("--name", default="mempool", help="the record's name: drill-transactions-<date>-<name>[-off].json")
    a = ap.parse_args()
    if a.cmd == "rejudge":
        rejudge(a)
    elif a.cmd == "keys":
        keys(a)
    elif a.cmd == "smoke":
        smoke(a)
    else:
        try:
            run(a)
        finally:
            if CHECKER[0] and CHECKER[0].poll() is None:
                CHECKER[0].kill()
            save()


if __name__ == "__main__":
    main()
