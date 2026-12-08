#!/usr/bin/env python3
"""The ledger side of uov-learn.sh's rotation and revocation (localhost only, n1's admin RPC 127.0.0.1:15921).

    python3 -I uov_rr.py entries <keys dir> <out json>            the Manifest entries (binary) at every keylet of the
                                                                   validators' keys, old and new: what the ledger holds
    python3 -I uov_rr.py revoke <keys dir>                         submit n3's revocation ({"manifest": …}), wait for it
    python3 -I uov_rr.py publish <keys dir>                        submit n2's rotated manifest, if the validators have
                                                                   not put it on the ledger themselves
    python3 -I uov_rr.py record <keys dir> <out dir> <date> <mode> the transaction log's record of the SetManifest
                                                                   transactions that rotated n2 and revoked n3
"""
import json
import os
import sys
import time
import urllib.request

RPC = "http://127.0.0.1:15921"


def rpc(method, **params):
    req = urllib.request.Request(RPC, json.dumps({"method": method, "params": [params]}).encode())
    return json.load(urllib.request.urlopen(req, timeout=30))["result"]


def wait_validated(h, timeout=90):
    t0 = time.time()
    while time.time() - t0 < timeout:
        r = rpc("tx", transaction=h, binary=False)
        if r.get("validated"):
            return r
        time.sleep(1)
    return rpc("tx", transaction=h, binary=False)


cmd, KEYS = sys.argv[1], sys.argv[2]
pub = {v["name"]: v for v in json.load(open(os.path.join(KEYS, "public.json")))}
_rot = os.path.join(KEYS, "rotation-public.json")
rot = json.load(open(_rot)) if os.path.exists(_rot) else None   # made by uov_rotate.py, before L5

if cmd == "entries":
    keys = {"n1 master": pub["n1"]["master_name"], "n1 signing": pub["n1"]["signing_reference"],
            "n2 master": pub["n2"]["master_name"], "n2 signing (sequence 1)": pub["n2"]["signing_reference"],
            "n3 master": pub["n3"]["master_name"], "n3 signing (sequence 1)": pub["n3"]["signing_reference"]}
    if rot:
        keys["n2 signing (sequence 2)"] = rot["n2_rotation"]["signing_reference"]
    out = {"ledger_index": None, "entries": {}}
    for label, k in keys.items():
        r = rpc("ledger_entry", manifest_entry={"public_key": k}, ledger_index="validated", binary=True)
        out["ledger_index"] = r.get("ledger_index", out["ledger_index"])
        out["entries"][label] = {"key": k, "index": r.get("index"), "error": r.get("error"), "data": r.get("node_binary")}
        print(f"  {label}: {r.get('error') or str(len(r.get('node_binary', '')) // 2) + ' bytes'} at {str(r.get('index'))[:16]}…")
    json.dump(out, open(sys.argv[3], "w"), indent=1)
elif cmd in ("revoke", "publish"):
    m = rot["n3_revocation"]["manifest"] if cmd == "revoke" else rot["n2_rotation"]["manifest"]
    r = rpc("submit", manifest=m)
    h = r.get("tx_json", {}).get("hash", "")
    print(f"  submit {{manifest}} ({cmd}): {r.get('engine_result', r.get('error'))} {h[:16]}…")
    t = wait_validated(h)
    print(f"  {'validated' if t.get('validated') else 'NOT validated'} in ledger {t.get('ledger_index')}: {(t.get('meta') or {}).get('TransactionResult')}")
    json.dump({"submit": r, "hash": h}, open(os.path.join(KEYS, f"{cmd}-submit.json"), "w"))
else:
    OUT, DATE, MODE = sys.argv[3:6]
    rows, ledgers = [], set()
    for rid, who, label, intent, how in (
        ("R1", "n2", "n2_rotation", "n2's rotated manifest (sequence 2, a new UOV signing key) on the ledger", "rotation"),
        ("R2", "n3", "n3_revocation", "n3's revocation (sequence 2^32-1) on the ledger", "revoke"),
    ):
        txs = rpc("account_tx", account=pub[who]["master_account"], ledger_index_min=-1, ledger_index_max=-1, binary=False)["transactions"]
        sm = [t for t in txs if (t.get("tx") or t.get("tx_json") or {}).get("TransactionType") == "SetManifest"]
        want = rot[label]["manifest_sha256"]
        mine = None
        for t in sm:
            h = t.get("hash") or (t.get("tx") or {}).get("hash")
            b = rpc("tx", transaction=h, binary=True)
            blob = b.get("tx") or b.get("tx_blob") or ""
            if rot[label]["manifest"].upper() in blob.upper():
                mine = (h, b, t)
        if not mine:
            print(f"  {rid}: no SetManifest carrying {label} found")
            continue
        h, b, t = mine
        sub = None
        p = os.path.join(KEYS, f"{'revoke' if how == 'revoke' else 'publish'}-submit.json")
        if os.path.exists(p):
            s = json.load(open(p))
            sub = s if s.get("hash") == h else None
        by_us = sub is not None
        meta = (t.get("meta") or {})
        row = {"id": rid, "group": "R rotation and revocation", "tx_type": "SetManifest", "intent": intent,
               "signed_by": "none (SetManifest envelope; the manifest's master key signs it" + (")" if how == "revoke" else " and its new UOV signing key)"),
               "hash": h, "prelim": (sub or {}).get("submit", {}).get("engine_result", "") if by_us else "",
               "prelim_detail": (sub or {}).get("submit", {}).get("engine_result_message", "") if by_us else
               "not submitted by us: the validators' own xrpld published it (publishNewerManifests: a newer manifest of a key already on the ledger)",
               "expected_prelim": "tesSUCCESS" if by_us else "", "expected_final": "tesSUCCESS",
               "blob": b.get("tx") or "", "meta": b.get("meta", ""), "final": meta.get("TransactionResult"),
               "ledger_index": b.get("ledger_index"),
               "submitted_as": "submit {manifest}" if by_us else "published by the validators' xrpld (publishNewerManifests)",
               "signing_tool": "none on the envelope (xrpld builds SetManifest)",
               "note": f"manifest {rot[label]['manifest_len']} bytes, SHA-256 {want[:16]}…"}
        row["match"] = row["final"] == "tesSUCCESS" and (not by_us or row["prelim"] == "tesSUCCESS")
        rows.append(row)
        ledgers.add(row["ledger_index"])
        print(f"  {rid}: {row['intent']}: {row['submitted_as']}; {row['final']} in ledger {row['ledger_index']} ({h[:16]}…)")
    led = []
    for li in sorted(x for x in ledgers if x):
        r = rpc("ledger", ledger_index=li, binary=True, transactions=True, expand=True, api_version=2)
        led.append({"ledger_index": li, "ledger_hash": r.get("ledger_hash"), "validated": r.get("validated"), "status": r.get("status"), "ledger": r.get("ledger")})
    rec = {"what": "UOV validators on a private network of XRPLF xrpld (xrplf/alphanet-uov-falcon @8b755aec22): one validator's "
                   "UOV signing key rotated (a manifest at sequence 2) and another's master key revoked, both on the ledger "
                   "(SetManifest 253), while the engine listened with no manifest file",
           "mode": MODE, "network_id": 24199, "numbering": "AlphaNet",
           "label": "private network (UOV validators), a rotation and a revocation, network 24199",
           "fees": {k: (rpc("server_state")["state"].get("validated_ledger") or {}).get(k) for k in ("base_fee", "reserve_base", "reserve_inc")},
           "validators": list(pub.values()), "rotation": rot, "transactions": rows,
           "note": "The rotation's SetManifest was put on the ledger by the validators' own xrpld (publishNewerManifests), not "
                   "submitted by us, unless its row says submit {manifest}; the revocation was submitted by us. Each row's "
                   f"metadata is in drill-ledgers-{DATE}-{MODE}.json."}
    json.dump(rec, open(os.path.join(OUT, f"drill-transactions-{DATE}-{MODE}.json"), "w"), indent=1)
    json.dump({"what": "the validated ledgers that hold the rotation and the revocation (n1, binary)", "verdicts": {},
               "ledgers_with_transactions": led}, open(os.path.join(OUT, f"drill-ledgers-{DATE}-{MODE}.json"), "w"), indent=1)
    ok = len(rows) == 2 and all(r["match"] for r in rows)
    print(f"{'PASS' if ok else 'FAIL'}: {len(rows)} transactions")
    sys.exit(0 if ok else 1)
