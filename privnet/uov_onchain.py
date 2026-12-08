#!/usr/bin/env python3
"""The network setup uov.sh needs on the ledger, and nothing else: fund the account of each validator's master key,
then put each validator's UOV manifest on the ledger with `submit {"manifest": …}` (SetManifest 253, built by xrpld,
AlphaNet's rule for UOV validators: no list carries a UOV manifest, so peers and the ledger are where one comes from).
Writes the record the transaction log reads (drill-transactions-<date>-<mode>.json and drill-ledgers-<date>-<mode>.json,
the drill's format).

    python3 -I uov_onchain.py <keys dir> <out dir> <date> <mode>

Talks to n1's admin RPC on 127.0.0.1:15921 only. The fundings are signed by xrpld from the standalone genesis account's
well-known test secret ("masterpassphrase"); the SetManifest envelopes carry no signature, their authority is the
manifest's own two signatures.
"""
import json
import sys
import time
import urllib.request

KEYS, OUT, DATE, MODE = sys.argv[1:5]
RPC = "http://127.0.0.1:15921"
GENESIS = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
NETWORK_ID = 24199
FUND_DROPS = 100_000_000   # 100 XRP: the reserve (1 XRP) and the largest SetManifest fee (9,348,400 drops) with room


def rpc(method, **params):
    req = urllib.request.Request(RPC, json.dumps({"method": method, "params": [params]}).encode())
    return json.load(urllib.request.urlopen(req, timeout=30))["result"]


def validated_seq():
    return int((rpc("server_info")["info"].get("validated_ledger") or {}).get("seq", 0))


def wait_validated(h, timeout=60):
    t0 = time.time()
    while time.time() - t0 < timeout:
        r = rpc("tx", transaction=h, binary=False)
        if r.get("validated"):
            return r
        time.sleep(1)
    return rpc("tx", transaction=h, binary=False)


validators = json.load(open(f"{KEYS}/public.json"))
manifests = [line.strip() for line in open(f"{KEYS}/manifests.hex") if line.strip()]
assert len(manifests) == len(validators) == 3
si = rpc("server_info")["info"]
fees = rpc("server_state")["state"].get("validated_ledger", {})
record = {
    "what": "UOV validators on a private network of XRPLF xrpld (xrplf/alphanet-uov-falcon @8b755aec22): the account "
            "of each validator's master key funded, then each UOV manifest put on the ledger (SetManifest 253)",
    "mode": MODE, "network_id": NETWORK_ID, "numbering": "AlphaNet",
    "label": "private network (UOV validators), 3 validators with UOV signing keys, network 24199",
    "fees": {"base_fee": fees.get("base_fee"), "reserve_base": fees.get("reserve_base"), "reserve_inc": fees.get("reserve_inc")},
    "validators": validators,
    "notes": {"server_info_start": {"n1": {"build_version": si.get("build_version"), "server_state": si.get("server_state"),
                                           "pubkey_validator": si.get("pubkey_validator"),
                                           "pubkey_node_chars": len(si.get("pubkey_node", ""))}},
              "features": {}},
    "transactions": [],
}
for name in ("QuantumUOV", "OnChainManifests", "Quantum", "QuantumFalcon"):
    r = rpc("feature", feature=name)
    record["notes"]["features"][name] = bool(next((v.get("enabled") for v in r.values() if isinstance(v, dict) and v.get("name") == name), False))


def finish(entry, h):
    r = wait_validated(h)
    entry["final"] = (r.get("meta") or {}).get("TransactionResult") if r.get("validated") else "not in a validated ledger"
    entry["ledger_index"] = r.get("ledger_index") if r.get("validated") else None
    b = rpc("tx", transaction=h, binary=True)
    entry["blob"] = b.get("tx") or entry.get("blob", "")
    entry["meta"] = b.get("meta", "")
    entry["match"] = entry["prelim"] == entry["expected_prelim"] and entry["final"] == entry["expected_final"]
    print(f"  {entry['id']}: {entry['intent']}: {entry['prelim']} -> {entry['final']} in ledger {entry['ledger_index']} ({h[:16]}…)")


# A. fund the account of each master key (the SetManifest envelope's Account, which pays its fee).
pending = []
for i, v in enumerate(validators, 1):
    r = rpc("submit", secret="masterpassphrase", tx_json={
        "TransactionType": "Payment", "Account": GENESIS, "Destination": v["master_account"],
        "Amount": str(FUND_DROPS), "NetworkID": NETWORK_ID})
    tj = r.get("tx_json", {})
    e = {"id": f"A{i}", "group": "A setup", "intent": f"fund {v['name']}'s master account ({v['master_type']} master) with 100 XRP",
         "tx_type": "Payment", "signed_by": "secp256k1 (genesis; xrpld signs on submit)", "hash": tj.get("hash", ""),
         "prelim": r.get("engine_result", r.get("error", "")), "prelim_detail": r.get("engine_result_message", r.get("error_message", "")),
         "expected_prelim": "tesSUCCESS", "expected_final": "tesSUCCESS", "blob": r.get("tx_blob", ""), "note": ""}
    record["transactions"].append(e)
    pending.append(e)
for e in pending:
    finish(e, e["hash"])

# B. each validator's manifest on the ledger: xrpld builds the canonical envelope, priced at its open ledger's base.
pending = []
for i, (v, m) in enumerate(zip(validators, manifests), 1):
    r = rpc("submit", manifest=m)
    tj = r.get("tx_json", {})
    e = {"id": f"B{i}", "group": "B manifests", "tx_type": "SetManifest",
         "intent": f"put {v['name']}'s manifest ({v['master_type']} master + UOV signing key, {v['manifest_len']} bytes) on the ledger",
         "signed_by": "none (SetManifest envelope; the manifest's master and UOV signing keys sign it)",
         "hash": tj.get("hash", ""), "prelim": r.get("engine_result", r.get("error", "")),
         "prelim_detail": r.get("engine_result_message", r.get("error_message", "")),
         "expected_prelim": "tesSUCCESS", "expected_final": "tesSUCCESS", "blob": r.get("tx_blob", ""),
         "note": f"fee {tj.get('Fee')} drops (base × (100 + 10 × {v['manifest_len']}))"}
    record["transactions"].append(e)
    pending.append(e)
for e in pending:
    finish(e, e["hash"])

# The Manifest entries, under the master's name and the signing key's reference (keylet space '&').
entries = {}
for v in validators:
    for key, label in ((v["master_name"], "master"), (v["signing_reference"], "signing")):
        r = rpc("ledger_entry", manifest_entry={"public_key": key}, ledger_index="validated")
        node = r.get("node") or {}
        ent = {"index": r.get("index"), "error": r.get("error"), "Account": node.get("Account"),
               "Sequence": node.get("Sequence"), "public_key_len": len(node.get("PublicKey", "")) // 2,
               "signing_key_len": len(node.get("SigningPubKey", "")) // 2}
        entries[f"{v['name']} {label}"] = ent
        want = v["master_entry_index"] if label == "master" else v["signing_entry_index"]
        print(f"  Manifest entry ({v['name']}, {label} key): index {str(ent['index'])[:16]}… "
              f"{'= the SDK keylet' if ent['index'] == want else 'NOT the SDK keylet ' + str(want)[:16]}, "
              f"Account {ent['Account']}, PublicKey {ent['public_key_len']} bytes, SigningPubKey {ent['signing_key_len']} bytes")
record["notes"]["manifest_entries"] = entries

# The validated ledgers that hold the transactions (headers for the log's times).
ledgers = []
for li in sorted({e["ledger_index"] for e in record["transactions"] if e.get("ledger_index")}):
    r = rpc("ledger", ledger_index=li, binary=True, transactions=True, expand=True, api_version=2)
    ledgers.append({"ledger_index": li, "ledger_hash": r.get("ledger_hash"), "validated": r.get("validated"),
                    "status": r.get("status"), "ledger": r.get("ledger")})
json.dump(record, open(f"{OUT}/drill-transactions-{DATE}-{MODE}.json", "w"), indent=1)
json.dump({"what": "the validated ledgers that hold the UOV run's transactions (n1, binary)", "verdicts": {},
           "ledgers_with_transactions": ledgers}, open(f"{OUT}/drill-ledgers-{DATE}-{MODE}.json", "w"), indent=1)
ok = all(e["match"] for e in record["transactions"])
print(f"{'PASS' if ok else 'FAIL'}: {len(record['transactions'])} transactions, all as expected: {ok}")
sys.exit(0 if ok else 1)
