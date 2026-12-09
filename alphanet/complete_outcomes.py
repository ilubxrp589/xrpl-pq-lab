#!/usr/bin/env python3
"""After the soak: AlphaNet's outcome for every relayed transaction the sample left out, so the live comparison is whole.

    python3 -I complete_outcomes.py <soak out dir>

The same lookup as soak_check.py (`tx` by hash over the ledgers the transaction could reach, else the account's own
transactions over them), through the soak's proxy (PROXY), for each classified transaction with no outcome yet. Appends
to outcomes.jsonl with the tier "D2: known type, Valid (the rest, after the soak)". The account is used for the request
only and written nowhere.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import soak_check as sc  # noqa: E402
from st_parse import Defs  # noqa: E402

out = sys.argv[1]
sc.OUT = out
net = Defs(json.load(open(os.path.join(out, "server_definitions.json")))["result"])
done = {json.loads(line)["hash"] for line in open(os.path.join(out, "outcomes.jsonl"))}
blobs = {json.loads(line)["hash"]: json.loads(line) for line in open(os.path.join(out, "tx.jsonl"))}
rows = {json.loads(line)["hash"]: json.loads(line) for line in open(os.path.join(out, "classified.jsonl"))}
b = sc.rpc("server_info").get("info", {}).get("validated_ledger", {}).get("seq")
n = 0
for h, c in sorted(rows.items(), key=lambda kv: kv[1]["n"]):
    if h in done:
        continue
    lo = max(1, (c.get("validated_seq") or b) - 10)
    lls = c.get("last_ledger_sequence")
    hi = min(b, lls if lls is not None else lo + 999, lo + 999)
    r = sc.rpc("tx", transaction=h, binary=False, min_ledger=lo, max_ledger=hi)
    if r.get("validated") is True:
        res = {"outcome": "applied", "result": (r.get("meta") or {}).get("TransactionResult"), "ledger_index": r.get("ledger_index"),
               "type": r.get("TransactionType")}
    elif r.get("error") == "txnNotFound":
        account = sc.account_of(sc.account_bytes(bytes.fromhex(blobs[h]["blob"]), net))
        a = sc.rpc("account_tx", account=account, ledger_index_min=lo, ledger_index_max=hi, binary=False, limit=400)
        hs = {(t.get("hash") or (t.get("tx") or {}).get("hash") or (t.get("tx_json") or {}).get("hash") or "").upper()
              for t in a.get("transactions") or []}
        if a.get("error") or a.get("marker") or h in hs:
            res = {"outcome": "unknown", "error": a.get("error") or "account_tx inconclusive"}
        else:
            res = {"outcome": "never", "searched": [lo, hi], "by": "account_tx", "account_transactions_in_range": len(hs)}
    else:
        res = {"outcome": "unknown", "error": r.get("error")}
    sc.jl_append("outcomes.jsonl", {"hash": h, "tier": "D2: known type, Valid (the rest, after the soak)", **res})
    n += 1
    if n % 50 == 0:
        print(n, res.get("outcome"), res.get("result"), flush=True)
print("done", n, flush=True)
