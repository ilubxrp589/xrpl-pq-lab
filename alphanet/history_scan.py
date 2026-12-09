#!/usr/bin/env python3
"""How busy AlphaNet's ledgers were: the transaction count of every STEP-th ledger in a range (hashes only).

    python3 -I history_scan.py <out.jsonl> <first> <last> <step>

Through the soak's proxy (PROXY): one request a ledger, at least 2 s apart. Used to find the stretches of AlphaNet's
history worth replaying (replay.py) before they leave its RPC's history (about 15,000 ledgers, 12.5 hours).
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import soak_check as sc  # noqa: E402

out, first, last, step = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
with open(out, "a") as f:
    for seq in range(first, last + 1, step):
        r = sc.rpc("ledger", ledger_index=seq, transactions=True)
        led = r.get("ledger") or {}
        row = {"ledger_index": seq, "close_time": led.get("close_time_human"), "transactions": len(led.get("transactions") or []),
               "error": r.get("error")}
        f.write(json.dumps(row) + "\n")
        f.flush()
        print(row, flush=True)
