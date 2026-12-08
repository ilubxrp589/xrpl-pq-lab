#!/usr/bin/env python3
"""Hold every ledger our engine's tally saw reach quorum on AlphaNet against AlphaNet's public RPC.

    python3 -I compare_ledgers.py <capture.json> <rpc url> <out.json>

For each ledger in the capture's `tally.validated` list, asks the RPC for `ledger` at that index (validated ledgers
only, `ledger_index` numeric) and compares the hashes. Paced at 4 requests a second, with a normal User-Agent (the
status feed refuses Python's default). Exit 0 only when every ledger agrees and the RPC called each one validated.
"""
import json
import sys
import time
import urllib.request

CAPTURE, RPC, OUT = sys.argv[1:4]
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"


def rpc(method, **params):
    req = urllib.request.Request(RPC, json.dumps({"method": method, "params": [params]}).encode(),
                                 {"Content-Type": "application/json", "User-Agent": UA})
    for attempt in range(4):
        try:
            return json.load(urllib.request.urlopen(req, timeout=30))["result"]
        except Exception as e:  # noqa: BLE001 - a public endpoint: retry a few times, slowly
            err = e
            time.sleep(2 + 3 * attempt)
    return {"error": str(err)}


cap = json.load(open(CAPTURE))
validated = (cap.get("tally") or {}).get("validated") or []
rows, agree, differ, missing = [], 0, 0, 0
for v in validated:
    r = rpc("ledger", ledger_index=v["ledger_index"])
    theirs = r.get("ledger_hash") or (r.get("ledger") or {}).get("ledger_hash")
    ok = theirs is not None and theirs.upper() == v["ledger_hash"].upper() and r.get("validated") is True
    agree += ok
    differ += theirs is not None and not ok
    missing += theirs is None
    rows.append({"ledger_index": v["ledger_index"], "ours": v["ledger_hash"], "rpc": theirs,
                 "rpc_validated": r.get("validated"), "agree": ok, "error": r.get("error")})
    time.sleep(0.25)
json.dump({"rpc": RPC, "ledgers": len(rows), "agree": agree, "differ": differ, "no_answer": missing, "rows": rows},
          open(OUT, "w"), indent=1)
first, last = (rows[0]["ledger_index"], rows[-1]["ledger_index"]) if rows else (None, None)
print(f"{len(rows)} ledgers ({first}-{last}): {agree} agree with the RPC's validated hash, {differ} differ, {missing} unanswered")
sys.exit(0 if rows and agree == len(rows) else 1)
