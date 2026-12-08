#!/usr/bin/env python3
"""The record of the first Falcon submissions to xrpld (2026-12-08, before the Falcon referee), from xrpld's own log.

That drill (the SDK's Falcon log, `falcon-2026-12-08.md`, "The drill") kept no record of its own: its driver printed
to a console and its signing test was removed after the run. The `xrpld` it ran logged at DBG level, and that log
holds every RPC reply of the run, verbatim and in order. This script copies those replies into a JSON record:

    python3 -I falcon_sdk_drill_record.py <xrpld debug.log> <out.json>

Each reply is matched to the request the driver sent, in the driver's order (server_info from the start script;
then submit, ledger_accept, account_info; submit, ledger_accept, account_info; submit, ledger_accept, tx,
account_info). The script stops if the log does not hold exactly those eleven replies in that shape. It changes
nothing in a reply except the server's host name (`hostid`), which it replaces with "build-machine". The genesis
secret the driver sent is not in any reply.
"""
import hashlib
import json
import re
import sys

ORDER = ["server_info", "submit", "ledger_accept", "account_info", "submit", "ledger_accept", "account_info",
         "submit", "ledger_accept", "tx", "account_info"]
LINE = re.compile(r"^(\d{4}-\w{3}-\d\d \d\d:\d\d:\d\d\.\d+) UTC Server:DBG Reply: (\{.*\})$")


def shape_ok(method, r):
    if method == "server_info":
        return "info" in r
    if method == "submit":
        return "engine_result" in r or r.get("error") == "invalidTransaction"
    if method == "ledger_accept":
        return "ledger_current_index" in r
    if method == "account_info":
        return "account_data" in r
    if method == "tx":
        return "hash" in r and "meta" in r
    return False


def main():
    src, out = sys.argv[1], sys.argv[2]
    raw = open(src, "rb").read()
    replies = []
    for n, line in enumerate(raw.decode().splitlines(), 1):
        m = LINE.match(line)
        if m:
            replies.append((n, m.group(1), json.loads(m.group(2))["result"]))
    if len(replies) != len(ORDER):
        sys.exit(f"STOP: {len(replies)} replies in the log, the driver sent {len(ORDER)} requests")
    rec = []
    for (n, t, r), method in zip(replies, ORDER):
        if not shape_ok(method, r):
            sys.exit(f"STOP: line {n}: a {method} reply was expected, got {json.dumps(r)[:200]}")
        if method == "server_info":
            r["info"]["hostid"] = "build-machine"
        rec.append({"log_line": n, "time_utc": t, "method": method, "reply": r})
    info = rec[0]["reply"]["info"]
    doc = {
        "what": "the first Falcon-512 transactions submitted to xrpld: a payment our SDK signed, applied, and a copy "
                "with one signature byte flipped, refused (8 December 2026, before the Falcon referee)",
        "source": "xrpld's own debug log of the run (DBG level): every RPC reply, verbatim and in order, matched to "
                  "the driver's requests by their order (referee/falcon_sdk_drill_record.py); the log itself is kept "
                  "with the lab's raw records",
        "log_sha256": hashlib.sha256(raw).hexdigest(),
        "xrpld": {"build_version": info.get("build_version"), "git": info.get("git")},
        "config": "standalone and offline (-a --start), one admin JSON-RPC port on 127.0.0.1, QuantumFalcon voted "
                  "into the genesis ledger (the only amendment the config voted up)",
        "signer": "our SDK: a throwaway test (not committed) signed both payments with sign_transaction and the "
                  "Falcon key of the seed 42 x 16; the tampered copy (2 XRP) has one byte in the middle of its "
                  "666-byte TxnSignature XOR 0x01; the genuine one pays 1 XRP. The driver funded the account from "
                  "the standalone genesis account first (xrpld signed that payment).",
        "requests": ["server_info (the start script's readiness check)",
                     "submit {secret: genesis, tx_json: Payment 100 XRP to the SDK's Falcon account}", "ledger_accept",
                     "account_info (current)", "submit {tx_blob: the tampered copy}", "ledger_accept",
                     "account_info (validated)", "submit {tx_blob: the genuine payment}", "ledger_accept",
                     "tx {the genuine payment's ID}", "account_info (validated)"],
        "when": rec[0]["time_utc"],
        "replies": rec,
    }
    with open(out, "w") as fh:
        json.dump(doc, fh, indent=1)
        fh.write("\n")
    print(f"{len(rec)} replies → {out}")


if __name__ == "__main__":
    main()
