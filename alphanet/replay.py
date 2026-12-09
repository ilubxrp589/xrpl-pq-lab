#!/usr/bin/env python3
"""A supplement to the soak: AlphaNet's applied transactions in chosen ledgers, through the engine's mempool check.

    python3 -I replay.py <out dir> <first ledger> <last ledger> [<first> <last> ...]

The soak judges what the hub relays while it runs (soak_check.py). This replays what AlphaNet already applied in
ledgers still in its RPC's history: each ledger is read once (`ledger`, transactions expanded, binary), every
transaction in it is classified (`st_parse.py`) and judged by the engine's mempool (`pq_mempool_check`) against
AlphaNet's state in the ledger before it (the newest validated state an engine could hold when the transaction was
submitted), and held against the result the ledger records for it. Only applied transactions are in a ledger, so the
replay sees no refused or expired one: that side is the live soak's. A Batch's inner transactions are recorded but not
judged (they never travel alone). Requests go through the soak's proxy (PROXY), one at a time, at least 2 s apart.
Writes tx.jsonl, classified.jsonl, engine.jsonl, outcomes.jsonl and ledgers-raw.jsonl in <out dir>.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import soak_check as sc  # noqa: E402
from st_parse import Defs, Reader, parse_tx, read_fields  # noqa: E402

TF_INNER_BATCH = 0x40000000


def txn_hash(blob):
    import hashlib
    return hashlib.sha512(b"TXN\x00" + blob).hexdigest()[:64].upper()


def result_of(meta_hex, net, results):
    """TransactionResult from binary metadata (sfTransactionResult, UInt8 3)."""
    meta = bytes.fromhex(meta_hex)
    try:
        out = {}
        obj = read_fields(Reader(meta), net, "", out)
        code = obj["TransactionResult"][0]
    except Exception:  # noqa: BLE001 - fall back to the field's header near the end
        at = meta.rfind(b"\x03\x10")
        code = meta[at + 2] if at >= 0 else None
    return next((n for n, c in results.items() if c == code), code)


def main():
    out = sys.argv[1]
    ranges = [(int(a), int(b)) for a, b in zip(sys.argv[2::2], sys.argv[3::2])]
    os.makedirs(out, exist_ok=True)
    sc.OUT = out
    defs_path = os.path.join(out, "server_definitions.json")
    d = json.load(open(defs_path))["result"]
    net, eng = Defs(d), Defs(json.load(open(os.path.join(out, "engine_definitions.json"))))
    results = d["TRANSACTION_RESULTS"]
    done = set()
    if os.path.exists(os.path.join(out, "ledgers-raw.jsonl")):
        done = {json.loads(line)["ledger_index"] for line in open(os.path.join(out, "ledgers-raw.jsonl"))}
    n = sum(1 for _ in open(os.path.join(out, "tx.jsonl"))) if os.path.exists(os.path.join(out, "tx.jsonl")) else 0
    pending = []  # (seq, row, c): judged together, one engine process for up to 40 transactions

    def flush():
        reqs = [{"id": c["hash"], "blob": row["blob"], "ledgers": [seq - 1]} for seq, row, c in pending if not c["batch_inner"]]
        verdicts = sc.run_engine(reqs)
        by_ledger = {}
        for seq, row, c in pending:
            v = verdicts.get(c["hash"])
            chk = (v or {}).get("checks", [{}])[0] if v else {}
            c["engine"] = {"verdict": chk.get("verdict"), "reason": chk.get("reason"), "ledger_index": chk.get("ledger_index"),
                           "state_reads": len(chk.get("state_reads") or []), "error": chk.get("error") or (v or {}).get("error")}
            c["tier"] = "R: replayed (applied)"
            if v:
                sc.jl_append("engine.jsonl", v)
            sc.jl_append("classified.jsonl", c)
            sc.jl_append("outcomes.jsonl", {"hash": c["hash"], "tier": c["tier"], "outcome": "applied", "result": row["result"],
                                            "ledger_index": seq})
            by_ledger.setdefault(seq, []).append((row, c))
        for seq, rows in sorted(by_ledger.items()):
            print(f"ledger {seq}: {len(rows)} transactions; " + ", ".join(
                f"{c['type']} {c.get('sig_algo')} → {c['engine']['verdict']} ({row['result']})" for row, c in rows), flush=True)
        pending.clear()

    for first, last in ranges:
        for seq in range(first, last + 1):
            if seq in done:
                continue
            r = sc.rpc("ledger", ledger_index=seq, transactions=True, expand=True, binary=True)
            led = r.get("ledger") or {}
            txs = led.get("transactions") or []
            for t in txs:
                blob = bytes.fromhex(t["tx_blob"])
                h = txn_hash(blob)
                n += 1
                row = {"n": n, "hash": h, "replay_ledger": seq, "validated_seq": seq - 1, "blob": t["tx_blob"],
                       "result": result_of(t.get("meta", ""), net, results), "meta": t.get("meta")}
                sc.jl_append("tx.jsonl", row)
                c = parse_tx(blob, net, eng)
                c.update({"hash": h, "n": n, "replay_ledger": seq, "validated_seq": seq - 1})
                c["batch_inner"] = bool((c.get("flags") or 0) & TF_INNER_BATCH)
                pending.append((seq, row, c))
            if len(pending) >= 40:
                flush()
            sc.jl_append("ledgers-raw.jsonl", {"ledger_index": seq, "ledger_hash": r.get("ledger_hash") or led.get("ledger_hash"),
                                               "validated": r.get("validated"), "error": r.get("error"), "close_time": led.get("close_time"),
                                               "transactions": len(txs)})
    flush()
    print("done", flush=True)


if __name__ == "__main__":
    main()
