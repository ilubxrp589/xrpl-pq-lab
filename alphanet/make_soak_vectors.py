#!/usr/bin/env python3
"""Test vectors for the engine branch from the soak and the replay: real AlphaNet transactions with the state the engine
read for each, the engine's verdict and AlphaNet's outcome.

    python3 -I make_soak_vectors.py <selection.json> <out.json> [<earlier out.json>]

`selection.json`: [{"name": ..., "set": "drill"|"window"|"soak", "dir": <dir with tx.jsonl, classified.jsonl,
engine.jsonl, outcomes.jsonl>, "hash": ...}, ...]. Each state entry the engine's check read is read again in the same
ledger through the soak's proxy (PROXY; a numbered ledger's entries come from its cache), as binary, or null when the
ledger holds none. Large entries are stored once (`entries`, by SHA-256) and named per transaction. With an earlier
output, a transaction already in it is taken from it as it is, entries and all (a ledger that has since left the RPC's
history cannot be read again).
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import soak_check as sc  # noqa: E402


def index(path, key):
    out = {}
    if os.path.exists(path):
        for line in open(path):
            try:
                o = json.loads(line)
            except ValueError:
                continue
            out[o.get(key)] = o
    return out


def main():
    sel = json.load(open(sys.argv[1]))
    entries, txs = {}, []
    cache = {}
    earlier = json.load(open(sys.argv[3])) if len(sys.argv) > 3 else {"entries": {}, "transactions": []}
    before = {t["hash"]: t for t in earlier["transactions"]}
    for s in sel:
        if s["hash"] in before:
            t = dict(before[s["hash"]], name=s["name"], set=s["set"])
            for digest in t["state"].values():
                if digest:
                    entries[digest] = earlier["entries"][digest]
            txs.append(t)
            print(f"{s['name']}: from the earlier vectors", flush=True)
            continue
        d = s["dir"]
        if d not in cache:
            cache[d] = (index(os.path.join(d, "tx.jsonl"), "hash"), index(os.path.join(d, "classified.jsonl"), "hash"),
                        index(os.path.join(d, "engine.jsonl"), "id"), index(os.path.join(d, "outcomes.jsonl"), "hash"))
        tx, cl, en, oc = (m.get(s["hash"]) for m in cache[d])
        chk = (en or {}).get("checks", [{}])[0]
        ledger = chk.get("ledger_index") or tx.get("validated_seq")
        state = {}
        for r in chk.get("state_reads") or []:
            a = sc.rpc("ledger_entry", index=r["key"], binary=True, ledger_index=ledger)
            data = a.get("node_binary")
            if data is None and a.get("error") != "entryNotFound":
                raise SystemExit(f"{s['name']}: {r['key']} in {ledger}: {a.get('error')}")
            if data is not None:
                digest = hashlib.sha256(bytes.fromhex(data)).hexdigest()
                entries[digest] = data.upper()
                state[r["key"]] = digest
            else:
                state[r["key"]] = None
        pq_names = ("PQPublicKey", "PQPublicKeyType", "PQPublicKeyData", "PQKeySignature", "Manifest")
        unknown = [f.rsplit("/", 1)[-1] for f in cl.get("engine_unknown_fields") or [] if f.rsplit("/", 1)[-1] not in pq_names]
        # The post-quantum fields the engine reads itself at the top of a PQKeySet / SetManifest, but its codec meets
        # inside another transaction (a PQKeySet as a Batch's inner transaction): finding 4.
        pq_inside = [f for f in cl.get("engine_unknown_fields") or [] if f.rsplit("/", 1)[-1] in pq_names and not cl.get("engine_pq_type")]
        txs.append({
            "name": s["name"], "set": s["set"], "type": cl["type"], "type_code": cl.get("type_code"),
            "own_key": cl.get("sig_algo"), "signing": sorted({a for _, a in cl.get("signing_keys") or []}) or [cl.get("sig_algo")],
            "engine_knows_type": cl.get("engine_type_known"), "fields_the_engine_does_not_know": unknown,
            "post_quantum_fields_inside": pq_inside,
            "hash": s["hash"], "tx_blob": tx["blob"].upper(), "ledger": ledger, "state": state,
            "amendments": chk.get("amendments"),
            "engine": {"verdict": chk.get("verdict"), "reason": chk.get("reason")},
            "alphanet": {k: (oc or {}).get(k) for k in ("outcome", "result", "ledger_index")},
        })
        print(f"{s['name']}: {cl['type']} {txs[-1]['signing']} → {chk.get('verdict')}; AlphaNet {txs[-1]['alphanet']}; {len(state)} state reads", flush=True)
    json.dump({"what": "Real AlphaNet transactions (network 24100) judged by the engine's mempool against AlphaNet's state in "
                       "the ledger named, with every entry that check read (binary, as AlphaNet's RPC served it; null: the "
                       "ledger holds none) and AlphaNet's own outcome. 2026-12-09.",
               "network_id": 24100, "profile": "AlphaNet", "entries": entries, "transactions": txs},
              open(sys.argv[2], "w"), indent=1)


if __name__ == "__main__":
    main()
