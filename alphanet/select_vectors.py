#!/usr/bin/env python3
"""Pick the soak's test vectors: which real transactions go to the engine branch, trimmed.

    python3 -I select_vectors.py <replay dir> <soak out dir> > selection.json

- the lab's own drill (ledgers 948650-949120): every transaction but a Batch's inner ones;
- AlphaNet's users' transactions (replayed or live), the engine and AlphaNet agreeing: one per type (a classic key
  preferred, as the smallest), and per post-quantum algorithm (Falcon-512, ML-DSA-44, UOV) four more of distinct types;
- the findings: per signing algorithm and verdict one MPTokenIssuanceCreate (finding 1), one MPTokenIssuanceSet (finding 2), one
  VaultCreate with rippled 3.5.0's three fields (finding 3), and one of every other known type carrying fields the
  engine's codec does not know;
- every transaction carrying a PQKeySet as a Batch's inner transaction (finding 4);
- per type the engine's codec does not know, one (a classic key preferred);
- live (soak) transactions: one per (type, signing key, engine verdict, AlphaNet outcome), disagreements included.
"""
import collections
import json
import os
import sys

DRILL = (948650, 949120)
PQ = ("Falcon-512", "ML-DSA-44", "UOV (F1 reference)")
CLASSIC = ("secp256k1", "Ed25519")
PQ_NAMES = ("PQPublicKey", "PQPublicKeyType", "PQPublicKeyData", "PQKeySignature", "Manifest")


def load(d, name, key):
    out = {}
    p = os.path.join(d, name)
    if os.path.exists(p):
        for line in open(p):
            r = json.loads(line)
            out[r[key]] = r
    return out


sel, taken = [], set()


def take(r, d, kind):
    if r["hash"] in taken:
        return
    taken.add(r["hash"])
    sel.append({"name": f"{kind}-{len(sel) + 1:03d}-{r['type']}", "set": kind, "dir": d, "hash": r["hash"]})


for d, live in ((sys.argv[1], False), (sys.argv[2], True)):
    outs = load(d, "outcomes.jsonl", "hash")
    rows = [r for r in sorted(load(d, "classified.jsonl", "hash").values(), key=lambda r: r["n"])
            if not r.get("batch_inner") and (r.get("engine") or {}).get("verdict") and r["hash"] in outs]
    kind = "soak" if live else "window"
    unknown_fields = lambda r: [f for f in r.get("engine_unknown_fields") or [] if f.rsplit("/", 1)[-1] not in PQ_NAMES]  # noqa: E731
    pq_inside = lambda r: not r.get("engine_pq_type") and any(f.rsplit("/", 1)[-1] in PQ_NAMES for f in r.get("engine_unknown_fields") or [])  # noqa: E731
    applied = lambda r: outs[r["hash"]].get("outcome") == "applied"  # noqa: E731
    agree = lambda r: (r["engine"]["verdict"] == "Valid") == applied(r)  # noqa: E731
    if not live:
        for r in rows:
            if DRILL[0] <= r.get("replay_ledger", 0) <= DRILL[1]:
                take(r, d, "drill")
        rows = [r for r in rows if not DRILL[0] <= r.get("replay_ledger", 0) <= DRILL[1]]
    known_ok = [r for r in rows if r.get("engine_type_known") and not unknown_fields(r) and agree(r)]
    # One per type, a classic key first.
    for ty in sorted({r["type"] for r in known_ok}):
        cands = [r for r in known_ok if r["type"] == ty]
        take(min(cands, key=lambda r: (r.get("sig_algo") not in CLASSIC, r["bytes"])), d, kind)
    # Four more per post-quantum algorithm, distinct types.
    for algo in PQ:
        types = set()
        for r in known_ok:
            if r.get("sig_algo") == algo and r["type"] not in types and len(types) < 4 and r["hash"] not in taken:
                types.add(r["type"])
                take(r, d, kind)
    # The findings, one per signing algorithm.
    per = collections.Counter()
    for r in sorted(rows, key=lambda r: (r.get("sig_algo") not in CLASSIC, r["bytes"])):
        f = unknown_fields(r)
        if pq_inside(r):
            k = ("f4", r["type"])
        elif r["type"] == "MPTokenIssuanceCreate" and not f and not agree(r):
            k = ("f1", r.get("sig_algo"), r["engine"]["reason"][:30])
        elif r["type"] == "MPTokenIssuanceSet" and f:
            k = ("f2", r.get("sig_algo"))
        elif r["type"] == "VaultCreate" and [x.rsplit("/", 1)[-1] for x in f] == ["RedemptionDate", "SubscriptionDate", "VaultKind"]:
            k = ("f3", r.get("sig_algo"))
        elif r.get("engine_type_known") and f:
            k = ("fields", r["type"])
        elif not r.get("engine_type_known"):
            k = ("unknown type", r["type"])
        else:
            continue
        if per[k] < 1:
            per[k] += 1
            take(r, d, kind)
    # Live: one per class, disagreements included.
    if live:
        cls = collections.Counter()
        for r in rows:
            k = (r["type"], r.get("sig_algo"), r["engine"]["verdict"], outs[r["hash"]].get("outcome"))
            if cls[k] < 1:
                cls[k] += 1
                take(r, d, kind)
print(json.dumps(sel, indent=1))
print(f"{len(sel)} selected: {dict(collections.Counter(s['set'] for s in sel))}", file=sys.stderr)
