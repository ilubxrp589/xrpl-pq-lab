# The open ledger, 2026-12-15: the engine now knows what is still in flight

**Result: 0 mismatches between xrpld and the engine** (35 agree, 4 documented), on a drill built to hit the gap: 7
pairs of transactions where the second depends on the first, sent before the first was validated.

Our engine judges a transaction against the last **validated** ledger. xrpld judges it against its **open** ledger,
which already holds the transactions applied since. When a transaction depends on one still in flight (a new regular
key, then a transaction signed by it), the engine used to answer from old state, and could be wrong.

**What we built (option A):** the engine now remembers the transactions it has accepted that no validated ledger holds
yet, and which ledger entries each one changes (who may sign: regular key, master key, signer list, passkeys;
post-quantum keys; Lether balances and keys; credentials; deposit authorizations; account roots). When a check reads
an entry that an in-flight transaction changes:

- a refusal about **who may sign** becomes **held** (not final), naming the in-flight transaction;
- a **predicted result** becomes "unknown", naming the in-flight transaction;
- it never adds a refusal.

Behind the `pq` feature and a switch; the normal build is unchanged (2,429 tests, as before; 2,588 with the
post-quantum feature, 0 failed).

## What the drill measured

All 7 second transactions were checked while the first was still unvalidated (4 pairs even landed in the same ledger).

| | Without the in-flight record | With it (option A) |
|---|---|---|
| A transaction xrpld applies, refused for good by the engine (signed by a regular key just set, by a master key just re-enabled, by a signer list just set) | 3 | **0**: held, naming the transaction in flight |
| A wrong predicted result (two Lether transactions back to back; a credential accepted just before it is used) | 3 | **0**: "unknown", naming the transaction in flight |
| Called valid where xrpld refuses (master key disabled just before, then a master-signed transaction) | 1 | 1, now with a note (option A adds no refusals, by design) |

A full engine-side open ledger (option B: replaying each transaction's effects) would have answered all 7 correctly.
It is a much larger build (about 1,500 to 2,500 lines); this drill is the measurement for deciding on it.

**Our table's misses:** 36 of 39 rows came out as our table expected. In the other 3 (K1b, K3b, M1b) we expected
`tesSUCCESS` but the destination required deposit authorization, so xrpld applied them with `tecNO_PERMISSION`; the
signing checks they were there for passed, and the engine's answers were as expected.

Three xrpld 5f17c29 validators on a private network, localhost only. The expected verdicts were written down before
the first submission (their hash recorded, unchanged since). Lether proofs from our SDK's Rust prover.

## The data

- [`drill-transactions-2026-12-15-open-ledger.json`](drill-transactions-2026-12-15-open-ledger.json) ([ledgers](drill-ledgers-2026-12-15-open-ledger.json)).
- [`three.sh`](three.sh) and [`three_drill.py`](three_drill.py), mode `ol-on`. No record holds a seed or a private key.
