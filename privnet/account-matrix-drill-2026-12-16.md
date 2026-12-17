# Every place a key signs, 2026-12-16: XRPLF's account table, re-run with our own SDK and engine

**Result: all 24 of XRPLF's published cells give the same answer for us, and so does their Lether run from a
Falcon-512 account. The engine agreed with xrpld on every row: 104 of 104, then 21 of 21.**

On 16 December XRPLF published an "Every place a key signs" table on its
[quantum-migration page](https://pages.xrpl.foundation/quantum-migration/): for six key types, four ways an account
signs, plus a Lether run (convert, send, convert back) from a Falcon-512 account. We re-ran it on a private network
of xrpld 5f17c29 (AlphaNet's code) with the same amendments AlphaNet has on. **Every transaction was signed by our SDK**
(its test tool `pq_referee`, with Lether proofs from our Rust prover), and **every one was checked by our engine**
(signing authority and the in-flight record on) against xrpld's result. We added two columns AlphaNet also accepts:
ML-DSA-65 and SLH-DSA-SHA2-128s.

| Signed by | secp256k1 | Ed25519 | ML-DSA-44 | Falcon-512 | SHRINCS | UOV | ML-DSA-65 | SLH-DSA |
|---|---|---|---|---|---|---|---|---|
| A new account's master key signs a Payment | pass | pass | pass | pass | pass | pass | pass | pass |
| A regular key of this type on a secp256k1 account signs a Payment (same address) | pass | pass | pass | pass | pass | pass | pass | pass |
| Two signers of this type, quorum 2, multi-sign a Payment | pass | pass | pass | pass | pass | pass | pass | pass |
| A payment channel with a channel key of this type: claim signed, paid, channel closed | pass | pass | pass | pass | pass | refused by rule (`temMALFORMED`) | pass | pass |
| Lether: convert, send, convert back | | | pass | pass | | | | |

The first four rows match XRPLF's 24 published cells exactly, UOV's refused payment channel included; the
ML-DSA-65 and SLH-DSA columns are ours. In the Lether row, XRPLF's record is from a Falcon-512 account; we ran it from
Falcon-512 and ML-DSA-44 accounts, each sending to the other.

**Our table's slip, and the fix:** in the first run both Lether Sends came back `tecNO_PERMISSION`, because a Lether
Send's destination must have deposit authorization set and our setup left it out. xrpld and the engine agreed
(the engine predicted exactly that code), and the two post-quantum signatures were accepted. We re-ran the Lether part
with the destinations' deposit authorization set: both Sends applied with `tesSUCCESS`. It was the fourth table of
ours to miss that rule, so the drill helper now sets it for every Lether Send and refuses to build a table that
lacks it.

Three xrpld 5f17c29 validators, localhost only, AlphaNet's 78 amendments on at genesis. The expected verdicts were
committed in the engine before each run's first submission. No code changed for this drill: the SDK's existing
commands covered every cell.

## The data

- The table: [`drill-transactions-2026-12-16-account-matrix.json`](drill-transactions-2026-12-16-account-matrix.json) ([ledgers](drill-ledgers-2026-12-16-account-matrix.json)): 104 rows, 104 agree with xrpld, 102 as our table expected (the two Lether Sends above).
- The Lether re-run: [`drill-transactions-2026-12-16-account-matrix-lether.json`](drill-transactions-2026-12-16-account-matrix-lether.json) ([ledgers](drill-ledgers-2026-12-16-account-matrix-lether.json)): 21 rows, all as expected, all agree.
- [`three.sh`](three.sh) and [`three_drill.py`](three_drill.py), modes `am` and `am-lether`. No record holds a seed or a private key.
