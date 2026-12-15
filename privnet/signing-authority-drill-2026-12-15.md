# Who may sign, 2026-12-15: the engine now checks signing authority as xrpld does

**Result: the engine agreed with xrpld on 31 of 31 rows.** 30 of 31 came out as our table expected; the one miss
(D2) was an error in our table, not in the engine or xrpld (below).

Until today our engine checked that a transaction's signature is valid, but not whether that key **may** sign for the
account. It now ports xrpld 5f17c29's `checkSign` authority checks (behind the `pq` feature and a switch; the normal
build is unchanged):

- **A single signer** may sign if its key is the account's regular key, or its master key while the master key is
  enabled, or a key in the account's passkey list; otherwise `tefBAD_AUTH`, or `tefMASTER_DISABLED` for a disabled
  master key. A post-quantum key's account is worked out as xrpld does, so a **post-quantum key can be an account's
  regular key**.
- **Multi-signing:** the account must have a signer list, each signer must be on it, and their weights must reach the
  quorum; otherwise `tefNOT_MULTI_SIGNING`, `tefBAD_SIGNATURE` or `tefBAD_QUORUM`.
- Where it would need a rule we have not ported (delegates, sponsors), it says "unknown" and refuses nothing.

| Row | Case | xrpld and engine |
|---|---|---|
| Q3 | **The migration path:** an ML-DSA-65 key set as the regular key, the master key disabled, signed by the ML-DSA-65 key | `tesSUCCESS` |
| R4 | A random key | `tefBAD_AUTH` |
| Q4 | The master key, after it was disabled | `tefMASTER_DISABLED` |
| Q5 | Another account's ML-DSA-65 key | `tefBAD_AUTH` |
| M3 | Multi-signed below the quorum | `tefBAD_QUORUM` |
| M4 | An unlisted signer | `tefBAD_SIGNATURE` |
| M5 | Multi-signed, but the account has no signer list | `tefNOT_MULTI_SIGNING` |
| D1 | A Lether Send signed by a random key | `tefBAD_AUTH` |

Before this change the engine called all seven refused rows valid. Its 5 predictions all equal xrpld's results.

**The miss, D2:** a Lether Send signed by the sender's regular key. Our table expected `tesSUCCESS`, but this drill's
setup left out the destination's deposit authorization, which a Lether Send needs; xrpld applied it with
`tecNO_PERMISSION`, and the engine predicted exactly that. The signature authority passed in both. Two other Lether
transactions signed by a regular key (a Convert and a MergeInbox) applied `tesSUCCESS` as predicted.

Three xrpld 5f17c29 validators on a private network (the lattice amendments and ML-DSA-65 on), localhost only.
The expected verdicts were committed in the engine before the first submission. Engine tests: 2,585 passed with the
post-quantum feature (three new tests) and 2,429 without it (unchanged), 0 failed.

**A known limit, being worked on now:** the engine reads the last validated ledger. If a regular key or signer list
is changed in xrpld's open ledger but not yet validated, the engine could refuse a transaction xrpld applies; that is
why the check stays behind its switch. The next step, [the open ledger](open-ledger-drill-2026-12-15.md) (done the same day), turns such refusals into "held".

## The data

- [`drill-transactions-2026-12-15-signing-authority.json`](drill-transactions-2026-12-15-signing-authority.json) ([ledgers](drill-ledgers-2026-12-15-signing-authority.json)).
- [`three.sh`](three.sh) and [`three_drill.py`](three_drill.py), mode `sa-on`. No record holds a seed or a private key.
