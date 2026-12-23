# Clawing back a confidential balance, drilled (2026-12-22)

**Result: lock the holder first and the clawback applied on the first try, 60 of 60 times.** Without the lock, a holder's
own transaction in the same ledger makes it fail about half the time. This is not a bug: XLS-96 §3.10.1 already says "We
recommend locking the MPT before clawing back." What this page adds is how often it matters, and what an issuer can do whose
token cannot be locked.

**Why it can fail.** The clawback proves exactly what the holder's encrypted balance holds. A transaction that changes that
balance first makes the proof stale, and the clawback is `tecBAD_PROOF`.

**Which server.** Our own merge of XRPLF's public branches (`0.0.0-dev+25d0806`), not AlphaNet's build. Private networks of
three validators on 127.0.0.1, throwaway accounts. The expected results were in the driver before each run.

## The races

Ten tokens at a time, each with its own issuer and holder. "Lattice" is `ConfidentialTransferLattice` on; "EC" is the
elliptic-curve form.

| Test | Lattice | EC |
|---|---|---|
| Holder locked first, then the clawback, the holder still trying to convert | 30 of 30 on the first try | 30 of 30 on the first try |
| No lock, one Convert by the holder at the same moment | applied 69 of 120 | applied 54 of 120 |
| No lock, four accounts changing the balance at the same moment | applied 33 of 120 | not run |
| No lock, the holder converts every 1.5 s, the issuer tries again | 30 of 30 in the end; 2.7 tries on average, 8 at most | 30 of 30 in the end; 3.2 tries on average, 9 at most |
| No lock, two clawbacks sent together | exactly one applied, 60 of 60 | exactly one applied, 60 of 60 |

In all 360 single races the result followed from the order in the closed ledger alone.

**Two clawbacks together.** With one Convert of the holder in flight, the issuer sends two clawbacks with consecutive
sequences: one proved against the validated balance, one against the open ledger's. Whichever order the ledger takes, one
fits. We tested it with one transaction in flight, not more.

## Single transactions

**Lattice, 26 of 27 as expected; EC, 6 of 6.** Our engine predicted xrpld's result on all 23 lattice rows
that are confidential transactions. It gives no result for the four that only lock or withdraw an authorization, nor for the
EC form.

- Makes the proof stale: the holder's Convert, ConvertBack, Send, a Send to the holder, a MergeInbox with a refresh.
- Does not: a plain MergeInbox, a public Payment of the token, the lock itself.
- While the holder is locked, each of the holder's confidential transactions, and a Send to the holder, is `tecLOCKED`.
- A token without CanLock but with RequireAuth: withdrawing the holder's authorization did the same job (one check).
- **The row not as expected (S2) is our mistake:** we expected a Convert of 0 to make the proof stale. In the lattice form it
  adds nothing to the encrypted balance, and the clawback applied. The row stays as written.

## A holder who does not move to the new keys

A token starts with EC keys. The issuer moves to a lattice key, and one holder, with 700 public and 300 confidential, does
not migrate. 14 of 14 as expected:

| What | Result |
|---|---|
| The issuer claws back the 300, in either form | refused: `temMALFORMED` (EC form), `tecNO_PERMISSION` (lattice form) |
| The holder converts, converts back or merges | `tecNO_PERMISSION`: the 300 cannot be used either |
| The issuer claws back the 700 public | applied |
| The issuer locks the holder | applied, and the holder's Migrate is then `tecLOCKED` |
| The issuer destroys the token | `tecHAS_OBLIGATIONS`: the 300 still count |
| The holder migrates, with a genuine proof | applied; the proof took 8,327 s on the processor |
| The issuer claws back the 300, now in the lattice form | applied: the token's outstanding amount is 0 |

So until the holder migrates, the 300 can be frozen but not taken back. It may well be meant this way: the old balance is
under the old key, and only the holder can prove what it holds.

## Starts that were stopped

Lattice: two, both faults of our driver's setup. EC: two; the first searched amounts so slowly that the issuer's retries were
unfairly late, the second had joined the first one's network. None of their results are counted.

The holder who does not move: one. Its first 13 rows were as expected, then our driver built the last clawback in the old EC
form and stopped. We fixed the driver and ran all 14 again; the first run is kept as `…-clawback-u-run1.json`.

**Records:** `drill-transactions-2026-12-22-clawback-{c,e,u}.json`; driver `clawback_drill.py`. No record holds a seed.
