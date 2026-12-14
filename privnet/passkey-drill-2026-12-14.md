# Passkey drill, 2026-12-14: P-256 and passkey signatures, xrpld 5f17c29 and our engine

**Result: 0 mismatches.** Passkey on: 41 of 41 as expected (1 documented). Passkey off: 39 of 39.

| | Passkey on | Passkey off |
|---|---|---|
| Rows | 41 (39 submitted, 2 inner transactions of a `Batch`) | 39 |
| As expected, xrpld and engine | **41 of 41** | **39 of 39** |
| Documented differences | 1 (L6, below) | 0 |
| **Mismatches** | **0** | **0** |

**Before the change, the engine disagreed with xrpld on 51 of 94 test verdicts** (the engine's `tests/mempool_passkey.rs`, written first): it refused every genuine P-256 signature, plain or passkey, in every place (the account's own, a multi-signer, a `BatchSigner`, a `CounterpartySignature`); it held every P-256 channel claim; and it refused `PasskeyListSet` as an unknown transaction type. After it: 0 of 94. AlphaNet's one recorded `PasskeyListSet` is now judged `Valid`, as AlphaNet applied it. Engine suites: feature `pq` 2,567 passed, 0 failed, 7 ignored; default 2,429 passed, 0 failed, 6 ignored.

What was tested: XRPLF's xrpld 5f17c29 (AlphaNet's code, built here) verifies P-256 keys (`F6` ‖ x ‖ y) two ways: a
plain DER signature with a low S, and a passkey (WebAuthn) assertion carried in a `PasskeySignature` object. Our
engine (test branch pq/algorithms, a36ecb43) now judges both as xrpld does, behind the Passkey amendment. The rules,
cited line by line, are in the engine's `docs/post-quantum/passkey-2026-12-14.md`.

How: two private networks of three xrpld validators, localhost only, network ID 24199; Passkey on, then vetoed.
Our SDK cannot make P-256 signatures, so the driver (`three_drill.py --mode pk-on|pk-off`) acted as the authenticator:
software P-256 keys held in memory, authenticatorData, a clientDataJSON whose challenge is the base64url of the whole
signing data, and an ECDSA signature with S made low. Every transaction went to the engine's mempool check first,
then to xrpld. The expected verdicts were committed (engine a000bf8c) before the first submission.

Rows: a P-256 account funded and paying (plain and passkey); seven forgeries (a challenge from another transaction,
type `webauthn.create`, a flipped byte in each of signature, authenticatorData and clientDataJSON, another key, a high
S); clientDataJSON as xrpld's reader takes it (text after the object, a comment, the standard base64 alphabet, a NUL
in the type: all accepted; a repeated key or a trailing comma: refused); misplaced PasskeySignatures; PasskeyListSet
and what a list grants; a P-256 multi-signer; a P-256 BatchSigner; a P-256 payment channel and its claims.

Worth knowing:
- **Low S only, for passkeys too.** Authenticators don't normalise S, so about half of real assertions would be
  refused unless the wallet replaces s with n − s before submitting.
- **The challenge is the whole signing data**, not a hash of it, so clientDataJSON grows with the transaction.
- **A PasskeyList gives a key single-signature authority only.** SA's payment signed with the passkey in its list was
  applied (L5). SB, with no list, got `tefBAD_AUTH` (L6). Our engine checks no signing authority for any key, so it
  said Valid there: a documented difference.
- **A first run had one mismatch, and it was the driver's.** With Passkey off, P1 was refused, so P1 and P2 were the
  same transaction. The "challenge from another transaction" was then P2's own. We fixed the driver, left the
  expectations unchanged and ran both networks again. The first run's records are kept (`-run1`).

## The data and the scripts

- [`drill-transactions-2026-12-14-passkey-on.json`](drill-transactions-2026-12-14-passkey-on.json), [`drill-transactions-2026-12-14-passkey-off.json`](drill-transactions-2026-12-14-passkey-off.json), with their ledgers ([`on`](drill-ledgers-2026-12-14-passkey-on.json), [`off`](drill-ledgers-2026-12-14-passkey-off.json)).
- The first run: [`on`](drill-transactions-2026-12-14-passkey-on-run1.json), [`off`](drill-transactions-2026-12-14-passkey-off-run1.json) (its F1 is the one row not as expected), with [its](drill-ledgers-2026-12-14-passkey-on-run1.json) [ledgers](drill-ledgers-2026-12-14-passkey-off-run1.json).
- [`three.sh`](three.sh) (modes `pk-on`, `pk-off`) and [`three_drill.py`](three_drill.py) (the software authenticator, `smoke-passkey`, `pk-table`).
- No record holds a seed or a private key; the P-256 keys lived only in the driver's memory.

## What's left

- **Signing authority** is checked by our engine for no key type (a documented limit of its mempool), so a passkey with no `PasskeyList` entry is `Valid` in the engine and `tefBAD_AUTH` in xrpld (L6).
- A `LoanSet`'s earlier `temBAD_SIGNER` checks are not in the engine, so its code can differ there (both refuse).
- A P-256 `SponsorSignature` is not tested: our codec does not build `SponsorSignature` yet.
