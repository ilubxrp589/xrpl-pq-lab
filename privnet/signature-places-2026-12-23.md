# Every other signature a transaction carries, by every algorithm (2026-12-23)

**Result: a sponsor, a borrower and an account of a Batch can sign with any of the eight kinds of key we tried, alone or
through a signer list. xrpld gave the expected result on every row of three runs (83, 95 and 98).** The drill also found that
our own engine called some transactions valid that were signed with somebody else's key. That is fixed: it matched 98 of 98 in
the last run.

A transaction has its sender's signature, and may carry others:

- a **sponsor's** (`SponsorSignature`): another account agrees to pay the fee;
- a loan's **second party's** (`CounterpartySignature`): the borrower agrees to a loan the lender sends, or the reverse;
- those of a Batch's **other accounts** (`BatchSigners`).

Each may be one key or a signer list. Our log had the first two with ML-DSA-44 and secp256k1 only, and only as signer lists. In a
Batch, signer lists of ML-DSA-65, SLH-DSA and SHRINCS were missing.

**Setup.** Private network of three validators on 127.0.0.1, our own merge of XRPLF's public branches (`0.0.0-dev+25d0806`),
not AlphaNet's build. Every signature is our SDK's. The expected results were in the driver before the run. Throwaway accounts.

## What we sent

The eight: secp256k1, Ed25519, ML-DSA-44, ML-DSA-65, Falcon-512, SLH-DSA-SHA2-128s, SHRINCS (stateless), and UOV by reference
to a published key.

| Rows | What | xrpld | Our engine, first run | last run |
|---|---|---|---|---|
| SP, 8 | An AccountSet, its sponsor signs alone | `tesSUCCESS`, the sponsor pays the fee | Valid | Valid |
| SM, 9 | The same, the sponsor's signer list | `tesSUCCESS`, the sponsor pays the fee | Valid | Valid |
| CP, 8 | A loan, its borrower signs alone | `tesSUCCESS`, the borrower owes the loan | Valid | Valid |
| CM, 9 | The same, the borrower's signer list | `tesSUCCESS`, the borrower owes the loan | Valid | Valid |
| BM, 9 | A Batch, one account's signer list | `tesSUCCESS`, both payments applied | Valid | Valid |
| PP, 8 | A sender of one kind, a sponsor of the next | `tesSUCCESS`, the sponsor pays the fee | Valid | Valid |
| SX, 8 | The sponsor's signature is by another account's key | `tefBAD_AUTH` | **Valid** | Invalid, `tefBAD_AUTH` |
| CX, 8 | The borrower's signature is by another account's key | `tefBAD_AUTH` | **Valid** | Invalid, `tefBAD_AUTH` |
| SC, CC, 16 | The fee is changed after the sponsor or borrower signed | refused, "Invalid signature" | Invalid | Invalid |

The ninth SM, CM and BM row has all eight kinds in one list, all eight needed: one transaction of about 25,000 bytes. With one
of the eight missing it is `tefBAD_QUORUM`.

## What was wrong in our engine

Our mempool check asks two questions: is the signature good, and may that key sign for that account? The second had two holes:

1. **A sponsor and a borrower were not asked it.** We had listed the sponsor's half as a gap on 15 December, and wrote both down as
   expected before the first run: 16 transactions that xrpld refuses and our engine calls valid. (83 of 83 rows as expected.)
2. **With AlphaNet's Beneficiary amendment on, nobody was.** The amendment lets an account name an heir, who may sign for it once
   it has been silent for a set time. AlphaNet had it on when we recorded its list on 16 December. Our check did not know the
   rule, so with the amendment on it gave up on any foreign key, **the sender's own signature included**. We did not expect
   this one: it showed when we ran the rows again with the first hole closed. **78 of 95:** xrpld was as expected on all 95, our
   engine was not on 17.

Nothing wrong would have reached a ledger, since xrpld refuses these transactions. Our engine would have kept them and passed them
on. This check is in our post-quantum branch, not in the validator we run on mainnet.

The engine now follows xrpld's rules in all three cases. We ran the 95 rows once more, with 3 more for the sender's key and its heir. **98 of 98 as expected:**

| | What | xrpld |
|---|---|---|
| N1 | A loan the borrower sends, no second party named; the broker's owner signs | `tesSUCCESS` |
| N2 | The same, another account signs | `tefBAD_AUTH` |
| N3 | The same, the loan broker named does not exist (our engine: Invalid; since the next drill Held, as it may be new) | `temBAD_SIGNER` |
| N4 | The borrower named has no account | `terNO_ACCOUNT` |
| N5 | The sponsor signs with its regular key | `tesSUCCESS` |
| N6 | The sponsor signs with its disabled master key | `tefMASTER_DISABLED` |
| N7 | The sponsor has no account | `terNO_ACCOUNT` |
| N8 | The sponsor did not sign; no Sponsorship | `terNO_PERMISSION` |
| N9 | The same with a Sponsorship | `tesSUCCESS` |
| N10 | The same, once the Sponsorship asks for a signature for fees | `terNO_PERMISSION` |
| N11 | That Sponsorship, and the sponsor signs | `tesSUCCESS` |
| N12 | Seven of eight sign a list that needs eight | `tefBAD_QUORUM` |
| N13 | The sender's own signature is by another account's key | `tefBAD_AUTH` |
| N14 | The sender's heir signs for it, too early | `tefBAD_AUTH` |
| N15 | The same after 40 seconds of silence | `tesSUCCESS` |

## Whose XRP pays a sponsored fee

The first version of this page said our engine did not judge that. It does since later the same day, and a short drill sent the
limits to xrpld: **9 of 9 as expected, both sides.** The fee is 1,000 drops.

| | What | xrpld | Our engine |
|---|---|---|---|
| Y1, Y2 | The sponsor signs; it holds its reserve and two fees, then one | `tesSUCCESS` | Valid |
| Y3 | Again; it holds its reserve only | `terINSUF_FEE_B` | Held |
| Y4 | A Sponsorship holds 1,500 drops; only the sender signs | `tesSUCCESS` | Valid |
| Y5 | Again; it holds 500 | `terINSUF_FEE_B` | Held |
| Y6 | The same, and the sponsor, who has plenty of XRP, signs too | `terINSUF_FEE_B` | Held |
| Y7 | The Sponsorship holds enough again, but allows 999 drops a fee | `terINSUF_FEE_B` | Held |
| Y8 | The same with a fee of 999 | `tesSUCCESS` | Valid |
| Y9 | The sender holds its reserve only; the sponsor signs | `tesSUCCESS` | Valid |

**Y6 is worth knowing if you use sponsorships:** once a Sponsorship exists, only its prepaid XRP pays, even when the sponsor signs
the transaction itself. In xrpld's code this is on purpose ("if pre-funded sponsorship exists, prefer it").

## What went wrong on the way

- The first start stopped in the setup: since AlphaNet's newer lending rules, a loan broker needs a vault with fixed dates
  (`tecNO_PERMISSION` otherwise). The second stopped after two rows: our driver could not read a vault's asset field. Neither
  start's rows are counted.

## What this does not show

- Passkeys (P-256) are left out. So are SHRINCS's stateful signatures.
- Other types take a second party's signature too (LoanTransfer, the Firewall types), each by its own rule. We did not send any
  here. **Corrected the same day:** this page said the engine "says it cannot decide those". It refused them, valid or not. The
  next drill sent them, and the engine is fixed: [`second-signer-2026-12-23.md`](second-signer-2026-12-23.md).

**Records:** `drill-transactions-2026-12-23-places-{p,pf-run1,pf}.json`, the three runs in order, and
`drill-transactions-2026-12-23-sponsor-fee.json`; drivers [`places_drill.py`](places_drill.py) and
[`sponsor_fee_drill.py`](sponsor_fee_drill.py). No record holds a
seed.
