# Who must sign a transaction second, by every algorithm (2026-12-23)

**Result: xrpld gave the expected answer on all 238 rows. So does our engine now. Before this drill it refused these
transactions outright**, valid ones included: it did not know 53 of AlphaNet's transaction types.

Some transactions need a second person's agreement. It is a second signature, the `CounterpartySignature`, over the same
transaction. On AlphaNet's code nine types can carry one. [Our last drill](signature-places-2026-12-23.md) signed one of them, a
loan (`LoanSet`), and left the others out. This one sends the other eight:

| Type | Who signs second |
|---|---|
| `LoanTransfer`: a loan moves to another lender | the other lender: the buyer if the seller sends, the seller if the buyer sends |
| `FirewallSet`, `FirewallDelete`, `WithdrawPreauth`, `FirewallLimitSet`: an account's firewall and its exceptions | the counterparty the firewall names |
| `SetRegularKey`, `SignerListSet`, `DelegateSet`, from an account behind a firewall | the same counterparty |

A firewall here is an AlphaNet feature: an account names a second person. Without that person's signature the account's keys cannot be
changed, and its payments go only to destinations both agreed to.

**Setup.** Three private networks of three validators each on 127.0.0.1, our own merge of XRPLF's public branches
(`0.0.0-dev+25d0806`), not AlphaNet's build, with the amendments AlphaNet had on when we recorded its list on 16 December; network FL has `FirewallLimits` on
as well, which AlphaNet did not have. Every signature is our SDK's. The expected results were in the driver before the run.
Throwaway accounts.

## What we sent

The eight kinds of key: secp256k1, Ed25519, ML-DSA-44, ML-DSA-65, Falcon-512, SLH-DSA-SHA2-128s, SHRINCS (stateless), and UOV by
reference to a published key.

| Rows | What | xrpld | Our engine |
|---|---|---|---|
| LT, LS, 16 | A loan is sold to the holder of each kind of key, who signs second; then the holder sells it back | `tesSUCCESS` | Valid |
| LM, LN, 16 | The same, the other lender signs through a signer list | `tesSUCCESS` | Valid |
| FC, GC, 19 | A new firewall (the owner alone signs), or one handed to a new counterparty | `tesSUCCESS` | Valid |
| RK, SL, GK, 24 | Behind it, a new regular key, signer list or delegate; the counterparty signs second | `tesSUCCESS` | Valid |
| WP, FS, FM, MK, FD, 40 | A new exception, a changed firewall, a higher limit, the firewall deleted; the same | `tesSUCCESS` | Valid |
| RN, GN, 16 | A new regular key or delegate, nobody signs second | `tefFIREWALL_BLOCK` | Invalid, the same code |
| LX, RX, WX, FX, DX, GX, MX, 56 | Any of these, the second signature is by another account's key | `tefBAD_AUTH` | Invalid, the same code |
| LC, FK, 16 | The fee is changed after the second signature | refused, "Invalid signature" | Invalid |
| -all, 4 | All eight kinds in one signer list, all eight needed (about 25,000 bytes) | `tesSUCCESS` | Valid |

The other 31 rows are the edges:

| | What | xrpld | Our engine |
|---|---|---|---|
| L1, A1 | Seven of the eight sign | `tefBAD_QUORUM` | Invalid |
| L2 | A loan sold, nobody signs second | `tecNO_PERMISSION` | Valid: it takes the fee |
| L3, L4 | A third account signs second, or sends | `tecNO_PERMISSION` | Valid: it takes the fee |
| L5 | A loan that does not exist | `temBAD_SIGNER` | Held |
| L6 | The buyer is named, and signs | `tesSUCCESS` | Valid |
| LPa, LP | A loan sold, and at once sold on | `tesSUCCESS` twice | Valid, then held |
| N1 | No firewall: a new regular key, a stranger signs second | `tesSUCCESS` | Valid |
| N2, N3, H5 | No firewall, or no such account to allow; a stranger signs second | `tecNO_TARGET` | Valid: it takes the fee |
| H1 | A new counterparty is named, and signs for itself | `tefBAD_AUTH` | Invalid |
| H2, H3 | The old one signs; then the old one signs once more | `tesSUCCESS`, `tefBAD_AUTH` | Valid, Invalid |
| H4, T5 | The firewall changed, nobody signs second | `temBAD_SIGNER` | Invalid |
| H6, H7 | The counterparty signs with its regular key, then with its disabled master key | `tesSUCCESS`, `tefMASTER_DISABLED` | Valid, Invalid |
| FPa, FP | The firewall handed over, and at once deleted by the new counterparty | `tesSUCCESS` twice | Valid, then held |
| A2, F1 | One drop less than the fee with the second signatures (89 of 90, 9 of 10) | `telINSUF_FEE_P` | Held |
| F2 | The fee exactly | `tesSUCCESS` | Valid |
| M0, T1, T3, T4 | The owner alone sets a first limit, lowers it, takes permissions back, refuses unlisted assets | `tesSUCCESS` | Valid |
| T2 | The owner alone raises the limit | `temBAD_SIGNER` | **Valid**, with a note |
| T6 | A limit on an asset it does not hold, a stranger signs second | `tecNO_LINE` | Valid: it takes the fee |

After 35 loan transfers the drill read the loan back: it was with the new lender every time. After 37 firewall changes it read the
firewall: it named the right counterparty every time.

## What was wrong in our engine

Our mempool check has one promise: it may miss a reason to refuse, but it never refuses what xrpld accepts. On AlphaNet's rules it
broke that, in two ways:

1. **It refused 53 transaction types by their number** ("Invalid transaction type"). It knew the types of the released software
   and of the post-quantum branches, not AlphaNet's other ones: contracts, the Firewall, repos, options, perpetual futures,
   subscriptions, managed vaults and the rest.
2. **It refused a second signature on every type but `LoanSet`.** That is right for the released software. On AlphaNet it is not.

We ran the same rows with the engine as it was that morning: **17 of 238 as expected**, xrpld the same as before on every row. It
refused 138 transactions that xrpld applied, and called 16 valid that xrpld refused (a key changed behind a firewall without the
second signature).

The engine now checks, on all these types, what every transaction shares: the amendment, the signatures, the sequence, the fee and who
may sign. It does **not** know each type's own rules, so it may still call one valid that xrpld refuses.

**Checked against AlphaNet itself.** On 9 December we recorded 194 real AlphaNet transactions, each with the ledger entries our check
had read. 45 of them are of these types, one of each, and AlphaNet applied all 45. The engine now says valid to all 45, and refuses
each with one byte of its signature changed. With the 149 it could judge before, it agrees with AlphaNet on 194 of 194.

**A correction.** Our page of earlier today said the engine "says it cannot decide" these types. It did not: it refused them. That
page is corrected.

This check is in our post-quantum branch, not in the validator we run on mainnet, where none of these types exist.

## Worth knowing if you use these

- **The firewall's signer is the one in the ledger.** To name a new counterparty, the old one signs. The new one cannot sign for itself
  (`tefBAD_AUTH`).
- **Without a firewall nobody checks who signed second.** A `SetRegularKey` that a stranger signed second was applied: nobody had to
  sign, so nobody's right to was checked. It gives the stranger nothing: the account's own signature is still needed, and checked.
- **A second signature costs one more base fee for each signer**, on the free `SetRegularKey` too.

## Where our engine waits or does not know

- **It waits** when who must sign was changed a moment ago. Two rows: a loan sold on at once, and a firewall handed over and at once
  deleted by the new counterparty. xrpld applied both. Our engine, which reads the last finished ledger, answered "held", and named the
  transaction it was waiting for. It waits too when a loan or lender is not in that ledger.
- **It does not know** whether a `FirewallLimitSet` that nobody else signed raises a limit. xrpld refused ours (`temBAD_SIGNER`); the
  engine said valid, with a note that it had not decided that.

## What this does not show

- Passkeys (P-256) are left out. So are SHRINCS's stateful signatures.
- The rest of what a firewall does (the payments it blocks, its limits) was not the subject.
- The own rules of the 53 types, in our engine.

**Records:** `drill-transactions-2026-12-23-second-signer-{lt,fw,fl}.json`, and `…-{lt0,fw0,fl0}.json` with the engine before the fix;
driver [`second_signer_drill.py`](second_signer_drill.py). No record holds a seed.
