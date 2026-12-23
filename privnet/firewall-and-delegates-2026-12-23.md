# What a firewall lets out, and what a delegate may do (2026-12-23)

**Result: xrpld gave the expected answer on all 285 rows, and so does our engine now. Before this work it got 126 of them right.** On 83 more,
with firewall rules XRPLF has published but AlphaNet does not run yet, both were right as well.

Two features of AlphaNet decide what may leave an account, beside its keys:

- **A firewall.** The account names a second person, the counterparty, and a backup account. From then on it can pay only the
  destinations both of them agreed to, most kinds of transaction are blocked, and its fees can be capped. With `FirewallLimits` it can
  also say how much of an asset may leave in an hour, a day, a year.
- **A delegate.** The account lets another account act for it: whole transaction types, or a part of one, such as freezing a trust line
  and nothing else.

On AlphaNet the firewall and delegates are on, `FirewallLimits` is not (we asked its server on 23 December). [Our last
drill](second-signer-2026-12-23.md) was about who must sign behind a firewall. This one is about what gets out.

**Setup.** Private networks of three validators each on 127.0.0.1, our own merge of XRPLF's public branches, not AlphaNet's build. FA and DG
have the amendments AlphaNet had on when we recorded its list on 16 December; FB has `FirewallLimits` as well. FN is the same code with two
newer branches of XRPLF merged in, which AlphaNet does not run yet. Every signature is our SDK's, with eight kinds of key: secp256k1,
Ed25519, ML-DSA-44, ML-DSA-65, Falcon-512, SLH-DSA-SHA2-128s, SHRINCS (stateless), and UOV by reference to a published key. The
expected results were in the driver before the run. Throwaway accounts. (A first run showed four rows where our engine also says what
the result will be, which we had not written down, and one row in the wrong place. We corrected those and ran everything again; no
answer expected of xrpld changed.)

## The firewall (FA)

| Rows | What | xrpld | Our engine |
|---|---|---|---|
| FP, 8 | A payment to a destination both agreed to, from each kind of key | `tesSUCCESS` | Valid |
| FN, 8 | A payment to anybody else | `tefFIREWALL_BLOCK` | Invalid, the same code |
| FM, 8 | A fee one drop above the cap | `tefFIREWALL_BLOCK` | Invalid, the same code |
| FO, 8 | An offer on the DEX | `tefFIREWALL_BLOCK` | Invalid, the same code |
| P1 to P9 | Tags (a destination agreed to with tag 7 is not agreed to without it), paths, two currencies, itself, the backup | as the rules say | the same |
| E, C, K, N, H | Escrows, channels, checks, NFTs: to an agreed destination or to another | `tesSUCCESS`, `tefFIREWALL_BLOCK` | the same |
| A, T | Settings, tickets, trust lines: let through, but not a disabled master key, nor a line that ripples | the same two | the same |
| B, 6 | Types that are blocked whatever they name | `tefFIREWALL_BLOCK` | Invalid, the same code |
| M1 to M8 | Who pays the fee, and a cap set too low (below) | as the rules say | the same |
| W, 11 | Malformed firewalls and exceptions | `tem…` | Invalid, the same codes |
| Q, 6 | A change, and at once a payment that needs it | `tesSUCCESS` twice | Valid, then held |
| Z1 | The whole account deleted, its money to somebody not agreed to | `tecHAS_OBLIGATIONS` | Valid: it takes the fee |

After 50 of the 51 blocked rows the drill read the account back: its XRP and its sequence had not changed.

## Spending limits (FB)

Each kind of key gets 5 XRP an hour, sends 3, tries a drop more than the 2 left, sends the 2 left, and then sweeps 9 XRP to its backup, which is
not counted. The ledger's own count of what was spent was right after every one of them.

| Rows | What | xrpld | Our engine |
|---|---|---|---|
| LP, LR, LB, 24 | Within the limit; to the backup | `tesSUCCESS` | Valid |
| LO, 8 | A drop more | `tefFIREWALL_LIMIT` | Invalid, the same code |
| S, 4 | 5 XRP a minute, and a drop more: refused until the next minute begins | the same two | the same |
| V, 13 | Escrows, channels, checks, NFT bids and sponsorships against the same limit | the same two; `tecFIREWALL_LIMIT` for one | the same; Valid for that one: it takes the fee |
| U, 15 | Dollars and a token, with and without a limit; assets without a limit refused | the same two | the same |
| X, 9 | Who may change a limit: the owner alone may only tighten it | `tesSUCCESS`, `temBAD_SIGNER` | the same |
| Y, 10 | Malformed limits | `tem…`, one `tecNO_ENTRY` | the same |
| Q1a, Q1 | A limit raised, and at once more than the old one is sent | `tesSUCCESS` twice | Valid, then held |
| Q2a, Q2 | Two payments at once that fit only one at a time | `tesSUCCESS`, `tefFIREWALL_LIMIT` | Valid, then **Valid** with a note |

## Delegates (DG)

| Rows | What | xrpld | Our engine |
|---|---|---|---|
| DG, DP, 16 | An account gives a delegate Payment, and the delegate pays for it, with each kind of key | `tesSUCCESS` | Valid |
| DN, DT, 16 | The same before anything is given; something else than what was given | `terNO_DELEGATE_PERMISSION` | Held, the same code |
| DX, 8 | Another account signs as the delegate | `tefBAD_AUTH` | Invalid, the same code |
| G, S, P, L, 31 | The twelve small permissions: each does what it says, and nothing beside it | `tesSUCCESS`, `terNO_DELEGATE_PERMISSION` | Valid, Held |
| I, 10 | What no delegate may ever do, and what cannot be given | `tem…` | Invalid, the same codes |
| R, 4 | The delegate's regular key, disabled master key and signer list (all eight kinds of key); the account's own key | as for any sender | the same |
| F, Z, 8 | A delegate of an account behind a firewall; a sponsor for a delegate's fee | as the rules say | the same |
| Q1a, Q1 | A permission given, and at once used | `tesSUCCESS` twice | Valid, then held |

After each payment the drill read both accounts: the account paid the amount, the delegate the fee, every time.

## Worth knowing if you use a firewall today

- **A fee cap set too low locks the firewall.** The counterparty's signature costs a second base fee, so a change of the firewall costs
  20 drops here. We set the cap to 15. After that the account could not raise the cap (M4) or delete the firewall (M6), even with
  the counterparty's signature: both were over the cap. XRPLF has already fixed this in a public branch (`xrplf/firewall`, 5 December):
  there the counterparty's signature lifts the cap. AlphaNet does not run that yet.
- **There is a way out until then: let somebody else pay the fee.** The cap counts for whoever pays. With a sponsor for the fee the same change
  went through (M7).
- **A counterparty that shares a key with you is no second person.** When the counterparty's regular key was the account's own key, the account
  signed both sides, and it was applied (M8). The same branch of XRPLF refuses that.
- **A payment channel from before does not get around it.** We had opened one to somebody not agreed to. Behind the firewall the account
  could no longer add money to it or pay from it (H2, H6). We did not test offers or escrows from before.
- **You cannot delete your way out.** An account with a firewall cannot be deleted (Z1).

## What is coming next (FN)

XRPLF has published two more steps, and we ran them before they are on AlphaNet: the fix above, and **a limit for each destination**. With
it, somebody you agreed to is bound by their own limit, and anybody else can get at most what your account's limit has left.

| Rows | What | xrpld | Our engine |
|---|---|---|---|
| CL, CD, 16 | A cap of 15 drops raised, and a firewall deleted, for 1,000 drops: the counterparty signs, with each kind of key | `tesSUCCESS` | Valid |
| CX, 8 | The same, another account signs | `tefBAD_AUTH` | Invalid, the same code |
| DL, DO, 16 | One destination gets 5 XRP an hour: 5, then a drop more | `tesSUCCESS`, `tefFIREWALL_LIMIT` | the same |
| AL, AO, 16 | Anybody else gets what the account's own limit has left: 5, then a drop more | `tesSUCCESS`, `tefFIREWALL_BLOCK` | the same |
| K1 | A spending limit set for more than the cap, the counterparty signs: the cap is not lifted for that | `tefFIREWALL_BLOCK` | the same |
| K2 to K4 | The account's own key, or one of its signers, on the counterparty's side | `temMALFORMED`; another signer: `tesSUCCESS` | the same |
| R, L, Q, 23 | Other assets, escrows and channels, who may change a destination's limit, a change used at once | as the rules say | the same; one held |

The ledger counts the two apart: what went to the limited destination was on its own entry, and not on the account's limit.

Our engine has these rules too, behind a switch that is off: it answers by what AlphaNet runs today until AlphaNet changes.

How the two branches will be put together is XRPLF's to decide. We merged them ourselves for this test.

## What was wrong in our engine

It had none of these rules. It called every payment behind a firewall valid, wherever it went, and with a delegate it said that it could not
decide. We ran the same rows with the engine as it was before: **126 of 285 as expected**,
xrpld the same as before on every row. Of the 156 transactions xrpld refused, the old engine called 152 valid. It refused nothing that
xrpld applied.

Its list of which types a firewall blocks, and which may be delegated, is now checked in our tests against XRPLF's own source, for all 141
transaction types; AlphaNet's server lists the same 141.

This check is the quick one a transaction gets on arrival, in our post-quantum branch. The validator we run on mainnet does not have it.
Mainnet has no firewall. It does have delegates (`PermissionDelegationV1_1` is on there), and our validator applies their rules where it
counts, when it applies a ledger's transactions; its quick check on arrival does not know them yet.

## Where our engine waits or does not know

- **It waits** ("held", naming the reason) when what the rule reads was changed a moment ago, by a transaction no finished ledger holds yet.
  xrpld, which keeps an open ledger, had applied those.
- **It misses** the second of two payments sent at once that together are over a limit (Q2). It reads what the last finished ledger says was
  spent. It says valid, and names the first payment in its note.

## What this does not show

- Passkeys (P-256) are left out. So are SHRINCS's stateful signatures.
- What a firewall does with contracts, vaults and loans, beyond blocking them.
- AlphaNet's own build. Ours is a merge of the same public code.

**Records:** `drill-transactions-2026-12-23-firewall-{fa,fb,dg,fn}.json`, and `…-{fa0,fb0,dg0}.json` with the engine before; driver
[`firewall_drill.py`](firewall_drill.py). No record holds a seed.
