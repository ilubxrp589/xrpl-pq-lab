# The transactions the main network has too, on AlphaNet (2026-12-23)

**Result: XRPLF's code refused 117 of 207 transactions outright. Before this work our engine called 116 of those valid, now none.** For 74
of the 90 that got into a ledger it says the result beforehand, each time rightly; for the other 16 it says that it does not know or keeps
silent.

After [AlphaNet's 49 newest types](alphanet-own-rules-2026-12-23.md) we asked the same of the types everybody knows: payments, offers, checks,
NFTs, tokens, escrows, pools, vaults. Two things came out:

- **Our engine's quick check, the one before a ledger, hardly knew their rules.** It checked signatures, sequence and fee, and called an offer
  of XRP for XRP valid. Applying ledgers does not need such rules, since a transaction that breaks one is never in a ledger.
- **AlphaNet's code adds to 21 of these types** (19 with what is switched on there), and we had missed it. An offer can say "all or none", "post only", or "at least so much at a time". A token
  can carry a schema for its data. A vault can open its doors every so often, take a fee, or be split into parts with different risk. A loan
  can have collateral. A pool can keep its money in a price range or in bins.

It knows both now.

**Setup.** Private networks of three validators each on 127.0.0.1, our own merge of XRPLF's public branches with the amendments AlphaNet had on
when we recorded its list on 16 December, not AlphaNet's build. Throwaway accounts with secp256k1 keys. 48 of the types, 207 transactions, most
of them meant to be refused. Beside each network ran the same one with our engine as it was after the first page. What xrpld would answer was
written before the first run. That run had 187 of 195 rows as expected. It showed two gaps of our engine (a line to oneself; a pool that is not
there, for which it told a wrong result) and mistakes in the driver. We corrected both, added 12 rows for what a ledger refuses because of what is in
it, and ran everything again; the table is that run.

| Net | What | Transactions | Refused by xrpld | …of which our engine called valid before | …and now | Results it says beforehand, all right |
|---|---|---|---|---|---|---|
| KA | Offers, payments, settings, signer lists, checks, lines | 76 | 47 | 46 | 0 | 24 of 29 |
| KB | NFTs, tokens, credentials, identities, prices, domains | 69 | 32 | 32 | 0 | 36 of 37 |
| KC | Escrows, channels, pools, vaults, loan terms | 62 | 38 | 38 | 0 | 14 of 24 |
| | **All** | **207** | **117** | **116** | **0** | **74 of 90** |

## Where the fee is not the usual one (KD)

Added the same evening, on a network of its own: 9 of 9 rows as expected. An escrow on AlphaNet can carry a small program that decides whether it is
released. We made two with a program of 46 bytes each, written as XRPLF's own test writes it: one always answers yes, one always no.

| What | Fee | xrpld | Our engine before | Now |
|---|---|---|---|---|
| An escrow with code, 46 bytes | exact: 330 drops | `tesSUCCESS` | Valid | Valid |
| the same | a drop less | `telINSUF_FEE_P` | Valid | Held |
| finished without fuel | | `tefBYTECODE_NOT_INCLUDED` | Valid | Invalid |
| finished with 1,000 units of fuel, the code says yes | exact: 1,010 drops | `tesSUCCESS` | Valid | Valid |
| finished, the code says no | exact: 1,010 drops | `tecBYTECODE_REJECTED` | Valid | Valid |
| finished | a drop less | `telINSUF_FEE_P` | Valid | Held |
| 100 of a loan's 200 instalments paid at once | exact: 200 drops | `tesSUCCESS` | Valid | Valid |
| the same | a drop less | `telINSUF_FEE_P` | Valid | Held |

## Checked against our own past as well

We ran every transaction of our earlier drills through the new checks: 4,343 of them, of which XRPLF's code had taken 2,973 for a ledger. None of
those may be refused by a first check, and none is. That test caught a mistake before any network saw it: a loan whose borrower signs with a
post-quantum key was refused. (Left out: transactions with confidential amounts, whose rules depend on amendments those runs had on or off.)

## What this does not show

- Results of vaults and loans: our engine does not say them for AlphaNet, whose interest is counted in ways of its own.
- Orders that meet others: it does not read the order book, and says so.
- Anything about the main network or our validator there. This check is only in the engine's AlphaNet build.

## To run it

`known_drill.py --net KA`, `KB`, `KC` or `KD` (add `0` for the engine before). Records with every transaction's bytes:
`drill-transactions-2026-12-23-known-types-{ka,kb,kc,kd}.json`.
