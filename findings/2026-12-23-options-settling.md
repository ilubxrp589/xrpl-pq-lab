# Potential bugs in `xrplf/options`: what a seller can take back, and which strike a buyer pays

**Summary.** While porting the checks of XRPLF's options (amendment `Options`, on AlphaNet, on no other network) we read four things that
looked different from what we expected, and three smaller ones. We wrote down what the code would do, then sent the transactions on a
private network. All of them did it. We may be misreading what is meant; if so, we would be glad to be told.

| | |
|---|---|
| Branch | XRPLF/rippled `xrplf/options` @`fc049e5721`, its head on 23 December 2026 |
| Seen on | a private network of three validators on one machine, 127.0.0.1 only, our own merge of XRPLF's public branches with AlphaNet's amendments. Not AlphaNet itself, where we sent nothing |
| Files | `OptionSettle.cpp`, `OptionCreate.cpp`, `OptionHelpers.cpp`: the same at that head as in what we ran |
| Transactions | rows D1 to D9 of [`../privnet/drill-transactions-2026-12-23-own-rules-op.json`](../privnet/drill-transactions-2026-12-23-own-rules-op.json), with their bytes; the driver is [`../privnet/options_drill.py`](../privnet/options_drill.py) |

An option here is an offer in a book. A seller locks the asset (a call) or the strike's worth (a put) with the pair's own account; a
buyer who meets the offer pays the premium at once, and may exercise until the expiration.

## The four

**1. A seller can take everything back right after selling (D3).** `OptionSettle` with `tfExpire` expires an offer whether or not its
time has come, and asks only that the sender owns it. A seller sold a call on 100 GME, was paid the 50 dollar premium, and expired its
own offer in the next ledger: the 100 GME came back, the premium stayed. The buyer's option had lost its counterparty: exercising it
answered `tesSUCCESS` and delivered nothing (D3c).

**2. A buyer can exercise at another option's strike (D4).** `OptionSettle` takes the strike from the option that `OptionID` names, and
the counterparties from the offer that `OptionOfferID` names, and does not ask whether the two belong together. A buyer of a call at 40
dollars named the series at 1 dollar on the same asset, and received its 100 GME for 100 dollars, not 4,000.

**3. A sell offer nobody took, closed, leaves what it locked behind (D1, D2).** `tfClose` on an offer without a counterparty only deletes
the offer. The seller's 100 GME stayed with the pair's account, and we found no transaction that gives them back. Where the locked asset
is XRP, the ledger's own invariant notices and the transaction ends in `tecINVARIANT_FAILED`. (`tfExpire` does return them.)

**4. An order can be matched with the other kind of option (D5).** When a call is ordered, the matching skips nothing for being a put
(`if (isPut && !offerPut) continue;` only looks one way). A buyer of a call at 45 dollars was matched with the seller of a put at 45, and
paid the premium.

## Three smaller ones

- **The premium's issuer is not compared (D6).** A seller who asked half a dollar of one issuer was matched with an offer in another issuer's
  dollars, and paid in those, on a trust line made for it.
- **An offer whose premium is in another currency stops those who meet it (D7).** Comparing the two throws, and the transaction of whoever
  walks that book with a limit is refused with `tefEXCEPTION`.
- **An expiration that is past, and a quantity of 0, are accepted (D8, D9).** `OptionSettle` with an `OptionOfferID` that names, say, an
  account ends in `tefEXCEPTION` (row S7).

## What might help

Only a thought, from people who have not written this code: let `tfExpire` ask for the expiration when the offer has counterparties; compare
the option's asset, strike and expiration with the offer's; return the collateral on every way out of a sell offer; and compare the kind of
option, and the premium's whole asset, when matching.

## What this does not show

Anything about a network where options have value: there is none. AlphaNet is a test network, and the branch is work in progress.
