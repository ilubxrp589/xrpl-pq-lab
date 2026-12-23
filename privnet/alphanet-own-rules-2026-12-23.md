# The own rules of AlphaNet's 49 newest transaction types (2026-12-23)

**Result: of 512 transactions, xrpld refused 84 outright. This morning our engine called 79 of those valid; now one.** Of the
others it says beforehand what the result will be for 355, and was right each time. It also refused 7 good ones this morning, and none now.

AlphaNet, XRPLF's test network, runs 141 types of transaction; a main network server of today (3.5.0) lists 86. Forty-nine of AlphaNet's are things
the ledger could not do before: options, repos, perpetual futures, smart contracts, subscriptions, bonds with coupons, managed funds.
Our engine knew them only by what every transaction shares: who signed it, in what order, for what fee. Whether an option's quantity is a
multiple of 100, or a repo is due before its offer ends, it could not say, and called such a transaction valid.

Since today it has the rules of all 49, as XRPLF's published code has them.

**Setup.** Private networks of three validators each on 127.0.0.1, our own merge of XRPLF's public branches with the amendments AlphaNet had on
when we recorded its list on 16 December, not AlphaNet's build. Throwaway accounts. Beside each network ran the same one with our engine as it
was that morning. All 49 types are in it. Twenty of them were signed with eight kinds of key: secp256k1, Ed25519, ML-DSA-44, ML-DSA-65,
Falcon-512, SLH-DSA-SHA2-128s, SHRINCS (stateless), and UOV by reference to a published key; the others with one. The signatures are our SDK's,
except on contracts with parameters, which the server signed.

The expected results were written before the runs, and first runs corrected them. Networks were started again after a mistake in the driver
(a deposit that did not exist yet, prices too old for an order, a vault not quite emptied), and twice after one in our engine (below).
The table and the records are the last run of each.

| Net | What | Transactions | Refused by xrpld | …of which our engine called valid this morning | …and now | Results it says beforehand, all right |
|---|---|---|---|---|---|---|
| OP | Options | 79 | 17 | 16 | 1 (D7) | 25 |
| AC | Beneficiary, channel clawback, subscriptions | 112 | 16 | 16 | 0 | 96 |
| TR | Currencies' own entries, repos | 112 | 13 | 13 | 0 | 99 |
| PV | Pools, coupons, a loan sold, fund managers | 104 | 13 | 12 | 0 | 84 |
| FC | Futures, contracts | 105 | 25 | 22 | 0 | 51 |
| | **All** | **512** | **84** | **79** | **1** | **355** |

"Refused" is what never enters a ledger. A transaction that is taken for its fee and does nothing (a `tec` code) is not refused, and our
engine calls it valid too; it says the code beforehand where it can. Where the answer turns on an order book, on what a contract does, or
on interest and prices we do not work out, it says that it does not know.

The one it still calls valid is D7: an order refused because of what waits in the order book, where our engine does not look.

## What each family is, and what was tried

- **Options (OP).** A right to buy or sell later at a price agreed now. Eight kinds of key sell, buy, exercise and expire one.
  Four things in this code looked like bugs to us, and did what we feared: [a page of its own](../findings/2026-12-23-options-settling.md).
- **Who inherits, clawed-back channels, subscriptions (AC).** An account names who gets it after years of silence; an issuer takes back tokens
  locked in a payment channel; a payment every hour that the payee collects.
- **A currency's own entry, and repos (TR).** An issuer gives its currency a maximum, or locks it, or binds it to a token so that one can be
  turned into the other. A repo: XRP or dollars given as security for cash, bought back later with interest.
- **Pools, coupons, loans, fund managers (PV).** Pools whose money sits in price ranges or bins; a coupon paid on each unit of a bond, and
  claimed; a loan sold by one lender to another; a vault whose owner names who trades with it, who says what it is worth, and who may stop it.
- **Perpetual futures and smart contracts (FC).** An exchange, its markets, margin accounts and orders; a contract made, called, paid and
  handed to a new owner.

## Three mistakes of ours that this found

1. **Contracts with parameters were refused.** AlphaNet's code takes them; our engine could not read two kinds of field they use, and neither could
   our SDK. Both can now.
2. **A change to a contract was asked for too high a fee.** An owner reserve more than AlphaNet asks.
3. **A coupon that nobody has paid into yet was not read.** The ledger leaves out a sum that is zero; we took it for a damaged entry. Only
   the live run showed it: our own tests had written the zeros.

## What this does not show

- That five of the types work: `PerpLiquidate`, `PerpExchangeDelete` and `ContractDelete` were only tried where they are refused or do
  nothing, and AlphaNet's code has `ContractClawback` and `ContractUserDelete` switched off.
- Whether new contract code is code the server can run: our engine does not look, so it may call a contract valid that AlphaNet refuses.
- Anything on the main network. None of these types is there, and our validator does not run this.
- That AlphaNet's build has the same code as our merge in every line. We compare the two when its version changes.

## To run it

`options_drill.py`, `accounts_drill.py`, `tokens_drill.py`, `vaults_drill.py`, `futures_drill.py`, each with `--net` and the two letters above
(add `0` for the engine before). The records, with every transaction's bytes: `drill-transactions-2026-12-23-own-rules-{op,ac,tr,pv,fc}.json`.
