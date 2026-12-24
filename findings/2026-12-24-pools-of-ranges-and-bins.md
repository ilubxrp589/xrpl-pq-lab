# Potential bugs in `xrplf/amm-curves`: a swap that goes down through a range counts it twice, and two ways money stays in a pool

**Summary.** We let our own engine apply what XRPLF's code does with the new pools (amendment `AMMCurves`, on AlphaNet, on no other network), with
random trades, and compared every ledger entry. It agrees with XRPLF's code in all of them, and three things XRPLF's code does looked wrong to
us. In the first, a pool ends up owing a lender money it no longer has. We may be misreading what is meant; if so, we would be glad to be told.

| | |
|---|---|
| Branch | XRPLF/rippled `xrplf/amm-curves` @`635112ce83`, its head on 24 December 2026; the same three files are in `alphanet` @`a867de5e66` |
| Seen on | one server alone (`--standalone`), 127.0.0.1 only, our own merge of XRPLF's public branches with AlphaNet's amendments. Not AlphaNet itself, where we sent nothing |
| Files | `AMMCurve.cpp`, `AMMInvariant.cpp`, `AMMHelpers.cpp`: the same at those heads as in what we ran |
| To run it | [`../privnet/ranges_books.py`](../privnet/ranges_books.py) and [`../privnet/pools_findings.py`](../privnet/pools_findings.py), a few seconds each; what they said: [`ranges-books-2026-12-24.txt`](../privnet/ranges-books-2026-12-24.txt), [`pools-findings-2026-12-24.txt`](../privnet/pools-findings-2026-12-24.txt) |
| The ledgers | [`../privnet/ranges-books-2026-12-24.json.gz`](../privnet/ranges-books-2026-12-24.json.gz): the 120 swaps and what is before them (the second of the three runs), with every transaction's bytes, metadata and changed entries |

## 1. A swap down through the end of a range counts that end twice

A pool of ranges (concentrated liquidity) has a price, a tick, and the liquidity of the ranges the price is in. When a swap passes the end of a range,
that range's liquidity is added or taken off.

A payment fills one range at a time, and what goes in to reach the end is rounded up, so after the crossing a tiny rest is often left. The rest is
too little to move the price, or moves it back by a rounding, and the tick is then worked out from the price again (`applySwap`,
`AMMCurve.cpp:808`):

```cpp
currentTick = sqrtPriceToTick(sqrtP);
if (!zeroForOne && currentTick >= next.index)
    currentTick = next.index - 1;
```

Going up, the tick is held under the next end. Going down nothing holds it: a price exactly on the end gives the end's own tick, one above
where the swap already was. The liquidity is that of below, the tick that of above, and the next fill crosses the same end again.

**What it does.** With two ranges in a pool of dollars and euros, one of 20,000 of each around the other of 50 of each:

- *A swap that ends inside the range* ends with its liquidity added twice (343,566 where 276,871 is right: 210,176 + 2 × 66,695). xrpld's own check
  (`finalizeClActiveLiquidity`) notices, and the payment is refused, `tecINVARIANT_FAILED`. From some prices every amount we tried in that
  direction was refused until it was large enough to pass the whole range.
- *A swap that goes through the whole range* adds it twice at one end and takes it off twice at the other. The liquidity is right again, and the check
  passes. But in between the pool gave and took as if the range were there twice. Our pool gave 100 dollars it owed to a lender, for 100
  euros it did not need: exactly what the range is worth.
- *The lender then cannot leave.* `AMMWithdraw` would pay 16,296 dollars where the pool has 16,198, and is refused with
  `tecINVARIANT_FAILED`.

After each swap the first driver compares what the pool holds with what its ranges are worth at the pool's price. In each of three runs of 120
random swaps the books broke by about 100 within the first dozen swaps; 7, 2 and 2 swaps were refused. The larger the narrow range is, the more
money of the other lenders would go with it, at a price that is no longer the pool's.

**With one line more** in our copy of the arithmetic (going down, the tick is held at the one the swap was at) and the same swaps, none is refused,
and at the end of each run the books are right: the pool has about 5 of each more than it owes, its fees.

## 2. The last of one side of a pool of bins cannot be taken out

After each change xrpld compares what a pool of bins says its bins hold with what its account holds, side by side, and lets them differ by a
millionth of the larger one (`finalizeBinnedConsistency`, `AMMInvariant.cpp:835`). The two always differ by the last digits. When the last of one
side goes out, the bins say 0 and the account has, for example, 0.000000000002: that is all of the larger one, not a millionth of it.

So a lender who takes out the last of one side is refused, `tecINVARIANT_FAILED`, while there is something in the pool on the other. In the example
the lender asked for the last 706.95 of one currency. In the drill's 50 withdrawals from ten small pools two were refused; in our random trades, where
one side of a pool is used up more often, 134 withdrawals, 21 payments and 11 offers were, in about 42,500 transactions.

## 3. A pool of ranges that everybody has left cannot be deleted

A range's liquidity is a whole number, so what is lent is rounded, and the rest stays with the pool. We made a pool, lent it 1,000 dollars and
1,000 pounds, and took everything out, with no trade between: 0.0148 of each stayed. `AMMDelete` deletes trust lines only when they are
empty, and answers `tecINTERNAL`. The pool, its account and its reserve stay, and as far as we can see nothing can take the rest out.

## What might help

Only a thought, from people who have not written this code:

1. Going down, never let the tick rise above the one the swap was at: `if (zeroForOne && currentTick > tickBefore) currentTick = tickBefore;`.
2. Compare the two sums with a floor, for example a millionth of what the side was before the transaction.
3. Pay the last one out what the pool holds, as `AMMWithdraw` already does for bins.

## What this does not show

Anything about money: these pools exist on a test network only, and the branch is work in progress. We did not look for a way to profit from
the first one, and have not tried it on AlphaNet.

## Is this expected?

If any of these is meant to be so, or already known, please tell us, and we will say so here.
