#!/usr/bin/env python3
"""ranges_books.py: does a pool of ranges have what it owes its lenders, after every swap?

    ranges_books.py <xrpld> <folder with keymoves-am.txt> <out.json.gz> [port] [swaps] [seed]

One server alone (`lone.py`), a pool of dollars and euros with two ranges, one inside the other. After each swap: what the ranges are worth at
the pool's own price and tick (Uniswap's formulas, with 50 digits), against what the pool holds.
"""
import random
import sys
from decimal import Decimal as D
from decimal import getcontext

from lone import Account, close, drill, entry, made, result, rpc, send

getcontext().prec = 50
XRPLD, HERE, OUT = sys.argv[1:4]
PORT = int(sys.argv[4]) if len(sys.argv) > 4 else 29970
SWAPS = int(sys.argv[5]) if len(sys.argv) > 5 else 40
R = random.Random(int(sys.argv[6]) if len(sys.argv) > 6 else 1)
DEAR = 5_000_000
root = lambda tick: (D("1.0001") ** tick).sqrt()  # noqa: E731


def run():
    close()
    M = Account("genesis")
    G, L, T = (Account(n) for n in ("rg", "rl", "rt"))
    for x in (G, L, T):
        send("Payment", M, Destination=x.address, Amount="90000000000")
    close()
    send("AccountSet", G, SetFlag=8)
    close()
    of = lambda c: lambda v: {"currency": c, "issuer": G.address, "value": str(v)}  # noqa: E731
    for c in ("USD", "EUR"):
        for x in (L, T):
            send("TrustSet", x, LimitAmount=of(c)(10**9))
    close()
    for c in ("USD", "EUR"):
        for x in (L, T):
            send("Payment", G, Destination=x.address, Amount=of(c)(10**6))
    close()
    pair = {"Asset": {"currency": "USD", "issuer": G.address}, "Asset2": {"currency": "EUR", "issuer": G.address}, "CurveType": 1}
    t = send("AMMCreate", L, Amount=of("USD")(100), Amount2=of("EUR")(100), TradingFee=0, CurveType=1, FeeTier=0, Fee=DEAR)
    close()
    pool = made(t["hash"], "AMM")["LedgerIndex"]
    places = []
    for low, high, v in ((-2000, 2000, 20_000), (-15, 15, 50)):
        t = send("AMMDeposit", L, TickLower=low, TickUpper=high, Amount=of("USD")(v), Amount2=of("EUR")(v), Flags=0x100000, **pair)
        close()
        places.append(made(t["hash"], "AMMPosition")["LedgerIndex"])
    first, second = (entry(pool)[f]["currency"] for f in ("Asset", "Asset2"))

    def books():
        p = entry(pool)
        price, owes = D(p["SqrtPrice"]), [D(0), D(0)]
        for at in places:
            e = entry(at)
            low, high, units = root(e["TickLower"]), root(e["TickUpper"]), D(int(e["PositionLiquidity"], 16))
            x = min(max(price, low), high)
            owes[0] += units * (1 / x - 1 / high)
            owes[1] += units * (x - low)
        lines = {x["currency"]: D(x["balance"]) for x in rpc("account_lines", account=p["Account"], ledger_index="validated")["lines"]}
        inside = sum(int(entry(a)["PositionLiquidity"], 16) for a in places if entry(a)["TickLower"] <= p["CurrentTick"] < entry(a)["TickUpper"])
        return p, [lines[first] - owes[0], lines[second] - owes[1]], inside

    p, spare, inside = books()
    print(f"\npool of {first} and {second}; what it has over what it owes: {spare[0]:.6f} {first}, {spare[1]:.6f} {second}")
    for n in range(SWAPS):
        give, take = R.choice(((first, second), (second, first)))
        much = R.choice((R.randrange(20, 400), R.randrange(100, 3000)))
        was, had = p, spare
        t = send("Payment", T, None, Destination=T.address, Amount=of(take)(10**5), SendMax=of(give)(much), Flags=0x20000)
        close()
        r = result(t["hash"])["TransactionResult"]
        p, spare, inside = books()
        odd = abs(spare[0] - had[0]) > 1 or abs(spare[1] - had[1]) > 1
        mark = "   <-- the books break here" if odd else ""
        if odd or r != "tesSUCCESS" or n < 2:
            print(f"swap {n}: {much} {give} in: {r}; tick {was['CurrentTick']} to {p['CurrentTick']}, price root {D(was['SqrtPrice']):.9f} to {D(p['SqrtPrice']):.9f}, "
                  f"liquidity {int(was['ActiveLiquidity'], 16)} to {int(p['ActiveLiquidity'], 16)} (ranges there: {inside}); spare {spare[0]:.6f} {first}, {spare[1]:.6f} {second}{mark}")
    print(f"at the end: spare {spare[0]:.6f} {first}, {spare[1]:.6f} {second}")


if __name__ == "__main__":
    drill(XRPLD, HERE, OUT, PORT, run)
