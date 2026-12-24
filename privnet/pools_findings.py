#!/usr/bin/env python3
"""pools_findings.py: three things XRPLF's pools of AlphaNet do that look like mistakes, each made to happen on purpose.

    pools_findings.py <xrpld> <folder with keymoves-am.txt> <out.json.gz> [port]

One server alone (`lone.py`). Each time xrpld's own check after the transaction refuses the result, so nothing goes wrong with the money;
what is refused should have worked.
1. A pool of ranges whose price goes down through the end of a range: the end is counted twice.
2. A pool of bins with one side used up: who lent to the other side cannot take it out.
3. A pool of ranges that everybody has left: it cannot be deleted.
"""
import random
import sys

from lone import Account, close, drill, entry, made, result, rpc, send

XRPLD, HERE, OUT = sys.argv[1:4]
PORT = int(sys.argv[4]) if len(sys.argv) > 4 else 29970
DEAR = 5_000_000


def code(t):
    close()
    return result(t["hash"])["TransactionResult"]


def run():
    close()
    M = Account("genesis")
    G, L, K, T = (Account(n) for n in ("fg", "fl", "fk", "ft"))
    for x in (G, L, K, T):
        send("Payment", M, Destination=x.address, Amount="90000000000")
    close()
    send("AccountSet", G, SetFlag=8)
    close()
    usd, eur = ((lambda v, c=c: {"currency": c, "issuer": G.address, "value": str(v)}) for c in ("USD", "EUR"))
    for x in (L, K, T):
        for a in (usd, eur):
            send("TrustSet", x, LimitAmount=a(10**9))
    close()
    for x in (L, K, T):
        for a in (usd, eur):
            send("Payment", G, Destination=x.address, Amount=a(10**6))
    close()
    pair = lambda k: {"Asset": {"currency": "USD", "issuer": G.address}, "Asset2": {"currency": "EUR", "issuer": G.address}, "CurveType": k}  # noqa: E731
    swap = lambda give, take, v: code(send("Payment", T, None, Destination=T.address, Amount=take(100_000), SendMax=give(v), Flags=0x20000))  # noqa: E731

    print("\n1. A price that goes through the end of a range")
    t = send("AMMCreate", L, Amount=usd(100), Amount2=eur(100), TradingFee=0, CurveType=1, FeeTier=0, Fee=DEAR)
    close()
    pool = made(t["hash"], "AMM")["LedgerIndex"]
    places = [made(send_and_close(L, usd, eur, pair, low, high, v), "AMMPosition")["LedgerIndex"] for low, high, v in ((-2000, 2000, 20_000), (-15, 15, 50))]
    first = entry(pool)
    a0 = first["Asset"]["currency"]    # the pool's first asset: when it goes in, the price goes down
    down, up = (usd, eur) if a0 == "USD" else (eur, usd)
    count, stuck = {}, 0
    for n in range(40):
        for way, give, take in (("down", down, up), ("up", up, down)):
            was = entry(pool)
            r = swap(give, take, 400 + n)
            count[way, r] = count.get((way, r), 0) + 1
            if r != "tecINVARIANT_FAILED":
                continue
            # Refused. Which amounts are, from this state, and which are not?
            stuck += 1
            all_ = {v: swap(give, take, v) for v in (50, 100, 150, 200, 250, 300, 400, 500, 750, 1000, 1500, 2000)}
            good = next((v for v, x in all_.items() if x == "tesSUCCESS"), None)
            if stuck <= 3:
                print(f"   {way}, refused at tick {was['CurrentTick']}, liquidity {int(was['ActiveLiquidity'], 16)}; from there one after the other:",
                      ", ".join(f"{v}: {x[3:]}" for v, x in all_.items()))
            if good is None:
                swap(take, give, 5 + n)    # the other way a little, to get out of it
    for k, v in sorted(count.items()):
        print(f"   {k[0]:<6}{k[1]:<24}{v}")

    held = lambda: [(x["balance"], x["currency"]) for x in rpc("account_lines", account=entry(pool)["Account"], ledger_index="validated")["lines"]]  # noqa: E731
    print("   its lender leaves:")
    for at in places:
        print("   the pool has", held(), "| out:", code(send("AMMWithdraw", L, None, PositionID=at, Flags=0x20000, **pair(1))))

    print("\n3. A pool that somebody makes, lends to, and leaves, with no trade between")
    gbp = lambda v: {"currency": "GBP", "issuer": G.address, "value": str(v)}  # noqa: E731
    send("TrustSet", L, LimitAmount=gbp(10**9))
    close()
    send("Payment", G, Destination=L.address, Amount=gbp(10**6))
    close()
    other = {"Asset": {"currency": "USD", "issuer": G.address}, "Asset2": {"currency": "GBP", "issuer": G.address}, "CurveType": 1}
    t = send("AMMCreate", L, Amount=usd(100), Amount2=gbp(100), TradingFee=0, CurveType=1, FeeTier=0, Fee=DEAR)
    close()
    pool = made(t["hash"], "AMM")["LedgerIndex"]
    t = send("AMMDeposit", L, TickLower=-600, TickUpper=600, Amount=usd(1000), Amount2=gbp(1000), Flags=0x100000, **other)
    close()
    at = made(t["hash"], "AMMPosition")["LedgerIndex"]
    print("   after lending 1,000 and 1,000 the pool has", held())
    print("   all out:", code(send("AMMWithdraw", L, None, PositionID=at, Flags=0x20000, **other)), "| the pool has", held(), "| positions:", entry(pool).get("PositionCount", 0))
    print("   deleted:", code(send("AMMDelete", L, None, **other)))

    print("\n2. A pool of bins with one side used up")
    R = random.Random(1)
    names = ["USD", "EUR", "GBP", "JPY", "CHF"]
    for x in (L, K, T):
        for c in names[2:]:
            send("TrustSet", x, LimitAmount={"currency": c, "issuer": G.address, "value": "1000000000"})
    close()
    for x in (L, K, T):
        for c in names[2:]:
            send("Payment", G, Destination=x.address, Amount={"currency": c, "issuer": G.address, "value": "1000000"})
    close()
    tries = refused = 0
    for a in names:
        for b in names[names.index(a) + 1:]:
            of = lambda c: lambda v: {"currency": c, "issuer": G.address, "value": f"{v:.9f}"}  # noqa: E731
            both = {"Asset": {"currency": a, "issuer": G.address}, "Asset2": {"currency": b, "issuer": G.address}}
            t = send("AMMCreate", L, Amount=of(a)(1000), Amount2=of(b)(1000), TradingFee=R.choice((0, 30, 300)), CurveType=3, BinStep=10, Fee=DEAR)
            close()
            pool = made(t["hash"], "AMM")["LedgerIndex"]
            node = entry(pool)
            at, first, second = node.get("ActiveBinID", 0), node["Asset"]["currency"], node["Asset2"]["currency"]
            for n in (0, 1, -1):
                send("AMMBinCreate", L, BinID=at + n, Fee=DEAR, **both)
            close()
            for who, n in ((L, 0), (K, 0), (L, 1), (K, -1), (K, 1)):
                send("AMMDeposit", who, None, BinID=at + n, Amount=of(a)(R.uniform(1, 900)), Amount2=of(b)(R.uniform(1, 900)), Flags=0x100000, CurveType=3, **both)
                close()
            for _ in range(10):
                give, take = R.choice(((a, b), (b, a)))
                swap(of(give), of(take), R.uniform(1, 700))
            swap(of(first), of(second), 90_000)    # all of the second asset, up to the last bin
            look = lambda: [(x["balance"], x["currency"]) for x in rpc("account_lines", account=entry(pool)["Account"], ledger_index="validated")["lines"]]  # noqa: E731
            for who, n in ((L, 0), (K, 0), (L, 1), (K, 1), (K, -1)):
                had = look()
                r = code(send("AMMWithdraw", who, None, BinID=at + n, Flags=0x20000, CurveType=3, **both))
                tries += r in ("tesSUCCESS", "tecINVARIANT_FAILED")
                if r == "tecINVARIANT_FAILED":
                    refused += 1
                    if refused <= 4:
                        print(f"   {a}/{b}: the pool has {had}; {'L' if who is L else 'K'} wants all out of bin {n:+d}: {r}")
    print(f"   {refused} of {tries} such withdrawals refused")


def send_and_close(who, usd, eur, pair, low, high, v):
    t = send("AMMDeposit", who, TickLower=low, TickUpper=high, Amount=usd(v), Amount2=eur(v), Flags=0x100000, **pair(1))
    close()
    return t["hash"]


if __name__ == "__main__":
    drill(XRPLD, HERE, OUT, PORT, run)
