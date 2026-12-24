#!/usr/bin/env python3
"""poor_drill.py: makers who hold hardly more XRP than they must, whose trust lines end while a payment goes through their offers.

    poor_drill.py <xrpld> <folder with keymoves-am.txt> <out.json.gz> [port] [seed] [rounds]

One server alone (`lone.py`). A line that a payment empties is deleted, and its owner must hold less XRP from then on; but for the rest of
that payment the owner's count stays what it was (`PaymentSandbox::adjustOwnerCountHook`), so their offers of XRP do not grow.
Set WITHOUT to leave amendments out: the rule is older than all of them.
"""
import random
import sys

from lone import Account, close, drill, rpc, send

XRPLD, HERE, OUT = sys.argv[1:4]
PORT = int(sys.argv[4]) if len(sys.argv) > 4 else 31000
SEED = int(sys.argv[5]) if len(sys.argv) > 5 else 1
ROUNDS = int(sys.argv[6]) if len(sys.argv) > 6 else 60
R = random.Random(SEED)


def run():
    close()
    M = Account("genesis")
    info = rpc("server_state")["state"]["validated_ledger"]
    base, step = int(info["reserve_base"]), int(info["reserve_inc"])
    G, T, *makers = (Account(f"{n} of {SEED}") for n in ("issuer", "taker", "maker 1", "maker 2", "maker 3"))
    usd = lambda n, v: {"currency": n, "issuer": G.address, "value": f"{v:.6g}"}  # noqa: E731
    for x in (G, T):
        send("Payment", M, Destination=x.address, Amount="900000000000")
    close()
    send("AccountSet", G, SetFlag=8)
    for x in makers:
        send("Payment", M, Destination=x.address, Amount=str(base + 12 * step))
    close()
    for n in ("USD", "EUR"):
        send("TrustSet", T, LimitAmount=usd(n, 10**9))
    close()
    for n in ("USD", "EUR"):
        send("Payment", G, Destination=T.address, Amount=usd(n, 10**7))
    close()
    rich = Account(f"rich maker of {SEED}")
    send("Payment", M, Destination=rich.address, Amount="900000000000")
    close()
    for n in ("USD", "EUR"):
        send("TrustSet", rich, LimitAmount=usd(n, 10**9))
        close()
        send("Payment", G, Destination=rich.address, Amount=usd(n, 10**7))
    close()

    def aimed(x):
        """The last of x's dollars go on one path, and x's XRP is asked for on another, in one payment (or one offer)."""
        for o in rpc("account_offers", account=x.address)["offers"]:
            send("OfferCancel", x, None, OfferSequence=o["seq"])
        send("TrustSet", x, None, LimitAmount=usd("USD", 1000), Flags=0x20000)
        send("TrustSet", x, None, LimitAmount=usd("EUR", 1000), Flags=0x20000)
        close()
        have = {k["currency"]: float(k["balance"]) for k in rpc("account_lines", account=x.address)["lines"]}
        v = R.choice((1, 2, 5.5))
        if have.get("USD", 0) > 0:
            send("Payment", x, None, Destination=G.address, Amount=usd("USD", have["USD"]), Flags=0x20000)
            close()
        send("Payment", G, None, Destination=x.address, Amount=usd("USD", v))
        close()
        send("TrustSet", x, None, LimitAmount=usd("USD", 0), Flags=0x20000)
        send("OfferCreate", x, None, TakerPays=usd("EUR", v * R.choice((0.9, 0.98, 1.05))), TakerGets=usd("USD", v), Flags=0x10000)
        send("OfferCreate", x, None, TakerPays=usd("EUR", 30), TakerGets="30000000", Flags=0x10000)
        send("OfferCreate", rich, None, TakerPays=usd("USD", 40), TakerGets=str(int(40_000_000 * R.uniform(0.95, 1.05))), Flags=0x10000)
        close()
        r = rpc("account_info", account=x.address)["account_data"]
        want = base + step * r["OwnerCount"] + R.choice((-step, 0, 10, 100_000, step // 2, 3 * step))
        now = int(r["Balance"])
        send("Payment", T, None, Destination=x.address, Amount=str(want - now)) if now < want else send("Payment", x, None, Destination=T.address, Amount=str(max(1, now - want - 5000)))
        close()
        hop = {"currency": "USD", "issuer": G.address}
        if R.random() < 0.8:
            send("Payment", T, None, Destination=T.address, Amount="60000000", SendMax=usd("EUR", R.choice((v * 1.5, 12, 50))), Paths=[[hop]], Flags=0x20000)
        else:
            send("OfferCreate", T, None, TakerPays="60000000", TakerGets=usd("EUR", R.choice((12, 60))), Flags=0x20000)
        close()

    for _ in range(ROUNDS):
        if R.random() < 0.7:
            aimed(R.choice(makers))
            continue
        for x in makers:
            lines = {k["currency"]: k for k in rpc("account_lines", account=x.address)["lines"]}
            for n in ("USD", "EUR"):    # some of it, on a line with no limit left: empty, it goes
                if R.random() < 0.85 and float(lines.get(n, {"balance": 0})["balance"]) < 40:
                    send("TrustSet", x, None, LimitAmount=usd(n, 1000), Flags=0x20000)
                    close()
                    send("Payment", G, None, Destination=x.address, Amount=usd(n, R.choice((1, 2, 5, 9.5))))
                    close()
                    send("TrustSet", x, None, LimitAmount=usd(n, 0), Flags=0x20000)
            for _ in range(R.randrange(1, 4)):
                a, b = R.sample(("XRP", "USD", "EUR"), 2)
                v = R.choice((1, 3, 10, 30))
                sum_ = lambda n, v: str(int(v * 1_000_000)) if n == "XRP" else usd(n, v)  # noqa: E731
                send("OfferCreate", x, None, TakerPays=sum_(a, v * R.uniform(0.8, 1.2)), TakerGets=sum_(b, v), Flags=0x10000)
            close()
            r = rpc("account_info", account=x.address)["account_data"]    # a little more than they must hold, for some entries fewer or more
            want = base + step * (r["OwnerCount"] + R.choice((-2, -1, 0, 0, 1))) + R.choice((0, 10, 5000, 100_000, 700_000, 3_000_000))
            now = int(r["Balance"])
            if now < want:
                send("Payment", T, None, Destination=x.address, Amount=str(want - now))
            elif now - want > 10_000:
                send("Payment", x, None, Destination=T.address, Amount=str(now - want - 5000))
        close()
        for _ in range(R.randrange(1, 5)):
            a, b = R.sample(("XRP", "USD", "EUR"), 2)
            c = ({"XRP", "USD", "EUR"} - {a, b}).pop()
            hop = {"currency": "XRP"} if c == "XRP" else {"currency": c, "issuer": G.address}
            v = R.choice((2, 8, 25, 100))
            sum_ = lambda n, v: str(int(v * 1_000_000)) if n == "XRP" else usd(n, v)  # noqa: E731
            if R.random() < 0.8:
                f = {"Paths": [[hop]]} if R.random() < 0.8 else {}
                send("Payment", T, None, Destination=R.choice([T, *makers]).address, Amount=sum_(b, v), SendMax=sum_(a, v * R.choice((0.5, 1.5, 3))), Flags=R.choice((0x20000, 0x20000, 0x30000 if f else 0x20000)), **f)
            else:
                send("OfferCreate", T, None, TakerPays=sum_(b, v), TakerGets=sum_(a, v * 1.5), Flags=0x20000)
            if R.random() < 0.6:
                close()
        close()


if __name__ == "__main__":
    drill(XRPLD, HERE, OUT, PORT, run)
