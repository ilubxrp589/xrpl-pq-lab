#!/usr/bin/env python3
"""trade_drill.py: offers and payments through every kind of pool AlphaNet has, thousands of random steps, for an engine to apply again.

    trade_drill.py <xrpld> <folder with keymoves-am.txt> <out.json.gz> [port] [seed] [steps] [kinds of pools, by commas]

One server alone (`lone.py`). Pools of x * y = k, of ranges, of two assets of one worth and of bins, between XRP, dollars and euros, one of each
kind for a pair, and offers beside them. Who trades crosses offers, pays through one book or two, exactly or in part, with a limit or a
least amount; offers are taken whole, by no less than a part, or not at entry. Who lends to a pool comes and goes, takes fees, votes.
What a step asks is random, and so is often refused: the refusal has to be the same too.
"""
import random
import sys

from lone import Account, clock, close, drill, entry, made, rpc, send, wait_until

XRPLD, HERE, OUT = sys.argv[1:4]
PORT = int(sys.argv[4]) if len(sys.argv) > 4 else 29970
SEED = int(sys.argv[5]) if len(sys.argv) > 5 else 1
STEPS = int(sys.argv[6]) if len(sys.argv) > 6 else 60
KINDS = sys.argv[7].split(",") if len(sys.argv) > 7 else ["product", "ranges", "stable", "bins", "all", "books"]
R = random.Random(SEED)
DEAR = 5_000_000
CURVE = {"product": 0, "ranges": 1, "stable": 2, "bins": 3}
SPACING = (1, 10, 60, 200)


def some(top):
    return R.choice((R.random() * top, R.random() * top / 40, float(R.randrange(1, max(2, int(top))))))


def run():
    close()
    M = Account("genesis")
    G, A, B, C, L = (Account(f"{n}{SEED}", k) for n, k in (("tg", "ed25519"), ("ta", "ed25519"), ("tb", "secp256k1"), ("tc", "ed25519"), ("tl", "secp256k1")))
    for x in (G, A, B, C, L):
        send("Payment", M, Destination=x.address, Amount="900000000000")
    close()
    if SEED % 2 == 0:
        send("AccountSet", G, SetFlag=16)
        close()
    send("AccountSet", G, SetFlag=8)
    close()
    if SEED % 3 == 0:
        send("AccountSet", G, TransferRate=R.choice((1_001_000_000, 1_020_000_000)))
    for x in (A, B, C, L):
        for cur in ("USD", "EUR"):
            send("TrustSet", x, LimitAmount={"currency": cur, "issuer": G.address, "value": "1000000000"})
    close()
    for x in (A, B, C, L):
        for cur in ("USD", "EUR"):
            send("Payment", G, Destination=x.address, Amount={"currency": cur, "issuer": G.address, "value": "1000000"})
    close()
    world = World(G, A, B, C, L)
    for kind in KINDS:
        world.open(kind)
        for _ in range(STEPS):
            world.step()
            if R.random() < 0.7:
                close()
        close()
        world.shut()


class World:
    names = ("XRP", "USD", "EUR")
    pairs = (("USD", "EUR"), ("XRP", "USD"), ("XRP", "EUR"))

    def __init__(self, G, *people):
        self.G, self.people = G, people
        self.pools, self.positions, self.offers = {}, [], []

    def what(self, n):
        return {"currency": "XRP"} if n == "XRP" else {"currency": n, "issuer": self.G.address}

    def sum(self, n, v):
        if n == "XRP":
            return str(max(1, int(v * 1_000_000)))
        return {"currency": n, "issuer": self.G.address, "value": f"{max(v, 1e-9):.{R.choice((2, 6, 9)) if v > 1 else 9}f}"}

    def opener(self):
        return self.people[-1]

    def open(self, kind):
        """Pools of this kind for each pair, each at a price near one."""
        L = self.opener()
        for a, b in self.pairs:
            for k in CURVE if kind == "all" else [] if kind == "books" else [kind]:
                price = R.uniform(0.8, 1.25) if k != "stable" else R.uniform(0.98, 1.02)
                terms = {"product": {}, "ranges": {"FeeTier": R.randrange(0, 4)}, "stable": {"Amplification": R.choice((1, 10, 100, 2000))},
                         "bins": {"BinStep": R.choice((1, 5, 10, 25, 100))}}[k]
                size = R.choice((500, 20_000))
                t = send("AMMCreate", L, None, Amount=self.sum(a, size), Amount2=self.sum(b, size * price), TradingFee=R.choice((0, 30, 300, 1000)), Fee=DEAR,
                         **({"CurveType": CURVE[k]} if k != "product" else {}), **terms)
                close()
                try:
                    pool = made(t["hash"], "AMM")["LedgerIndex"]
                except (KeyError, StopIteration):
                    print("no pool:", k, a, b, t.get("hash"))
                    continue
                self.pools[k, a, b] = pool
                if k == "bins":
                    now = (entry(pool) or {}).get("ActiveBinID", 0)
                    for n in range(-3, 4):
                        send("AMMBinCreate", L, None, BinID=now + n, Fee=DEAR, **self.pair(a, b))
                    close()
                for _ in range({"ranges": 8, "bins": 8}.get(k, 1)):
                    self.lend((k, a, b), R.choice(self.people), size / 4)
                    close()

    def pair(self, a, b, k="product"):
        return dict({"Asset": self.what(a), "Asset2": self.what(b)}, **({"CurveType": CURVE[k]} if k != "product" else {}))

    def lend(self, pool, who, top):
        """Something into a pool."""
        k, a, b = pool
        now = entry(self.pools[pool]) or {}
        f = self.pair(a, b, k)
        if k == "ranges":
            step, tick = now.get("TickSpacing", 1), now.get("CurrentTick", 0)
            low = (tick + R.randrange(-30, 8) * step * R.choice((1, 1, 20))) // step * step
            f.update(TickLower=low, TickUpper=low + R.randrange(1, 40) * step * R.choice((1, 20)))
        if k == "bins":
            f["BinID"] = now.get("ActiveBinID", 0) + R.choice((0, 0, 0, 1, -1, 2, -2, 3, -3, 4))
        v = some(top)
        x = R.random()
        if k in ("ranges", "bins") or x < 0.4:
            f.update(Flags=0x100000, Amount=self.sum(a, v), Amount2=self.sum(b, v * R.uniform(0.7, 1.4)))
        elif x < 0.8:
            f.update(Flags=0x80000, Amount=self.sum(*R.choice(((a, v), (b, v)))))
        else:
            balance = now.get("LPTokenBalance", {})
            f.update(Flags=0x10000, LPTokenOut=dict(balance, value=f"{float(balance.get('value', 1)) * R.random() / 20:.8g}"))
        t = send("AMMDeposit", who, None, **f)
        if k == "ranges":
            close()
            try:
                self.positions.append((who, pool, made(t["hash"], "AMMPosition")["LedgerIndex"]))
            except (KeyError, StopIteration):
                pass

    def leave(self, pool, who, part=False):
        """Something, or all, out of a pool."""
        k, a, b = pool
        now = entry(self.pools[pool]) or {}
        f = self.pair(a, b, k)
        if k == "ranges":
            mine = [p for p in self.positions if p[1] == pool]
            if not mine:
                return
            who, _, at = R.choice(mine)
            f.update(Flags=0x20000, PositionID=at)
        elif k == "bins":
            f["BinID"] = now.get("ActiveBinID", 0) + R.choice((0, 0, 1, -1, 2, -2, 3, -3))
            if part or R.random() < 0.6:
                f["Shares"] = str(R.randrange(1, 10 ** R.randrange(2, 12)))
            else:
                f["Flags"] = 0x20000
        elif part or R.random() < 0.7:
            f.update(Flags=0x80000, Amount=self.sum(*R.choice(((a, some(100)), (b, some(100))))))
        else:
            f["Flags"] = 0x20000
        send("AMMWithdraw", who, None, **f)

    def trade(self, who):
        """An offer, near the price or far, plain or with conditions."""
        a, b = R.sample(self.names, 2)
        v = some(R.choice((50, 3000)))
        price = R.choice((R.uniform(0.7, 1.4), R.uniform(0.97, 1.03), R.uniform(0.2, 3)))
        f = {"TakerPays": self.sum(a, v), "TakerGets": self.sum(b, v * price)}
        x = R.random()
        flags = 0
        if x < 0.15:
            flags = 0x20000    # what is there now, or nothing
        elif x < 0.25:
            flags = 0x40000    # all of it now, or nothing
        elif x < 0.32:
            flags = 0x10000    # not from who asks the same
        elif x < 0.40:
            flags = 0x200000    # only whole
        elif x < 0.48:
            flags = 0x400000    # only into the book
        elif x < 0.60:
            f["MinQuantity"] = self.sum(a, v * R.uniform(0.01, 0.9))
        if R.random() < 0.2:
            flags |= 0x80000    # sells all it gives
        t = send("OfferCreate", who, None, Flags=flags, **f)
        self.offers.append((who, t.get("Sequence")))

    def pay(self, who):
        """From one currency into another, by the book between them or by two."""
        a, b = R.sample(self.names, 2)
        left = [x for x in self.names if x not in (a, b)]
        third = left[0] if len(left) == 1 else R.choice(left)
        v = some(R.choice((50, 5000)))
        to = R.choice(self.people)
        f = {"Destination": to.address, "Amount": self.sum(b, v), "SendMax": self.sum(a, v * R.uniform(0.9, 2)), "Flags": 0}
        hop = self.what(third)
        paths = R.choice(([], [[hop]], [[hop]]))
        if a != "XRP" or paths or b != "XRP":
            if paths:
                f["Paths"] = paths
            if R.random() < 0.15 and paths:
                f["Flags"] |= 0x10000    # by the paths only
        if R.random() < 0.6:
            f["Flags"] |= 0x20000    # as much as goes
            if R.random() < 0.4:
                f["DeliverMin"] = self.sum(b, v * R.uniform(0.05, 0.9))
        if R.random() < 0.25:
            f["Flags"] |= 0x40000    # at this quality or better
        send("Payment", who, None, **f)

    def claw(self, pool, who):
        """The issuer takes back what somebody has in a pool."""
        kind, a, b = pool
        f = self.pair(a, b, kind)
        if R.random() < 0.5 and a != "XRP":
            f["Asset"], f["Asset2"] = f["Asset2"], f["Asset"]
        if f["Asset"] == {"currency": "XRP"}:
            f["Asset"], f["Asset2"] = f["Asset2"], f["Asset"]
        if R.random() < 0.6:
            f["Amount"] = dict(self.sum("USD", some(2000)), currency=f["Asset"]["currency"])
        if "issuer" in f["Asset2"] and R.random() < 0.4:
            f["Flags"] = 1
        send("AMMClawback", self.G, None, Holder=who.address, **f)

    def step(self):
        who = R.choice(self.people)
        pools = list(self.pools)
        k = R.random()
        if k < 0.38 or not pools and k < 0.45:
            self.trade(who)
        elif k < 0.76 or not pools:
            self.pay(who)
        elif k < 0.80 and self.offers:
            who, n = R.choice(self.offers[-20:])
            send("OfferCancel", who, None, OfferSequence=n or 1)
        elif k < 0.88:
            self.lend(R.choice(pools), who, 1000)
        elif k < 0.93:
            self.leave(R.choice(pools), who)
        elif k < 0.95:
            kind, a, b = pool = R.choice(pools)
            f = self.pair(a, b, kind)
            if kind == "ranges":
                mine = [p for p in self.positions if p[1] == pool]
                if mine:
                    who, _, f["PositionID"] = R.choice(mine)
            if kind == "bins":
                f["BinID"] = (entry(self.pools[pool]) or {}).get("ActiveBinID", 0) + R.choice((0, 0, 1, -1))
            send("AMMCollectFees", who, None, **f)
        elif k < 0.97:
            kind, a, b = R.choice(pools)
            f = self.pair(a, b, kind)
            if kind == "stable" and R.random() < 0.7:
                f["Amplification"] = R.choice((1, 9, 11, 95, 105, 1900, 2100))
            send("AMMVote", who, None, TradingFee=R.randrange(0, 1001), **f)
        elif k < 0.985:
            self.claw(R.choice(pools), who)
        elif k < 0.988:
            send("AMMDelete", who, None, **self.pair(*(lambda p: (p[1], p[2], p[0]))(R.choice(pools))))
        elif k < 0.993:
            kind, a, b = R.choice(pools)
            send("AMMBid", who, None, **self.pair(a, b, kind))
        else:
            wait_until(clock() + R.choice((60, 5000, 90_000)))

    def shut(self):
        """Everybody leaves, so that the next world has the pairs to itself."""
        for who, n in self.offers[-60:]:
            if n:
                send("OfferCancel", who, None, OfferSequence=n)
        close()
        for who, (k, a, b), at in self.positions:
            send("AMMWithdraw", who, None, Flags=0x20000, PositionID=at, **self.pair(a, b, k))
        close()
        for (k, a, b), pool in self.pools.items():
            for n in range(-6, 7) if k == "bins" else [None] if k != "ranges" else []:
                bin_ = {} if n is None else {"BinID": (entry(pool) or {}).get("ActiveBinID", 0) + n}
                for who in self.people:
                    send("AMMWithdraw", who, None, Flags=0x20000, **bin_, **self.pair(a, b, k))
                close()
                if bin_:
                    send("AMMBinDestroy", self.people[-1], None, **bin_, **self.pair(a, b))
            close()
            if entry(pool):
                send("AMMDelete", self.people[0], None, **self.pair(a, b, k))
                close()
        self.pools, self.positions, self.offers = {}, [], []


if __name__ == "__main__":
    drill(XRPLD, HERE, OUT, PORT, run)
