#!/usr/bin/env python3
"""token_drill.py: tokens (MPT) in order books, payment paths, pools and checks (`MPTokensV2`), thousands of random steps, for an engine to apply again.

    token_drill.py <xrpld> <folder with keymoves-am.txt> <out.json.gz> [port] [seed] [steps] [kinds of pools, by commas]

One server alone (`lone.py`). `trade_drill.py`'s world with tokens beside XRP and dollars: of coarse, fine and huge units, of two issuers,
with a fee, with a limit, one of which there is almost as much as there may be, one for which a holder needs permission, one that may
not be traded, one that may not be passed on, and the shares of a vault. Some offers are near the largest number there is. Tokens
are locked and let go, permissions given and taken, checks written and cashed; the issuers trade too, and who buys a token they never
had gets a place for it. What a step asks is random, and so is often refused: the refusal has to be the same too.
"""
from lone import close, drill, entry, made, send
from trade_drill import HERE, KINDS, OUT, PORT, R, SEED, STEPS, XRPLD, World, some
from lone import Account

TRADE, TRANSFER, CLAWBACK, LOCK, AUTH = 0x10, 0x20, 0x40, 0x02, 0x04
# name: units for one dollar's worth, flags, fee in thousandths of a percent, the most there may be (in dollars' worth), issuer
TOKENS = {
    "ONE": (1, TRADE | TRANSFER | LOCK | CLAWBACK, 0, None, 0),
    "MIL": (1000, TRADE | TRANSFER | LOCK, R.choice((0, 500, 10_000)), 6_000_000, 1),
    "BIG": (10**12, TRADE | TRANSFER | CLAWBACK, R.choice((0, 0, 100)), None, 1),
    "ASK": (100, TRADE | TRANSFER | AUTH | LOCK, 0, None, 0),
    "NOT": (100, TRANSFER, 0, None, 0),
    "OWN": (100, TRADE, 0, None, 1),
    "CAP": (10, TRADE | TRANSFER | LOCK, R.choice((0, 0, 3000)), 4_000_000 + R.choice((0, 50, 900)), 1),
}
SHARE = 1_000_000    # a vault's shares for one dollar


class Tokens(World):
    names = ("XRP", "USD", "ONE", "MIL", "BIG", "ONE", "MIL", "BIG", "XRP", "USD", "CAP", "CAP", "SHR", "SHR", "ASK", "NOT", "OWN")
    pairs = (("USD", "ONE"), ("XRP", "MIL"), ("BIG", "MIL"), ("XRP", "ONE"), ("BIG", "USD"), ("ASK", "XRP"), ("CAP", "USD"), ("SHR", "USD"))

    def __init__(self, G, H, *people):
        super().__init__(G, *people)
        self.issuers, self.ids, self.checks = (G, H), {}, []

    def issue(self):
        for n, (unit, flags, fee, most, by) in TOKENS.items():
            t = send("MPTokenIssuanceCreate", self.issuers[by], Flags=flags, AssetScale=R.randrange(0, 5), **({"TransferFee": fee} if fee and flags & TRANSFER else {}),
                     **({"MaximumAmount": str(most * unit)} if most else {}))
            close()
            made(t["hash"], "MPTokenIssuance")
            self.ids[n] = f"{t['Sequence']:08X}{self.issuers[by].id.hex().upper()}"
            for x in self.people[:-1] if n in ("ONE", "MIL") else self.people:    # the last one has no place for these two yet
                send("MPTokenAuthorize", x, MPTokenIssuanceID=self.ids[n])
            close()
            if flags & AUTH:
                for x in self.people[:-1]:
                    send("MPTokenAuthorize", self.issuers[by], MPTokenIssuanceID=self.ids[n], Holder=x.address)
                close()
            for x in self.people[:-1]:
                send("Payment", self.issuers[by], Destination=x.address, Amount={"mpt_issuance_id": self.ids[n], "value": str(unit * 1_000_000)})
            close()

        t = send("VaultCreate", self.people[1], Asset=super().what("USD"), WithdrawalPolicy=1, Fee=5_000_000)
        close()
        vault = made(t["hash"], "Vault")
        self.ids["SHR"] = vault["NewFields"]["ShareMPTID"]
        for x in self.people[:-1]:
            send("VaultDeposit", x, VaultID=vault["LedgerIndex"], Amount=super().sum("USD", 100_000))
            close()

    def what(self, n):
        return {"mpt_issuance_id": self.ids[n]} if n in self.ids else super().what(n)

    def sum(self, n, v):
        if n in self.ids:
            if R.random() < 0.01:
                return {"mpt_issuance_id": self.ids[n], "value": str(R.choice((2**63 - 1, 2**62, 9 * 10**18, 1)))}
            unit = SHARE if n == "SHR" else TOKENS[n][0]
            return {"mpt_issuance_id": self.ids[n], "value": str(min(2**63 - 1, max(1, int(v * unit))))}
        return super().sum(n, v)

    def opener(self):
        return self.people[0]

    def someone(self):
        return R.choice(self.people + self.people + self.issuers)

    def step(self):
        x = R.random()
        if x < 0.70:
            return super().step()
        if x < 0.76:
            return self.trade(R.choice(self.issuers))
        if x < 0.80:
            return self.pay(R.choice(self.issuers))
        if x < 0.84:    # to an issuer, or of one asset from one to another
            n = R.choice(self.names)
            v = some(500)
            who, to = self.someone(), self.someone()
            f = {"Flags": R.choice((0, 0x20000))}
            if R.random() < 0.5 and n != "XRP":
                f["SendMax"] = self.sum(n, v * R.choice((1, 1.01, 1.2)))
            return send("Payment", who, None, Destination=to.address, Amount=self.sum(n, v), **f)
        n = R.choice(list(TOKENS))
        by = self.issuers[TOKENS[n][4]]
        if x < 0.88:    # locked for one, or for all, or let go
            one = {"Holder": R.choice(self.people).address} if R.random() < 0.7 else {}
            return send("MPTokenIssuanceSet", by, None, MPTokenIssuanceID=self.ids[n], Flags=R.choice((1, 2, 2)), **one)
        if x < 0.90:
            return send("MPTokenAuthorize", self.issuers[0], None, MPTokenIssuanceID=self.ids["ASK"], Holder=R.choice(self.people).address, Flags=R.choice((0, 0, 1)))
        if x < 0.91:
            return send("MPTokenAuthorize", R.choice(self.people), None, MPTokenIssuanceID=self.ids[n], Flags=R.choice((0, 0, 1)))
        if x < 0.92:
            return send("Clawback", by, None, Amount=self.sum(n, some(1000)), Holder=R.choice(self.people).address)
        if x < 0.96 or not self.checks:
            who, to, n = self.someone(), self.someone(), R.choice(self.names)
            v = some(500)
            t = send("CheckCreate", who, None, Destination=to.address, SendMax=self.sum(n, v))
            close()
            try:
                self.checks.append((made(t["hash"], "Check")["LedgerIndex"], who, to, n, v))
            except (KeyError, StopIteration):
                pass
            return None
        at, who, to, n, v = R.choice(self.checks[-12:])
        if R.random() < 0.15:
            return send("CheckCancel", R.choice((who, to)), None, CheckID=at)
        return send("CheckCash", to, None, CheckID=at, **{R.choice(("Amount", "DeliverMin")): self.sum(n, v * R.choice((1, 1, 0.98, 0.5, 0.01, 1.1)))})

    def claw(self, pool, who):
        kind, a, b = pool
        if a == "XRP" or b != "XRP" and R.random() < 0.5:
            a, b = b, a
        f = self.pair(a, b, kind)
        if R.random() < 0.6:
            f["Amount"] = self.sum(a, some(2000))
        if R.random() < 0.3:
            f["Flags"] = 1
        send("AMMClawback", self.issuers[TOKENS[a][4]] if a in TOKENS else self.G, None, Holder=who.address, **f)

    def shut(self):
        for n in TOKENS:
            by = self.issuers[TOKENS[n][4]]
            send("MPTokenIssuanceSet", by, None, MPTokenIssuanceID=self.ids[n], Flags=2)
            for x in self.people:
                send("MPTokenIssuanceSet", by, None, MPTokenIssuanceID=self.ids[n], Flags=2, Holder=x.address)
        close()
        super().shut()


def run():
    close()
    M = Account("genesis")
    G, H, A, B, C, L = (Account(f"{n}{SEED}", k) for n, k in (("tg", "ed25519"), ("th", "secp256k1"), ("ta", "ed25519"), ("tb", "secp256k1"), ("tc", "ed25519"), ("tl", "secp256k1")))
    for x in (G, H, A, B, C, L):
        send("Payment", M, Destination=x.address, Amount="900000000000")
    close()
    if SEED % 2 == 0:
        send("AccountSet", G, SetFlag=16)
        close()
    send("AccountSet", G, SetFlag=8)
    close()
    if SEED % 3 == 0:
        send("AccountSet", G, TransferRate=R.choice((1_001_000_000, 1_020_000_000)))
    for x in (H, A, B, C, L):
        send("TrustSet", x, LimitAmount={"currency": "USD", "issuer": G.address, "value": "1000000000"})
    close()
    for x in (H, A, B, C, L):
        send("Payment", G, Destination=x.address, Amount={"currency": "USD", "issuer": G.address, "value": "1000000"})
    close()
    world = Tokens(G, H, A, B, C, L)
    world.issue()
    for kind in KINDS:
        world.open(kind)
        for _ in range(STEPS):
            world.step()
            if R.random() < 0.7:
                close()
        close()
        world.shut()


if __name__ == "__main__":
    drill(XRPLD, HERE, OUT, PORT, run)
