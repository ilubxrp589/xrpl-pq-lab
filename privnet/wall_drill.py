#!/usr/bin/env python3
"""wall_drill.py: accounts behind a firewall (`Firewall`, `FirewallLimits`), thousands of random steps, for an engine to apply again.

    wall_drill.py <xrpld> <folder with keymoves-am.txt> <out.json.gz> [port] [seed] [steps]

One server alone (`lone.py`). Three accounts set firewalls, with a counterparty who signs what lets more out, limits on XRP, dollars and a
token for periods of a minute to an hour, and destinations they may pay by themselves. What they send, promise by a check, lock in an
escrow or a channel, or put into a batch is counted, and refused above a limit; the clock goes on over the ends of periods.
"""
import random
import sys

from lone import SHA, Account, account_id, clock, close, drill, made, rpc, send, vl, wait_until

XRPLD, HERE, OUT = sys.argv[1:4]
PORT = int(sys.argv[4]) if len(sys.argv) > 4 else 31000
SEED = int(sys.argv[5]) if len(sys.argv) > 5 else 1
STEPS = int(sys.argv[6]) if len(sys.argv) > 6 else 600
R = random.Random(SEED)
WHO, TAGS = {}, (0, 0, 7)
FIREWALL_ID, SECOND = (5, 252), (14, 37)    # the codes of FirewallID and CounterpartySignature
MORE = ("FirewallLimits",)


def by_hand(kind, who, other, **f):
    """The two types that do not exist without the second signature, which the server's `sign` does not make in one go: Ed25519 only."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    if who.kind != "ed25519" or other.kind != "ed25519":
        return {}
    def key(x):
        return Ed25519PrivateKey.from_private_bytes(SHA(bytes.fromhex(rpc("wallet_propose", seed=x.seed, key_type="ed25519")["master_seed_hex"])))
    n = lambda t, f, b: (bytes([t << 4 | f]) if t < 16 and f < 16 else bytes([t << 4, f]) if t < 16 else bytes([f, t]) if f < 16 else bytes([0, t, f])) + b  # noqa: E731
    seq = rpc("account_info", account=who.address, ledger_index="current").get("account_data", {}).get("Sequence", 0)
    ids = {"Authorize": 5, "Unauthorize": 6}
    head = n(1, 2, {"FirewallDelete": 212, "WithdrawPreauth": 213}[kind].to_bytes(2, "big")) + n(2, 1, (24199).to_bytes(4, "big")) + n(2, 4, seq.to_bytes(4, "big"))
    head += n(2, 14, f["DestinationTag"].to_bytes(4, "big")) if "DestinationTag" in f else b""
    head += n(*FIREWALL_ID, bytes.fromhex(f["FirewallID"])) + n(6, 8, (1 << 62 | 5000).to_bytes(8, "big")) + n(7, 3, vl(who.key))
    tail = n(8, 1, vl(who.id)) + b"".join(n(8, c, vl(account_id(f[a]))) for a, c in ids.items() if a in f)
    second = n(*SECOND, n(7, 3, vl(other.key)) + n(7, 4, vl(key(other).sign(b"CPT\0" + head + tail))) + b"\xe1")
    return rpc("submit", tx_blob=(head + n(7, 4, vl(key(who).sign(b"STX\0" + head + tail))) + tail + second).hex().upper()).get("tx_json", {})


def cosigned(kind, who, other, target="CounterpartySignature", **f):
    tx = dict({"TransactionType": kind, "Account": who.address, "Fee": str(f.pop("Fee", 5000)), "Flags": 0}, **f)
    if kind in ("WithdrawPreauth", "FirewallDelete"):
        return by_hand(kind, who, other, **f)
    first = rpc("sign", tx_json=tx, seed=who.seed, key_type=who.kind)
    if "tx_json" not in first:
        return {}
    both = rpc("sign", tx_json=first["tx_json"], seed=other.seed, key_type=other.kind, signature_target=target)
    return rpc("submit", tx_blob=both["tx_blob"]).get("tx_json", {}) if "tx_blob" in both else {}


def some(top):
    return R.choice((R.randrange(1, top + 1), R.randrange(1, max(2, top // 20 + 1)), top))


class World:
    def __init__(self, G, guarded, others):
        self.G, self.guarded, self.others = G, guarded, others
        self.people = guarded + others
        WHO.update({x.address: x for x in [G, *self.people]})
        self.token, self.checks, self.escrows, self.channels = None, [], [], []

    def sum(self, n, v):
        if n == "XRP":
            return str(int(v * 1000))
        if n == "USD":
            return {"currency": "USD", "issuer": self.G.address, "value": f"{v / R.choice((1, 1, 3)):.7g}"}
        return {"mpt_issuance_id": self.token, "value": str(int(v))}

    def asset(self, n):
        return {"XRP": {"currency": "XRP"}, "USD": {"currency": "USD", "issuer": self.G.address}}.get(n) or {"mpt_issuance_id": self.token}

    def wall(self, who):
        from hashlib import sha512
        k = sha512(b"\0U" + who.id).digest()[:32].hex().upper()
        return k, rpc("ledger_entry", index=k, ledger_index="current").get("node")

    def by_two(self, kind, who, **f):
        """With the counterparty's signature, or now and then somebody else's, or none."""
        _, w = self.wall(who)
        other = WHO[w["Counterparty"]] if w and R.random() < 0.93 else R.choice(self.people)
        return cosigned(kind, who, other, **f) if R.random() < 0.95 else send(kind, who, None, **f)

    def make(self, who):
        k, w = self.wall(who)
        a, b = R.sample([x for x in self.people if x is not who], 2)
        f = {}
        if R.random() < 0.3:
            f["MaxFee"] = str(R.choice((0, 5000, 20_000)))
        if R.random() < 0.4:
            f["UnlistedAssets"] = R.choice((0, 1))
        if not w:
            return send("FirewallSet", who, None, Counterparty=a.address, Backup=b.address, **f, **({"DestinationTag": 7} if R.random() < 0.2 else {}))
        if R.random() < (0.6 if "LimitCount" not in w else 0.1):
            return self.by_two("FirewallDelete", who, FirewallID=k)
        if R.random() < 0.4:
            f["Counterparty"] = a.address
        return self.by_two("FirewallSet", who, FirewallID=k, **f)

    def limit(self, who):
        f = {"Asset": self.asset(R.choice(("XRP", "USD", "MPT")))}
        n = "XRP" if f["Asset"].get("currency") == "XRP" else "USD" if "currency" in f["Asset"] else "MPT"
        if R.random() < 0.4:
            f["Flags"] = 1
        else:
            f.update(LimitAmount=self.sum(n, R.choice((0, 50, 1000, 5000))), Period=R.choice((60, 60, 600, 3600)))
        return self.by_two("FirewallLimitSet", who, **f) if R.random() < 0.7 else send("FirewallLimitSet", who, None, **f)

    def let(self, who):
        k, _ = self.wall(who)
        return self.by_two("WithdrawPreauth", who, FirewallID=k, **{R.choice(("Authorize", "Authorize", "Unauthorize")): R.choice([x for x in self.people + [self.G] if x is not who]).address},
                           **({"DestinationTag": 7} if R.random() < 0.3 else {}))

    def out(self, who):
        """Something that lets value out, or promises to."""
        n = R.choice(("XRP", "USD", "MPT"))
        to = R.choice([x for x in self.people + [self.G] if x is not who])
        t = {"DestinationTag": 7} if R.choice(TAGS) else {}
        v, x = some(1500), R.random()
        if x < 0.5:
            f = {"SendMax": self.sum(n, v * 1.2)} if n != "XRP" and R.random() < 0.3 else {}
            return send("Payment", who, None, Destination=to.address, Amount=self.sum(n, v), Fee=R.choice((12, 5000)), **f, **t)
        if x < 0.62:
            r = send("CheckCreate", who, None, Destination=to.address, SendMax=self.sum(n, v), **t)
            return self.keep(r, "Check", self.checks, to)
        if x < 0.74:
            now = clock()
            r = send("EscrowCreate", who, None, Destination=to.address, Amount=self.sum(n if n != "MPT" else "XRP", v), FinishAfter=now + R.choice((2, 60)), CancelAfter=now + R.choice((70, 300)), **t)
            return self.escrows.append((who, r["Sequence"], to)) if r.get("Sequence") else None
        if x < 0.84:
            r = send("PaymentChannelCreate", who, None, Destination=to.address, Amount=self.sum("XRP", v), SettleDelay=1, PublicKey=who.key.hex().upper(), **t)
            return self.keep(r, "PayChannel", self.channels, who)
        if x < 0.92 and self.channels:
            at, a = R.choice(self.channels[-8:])
            return send("PaymentChannelFund", a, None, Channel=at, Amount=self.sum("XRP", some(500))) if R.random() < 0.5 else send("PaymentChannelClaim", a, None, Channel=at, Balance=self.sum("XRP", some(900)), Amount=self.sum("XRP", 1500))
        return send("NFTokenCreateOffer", who, None, NFTokenID="00" * 32, Owner=to.address, Amount=self.sum("XRP", v), Destination=to.address)

    def keep(self, r, kind, where, who):
        if r.get("hash"):
            close()
            try:
                where.append((made(r["hash"], kind)["LedgerIndex"], who))
            except (KeyError, StopIteration):
                pass

    def batch(self, who):
        r = rpc("account_info", account=who.address, ledger_index="current").get("account_data", {})
        n, raw = r.get("Sequence", 0) + 1, []
        for _ in range(R.choice((2, 3, 4))):
            to = R.choice([x for x in self.people if x is not who])
            a = R.choice(("XRP", "USD", "MPT"))
            kind, f = R.choice((("Payment", {"Destination": to.address, "Amount": self.sum(a, some(1200))}), ("Payment", {"Destination": to.address, "Amount": self.sum(a, some(1200))}),
                                ("CheckCreate", {"Destination": to.address, "SendMax": self.sum(a, some(900))}), ("TicketCreate", {"TicketCount": 1}), ("DIDSet", {"URI": "AB"}),
                                ("AccountSet", {"SetFlag": R.choice((8, 4, 5))}), ("OfferCreate", {"TakerPays": "100", "TakerGets": self.sum("USD", 1)}),
                                ("TrustSet", {"LimitAmount": {"currency": "EUR", "issuer": self.G.address, "value": "7"}, "Flags": R.choice((0x40000000, 0x40020000))}),
                                ("DelegateSet", {"Authorize": to.address, "Permissions": [{"Permission": {"PermissionValue": "Payment"}}]}), ("SignerListSet", {"SignerQuorum": 0})))
            raw.append({"RawTransaction": dict({"TransactionType": kind, "Account": who.address, "Sequence": n, "Fee": "0", "SigningPubKey": "", "Flags": 0x40000000, "NetworkID": 24199}, **f)})
            n += 1
        return send("Batch", who, None, RawTransactions=raw, Flags=R.choice((0x10000, 0x20000, 0x40000, 0x80000, 0x80000)))

    def back(self, who):
        """What comes in, or ends: a check cashed, an escrow finished or cancelled, money from others and from the issuer."""
        x = R.random()
        if x < 0.2 and self.checks:
            at, to = R.choice(self.checks[-8:])
            e = rpc("ledger_entry", index=at, ledger_index="current").get("node")
            return send("CheckCash", to, None, CheckID=at, **{R.choice(("Amount", "DeliverMin")): e["SendMax"]}) if e and to is not self.G else None
        if x < 0.4 and self.escrows:
            a, n, b = R.choice(self.escrows[-8:])
            return send(R.choice(("EscrowFinish", "EscrowFinish", "EscrowCancel")), R.choice((a, b)), None, Owner=a.address, OfferSequence=n)
        n = R.choice(("USD", "MPT", "XRP"))
        frm = R.choice(self.others + [self.G])
        if x < 0.75:
            return send("Payment", frm, None, Destination=who.address, Amount=self.sum(n, some(2000)))
        if x < 0.8:
            a = self.sum(R.choice(("USD", "MPT")), some(300))
            return send("Clawback", self.G, None, Amount=dict(a, issuer=who.address)) if "issuer" in a else send("Clawback", self.G, None, Amount=a, Holder=who.address)
        if x < 0.9:
            line = {"currency": "USD", "issuer": self.G.address, "value": R.choice(("0", "0", "1000000"))}
            return send("TrustSet", who, None, LimitAmount=line, Flags=R.choice((0, 0x20000, 0x20000, 0x40000)))
        if x < 0.95:
            return send("MPTokenAuthorize", who, None, MPTokenIssuanceID=self.token, Flags=R.choice((0, 1)))
        return send(R.choice(("AccountSet", "TicketCreate", "OfferCreate", "SetRegularKey")), who, None, **R.choice(({}, {"TicketCount": 1}, {"SetFlag": 8})))

    def key(self, who):
        """Who may sign: only with the counterparty."""
        kind, f = R.choice((("SetRegularKey", {"RegularKey": R.choice(self.others).address}), ("SetRegularKey", {}), ("SignerListSet", {"SignerQuorum": 0}),
                            ("SignerListSet", {"SignerQuorum": 1, "SignerEntries": [{"SignerEntry": {"Account": R.choice(self.others).address, "SignerWeight": 1}}]}),
                            ("DelegateSet", {"Authorize": R.choice(self.others).address, "Permissions": [{"Permission": {"PermissionValue": p}} for p in R.sample(("Payment", "TrustSet"), R.choice((0, 1, 2)))]})))
        return self.by_two(kind, who, **f)

    def step(self):
        who = R.choice(self.guarded)
        R.choices((self.make, self.limit, self.let, self.out, self.batch, self.back, self.key), (4, 9, 7, 34, 10, 22, 4))[0](who)


def run():
    close()
    M = Account("genesis")
    G = Account(f"issuer of {SEED}")
    people = [Account(f"{n} of {SEED}", R.choice(("ed25519", "ed25519", "ed25519", "secp256k1"))) for n in ("a", "b", "c", "d", "e", "f")]
    for x in [G, *people]:
        send("Payment", M, Destination=x.address, Amount="900000000")
    close()
    if SEED % 2 == 0:
        send("AccountSet", G, SetFlag=16)
        close()
    send("AccountSet", G, SetFlag=8)
    if SEED % 3 == 0:
        send("AccountSet", G, TransferRate=1_010_000_000)
    close()
    w = World(G, people[:3], people[3:])
    t = send("MPTokenIssuanceCreate", G, Flags=0x62, **({"TransferFee": 1000} if SEED % 3 == 1 else {}))
    close()
    w.token = f"{t['Sequence']:08X}{G.id.hex().upper()}"
    for i, x in enumerate(people):
        send("TrustSet", x, LimitAmount={"currency": "USD", "issuer": G.address, "value": "1000000"}, Flags=0x20000)
        send("MPTokenAuthorize", x, MPTokenIssuanceID=w.token)
        close()
        for n in ("USD", "MPT"):
            send("Payment", G, None, Destination=x.address, Amount=w.sum(n, 30_000))
        close()
    for x in w.guarded:
        w.make(x)
        close()
        for _ in range(4):
            w.let(x)
        w.limit(x)
        close()
    for n in range(STEPS):
        w.step()
        if R.random() < 0.6:
            close()
        if n % 15 == 14:
            wait_until(clock() + R.choice((5, 30, 61, 61, 700, 4000)))
    close(2)


if __name__ == "__main__":
    drill(XRPLD, HERE, OUT, PORT, run, MORE)
