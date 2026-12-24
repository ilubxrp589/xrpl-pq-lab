#!/usr/bin/env python3
"""sponsor_drill.py: who pays a reserve and a fee (`Sponsor`), thousands of random steps, for an engine to apply again.

    sponsor_drill.py <xrpld> <folder with keymoves-am.txt> <out.json.gz> [port] [seed] [steps]

One server alone (`lone.py`). Eight accounts, kept close to the least they must hold, make and end everything a sponsor may pay the
reserve for: checks, escrows, channels, trust lines, tokens and places for them, credentials, permissions, signer lists. The sponsor
signs too, or has set XRP and a number of entries aside (`SponsorshipSet`), or neither, which has to be refused. Sponsorships of
entries and of whole accounts begin, move and end (`SponsorshipTransfer`); accounts are made with a sponsor, and deleted.
"""
import random
import sys

from lone import Account, clock, close, drill, made, rpc, send, wait_until
from wasm_asm import Module

XRPLD, HERE, OUT = sys.argv[1:4]
PORT = int(sys.argv[4]) if len(sys.argv) > 4 else 31000
SEED = int(sys.argv[5]) if len(sys.argv) > 5 else 1
STEPS = int(sys.argv[6]) if len(sys.argv) > 6 else 600
R = random.Random(SEED)
FEE, RESERVE = 1, 2                                    # SponsorFlags
END, CREATE, REASSIGN = 0x10000, 0x20000, 0x40000      # SponsorshipTransfer
NEW_SPONSORED = 0x80000                                # Payment
# the types whose reserve a sponsor may pay
MAY = {"DelegateSet", "DepositPreauth", "Payment", "SignerListSet", "CheckCancel", "CheckCash", "CheckCreate", "EscrowCancel", "EscrowCreate", "EscrowFinish",
       "PaymentChannelClaim", "PaymentChannelCreate", "PaymentChannelFund", "Clawback", "MPTokenAuthorize", "MPTokenIssuanceCreate", "MPTokenIssuanceDestroy",
       "MPTokenIssuanceSet", "TrustSet", "CredentialAccept", "CredentialCreate", "CredentialDelete", "AccountSet", "SetRegularKey", "SponsorshipTransfer"}


def cosigned(kind, who, sponsor, **f):
    tx = dict({"TransactionType": kind, "Account": who.address, "Fee": str(f.pop("Fee", 5000)), "Flags": 0, "Sponsor": sponsor.address}, **f)
    by = WHO.get(f.get("Delegate"), who)
    first = rpc("sign", tx_json=tx, seed=by.seed, key_type=by.kind)
    if "tx_json" not in first:
        return {}
    both = rpc("sign", tx_json=first["tx_json"], seed=sponsor.seed, key_type=sponsor.kind, signature_target="SponsorSignature")
    return rpc("submit", tx_blob=both["tx_blob"]).get("tx_json", {}) if "tx_blob" in both else {}


WHO = {}


def signed(kind, who, **f):
    """As `send`, but by the delegate's key when there is one."""
    if "Delegate" not in f:
        return send(kind, who, None, **f)
    by = WHO[f["Delegate"]]
    return rpc("submit", tx_json=dict({"TransactionType": kind, "Account": who.address, "Fee": str(f.pop("Fee", 5000))}, **f), seed=by.seed, key_type=by.kind).get("tx_json", {})


def code():
    """An escrow's code that says yes or no, and data to make it as long as wanted: 500 bytes begun count for one entry."""
    m = Module([])
    m.data += bytes(R.choice((10, 350, 900, 1700)))
    m.program("escrow_finish", [], lambda m, n: b"\x41" + R.choice((b"\1", b"\1", b"\0")))
    return m.build().hex().upper()


def some(top):
    return R.choice((R.randrange(1, top + 1), R.randrange(1, max(2, top // 50 + 1)), top))


class World:
    def __init__(self, G, people, base, step):
        self.G, self.people, self.base, self.step_ = G, people, base, step
        self.names = WHO
        WHO.update({x.address: x for x in [G, *people]})
        self.delegates, self.coded = {}, set()
        self.checks, self.escrows, self.channels, self.ids, self.new, self.born = [], [], [], [], [], {}

    def all(self):
        return self.people + self.new

    def usd(self, v):
        return {"currency": "USD", "issuer": self.G.address, "value": str(v)}

    def root(self, who):
        return rpc("account_info", account=who.address, ledger_index="current").get("account_data")

    def need(self, r, more=0):
        """What the account behind this root must hold."""
        n = r.get("OwnerCount", 0) - r.get("SponsoredOwnerCount", 0) + r.get("SponsoringOwnerCount", 0) + more
        return self.base * ((0 if "Sponsor" in r else 1) + r.get("SponsoringAccountCount", 0)) + self.step_ * n

    def put(self, kind, who, remember=None, **f):
        """This transaction, with a sponsor or without one."""
        x = R.random()
        f.setdefault("Fee", R.choice((5000, 5000, 12, 20_000)))
        to, may = self.delegates.get(who.address, (None, ()))
        if kind in may and R.random() < 0.5:    # somebody else signs for them, and pays: a sponsorship is then with that one
            f["Delegate"] = to.address
        if x < 0.35 or kind == "SponsorshipSet" and x < 0.8:
            t = signed(kind, who, **f)
        else:
            by = R.choice([a for a in self.people if a is not who] + [self.G])
            if R.random() < 0.6:    # one who has set something aside for them
                have = [e for e in rpc("account_objects", account=who.address, ledger_index="current", limit=200).get("account_objects", []) if e["LedgerEntryType"] == "Sponsorship" and e["Sponsee"] == who.address]
                by = self.names.get(R.choice(have)["Owner"], by) if have else by
            f["SponsorFlags"] = R.choice((RESERVE, RESERVE, RESERVE | FEE, RESERVE | FEE, FEE)) if kind in MAY or R.random() < 0.02 else FEE
            if R.random() < 0.55:
                t = cosigned(kind, who, by, **f)
            else:
                t = signed(kind, who, Sponsor=by.address, **f)
        if remember and t.get("hash"):
            close()
            try:
                remember(t)
            except (KeyError, StopIteration):
                pass
        return t

    # ---- what a sponsor may pay for ----
    def check(self, who):
        x = R.random()
        if x < 0.5 or not self.checks:
            to = R.choice(self.all() + [self.G])
            return self.put("CheckCreate", who, lambda t: self.checks.append((made(t["hash"], "Check")["LedgerIndex"], who, to)), Destination=to.address,
                            SendMax=R.choice((str(some(9_000_000)), self.usd(some(500)))), **({"Expiration": clock() + R.choice((5, 60, 9000))} if R.random() < 0.3 else {}))
        at, a, b = R.choice(self.checks[-10:])
        if x < 0.65:
            return self.put("CheckCancel", R.choice((a, b, who)), CheckID=at)
        entry = rpc("ledger_entry", index=at, ledger_index="current").get("node")
        if entry:
            most = entry["SendMax"]
            v = R.choice((1, 1, 0.5, 0.01))
            sum_ = str(max(1, int(int(most) * v))) if isinstance(most, str) else dict(most, value=str(max(1, int(float(most["value"]) * v))))
            return self.put("CheckCash", b, CheckID=at, **{R.choice(("Amount", "DeliverMin")): sum_})

    def escrow(self, who):
        x = R.random()
        if x < 0.5 or not self.escrows:
            to = R.choice(self.all())
            now = clock()
            return self.put("EscrowCreate", who, lambda t: self.escrows.append((who, made(t["hash"], "Escrow")["NewFields"]["Sequence"], to)) or ("Bytecode" in t and self.coded.add((who, t["Sequence"]))), Destination=to.address, Amount=str(some(3_000_000)) if R.random() < 0.6 else self.usd(some(300)),
                            CancelAfter=now + R.choice((30, 60, 600)), **({"FinishAfter": now + R.choice((3, 20))} if R.random() < 0.6 else {"Bytecode": code(), "Fee": 30_000}))
        a, n, b = self.escrows.pop(R.randrange(len(self.escrows))) if R.random() < 0.7 else R.choice(self.escrows)
        kind = R.choice(("EscrowFinish", "EscrowFinish", "EscrowCancel"))
        return self.put(kind, R.choice((a, b, b, who)), Owner=a.address, OfferSequence=n,
                        **({"Gas": 5000, "Fee": 20_000} if kind == "EscrowFinish" and R.random() < (0.8 if (a, n) in self.coded else 0.1) else {}))

    def channel(self, who):
        x = R.random()
        if x < 0.45 or not self.channels:
            to = R.choice(self.all())
            return self.put("PaymentChannelCreate", who, lambda t: self.channels.append((made(t["hash"], "PayChannel")["LedgerIndex"], who, to)), Destination=to.address, Amount=str(some(4_000_000)),
                            SettleDelay=R.choice((1, 30)), PublicKey=who.key.hex().upper())
        at, a, b = R.choice(self.channels[-10:])
        if x < 0.6:
            return self.put("PaymentChannelFund", a, Channel=at, Amount=str(some(2_000_000)))
        return self.put("PaymentChannelClaim", R.choice((a, b, b)), Channel=at, Flags=R.choice((0x20000, 0x20000, 0x10000)))

    def line(self, who):
        by = R.choice([self.G] * 4 + self.people[:2])
        if by is who:
            by = self.G
        f = {"LimitAmount": {"currency": R.choice(("USD", "USD", "EUR", "JPY")), "issuer": by.address, "value": R.choice(("0", "0", "0", "1000000", "5"))}}
        if R.random() < 0.3:
            f["Flags"] = R.choice((0x20000, 0x40000, 0x100000, 0x200000))
        if R.random() < 0.2:
            f["QualityIn"] = R.choice((0, 0, 10**9, 9 * 10**8))
        return self.put("TrustSet", R.choice((who, who, who, who, self.G)), **f)

    def token(self, who):
        x = R.random()
        if x < 0.15 or not self.ids:
            by = R.choice((who, self.G))
            return self.put("MPTokenIssuanceCreate", by, lambda t: self.ids.append((f"{t['Sequence']:08X}{by.id.hex().upper()}", by)), Flags=R.choice((0x20, 0x24, 0x62)), MaximumAmount="1000000000")
        at, by = R.choice(self.ids[-6:])
        if x < 0.6:
            return self.put("MPTokenAuthorize", who, MPTokenIssuanceID=at, Flags=R.choice((0, 0, 1)))
        if x < 0.75:
            return self.put("MPTokenAuthorize", by, MPTokenIssuanceID=at, Holder=who.address, Flags=R.choice((0, 0, 1)))
        if x < 0.85:
            return self.put("Payment", by, Destination=who.address, Amount={"mpt_issuance_id": at, "value": str(some(1000))})
        if x < 0.9:
            return self.put("Payment", who, Destination=by.address, Amount={"mpt_issuance_id": at, "value": str(some(1000))})
        if x < 0.95:
            return self.put("MPTokenIssuanceSet", by, MPTokenIssuanceID=at, Flags=R.choice((1, 2)))
        return self.put("MPTokenIssuanceDestroy", by, MPTokenIssuanceID=at)

    def credential(self, who):
        x, by = R.random(), R.choice(self.people)
        kind = R.choice(("AB", "CD"))
        if x < 0.45:
            return self.put("CredentialCreate", by, Subject=who.address, CredentialType=kind, **({"Expiration": clock() + R.choice((8, 60, 5000))} if R.random() < 0.5 else {}))
        if x < 0.8:
            return self.put("CredentialAccept", who, Issuer=by.address, CredentialType=kind)
        return self.put("CredentialDelete", R.choice((who, by, self.G)), Subject=who.address, Issuer=by.address, CredentialType=kind)

    def permit(self, who):
        to = R.choice(self.people + [self.G])
        if R.random() < 0.5:
            f = {R.choice(("Authorize", "Authorize", "Unauthorize")): to.address}
        else:
            f = {R.choice(("AuthorizeCredentials", "UnauthorizeCredentials")): [{"Credential": {"Issuer": to.address, "CredentialType": R.choice(("AB", "CD"))}}]}
        return self.put("DepositPreauth", who, **f)

    def delegate(self, who):
        to = R.choice([a for a in self.people if a is not who])
        some_ = R.sample(("Payment", "TrustSet", "CheckCreate", "AccountSet"), R.choice((0, 1, 3, 4)))
        self.delegates[who.address] = to, some_
        return self.put("DelegateSet", who, Authorize=to.address, Permissions=[{"Permission": {"PermissionValue": p}} for p in some_])

    def signers(self, who):
        n = R.choice((0, 0, 1, 2, 5))
        if n == 0:
            return self.put("SignerListSet", who, SignerQuorum=0)
        them = R.sample([a for a in self.people + [self.G] if a is not who], n)
        return self.put("SignerListSet", who, SignerQuorum=1, SignerEntries=[{"SignerEntry": {"Account": a.address, "SignerWeight": 1}} for a in them])

    # ---- and what moves the counts besides ----
    def pay(self, who):
        x = R.random()
        to = R.choice(self.all())
        if x < 0.35:    # to a few drops around what it must hold, for one entry more or none
            r = self.root(who)
            if r:
                left = self.need(r, R.choice((0, 0, 1, 1, 2, 5))) + R.choice((-1, 0, 0, 1, 5000, 10_000, 30_000))
                spare = int(r["Balance"]) - left
                if spare > 0:
                    return self.put("Payment", who, Destination=self.G.address, Amount=str(spare), Fee=R.choice((12, 5000)))
            return self.put("Payment", self.G, Destination=who.address, Amount=str(R.choice((1, 2, 5)) * self.step_ + R.choice((0, 0, 5000, 12))))
        if x < 0.5:
            return self.put("Payment", self.G, Destination=who.address, Amount=self.usd(some(2000)))
        if x < 0.7:
            return self.put("Payment", who, Destination=to.address, Amount=self.usd(some(300)), **({"SendMax": str(some(5_000_000))} if R.random() < 0.3 else {}))
        if x < 0.8:
            return self.put("Payment", who, Destination=self.G.address, Amount=self.usd(1000), Flags=0x20000)
        if x < 0.85:
            return self.put("Clawback", self.G, Amount={"currency": "USD", "issuer": who.address, "value": str(some(500))})
        if x < 0.93:
            return self.put("Payment", who, Destination=to.address, Amount=str(some(int(1.5 * self.base))))
        return self.put(R.choice(("AccountSet", "SetRegularKey")), who)

    def plain(self, who):
        """Types whose fee only can be paid by a sponsor, and which count the reserve too."""
        x = R.random()
        if x < 0.35:
            a, b = str(some(2_000_000)), self.usd(some(50))
            a, b = R.choice(((a, b), (b, a)))
            return self.put("OfferCreate", who, TakerPays=a, TakerGets=b, Flags=R.choice((0, 0, 0x80000)))
        if x < 0.45:
            return self.put("OfferCancel", who, OfferSequence=R.randrange(1, 900))
        if x < 0.6:
            return self.put("TicketCreate", who, TicketCount=R.choice((1, 1, 2, 9)))
        if x < 0.75:
            return self.put("DIDSet", who, URI="AB") if R.random() < 0.6 else self.put("DIDDelete", who)
        if x < 0.9:
            return self.put("NFTokenMint", who, NFTokenTaxon=0)
        return self.put("OracleSet", who, OracleDocumentID=1, Provider="AB", AssetClass="CD", LastUpdateTime=clock() + 946684800,
                        PriceDataSeries=[{"PriceData": {"BaseAsset": b, "QuoteAsset": "USD", "AssetPrice": "7", "Scale": 1}} for b in R.sample(("XRP", "EUR", "JPY", "GBP", "CHF", "AUD", "CAD"), R.choice((1, 6, 7)))])

    # ---- the sponsorships ----
    def fund(self, who):
        """XRP and entries set aside for somebody, more, fewer, or taken back."""
        by = R.choice(self.people + [self.G])
        if by is who:
            return None
        x = R.random()
        if x < 0.12:
            return self.put("SponsorshipSet", *((by,), (who,))[R.random() < 0.4], **({"Sponsee": who.address} if R.random() < 0.6 else {"CounterpartySponsor": by.address}), Flags=0x100000)
        f = {}
        if R.random() < 0.6:
            f["FeeAmountDelta"] = str(R.choice((1, 1, 1, -1)) * R.choice((12, 5000, 40_000, 200_000, 10**12)) if R.random() < 0.95 else 0)
        if R.random() < 0.7:
            f["RemainingOwnerCountDelta"] = R.choice((1, 2, 3, 8, 20, -1, -2, -9))
        if R.random() < 0.2:
            f["MaxFee"] = str(R.choice((0, 12, 5000, 10_000)))
        return self.put("SponsorshipSet", by, Sponsee=who.address, Flags=R.choice((0, 0, 0, 0, 0x10000, 0x20000, 0x40000, 0x80000, 0xA0000)), **f)

    def transfer(self, who):
        """The sponsorship of an entry or of a whole account: begun, moved or ended."""
        x = R.random()
        f = {}
        r = self.root(who) or {}
        at = r.get("Sponsor")
        if x < 0.75:
            have = rpc("account_objects", account=who.address, ledger_index="current", limit=200).get("account_objects", [])
            if have:
                e = R.choice(have)
                f["ObjectID"] = e["index"]
                at = e.get("Sponsor") or e.get("HighSponsor") or e.get("LowSponsor")
        flag = R.choice((END, END, REASSIGN)) if at else CREATE
        if R.random() < 0.06:
            flag = R.choice((END, CREATE, REASSIGN))
        if flag == END:
            by = self.names.get(at, self.G)
            if R.random() < 0.4:
                return self.put_plain("SponsorshipTransfer", by, Sponsee=who.address, Flags=END, **f)
            return self.put_plain("SponsorshipTransfer", who, Flags=END, **f)
        by = R.choice([a for a in self.people + [self.G] if a is not who])
        f.update(Flags=flag, SponsorFlags=R.choice((RESERVE, RESERVE | FEE)))
        if R.random() < 0.6 or "ObjectID" not in f:
            return cosigned("SponsorshipTransfer", who, by, **f)
        return send("SponsorshipTransfer", who, None, Sponsor=by.address, **f)

    def put_plain(self, kind, who, **f):
        return send(kind, who, None, **f)

    def birth(self, who):
        """An account made with a sponsor, or ended."""
        if len(self.new) < 3 or R.random() < 0.3 and len(self.new) < 8:
            x = Account(f"new{SEED}-{len(self.born)}")
            self.born[x.address] = clock()
            by = R.choice(self.people + [self.G])
            t = self.put("Payment", by, Destination=x.address, Amount=R.choice(("1", str(self.step_), str(self.base), str(self.base * 2))), Flags=R.choice((NEW_SPONSORED, NEW_SPONSORED, 0)))
            close()
            if t.get("hash") and self.root(x):
                self.new.append(x)
                self.names[x.address] = x
            return None
        x = R.choice(self.new)
        r = self.root(x)
        if not r:
            self.new.remove(x)
            return None
        to = self.names.get(r.get("Sponsor"), self.G) if R.random() < 0.8 else R.choice(self.people)
        return self.put("AccountDelete", x, Destination=to.address, Fee=self.step_)

    def batch(self, who):
        """Two or three of the account's own in one, whose reserve somebody has set aside for."""
        n, raw = (self.root(who) or {"Sequence": 0})["Sequence"] + 1, []
        for _ in range(R.choice((2, 3))):
            to = R.choice(self.people)
            kind, f = R.choice((("CheckCreate", {"Destination": to.address, "SendMax": "1000"}), ("DepositPreauth", {"Authorize": to.address}), ("TicketCreate", {"TicketCount": 1}),
                                ("TrustSet", {"LimitAmount": {"currency": R.choice(("USD", "EUR", "JPY")), "issuer": self.G.address, "value": R.choice(("0", "7"))}}),
                                ("SignerListSet", {"SignerQuorum": 1, "SignerEntries": [{"SignerEntry": {"Account": to.address, "SignerWeight": 1}}]})))
            if kind in MAY and R.random() < 0.7:
                f.update(Sponsor=R.choice([a for a in self.people if a is not who]).address, SponsorFlags=RESERVE)
            raw.append({"RawTransaction": dict({"TransactionType": kind, "Account": who.address, "Sequence": n, "Fee": "0", "SigningPubKey": "", "Flags": 0x40000000, "NetworkID": 24199}, **f)})
            n += 1
        return self.put("Batch", who, RawTransactions=raw, Flags=R.choice((0x10000, 0x20000, 0x40000, 0x80000)), Fee=5000)

    def step(self):
        who = R.choice(self.all())
        f = R.choices((self.check, self.escrow, self.channel, self.line, self.token, self.credential, self.permit, self.delegate, self.signers, self.pay, self.plain, self.fund, self.transfer, self.birth, self.batch),
                      (8, 8, 6, 10, 8, 8, 5, 5, 6, 12, 6, 9, 14, 3, 5))[0]
        f(who)


def run():
    close()
    M = Account("genesis")
    info = rpc("server_state")["state"]["validated_ledger"]
    base, step = int(info["reserve_base"]), int(info["reserve_inc"])
    G = Account(f"issuer of {SEED}")
    people = [Account(f"s{n}{SEED}", R.choice(("ed25519", "secp256k1"))) for n in "abcdefgh"]
    send("Payment", M, Destination=G.address, Amount="9000000000000")
    close()
    if SEED % 2 == 0:
        send("AccountSet", G, SetFlag=16)
        close()
    send("AccountSet", G, SetFlag=8)
    for i, x in enumerate(people):
        send("Payment", G, Destination=x.address, Amount=str(base + step * R.choice((0, 1, 3, 10, 200) if i > 1 else (300,)) + R.choice((0, 5000, 100_000))))
    close()
    w = World(G, people, base, step)
    for i, x in enumerate(people):
        if i % 4 != 3:
            send("TrustSet", x, None, LimitAmount=w.usd(1_000_000))
            close()
            send("Payment", G, None, Destination=x.address, Amount=w.usd(5000))
        for by in R.sample([a for a in people[:3] + [G] if a is not x], 2):
            send("SponsorshipSet", by, None, Sponsee=x.address, FeeAmountDelta="300000", RemainingOwnerCountDelta=R.choice((2, 5, 40)), Flags=0)
            close()
    for n in range(STEPS):
        w.step()
        if R.random() < 0.7:
            close()
        if n % 40 == 39:
            wait_until(clock() + R.choice((10, 40, 400)))
    close(2)


if __name__ == "__main__":
    drill(XRPLD, HERE, OUT, PORT, run)
