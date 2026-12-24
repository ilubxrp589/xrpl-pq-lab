#!/usr/bin/env python3
"""lease_drill.py: leased accounts (`AccountLeasing`, off on AlphaNet itself), for an engine to apply again.

    lease_drill.py <xrpld> <folder with keymoves-am.txt> <out.json.gz> [port] [seed] [steps]

One server alone (`lone.py`). A loan of XRP whose money stays with an account of its own, which pays the reserves of accounts that the
borrower makes; they pay, own things, stand on their own feet, are deleted; the loan is paid off, and the borrower takes them over, or it
is given up, and what is free is recovered. Beside them accounts that somebody sponsors in the usual way, and the sponsor who reaps one
that has nothing left.
"""
import random
import sys

from lone import Account, clock, close, drill, entry, made, rpc, send, wait_until

XRPLD, HERE, OUT = sys.argv[1:4]
PORT = int(sys.argv[4]) if len(sys.argv) > 4 else 31000
SEED = int(sys.argv[5]) if len(sys.argv) > 5 else 1
STEPS = int(sys.argv[6]) if len(sys.argv) > 6 else 200
R = random.Random(SEED)
XRP = 1_000_000
END, CREATE, REASSIGN, REAP = 0x10000, 0x20000, 0x40000, 0x80000
DEFAULT, IMPAIR, UNIMPAIR, RECOVER = 0x10000, 0x20000, 0x40000, 0x100000


def cosigned(kind, who, other, **f):
    tx = dict({"TransactionType": kind, "Account": who.address, "Fee": "20000", "Flags": 0}, **f)
    first = rpc("sign", tx_json=tx, seed=who.seed, key_type=who.kind)
    if "tx_json" not in first:
        return {}
    both = rpc("sign", tx_json=first["tx_json"], seed=other.seed, key_type=other.kind, signature_target="CounterpartySignature")
    return rpc("submit", tx_blob=both["tx_blob"]).get("tx_json", {}) if "tx_blob" in both else {}


class World:
    def __init__(self, owner, people):
        self.owner, self.people, self.loans, self.children, self.count = owner, people, [], [], 0

    def vault(self):
        now = clock()
        v = send("VaultCreate", self.owner, Asset={"currency": "XRP"}, Fee=5 * XRP, VaultKind=1, SubscriptionDate=now + 15, RedemptionDate=now + 400 * 86400)
        close()
        self.vault = made(v["hash"], "Vault")["LedgerIndex"]
        send("VaultDeposit", self.people[-1], VaultID=self.vault, Amount=str(20_000 * XRP))
        b = send("LoanBrokerSet", self.owner, VaultID=self.vault, Fee=5 * XRP, ManagementFeeRate=R.choice((100, 2500)), CoverRateMinimum=10_000, CoverRateLiquidation=R.choice((25_000, 100_000)))
        close()
        self.broker = made(b["hash"], "LoanBroker")["LedgerIndex"]
        send("LoanBrokerCoverDeposit", self.owner, LoanBrokerID=self.broker, Amount=str(2000 * XRP))
        close()
        wait_until(now + 16)

    def lend(self):
        who = R.choice(self.people[:3])
        f = {"LoanBrokerID": self.broker, "PrincipalRequested": str(R.choice((3, 10, 25, 31, 60, 200)) * XRP + R.choice((0, 0, 7))), "Counterparty": who.address, "PaymentTotal": R.choice((1, 2, 4)),
             "PaymentInterval": R.choice((60, 3600)), "GracePeriod": 60, "InterestRate": R.randrange(1, 90_000), "Flags": R.choice((0x20000, 0x20000, 0x20000, 0x20000, 0x30000, 0))}
        if R.random() < 0.3:
            f["LoanOriginationFee"] = str(R.randrange(1, 2 * XRP))
        t = cosigned("LoanSet", self.owner, who, **f)
        close()
        try:
            self.loans.append((made(t["hash"], "Loan")["LedgerIndex"], who))
        except (KeyError, StopIteration):
            pass

    def child(self, loan, who):
        """An account whose reserve the loan pays, or its maker."""
        self.count += 1
        x = Account(f"child {self.count} of {SEED}", R.choice(("ed25519", "secp256k1")))
        more = {"LoanID": loan} if R.random() < 0.8 else {}
        t = send("Payment", who if R.random() < 0.95 else self.people[3], None, Destination=x.address, Amount=str(R.choice((1, 1000, 3 * XRP, 15 * XRP))), Flags=0x80000, **more)
        close()
        if t.get("hash") and rpc("account_info", account=x.address, ledger_index="validated").get("account_data"):
            self.children.append((x, who))

    def life(self, x, who):
        k = R.random()
        if k < 0.25:
            return send("Payment", R.choice(self.people), None, Destination=x.address, Amount=str(R.choice((50, XRP, 12 * XRP, 40 * XRP))))
        if k < 0.45:
            return send("Payment", x, None, Destination=R.choice(self.people).address, Amount=str(R.choice((1, 990_000, 2 * XRP, 12 * XRP))), Fee=R.choice((10, 5000)))
        if k < 0.6:
            return self.own(x)
        if k < 0.75:    # it wants to stand on its own feet, or somebody lets it go
            return send("SponsorshipTransfer", x, None, Flags=END) if R.random() < 0.5 else send("SponsorshipTransfer", R.choice((who, self.owner, self.people[3])), None, Flags=END, Sponsee=x.address)
        if k < 0.85:
            return send("SponsorshipTransfer", who if R.random() < 0.8 else self.owner, None, Flags=REASSIGN, Sponsee=x.address)
        if k < 0.93:
            return send("SponsorshipTransfer", R.choice((who, who, who, self.owner, self.people[3])), None, Flags=REAP, Sponsee=x.address, Fee=2 * XRP)
        return send("AccountDelete", x, None, Destination=R.choice((who, who, self.owner, self.people[3])).address, Fee=2 * XRP)

    def own(self, x):
        kind, f = R.choice((("TicketCreate", {"TicketCount": 1}), ("DIDSet", {"URI": "AB"}), ("DepositPreauth", {"Authorize": self.owner.address}),
                            ("SponsorshipSet", {"Sponsee": self.owner.address, "FeeAmountDelta": "500", "RemainingOwnerCountDelta": 1}),
                            ("CheckCreate", {"Destination": self.owner.address, "SendMax": "7"})))
        return send(kind, x, None, **f)

    def money(self, loan, who):
        node, k = entry(loan), R.random()
        if not node:
            return
        due, unit = float(node.get("PeriodicPayment", 0)), node.get("NextPaymentDueDate", 0)
        if k < 0.35:
            return send("LoanPay", who, None, LoanID=loan, Amount=str(int(due * R.choice((1.001, 1.001, 2.1, 4.2)) + 2)), Fee=50_000)
        if k < 0.55:
            return send("LoanPay", who, None, LoanID=loan, Amount=str(900 * XRP), Flags=R.choice((0x20000, 0x20000, 0x40000)), Fee=50_000)
        if k < 0.62:
            wait_until(unit + 1)
            return send("LoanManage", self.owner, None, LoanID=loan, Flags=IMPAIR)
        if k < 0.66:
            return send("LoanManage", self.owner, None, LoanID=loan, Flags=UNIMPAIR)
        if k < 0.74:
            wait_until(unit + 62)
            return send("LoanManage", self.owner, None, LoanID=loan, Flags=DEFAULT)
        if k < 0.86:
            return send("LoanManage", R.choice((self.owner, who)), None, LoanID=loan, Flags=RECOVER)
        return send("LoanDelete", R.choice((self.owner, who)), None, LoanID=loan)

    def step(self):
        k = R.random()
        if k < 0.10 or not self.loans:
            return self.lend()
        loan, who = R.choice(self.loans[-4:])
        if k < 0.32:
            return self.child(loan, who)
        if k < 0.78 and self.children:
            return self.life(*R.choice(self.children[-6:]))
        if k < 0.80:
            return close(257)    # old enough to be deleted
        return self.money(loan, who)


def run():
    close()
    M = Account("genesis")
    names = [Account(f"{n} of {SEED}", R.choice(("ed25519", "secp256k1"))) for n in ("owner", "a", "b", "c", "d", "rich")]
    for x in names:
        send("Payment", M, Destination=x.address, Amount=str(90_000 * XRP))
    close()
    w = World(names[0], names[1:])
    w.vault()
    for _ in range(STEPS):
        w.step()
        if R.random() < 0.8:
            close()
    close(257)
    for x, who in w.children:    # who has nothing left is taken off the ledger
        if R.random() < 0.7:
            send("Payment", x, None, Destination=who.address, Amount=str(R.choice((900_000, 2_900_000))), Fee=10)
            close()
        send("SponsorshipTransfer", who, None, Flags=REAP, Sponsee=x.address, Fee=2 * XRP)
        close()
    for loan, who in w.loans:
        send("LoanManage", w.owner, None, LoanID=loan, Flags=RECOVER)
        close()
        send("LoanDelete", w.owner, None, LoanID=loan)
        close()


if __name__ == "__main__":
    drill(XRPLD, HERE, OUT, PORT, run, more_amendments=("AccountLeasing",))
