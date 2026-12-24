#!/usr/bin/env python3
"""proposal_drill.py: transactions put into the ledger for others to sign (`Cosign`), thousands of random steps, for an engine to apply again.

    proposal_drill.py <xrpld> <folder with keymoves-am.txt> <out.json.gz> [port] [seed] [steps]

One server alone (`lone.py`). Accounts with tickets propose payments, lines, checks, batches and more, for themselves or for an account whose
signer or delegate they are, with a sponsor or without; the proposals are cancelled, run out, are sent as they stand by the account whose
ticket they keep, or go when that account is deleted. Other transactions try to use the ticket meanwhile, and in a batch.
"""
import random
import sys

from lone import Account, clock, close, drill, rpc, send, wait_until

XRPLD, HERE, OUT = sys.argv[1:4]
PORT = int(sys.argv[4]) if len(sys.argv) > 4 else 31000
SEED = int(sys.argv[5]) if len(sys.argv) > 5 else 1
STEPS = int(sys.argv[6]) if len(sys.argv) > 6 else 500
R = random.Random(SEED)
NET = 24199


def cosigned(kind, who, sponsor, **f):
    tx = dict({"TransactionType": kind, "Account": who.address, "Fee": str(f.pop("Fee", 5000)), "Flags": 0, "Sponsor": sponsor.address}, **f)
    first = rpc("sign", tx_json=tx, seed=who.seed, key_type=who.kind)
    if "tx_json" not in first:
        return {}
    both = rpc("sign", tx_json=first["tx_json"], seed=sponsor.seed, key_type=sponsor.kind, signature_target="SponsorSignature")
    return rpc("submit", tx_blob=both["tx_blob"]).get("tx_json", {}) if "tx_blob" in both else {}


class World:
    def __init__(self, G, people, base, step):
        self.G, self.people, self.base, self.step_, self.made, self.new = G, people, base, step, [], []

    def tickets(self, who):
        got = rpc("account_objects", account=who.address, ledger_index="current", type="ticket", limit=200).get("account_objects", [])
        return [t["TicketSequence"] for t in got]

    def something(self, who, ticket):
        """A transaction for others to sign."""
        to = R.choice([x for x in self.people if x is not who])
        t = {"Account": who.address, "Fee": "5000", "SigningPubKey": "", "Sequence": 0, "TicketSequence": ticket, "Flags": 0, "NetworkID": NET}
        inner = lambda n: {"RawTransaction": {"TransactionType": "Payment", "Account": who.address, "Destination": to.address, "Amount": str(n), "Sequence": 0,  # noqa: E731
                                              "TicketSequence": ticket + n, "Fee": "0", "SigningPubKey": "", "Flags": 0x40000000, "NetworkID": NET}}
        kind, f = R.choice((("Payment", {"Destination": to.address, "Amount": str(R.choice((1, 1000, 10**15)))}), ("Payment", {"Destination": to.address, "Amount": "77"}),
                            ("CheckCreate", {"Destination": to.address, "SendMax": "1000"}), ("AccountSet", {}), ("TicketCreate", {"TicketCount": 2}), ("DIDSet", {"URI": "AB"}),
                            ("TrustSet", {"LimitAmount": {"currency": "USD", "issuer": self.G.address, "value": "5"}}), ("Batch", {"RawTransactions": [inner(1), inner(2)], "Flags": 0x80000})))
        if R.random() < 0.2:
            f["LastLedgerSequence"] = int(rpc("ledger", ledger_index="closed")["ledger"]["ledger_index"]) + R.choice((0, 1, 2, 5, 30, 200))
        if R.random() < 0.15:
            f["Delegate"] = R.choice([x for x in self.people if x is not who]).address
        return dict(t, TransactionType=kind, **f)

    def propose(self, who):
        of = who if R.random() < 0.4 else R.choice(self.people + self.new)
        have = self.tickets(of)
        ticket = R.choice(have) if have and R.random() < 0.97 else R.randrange(1, 60)
        tx = self.something(of, ticket)
        f = {"ProposedTransaction": tx, "Expiration": clock() + R.choice((4, 20, 300, 5000, 5000))}
        by = R.choice([x for x in self.people if x is not who])
        t = cosigned("TransactionProposalCreate", who, by, SponsorFlags=R.choice((2, 3)), **f) if R.random() < 0.3 else send("TransactionProposalCreate", who, None, **f)
        if t.get("hash"):
            self.made.append((of, ticket, tx))

    def key(self, of, ticket):
        from hashlib import sha512
        return sha512(b"\0y" + of.id + ticket.to_bytes(4, "big")).digest()[:32].hex().upper()

    def cancel(self, who):
        if self.made:
            of, ticket, _ = R.choice(self.made[-20:])
            e = rpc("ledger_entry", index=self.key(of, ticket), ledger_index="current").get("node", {})
            owner = next((x for x in self.people if x.address == e.get("Owner")), who)
            send("TransactionProposalCancel", R.choice((who, of, owner, owner)), None, ProposalID=self.key(of, ticket))

    def carry(self, who):
        """The proposed transaction itself, or another one with its ticket."""
        if not self.made:
            return
        of, ticket, tx = R.choice(self.made[-12:])
        by = next((x for x in self.people if x.address == tx.get("Delegate")), of)
        f = {k: v for k, v in tx.items() if k not in ("SigningPubKey", "TransactionType", "Account", "Fee")}
        if R.random() < 0.3:
            f["Flags"] = 0
            f["SourceTag"] = 5
        rpc("submit", tx_json=dict({"TransactionType": tx["TransactionType"], "Account": of.address, "Fee": "5000"}, **f), seed=by.seed, key_type=by.kind)

    def batch(self, who):
        """An inner transaction may not use a ticket that is kept for another."""
        n = rpc("account_info", account=who.address, ledger_index="current").get("account_data", {}).get("Sequence", 0) + 1
        raw = []
        for t in (self.tickets(who) * 3)[:R.choice((2, 3))]:
            x = {"TransactionType": R.choice(("AccountSet", "DIDSet", "Payment")), "Account": who.address, "Fee": "0", "SigningPubKey": "", "Flags": 0x40000000, "NetworkID": NET}
            x.update({"Sequence": n} if R.random() < 0.4 else {"Sequence": 0, "TicketSequence": t})
            n += 1 if x["Sequence"] else 0
            x.update({"DIDSet": {"URI": "CD"}, "Payment": {"Destination": self.G.address, "Amount": "3"}}.get(x["TransactionType"], {}))
            raw.append({"RawTransaction": x})
        if len(raw) > 1:
            send("Batch", who, None, RawTransactions=raw, Flags=R.choice((0x40000, 0x80000, 0x80000)))

    def bind(self, who):
        """Whose signer or delegate somebody is."""
        others = R.sample([x for x in self.people if x is not who], R.choice((1, 2)))
        if R.random() < 0.5:
            send("SignerListSet", who, None, SignerQuorum=1, SignerEntries=[{"SignerEntry": {"Account": x.address, "SignerWeight": 1}} for x in others])
        else:
            some = R.sample(("Payment", "CheckCreate", "TrustSet", "AccountSet"), R.choice((0, 2, 4)))
            send("DelegateSet", who, None, Authorize=others[0].address, Permissions=[{"Permission": {"PermissionValue": p}} for p in some])

    def poor(self, who):
        r = rpc("account_info", account=who.address, ledger_index="current").get("account_data")
        if r:
            n = r["OwnerCount"] - r.get("SponsoredOwnerCount", 0) + r.get("SponsoringOwnerCount", 0)
            spare = int(r["Balance"]) - self.base - self.step_ * (n + R.choice((0, 5, 5, 10, 12))) - R.choice((0, 1, 5000, 9999))
            send("Payment", who, None, Destination=self.G.address, Amount=str(spare - 5000)) if spare > 5000 else send("Payment", self.G, None, Destination=who.address, Amount=str(self.step_ * R.choice((5, 30))))

    def life(self, who):
        """An account with tickets that others propose for, and its end."""
        if len(self.new) < 3:
            x = Account(f"new{SEED}-{len(self.made)}-{R.random()}")
            send("Payment", self.G, None, Destination=x.address, Amount=str(self.base + 40 * self.step_))
            close()
            send("TicketCreate", x, None, TicketCount=3)
            send("SignerListSet", x, None, SignerQuorum=1, SignerEntries=[{"SignerEntry": {"Account": y.address, "SignerWeight": 1}} for y in self.people[:4]])
            close()
            self.new.append(x)
        else:
            x = R.choice(self.new)
            if send("AccountDelete", x, None, Destination=self.G.address, Fee=self.step_).get("hash"):
                close()
                if "account_data" not in rpc("account_info", account=x.address):
                    self.new.remove(x)

    def step(self):
        who = R.choice(self.people)
        R.choices((self.propose, self.cancel, self.carry, self.batch, self.bind, self.poor, self.life, lambda w: send("TicketCreate", w, None, TicketCount=R.choice((1, 3)))),
                  (12, 6, 8, 3, 4, 4, 2, 5))[0](who)


def run():
    close()
    M = Account("genesis")
    info = rpc("server_state")["state"]["validated_ledger"]
    base, step = int(info["reserve_base"]), int(info["reserve_inc"])
    G = Account(f"issuer of {SEED}")
    people = [Account(f"{n} of {SEED}", R.choice(("ed25519", "secp256k1"))) for n in "abcdef"]
    send("Payment", M, Destination=G.address, Amount="9000000000000")
    close()
    for x in people:
        send("Payment", G, Destination=x.address, Amount=str(base + step * 60))
    close()
    w = World(G, people, base, step)
    for x in people:
        send("TicketCreate", x, TicketCount=5)
        w.bind(x)
        close()
    for n in range(STEPS):
        w.step()
        if R.random() < 0.7:
            close()
        if n % 25 == 24:
            wait_until(clock() + R.choice((5, 30, 400)))
        if n % 200 == 199:
            close(260 - STEPS // 20 if STEPS < 5000 else 5)
    close(2)


if __name__ == "__main__":
    drill(XRPLD, HERE, OUT, PORT, run)
