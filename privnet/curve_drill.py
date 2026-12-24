#!/usr/bin/env python3
"""curve_drill.py: tokens whose balances are encrypted on the elliptic curve, `ConfidentialTransfer` as XRPLF's 3.5.0 has it (off on the main
network, which could vote it in), for an engine to apply again.

    curve_drill.py <xrpld> <folder with keymoves-am.txt: the amendments> <out.json.gz> [port] [seed] [steps]

One server alone (`lone.py`), without `ConfidentialTransferLattice`. Keys, ciphertexts and proofs are made by XRPLF's own library
(`curve-proof-driver.c`, its path in PROVER). An issuer registers its key, sometimes with an auditor's, holders put tokens into an encrypted
balance, merge, send to each other, take out, and are clawed back. Some proofs are made for another transaction, some for a balance that is not
there, some ciphertexts hold another amount than they say. The issuer also locks, asks for permission, and changes what the token may do for good.
"""
import os
import random
import subprocess
import sys

from lone import Account, clock, close, drill, rpc, send

XRPLD, HERE, OUT = sys.argv[1:4]
PORT = int(sys.argv[4]) if len(sys.argv) > 4 else 31000
SEED = int(sys.argv[5]) if len(sys.argv) > 5 else 1
STEPS = int(sys.argv[6]) if len(sys.argv) > 6 else 200
R = random.Random(SEED)
LOCK, AUTH, TRADE, TRANSFER, CLAWBACK, HOLD = 0x02, 0x04, 0x10, 0x20, 0x40, 0x80
TOLD = {}
PROVER = subprocess.Popen([os.environ.get("PROVER", "./curve-proof-driver")], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)


def ask(*words):
    PROVER.stdin.write(" ".join(map(str, words)) + "\n")
    PROVER.stdin.flush()
    said = PROVER.stdout.readline().split()
    if not said or said[0] == "ERR":
        TOLD[("the prover", " ".join(said))] = TOLD.get(("the prover", " ".join(said)), 0) + 1
        return None
    return said


class World:
    def __init__(self, issuer, people):
        self.I, self.people, self.tokens, self.keys, self.has = issuer, people, [], {}, {}

    def node(self, **q):
        return rpc("ledger_entry", ledger_index="current", **q).get("node") or {}

    def mine(self, who, token):
        return self.node(mptoken={"mpt_issuance_id": token, "account": who.address})

    def key(self, name, token):
        if (name, token) not in self.keys:
            self.keys[name, token] = ask("key")
        return self.keys[name, token]

    def balance(self, who, token):
        """What is encrypted there, as the drill knows it: to spend, and in the inbox."""
        return self.has.setdefault((who.address, token), [0, 0])

    def sent(self, kind, who, **f):
        """Its result, once in a ledger."""
        fee = f.pop("Fee", 5000)
        t = send(kind, who, None, Fee=fee, **f)
        close()
        r = rpc("tx", transaction=t["hash"]) if t.get("hash") else {}
        r = (r.get("meta") or {}).get("TransactionResult")
        TOLD[kind, r] = TOLD.get((kind, r), 0) + 1
        return r == "tesSUCCESS"

    def sequence(self, who):
        n = rpc("account_info", account=who.address, ledger_index="current").get("account_data", {}).get("Sequence", 0)
        return n + 1 if R.random() < 0.05 else n    # now and then a proof for another transaction

    def new_token(self):
        f = {"Flags": TRANSFER | CLAWBACK | LOCK | TRADE | R.choice((HOLD, HOLD, 0)) | R.choice((0, 0, 0, AUTH))}
        if R.random() < 0.15:
            f["TransferFee"] = 100
        t = send("MPTokenIssuanceCreate", self.I, None, **f)
        close()
        if not t.get("hash"):
            return
        token = f"{t['Sequence']:08X}{self.I.id.hex().upper()}"
        self.tokens.append(token)
        for x in self.people:
            send("MPTokenAuthorize", x, None, MPTokenIssuanceID=token)
            if f["Flags"] & AUTH:
                send("MPTokenAuthorize", self.I, None, MPTokenIssuanceID=token, Holder=x.address)
            close()
            send("Payment", self.I, None, Destination=x.address, Amount={"mpt_issuance_id": token, "value": str(R.choice((1000, 100_000, 2**40)))})
        close()
        self.issuer_key(token)

    def issuer_key(self, token):
        f = {"IssuerEncryptionKey": self.key("issuer", token)[1], "Flags": R.choice((0, 0, 0x100))}
        if R.random() < 0.35:
            f["AuditorEncryptionKey"] = self.key("auditor", token)[1]
        self.sent("MPTokenIssuanceSet", self.I, MPTokenIssuanceID=token, **f)

    def written(self, iss, holder_key, n):
        """An amount for each of its readers, with the number that shows what it is."""
        number = ask("blind")[0]
        f = {"BlindingFactor": number, "MPTAmount": str(n)}
        readers = {"HolderEncryptedAmount": holder_key, "IssuerEncryptedAmount": iss.get("IssuerEncryptionKey")}
        if ("AuditorEncryptionKey" in iss) != (R.random() < 0.02):
            readers["AuditorEncryptedAmount"] = iss.get("AuditorEncryptionKey") or holder_key
        lie = R.choice(list(readers)) if R.random() < 0.05 else None
        for part, key in readers.items():
            said = ask("encrypt", n + (part == lie), key or holder_key, number)
            f[part] = said[0]
        return f

    def convert(self, who, token):
        m, iss = self.mine(who, token), self.node(mpt_issuance=token)
        with_key = "HolderEncryptionKey" not in m
        if R.random() < 0.04:
            with_key = not with_key
        secret, key = self.key(who.address, token)
        n = R.choice((0, 1, 50, 700, R.randrange(1, 5000), 2**33))
        f = self.written(iss, key, n)
        if with_key:
            f["HolderEncryptionKey"] = key
            f["ZKProof"] = ask("register", secret, key, who.id.hex(), token, self.sequence(who))[0]
        if self.sent("ConfidentialMPTConvert", who, MPTokenIssuanceID=token, **f):
            self.balance(who, token)[1] += n

    def merge(self, who, token):
        if self.sent("ConfidentialMPTMergeInbox", who, MPTokenIssuanceID=token):
            b = self.balance(who, token)
            b[:] = [b[0] + b[1], 0]

    def send(self, who, token):
        to = R.choice([x for x in self.people if x is not who])
        m, t, iss = self.mine(who, token), self.mine(to, token), self.node(mpt_issuance=token)
        if "ConfidentialBalanceSpending" not in m or "IssuerEncryptionKey" not in iss:
            return
        b = self.balance(who, token)
        n = R.choice((0, 1, 20, R.randrange(1, 400), b[0], b[0] + 1))
        has = max(b[0], n) if R.random() < 0.5 else b[0]    # a balance that is not there, for a proof all the same
        readers = [self.key(who.address, token)[1], t.get("HolderEncryptionKey") or self.key(to.address, token)[1], iss["IssuerEncryptionKey"]]
        if "AuditorEncryptionKey" in iss:
            readers.append(iss["AuditorEncryptionKey"])
        said = ask("send", self.key(who.address, token)[0], n, has, m["ConfidentialBalanceSpending"], who.id.hex(), token, self.sequence(who), to.id.hex(),
                   m.get("ConfidentialBalanceVersion", 0), *readers)
        if not said:
            return
        f = dict(zip(("AmountCommitment", "BalanceCommitment", "ZKProof", "SenderEncryptedAmount", "DestinationEncryptedAmount", "IssuerEncryptedAmount", "AuditorEncryptedAmount"), said))
        if R.random() < 0.03:
            f["DestinationEncryptedAmount"] = f["IssuerEncryptedAmount"]
        if R.random() < 0.3:
            f["DestinationTag"] = 5
        ids = [e["index"] for e in rpc("account_objects", account=who.address, type="credential").get("account_objects", []) if e["Subject"] == who.address]
        if ids and R.random() < 0.4:
            f["CredentialIDs"] = ids[:1]
        if self.sent("ConfidentialMPTSend", who, MPTokenIssuanceID=token, Destination=to.address, **f):
            b[0] -= n
            self.balance(to, token)[1] += n

    def back(self, who, token):
        m, iss = self.mine(who, token), self.node(mpt_issuance=token)
        if "ConfidentialBalanceSpending" not in m:
            return
        b = self.balance(who, token)
        n = R.choice((1, 10, R.randrange(1, 300), b[0] or 1, b[0] + 1))
        has = max(b[0], n) if R.random() < 0.5 else b[0]
        secret, key = self.key(who.address, token)
        said = ask("back", secret, key, n, has, m["ConfidentialBalanceSpending"], who.id.hex(), token, self.sequence(who), m.get("ConfidentialBalanceVersion", 0))
        if said and self.sent("ConfidentialMPTConvertBack", who, MPTokenIssuanceID=token, BalanceCommitment=said[0], ZKProof=said[1], **self.written(iss, key, n)):
            b[0] -= n

    def claw(self, who, token):
        m = self.mine(who, token)
        if "IssuerEncryptedBalance" not in m:
            return
        b = self.balance(who, token)
        n = max(sum(b) + R.choice((0, 0, 0, 1)), 1)
        said = ask("claw", *self.key("issuer", token), n, m["IssuerEncryptedBalance"], self.I.id.hex(), token, self.sequence(self.I), who.id.hex())
        if said and self.sent("ConfidentialMPTClawback", self.I, MPTokenIssuanceID=token, Holder=who.address, MPTAmount=str(n), ZKProof=said[0]):
            b[:] = [0, 0]

    def leave(self, who, token):
        """All it has open goes back to the issuer, and it gives its place up, whatever it still has encrypted."""
        if R.random() < 0.5:
            self.claw(who, token)
        m = self.mine(who, token)
        if int(m.get("MPTAmount", 0)):
            send("Payment", who, None, Destination=self.I.address, Amount={"mpt_issuance_id": token, "value": m["MPTAmount"]})
            close()
        self.sent("MPTokenAuthorize", who, MPTokenIssuanceID=token, Flags=1)
        if R.random() < 0.3:
            self.sent("MPTokenIssuanceDestroy", self.I, MPTokenIssuanceID=token)

    def rules(self, who, token):
        """What the issuer changes, and the plain money of the same token."""
        x = R.random()
        if x < 0.25:
            one = {"Holder": who.address} if R.random() < 0.7 else {}
            return send("MPTokenIssuanceSet", self.I, None, MPTokenIssuanceID=token, Flags=R.choice((1, 2, 2, 2)), **one)
        if x < 0.35:
            return send("MPTokenAuthorize", self.I, None, MPTokenIssuanceID=token, Holder=who.address, Flags=R.choice((0, 0, 1)))
        if x < 0.55:
            f = R.choice(({"Flags": R.choice((0x04, 0x10, 0x20, 0x40, 0x80, 0x100, 0x30))}, {"ImmutableFlags": R.choice((0x02, 0x10, 0x10000, 0x20000, 0x80))}, {"MPTokenMetadata": R.choice(("", "AB"))},
                          {"TransferFee": R.choice((0, 0, 7))}))
            return send("MPTokenIssuanceSet", self.I, None, MPTokenIssuanceID=token, **f)
        if x < 0.8:
            a, b = R.sample([self.I, *self.people], 2)
            return send("Payment", a, None, Destination=b.address, Amount={"mpt_issuance_id": token, "value": str(R.randrange(1, 3000))})
        if x < 0.88:
            return send("MPTokenAuthorize", who, None, MPTokenIssuanceID=token, Flags=R.choice((0, 1)))
        if x < 0.93:
            return send("Clawback", self.I, None, Holder=who.address, Amount={"mpt_issuance_id": token, "value": "9"})
        return self.issuer_key(token)

    def doors(self, who, token):
        """Who may send to whom: a deposit may need a preauthorization, by name or by a credential."""
        to = R.choice([x for x in self.people if x is not who])
        x = R.random()
        if x < 0.3:
            return send("DepositPreauth", to, None, **{R.choice(("Authorize", "Authorize", "Unauthorize")): who.address})
        if x < 0.5:
            return send("CredentialCreate", self.I, None, Subject=who.address, CredentialType="AB", **({"Expiration": clock() + R.choice((10, 400))} if R.random() < 0.7 else {}))
        if x < 0.75:
            return send("CredentialAccept", who, None, Issuer=self.I.address, CredentialType="AB")
        if x < 0.85:
            return send("DepositPreauth", to, None, AuthorizeCredentials=[{"Credential": {"Issuer": self.I.address, "CredentialType": "AB"}}])
        return send("AccountSet", who, None, **{R.choice(("SetFlag", "ClearFlag", "ClearFlag")): R.choice((9, 9, 1))})

    def step(self):
        who, token = R.choice(self.people), R.choice(self.tokens[-3:])
        iss = self.node(mpt_issuance=token)
        if iss and "IssuerEncryptionKey" not in iss and R.random() < 0.5:
            return self.issuer_key(token)
        m = self.mine(who, token)
        if R.random() < 0.04:
            return self.leave(who, token)
        if R.random() < 0.85:    # mostly what can go through
            if (m.get("Flags", 0) | iss.get("Flags", 0)) & 1:
                return send("MPTokenIssuanceSet", self.I, None, MPTokenIssuanceID=token, Flags=2, **({} if iss.get("Flags", 0) & 1 else {"Holder": who.address}))
            if not m:
                return send("MPTokenAuthorize", who, None, MPTokenIssuanceID=token)
            if int(m.get("MPTAmount", 0)) < 50:
                return send("Payment", self.I, None, Destination=who.address, Amount={"mpt_issuance_id": token, "value": str(R.choice((3000, 100_000)))})
            if "ConfidentialBalanceInbox" not in m:
                return self.convert(who, token)
            return R.choices((self.convert, self.merge, self.send, self.back, self.claw), (4, 5, 14, 5, 0.7))[0](who, token)
        R.choices((self.convert, self.merge, self.send, self.back, self.claw, self.rules, self.doors), (3, 3, 4, 2, 1, 12, 8))[0](who, token)


def run():
    close()
    M = Account("genesis")
    names = [Account(f"{n} of {SEED}", R.choice(("ed25519", "secp256k1"))) for n in ("issuer", "a", "b", "c")]
    for x in names:
        send("Payment", M, Destination=x.address, Amount="9000000000")
    close()
    w = World(names[0], names[1:])
    w.new_token()
    for n in range(STEPS):
        w.step()
        if R.random() < 0.75:
            close()
        if n % 120 == 119:
            w.new_token()
    close(2)
    for k, v in sorted(TOLD.items(), key=lambda x: -x[1]):
        print(v, k)


if __name__ == "__main__":
    drill(XRPLD, HERE, OUT, PORT, run)
