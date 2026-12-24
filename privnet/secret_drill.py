#!/usr/bin/env python3
"""secret_drill.py: tokens whose balances are encrypted with a lattice (`ConfidentialTransfer`, `ConfidentialTransferLattice`), for an engine to
apply again.

    secret_drill.py <xrpld> <folder with keymoves-am.txt> <out.json.gz> [port] [seed] [steps]

One server alone (`lone.py`); keys and proofs are our SDK's (`pq_referee`, its path in REFEREE). An issuer registers its key, holders put
tokens into an encrypted balance, merge, refresh, send to each other, take out, and are clawed back; some proofs are made for another
transaction, some balances are asked for too much. The issuer also locks, asks for permission, and changes what the token may do for good
(`DynamicMPT`).
"""
import json
import os
import random
import subprocess
import sys

from lone import Account, clock, close, drill, entry, made, rpc, send

XRPLD, HERE, OUT = sys.argv[1:4]
PORT = int(sys.argv[4]) if len(sys.argv) > 4 else 31000
SEED = int(sys.argv[5]) if len(sys.argv) > 5 else 1
STEPS = int(sys.argv[6]) if len(sys.argv) > 6 else 200
R = random.Random(SEED)
REFEREE = os.environ.get("REFEREE", "pq_referee")
NET = 24199
CAN_LOCK, AUTH, TRADE, TRANSFER, CLAWBACK, HOLD = 0x02, 0x04, 0x10, 0x20, 0x40, 0x80
TOLD = {}


def tool(cmd, who, tx, *more, secret=None):
    """The transaction with its proof, signed; None when the prover refuses (too little there)."""
    root = rpc("account_info", account=who.address, ledger_index="current").get("account_data", {})
    tx = dict(tx, Account=who.address, Sequence=root.get("Sequence", 0), NetworkID=NET, Flags=tx.get("Flags", 0))
    args = [REFEREE, "--profile", "alphanet", "--network-id", str(NET), cmd, who.seed, who.kind, json.dumps(tx), *[m if isinstance(m, str) else json.dumps(m) for m in more]]
    r = subprocess.run(args, input=secret or "", capture_output=True, text=True, timeout=120)
    out = json.loads(r.stdout or "{}")
    if "tx_blob" not in out:
        TOLD[str(out.get("error", r.stderr))[:90]] = TOLD.get(str(out.get("error", r.stderr))[:90], 0) + 1
        return None
    return out


def put(out):
    if out:
        r = rpc("submit", tx_blob=out["tx_blob"])
        k = (out["tx_json"]["TransactionType"], r.get("engine_result") or r.get("error_exception"))
        TOLD[k] = TOLD.get(k, 0) + 1
        return r.get("tx_json", {})


class World:
    def __init__(self, issuer, people):
        self.I, self.people, self.tokens, self.keys = issuer, people, [], {}

    def secret(self, who, token):
        return self.keys.setdefault((who.address, token), R.randbytes(32).hex() + "\n")

    def node(self, **q):
        return rpc("ledger_entry", ledger_index="current", **q).get("node")

    def mine(self, who, token):
        return self.node(mptoken={"mpt_issuance_id": token, "account": who.address})

    def new_token(self):
        f = {"Flags": TRANSFER | CLAWBACK | CAN_LOCK | TRADE | R.choice((HOLD, HOLD, 0)) | R.choice((0, 0, 0, AUTH))}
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
            send("Payment", self.I, None, Destination=x.address, Amount={"mpt_issuance_id": token, "value": str(R.choice((1000, 100_000, 2**32 + 5)))})
        close()
        self.issuer_key(token)
        close()

    def off(self):
        """Now and then a proof for another transaction."""
        return ("--context", R.randbytes(32).hex()) if R.random() < 0.07 else ()

    def issuer_key(self, token):
        put(tool("lattice-issuer-key", self.I, {"TransactionType": "MPTokenIssuanceSet", "MPTokenIssuanceID": token, "Flags": R.choice((0, 0, 0x100))}, *self.off(), secret=self.secret(self.I, token)))

    def convert(self, who, token):
        m = self.mine(who, token)
        with_key = m and "HolderEncryptionKey" not in m
        if R.random() < 0.04:
            with_key = not with_key
        n = R.choice((1, 50, 700, R.randrange(1, 5000), 2**32 - 1))
        put(tool("lattice-convert", who, {"TransactionType": "ConfidentialMPTConvert", "MPTokenIssuanceID": token, "MPTAmount": str(n)}, *(("--with-key", *self.off()) if with_key else ()),
                 secret=self.secret(who, token) if with_key else None))

    def merge(self, who, token):
        m, iss = self.mine(who, token), self.node(mpt_issuance=token)
        if R.random() < 0.5 or not m or "ConfidentialBalanceInbox" not in m or not iss:
            return put(tool("lattice-merge", who, {"TransactionType": "ConfidentialMPTMergeInbox", "MPTokenIssuanceID": token}))
        return put(tool("lattice-refresh", who, {"TransactionType": "ConfidentialMPTMergeInbox", "MPTokenIssuanceID": token}, m, iss, *self.off(), secret=self.secret(who, token)))

    def send(self, who, token):
        to = R.choice([x for x in self.people if x is not who])
        m, t, iss = self.mine(who, token), self.mine(to, token), self.node(mpt_issuance=token)
        if m and t and iss and "ConfidentialBalanceSpending" in m and "HolderEncryptionKey" in t:
            f = {"DestinationTag": 5} if R.random() < 0.3 else {}
            ids = [e["index"] for e in rpc("account_objects", account=who.address, type="credential").get("account_objects", []) if e["Subject"] == who.address]
            if ids and R.random() < 0.4:
                f["CredentialIDs"] = ids[:1]
            put(tool("lattice-send", who, dict({"TransactionType": "ConfidentialMPTSend", "MPTokenIssuanceID": token, "Destination": to.address}, **f), str(R.choice((0, 1, 20, R.randrange(1, 400)))), m, t, iss,
                     *self.off(), secret=self.secret(who, token)))

    def back(self, who, token):
        m = self.mine(who, token)
        if m and "ConfidentialBalanceSpending" in m:
            put(tool("lattice-convert-back", who, {"TransactionType": "ConfidentialMPTConvertBack", "MPTokenIssuanceID": token, "MPTAmount": str(R.choice((1, 10, R.randrange(1, 300))))}, m, *self.off(),
                     secret=self.secret(who, token)))

    def claw(self, who, token):
        m = self.mine(who, token)
        if m and "IssuerEncryptedBalance" in m:
            put(tool("lattice-clawback", self.I, {"TransactionType": "ConfidentialMPTClawback", "MPTokenIssuanceID": token, "Holder": who.address}, m, *self.off(), secret=self.secret(self.I, token)))

    def leave(self, who, token):
        """All it has open goes back to the issuer, and it gives its place up, whatever it still has encrypted."""
        for _ in range(R.choice((0, 0, 1, 2))):
            self.convert(who, token)
            close()
        if R.random() < 0.4:
            self.claw(who, token)
            close()
        m = self.mine(who, token) or {}
        if int(m.get("MPTAmount", 0)):
            send("Payment", who, None, Destination=self.I.address, Amount={"mpt_issuance_id": token, "value": m["MPTAmount"]})
            close()
        send("MPTokenAuthorize", who, None, MPTokenIssuanceID=token, Flags=1)
        close()
        if R.random() < 0.3:
            send("MPTokenIssuanceDestroy", self.I, None, MPTokenIssuanceID=token)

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
        """Who may send to whom: a deposit needs a preauthorization, by name or by a credential."""
        to = R.choice([x for x in self.people if x is not who])
        x = R.random()
        if x < 0.3:
            return send("DepositPreauth", to, None, **{R.choice(("Authorize", "Authorize", "Unauthorize")): who.address})
        if x < 0.5:
            return send("CredentialCreate", self.I, None, Subject=who.address, CredentialType="AB", **({"Expiration": clock() + R.choice((10, 400))} if R.random() < 0.7 else {}))
        if x < 0.75:
            return send("CredentialAccept", who, None, Issuer=self.I.address, CredentialType="AB")
        if x < 0.9:
            return send("DepositPreauth", to, None, AuthorizeCredentials=[{"Credential": {"Issuer": self.I.address, "CredentialType": "AB"}}])
        return send("AccountSet", who, None, **{R.choice(("SetFlag", "SetFlag", "ClearFlag")): R.choice((9, 9, 1))})

    def step(self):
        who, token = R.choice(self.people), R.choice(self.tokens[-3:])
        iss = self.node(mpt_issuance=token) or {}
        if "IssuerEncryptionKey" not in iss and R.random() < 0.5:
            return self.issuer_key(token)
        m = self.mine(who, token) or {}
        if R.random() < 0.04:
            return self.leave(who, token)
        if R.random() < 0.85:    # mostly what can go through
            if m.get("Flags", 0) & 1 or iss.get("Flags", 0) & 1:
                return send("MPTokenIssuanceSet", self.I, None, MPTokenIssuanceID=token, Flags=2, **({} if iss.get("Flags", 0) & 1 else {"Holder": who.address}))
            if not m:
                return send("MPTokenAuthorize", who, None, MPTokenIssuanceID=token)
            if int(m.get("MPTAmount", 0)) < 50:
                return send("Payment", self.I, None, Destination=who.address, Amount={"mpt_issuance_id": token, "value": str(R.choice((3000, 100_000)))})
            if "ConfidentialBalanceInbox" not in m:
                return self.convert(who, token)
            return R.choices((self.convert, self.merge, self.send, self.back, self.claw), (4, 5, 14, 5, 0.5))[0](who, token)
        R.choices((self.convert, self.merge, self.send, self.back, self.claw, self.rules, self.doors), (3, 3, 4, 2, 1, 12, 8))[0](who, token)


def run():
    close()
    M = Account("genesis")
    names = [Account(f"{n} of {SEED}", R.choice(("ed25519", "secp256k1"))) for n in ("issuer", "a", "b", "c")]
    for x in names:
        send("Payment", M, Destination=x.address, Amount="9000000000")
    close()
    w = World(names[0], names[1:])
    for x in w.people:
        send("AccountSet", x, SetFlag=9)
        for y in names:
            if x is not y:
                send("DepositPreauth", x, Authorize=y.address)
        close()
    w.new_token()
    for n in range(STEPS):
        w.step()
        if R.random() < 0.75:
            close()
        if n % 150 == 149:
            w.new_token()
    close(2)
    for k, v in sorted(TOLD.items(), key=lambda x: -x[1]):
        print(v, k)


if __name__ == "__main__":
    drill(XRPLD, HERE, OUT, PORT, run)
