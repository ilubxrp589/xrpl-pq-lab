#!/usr/bin/env python3
"""vote_drill.py: secret ballots (`ConfidentialVoting`), for an engine to apply again.

    vote_drill.py <xrpld> <folder with keymoves-am.txt> <out.json.gz> [port] [seed] [steps]

One server alone (`lone.py`). The proofs are made by XRPLF's own library (mpt-crypto), through `ballot-proof-driver.c` (its path in PROVER).
Ballots for the holders of a token and for the members of a domain, open at different times, some with an auditor's key, some that a voter can
read again; votes with their whole weight, too much, twice, too early, too late, by strangers, with a proof for another transaction; results
right and wrong; what was voted with is locked until the ballot closes, and payments try to spend it all the same.
"""
import hashlib
import json
import os
import random
import subprocess
import sys

from lone import SENT, Account, clock, close, drill, rpc, send, wait_until

XRPLD, HERE, OUT = sys.argv[1:4]
PORT = int(sys.argv[4]) if len(sys.argv) > 4 else 31000
SEED = int(sys.argv[5]) if len(sys.argv) > 5 else 1
STEPS = int(sys.argv[6]) if len(sys.argv) > 6 else 200
R = random.Random(SEED)
PROVER = os.environ.get("PROVER", "./ballot-proof-driver")
CAN_LOCK, AUTH, TRADE, TRANSFER, CLAWBACK = 0x02, 0x04, 0x10, 0x20, 0x40


def half(*parts):
    return hashlib.sha512(b"".join(parts)).digest()[:32]


def u32(n):
    return n.to_bytes(4, "big")


class Prover:
    """One process holds one key: a ballot's, an auditor's or a voter's."""

    def __init__(self):
        self.p = subprocess.Popen([PROVER], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.key = self.ask("K")

    def ask(self, *words):
        self.p.stdin.write(" ".join(str(w) for w in words) + "\n")
        self.p.stdin.flush()
        return self.p.stdout.readline().strip()


class World:
    def __init__(self, issuer, people):
        self.I, self.people, self.ballots, self.tokens, self.votes = issuer, people, [], [], 0
        self.other = Prover()

    def next(self, who):
        return rpc("account_info", account=who.address, ledger_index="current")["account_data"]["Sequence"]

    def node(self, **q):
        return rpc("ledger_entry", ledger_index="current", **q).get("node") or {}

    def about(self, tag, who, ballot):
        """What a proof is bound to; now and then another transaction's."""
        n = self.next(who) + (1 if R.random() < 0.06 else 0)
        return half(tag, who.id, bytes.fromhex(ballot), u32(n)).hex()

    def paid(self):
        """Now and then the chair pays the fee, or the reserve of what is made, or both."""
        return {"Sponsor": self.I.address, "SponsorFlags": R.choice((1, 2, 3))} if R.random() < 0.3 else {}

    def new_token(self):
        t = send("MPTokenIssuanceCreate", self.I, None, Flags=TRANSFER | CLAWBACK | CAN_LOCK | TRADE | R.choice((0, 0, AUTH)))
        close()
        if not t.get("hash"):
            return
        token = f"{t['Sequence']:08X}{self.I.id.hex().upper()}"
        self.tokens.append(token)
        for x in self.people[:-1]:
            send("MPTokenAuthorize", x, None, MPTokenIssuanceID=token)
            send("MPTokenAuthorize", self.I, None, MPTokenIssuanceID=token, Holder=x.address)
            close()
            send("Payment", self.I, None, Destination=x.address, Amount={"mpt_issuance_id": token, "value": str(R.choice((1, 40, 1000, 2**40)))})
        close()

    def new_ballot(self):
        who = R.choice((self.I, self.I, self.I, self.I, self.people[0]))
        p, n = Prover(), self.next(who)
        ballot = half(b"\0X", who.id, u32(n)).hex().upper()
        about = ballot if R.random() < 0.94 else half(b"other").hex()
        opens = clock() + R.choice((-50, 0, 10, 60))
        f = {"Digest": R.randbytes(32).hex().upper(), "OptionCount": R.choice((2, 2, 2, 2, 2, 2, 2, 2, 3, 4, 8)), "TallyPublicKey": p.key, "OpenTime": opens,
             "CloseTime": opens + R.choice((60, 400, 900, 3000)), "ZKProof": p.ask("S", about)}
        if R.random() < 0.7 and self.tokens:
            f["MPTokenIssuanceID"] = R.choice(self.tokens[-2:]) if R.random() < 0.95 else self.tokens[0][:-2] + "00"
        else:
            f["DomainID"] = self.domain if R.random() < 0.95 else half(b"none").hex().upper()
        if R.random() < 0.35:
            f["AuditorEncryptionKey"] = self.other.key
        if R.random() < 0.3:
            f["URI"] = "AB12"
        t = send("BallotCreate", who, None, Flags=R.choice((0, 0, 2)), **f, **(self.paid() if who is not self.I else {}))
        if SENT["BallotCreate"][-1] == "tesSUCCESS" or R.random() < 0.1:
            self.ballots.append({"id": ballot, "p": p, "n": f["OptionCount"], "by": who, "auditor": f.get("AuditorEncryptionKey"), "opens": opens, "closes": f["CloseTime"], "own": t.get("Flags", 0) & 2, "token": f.get("MPTokenIssuanceID")})

    def vote(self, b, who):
        weight = 1
        if R.random() < 0.8:
            wait_until(b["opens"])
        if b["token"]:
            weight = int(self.node(mptoken={"mpt_issuance_id": b["token"], "account": who.address}).get("MPTAmount", 0)) or 1
        if R.random() < 0.06:
            weight += 1
        choice, about = R.randrange(b["n"]), self.about(b"BC", who, b["id"])
        keys = [k for k in (b["auditor"], self.other.key if b["own"] else None) if k]
        if keys and b["n"] == 2:
            c = b["p"].ask("M", 2, choice, weight, about, *keys)
        else:
            c, keys = b["p"].ask("X", b["n"], choice, weight, about), []
        if not c.startswith("{"):
            return
        c = json.loads(c)
        f = {"EncryptedVotes": [{"BallotOption": {"EncryptedVote": v, "AmountCommitment": pc, "ZKProof": z}} for v, pc, z in zip(c["cts"], c["pcs"], c["links"])],
             "ZKProof": c["proof"], "BlindingFactor": c["blinding"]}
        more = [[{"BallotOption": {"EncryptedVote": v}} for v in one] for one in c.get("more", [])]
        if b["auditor"] and more:
            f["AuditorEncryptedVotes"] = more.pop(0)
        if more:
            f["VoterPublicKey"], f["VoterEncryptedVotes"] = self.other.key, more.pop(0)
        if R.random() < 0.04:
            f["ZKProof"] = f["ZKProof"][:-2] + ("00" if f["ZKProof"][-2:] != "00" else "01")
        if R.random() < 0.04:
            f["EncryptedVotes"][0]["BallotOption"]["ZKProof"] = f["EncryptedVotes"][1]["BallotOption"]["ZKProof"]
        if R.random() < 0.04:
            f["EncryptedVotes"].reverse()
        send("BallotCastVote", who, None, BallotID=b["id"], **f, **self.paid())

    def finish(self, b):
        e = self.node(index=b["id"])
        tally = [o["BallotOption"]["EncryptedVote"] for o in e.get("EncryptedTally", [])]
        if not tally:
            return
        who = b["by"] if R.random() < 0.8 else R.choice(self.people)
        if R.random() < 0.7:
            wait_until(b["closes"])
        about, results, proof = self.about(b"BF", who, b["id"]), [], ""
        for ct in tally:
            n = b["p"].ask("D", ct, 9000)
            n = int(n) if n.isdigit() else 0
            z = b["p"].ask("F", n, ct, about)
            results.append({"BallotResult": {"BallotWeight": f"{n + (R.random() < 0.05):X}"}})
            proof += z if not z.startswith("ERR") else "11" * 64
        send("BallotFinalize", who, None, BallotID=b["id"], Results=results, ZKProof=proof)

    def money(self, token):
        who, x = R.choice(self.people), R.random()
        if x < 0.6:
            have = int(self.node(mptoken={"mpt_issuance_id": token, "account": who.address}).get("MPTAmount", 0))
            to = R.choice([self.I, *[p for p in self.people if p is not who]])
            return send("Payment", who, None, Destination=to.address, Amount={"mpt_issuance_id": token, "value": str(R.choice((1, max(have, 1), have // 2 + 1)))}, **({"Flags": 0x20000} if R.random() < 0.4 else {}))
        if x < 0.75:
            return send("Payment", self.I, None, Destination=who.address, Amount={"mpt_issuance_id": token, "value": str(R.randrange(1, 500))})
        if x < 0.85:
            return send("MPTokenIssuanceSet", self.I, None, MPTokenIssuanceID=token, Holder=who.address, Flags=R.choice((1, 2, 2)))
        if x < 0.92:
            m = self.node(mptoken={"mpt_issuance_id": token, "account": who.address})
            have, voted = int(m.get("MPTAmount", 0)), int(m.get("VoteLockedAmount", 0))
            most = have - voted if have > voted else have    # what is free, and more than that
            return send("Clawback", self.I, None, Holder=who.address, Amount={"mpt_issuance_id": token, "value": str(R.choice((3, 100, max(most, 1), most + 1, have + 1)))})
        return send("OfferCreate", who, None, TakerGets={"mpt_issuance_id": token, "value": "50"}, TakerPays=str(R.randrange(10, 5000)))

    def claw(self):
        """Who voted with all it had gets more; the issuer takes back more than what is free, just that, and what is locked."""
        who, token = self.people[0], self.tokens[-1]
        p, n = Prover(), self.next(self.I)
        ballot, opens = half(b"\0X", self.I.id, u32(n)).hex().upper(), clock() - 5
        send("BallotCreate", self.I, None, Digest="AB" * 32, OptionCount=2, TallyPublicKey=p.key, OpenTime=opens, CloseTime=opens + 9000, ZKProof=p.ask("S", ballot), MPTokenIssuanceID=token)
        close()
        b = {"id": ballot, "p": p, "n": 2, "by": self.I, "auditor": None, "opens": opens, "closes": opens + 9000, "own": 0, "token": token}
        self.ballots.append(b)
        weight = int(self.node(mptoken={"mpt_issuance_id": token, "account": who.address}).get("MPTAmount", 0))
        c = json.loads(p.ask("X", 2, 1, weight, half(b"BC", who.id, bytes.fromhex(ballot), u32(self.next(who))).hex()))
        send("BallotCastVote", who, None, BallotID=ballot, ZKProof=c["proof"], BlindingFactor=c["blinding"],
             EncryptedVotes=[{"BallotOption": {"EncryptedVote": v, "AmountCommitment": pc, "ZKProof": z}} for v, pc, z in zip(c["cts"], c["pcs"], c["links"])])
        close()
        send("Payment", self.I, None, Destination=who.address, Amount={"mpt_issuance_id": token, "value": "500"})
        close()
        for much in (700, weight + 500, weight + 900, 200, 300, 1):
            send("Clawback", self.I, None, Holder=who.address, Amount={"mpt_issuance_id": token, "value": str(much)})
            print("claw", much, "of", weight, "+ 500:", SENT["Clawback"][-1])
            close()

    def step(self):
        x = R.random()
        if x < 0.10 or not self.ballots:
            return self.new_ballot()
        b, who, t = R.choice(self.ballots[-5:]), R.choice(self.people), clock()
        open_now = [o for o in self.ballots if o["opens"] <= t + 60 and t < o["closes"] and o["n"] == 2]
        if x < 0.5:
            if not open_now:
                return self.new_ballot()
            if R.random() < 0.9:
                b = R.choice(open_now)
                who = R.choice(self.people[:-1] if b["token"] else self.people[1:])
            return self.vote(b, who)
        if x < (0.53 if open_now else 0.68):
            return self.finish(b)
        if x < 0.72:
            b = R.choice(self.ballots)
            return send("BallotDelete", R.choice((b["by"], who, who)), None, BallotID=b["id"])
        if x < 0.80:
            return send("CredentialDelete" if R.random() < 0.4 else "CredentialAccept", who, None, Issuer=self.I.address, CredentialType="AB")
        return self.money(R.choice(self.tokens[-2:]))


def run():
    close()
    M = Account("genesis")
    names = [Account(f"{n} of {SEED}", R.choice(("ed25519", "secp256k1"))) for n in ("chair", "a", "b", "c", "d", "e", "f")]
    for i, x in enumerate(names):
        send("Payment", M, Destination=x.address, Amount="9000000000" if i != 3 else str(R.choice((3_000_000, 9_000_000_000))))
    close()
    w = World(names[0], names[1:])
    t = send("PermissionedDomainSet", w.I, AcceptedCredentials=[{"Credential": {"Issuer": w.I.address, "CredentialType": "AB"}}])
    close()
    w.domain = half(b"\0m", w.I.id, u32(t["Sequence"])).hex().upper()
    for x in w.people[1:]:
        send("CredentialCreate", w.I, None, Subject=x.address, CredentialType="AB", **({"Expiration": clock() + 900} if R.random() < 0.3 else {}))
        send("CredentialAccept", x, None, Issuer=w.I.address, CredentialType="AB")
        close()
    for x in w.people:
        send("SponsorshipSet", w.I, None, Sponsee=x.address, FeeAmountDelta="60000", RemainingOwnerCountDelta=R.choice((1, 3, 30)))
        close()
    w.new_token()
    w.claw()
    for n in range(STEPS):
        w.step()
        if R.random() < 0.6:
            close()
        if n % 80 == 79:
            w.new_token()
    # A day later the ballots without a result can go too.
    close()
    wait_until(max(b["closes"] for b in w.ballots) + 86_400)
    for b in w.ballots:
        for x in R.sample(names, 7):
            if x is b["by"] or R.random() < 0.6:
                send("BallotDelete", x, None, BallotID=b["id"])
        close()
    close(2)


if __name__ == "__main__":
    drill(XRPLD, HERE, OUT, PORT, run)
