#!/usr/bin/env python3
"""escrow_key_drill.py: escrows that a key releases, a post-quantum one among them, before any public network has them. XRPLF's
branch `xrplf/escrow-key-condition` (9e1d6a1f12, 16 December) lets an escrow's condition name a public key: only a signature of
that key finishes the escrow. The branch knows secp256k1 and Ed25519 keys, and says that an algorithm added to the server's key
table is a key of this kind with no change. XRPLF's `xrplf/quantum` (36d57223e9) adds ML-DSA-44 to that table. We merged the two
(one conflict, in the list of amendments) and see.

    escrow_key_drill.py --net EK|EN|EQ|EF --dir <drill dir> --servers <xrpld builds> --r0home <RISC0_HOME>

EK  EscrowKeyCondition and Quantum on. EN  EscrowKeyCondition off. EQ  EscrowKeyCondition on, Quantum off.
EF  the same with XRPLF's `xrplf/falcon` (91d172e7f1) in place of `xrplf/quantum`: Falcon-512 (the same one conflict).

Expected, written before the run: TABLE. The rules, read in the branches' code (EscrowCreate, EscrowFinish, KeySignature):
  - the condition is the hash of the key and its size; it names no algorithm;
  - the key signs "ECD\\0", the network ID and the escrow's ledger key: one escrow of one network;
  - anybody may send the EscrowFinish; the key need not belong to an account;
  - a signature that does not do takes the fee (tecCRYPTOCONDITION_ERROR); a key whose algorithm the ledger does not have is
    malformed (temMALFORMED), as every key condition is while the amendment is off;
  - the fulfillment is paid for by the byte.
Conditions and fulfillments are our SDK's (`crypto::escrow_key`); our engine is branch pq/escrow-key-condition, by
`xrplf/quantum`'s rules, and predicts the result where the escrow, its times and the signature decide it.
"""
import hashlib, os, sys, time

import clawback_drill as cd
from keymoves_drill import Acct, Fail, Ref, account_id, need
from second_signer_drill import final, held

NET = sys.argv[sys.argv.index("--net") + 1] if "--net" in sys.argv else ""
KEYS = (("secp", "secp256k1", "secp256k1"), ("ed", "ed25519", "Ed25519"), ("m44", "dilithium", "ML-DSA-44"))
FEE = 4000
OK = cd.od.OK
DONE = ("tesSUCCESS", "tesSUCCESS", "Valid", "unknown:", ())   # our engine: the condition is met, the rest it does not predict
MALFORMED = final("temMALFORMED")


def taken(code):
    """It takes the fee and does nothing else; our engine says valid, and predicts the code."""
    return (code, code, "Valid", "code:" + code, ())


WRONG = taken("tecCRYPTOCONDITION_ERROR")
TABLE = {"EK": {}, "EN": {}, "EQ": {}, "EF": {}}
FALCON = ("fal", "falcon", "Falcon-512")
for k, _, n in (*KEYS, FALCON):
    TABLE["EF" if k == "fal" else "EK"].update({
        f"C-{k}": (f"an escrow that a key releases, {n}; the key belongs to no account", OK),
        f"X-{k}": ("finished with another key of that kind", WRONG),
        f"S-{k}": ("with the key's signature for another escrow", WRONG),
        f"N-{k}": ("with the key's signature for another network", WRONG),
        f"B-{k}": ("with one bit of the signature changed", WRONG),
        f"F-{k}": (f"with the key's signature, {n}, sent by a stranger", DONE),
        f"R-{k}": ("the same once more", taken("tecNO_TARGET"))})
for k, _, n in KEYS:
    TABLE["EN"][f"C-{k}"] = (f"an escrow that a key releases, {n}", MALFORMED)
    TABLE["EQ"][f"C-{k}"] = (f"an escrow that a key releases, {n}", OK)
    TABLE["EQ"][f"F-{k}"] = (f"finished with the key's signature, {n}", MALFORMED if k == "m44" else DONE)
TABLE["EK"].update({
    "K1": ("the condition of an Ed25519 key, finished by a secp256k1 key", WRONG),
    "K2": ("an escrow made with a ticket", OK), "K3": ("finished: the ticket's number is the escrow's", DONE),
    "K4": ("an escrow that a key releases, not before a time", OK), "K5": ("finished before it", taken("tecNO_PERMISSION")),
    "K6": ("finished after it", DONE),
    "T1": ("the fee a drop short of the fulfillment's bytes", held("telINSUF_FEE_P")), "T2": ("the fee exactly", DONE),
    "W1": ("the condition of a weak Ed25519 key", OK),
    "W2": ("finished with the signature that such a key accepts for anything", WRONG),
    "U1": ("the condition of a Falcon-512 key, which this server does not know", OK),
    "U2": ("finished with that key's signature", MALFORMED),
    "M1": ("a condition of type 4", MALFORMED), "M2": ("a condition with a byte too many", MALFORMED),
    "M3": ("a condition and no fulfillment", MALFORMED), "M4": ("a fulfillment without a signature", MALFORMED),
    "P1": ("an escrow under a preimage, as before", OK), "P2": ("finished with the preimage", OK),
    "Q1a": ("an escrow that a key releases, ML-DSA-44", OK),
    "Q1": ("at once it is finished", ("tesSUCCESS", "tesSUCCESS", "Valid", "unknown:", ("EscrowCreate",)))})
TABLE["EN"].update({"P1": ("an escrow under a preimage", OK), "P2": ("finished with the preimage", OK),
                    "P3": ("another", OK), "P4": ("finished with a key's fulfillment", MALFORMED)})

TABLE["EF"].update({
    "T1": ("the fee a drop short of the fulfillment's bytes", held("telINSUF_FEE_P")), "T2": ("the fee exactly", DONE),
    "U1": ("the condition of an ML-DSA-44 key, which this server does not know", OK),
    "U2": ("finished with that key's signature", MALFORMED)})

cd.ROWS.clear()
cd.ROWS.update(TABLE.get(NET) or {})
cd.od.ROWS.update(cd.ROWS)
cd.RULES.clear()
cd.RULES.update({"paid": "after every escrow that is finished its destination holds its amount more"})
PREIMAGE = bytes(range(32))


class QRef(Ref):
    """The SDK by `xrplf/quantum`'s numbers."""

    def __call__(self, args, stdin=None):
        return self.raw(["--profile", "develop", "--network-id", str(self.nid), *args], stdin)


def der(tag, v):
    n = len(v)
    size = bytes([n]) if n < 128 else bytes([0x81, n]) if n < 256 else bytes([0x82, n >> 8, n & 255])
    return bytes([tag]) + size + v


class Escrows:
    def __init__(self, d):
        d.ref = QRef(os.path.join(d.a.bin, "pq_referee-esckey"), d.nid)
        d.image_ids, d.server_label = "none", ("xrpld-falcon-esckey-1223: our merge of xrplf/falcon 91d172e7f1 and "
                                               "xrplf/escrow-key-condition 9e1d6a1f12") if NET == "EF" else ("xrpld-quantum-esckey-1223: our merge of xrplf/quantum 36d57223e9 and "
                                               "xrplf/escrow-key-condition 9e1d6a1f12")
        self.d = d
        self.A, self.D, self.F, P = (d.name(Acct(d.ref, "secp256k1"), n) for n in (
            "A (makes the escrows)", "D (gets the money)", "F (a stranger, finishes them)", "P (pace)"))
        d.fund([self.A, self.D, self.F, P])
        d.traffic(P)
        kinds = (FALCON,) if NET == "EF" else KEYS
        self.keys = {k: Acct(d.ref, kt) for k, kt, _ in kinds}
        self.others = {k: Acct(d.ref, kt) for k, kt, _ in kinds}

    def key(self, a, seq, nid=None):
        return self.d.ref(["escrow-key", a.seed, a.kt, str(nid or self.d.nid), self.A.address, str(seq)])

    def make(self, rid, condition, amount="1000000", pick=None, **f):
        """An EscrowCreate: a row, or a setup when `rid` is None; its sequence (or ticket)."""
        d = self.d
        if pick is None:
            seq = d.net.seq(self.A.address)
        else:
            seq, f = pick, dict(f, TicketSequence=pick, Sequence=0)
        t = d.tx("EscrowCreate", self.A, fee=FEE, Destination=self.D.address, Amount=amount, Condition=condition,
                 CancelAfter=2_000_000_000, **f)
        if rid is None:
            d.setup("an escrow", t)
        else:
            d.one(rid, t)
        return seq

    def finish(self, seq, condition, fulfillment=None, fee=None, **f):
        n = len(fulfillment or "") // 2
        fee = fee if fee is not None else self.d.base_fee * (33 + n // 16)
        if fulfillment is not None:
            f["Fulfillment"] = fulfillment
        return self.d.tx("EscrowFinish", self.F, fee=fee, Owner=self.A.address, OfferSequence=seq, Condition=condition, **f)

    def done(self, rid, signed, amount=1_000_000):
        d = self.d
        before = int(d.net.account(self.D.address, "validated")["Balance"])
        r = d.one(rid, signed)
        if r["xrpld"]["final"] == "tesSUCCESS":
            got = int(d.net.account(self.D.address, "validated")["Balance"]) - before
            need(got == amount, f"{rid}: the destination got {got}, not {amount}")
            d.notes["paid"] = d.notes.get("paid", 0) + 1
        return r


def changed(h, at=-3):
    b = bytearray.fromhex(h)
    b[at] ^= 1
    return b.hex().upper()


def preimage():
    h = hashlib.sha256(PREIMAGE).digest()
    return (der(0xA0, der(0x80, h) + der(0x81, b"\x20")).hex().upper(), der(0xA0, der(0x80, PREIMAGE)).hex().upper())


def each(d, e):
    for k, a in e.keys.items():
        cond = e.key(a, 1)["condition"]
        seq = e.make(f"C-{k}", cond)
        good = e.key(a, seq)
        other = e.key(e.others[k], seq)
        d.one(f"X-{k}", e.finish(seq, cond, other["fulfillment"]))
        d.one(f"S-{k}", e.finish(seq, cond, e.key(a, seq + 1)["fulfillment"]))
        d.one(f"N-{k}", e.finish(seq, cond, e.key(a, seq, d.nid + 1)["fulfillment"]))
        d.one(f"B-{k}", e.finish(seq, cond, changed(good["fulfillment"])))
        e.done(f"F-{k}", e.finish(seq, cond, good["fulfillment"]))
        d.one(f"R-{k}", e.finish(seq, cond, good["fulfillment"]))


def exact_fee(d, e, key, name):
    cond = e.key(key, 1)["condition"]
    seq = e.make(None, cond)
    good = e.key(key, seq)["fulfillment"]
    due = d.base_fee * (33 + len(good) // 2 // 16)
    d.notes[f"{name}_finish_costs"] = due
    d.one("T1", e.finish(seq, cond, good, fee=due - 1))
    e.done("T2", e.finish(seq, cond, good, fee=due))


def named(key):
    """The condition of any bytes as a key."""
    size = bytes([len(key)]) if len(key) < 128 else len(key).to_bytes(2, "big")
    return der(0xA5, der(0x80, hashlib.sha256(der(0x30, der(0x80, key))).digest()) + der(0x81, size)).hex().upper()


def unknown_key(d, e, kind):
    key = Acct(d.ref, kind)
    cond = named(bytes.fromhex(key.public_key))
    seq = e.make("U1", cond)
    d.one("U2", e.finish(seq, cond, e.key(key, seq)["fulfillment"]))


def run_EK(d):
    e = Escrows(d)
    each(d, e)
    secp, ed, m44 = e.keys.values()
    cond = e.key(ed, 1)["condition"]
    seq = e.make(None, cond)
    d.one("K1", e.finish(seq, cond, e.key(secp, seq)["fulfillment"]))

    ticket = d.net.seq(e.A.address) + 1
    d.setup("a ticket", d.tx("TicketCreate", e.A, fee=FEE, TicketCount=1))
    cond = e.key(m44, 1)["condition"]
    e.make("K2", cond, pick=ticket)
    e.done("K3", e.finish(ticket, cond, e.key(m44, ticket)["fulfillment"]))

    now = d.net.validated_close_time()
    seq = e.make("K4", cond, FinishAfter=now + 45)
    d.one("K5", e.finish(seq, cond, e.key(m44, seq)["fulfillment"]))
    while d.net.validated_close_time() <= now + 46:
        d.check_abort()
        time.sleep(1)
    e.done("K6", e.finish(seq, cond, e.key(m44, seq)["fulfillment"]))

    exact_fee(d, e, m44, "an_ML-DSA-44")
    weak = bytes([0xED, 1]) + bytes(31)
    seq = e.make("W1", named(weak))
    d.one("W2", e.finish(seq, named(weak), der(0xA5, der(0x80, weak) + der(0x81, b"\x01" + bytes(63))).hex().upper()))
    unknown_key(d, e, "falcon")

    e.make("M1", "A4" + cond[2:])
    e.make("M2", cond + "00")
    seq = e.make(None, cond)
    d.one("M3", e.finish(seq, cond))
    d.one("M4", e.finish(seq, cond, "A5028000"))
    c, f = preimage()
    seq = e.make("P1", c)
    e.done("P2", e.finish(seq, c, f))

    at = {}

    def create():
        at["n"] = d.net.seq(e.A.address)
        return d.tx("EscrowCreate", e.A, fee=FEE, Destination=e.D.address, Amount="1000000", Condition=cond, CancelAfter=2_000_000_000)
    d.pair("Q1a", create, "Q1", lambda: e.finish(at["n"], cond, e.key(m44, at["n"])["fulfillment"]))
    d.save()


def run_EN(d):
    e = Escrows(d)
    for k, a in e.keys.items():
        e.make(f"C-{k}", e.key(a, 1)["condition"])
    c, f = preimage()
    seq = e.make("P1", c)
    e.done("P2", e.finish(seq, c, f))
    seq = e.make("P3", c)
    d.one("P4", e.finish(seq, c, e.key(e.keys["ed"], seq)["fulfillment"]))
    d.save()


def run_EQ(d):
    e = Escrows(d)
    for k, a in e.keys.items():
        cond = e.key(a, 1)["condition"]
        seq = e.make(f"C-{k}", cond)
        r = e.finish(seq, cond, e.key(a, seq)["fulfillment"])
        d.one(f"F-{k}", r) if k == "m44" else e.done(f"F-{k}", r)
    d.save()


def run_EF(d):
    e = Escrows(d)
    each(d, e)
    exact_fee(d, e, e.keys["fal"], "a_Falcon-512")
    unknown_key(d, e, "dilithium")
    d.save()


# Supported and not obsolete on xrplf/quantum, less the validators' own (WitnessSeparation, OnChainManifests).
AM = """Cleanup3_6_0 Cleanup3_5_0 BatchV1_2 Cleanup3_4_0 Cleanup3_3_0 Cleanup3_2_0 Cleanup3_1_3 DirectoryLimit IncludeKeyletFields
TokenEscrowV1 PriceOracleOrder MPTDeliveredAmount AMMClawbackRounding EnforceNFTokenTrustlineV2 AMMv1_3 PayChanCancelAfter
InvalidTxFlags FrozenLPTokenTransfer AMMv1_2 NFTokenPageLinks InnerObjTemplate2 EnforceNFTokenTrustline ReducedOffersV2
PreviousTxnID EmptyDID RemoveNFTokenAutoTrustLine""".split()
AM = ["fix" + a for a in AM] + ["TokenEscrow", "DeepFreeze", "Credentials", "MPTokensV1", "BatchV1_1"]
KEY, QUANTUM = "EscrowKeyCondition", "Quantum"
NEVER = ["SmartEscrow", "WitnessSeparation", "OnChainManifests", "Cosign"]
cd.NETS.clear()
for n, port, run, on, off, what in (
        ("EF", 17850, run_EF, [KEY, "QuantumFalcon"], [], "escrows that a key releases, Falcon-512"),
        ("EK", 17700, run_EK, [KEY, QUANTUM], [], "escrows that a key releases"),
        ("EN", 17750, run_EN, [QUANTUM], [KEY], "escrows that a key releases, the amendment off"),
        ("EQ", 17800, run_EQ, [KEY], [QUANTUM], "escrows that a key releases, ML-DSA-44 off")):
    cd.NETS[n] = ("xrpld-falcon-esckey-1223" if n == "EF" else "xrpld-quantum-esckey-1223", port, [*AM, *on], [*NEVER, *off], "pq_mempool_check_esckey",
                  ["--profile", "quantum", "--definitions", "server"])
    cd.WHAT[n], cd.EXPECTED_ROWS[n], cd.RUNS[n] = what, len(TABLE[n]), run

if __name__ == "__main__":
    cd.main()
