#!/usr/bin/env python3
"""clawback_drill.py: can an issuer always claw back a confidential balance? On private networks of OUR merge of XRPLF's
public branches (the key-moves drill's servers), NOT AlphaNet's build.

    clawback_drill.py --net C|E|U --dir <drill dir> --servers <xrpld builds and prover> --r0home <RISC0_HOME>

A ConfidentialMPTClawback proves what the holder's mirror (IssuerEncryptedBalance) holds, so a transaction that changes
the mirror first makes it tecBAD_PROOF. XLS-96 §3.10.1 says so in other words: "We recommend locking the MPT before
clawing back." This drill measures how often the clawback fails without the lock, checks that the lock is enough, and
looks at what an issuer can do whose token cannot be locked.

C   ConfidentialTransferLattice on (lattice keys): rows, races, a holder that keeps converting, the lock, two proofs.
E   the same amendment off (elliptic-curve keys, XLS-96 as released in 3.5.0, not enabled on mainnet): the same, shorter.
U   an EC token whose issuer moved to a lattice key, and a holder who did not migrate.

Expected results: ROWS (one transaction each) and RULES (the races), below, written before any run.
C's first run stopped after S2: the driver took S2's clawback for refused, as its row expects, and it had applied. Only the
driver changed after that; S2's expected result is as it was written, and wrong: a Convert of 0 adds the noiseless encryption
of 0, which is nothing, so the mirror stays the same. Its second run stopped before S4: the setup lacked the deposit
authorization that a lattice Send asks of its destination.
E's first run was stopped during the busy holders: this driver searched each EC amount up to 1,000,000, 4 s a time, which made
the issuer slower than one needs to be; now up to 5,000 (0.01 s).
U's first run ended before U14 (U1-U13 as expected): this driver still made the clawback in its EC form. Run again whole.
"""
import argparse, hashlib, json, os, secrets, signal, struct, subprocess, sys, threading, time
from concurrent.futures import ThreadPoolExecutor

import keymoves_drill as km
import overlay_drill as od
from keymoves_drill import AM, NOT_AM, OUR_IDS, Acct, Driver, Fail, Net, Ref, account_id, need
from overlay_drill import OK, OKP, Codec, Engine, Overlay

ANY = "*"   # the engine's prediction is recorded, not judged: it predicts confidential transactions only
OKA = ("tesSUCCESS", "tesSUCCESS", "Valid", ANY, ())
CAN_LOCK, REQUIRE_AUTH, CAN_TRANSFER, CAN_CLAWBACK, CAN_CONF = 0x02, 0x04, 0x20, 0x40, 0x80
LOCK, UNLOCK, UNAUTHORIZE = 1, 2, 1   # tfMPTLock, tfMPTUnlock, tfMPTUnauthorize


def tec(code):
    return (code, code, "Valid", "code:" + code, ())


ROWS = {
    # C: a clawback whose proof was made, then one other transaction validated, then the clawback submitted
    "B1": ("Clawback, nothing between the proof and it", OKP),
    "S1": ("Clawback, after the holder's Convert of 1", tec("tecBAD_PROOF")),
    "S2": ("Clawback, after the holder's Convert of 0", tec("tecBAD_PROOF")),
    "S3": ("Clawback, after the holder's ConvertBack of 1", tec("tecBAD_PROOF")),
    "S4": ("Clawback, after a Send of 1 by the holder", tec("tecBAD_PROOF")),
    "S5": ("Clawback, after a Send of 1 to the holder by another account", tec("tecBAD_PROOF")),
    "S6": ("Clawback, after the holder's MergeInbox with a refresh", tec("tecBAD_PROOF")),
    "S7": ("Clawback, after the holder's plain MergeInbox (the mirror does not change)", OKP),
    "S8": ("Clawback, after a public Payment of the token to the holder", OKP),
    "S9": ("Clawback, after the issuer locked the holder", OKP),
    "K0": ("the issuer locks the holder", OKA),
    "K1": ("locked: Convert 1", tec("tecLOCKED")), "K2": ("locked: Convert 0", tec("tecLOCKED")),
    "K3": ("locked: ConvertBack 1", tec("tecLOCKED")), "K4": ("locked: Send by the holder", tec("tecLOCKED")),
    "K5": ("locked: Send to the holder", tec("tecLOCKED")), "K6": ("locked: a plain MergeInbox", tec("tecLOCKED")),
    "K7": ("locked: a MergeInbox with a refresh", tec("tecLOCKED")),
    "K8": ("locked: the clawback, its proof made before all of these", OKP),
    "G0": ("the issuer locks the whole issuance", OKA), "G1": ("issuance locked: Convert 1", tec("tecLOCKED")),
    "G2": ("issuance locked: the clawback", OKP),
    "N1": ("an issuance without CanLock: the lock", ("tecNO_PERMISSION", "tecNO_PERMISSION", "Valid", ANY, ())),
    "N2": ("an issuance without CanLock: the clawback after a Convert of 1", tec("tecBAD_PROOF")),
    "A1": ("an issuance with RequireAuth, without CanLock: the issuer withdraws the holder's authorization", OKA),
    "A2": ("then the holder's Convert of 1", tec("tecNO_AUTH")), "A3": ("then the clawback", OKP),
    # E
    "EB1": ("EC Clawback, nothing between the proof and it", OKA),
    "ES1": ("EC Clawback, after the holder's Convert of 1", ("tecBAD_PROOF", "tecBAD_PROOF", "Valid", ANY, ())),
    "ES7": ("EC Clawback, after the holder's MergeInbox", OKA),
    "EK0": ("EC: the issuer locks the holder", OKA),
    "EK1": ("EC, locked: Convert 1", ("tecLOCKED", "tecLOCKED", "Valid", ANY, ())),
    "EK8": ("EC, locked: the clawback", OKA),
    # U: 700 public and 300 confidential (EC) with the holder H
    "U1": ("the EC form of the clawback, once ConfidentialTransferLattice is on",
           ("temMALFORMED", None, "Invalid:temMALFORMED", None, ())),
    "U2": ("the lattice form, before the issuer has a lattice key", tec("tecNO_PERMISSION")),
    "U3": ("the issuer's key moves to a lattice key", OKP),
    "U4": ("the lattice form, H not migrated", tec("tecNO_PERMISSION")),
    "U5": ("H, not migrated: Convert 1", tec("tecNO_PERMISSION")),
    "U6": ("H, not migrated: ConvertBack 1", tec("tecNO_PERMISSION")),
    "U7": ("H, not migrated: a plain MergeInbox", tec("tecNO_PERMISSION")),
    "U8": ("the ordinary Clawback of H's public 700", OKA),
    "U9": ("the issuer locks H", OKA), "U10": ("locked: H's Migrate (a junk receipt)", tec("tecLOCKED")),
    "U11": ("the issuer unlocks H", OKA),
    "U12": ("MPTokenIssuanceDestroy with H's 300 outstanding",
            ("tecHAS_OBLIGATIONS", "tecHAS_OBLIGATIONS", "Valid", ANY, ())),
    "U13": ("H's Migrate, a genuine receipt", OKP), "U14": ("the lattice form, H migrated", OKP),
}
EXPECTED_ROWS = {"C": 27, "E": 6, "U": 14}
RULES = {
    "order": "in every race the clawback is tesSUCCESS if and only if no transaction that changes the mirror was applied "
             "between the ledger its proof was made from and it; otherwise tecBAD_PROOF",
    "race-1": "one holder transaction (Convert 1) at once: the clawback applies in half, 99% interval 46 to 74 of 120",
    "race-4": "four accounts at once (the holder's Convert, three Sends to the holder): in a fifth, 13 to 36 of 120",
    "busy": "a holder that converts 1 every 1.5 s, the issuer trying again after each failure: it applies in the end, after "
            "a number of tries recorded here, not predicted",
    "lock": "the same busy holder, locked first, the proof made from the ledger that holds the lock: the first try applies, "
            "every time",
    "two": "one Convert in flight, two clawbacks at once with consecutive sequences, the first's proof made from the "
           "validated mirror, the second's from the open ledger's: exactly one applies, every time",
}
od.ROWS.update(ROWS)


def zkp_context(kind, acct, iss, seq, other, version=0):
    """mpt-crypto's context hash: SHA-512Half of the type, account, issuance, sequence, a second account, a version."""
    b = struct.pack(">H", kind) + account_id(acct) + bytes.fromhex(iss) + struct.pack(">I", seq) + account_id(other) + \
        struct.pack(">I", version)
    return hashlib.sha512(b).digest()[:32].hex()


class Clawback(Overlay):
    def __init__(self, a):
        super().__init__(a)
        self.races, self.lk = [], threading.Lock()

    def save(self):
        self.notes["races"] = self.races
        super().save()

    def judge(self, rec):
        want = rec["expected"]["predicted"]
        if want == ANY:
            rec["expected"]["predicted"] = None
            got, rec["engine"]["overlay"]["predicted"] = rec["engine"]["overlay"].get("predicted"), None
            super().judge(rec)
            rec["expected"]["predicted"], rec["engine"]["overlay"]["predicted"] = ANY, got
            self.save()
        else:
            super().judge(rec)

    # -- one token: its issuer, its holder, the accounts that send to the holder

    def validated(self, tok, who):
        return self.node("validated", mptoken={"mpt_issuance_id": tok["iss"], "account": who.address})

    def mptoken(self, tok, who, ledger):
        return self.node(ledger, mptoken={"mpt_issuance_id": tok["iss"], "account": who.address})

    def token(self, issuer, flags):
        s = self.net.seq(issuer.address)
        self.setup(f"{issuer.label}: the issuance, flags {flags:#x}", self.tx("MPTokenIssuanceCreate", issuer, Flags=flags))
        return {"iss": f"{s:08X}" + account_id(issuer.address).hex().upper(), "issuer": issuer, "keys": {}}

    def amount(self, tok, n):
        return {"mpt_issuance_id": tok["iss"], "value": str(n)}

    def pay(self, tok, who, n):
        return self.tx("Payment", tok["issuer"], Destination=who.address, Amount=self.amount(tok, n))

    def lock(self, tok, holder=None, flag=LOCK):
        more = {"Holder": holder.address} if holder else {}
        return self.tx("MPTokenIssuanceSet", tok["issuer"], Flags=flag, MPTokenIssuanceID=tok["iss"], **more)

    # the lattice forms

    def lt_key(self, tok):
        s, _ = self.key()
        tok["keys"][tok["issuer"].label] = s
        self.setup(f"{tok['issuer'].label}: the lattice issuer key", self.lattice(
            "lattice-issuer-key", tok["issuer"], "MPTokenIssuanceSet", s, MPTokenIssuanceID=tok["iss"]))

    def lt_holder(self, tok, who, public, conf):
        i = tok["issuer"].label
        self.setup(f"{who.label} authorizes {i}'s token", self.tx("MPTokenAuthorize", who, MPTokenIssuanceID=tok["iss"]))
        if tok.get("auth"):
            self.setup(f"{i} authorizes {who.label}", self.tx("MPTokenAuthorize", tok["issuer"], MPTokenIssuanceID=tok["iss"],
                                                              Holder=who.address))
        self.setup(f"{i} pays {who.label} {public}", self.pay(tok, who, public))
        s, _ = self.key()
        tok["keys"][who.label] = s
        self.setup(f"{who.label} registers a key and converts {conf}", self.convert(tok, who, conf, s))
        self.setup(f"{who.label} merges", self.merge(tok, who))

    def let(self, who, *senders):
        """A lattice Send needs a destination with DepositAuth that preauthorized the sender."""
        self.setup(f"{who.label} sets asfDepositAuth", self.tx("AccountSet", who, SetFlag=9))
        for a in senders:
            self.setup(f"{who.label} preauthorizes {a.label}", self.tx("DepositPreauth", who, Authorize=a.address))

    def convert(self, tok, who, n, secret=None, **more):
        return self.lattice("lattice-convert", who, "ConfidentialMPTConvert", secret, opts=("--with-key",) if secret else (),
                            MPTokenIssuanceID=tok["iss"], MPTAmount=str(n), **more)

    def merge(self, tok, who):
        return self.lattice("lattice-merge", who, "ConfidentialMPTMergeInbox", MPTokenIssuanceID=tok["iss"])

    def refresh(self, tok, who):
        return self.lattice("lattice-refresh", who, "ConfidentialMPTMergeInbox", tok["keys"][who.label], entries=(
            self.validated(tok, who), self.node("validated", mpt_issuance=tok["iss"])), MPTokenIssuanceID=tok["iss"])

    def back(self, tok, who, n):
        return self.lattice("lattice-convert-back", who, "ConfidentialMPTConvertBack", tok["keys"][who.label], entries=(
            self.validated(tok, who),), MPTokenIssuanceID=tok["iss"], MPTAmount=str(n))

    def give(self, tok, a, b, n, ledger="validated"):
        return self.send(tok["iss"], a, b, n, ledger, tok["keys"][a.label])

    def claw(self, tok, holder, ledger="validated", **more):
        i = tok["issuer"]
        if tok.get("ec"):
            return self.ec_claw(tok, holder, ledger, **more)
        return self.lattice("lattice-clawback", i, "ConfidentialMPTClawback", tok["keys"][i.label], entries=(
            self.mptoken(tok, holder, ledger),), MPTokenIssuanceID=tok["iss"], Holder=holder.address, **more)

    # the elliptic-curve forms (mpt-crypto, by the lab's driver)

    def ec_key(self, tok):
        tok["ec"], tok["drv"], tok["dlk"] = True, Driver(self.a.driver), threading.Lock()
        tok["ipub"] = tok["drv"](f"P {secrets.randbelow(2 ** 250) + 1:064x}")
        self.setup(f"{tok['issuer'].label}: the EC issuer key", self.tx(
            "MPTokenIssuanceSet", tok["issuer"], MPTokenIssuanceID=tok["iss"], IssuerEncryptionKey=tok["ipub"]))

    def ec_convert(self, tok, who, n, first=False):
        with tok["dlk"]:
            r = secrets.randbelow(2 ** 250) + 1
            more, seq = {}, self.net.seq(who.address)
            if first:
                x = secrets.randbelow(2 ** 250) + 1
                d = Driver(self.a.driver)   # a process holds one key
                try:
                    tok["hpub"] = d(f"P {x:064x}")
                    ctx = d(f"C {account_id(who.address).hex()} {tok['iss']} {seq}")
                    need(ctx.lower() == zkp_context(85, who.address, tok["iss"], seq, who.address), "our context hash is mpt-crypto's")
                    more = {"HolderEncryptionKey": tok["hpub"], "ZKProof": d(f"S {ctx}")}
                finally:
                    d.close()
            h, i = (tok["drv"](f"E {n} {p} {r:064x}") for p in (tok["hpub"], tok["ipub"]))
        return self.tx("ConfidentialMPTConvert", who, fee=self.base_fee * 10, MPTokenIssuanceID=tok["iss"], MPTAmount=str(n),
                       HolderEncryptedAmount=h, IssuerEncryptedAmount=i, BlindingFactor=f"{r:064X}", Sequence=seq, **more)

    def ec_claw(self, tok, holder, ledger, **more):
        i = tok["issuer"]
        seq = more.pop("Sequence", None) or self.net.seq(i.address)
        mirror = self.mptoken(tok, holder, ledger)["IssuerEncryptedBalance"]
        with tok["dlk"]:
            n = tok["drv"](f"D {mirror} 5000")
            proof = tok["drv"](f"F {n} {mirror} {zkp_context(89, i.address, tok['iss'], seq, holder.address)}")
        return self.tx("ConfidentialMPTClawback", i, fee=self.base_fee * 10, MPTokenIssuanceID=tok["iss"],
                       Holder=holder.address, MPTAmount=n, ZKProof=proof, Sequence=seq, **more)

    def ec_holder(self, tok, who, public, conf):
        self.setup(f"{who.label} authorizes", self.tx("MPTokenAuthorize", who, MPTokenIssuanceID=tok["iss"]))
        self.setup(f"the issuer pays {who.label} {public}", self.pay(tok, who, public))
        self.setup(f"{who.label} registers an EC key and converts {conf}", self.ec_convert(tok, who, conf, first=True))

    def add(self, tok, who, n):
        return self.ec_convert(tok, who, n) if tok.get("ec") else self.convert(tok, who, n)

    # -- races: many transactions at once, each followed to its final result

    def put(self, what, signed):
        r = self.net.rpc("submit", tx_blob=signed["tx_blob"])
        t = signed.get("tx_json") or {}
        return {"what": what, "tx_type": t.get("TransactionType"), "hash": (signed.get("hash") or t.get("hash") or "").upper(),
                "submit": r.get("engine_result") or r.get("error"), "lls": t.get("LastLedgerSequence")}

    def follow(self, *txs):
        for t in txs:
            v = self.net.wait_tx(t["hash"], t["lls"])
            t["final"] = v and v["meta"]["TransactionResult"]
            t["at"] = v and [v["ledger_index"], v["meta"]["TransactionIndex"]]

    def record(self, kind, tok, txs, **more):
        rec = dict({"kind": kind, "token": tok["issuer"].label, "txs": txs}, **more)
        with self.lk:
            self.races.append(rec)
        return rec

    def ready(self, tok, h):
        """A confidential balance above 0 in the validated ledger, and room on the counter of adds."""
        m = self.validated(tok, h)
        if m.get("ConfidentialAdds", 0) >= 17:
            self.setup(f"{h.label} refreshes", self.refresh(tok, h))
        if tok.get("ec"):
            with tok["dlk"]:
                empty = tok["drv"](f"D {m['IssuerEncryptedBalance']} 5000") == "0"
        else:
            empty = m.get("ConfidentialAdds", 0) == 0   # a clawback leaves 0
        if empty:
            self.setup(f"{h.label} converts 5", self.add(tok, h, 5))

    def race(self, tok, n, helpers=()):
        """The clawback and the holder's Convert (and one Send from each helper) at once, the clawback submitted first in every
        other race."""
        h = tok["holder"]
        self.ready(tok, h)
        base = self.net.validated()
        claw = self.claw(tok, h)
        others = [("Convert", self.add(tok, h, 1))] + [(f"Send {a.label}", self.give(tok, a, h, 1)) for a in helpers]
        txs = []
        if n % 2 == 0:
            txs.append(self.put("clawback", claw))
        txs += [self.put(w, s) for w, s in others]
        if n % 2:
            txs.append(self.put("clawback", claw))
        self.follow(*txs)
        c = next(t for t in txs if t["what"] == "clawback")
        first = [t for t in txs if t is not c and t["final"] == "tesSUCCESS" and c["at"] and t["at"] < c["at"]]
        want = "tecBAD_PROOF" if first else "tesSUCCESS"
        self.record(f"race-{len(others)}", tok, txs, proof_ledger_at_least=base, clawback_submitted_first=n % 2 == 0,
                    applied_before_it=len(first), clawback=c["final"], by_order=want, order_rule=c["final"] == want,
                    all_final=all(t["final"] for t in txs))

    def busy(self, tok, stop, sent):
        h, seq = tok["holder"], None
        while not stop.is_set():
            try:
                m = self.mptoken(tok, h, "current")
                if not tok.get("ec") and m.get("ConfidentialAdds", 0) >= 20:
                    s, what = self.refresh(tok, h), "refresh"
                else:
                    s, what = self.add(tok, h, 1), "Convert"
                sent.append(self.put(what, s))
            except Fail as e:   # a refresh made from a ledger that another Convert overtook, a balance read between two ledgers
                sent.append({"what": f"not made: {str(e)[:80]}"})
            stop.wait(1.5)

    def against_busy(self, tok, locked):
        h = tok["holder"]
        self.ready(tok, h)
        stop, sent, tries = threading.Event(), [], []
        t = threading.Thread(target=self.busy, args=(tok, stop, sent), daemon=True)
        t.start()
        time.sleep(4)
        t0, extra = time.time(), []
        try:
            if locked:
                extra.append(self.put("lock", self.lock(tok, h)))
                self.follow(*extra)
                need(extra[0]["final"] == "tesSUCCESS", "the lock applies")
            while len(tries) < 40:
                c = self.put("clawback", self.claw(tok, h))
                self.follow(c)
                tries.append(c)
                if c["final"] == "tesSUCCESS":
                    break
        finally:
            stop.set()
            t.join()
        real = [x for x in sent if x.get("hash")]
        self.follow(*real)
        if locked:
            u = self.put("unlock", self.lock(tok, h, UNLOCK))
            self.follow(u)
            extra.append(u)
        self.record("lock" if locked else "busy", tok, extra + tries + real, tries=len(tries),
                    applied=tries[-1]["final"] == "tesSUCCESS", seconds=round(time.time() - t0, 1),
                    not_made=[x["what"] for x in sent if not x.get("hash")])

    def two(self, tok, n):
        h, i = tok["holder"], tok["issuer"]
        self.ready(tok, h)
        seq = self.net.seq(i.address)
        a = self.claw(tok, h, "validated", Sequence=seq)
        conv = self.put("Convert", self.add(tok, h, 1))
        b = self.claw(tok, h, "current", Sequence=seq + 1)
        txs = [conv, self.put("clawback, the validated mirror", a), self.put("clawback, the open ledger's mirror", b)]
        self.follow(*txs)
        ok = [t["final"] for t in txs[1:]].count("tesSUCCESS")
        self.record("two", tok, txs, applied=ok, in_order=sorted(range(3), key=lambda k: txs[k]["at"] or [0, 0]))

    def each(self, toks, fn, rounds, what=""):
        """`rounds` of fn on each token, the tokens in parallel: each has its own issuer and holder, so the pairs are apart."""
        with ThreadPoolExecutor(len(toks)) as ex:
            for f in [ex.submit(lambda t=t: [fn(t, n) for n in range(rounds)]) for t in toks]:
                f.result()
        self.check_abort()
        self.save()
        self.log(f"   {what}: {rounds} rounds on {len(toks)} tokens done; {len(self.races)} records")

    def summary(self):
        s = {}
        for r in self.races:
            k = s.setdefault(r["kind"], {"n": 0})
            k["n"] += 1
            if r["kind"].startswith("race"):
                k["applied"] = k.get("applied", 0) + (r["clawback"] == "tesSUCCESS")
                k["order_rule_broken"] = k.get("order_rule_broken", 0) + (not r["order_rule"])
            elif r["kind"] == "two":
                k.setdefault("applied_per_pair", []).append(r["applied"])
            else:
                k.setdefault("tries", []).append(r["tries"] if r["applied"] else -r["tries"])
        self.notes["summary"] = s
        for k, v in s.items():
            self.log(f"== {k}: {json.dumps(v)}")


PAIRS = 10


def tokens(d, ec):
    """PAIRS tokens, each with its own issuer and holder; on the lattice network three more accounts each that can send."""
    names = [[f"I{k}", f"H{k}"] + ([] if ec else [f"A{k}{x}" for x in "abc"]) for k in range(PAIRS)]
    with ThreadPoolExecutor(8) as ex:
        ac = [list(ex.map(lambda _: Acct(d.ref, "secp256k1"), g)) for g in names]
    for g, n in zip(ac, names):
        for a, x in zip(g, n):
            d.name(a, x)
    everyone = [a for g in ac for a in g]
    for k in range(0, len(everyone), 10):
        d.fund(everyone[k:k + 10], drops=1_000_000_000)

    def make(g):
        tok = d.token(g[0], CAN_LOCK | CAN_TRANSFER | CAN_CLAWBACK | CAN_CONF)
        tok["holder"], tok["helpers"] = g[1], g[2:]
        if ec:
            d.ec_key(tok)
            d.ec_holder(tok, g[1], 100_000, 10)
        else:
            d.lt_key(tok)
            with ThreadPoolExecutor(1) as one:   # the issuer signs one at a time
                list(one.map(lambda a: d.lt_holder(tok, a, 100_000 if a is g[1] else 1_000, 10 if a is g[1] else 100), g[1:]))
            d.let(g[1], *g[2:])
        return tok
    with ThreadPoolExecutor(PAIRS) as ex:
        return list(ex.map(make, ac))


def run_C(d):
    I, H, S = (d.name(Acct(d.ref, "secp256k1"), n) for n in ("I", "H", "S"))
    d.fund([I, H, S], drops=1_000_000_000)
    T = d.token(I, CAN_LOCK | CAN_TRANSFER | CAN_CLAWBACK | CAN_CONF)
    d.lt_key(T)
    d.lt_holder(T, H, 10_000, 50)
    d.lt_holder(T, S, 1_000, 200)
    d.let(H, S, I)
    d.let(S, H)

    def prep():
        if int(d.validated(T, H).get("ConfidentialAdds", 0)) > 15 or not d.fresh:
            d.setup("H converts 20", d.convert(T, H, 20))
            d.setup("H merges", d.merge(T, H))
            d.fresh = True
    d.fresh = True
    d.one("B1", d.claw(T, H))
    d.fresh = False
    between = [("S1", "Convert 1", lambda: d.convert(T, H, 1)), ("S2", "Convert 0", lambda: d.convert(T, H, 0)),
               ("S3", "ConvertBack 1", lambda: d.back(T, H, 1)), ("S4", "Send 1 by H", lambda: d.give(T, H, S, 1)),
               ("S5", "Send 1 to H", lambda: d.give(T, S, H, 1)), ("S6", "a refresh", lambda: d.refresh(T, H)),
               ("S7", "a plain MergeInbox", lambda: d.merge(T, H)), ("S8", "a public Payment of 5", None),
               ("S9", "the lock", None)]
    for rid, what, make in between:
        prep()
        if make:
            c = d.claw(T, H)
            d.setup(f"between the proof and {rid}: {what}", make())
        else:   # by the issuer itself: its next sequence is the clawback's
            seq = d.net.seq(I.address)
            c = d.claw(T, H, Sequence=seq + 1)
            d.setup(f"between the proof and {rid}: {what}", d.pay(T, H, 5) if rid == "S8" else d.lock(T, H))
        r = d.one(rid, c)
        d.fresh = r["xrpld"]["final"] != "tesSUCCESS"   # a clawback that applied leaves nothing for the next row
    d.setup("the issuer unlocks H", d.lock(T, H, UNLOCK))
    prep()
    c = d.claw(T, H, Sequence=d.net.seq(I.address) + 1)
    d.one("K0", d.lock(T, H))
    d.one("K1", d.convert(T, H, 1))
    d.one("K2", d.convert(T, H, 0))
    d.one("K3", d.back(T, H, 1))
    d.one("K4", d.give(T, H, S, 1))
    d.one("K5", d.give(T, S, H, 1))
    d.one("K6", d.merge(T, H))
    d.one("K7", d.refresh(T, H))
    d.one("K8", c)
    d.setup("the issuer unlocks H", d.lock(T, H, UNLOCK))
    d.fresh = False
    prep()
    d.one("G0", d.lock(T))
    d.one("G1", d.convert(T, H, 1))
    d.one("G2", d.claw(T, H))
    d.setup("the issuer unlocks the issuance", d.lock(T, None, UNLOCK))

    N = d.token(I, CAN_TRANSFER | CAN_CLAWBACK | CAN_CONF)
    d.lt_key(N)
    d.lt_holder(N, H, 1_000, 50)
    d.one("N1", d.lock(N, H))
    c = d.claw(N, H)
    d.setup("between the proof and N2: Convert 1", d.convert(N, H, 1))
    d.one("N2", c)
    R = d.token(I, REQUIRE_AUTH | CAN_TRANSFER | CAN_CLAWBACK | CAN_CONF)
    R["auth"] = True
    d.lt_key(R)
    d.lt_holder(R, H, 1_000, 50)
    d.one("A1", d.tx("MPTokenAuthorize", I, Flags=UNAUTHORIZE, MPTokenIssuanceID=R["iss"], Holder=H.address))
    d.one("A2", d.convert(R, H, 1))
    d.one("A3", d.claw(R, H))

    toks = tokens(d, False)
    d.log(f"   {PAIRS} tokens ready")
    d.each(toks, lambda t, n: d.race(t, n), 12, "race-1")
    d.each(toks, lambda t, n: d.race(t, n, t["helpers"]), 12, "race-4")
    d.each(toks, lambda t, n: d.against_busy(t, False), 3, "busy")
    d.each(toks, lambda t, n: d.against_busy(t, True), 3, "lock")
    d.each(toks, d.two, 6, "two")


def run_E(d):
    I, H = (d.name(Acct(d.ref, "secp256k1"), n) for n in ("I", "H"))
    d.fund([I, H], drops=1_000_000_000)
    T = d.token(I, CAN_LOCK | CAN_TRANSFER | CAN_CLAWBACK | CAN_CONF)
    d.ec_key(T)
    d.ec_holder(T, H, 10_000, 50)
    d.one("EB1", d.claw(T, H))
    d.setup("H converts 20", d.add(T, H, 20))
    c = d.claw(T, H)
    d.setup("between the proof and ES1: Convert 1", d.add(T, H, 1))
    d.one("ES1", c)
    c = d.claw(T, H)
    d.setup("between the proof and ES7: MergeInbox", d.tx("ConfidentialMPTMergeInbox", H, fee=100, MPTokenIssuanceID=T["iss"]))
    d.one("ES7", c)
    d.setup("H converts 20", d.add(T, H, 20))
    d.one("EK0", d.lock(T, H))
    d.one("EK1", d.add(T, H, 1))
    d.one("EK8", d.claw(T, H))
    toks = tokens(d, True)
    d.log(f"   {PAIRS} tokens ready")
    d.each(toks, lambda t, n: d.race(t, n), 12, "race-1")
    d.each(toks, lambda t, n: d.against_busy(t, False), 3, "busy")
    d.each(toks, lambda t, n: d.against_busy(t, True), 3, "lock")
    d.each(toks, d.two, 6, "two")
    for t in [T, *toks]:
        t["drv"].close()


def run_U(d):
    I, H, P, J, K = (d.name(Acct(d.ref, "secp256k1"), n) for n in (
        "I (issuer)", "H (holder)", "P (pace)", "J (another issuer)", "K (its holder)"))
    net = d.net
    d.fund([I, H, P, J, K], drops=1_000_000_000)
    d.traffic(P)
    T = d.token(I, CAN_LOCK | CAN_TRANSFER | CAN_CLAWBACK | CAN_CONF)
    # EC keys whose secret the witness needs later: made here, not in ec_convert
    x_h = secrets.randbelow(2 ** 250) + 1
    d.ec_key(T)
    d.setup("H authorizes", d.tx("MPTokenAuthorize", H, MPTokenIssuanceID=T["iss"]))
    d.setup("the issuer pays H 1,000", d.pay(T, H, 1000))
    drv, seq = Driver(d.a.driver), net.seq(H.address)
    try:
        hpub = drv(f"P {x_h:064x}")
        proof = drv(f"S {drv(f'C {account_id(H.address).hex()} {T['iss']} {seq}')}")
        r = secrets.randbelow(2 ** 250) + 1
        hct, ict = drv(f"E 300 {hpub} {r:064x}"), drv(f"E 300 {T['ipub']} {r:064x}")
    finally:
        drv.close()
    d.setup("EC Convert H 300", d.tx("ConfidentialMPTConvert", H, fee=d.base_fee * 10, MPTokenIssuanceID=T["iss"],
                                     MPTAmount="300", HolderEncryptionKey=hpub, HolderEncryptedAmount=hct,
                                     IssuerEncryptedAmount=ict, BlindingFactor=f"{r:064X}", ZKProof=proof, Sequence=seq))
    staged = ["ConfidentialTransferLattice", "ConfidentialMPTMigration"]
    net.vote(staged)
    d.log("   voted: " + ", ".join(staged))
    need(d.wait_enabled(staged), "the vote did not enable them")

    # Another token, lattice from the start, its holder with 300: its proofs have the right form and the right amount.
    Q = d.token(J, CAN_LOCK | CAN_TRANSFER | CAN_CLAWBACK | CAN_CONF)
    d.lt_key(Q)
    d.lt_holder(Q, K, 1_000, 300)
    form = d.claw(Q, K)["tx_json"]["ZKProof"]
    back = d.back(Q, K, 1)["tx_json"]
    lt_claw = lambda: d.tx("ConfidentialMPTClawback", I, fee=350, MPTokenIssuanceID=T["iss"], Holder=H.address,  # noqa: E731
                           MPTAmount="300", ZKProof=form)
    d.one("U1", d.ec_claw(T, H, "validated"))
    d.one("U2", lt_claw())
    isecret, _ = d.key()
    T["keys"][I.label] = isecret
    d.one("U3", d.lattice("lattice-issuer-key", I, "MPTokenIssuanceSet", isecret, MPTokenIssuanceID=T["iss"]))
    d.one("U4", lt_claw())
    d.one("U5", d.convert(T, H, 1))
    d.one("U6", d.tx("ConfidentialMPTConvertBack", H, fee=int(back["Fee"]), MPTokenIssuanceID=T["iss"], MPTAmount="1",
                     ZKProof=back["ZKProof"]))
    d.one("U7", d.merge(T, H))
    d.one("U8", d.tx("Clawback", I, Holder=H.address, Amount=d.amount(T, 700)))
    d.notes["after_U8"] = {k: v for k, v in d.node("validated", mpt_issuance=T["iss"]).items() if "Outstanding" in k}

    hsecret, _ = d.key()

    def witness():
        inp = d.work_file("input")
        w = d.ref(["migrate-witness", json.dumps(d.fill({"TransactionType": "ConfidentialMPTMigrate", "MPTokenIssuanceID":
                                                         T["iss"]}, H, fee=350)), json.dumps(d.validated(T, H)),
                   json.dumps(d.node("validated", mpt_issuance=T["iss"])), "--out", inp],
                  stdin=json.dumps({"lattice_secret": hsecret, "ec_secret": f"{x_h:064x}", "spending": 0, "inbox": 300}))
        return inp, w

    def migrate(w, receipt):
        t = dict(w["tx_json"], LastLedgerSequence=net.current() + 20)
        t.pop("ZKProof", None)
        return d.ref(["migrate-sign", H.kt, json.dumps(t), "--receipt", receipt, "--register-proof", w["register_proof"],
                      "--mptoken", json.dumps(d.validated(T, H)), "--issuance",
                      json.dumps(d.node("validated", mpt_issuance=T["iss"]))], stdin=H.seed)
    inp, w = witness()
    subprocess.run(["shred", "-u", inp])
    junk = d.work_file("junk")
    with open(junk, "wb") as f:
        f.write(os.urandom(km.RECEIPT))
    d.one("U9", d.lock(T, H))
    d.one("U10", migrate(w, junk))
    d.one("U11", d.lock(T, H, UNLOCK))
    d.one("U12", d.tx("MPTokenIssuanceDestroy", I, MPTokenIssuanceID=T["iss"]))
    d.save()

    inp, w = witness()   # H's sequence moved: the genuine receipt is for this one, and H sends nothing until U13
    out, go = d.work_file("receipt"), os.path.join(d.a.dir, "prove-go")
    d.log("   the witness is made; waiting for prove-go")
    while not os.path.exists(go):
        d.check_abort()
        time.sleep(5)
    od.prove(d, [d.a.migrate_prove, inp, out], out)
    subprocess.run(["shred", "-u", inp])
    d.one("U13", migrate(w, out))
    T["keys"][H.label] = hsecret
    T["ec"] = False   # the token's balances are lattice ones from here
    d.one("U14", d.claw(T, H))
    d.notes["at_the_end"] = {k: v for k, v in d.node("validated", mpt_issuance=T["iss"]).items() if "Outstanding" in k}
    subprocess.run(["shred", "-u", out])
    T["drv"].close()


NO_LT = [a for a in AM if a != "ConfidentialTransferLattice"]
NETS = {
    "C": ("xrpld-compose-1221", 16500, [*AM, "ConfidentialMPTMigration"],
          [a for a in NOT_AM if a != "ConfidentialMPTMigration"], "pq_mempool_check_ov", []),
    "E": ("xrpld-compose-1221", 16550, NO_LT, [*NOT_AM, "ConfidentialTransferLattice"], "pq_mempool_check_ov", []),
    "U": ("xrpld-compose-1221-ourids", 16600, NO_LT, [*NOT_AM, "ConfidentialTransferLattice"], "pq_mempool_check_ov_lab",
          ["--lab-image-ids", ",".join(OUR_IDS)]),
}
WHAT = {"C": "clawing back a confidential balance, lattice keys", "E": "clawing back a confidential balance, EC keys",
        "U": "an issuer on a lattice key and a holder who did not migrate"}
RUNS = {"C": run_C, "E": run_E, "U": run_U}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--net", required=True, choices=sorted(NETS))
    for x in ("--dir", "--servers", "--r0home"):
        ap.add_argument(x, required=True)
    a = ap.parse_args()
    a.bin = os.path.join(a.dir, "bin")
    a.driver = os.path.join(a.bin, "ballot-proof-driver-km")
    a.migrate_prove = os.path.join(a.servers, "migrate-prove")
    a.r0path = os.path.join(a.r0home, "extensions/v3.2.0-cargo-risczero-x86_64-unknown-linux-gnu")
    server, base, amends, veto, check, lab = NETS[a.net]
    d = Clawback(a)
    d.nid, d.stop_pace = 24199, threading.Event()
    d.server_label = f"{server}: OUR merge of XRPLF's public branches (the key-moves drill's), not AlphaNet's build"
    d.image_ids, d.what = "ours (lab only)" if lab else "XRPLF's", WHAT[a.net]
    d.ref = Ref(os.path.join(a.bin, "pq_referee-7709245"), d.nid)
    d.net = net = Net(a.net, os.path.join(a.servers, server), d.nid, base, amends, veto, os.path.join(a.dir, "run", a.net), d.log)
    # Room for every transaction in the open ledger at the base fee: the queue is another drill's subject.
    net.more_config = ("[transaction_queue]", "minimum_txn_in_ledger = 1000", "")
    d.notes["transaction_queue"] = "minimum_txn_in_ledger = 1000 (the default is 32), so that nothing waits in the queue"
    d.notes["expected"], d.notes["rules"] = dict(ROWS), RULES
    d.notes["amendments"] = {"at_genesis": sorted(amends), "vetoed_at_genesis": veto}

    def on_term(*_):
        raise Fail("SIGTERM")
    signal.signal(signal.SIGTERM, on_term)
    errlog, engines, rc = open(os.path.join(d.out, "checker.stderr.log"), "w"), [], 0
    try:
        d.log(f"== net {a.net}: {d.what}; {d.server_label}")
        net.start(d.ref)
        d.watcher()
        need(net.wait_formed(), "the network did not form")
        d.notes["sockets_at_start"] = net.sockets()
        path = os.path.join(a.bin, check)
        d.overlay = Engine(path, net.rpc_port(1), d.nid, errlog, *lab, "--signing-authority", "on", "--in-flight", "overlay",
                           "--overlay-entries", "on")
        engines.append(d.overlay)
        d.alone = Engine(path, net.rpc_port(1), d.nid, errlog, *lab, "--signing-authority", "on", "--in-flight", "off")
        engines.append(d.alone)
        defs = net.rpc("server_definitions")
        d.codec = Codec(defs)
        d.base_fee, d.reserve_inc = net.fees()
        need(d.base_fee == 10, "the base fee is 10 drops")
        d.notes.update(build_version=net.info().get("build_version"), server_definitions_hash=defs.get("hash"),
                       checker_sha256=hashlib.sha256(open(path, "rb").read()).hexdigest(),
                       fees={"base_fee": d.base_fee, "reserve_inc": d.reserve_inc})
        RUNS[a.net](d)
        need(len(d.rows) == EXPECTED_ROWS[a.net], f"{len(d.rows)} rows of {EXPECTED_ROWS[a.net]}")
    except Fail as e:
        d.log(f"STOP: {e}")
        d.notes["stopped"], rc = str(e), 3
    except Exception as e:
        import traceback
        d.log(f"ERROR: {type(e).__name__}: {e}\n{traceback.format_exc()}")
        d.notes["error"], rc = f"{type(e).__name__}: {e}", 4
    finally:
        d.stop_traffic.set()
        lines = net.sockets()
        d.notes["sockets_at_end"], d.notes["sockets_outside_127_at_end"] = lines, Net.nonlocal_lines(lines)
        for e in engines:
            e.close()
        net.stop()
        work = os.path.join(d.out, "work")
        for f in os.listdir(work) if os.path.isdir(work) else []:
            subprocess.run(["shred", "-u", os.path.join(work, f)])
        d.summary()
        d.save()
        d.log(f"== net {a.net} done: {sum(1 for r in d.rows if r.get('match'))} of {len(d.rows)} rows as expected; exit {rc}")
    sys.exit(rc)


if __name__ == "__main__":
    main()
