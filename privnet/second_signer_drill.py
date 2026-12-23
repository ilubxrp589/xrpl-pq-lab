#!/usr/bin/env python3
"""second_signer_drill.py: who must be a transaction's second signer, on the types places_drill.py left out. On AlphaNet's
code nine transaction types take a CounterpartySignature. That drill signed one, LoanSet. This one signs the others, with
every algorithm: LoanTransfer (the other loan broker's owner), the Firewall's own types and the three that change who may sign
(the counterparty that the ledger's firewall names). On private networks of OUR merge of XRPLF's public branches, NOT
AlphaNet's build; our engine is branch pq/in-flight-tickets.

    second_signer_drill.py --net LT|FW|FL|LT0|FW0|FL0 --dir <drill dir> --servers <xrpld builds> --r0home <RISC0_HOME>

LT  LoanTransfer. FW  the Firewall, with AlphaNet's amendments (FirewallLimits off). FL  the same with FirewallLimits on.
Until 2026-12-23 our engine refused these: it knew neither the types' numbers nor that a SetRegularKey, a SignerListSet and a
DelegateSet may carry this field. LT0, FW0, FL0  the same rows and the same expected results with that engine (its commit
da4d456f), run after the others, to see that the drill finds it.

Expected, written before the run: ROWS. The rules, read in xrpld's code:
  - the second signature is judged as a sender's is (its key, regular key, signer list), for the account that must sign;
  - LoanTransfer: that is the owner of the broker the sender does not own, or the Counterparty when one is named;
  - the Firewall: it is the Counterparty in the ledger, never one the transaction names;
  - a check that takes the fee (a tec) comes before it in the Firewall's own types;
  - each second signer adds a base fee.
Two rows are held by our engine though xrpld applies them (LP, FP): who must sign was changed a moment before, by a
transaction no validated ledger holds yet. Held is not a refusal: it says "not yet", and why.
"""
import json, os, sys, time

import clawback_drill as cd
import keymoves_drill as km
from keymoves_drill import Acct, NOT_AM, Ref, need

KTS = (("secp", "secp256k1", "secp256k1"), ("ed", "ed25519", "Ed25519"), ("m44", "dilithium", "ML-DSA-44"),
       ("m65", "ml-dsa-65", "ML-DSA-65"), ("fal", "falcon", "Falcon-512"), ("slh", "sphincs", "SLH-DSA-128s"),
       ("shr", "shrincs", "SHRINCS"), ("uov", "uov", "UOV by reference"))
NEXT = {KTS[i][0]: KTS[(i + 1) % len(KTS)][0] for i in range(len(KTS))}
NAME = {k: n for k, _, n in KTS}
NET = (sys.argv[sys.argv.index("--net") + 1] if "--net" in sys.argv else "").rstrip("0")
FEE = 1000
OK = cd.od.OK
CHANGED = ("invalidTransaction", None, "Invalid", None, ())
final = lambda code: (code, None, "Invalid:" + code, None, ())  # noqa: E731
held = lambda code: (code, None, "Held:" + code, None, ())  # noqa: E731
taken = lambda code: (code, code, "Valid", None, ())  # noqa: E731  (applied: it takes the fee and does nothing else)
STRANGER, BLOCKED = final("tefBAD_AUTH"), final("tefFIREWALL_BLOCK")

TABLE = {"LT": {}, "FW": {}, "FL": {}}
for k, n in NAME.items():
    x = NAME[NEXT[k]]
    TABLE["LT"].update({
        f"LX-{k}": (f"B sells the loan to the {n} account; another account signs, {x}", STRANGER),
        f"LC-{k}": (f"the fee is changed after the {n} account signed", CHANGED),
        f"LT-{k}": (f"B sells the loan, the buyer signs with {n}", OK),
        f"LS-{k}": (f"the {n} account sells it back, B signs", OK),
        f"LM-{k}": (f"B sells it to ONE, whose signer list signs: {n}", OK),
        f"LN-{k}": (f"B buys it back, ONE's signer list signs: {n}", OK)})
    TABLE["FW"].update({
        f"FC-{k}": (f"a new firewall, its counterparty's key is {n}", OK),
        f"RN-{k}": ("SetRegularKey, nobody else signs", BLOCKED),
        f"RX-{k}": (f"SetRegularKey, another account signs, {x}", STRANGER),
        f"RK-{k}": (f"SetRegularKey, the counterparty signs with {n}", OK),
        f"SL-{k}": (f"SignerListSet, the counterparty signs with {n}", OK),
        f"WX-{k}": (f"WithdrawPreauth, another account signs, {x}", STRANGER),
        f"WP-{k}": (f"WithdrawPreauth, the counterparty signs with {n}", OK),
        f"FX-{k}": (f"FirewallSet (MaxFee), another account signs, {x}", STRANGER),
        f"FK-{k}": (f"FirewallSet, the fee is changed after the counterparty signed with {n}", CHANGED),
        f"FS-{k}": (f"FirewallSet (MaxFee), the counterparty signs with {n}", OK),
        f"DX-{k}": (f"FirewallDelete, another account signs, {x}", STRANGER),
        f"FD-{k}": (f"FirewallDelete, the counterparty signs with {n}", OK),
        f"FM-{k}": (f"FirewallSet, the counterparty's signer list signs: {n}", OK)})
    TABLE["FL"].update({
        f"GC-{k}": (f"FirewallSet hands over to the {n} account, the counterparty before it signs", OK),
        f"GN-{k}": ("DelegateSet grants a permission, nobody else signs", BLOCKED),
        f"GX-{k}": (f"DelegateSet, another account signs, {x}", STRANGER),
        f"GK-{k}": (f"DelegateSet, the counterparty signs with {n}", OK),
        f"MX-{k}": (f"FirewallLimitSet raises a limit, another account signs, {x}", STRANGER),
        f"MK-{k}": (f"FirewallLimitSet raises a limit, the counterparty signs with {n}", OK)})
TABLE["LT"].update({
    "LT-all": ("B sells the loan to ALL, whose list of all eight algorithms signs, all needed", OK),
    "LN-all": ("B buys it back, the same list signs", OK),
    "L1": ("seven of the eight sign", final("tefBAD_QUORUM")),
    "L2": ("nobody else signs", taken("tecNO_PERMISSION")),
    "L3": ("a third account is named, and signs", taken("tecNO_PERMISSION")),
    "L4": ("a third account sends, the seller signs", taken("tecNO_PERMISSION")),
    "L5": ("a loan that does not exist, nobody named", held("temBAD_SIGNER")),
    "L6": ("the buyer is named, and signs", OK),
    "LPa": ("the loan moves on to the Ed25519 account", OK),
    "LP": ("at once the ML-DSA-44 account buys it, the Ed25519 account signs as the seller",
           ("tesSUCCESS", "tesSUCCESS", "Held:tefBAD_AUTH", None, ("LoanTransfer",)))})
TABLE["FW"].update({
    "N1": ("no firewall: SetRegularKey, a stranger signs second (nobody had to)", OK),
    "N2": ("no firewall: FirewallDelete, a stranger signs", taken("tecNO_TARGET")),
    "N3": ("no firewall: WithdrawPreauth, a stranger signs", taken("tecNO_TARGET")),
    "FC-all": ("a new firewall, its counterparty is ALL", OK),
    "FS-all": ("FirewallSet, ALL's list of all eight algorithms signs, all needed", OK),
    "A1": ("seven of the eight sign", final("tefBAD_QUORUM")),
    "A2": ("all eight sign, a drop less than nine base fees", held("telINSUF_FEE_P")),
    "FD-all": ("FirewallDelete, all eight sign, the fee exactly", OK),
    "FC-H": ("a new firewall, its counterparty's key is secp256k1", OK),
    "H1": ("FirewallSet names a new counterparty, which signs for itself", STRANGER),
    "H2": ("the same, the old counterparty signs", OK),
    "H3": ("a change, the old counterparty signs", STRANGER),
    "H4": ("FirewallSet, nobody else signs", final("temBAD_SIGNER")),
    "H5": ("WithdrawPreauth of an account that does not exist, a stranger signs", taken("tecNO_TARGET")),
    "H6": ("the counterparty's regular key signs", OK),
    "H7": ("the counterparty's disabled master key signs", final("tefMASTER_DISABLED")),
    "FPa": ("FirewallSet hands over to another account", OK),
    "FP": ("at once that account signs a FirewallDelete", ("tesSUCCESS", "tesSUCCESS", "Held:tefBAD_AUTH", None, ("FirewallSet",))),
    "F1": ("SetRegularKey with its free key: a second signature costs one base fee, a drop short", held("telINSUF_FEE_P")),
    "F2": ("the same with the fee exactly", OK)})
TABLE["FL"].update({
    "FC-0": ("a new firewall, its counterparty's key is secp256k1", OK),
    "M0": ("the first limit, 5 XRP an hour, nobody else signs", OK),
    "T1": ("the limit lowered, nobody else signs", OK),
    "T2": ("the limit raised, nobody else signs (our engine: it does not decide this)", ("temBAD_SIGNER", None, "Valid", None, ())),
    "T3": ("the permissions taken back, nobody else signs", OK),
    "T4": ("FirewallSet: unlisted assets refused, nobody else signs", OK),
    "T5": ("the same with another change", final("temBAD_SIGNER")),
    "T6": ("a limit on an asset without a line, a stranger signs", taken("tecNO_LINE"))})

cd.ROWS.clear()
cd.ROWS.update(TABLE.get(NET) or {})
cd.od.ROWS.update(cd.ROWS)
cd.RULES.clear()
cd.RULES.update({"loan": "after every LoanTransfer that applies the Loan's LoanBrokerID is the buyer's"} if NET == "LT" else {
    "firewall": "after every FirewallSet that applies, the ledger's firewall names the counterparty expected"})


def created(t, kind):
    return [n["CreatedNode"] for n in t["meta"]["AffectedNodes"] if n.get("CreatedNode", {}).get("LedgerEntryType") == kind]


class Cast:
    """The accounts, and how a transaction gets its second signature."""

    def __init__(self, d, *names):
        d.ref = Ref(os.path.join(d.a.bin, "pq_referee-cosign"), d.nid)
        self.d = d
        self.K = {k: d.name(Acct(d.ref, kt), f"{k} ({n})") for k, kt, n in KTS}
        self.ONE, self.ALL = (d.name(Acct(d.ref, "secp256k1"), n) for n in ("ONE (list, quorum 1)", "ALL (list, quorum 8)"))
        self.more = [d.name(Acct(d.ref, "secp256k1"), n) for n in names]
        P = d.name(Acct(d.ref, "secp256k1"), "P (pace)")
        d.fund([*self.K.values(), self.ONE, self.ALL, P, *self.more])
        d.traffic(P)
        U = self.K["uov"]
        d.setup("the UOV key, published", d.ref(["uov-pqkeyset-a", U.seed, json.dumps(
            d.fill({"TransactionType": "PQKeySet"}, U, fee=d.base_fee + 50_000))]))
        self.members = [{"SignerEntry": {"Account": a.address, "SignerWeight": 1}}
                        for a in sorted(self.K.values(), key=lambda a: km.account_id(a.address))]
        for a, q in ((self.ONE, 1), (self.ALL, len(self.members))):
            d.setup(f"SignerListSet {a.label}", d.tx("SignerListSet", a, fee=FEE, SignerQuorum=q, SignerEntries=self.members))

    def second(self, tx, sender, by, multi=False, fee=FEE, change=None):
        """`tx` with its CounterpartySignature by `by` (a list when `multi`), then its sender's signature."""
        t = self.d.fill(tx, sender, fee=fee)
        t["SigningPubKey"] = sender.reference if sender.kt == "uov" else sender.public_key
        spec = [f"{a.seed}:{a.kt}:{'ref' if a.kt == 'uov' else 'key'}" for a in by]
        t = self.d.ref(["cosign", "counterparty", json.dumps(t), *(["--multi"] if multi else []), *spec])["tx_json"]
        return self.d.sign(dict(t, **(change or {})), sender)

    def together(self, jobs):
        """Setup transactions of different accounts, submitted at once, then awaited: their results in order."""
        d, sent = self.d, []
        for what, signed in jobs:
            d.setup(what, signed, wait=False)
            tj = signed["tx_json"]
            sent.append((what, (signed.get("hash") or tj["hash"]).upper(), tj.get("LastLedgerSequence")))
        out = []
        for what, h, lls in sent:
            t = d.net.wait_tx(h, lls)
            need(t and t["meta"]["TransactionResult"] == "tesSUCCESS", f"setup {what}: {t and t['meta']['TransactionResult']}")
            out.append(t)
        return out


def run_LT(d):
    c = Cast(d, "B (the seller)", "W (the borrower)", "X (a third account)")
    B, W, X = c.more
    owners = {"B": B, "ONE": c.ONE, "ALL": c.ALL, **c.K}
    opens = km.now_ripple() + 75
    v = c.together([(f"VaultCreate {n}", d.tx("VaultCreate", a, fee=d.reserve_inc, Asset={"currency": "XRP"}, VaultKind=1,
                                              SubscriptionDate=opens, RedemptionDate=opens + 365 * 86400)) for n, a in owners.items()])
    vault = {n: created(t, "Vault")[0]["LedgerIndex"] for n, t in zip(owners, v)}
    c.together([(f"VaultDeposit {n}", d.tx("VaultDeposit", a, fee=FEE, VaultID=vault[n], Amount="1000000000")) for n, a in owners.items()])
    b = c.together([(f"LoanBrokerSet {n}", d.tx("LoanBrokerSet", a, fee=FEE, VaultID=vault[n])) for n, a in owners.items()])
    broker = {n: created(t, "LoanBroker")[0]["LedgerIndex"] for n, t in zip(owners, b)}
    while d.net.rpc("ledger", ledger_index="validated")["ledger"]["close_time"] <= opens:
        d.check_abort()
        time.sleep(1)
    t = d.setup("B lends W 1 XRP, ten payments a day apart", c.second(
        {"TransactionType": "LoanSet", "Counterparty": W.address, "LoanBrokerID": broker["B"], "PrincipalRequested": "1000000",
         "PaymentTotal": 10, "PaymentInterval": 86400}, B, [W]))
    loan = created(t, "Loan")[0]["LedgerIndex"]
    d.notes.update(brokers=broker, loan=loan)

    move = lambda to, **more: dict({"TransactionType": "LoanTransfer", "LoanID": loan, "LoanBrokerID": broker[to]}, **more)  # noqa: E731

    def at(rid, r, to):
        if r["xrpld"]["final"] == "tesSUCCESS":
            now = d.net.rpc("ledger_entry", index=loan, ledger_index=r["xrpld"]["ledger_index"])["node"]["LoanBrokerID"]
            need(now == broker[to], f"{rid}: the loan is with {to}'s broker")
            d.notes["loan_moves"] = d.notes.get("loan_moves", 0) + 1

    def go(rid, to, sender, by, multi=False, **o):
        at(rid, d.one(rid, c.second(move(to), sender, by, multi, **o)), to)

    for k, a in c.K.items():
        go(f"LX-{k}", k, B, [c.K[NEXT[k]]])
        go(f"LC-{k}", k, B, [a], change={"Fee": str(FEE + 1)})
        go(f"LT-{k}", k, B, [a])
        go(f"LS-{k}", "B", a, [B])
        go(f"LM-{k}", "ONE", B, [a], True)
        go(f"LN-{k}", "B", B, [a], True)
    every = list(c.K.values())
    go("L1", "ALL", B, every[:7], True)
    go("LT-all", "ALL", B, every, True)
    go("LN-all", "B", B, every, True)
    d.one("L2", d.tx("LoanTransfer", B, fee=FEE, LoanID=loan, LoanBrokerID=broker["ed"]))
    d.one("L3", c.second(move("ed", Counterparty=X.address), B, [X]))
    d.one("L4", c.second(move("ed"), X, [B]))
    d.one("L5", c.second(dict(move("ed"), LoanID="AB" * 32), B, [c.K["ed"]]))
    at("L6", d.one("L6", c.second(move("m44", Counterparty=c.K["m44"].address), B, [c.K["m44"]])), "m44")
    d.setup("the loan back to B", c.second(move("B"), B, [c.K["m44"]]))
    d.pair("LPa", lambda: c.second(move("ed"), B, [c.K["ed"]]), "LP", lambda: c.second(move("m44"), c.K["m44"], [c.K["ed"]]))
    d.save()


def firewall_index(a):
    import hashlib
    return hashlib.sha512(b"\0U" + km.account_id(a.address)).hexdigest()[:64].upper()


class Wall:
    """F's firewall, and each transaction it asks a second signature for."""

    def __init__(self, d, c, F, backup, target):
        self.d, self.c, self.F, self.backup, self.target, self.id, self.tag = d, c, F, backup, target, firewall_index(F), 0

    def create(self, rid, counterparty):
        r = self.d.one(rid, self.d.tx("FirewallSet", self.F, fee=FEE, Counterparty=counterparty.address, Backup=self.backup.address))
        self.names(rid, r, counterparty)

    def names(self, rid, r, who):
        if r["xrpld"]["final"] == "tesSUCCESS":
            n = self.d.net.rpc("ledger_entry", index=self.id, ledger_index=r["xrpld"]["ledger_index"])["node"]
            need(n["Counterparty"] == who.address, f"{rid}: the ledger's firewall names {who.label}")
            self.d.notes["firewall_reads"] = self.d.notes.get("firewall_reads", 0) + 1

    def fields(self, kind, **more):
        self.tag += 1
        return dict({"FirewallSet": lambda: {"FirewallID": self.id, "MaxFee": str(1_000_000 + self.tag)},
                     "FirewallDelete": lambda: {"FirewallID": self.id},
                     "WithdrawPreauth": lambda: {"FirewallID": self.id, "Authorize": self.target.address, "DestinationTag": self.tag},
                     "SetRegularKey": lambda: {"RegularKey": self.target.address},
                     "SignerListSet": lambda: {"SignerQuorum": 1 + self.tag % 8, "SignerEntries": self.c.members},
                     "DelegateSet": lambda: {"Authorize": self.target.address,
                                             "Permissions": [{"Permission": {"PermissionValue": more.pop("grant")}}]},
                     "FirewallLimitSet": lambda: {"Asset": {"currency": "XRP"}, "LimitAmount": more.pop("limit"), "Period": 3600}}[
                         kind](), TransactionType=kind, **more)

    def alone(self, rid, kind, **more):
        t = self.fields(kind, **more)
        return self.d.one(rid, self.d.tx(t.pop("TransactionType"), self.F, fee=FEE, **t))

    def by(self, rid, kind, signers, multi=False, fee=FEE, change=None, **more):
        return self.d.one(rid, self.c.second(self.fields(kind, **more), self.F, signers, multi, fee, change))


def run_FW(d):
    c = Cast(d, "F (behind the firewall)", "BK (its backup)", "T (a target)", "X (a stranger)", "R (a regular key)", "Z (new, no key change yet)")
    F, BK, T, X, R, Z = c.more
    w = Wall(d, c, F, BK, T)
    w.by("N1", "SetRegularKey", [X])
    w.by("N2", "FirewallDelete", [X])
    w.by("N3", "WithdrawPreauth", [X])
    for k, a in c.K.items():
        other = [c.K[NEXT[k]]]
        w.create(f"FC-{k}", a)
        w.alone(f"RN-{k}", "SetRegularKey")
        w.by(f"RX-{k}", "SetRegularKey", other)
        w.by(f"RK-{k}", "SetRegularKey", [a])
        w.by(f"SL-{k}", "SignerListSet", [a])
        w.by(f"WX-{k}", "WithdrawPreauth", other)
        w.by(f"WP-{k}", "WithdrawPreauth", [a])
        w.by(f"FX-{k}", "FirewallSet", other)
        w.by(f"FK-{k}", "FirewallSet", [a], change={"Fee": str(FEE + 1)})
        w.names(f"FS-{k}", w.by(f"FS-{k}", "FirewallSet", [a]), a)
        w.by(f"DX-{k}", "FirewallDelete", other)
        w.by(f"FD-{k}", "FirewallDelete", [a])
    every = list(c.K.values())
    d.setup("a firewall whose counterparty is ONE", d.tx("FirewallSet", F, fee=FEE, Counterparty=c.ONE.address, Backup=BK.address))
    for k, a in c.K.items():
        w.names(f"FM-{k}", w.by(f"FM-{k}", "FirewallSet", [a], True), c.ONE)
    d.setup("it is deleted", c.second(w.fields("FirewallDelete"), F, [every[0]], True))
    w.create("FC-all", c.ALL)
    w.names("FS-all", w.by("FS-all", "FirewallSet", every, True), c.ALL)
    w.by("A1", "FirewallSet", every[:7], True)
    w.by("A2", "FirewallDelete", every, True, fee=9 * d.base_fee - 1)
    w.by("FD-all", "FirewallDelete", every, True, fee=9 * d.base_fee)

    old, new = c.K["secp"], c.K["m65"]
    w.create("FC-H", old)
    hand = lambda to: {"Counterparty": to.address}  # noqa: E731
    w.by("H1", "FirewallSet", [new], **hand(new))
    w.names("H2", w.by("H2", "FirewallSet", [old], **hand(new)), new)
    w.by("H3", "FirewallSet", [old])
    w.alone("H4", "FirewallSet")
    nobody = d.name(Acct(d.ref, "secp256k1"), "nobody (no account)")
    w.by("H5", "WithdrawPreauth", [X], Authorize=nobody.address)
    d.setup("the counterparty's regular key is R", d.tx("SetRegularKey", new, fee=FEE, RegularKey=R.address))
    w.by("H6", "FirewallSet", [R])
    d.setup("it disables its master key", d.tx("AccountSet", new, fee=FEE, SetFlag=4))
    w.by("H7", "FirewallSet", [new])
    heir = c.K["fal"]
    d.pair("FPa", lambda: c.second(w.fields("FirewallSet", **hand(heir)), F, [R]),
           "FP", lambda: c.second(dict(w.fields("FirewallDelete"), Sequence=d.net.seq(F.address)), F, [heir]))
    # Z has not used its free SetRegularKey.
    d.setup("Z's firewall", d.tx("FirewallSet", Z, fee=FEE, Counterparty=c.K["slh"].address, Backup=BK.address))
    z = Wall(d, c, Z, BK, T)
    z.by("F1", "SetRegularKey", [c.K["slh"]], fee=d.base_fee - 1)
    z.by("F2", "SetRegularKey", [c.K["slh"]], fee=d.base_fee)
    d.save()


def run_FL(d):
    c = Cast(d, "F (behind the firewall)", "BK (its backup)", "T (a target)", "X (a stranger)")
    F, BK, T, X = c.more
    w = Wall(d, c, F, BK, T)
    before = d.name(Acct(d.ref, "secp256k1"), "C0 (the first counterparty)")
    d.fund([before])
    w.create("FC-0", before)
    w.alone("M0", "FirewallLimitSet", limit="5000000")
    limit = 5_000_000
    for i, (k, a) in enumerate(c.K.items()):
        other = [c.K[NEXT[k]]]
        w.names(f"GC-{k}", w.by(f"GC-{k}", "FirewallSet", [before], Counterparty=a.address), a)
        grant, limit = 65_537 + i, limit + 1_000_000
        w.alone(f"GN-{k}", "DelegateSet", grant=grant)
        w.by(f"GX-{k}", "DelegateSet", other, grant=grant)
        w.by(f"GK-{k}", "DelegateSet", [a], grant=grant)
        w.by(f"MX-{k}", "FirewallLimitSet", other, limit=str(limit))
        w.by(f"MK-{k}", "FirewallLimitSet", [a], limit=str(limit))
        before = a
    w.alone("T1", "FirewallLimitSet", limit="4000000")
    w.alone("T2", "FirewallLimitSet", limit="9000000")
    d.one("T3", d.tx("DelegateSet", F, fee=FEE, Authorize=T.address, Permissions=[]))
    d.one("T4", d.tx("FirewallSet", F, fee=FEE, FirewallID=w.id, UnlistedAssets=1))
    d.one("T5", d.tx("FirewallSet", F, fee=FEE, FirewallID=w.id, UnlistedAssets=1, MaxFee="2000000"))
    usd = {"currency": "USD", "issuer": T.address}
    d.one("T6", c.second({"TransactionType": "FirewallLimitSet", "Asset": usd, "LimitAmount": dict(usd, value="5"), "Period": 3600}, F, [X]))
    d.save()


LIMITS = [a for a in NOT_AM if a != "FirewallLimits"]
cd.NETS.clear()
cd.NETS["LT"] = ("xrpld-compose-1221", 16900, cd.AM, NOT_AM, "pq_mempool_check_second", [])
cd.NETS["FW"] = ("xrpld-compose-1221", 16950, cd.AM, NOT_AM, "pq_mempool_check_second", [])
cd.NETS["FL"] = ("xrpld-compose-1221", 17000, [*cd.AM, "FirewallLimits"], LIMITS, "pq_mempool_check_second", [])
for n, run, what in (("LT", run_LT, "LoanTransfer's second signer"), ("FW", run_FW, "the Firewall's second signer"),
                     ("FL", run_FL, "the Firewall's second signer, FirewallLimits on")):
    server, port, *amends, _, lab = cd.NETS[n]
    cd.NETS[n + "0"] = (server, port + 150, *amends, "pq_mempool_check_fixed", lab)
    for x, w in ((n, what), (n + "0", what + ", our engine before the fix")):
        cd.WHAT[x], cd.EXPECTED_ROWS[x], cd.RUNS[x] = w, len(TABLE[n]), run

if __name__ == "__main__":
    cd.main()
