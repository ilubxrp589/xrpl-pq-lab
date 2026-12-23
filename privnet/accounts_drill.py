#!/usr/bin/env python3
"""accounts_drill.py: three of AlphaNet's families, with every algorithm: who inherits an account (BeneficiarySet), a token
channel clawed back by its issuer (PaymentChannelClawback), and subscriptions (SubscriptionSet, SubscriptionClaim,
SubscriptionCancel). On private networks of OUR merge of XRPLF's public branches, NOT AlphaNet's build; our engine is branch
pq/alphanet-own-rules.

    accounts_drill.py --net AC|AC0 --dir <drill dir> --servers <xrpld builds> --r0home <RISC0_HOME>

AC   AlphaNet's amendments; our engine with the five types' own rules.
AC0  the same rows and the same expected results with our engine as it was that morning (its commit d995fdad).

Expected, written before the run: TABLE. The rules, read in xrpld's code (BeneficiarySet.cpp, PaymentChannelClawback.cpp,
SubscriptionSet.cpp, SubscriptionClaim.cpp, SubscriptionCancel.cpp, SubscriptionHelpers.h).
"""
import sys

import clawback_drill as cd
from firewall_drill import Cast, close_time, usd
from keymoves_drill import AM, NOT_AM, need
from options_drill import says
from second_signer_drill import NAME, NEXT, created, final, held

FEE = 1000
OK, MALFORMED = says("tesSUCCESS"), final("temMALFORMED")
NO = says("tecNO_PERMISSION")
TABLE = {}
for k, n in NAME.items():
    x = NAME[NEXT[k]]
    TABLE.update({
        f"BN-{k}": (f"the {n} account names who inherits it", OK), f"BC-{k}": (f"the {n} account names nobody again", OK),
        f"SU-{k}": (f"the {n} account subscribes: 1 XRP an hour to the {x} account", OK),
        f"SC-{k}": (f"the {x} account claims the hour's", OK),
        f"SX-{k}": (f"the {x} account claims again", says("tecTOO_SOON")),
        f"SD-{k}": (f"the {x} account cancels it", OK)})
TABLE.update({
    "B1": ("somebody, no time", MALFORMED), "B2": ("a time, nobody", MALFORMED), "B3": ("itself", MALFORMED), "B4": ("the zero account", MALFORMED),
    "B5": ("after no time", MALFORMED), "B6": ("a second over ten years", MALFORMED), "B7": ("an account there is not", says("tecNO_TARGET")),
    "B8": ("nobody is named: cleared", says("tecNO_ENTRY")), "B9": ("less than the reserve for one more entry", says("tecINSUFFICIENT_RESERVE")),
    "P1": ("2 of the channel's 10 dollars", OK), "P2": ("by another account", NO), "P3": ("euros", says("tecWRONG_ASSET")),
    "P4": ("an amount in XRP", final("temBAD_AMOUNT")), "P5": ("nothing", final("temBAD_AMOUNT")), "P6": ("all that is left", OK),
    "P7": ("the same channel again: it is closed", says("tecNO_TARGET")), "P8": ("a channel of XRP", NO),
    "P9": ("its issuer may lock, not claw back", NO), "P10": ("a channel in a token", OK), "P11": ("a token that cannot be clawed back", NO),
    "N1": ("no destination", MALFORMED), "N2": ("no frequency", MALFORMED), "N3": ("to itself", final("temDST_IS_SRC")),
    "N4": ("nothing", final("temBAD_AMOUNT")), "N5": ("a currency whose code is the letters XRP", final("temBAD_CURRENCY")),
    "N6": ("to an account there is not", says("tecNO_DST")), "N7": ("to one that asks for a tag, none given", says("tecDST_TAG_NEEDED")),
    "N8": ("the same with a tag", OK), "N9": ("to a vault's own account", NO), "N10": ("from a time that is past", NO),
    "N11": ("it ends before it starts", says("tecEXPIRED")), "N12": ("less than the reserve for one more entry", says("tecINSUFFICIENT_RESERVE")),
    "N13": ("dollars", OK), "N14": ("dollars, no trust line", says("tecNO_LINE")), "N15": ("more dollars than one has", says("tecINSUFFICIENT_FUNDS")),
    "N16": ("the payer's dollars are frozen", says("tecFROZEN")), "N17": ("the other's are", says("tecFROZEN")),
    "N18": ("the other's line is not authorized", says("tecNO_AUTH")), "N19": ("the issuer does not let it through", held("terNO_RIPPLE")),
    "N20": ("a token", OK), "N21": ("a token that cannot be moved", says("tecNO_AUTH")), "N22": ("a locked token", says("tecLOCKED")),
    "N23": ("a token one has none of", says("tecOBJECT_NOT_FOUND")),
    "U1": ("another amount", OK), "U2": ("another destination", MALFORMED), "U3": ("single use now", final("temINVALID_FLAG")),
    "U4": ("there is no such subscription", says("tecNO_ENTRY")), "U5": ("another's", NO), "U6": ("in dollars", says("tecWRONG_ASSET")),
    "U7": ("it has ended already", says("tecEXPIRED")),
    "C1": ("more than the hour's", says("tecLIMIT_EXCEEDED")), "C2": ("a part of it", OK), "C3": ("more than is left of the hour", says("tecINSUFFICIENT_FUNDS")),
    "C4": ("what is left", OK), "C5": ("by the payer", NO), "C6": ("in dollars", says("tecWRONG_ASSET")),
    "C7": ("there is no such subscription", says("tecNO_ENTRY")), "C8": ("cancelled by a stranger", NO), "C9": ("cancelled by the payer", OK),
    "C10": ("used once, a part of it: that ends it", OK), "C11": ("claimed again", says("tecNO_ENTRY")),
    "C12": ("100 dollars, with the issuer's fee of a tenth: the payer has 105", says("tecINSUFFICIENT_FUNDS")),
    "C13": ("95 of them", OK), "C14": ("less than nothing above its reserve", says("tecINSUFFICIENT_FUNDS"))})

cd.ROWS.clear()
cd.ROWS.update(TABLE)
cd.od.ROWS.update(cd.ROWS)
cd.RULES.clear()
cd.RULES["moved"] = "for each algorithm a claim moves 1 XRP from the payer to the payee, less the payee's fee"


def run_AC(d):
    c = Cast(d, "G (issues dollars)", "H (locks, does not claw back)", "I (asks to authorize)", "R (does not ripple)", "T (issues tokens)",
             "W (pays)", "B (is paid)", "X (a stranger)", "Q (asks for a tag)", "V (owns a vault)")
    G, H, I, R, T, W, B, X, Q, V = c.more
    flag = lambda a, n: (f"{a.label}: flag {n}", d.tx("AccountSet", a, fee=FEE, SetFlag=n))  # noqa: E731
    # Before they own anything: 16 allows clawing back, 17 locking, 8 ripples by default, 2 asks to authorize, 1 asks for a tag.
    for flags in (((G, 16), (H, 17), (I, 2), (Q, 1)), ((G, 17), (H, 8), (I, 8)), ((G, 8),)):
        c.together([flag(a, n) for a, n in flags])
    trust = lambda a, i, n=100_000: (f"{a.label} trusts {i.label}", d.tx("TrustSet", a, fee=FEE, LimitAmount=usd(i, n)))  # noqa: E731
    for i in (G, H, R):
        c.together([trust(a, i) for a in (W, B)])
    c.together([trust(W, I), trust(X, G)])
    c.together([trust(B, I)])
    d.setup("I authorizes W", d.tx("TrustSet", I, fee=FEE, LimitAmount=usd(W, 0), Flags=0x10000))
    for i, n in ((G, 1000), (H, 100), (R, 100), (I, 100)):
        d.setup(f"{i.label} pays W", d.tx("Payment", i, fee=FEE, Destination=W.address, Amount=usd(i, n)))

    def token(flags, who):
        t = d.setup(f"a token, flags {flags:#x}", d.tx("MPTokenIssuanceCreate", T, fee=FEE, Flags=flags, MaximumAmount="1000000"))
        mid = t["meta"]["mpt_issuance_id"]
        if who:
            c.together([(f"{a.label} takes it", d.tx("MPTokenAuthorize", a, fee=FEE, MPTokenIssuanceID=mid)) for a in who])
            d.setup("T gives W 100", d.tx("Payment", T, fee=FEE, Destination=W.address, Amount={"mpt_issuance_id": mid, "value": "100"}))
        return mid

    # 2 lock, 8 escrow, 0x20 transfer, 0x40 claw back.
    free, stuck, fixed, none = token(0x6A, (W, B)), token(0x0A, (W, B)), token(0x2A, (W, B)), token(0x20, ())
    mpt = lambda mid, v: {"mpt_issuance_id": mid, "value": str(v)}  # noqa: E731
    opens = lambda a, v: created(d.setup(f"{a.label} opens a channel", d.tx("PaymentChannelCreate", a, fee=FEE, Destination=B.address, Amount=v,  # noqa: E731
                                                                           SettleDelay=60, PublicKey=a.public_key)), "PayChannel")[0]["LedgerIndex"]
    ch = {n: opens(W, v) for n, v in (("G", usd(G, 10)), ("H", usd(H, 10)), ("xrp", "1000000"), ("free", mpt(free, 10)), ("fixed", mpt(fixed, 10)))}
    pseudo = created(d.setup("V's vault", d.tx("VaultCreate", V, fee=d.reserve_inc, Asset={"currency": "XRP"})), "Vault")[0]["NewFields"]["Account"]

    def poor(name, drops):
        a = d.name(cd.km.Acct(d.ref, "secp256k1"), name)
        d.setup(f"{name} is born with {drops} drops", d.tx("Payment", X, fee=FEE, Destination=a.address, Amount=str(drops)))
        return a

    xrp = lambda a: int(d.net.account(a.address, "validated")["Balance"])  # noqa: E731
    heir = lambda a, **f: d.tx("BeneficiarySet", a, fee=FEE, **f)  # noqa: E731
    subs = lambda a, to, v="1000000", every=3600, **f: d.tx("SubscriptionSet", a, fee=FEE, Amount=v, **dict(  # noqa: E731
        {n: x for n, x in (("Destination", to and to.address), ("Frequency", every)) if x is not None}, **f))
    claim = lambda a, i, v: d.tx("SubscriptionClaim", a, fee=FEE, SubscriptionID=i, Amount=v)  # noqa: E731
    cancel = lambda a, i: d.tx("SubscriptionCancel", a, fee=FEE, SubscriptionID=i)  # noqa: E731
    made = lambda r: created(d.net.tx(r["hash"]), "Subscription")[0]["LedgerIndex"]  # noqa: E731

    for k, a in c.K.items():
        b = c.K[NEXT[k]]
        d.one(f"BN-{k}", heir(a, Beneficiary=X.address, TimeLock=86400))
        d.one(f"BC-{k}", heir(a))
        i = made(d.one(f"SU-{k}", subs(a, b)))
        before = xrp(a), xrp(b)
        d.one(f"SC-{k}", claim(b, i, "1000000"))
        need((xrp(a) - before[0], xrp(b) - before[1]) == (-1_000_000, 1_000_000 - FEE), f"SC-{k}: 1 XRP moved")
        d.notes["claims_checked"] = d.notes.get("claims_checked", 0) + 1
        d.one(f"SX-{k}", claim(b, i, "1000000"))
        d.one(f"SD-{k}", cancel(b, i))

    nobody = "rrrrrrrrrrrrrrrrrrrrrhoLvTp"
    d.one("B1", heir(W, Beneficiary=X.address))
    d.one("B2", heir(W, TimeLock=100))
    d.one("B3", heir(W, Beneficiary=W.address, TimeLock=100))
    d.one("B4", heir(W, Beneficiary=nobody, TimeLock=100))
    d.one("B5", heir(W, Beneficiary=X.address, TimeLock=0))
    d.one("B6", heir(W, Beneficiary=X.address, TimeLock=315_360_001))
    ghost = cd.km.Acct(d.ref, "secp256k1")
    d.one("B7", heir(W, Beneficiary=ghost.address, TimeLock=100))
    d.one("B8", heir(W))
    base, inc = int(d.net.rpc("server_state")["state"]["validated_ledger"]["reserve_base"]), d.reserve_inc
    P = poor("P (just short of the reserve for an entry)", base + inc)
    d.one("B9", heir(P, Beneficiary=X.address, TimeLock=100))

    claw = lambda rid, by, i, **f: d.one(rid, d.tx("PaymentChannelClawback", by, fee=FEE, Channel=i, **f))  # noqa: E731
    claw("P1", G, ch["G"], Amount=usd(G, 2))
    claw("P2", X, ch["G"])
    claw("P3", G, ch["G"], Amount={"currency": "EUR", "issuer": G.address, "value": "1"})
    claw("P4", G, ch["G"], Amount="1")
    claw("P5", G, ch["G"], Amount=usd(G, 0))
    claw("P6", G, ch["G"])
    claw("P7", G, ch["G"])
    claw("P8", G, ch["xrp"])
    claw("P9", H, ch["H"])
    claw("P10", T, ch["free"])
    claw("P11", T, ch["fixed"])

    now = close_time(d)
    d.one("N1", subs(W, None))
    d.one("N2", subs(W, B, every=None))
    d.one("N3", subs(W, W))
    d.one("N4", subs(W, B, "0"))
    d.one("N5", subs(W, B, {"currency": "0000000000000000000000005852500000000000", "issuer": G.address, "value": "1"}))
    d.one("N6", subs(W, ghost))
    d.one("N7", subs(W, Q))
    d.one("N8", subs(W, Q, DestinationTag=7))
    d.one("N9", d.tx("SubscriptionSet", W, fee=FEE, Amount="1", Destination=pseudo, Frequency=3600))
    d.one("N10", subs(W, B, StartTime=now - 3600))
    d.one("N11", subs(W, B, StartTime=now + 7200, Expiration=now + 7100))
    d.one("N12", subs(P, B))
    d.one("N13", subs(W, B, usd(G, 100)))
    d.one("N14", subs(X, B, usd(H, 1)))
    d.one("N15", subs(W, B, usd(G, 5000)))
    for rid, a in (("N16", W), ("N17", B)):
        d.setup(f"G freezes {a.label}", d.tx("TrustSet", G, fee=FEE, LimitAmount=usd(a, 0), Flags=0x100000))
        d.one(rid, subs(W, B, usd(G, 1)))
        d.setup(f"G thaws {a.label}", d.tx("TrustSet", G, fee=FEE, LimitAmount=usd(a, 0), Flags=0x200000))
    d.one("N18", subs(W, B, usd(I, 1)))
    d.one("N20", subs(W, B, mpt(free, 1)))
    d.one("N21", subs(W, B, mpt(stuck, 1)))
    d.setup("T locks the token", d.tx("MPTokenIssuanceSet", T, fee=FEE, MPTokenIssuanceID=fixed, Flags=1))
    d.one("N22", subs(W, B, mpt(fixed, 1)))
    d.one("N23", subs(W, B, mpt(none, 1)))

    i = created(d.setup("W subscribes", subs(W, B)), "Subscription")[0]["LedgerIndex"]
    change = lambda a, i, v="2000000", **f: d.tx("SubscriptionSet", a, fee=FEE, SubscriptionID=i, Amount=v, **f)  # noqa: E731
    d.one("U1", change(W, i))
    d.one("U2", change(W, i, Destination=X.address))
    d.one("U3", change(W, i, Flags=0x10000))
    d.one("U4", change(W, "AB" * 32))
    d.one("U5", change(X, i))
    d.one("U6", change(W, i, usd(G, 1)))
    d.one("U7", change(W, i, Expiration=now - 3600))

    i = created(d.setup("W subscribes again", subs(W, B)), "Subscription")[0]["LedgerIndex"]
    d.one("C1", claim(B, i, "1000001"))
    d.one("C2", claim(B, i, "400000"))
    d.one("C3", claim(B, i, "600001"))
    d.one("C4", claim(B, i, "600000"))
    d.one("C5", claim(W, i, "1"))
    d.one("C6", claim(B, i, usd(G, 1)))
    d.one("C7", claim(B, "AB" * 32, "1"))
    d.one("C8", cancel(X, i))
    d.one("C9", cancel(W, i))
    i = created(d.setup("W subscribes, single use", subs(W, B, Flags=0x10000)), "Subscription")[0]["LedgerIndex"]
    d.one("C10", claim(B, i, "1"))
    d.one("C11", claim(B, i, "1"))
    d.setup("G pays X 105 dollars", d.tx("Payment", G, fee=FEE, Destination=X.address, Amount=usd(G, 105)))
    i = created(d.setup("X subscribes, 100 dollars", subs(X, B, usd(G, 100))), "Subscription")[0]["LedgerIndex"]
    d.setup("G's fee is a tenth", d.tx("AccountSet", G, fee=FEE, TransferRate=1_100_000_000))
    d.one("C12", claim(B, i, usd(G, 100)))
    d.one("C13", claim(B, i, usd(G, 95)))
    S = poor("S (no more than its reserve)", base + inc + FEE)
    i = created(d.setup("S subscribes", subs(S, B, "5")), "Subscription")[0]["LedgerIndex"]
    d.one("C14", claim(B, i, "5"))
    # Last: our engine keeps what it holds.
    d.one("N19", subs(W, B, usd(R, 1), LastLedgerSequence=d.net.current() + 3))
    d.save()


cd.NETS.clear()
for n, port, checker, what in (("AC", 17800, "pq_mempool_check_own", "who inherits, a channel clawed back, subscriptions"),
                               ("AC0", 17850, "pq_mempool_check_esckey", "the same, our engine before it had their rules")):
    cd.NETS[n] = ("xrpld-compose-1221", port, AM, NOT_AM, checker, [])
    cd.WHAT[n], cd.EXPECTED_ROWS[n], cd.RUNS[n] = what, len(TABLE), run_AC

if __name__ == "__main__":
    cd.main()
