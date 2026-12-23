#!/usr/bin/env python3
"""tokens_drill.py: two more of AlphaNet's families, with every algorithm: an issuer's own entry for its currency, bound to a
token and turned into it (TokenIssuanceCreate, TokenIssuanceSet, TokenIssuanceDestroy, TokenConvert), and repos (RepoCreate,
RepoAccept, RepoCancel, RepoClose, RepoDefault). On private networks of OUR merge of XRPLF's public branches, NOT AlphaNet's
build; our engine is branch pq/alphanet-own-rules.

    tokens_drill.py --net TR|TR0 --dir <drill dir> --servers <xrpld builds> --r0home <RISC0_HOME>

TR   AlphaNet's amendments; our engine with the nine types' own rules.
TR0  the same rows and the same expected results with our engine as it was that morning (its commit d995fdad).

Expected, written before the run: TABLE. The rules, read in xrpld's code (TokenIssuance*.cpp, TokenConvert.cpp, Repo*.cpp,
RepoHelpers.cpp).
"""
import time

import clawback_drill as cd
from firewall_drill import Cast, close_time, usd
from keymoves_drill import AM, NOT_AM, need
from options_drill import says
from second_signer_drill import NAME, NEXT, created, final

FEE = 1000
OK, MALFORMED, NO = says("tesSUCCESS"), final("temMALFORMED"), says("tecNO_PERMISSION")
TABLE = {}
for k, n in NAME.items():
    x = NAME[NEXT[k]]
    TABLE.update({
        f"TC-{k}": (f"the {n} account makes its currency's entry", OK), f"TL-{k}": (f"the {n} account locks the currency", OK),
        f"TD-{k}": (f"the {n} account destroys the entry", OK),
        f"RC-{k}": (f"the {n} account offers a repo: 10 XRP against 5 dollars, to the {x} account", OK),
        f"RA-{k}": (f"the {x} account takes it", OK), f"RB-{k}": (f"the {n} account buys it back", OK)})
TABLE.update({
    "I1": ("the letters XRP as a currency's code", final("temBAD_CURRENCY")), "I2": ("a fee above half", final("temBAD_TRANSFER_FEE")),
    "I3": ("a maximum and no scale", MALFORMED), "I4": ("a scale of 19", MALFORMED), "I5": ("the currency's entry, bound to a token", OK),
    "I6": ("the same again", says("tecDUPLICATE")), "I7": ("bound to a token there is not", says("tecOBJECT_NOT_FOUND")),
    "I8": ("bound to another's token", NO), "I9": ("bound to a token that is bound", says("tecDUPLICATE")),
    "I10": ("bound to a token of another scale", says("tecWRONG_ASSET")), "I11": ("less than the reserve for one more entry", says("tecINSUFFICIENT_RESERVE")),
    "V1": ("5 dollars turned into 500 of the token", OK), "V2": ("100 of the token turned into 1 dollar", OK),
    "V3": ("XRP", final("temBAD_AMOUNT")), "V4": ("by the issuer", MALFORMED), "V5": ("a currency without an entry", says("tecOBJECT_NOT_FOUND")),
    "V6": ("less than one of the token", says("tecPRECISION_LOSS")), "V7": ("more dollars than one has", says("tecINSUFFICIENT_FUNDS")),
    "V8": ("more of the token than one has", says("tecINSUFFICIENT_FUNDS")), "V9": ("above the line's limit", says("tecLIMIT_EXCEEDED")),
    "V10": ("who has not taken the token", says("tecNO_ENTRY")), "V11": ("while the line is frozen", says("tecFROZEN")),
    "E1": ("locked and unlocked at once", final("temINVALID_FLAG")), "E2": ("the currency locked", OK), "V12": ("a dollar turned while it is locked", says("tecLOCKED")),
    "E3": ("unlocked", OK), "E4": ("never to be locked", OK), "E5": ("locked all the same", NO), "E6": ("bound a second time", NO),
    "E7": ("a currency without an entry", says("tecNO_ENTRY")), "E8": ("destroyed while some is out", says("tecHAS_OBLIGATIONS")),
    "R1": ("with itself", MALFORMED), "R2": ("no collateral", final("temBAD_AMOUNT")), "R3": ("XRP against XRP", final("temBAD_AMOUNT")),
    "R4": ("due before the offer ends", final("temBAD_EXPIRATION")), "R5": ("more than 100% a year", final("temBAD_AMOUNT")),
    "R6": ("257 bytes of data", MALFORMED), "R7": ("with an account there is not", says("tecNO_DST")), "R8": ("more XRP than one has", says("tecUNFUNDED")),
    "R9": ("90 billion XRP as the price, at 100% for a year", says("tecPRECISION_LOSS")), "R10": ("the buyer's own dollars as collateral", NO),
    "R11": ("dollars whose issuer does not let them be locked", NO), "R12": ("dollars", OK), "R13": ("more dollars than one has", says("tecINSUFFICIENT_FUNDS")),
    "R14": ("without a line", says("tecNO_LINE")), "R15": ("frozen dollars", says("tecFROZEN")), "R16": ("a token", OK), "R17": ("a token that is not to be locked", NO),
    "A1": ("taken by another account", NO), "A2": ("taken with less dollars than it costs", says("tecINSUFFICIENT_FUNDS")), "A3": ("taken", OK),
    "A4": ("taken again", says("tecREPO_ACTIVE")), "A5": ("there is no such repo", says("tecNO_ENTRY")), "A6": ("taken too late", says("tecEXPIRED")),
    "X1": ("cancelled by the buyer", NO), "X2": ("cancelled by the seller", OK), "X3": ("cancelled once it is taken", says("tecREPO_ACTIVE")),
    "X4": ("cancelled by a stranger, once the offer has ended", OK),
    "C1": ("bought back by the buyer", NO), "C2": ("bought back before it is taken", says("tecREPO_PENDING")),
    "F1": ("the collateral claimed before it is due", says("tecTOO_SOON")), "F2": ("bought back too late", says("tecEXPIRED")),
    "F3": ("the collateral claimed by a stranger, for the buyer", OK), "F4": ("once more: there is no such repo", says("tecNO_ENTRY"))})

cd.ROWS.clear()
cd.ROWS.update(TABLE)
cd.od.ROWS.update(cd.ROWS)
cd.RULES.clear()
cd.RULES["moved"] = "for each algorithm: taking a repo moves its 5 dollars, buying it back returns them, with the interest rounded up"


def run_TR(d):
    c = Cast(d, "G (issues dollars, lets them be locked)", "H (issues dollars, does not)", "T (issues tokens)", "W (sells)", "B (buys)", "X (a stranger)")
    G, H, T, W, B, X = c.more
    flag = lambda a, n: (f"{a.label}: flag {n}", d.tx("AccountSet", a, fee=FEE, SetFlag=n))  # noqa: E731
    c.together([flag(G, 8), flag(H, 8)])
    c.together([flag(G, 17)])
    people = [*c.K.values(), W, B]
    c.together([(f"{a.label} trusts G", d.tx("TrustSet", a, fee=FEE, LimitAmount=usd(G, 1000))) for a in people])
    c.together([(f"{a.label} trusts H", d.tx("TrustSet", a, fee=FEE, LimitAmount=usd(H, 1000))) for a in (W, B)])
    for a in people:
        d.setup(f"G pays {a.label}", d.tx("Payment", G, fee=FEE, Destination=a.address, Amount=usd(G, 200)))
    d.setup("H pays W", d.tx("Payment", H, fee=FEE, Destination=W.address, Amount=usd(H, 200)))

    def token(by, flags, scale, who, most="1000000"):
        t = d.setup(f"{by.label}'s token, flags {flags:#x}", d.tx("MPTokenIssuanceCreate", by, fee=FEE, Flags=flags, AssetScale=scale, MaximumAmount=most))
        mid = t["meta"]["mpt_issuance_id"]
        c.together([(f"{a.label} takes it", d.tx("MPTokenAuthorize", a, fee=FEE, MPTokenIssuanceID=mid)) for a in who])
        return mid

    held = lambda a, i: sum(float(x["balance"]) for x in d.net.rpc("account_lines", account=a.address, peer=i.address,  # noqa: E731
                                                                   ledger_index="validated")["lines"])
    ti = lambda kind, a, cur="USD", **f: d.tx("TokenIssuance" + kind, a, fee=FEE, Currency=cur, **f)  # noqa: E731
    now = close_time(d)

    def repo(a, b, collateral="10000000", price=None, ends=86400, due=172800, grace=60, rate=10_000, **f):
        return d.tx("RepoCreate", a, fee=FEE, Counterparty=b.address, CollateralAmount=collateral, PurchasePrice=price or usd(G, 5),
                    InterestRate=rate, Expiration=now + ends, MaturityDate=now + due, GracePeriod=grace, **f)

    on = lambda kind, a, i: d.tx("Repo" + kind, a, fee=FEE, RepoID=i)  # noqa: E731
    made = lambda t: created(t, "Repo")[0]["LedgerIndex"]  # noqa: E731

    for k, a in c.K.items():
        b = c.K[NEXT[k]]
        d.one(f"TC-{k}", ti("Create", a, "PQC", TokenScale=2))
        d.one(f"TL-{k}", ti("Set", a, "PQC", Flags=2))
        d.one(f"TD-{k}", ti("Destroy", a, "PQC"))
        i = made(d.net.tx(d.one(f"RC-{k}", repo(a, b))["hash"]))
        was = held(a, G), held(b, G)
        d.one(f"RA-{k}", on("Accept", b, i))
        need((round(held(a, G) - was[0], 9), round(held(b, G) - was[1], 9)) == (5, -5), f"RA-{k}: 5 dollars moved")
        d.one(f"RB-{k}", on("Close", a, i))
        cost = was[0] - held(a, G)
        need(0 <= cost < 1e-5 and abs(held(b, G) - was[1] - cost) < 1e-9, f"RB-{k}: the 5 dollars went back, and {cost} of interest")
        d.notes["repos_checked"] = d.notes.get("repos_checked", 0) + 1

    # An issuer's own entry. A token of scale 2: a hundred are a dollar.
    mid, other, bound = token(G, 0x20, 2, (W,)), token(T, 0x20, 2, ()), dict(TokenScale=2, MaximumAmount="1000000")
    d.one("I1", ti("Create", G, "0000000000000000000000005852500000000000"))
    d.one("I2", ti("Create", G, TransferFee=50_001))
    d.one("I3", ti("Create", G, MaximumAmount="5"))
    d.one("I4", ti("Create", G, TokenScale=19))
    d.one("I7", ti("Create", G, MPTokenIssuanceID="000000FF" + mid[8:], **bound))
    d.one("I8", ti("Create", G, MPTokenIssuanceID=other, **bound))
    d.one("I10", ti("Create", G, MPTokenIssuanceID=mid, TokenScale=3, MaximumAmount="1000000"))
    poor = d.name(cd.km.Acct(d.ref, "secp256k1"), "P (just short of the reserve for an entry)")
    base = int(d.net.rpc("server_state")["state"]["validated_ledger"]["reserve_base"])
    d.setup("P is born", d.tx("Payment", X, fee=FEE, Destination=poor.address, Amount=str(base + d.reserve_inc - 1)))
    d.one("I11", ti("Create", poor))
    # G's dollars are out already, so its entry starts with them uncounted: a currency of its own for the rows on binding.
    d.setup("W trusts G's EUR", d.tx("TrustSet", W, fee=FEE, LimitAmount={"currency": "EUR", "issuer": G.address, "value": "100"}))
    d.setup("B trusts G's EUR", d.tx("TrustSet", B, fee=FEE, LimitAmount={"currency": "EUR", "issuer": G.address, "value": "100"}))
    d.one("I5", ti("Create", G, "EUR", MPTokenIssuanceID=mid, **bound))
    d.one("I6", ti("Create", G, "EUR"))
    d.one("I9", ti("Create", G, "CHF", MPTokenIssuanceID=mid, **bound))
    eur = lambda v: {"currency": "EUR", "issuer": G.address, "value": str(v)}  # noqa: E731
    for a in (W, B):
        d.setup(f"G pays {a.label} 90 EUR", d.tx("Payment", G, fee=FEE, Destination=a.address, Amount=eur(90)))
    turn = lambda a, v: d.tx("TokenConvert", a, fee=FEE, Amount=v)  # noqa: E731
    tok = lambda v: {"mpt_issuance_id": mid, "value": str(v)}  # noqa: E731
    d.one("V1", turn(W, eur(5)))
    d.one("V2", turn(W, tok(100)))
    d.one("V3", turn(W, "5"))
    d.one("V4", turn(G, eur(5)))
    d.one("V5", turn(W, usd(H, 5)))
    d.one("V6", turn(W, eur("0.001")))
    d.one("V7", turn(W, eur(500)))
    d.one("V8", turn(W, tok(401)))
    d.setup("G pays W 12 EUR more", d.tx("Payment", G, fee=FEE, Destination=W.address, Amount=eur(12)))
    d.one("V9", turn(W, tok(400)))
    d.one("V10", turn(B, eur(1)))
    d.setup("G freezes W's EUR", d.tx("TrustSet", G, fee=FEE, LimitAmount={"currency": "EUR", "issuer": W.address, "value": "0"}, Flags=0x100000))
    d.one("V11", turn(W, eur(1)))
    d.setup("G thaws them", d.tx("TrustSet", G, fee=FEE, LimitAmount={"currency": "EUR", "issuer": W.address, "value": "0"}, Flags=0x200000))
    d.one("E1", ti("Set", G, "EUR", Flags=6))
    d.one("E2", ti("Set", G, "EUR", Flags=2))
    d.one("V12", turn(W, eur(1)))
    d.one("E3", ti("Set", G, "EUR", Flags=4))
    d.one("E4", ti("Set", G, "EUR", Flags=1))
    d.one("E5", ti("Set", G, "EUR", Flags=2))
    d.one("E6", ti("Set", G, "EUR", MPTokenIssuanceID=mid))
    d.one("E7", ti("Set", G, "CHF", Flags=2))
    d.one("E8", ti("Destroy", G, "EUR"))

    # Repos.
    lock, still = token(T, 0x28, 0, (W, B)), token(T, 0x20, 0, (W, B))
    for m in (lock, still):
        d.setup("T gives W 100", d.tx("Payment", T, fee=FEE, Destination=W.address, Amount={"mpt_issuance_id": m, "value": "100"}))
    now = close_time(d)
    ghost = cd.km.Acct(d.ref, "secp256k1")
    d.one("R1", repo(W, W))
    d.one("R2", repo(W, B, "0"))
    d.one("R3", repo(W, B, price="5"))
    d.one("R4", repo(W, B, due=86400))
    d.one("R5", repo(W, B, rate=100_001))
    d.one("R6", repo(W, B, Data="AB" * 257))
    d.one("R7", repo(W, ghost))
    d.one("R8", repo(W, B, str(10 ** 15)))
    d.one("R9", repo(W, B, usd(G, 1), "90000000000000000", rate=100_000, due=31_536_000))
    d.one("R10", repo(W, G, usd(G, 1), "5"))
    d.one("R11", repo(W, B, usd(H, 1), "5"))
    d.one("R12", repo(W, B, usd(G, 1), "5"))
    d.one("R13", repo(W, B, usd(G, 5000), "5"))
    d.one("R14", repo(X, B, usd(G, 1), "5"))
    d.setup("G freezes B's dollars", d.tx("TrustSet", G, fee=FEE, LimitAmount=usd(B, 0), Flags=0x100000))
    d.one("R15", repo(W, B, usd(G, 1), "5"))
    d.setup("G thaws them", d.tx("TrustSet", G, fee=FEE, LimitAmount=usd(B, 0), Flags=0x200000))
    d.one("R16", repo(W, B, {"mpt_issuance_id": lock, "value": "5"}, "5"))
    d.one("R17", repo(W, B, {"mpt_issuance_id": still, "value": "5"}, "5"))

    offer = lambda what, *a, **f: made(d.setup(what, repo(*a, **f)))  # noqa: E731
    i = offer("W offers a repo", W, B)
    d.one("A1", on("Accept", X, i))
    dear = offer("W offers one for 900 dollars", W, B, price=usd(G, 900))
    d.one("A2", on("Accept", B, dear))
    d.one("X1", on("Cancel", B, dear))
    d.one("X2", on("Cancel", W, dear))
    d.one("C2", on("Close", W, i))
    d.one("A3", on("Accept", B, i))
    d.one("A4", on("Accept", B, i))
    d.one("A5", on("Accept", B, "AB" * 32))
    d.one("X3", on("Cancel", W, i))
    d.one("C1", on("Close", B, i))
    d.one("F1", on("Default", B, i))
    # One that ends in a few ledgers, and one that is due in a few.
    now = close_time(d)
    short = offer("W offers one for 15 seconds", W, B, ends=15)
    quick = offer("W offers one that is due in 40", W, B, ends=30, due=40, grace=0)
    d.setup("B takes it", on("Accept", B, quick))
    while close_time(d) <= now + 45:
        d.check_abort()
        time.sleep(1)
    d.one("A6", on("Accept", B, short))
    d.one("X4", on("Cancel", X, short))
    d.one("F2", on("Close", W, quick))
    d.one("F3", on("Default", X, quick))
    d.one("F4", on("Default", X, quick))
    d.save()


cd.NETS.clear()
for n, port, checker, what in (("TR", 17900, "pq_mempool_check_own", "a currency's own entry, and repos"),
                               ("TR0", 17950, "pq_mempool_check_esckey", "the same, our engine before it had their rules")):
    cd.NETS[n] = ("xrpld-compose-1221", port, AM, NOT_AM, checker, [])
    cd.WHAT[n], cd.EXPECTED_ROWS[n], cd.RUNS[n] = what, len(TABLE), run_TR

if __name__ == "__main__":
    cd.main()
