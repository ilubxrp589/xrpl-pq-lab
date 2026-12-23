#!/usr/bin/env python3
"""vaults_drill.py: four more of AlphaNet's families: pools of ranges and of bins (AMMCollectFees, AMMPositionTransfer,
AMMBinCreate, AMMBinDestroy), a bond's coupons with every algorithm (CouponScheduleCreate, CouponScheduleSet,
CouponScheduleDelete, CouponPay, CouponClaim), a loan sold between two brokers (LoanTransfer), and a vault's manager
(VaultManagerSet, VaultTrade, VaultMark, VaultManagerCover, VaultManagerClaim, VaultManagerDelete). On private networks of OUR
merge of XRPLF's public branches, NOT AlphaNet's build; our engine is branch pq/alphanet-own-rules.

    vaults_drill.py --net PV|PV0 --dir <drill dir> --servers <xrpld builds> --r0home <RISC0_HOME>

PV   AlphaNet's amendments; our engine with the sixteen types' own rules.
PV0  the same rows and the same expected results with our engine as it was that morning (its commit d995fdad).

Expected, written before the run: TABLE. The rules, read in xrpld's code (the `.cpp` of each type, CouponHelpers.cpp,
VaultManagerHelpers.cpp).
"""
import time

import clawback_drill as cd
from firewall_drill import Cast, close_time, usd
from keymoves_drill import AM, NOT_AM, need
from options_drill import says
from second_signer_drill import NAME, NEXT, created, final, held

FEE = 1000
OK, SEEN, MALFORMED, NO = says("tesSUCCESS"), says("tesSUCCESS", False), final("temMALFORMED"), says("tecNO_PERMISSION")
NONE = says("tecNO_ENTRY")
XRP = {"currency": "XRP"}
TABLE = {}
for k, n in NAME.items():
    x = NAME[NEXT[k]]
    TABLE.update({
        f"KS-{k}": (f"the {n} account declares coupons on its token", OK), f"KP-{k}": (f"the {n} account pays 5 drops on each", OK),
        f"KC-{k}": (f"the {x} account, which holds 100, claims its 500 drops", OK),
        f"KN-{k}": (f"the {x} account claims again", NO)})
TABLE.update({
    # pools
    "A1": ("a bin made in a pool there is not", held("terNO_AMM")), "A2": ("a bin", OK), "A3": ("the same again", says("tecAMM_FAILED")),
    "A4": ("a bin out of range", MALFORMED), "A5": ("a bin, the fee a drop short of an owner reserve", held("telINSUF_FEE_P")),
    "A6": ("the active bin removed, with shares in it", says("tecAMM_FAILED")), "A7": ("an empty bin removed", OK), "A8": ("once more", NONE),
    "A9": ("the fees of a bin", SEEN), "A10": ("a bin and a position at once", MALFORMED), "A11": ("the fees of a bin one has no part of", NONE),
    "A18": ("the first time by who was given shares of it: only noted", OK), "A12": ("the fees of a position", SEEN), "A13": ("another's position", NO), "A14": ("a position given to an account that has not agreed", NO),
    "A15": ("the same once it has", OK), "A16": ("given to itself", final("temREDUNDANT")), "A17": ("given again: it is another's now", NO),
    # coupons
    "K1": ("on another's token", NO), "K2": ("a second schedule", says("tecDUPLICATE")), "K3": ("an amount without dates", MALFORMED),
    "K4": ("paid in itself", MALFORMED), "K5": ("in dollars whose issuer does not let them be locked", NO), "K6": ("a schedule not callable, called", NO),
    "K7": ("paid by another", NO), "K8": ("paid in dollars", says("tecWRONG_ASSET")), "K9": ("nothing paid", final("temBAD_AMOUNT")),
    "K10": ("deleted while the token is out", says("tecHAS_OBLIGATIONS")), "K11": ("claimed by who has none", NONE), "K12": ("a callable one", OK),
    "K13": ("called with its notice", OK), "K14": ("called later than it ends now", NO), "K15": ("a schedule nobody holds a claim to, deleted", OK),
    # a loan
    "L1": ("to a broker there is not", NONE), "L2": ("to the broker that has it", NO), "L3": ("by a stranger", NO), "L4": ("no loan named", final("temINVALID")),
    "L5": ("from one of its brokers to the other", SEEN), "L6": ("back again", SEEN),
    # a manager
    "M1": ("a manager who values too", says("tecROLE_CONFLICT")), "M2": ("to trade in what the vault holds", says("tecWRONG_ASSET")),
    "M3": ("a new one without a timelock", MALFORMED), "M4": ("named by a stranger", NO), "M5": ("an open-ended vault's", NO), "M6": ("named", OK),
    "M7": ("a halt by the manager", NO), "M8": ("a change vetoed that is not there", NONE), "M9": ("a flag and a field", MALFORMED),
    "C1": ("10 XRP staked", OK), "C2": ("in dollars", says("tecWRONG_ASSET")), "C3": ("by the owner", NO), "C4": ("20 of the 10 taken back", says("tecINSUFFICIENT_FUNDS")),
    "C5": ("1 taken back", OK), "C6": ("XRP clawed back", MALFORMED),
    "T1": ("by the owner", NO), "T2": ("euros, which the mandate does not name", says("tecWRONG_ASSET")), "T3": ("for more than the vault has", says("tecINSUFFICIENT_FUNDS")),
    "T4": ("5 dollars bought", SEEN), "T5": ("9 dollars sold: it has 5", says("tecINSUFFICIENT_FUNDS")),
    "V1": ("valued by the manager", NO), "V2": ("valued", OK), "V3": ("what it does not hold", NONE), "V4": ("at nothing", MALFORMED),
    "F1": ("the manager's fees", SEEN), "F2": ("claimed by the owner", NO),
    "D1": ("let go while the vault holds dollars", says("tecHAS_OBLIGATIONS")), "H1": ("halted by the guardian", OK),
    "T6": ("bought while it is halted", says("tecDEALING_HALTED")), "T7": ("the 5 dollars sold all the same", SEEN), "C7": ("the rest of the cover taken back", OK),
    "D2": ("let go", OK), "D3": ("once more", NONE)})

cd.ROWS.clear()
cd.ROWS.update(TABLE)
cd.od.ROWS.update(cd.ROWS)
cd.RULES.clear()
cd.RULES["paid"] = "for each algorithm a coupon of 5 drops on each of 100 units moves 500 drops to the holder"


def run_PV(d):
    c = Cast(d, "G (issues dollars and euros)", "W (owns pools, vaults and brokers)", "B (manages, holds positions)", "U (values)", "V (guards)", "X (a stranger)",
             "R (borrows)")
    G, W, B, U, V, X, R = c.more
    money = lambda code, v: {"currency": code, "issuer": G.address, "value": str(v)}  # noqa: E731
    USD = {"currency": "USD", "issuer": G.address}
    EUR = {"currency": "EUR", "issuer": G.address}
    d.setup("G ripples by default", d.tx("AccountSet", G, fee=FEE, SetFlag=8))
    for code in ("USD", "EUR"):
        c.together([(f"{a.label} trusts {code}", d.tx("TrustSet", a, fee=FEE, LimitAmount=money(code, 100_000))) for a in (W, B)])
        for a in (W, B):
            d.setup(f"G pays {a.label}", d.tx("Payment", G, fee=FEE, Destination=a.address, Amount=money(code, 10_000)))
    xrp = lambda a: int(d.net.account(a.address, "validated")["Balance"])  # noqa: E731
    inc = d.reserve_inc

    # ---- each algorithm's token and its coupons
    mids = {}
    for k, a in c.K.items():
        mids[k] = d.setup(f"{a.label}'s token", d.tx("MPTokenIssuanceCreate", a, fee=FEE, Flags=0x20, MaximumAmount="1000"))["meta"]["mpt_issuance_id"]
    c.together([(f"{c.K[NEXT[k]].label} takes it", d.tx("MPTokenAuthorize", c.K[NEXT[k]], fee=FEE, MPTokenIssuanceID=m)) for k, m in mids.items()])
    c.together([(f"{a.label} gives 100", d.tx("Payment", a, fee=FEE, Destination=c.K[NEXT[k]].address, Amount={"mpt_issuance_id": mids[k], "value": "100"}))
                for k, a in c.K.items()])
    plan = lambda a, m, asset=XRP, **f: d.tx("CouponScheduleCreate", a, fee=FEE, MPTokenIssuanceID=m, CouponAsset=asset, **f)  # noqa: E731
    pay = lambda a, m, v: d.tx("CouponPay", a, fee=FEE, MPTokenIssuanceID=m, Amount=v)  # noqa: E731
    claim = lambda a, m: d.tx("CouponClaim", a, fee=FEE, MPTokenIssuanceID=m)  # noqa: E731
    for k, a in c.K.items():
        b, m = c.K[NEXT[k]], mids[k]
        d.one(f"KS-{k}", plan(a, m))
        d.one(f"KP-{k}", pay(a, m, "5"))
        was = xrp(b)
        d.one(f"KC-{k}", claim(b, m))
        need(xrp(b) - was == 500 - FEE, f"KC-{k}: 500 drops arrived")
        d.notes["claims_checked"] = d.notes.get("claims_checked", 0) + 1
        d.one(f"KN-{k}", claim(b, m))
    first = mids["secp"]
    owner = c.K["secp"]
    mine = lambda: d.setup("W's token", d.tx("MPTokenIssuanceCreate", W, fee=FEE, Flags=0x20, MaximumAmount="1000"))["meta"]["mpt_issuance_id"]  # noqa: E731
    m1, m2 = mine(), mine()
    d.one("K1", plan(X, m1))
    d.one("K2", plan(owner, first))
    d.one("K3", plan(W, m1, CouponAmount="5"))
    d.one("K4", plan(W, m1, {"mpt_issuance_id": m1}))
    d.one("K5", plan(W, m1, USD))
    d.one("K6", d.tx("CouponScheduleSet", owner, fee=FEE, MPTokenIssuanceID=first, Expiration=close_time(d) + 86400))
    d.one("K7", pay(X, first, "5"))
    d.one("K8", pay(owner, first, money("USD", 1)))
    d.one("K9", pay(owner, first, "0"))
    d.one("K10", d.tx("CouponScheduleDelete", owner, fee=FEE, MPTokenIssuanceID=first))
    d.one("K11", claim(X, first))
    d.one("K12", plan(W, m1, CallNoticePeriod=60))
    end = close_time(d) + 86400
    d.one("K13", d.tx("CouponScheduleSet", W, fee=FEE, MPTokenIssuanceID=m1, Expiration=end))
    d.one("K14", d.tx("CouponScheduleSet", W, fee=FEE, MPTokenIssuanceID=m1, Expiration=end))
    d.one("K15", d.tx("CouponScheduleDelete", W, fee=FEE, MPTokenIssuanceID=m1))

    # ---- pools of dollars and euros
    pair = dict(Asset=USD, Asset2=EUR)
    soon = lambda: {"LastLedgerSequence": d.net.current() + 3}  # noqa: E731
    new_bin = lambda n, fee=inc, **f: d.tx("AMMBinCreate", W, fee=fee, BinID=n, **pair, **f)  # noqa: E731
    pool = lambda curve, **f: d.setup(f"a pool, curve {curve}", d.tx("AMMCreate", W, fee=inc, Amount=money("USD", 1000), Amount2=money("EUR", 1000),  # noqa: E731
                                                                      TradingFee=0, CurveType=curve, **f))
    pool(3, BinStep=10)
    pool(1, FeeTier=2)
    d.one("A2", new_bin(0))
    d.one("A3", new_bin(0))
    d.one("A4", new_bin(221_819))
    lay = lambda a, curve, **f: d.tx("AMMDeposit", a, fee=inc, Flags=0x100000, CurveType=curve, Amount=money("USD", 100), Amount2=money("EUR", 100), **pair, **f)  # noqa: E731
    d.setup("W fills bin 0", lay(W, 3, BinID=0))
    d.setup("a second bin", new_bin(5))
    gone = lambda n: d.tx("AMMBinDestroy", W, fee=FEE, BinID=n, **pair)  # noqa: E731
    d.one("A6", gone(0))
    d.one("A7", gone(5))
    d.one("A8", gone(5))
    fees = lambda a, curve, **f: d.tx("AMMCollectFees", a, fee=FEE, CurveType=curve, **pair, **f)  # noqa: E731
    d.one("A9", fees(W, 3, BinID=0))
    d.one("A10", fees(W, 3, BinID=0, PositionID="AB" * 32))
    d.one("A11", fees(B, 3, BinID=0))
    share = d.net.rpc("account_objects", account=W.address, type="mptoken", ledger_index="validated")["account_objects"]
    share = [m["MPTokenIssuanceID"] for m in share if m["MPTokenIssuanceID"] not in (m1, m2)][0]
    d.setup("B takes shares of the bin", d.tx("MPTokenAuthorize", B, fee=FEE, MPTokenIssuanceID=share))
    d.setup("W gives B one", d.tx("Payment", W, fee=FEE, Destination=B.address, Amount={"mpt_issuance_id": share, "value": "1"}))
    d.one("A18", fees(B, 3, BinID=0))
    at = created(d.setup("B's position", lay(B, 1, TickLower=-600, TickUpper=600)), "AMMPosition")[0]["LedgerIndex"]
    d.one("A12", fees(B, 1, PositionID=at))
    d.one("A13", fees(W, 1, PositionID=at))
    give = lambda a, to: d.tx("AMMPositionTransfer", a, fee=FEE, PositionID=at, Destination=to.address)  # noqa: E731
    d.one("A14", give(B, W))
    d.setup("W agrees", d.tx("DepositPreauth", W, fee=FEE, Authorize=B.address))
    d.one("A15", give(B, W))
    d.one("A16", give(W, W))
    d.one("A17", give(B, W))

    # ---- two vaults, two brokers, a loan; and the first vault's manager
    opens = close_time(d) + 40
    vault = lambda **f: created(d.setup("a vault", d.tx("VaultCreate", W, fee=inc, Asset=XRP, **f)), "Vault")[0]["LedgerIndex"]  # noqa: E731
    closed = dict(VaultKind=1, SubscriptionDate=opens, RedemptionDate=opens + 365 * 86400)
    v1, v2, v3 = vault(**closed), vault(**closed), vault()
    for v in (v1, v2):
        d.setup("W deposits 1,000 XRP", d.tx("VaultDeposit", W, fee=FEE, VaultID=v, Amount="1000000000"))
    broker = lambda v: created(d.setup("a broker", d.tx("LoanBrokerSet", W, fee=FEE, VaultID=v)), "LoanBroker")[0]["LedgerIndex"]  # noqa: E731
    b1, b2 = broker(v1), broker(v2)
    while close_time(d) <= opens:
        d.check_abort()
        time.sleep(1)
    loan = created(d.setup("W lends R 1 XRP", c.second({"TransactionType": "LoanSet", "Counterparty": R.address, "LoanBrokerID": b1, "PrincipalRequested": "1000000",
                                                         "PaymentTotal": 10, "PaymentInterval": 86400}, W, [R])), "Loan")[0]["LedgerIndex"]
    sell = lambda a, i, to: d.tx("LoanTransfer", a, fee=FEE, LoanID=i, LoanBrokerID=to)  # noqa: E731
    d.one("L1", sell(W, loan, "AB" * 32))
    d.one("L2", sell(W, loan, b1))
    d.one("L3", sell(X, loan, b2))
    d.one("L4", sell(W, "00" * 32, b2))
    d.one("L5", sell(W, loan, b2))
    d.one("L6", sell(W, loan, b1))

    terms = dict(Manager=B.address, Valuer=U.address, Guardian=V.address, Mandate=[{"MandateEntry": {"Asset": USD}}], DeployedMaximum="500000000", MarkMoveLimit=100_000,
                 MarkHaltPeriod=3600, MarkStaleAfter=86400, Timelock=60)
    desk = lambda a, v=v1, **f: d.tx("VaultManagerSet", a, fee=FEE, VaultID=v, **f)  # noqa: E731
    d.one("M1", desk(W, **dict(terms, Valuer=B.address)))
    d.one("M2", desk(W, **dict(terms, Mandate=[{"MandateEntry": {"Asset": XRP}}])))
    d.one("M3", desk(W, **{n: x for n, x in terms.items() if n != "Timelock"}))
    d.one("M4", desk(X, **terms))
    d.one("M5", desk(W, v3, **terms))
    d.one("M6", desk(W, **terms))
    d.one("M7", desk(B, Flags=0x40000))
    d.one("M8", desk(V, Flags=0x10000))
    d.one("M9", desk(W, Flags=0x20000, Timelock=90))
    cover = lambda a, flag, v: d.tx("VaultManagerCover", a, fee=FEE, VaultID=v1, Flags=flag, Amount=v)  # noqa: E731
    d.one("C1", cover(B, 0x10000, "10000000"))
    d.one("C2", cover(B, 0x10000, money("USD", 1)))
    d.one("C3", cover(W, 0x10000, "1"))
    d.one("C4", cover(B, 0x20000, "20000000"))
    d.one("C5", cover(B, 0x20000, "1000000"))
    d.one("C6", cover(B, 0x40000, "1"))
    # Somebody sells 100 dollars at 1 XRP, and buys 100 at half.
    d.setup("W offers dollars", d.tx("OfferCreate", W, fee=FEE, TakerPays="100000000", TakerGets=money("USD", 100)))
    d.setup("W asks for dollars", d.tx("OfferCreate", W, fee=FEE, TakerPays=money("USD", 100), TakerGets="50000000"))
    trade = lambda a, get, give_: d.tx("VaultTrade", a, fee=FEE, VaultID=v1, Amount=get, SendMax=give_)  # noqa: E731
    d.one("T1", trade(W, money("USD", 5), "10000000"))
    d.one("T2", trade(B, money("EUR", 5), "10000000"))
    d.one("T3", trade(B, money("USD", 5), "2000000000"))
    d.one("T4", trade(B, money("USD", 5), "10000000"))
    d.one("T5", trade(B, "1000000", money("USD", 9)))
    mark = lambda a, asset, p: d.tx("VaultMark", a, fee=FEE, VaultID=v1, Asset=asset, MarkPrice=p)  # noqa: E731
    d.one("V1", mark(B, USD, "1000000"))
    d.one("V2", mark(U, USD, "1000000"))
    d.one("V3", mark(U, EUR, "1000000"))
    d.one("V4", mark(U, USD, "0"))
    d.one("F1", d.tx("VaultManagerClaim", B, fee=FEE, VaultID=v1))
    d.one("F2", d.tx("VaultManagerClaim", W, fee=FEE, VaultID=v1))
    away = lambda: d.tx("VaultManagerDelete", W, fee=FEE, VaultID=v1)  # noqa: E731
    d.one("D1", away())
    d.one("H1", desk(V, Flags=0x40000))
    d.one("T6", trade(B, money("USD", 5), "10000000"))
    d.one("T7", trade(B, "2500000", money("USD", 5)))
    d.one("C7", cover(B, 0x20000, "9000000"))
    d.one("D2", away())
    d.one("D3", away())
    # Last: our engine keeps what it holds.
    d.one("A1", d.tx("AMMBinCreate", W, fee=inc, BinID=1, Asset=XRP, Asset2=USD, **soon()))
    d.one("A5", new_bin(7, inc - 1, **soon()))
    d.save()


cd.NETS.clear()
for n, port, checker, what in (("PV", 18000, "pq_mempool_check_own", "pools, coupons, a loan sold, a vault's manager"),
                               ("PV0", 18050, "pq_mempool_check_esckey", "the same, our engine before it had their rules")):
    cd.NETS[n] = ("xrpld-compose-1221", port, AM, NOT_AM, checker, [])
    cd.WHAT[n], cd.EXPECTED_ROWS[n], cd.RUNS[n] = what, len(TABLE), run_PV

if __name__ == "__main__":
    cd.main()
