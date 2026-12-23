#!/usr/bin/env python3
"""options_drill.py: AlphaNet's options (amendment Options: OptionPairCreate, OptionCreate, OptionSettle), with every
algorithm. On private networks of OUR merge of XRPLF's public branches, NOT AlphaNet's build; our engine is branch
pq/alphanet-own-rules.

    options_drill.py --net OP|OP0 --dir <drill dir> --servers <xrpld builds> --r0home <RISC0_HOME>

OP   AlphaNet's amendments; our engine with the three types' own rules.
OP0  the same rows and the same expected results with our engine as it was that morning (its commit d995fdad), which knew of
     these types only what every transaction shares, to see that the drill finds it.

Expected, written before the run: TABLE. The rules, read in xrpld's code (OptionPairCreate, OptionCreate, OptionSettle,
OptionHelpers). A seller locks the asset (a call) or the strike value (a put) with the pair's own account; offers of one asset,
strike and expiration share a book, and match there. An offer names what was matched against it.
The D rows are what the code does where we expected something else when we read it: written down first, then seen.
"""
import hashlib, sys

import clawback_drill as cd
import second_signer_drill as ss
from firewall_drill import Cast, close_time, usd
from keymoves_drill import AM, NOT_AM, account_id, need
from second_signer_drill import NAME, NEXT, created, final, held

FEE = 1000
PUT, MARKET, SELL = 0x10000, 0x20000, 0x80000
EXPIRE, CLOSE, EXERCISE = 0x10000, 0x20000, 0x40000
MALFORMED = final("temMALFORMED")


def says(code, predicted=True):
    """xrpld applies it with `code`; our engine calls it Valid, and says the code beforehand (or that it cannot)."""
    return (code, code, "Valid", "code:" + code if predicted else "unknown:", ())


SEEN = says("tesSUCCESS", False)
TABLE = {}
for i, (k, n) in enumerate(NAME.items()):
    x = NAME[NEXT[k]]
    TABLE.update({
        f"OS-{k}": (f"the {n} account sells a call: 100 GME at {10 + i} dollars, half a dollar each", SEEN),
        f"OB-{k}": (f"the {x} account buys it", SEEN),
        f"OX-{k}": (f"the {x} account exercises it", SEEN),
        f"OQ-{k}": (f"the {n} account offers 150: not a multiple of 100", MALFORMED),
        f"OE-{k}": (f"the {n} account's other call, nobody bought it: expired by its owner", says("tecEXPIRED"))})
TABLE.update({
    "P1": ("a pair, GME and dollars", says("tesSUCCESS")), "P2": ("the same the other way round", says("tecDUPLICATE")),
    "P3": ("GME and GME", MALFORMED), "P4": ("a currency whose code is the letters XRP", final("temBAD_CURRENCY")),
    "P5": ("a pair, the fee a drop short of an owner reserve", held("telINSUF_FEE_P")), "P6": ("a pair, GME and XRP", says("tesSUCCESS")),
    "C1": ("a call on a pair there is not", says("tecNO_ENTRY")), "C2": ("a call for more GME than one has", says("tecINSUFFICIENT_FUNDS")),
    "C3": ("a put for more dollars than one has", says("tecINSUFFICIENT_FUNDS")),
    "C4": ("a put for more XRP than one has", says("tecUNFUNDED_PAYMENT")),
    "C7": ("a strike above 2^63 - 1: xrpld throws", final("tefEXCEPTION")),
    "C5": ("a call, its seller's GME frozen", says("tecINSUFFICIENT_FUNDS")), "C6": ("a flag it does not have", final("temINVALID_FLAG")),
    "S1": ("no flag", final("temINVALID_FLAG")), "S2": ("two flags", final("temINVALID_FLAG")),
    "S3": ("an option there is not", says("tecNO_ENTRY")), "S4": ("an offer there is not", says("tecNO_TARGET")),
    "S5": ("what one sold oneself, exercised", says("tecNO_PERMISSION")), "S6": ("another's offer, closed", says("tecNO_PERMISSION")),
    "S7": ("an account root named as the offer: xrpld throws", final("tefEXCEPTION")),
    "S8": ("a buyer's offer nobody took, closed", says("tesSUCCESS")),
    # What the code does where we expected something else.
    "D1": ("a call nobody bought, closed by its seller: its 100 GME stay locked", says("tesSUCCESS")),
    "D2": ("the same for a put that locked XRP: the ledger's own check stops it", says("tecINVARIANT_FAILED")),
    "D3a": ("a call is sold", SEEN), "D3b": ("and bought", SEEN),
    "D3": ("its seller expires it at once, before its time: the GME come back, the premium stays", says("tecEXPIRED")),
    "D3c": ("the buyer exercises: nothing arrives", says("tesSUCCESS")),
    "D4a": ("a call at 40 dollars is sold", SEEN), "D4b": ("and bought", SEEN), "D4c": ("another at 1 dollar is offered", SEEN),
    "D4": ("the buyer exercises, naming the other series: pays 1 dollar each, not 40", SEEN),
    "D5a": ("a put is sold", SEEN), "D5": ("a buyer of a call at that strike is matched with it", SEEN),
    "D6a": ("dollars of another issuer offered as the premium", SEEN),
    "D6": ("a seller who asks half a dollar is matched, and paid in those", SEEN),
    "D7a": ("a call offered for a premium in GME", SEEN),
    "D7": ("a buyer who offers dollars meets it in the book: xrpld throws", ("tefEXCEPTION", None, "Valid", "unknown:", ())),
    "D8": ("a call whose expiration is past", SEEN), "D9": ("a call for a quantity of 0", SEEN)})

cd.ROWS.clear()
cd.ROWS.update(TABLE)
cd.od.ROWS.update(cd.ROWS)
cd.RULES.clear()
cd.RULES.update({
    "moved": "for each algorithm: the premium, 50 dollars, goes to the seller; on exercise the buyer gets the 100 GME and pays the "
             "strike; an offer nobody took gives its GME back when it expires",
    "odd": "what each D row's words say of the balances is read from the ledger after it"})


def index(tag, *parts):
    return hashlib.sha512(b"\0" + tag + b"".join(parts)).hexdigest()[:64].upper()


def currency(code):
    return bytes(12) + code.encode() + bytes(5)


def option_index(issuer, code, strike, expiration):
    return index(b"$", account_id(issuer.address), currency(code), strike.to_bytes(8, "big"), expiration.to_bytes(4, "big"))


def offer_index(a, seq):
    return index(b"%", account_id(a.address), seq.to_bytes(4, "big"))


def run_OP(d):
    c = Cast(d, "G (issues dollars)", "M (issues GME)", "J (issues other dollars)", "W (sells)", "B (buys)", "X (has little)")
    G, M, J, W, B, X = c.more
    people = [*c.K.values(), W, B, X]
    gme = lambda v: {"currency": "GME", "issuer": M.address, "value": str(v)}  # noqa: E731
    GME, USD = ({"currency": n, "issuer": i.address} for n, i in (("GME", M), ("USD", G)))
    c.together([(f"{a.label} ripples by default", d.tx("AccountSet", a, fee=FEE, SetFlag=8)) for a in (G, M, J)])
    for what, limit in (("dollars", usd(G, 1_000_000)), ("GME", gme(1_000_000))):
        c.together([(f"{a.label} trusts {what}", d.tx("TrustSet", a, fee=FEE, LimitAmount=limit)) for a in people])
    d.setup("B trusts J", d.tx("TrustSet", B, fee=FEE, LimitAmount=usd(J, 1000)))
    d.setup("J pays B", d.tx("Payment", J, fee=FEE, Destination=B.address, Amount=usd(J, 500)))
    for a in people:
        few = a is X
        c.together([(f"dollars for {a.label}", d.tx("Payment", G, fee=FEE, Destination=a.address, Amount=usd(G, 50 if few else 20_000))),
                    (f"GME for {a.label}", d.tx("Payment", M, fee=FEE, Destination=a.address, Amount=gme(50 if few else 2_000)))])

    inc, late = d.reserve_inc, close_time(d) + 30 * 86400
    pair = lambda rid, x, y, fee=inc: d.one(rid, d.tx("OptionPairCreate", W, fee=fee, Asset=x, Asset2=y,  # noqa: E731
                                                       **({"LastLedgerSequence": d.net.current() + 3} if fee < inc else {})))
    pair("P1", GME, USD)
    pair("P2", USD, GME)
    pair("P3", GME, GME)
    pair("P4", {"currency": "0000000000000000000000005852500000000000", "issuer": M.address}, USD)
    pair("P6", GME, {"currency": "XRP"})
    # Last: our engine keeps what it holds, so a prediction for the same pair would wait for it.
    pair("P5", USD, {"currency": "XRP"}, inc - 1)

    def make(a, strike, flags=0, quantity=100, premium=None, expiration=late, asset=GME, **more):
        return d.tx("OptionCreate", a, fee=FEE, Asset=asset, StrikePrice=strike if isinstance(strike, str) and strike.isdigit() else usd(G, strike),
                    Premium=premium or usd(G, "0.5"), Quantity=quantity, Expiration=expiration, Flags=flags, **more)

    settle = lambda a, option, offer, flags: d.tx("OptionSettle", a, fee=FEE, OptionID=option, OptionOfferID=offer, Flags=flags)  # noqa: E731

    def held_by(a, code, issuer):
        r = d.net.rpc("account_lines", account=a.address, peer=issuer.address, ledger_index="validated")
        return sum(float(x["balance"]) for x in r["lines"] if x["currency"] == code)

    has = lambda a: (held_by(a, "USD", G), held_by(a, "GME", M))  # noqa: E731

    def moved(rid, accounts, signed, *want):
        """The row, and what it does to each account's dollars and GME."""
        before = [has(a) for a in accounts]
        r = d.one(rid, signed)
        got = [tuple(round(y - x, 9) for x, y in zip(b, has(a))) for b, a in zip(before, accounts)]
        need(got == [tuple(map(float, w)) for w in want], f"{rid}: dollars and GME moved {got}, expected {want}")
        d.notes["balances_checked"] = d.notes.get("balances_checked", 0) + 1
        return r

    def offered(rid, a, *args, accounts=None, want=None, **more):
        at = d.net.seq(a.address)
        signed = make(a, *args, **more)
        moved(rid, accounts, signed, *want) if want else d.one(rid, signed)
        return offer_index(a, at)

    for i, (k, a) in enumerate(c.K.items()):
        b, strike = c.K[NEXT[k]], 10 + i
        opt = option_index(M, "GME", strike, late)
        offered(f"OS-{k}", a, strike, SELL, accounts=[a], want=[(0, -100)])
        bought = offered(f"OB-{k}", b, strike, accounts=[a, b], want=[(50, 0), (-50, 0)])
        moved(f"OX-{k}", [a, b], settle(b, opt, bought, EXERCISE), (100 * strike, 0), (-100 * strike, 100))
        d.one(f"OQ-{k}", make(a, strike, quantity=150))
        at = d.net.seq(a.address)
        d.setup(f"{a.label} offers another call", make(a, strike, SELL))
        moved(f"OE-{k}", [a], settle(a, opt, offer_index(a, at), EXPIRE), (0, 100))

    d.one("C1", make(B, 5, asset={"currency": "GME", "issuer": J.address}))
    d.one("C2", make(X, 5, SELL))
    d.one("C3", make(X, 5, SELL | PUT))
    d.one("C4", make(X, str(10 ** 13), SELL | PUT, premium="1"))
    d.setup("M freezes X's GME", d.tx("TrustSet", M, fee=FEE, LimitAmount={"currency": "GME", "issuer": X.address, "value": "0"}, Flags=0x100000))
    d.setup("M pays X 200 GME more", d.tx("Payment", M, fee=FEE, Destination=X.address, Amount=gme(200)))
    d.one("C5", make(X, 5, SELL))
    d.one("C6", make(B, 5, 0x40000))
    d.one("C7", make(B, "1e19"))

    opt = option_index(M, "GME", 30, late)
    at = d.net.seq(W.address)
    d.setup("W sells a call at 30", make(W, 30, SELL))
    sold = offer_index(W, at)
    at = d.net.seq(B.address)
    d.setup("B asks for one at 31", make(B, 31))
    asked = offer_index(B, at)
    root = index(b"a", account_id(W.address))
    d.one("S1", settle(W, opt, sold, 0))
    d.one("S2", settle(W, opt, sold, EXPIRE | CLOSE))
    d.one("S3", settle(W, "AB" * 32, sold, CLOSE))
    d.one("S4", settle(W, opt, "AB" * 32, CLOSE))
    d.one("S5", settle(W, opt, sold, EXERCISE))
    d.one("S6", settle(B, opt, sold, CLOSE))
    d.one("S7", settle(W, opt, root, CLOSE))
    d.one("S8", settle(B, option_index(M, "GME", 31, late), asked, CLOSE))

    moved("D1", [W], settle(W, opt, sold, CLOSE), (0, 0))
    at = d.net.seq(W.address)
    d.setup("W sells a put for XRP", make(W, "50000", SELL | PUT, premium="1"))
    d.one("D2", settle(W, option_index(M, "GME", 50000, late), offer_index(W, at), CLOSE))
    need("node" in d.net.rpc("ledger_entry", index=offer_index(W, at), ledger_index="validated"), "D2: the offer is still there")

    s = offered("D3a", W, 35, SELL)
    b = offered("D3b", B, 35, accounts=[W, B], want=[(50, 0), (-50, 0)])
    opt = option_index(M, "GME", 35, late)
    moved("D3", [W, B], settle(W, opt, s, EXPIRE), (0, 100), (0, 0))
    moved("D3c", [W, B], settle(B, opt, b, EXERCISE), (0, 0), (0, 0))

    offered("D4a", W, 40, SELL)
    b = offered("D4b", B, 40)
    offered("D4c", B, 1)
    moved("D4", [W, B], settle(B, option_index(M, "GME", 1, late), b, EXERCISE), (100, 0), (-100, 100))

    s = offered("D5a", W, 45, SELL | PUT)
    b = offered("D5", B, 45, accounts=[W, B], want=[(50, 0), (-50, 0)])
    with_ = d.net.rpc("ledger_entry", index=b, ledger_index="validated")["node"]["SealedOptions"]
    need([x["SealedOption"]["OptionOfferID"] for x in with_] == [s], "D5: the call is matched with the put")

    offered("D6a", B, 46, premium=usd(J, 1))
    j = held_by(W, "USD", J)
    offered("D6", W, 46, SELL, accounts=[W], want=[(0, -100)])
    need(held_by(W, "USD", J) == j + 100, "D6: the seller has 100 dollars of the other issuer")

    offered("D7a", W, 47, SELL, premium=gme(1))
    d.one("D7", make(B, 47, LastLedgerSequence=d.net.current() + 3))
    d.one("D8", make(B, 48, expiration=close_time(d) - 86400))
    d.one("D9", make(B, 49, quantity=0))
    d.save()


cd.NETS.clear()
for n, port, checker, what in (("OP", 17700, "pq_mempool_check_own", "AlphaNet's options"),
                               ("OP0", 17750, "pq_mempool_check_esckey", "AlphaNet's options, our engine before it had their rules")):
    cd.NETS[n] = ("xrpld-compose-1221", port, AM, NOT_AM, checker, [])
    cd.WHAT[n], cd.EXPECTED_ROWS[n], cd.RUNS[n] = what, len(TABLE), run_OP

if __name__ == "__main__":
    cd.main()
