#!/usr/bin/env python3
"""futures_drill.py: the last two of AlphaNet's families, with every algorithm: perpetual futures (PerpExchangeSet,
PerpExchangeDelete, PerpMarketSet, PerpMarketDelete, MarginDeposit, MarginWithdraw, PerpOrderCreate, PerpOrderCancel,
PerpLiquidate, PerpRefresh) and smart contracts (ContractCreate, ContractModify, ContractDelete, ContractClawback,
ContractUserDelete, ContractCall). On private networks of OUR merge of XRPLF's public branches, NOT AlphaNet's build; our engine
is branch pq/alphanet-own-rules.

    futures_drill.py --net FC|FC0 --dir <drill dir> --servers <xrpld builds> --r0home <RISC0_HOME>

FC   AlphaNet's amendments; our engine with the sixteen types' own rules.
FC0  the same rows and the same expected results with our engine as it was that morning (its commit d995fdad).

Expected, written before the run: TABLE. The rules, read in xrpld's code (Perp*.cpp, Margin*.cpp, PerpHelpers.cpp, Contract*.cpp,
ContractUtils.cpp). A function's parameters are of two serialized types our SDK does not write yet, so the transactions that have
them are signed by the server itself, with throwaway secp256k1 keys.
"""
import time

import clawback_drill as cd
from firewall_drill import Cast, close_time
from keymoves_drill import AM, NOT_AM, need
from options_drill import says
from second_signer_drill import NAME, NEXT, created, final, held

FEE = 1000
OK, SEEN, MALFORMED, NO = says("tesSUCCESS"), says("tesSUCCESS", False), final("temMALFORMED"), says("tecNO_PERMISSION")
NONE = says("tecNO_ENTRY")
XRP = {"currency": "XRP"}
# A module with one function, `go`, that takes nothing and returns 1.
WASM = "0061736D010000000105016000017F0302010007060102676F00000A0601040041010B"
GO = "676F"
TABLE = {}
for k, n in NAME.items():
    TABLE.update({
        f"MD-{k}": (f"the {n} account opens a margin account with 100 XRP", OK), f"PO-{k}": (f"the {n} account bids for 1, far below the price", SEEN),
        f"PC-{k}": (f"the {n} account cancels it", OK), f"MW-{k}": (f"the {n} account takes 1 XRP back", SEEN),
        f"CC-{k}": (f"the {n} account calls a contract", SEEN)})
TABLE.update({
    "E1": ("an exchange without a chunk", MALFORMED), "E2": ("a fee above a tenth", MALFORMED), "E3": ("an exchange", OK), "E4": ("its fee raised", NO), "E5": ("lowered", OK),
    "E6": ("changed by another", NO), "E7": ("a scale, in XRP", MALFORMED),
    "M1": ("a market of dollars in dollars", MALFORMED), "M2": ("tiers that do not rise", MALFORMED), "M3": ("a market", SEEN), "M4": ("the same again", says("tecDUPLICATE")),
    "M5": ("on another's exchange", NO), "M6": ("its cap raised", NO), "M7": ("lowered", OK), "M8": ("another tick", MALFORMED),
    "G1": ("dollars into an exchange of XRP", says("tecWRONG_ASSET")), "G2": ("into an exchange there is not", NONE), "G3": ("nothing", final("temBAD_AMOUNT")),
    "G4": ("more than it has", says("tecINSUFFICIENT_FUNDS")), "G5": ("its cover, by a stranger", NO), "G6": ("by its owner", OK),
    "W1": ("two flags", final("temINVALID_FLAG")), "W2": ("by who has no margin account", NONE), "W3": ("more than the cover", says("tecINSUFFICIENT_FUNDS")),
    "O1": ("at a price of nothing", MALFORMED), "O2": ("in a market there is not", NONE), "O3": ("by who has no margin account", NONE),
    "O4": ("in place of order 0", final("temBAD_SEQUENCE")), "O5": ("it has ended", says("tecEXPIRED")), "O6": ("another's order cancelled", NO),
    "O7": ("an order there is not, cancelled", NONE),
    "L1": ("neither to the book nor taken over", final("temINVALID_FLAG")), "L2": ("of an account that holds nothing", NONE),
    "R1": ("nothing named", MALFORMED), "R2": ("a market there is not", NONE), "R3": ("the market", SEEN),
    "D1": ("an exchange with a market, deleted", says("tecHAS_OBLIGATIONS")), "D2": ("a market deleted by another", NO), "D3": ("deleted", OK),
    # contracts
    "N1": ("no functions", final("temARRAY_EMPTY")), "N2": ("one function twice", final("temREDUNDANT")), "N3": ("neither code nor hash", MALFORMED),
    "N4": ("a hash of no code that is there", MALFORMED), "N5": ("a contract", SEEN), "N6": ("a second one of the same code, by its hash", OK),
    "N7": ("a function with a parameter that takes a payment", SEEN), "N8": ("a parameter with a flag there is not", final("temINVALID_FLAG")),
    "N9": ("two flags that make it lasting", final("temINVALID_FLAG")),
    "K1": ("no gas", final("temBAD_LIMIT")), "K2": ("a function it does not have", NONE), "K3": ("an account that is no contract", says("tecNO_TARGET")),
    "K4": ("the fee a drop short of its gas", held("telINSUF_FEE_P")), "K5": ("more gas than there may be", final("tefEXCEEDS_LIMIT")),
    "K6": ("5 drops paid with it", SEEN), "K7": ("nothing paid", final("temBAD_AMOUNT")), "K8": ("more than it has", says("tecUNFUNDED")),
    "K9": ("not the parameter it has", says("tecINVALID_PARAMETERS")),
    "Y1": ("changed by another", NO), "Y2": ("to code there is not", MALFORMED), "Y3": ("a new owner, for the base fee", OK), "Y4": ("by the old owner", NO),
    "Y5": ("deleted by another", NO), "Y6": ("an account that is no contract, deleted", NO), "Y7": ("ContractClawback: off", final("temDISABLED")),
    "Y8": ("ContractUserDelete: off", final("temDISABLED"))})

cd.ROWS.clear()
cd.ROWS.update(TABLE)
cd.od.ROWS.update(cd.ROWS)
cd.RULES.clear()
cd.RULES["margin"] = "for each algorithm: 100 XRP arrive in its margin account, and 1 comes back"


def run_FC(d):
    c = Cast(d, "E (owns the exchange)", "O1 (an oracle)", "O2 (an oracle)", "O3 (an oracle)", "X (a stranger)", "W (makes contracts)", "B (calls them)")
    E, O1, O2, O3, X, W, B = c.more
    xrp = lambda a: int(d.net.account(a.address, "validated")["Balance"])  # noqa: E731
    USD = {"currency": "USD", "issuer": X.address}
    said = lambda o: d.tx("OracleSet", o, fee=FEE, OracleDocumentID=1, Provider="70", AssetClass="63", LastUpdateTime=int(time.time()),  # noqa: E731
                          PriceDataSeries=[{"PriceData": {"BaseAsset": "XRP", "QuoteAsset": "USD", "AssetPrice": "14", "Scale": 1}}])
    quote = lambda: c.together([(f"{o.label} says 2 dollars", said(o)) for o in (O1, O2, O3)])  # noqa: E731
    quote()

    base = dict(Asset=XRP, LiquidationPenalty=1000, LiquidationChunkMin="10000", MakerFee=10)
    ex = lambda a, **f: d.tx("PerpExchangeSet", a, fee=FEE, **f)  # noqa: E731
    d.one("E1", ex(E, **{n: v for n, v in base.items() if n != "LiquidationChunkMin"}))
    d.one("E2", ex(E, **dict(base, MakerFee=10_001)))
    d.one("E7", ex(E, Scale=1, **base))
    at = d.net.seq(E.address)
    d.one("E3", ex(E, **base))
    exchange = created(d.net.wait_tx(_last(d), None), "PerpExchange")[0]["LedgerIndex"]
    d.notes["exchange_made_with_sequence"] = at
    d.one("E4", ex(E, ExchangeID=exchange, MakerFee=11))
    d.one("E5", ex(E, ExchangeID=exchange, MakerFee=9))
    d.one("E6", ex(X, ExchangeID=exchange, MakerFee=1))

    tier = lambda n, i, m: {"MarginTier": {"NotionalMax": str(n), "InitialMarginRate": i, "MaintenanceMarginRate": m}}  # noqa: E731
    terms = dict(ExchangeID=exchange, BaseAsset="XRP", QuoteAsset="USD", IndexMaxLedgers=10, PriceTick="0.0001", LotSize="1", OpenInterestMax="1000000", OrderPriceBand=10_000,
                 IndexOracles=[{"IndexOracle": {"Owner": o.address, "OracleDocumentID": 1}} for o in (O1, O2, O3)],
                 MarginTiers=[tier(100_000, 10_000, 5_000), tier(1_000_000, 20_000, 10_000)])
    mk = lambda a, **f: d.tx("PerpMarketSet", a, fee=FEE, **f)  # noqa: E731
    d.one("M1", mk(E, **dict(terms, BaseAsset="USD")))
    d.one("M2", mk(E, **dict(terms, MarginTiers=[tier(2, 20, 10), tier(1, 30, 15)])))
    quote()
    d.one("M3", mk(E, **terms))
    market = created(d.net.wait_tx(_last(d), None), "PerpMarket")[0]["LedgerIndex"]
    d.one("M4", mk(E, **terms))
    d.one("M5", mk(X, **dict(terms, BaseAsset="EUR")))
    d.one("M6", mk(E, MarketID=market, OpenInterestMax="1000001"))
    d.one("M7", mk(E, MarketID=market, OpenInterestMax="999999"))
    d.one("M8", mk(E, MarketID=market, PriceTick="1"))

    put = lambda a, v, flags=0, i=exchange: d.tx("MarginDeposit", a, fee=FEE, ExchangeID=i, Amount=v, Flags=flags)  # noqa: E731
    take = lambda a, v, flags=0: d.tx("MarginWithdraw", a, fee=FEE, ExchangeID=exchange, Amount=v, Flags=flags)  # noqa: E731
    order = lambda a, price="0.5", m=market, **f: d.tx("PerpOrderCreate", a, fee=FEE, MarketID=m, LimitPrice=price, Size="1", **f)  # noqa: E731
    away = lambda a, n, **f: d.tx("PerpOrderCancel", a, fee=FEE, OfferSequence=n, **f)  # noqa: E731
    d.one("G1", put(X, dict(USD, value="1")))
    d.one("G2", put(X, "5", i="AB" * 32))
    d.one("G3", put(X, "0"))
    d.one("G4", put(X, str(10 ** 16)))
    d.one("G5", put(X, "5", 0x10000))
    d.one("G6", put(E, "50000000", 0x10000))
    for k, a in c.K.items():
        was = xrp(a)
        d.one(f"MD-{k}", put(a, "100000000"))
        need(xrp(a) - was == -100_000_000 - FEE, f"MD-{k}: 100 XRP left the account")
        quote()   # a price is good for a minute
        at = d.net.seq(a.address)
        d.one(f"PO-{k}", order(a))
        if k == "secp":
            d.one("O6", away(X, at, Owner=a.address))
        d.one(f"PC-{k}", away(a, at))
        was = xrp(a)
        d.one(f"MW-{k}", take(a, "1000000"))
        need(xrp(a) - was == 1_000_000 - FEE, f"MW-{k}: 1 XRP came back")
        d.notes["margins_checked"] = d.notes.get("margins_checked", 0) + 1
    S = c.K["secp"]
    d.one("W1", take(E, "5", 0x30000))
    d.one("W2", take(X, "5"))
    d.one("W3", take(E, "60000000", 0x10000))
    quote()
    d.one("O1", order(S, "0"))
    d.one("O2", order(S, m="AB" * 32))
    d.one("O3", order(X))
    d.one("O4", order(S, OfferSequence=0))
    d.one("O5", order(S, Expiration=close_time(d) - 3600))
    d.one("O7", away(S, 5))
    margin = d.net.rpc("account_objects", account=S.address, type="margin_account", ledger_index="validated")["account_objects"][0]["index"]
    force = lambda a, flags: d.tx("PerpLiquidate", a, fee=FEE, MarginAccountID=margin, MarketID=market, Flags=flags)  # noqa: E731
    d.one("L1", force(c.K["ed"], 0))
    d.one("L2", force(c.K["ed"], 0x10000))
    d.one("R1", d.tx("PerpRefresh", X, fee=FEE))
    d.one("R2", d.tx("PerpRefresh", X, fee=FEE, MarketID="AB" * 32))
    d.one("R3", d.tx("PerpRefresh", X, fee=FEE, MarketID=market))
    d.one("D1", d.tx("PerpExchangeDelete", E, fee=FEE, ExchangeID=exchange))
    d.one("D2", d.tx("PerpMarketDelete", X, fee=FEE, MarketID=market))
    d.one("D3", d.tx("PerpMarketDelete", E, fee=FEE, MarketID=market))

    # ---- contracts: signed by the server
    price = d.reserve_inc + len(WASM) // 2 * 500 + 10

    def by_server(kind, a, fee, **f):
        t = d.fill(dict({"TransactionType": kind, "Account": a.address}, **f), a, fee=fee)
        for x in ("SigningPubKey", "TxnSignature"):
            t.pop(x, None)
        r = d.net.rpc("sign", seed=a.seed, key_type=a.kt, tx_json=t, offline=True)
        need("tx_blob" in r, f"{kind} signed by the server: {r.get('error_message') or r.get('error')}")
        r["tx_json"].setdefault("hash", r.get("hash"))
        return dict(r, hash=r["tx_json"]["hash"])

    fn = lambda name=GO, *ps: {"Function": dict({"FunctionName": name}, **({"Parameters": list(ps)} if ps else {}))}  # noqa: E731
    par = lambda flag=0x10000: {"Parameter": {"ParameterFlag": flag, "ParameterType": {"type": "AMOUNT"}}}  # noqa: E731
    val = lambda drops, flag=0x10000: {"Parameter": {"ParameterFlag": flag, "ParameterValue": {"type": "AMOUNT", "value": str(drops)}}}  # noqa: E731
    make = lambda rid, *fs, **f: d.one(rid, by_server("ContractCreate", W, price, ContractCode=WASM, **dict({"Functions": list(fs)} if fs else {}, **f)))  # noqa: E731
    made = lambda: created(d.net.wait_tx(_last(d), None), "Contract")[0]["NewFields"]  # noqa: E731
    make("N1")
    make("N2", fn(), fn())
    d.one("N3", by_server("ContractCreate", W, price))
    d.one("N4", by_server("ContractCreate", W, price, ContractHash="AB" * 32))
    make("N8", fn(GO, par(1)))
    make("N9", fn(), Flags=0x30000)
    make("N5", fn())
    first = made()
    d.one("N6", by_server("ContractCreate", W, price, ContractHash=first["ContractHash"]))
    # The same code with a byte more (an empty custom section) is other code.
    other = WASM + "00020161"
    d.one("N7", by_server("ContractCreate", W, price + 2_000, ContractCode=other, Functions=[fn(GO, par())]))
    second = made()
    d.notes.update(contract=first["ContractAccount"], contract_that_is_paid=second["ContractAccount"])
    gas = 10_000
    call = lambda a, to=first, f=GO, g=gas, fee=None, **m: d.tx("ContractCall", a, fee=fee or g + FEE, ContractAccount=to["ContractAccount"], FunctionName=f, Gas=g, **m)  # noqa: E731
    for k, a in c.K.items():
        d.one(f"CC-{k}", call(a))
    d.one("K1", call(B, g=0, fee=FEE))
    d.one("K2", call(B, f="6E6F"))
    d.one("K3", call(B, to={"ContractAccount": X.address}))
    d.one("K5", call(B, g=1_000_001))
    paid = lambda rid, *ps: d.one(rid, by_server("ContractCall", B, gas + FEE, ContractAccount=second["ContractAccount"], FunctionName=GO, Gas=gas, Parameters=list(ps)))  # noqa: E731
    paid("K6", val(5))
    paid("K7", val(0))
    paid("K8", val(10 ** 16))
    paid("K9", val(5, 0))
    change = lambda a, fee=FEE, to=first, **f: d.tx("ContractModify", a, fee=fee, ContractAccount=to["ContractAccount"], **f)  # noqa: E731
    d.one("Y1", change(X, ContractHash=second["ContractHash"]))
    d.one("Y2", change(W, ContractHash="AB" * 32))
    d.one("Y3", change(W, d.base_fee, Owner=B.address))
    d.one("Y4", change(W, Owner=X.address))
    d.one("Y5", d.tx("ContractDelete", W, fee=FEE, ContractAccount=first["ContractAccount"]))
    d.one("Y6", d.tx("ContractDelete", W, fee=FEE, ContractAccount=X.address))
    d.one("Y7", d.tx("ContractClawback", W, fee=FEE, ContractAccount=first["ContractAccount"], Amount="5"))
    d.one("Y8", d.tx("ContractUserDelete", W, fee=FEE, ContractAccount=first["ContractAccount"], Gas=5))
    # Last: our engine keeps what it holds.
    d.one("K4", call(B, fee=gas + d.base_fee - 1, LastLedgerSequence=d.net.current() + 3))
    d.save()


def _last(d):
    """The hash of the last row sent."""
    return d.rows[-1]["hash"]


cd.NETS.clear()
for n, port, checker, what in (("FC", 18100, "pq_mempool_check_own", "perpetual futures, and contracts"),
                               ("FC0", 18150, "pq_mempool_check_esckey", "the same, our engine before it had their rules")):
    cd.NETS[n] = ("xrpld-compose-1221", port, AM, NOT_AM, checker, [])
    cd.WHAT[n], cd.EXPECTED_ROWS[n], cd.RUNS[n] = what, len(TABLE), run_FC

if __name__ == "__main__":
    cd.main()
