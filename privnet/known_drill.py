#!/usr/bin/env python3
"""known_drill.py: the transaction types the main network has too, on AlphaNet's code: what refuses them first, what AlphaNet's
amendments add to them (OfferQualifiers, MPTStructuredData, VaultContinuousAccrual, StructuredCredit, LoanCollateral, AMMCurves,
fixTokenEscrowV1_1), and whether our engine says beforehand what the ledger will make of them. On private networks of OUR merge
of XRPLF's public branches, NOT AlphaNet's build; our engine is branch pq/alphanet-own-rules.

    known_drill.py --net KA|KB|KC|KD|KA0|KB0|KC0|KD0 --dir <drill dir> --servers <xrpld builds> --r0home <RISC0_HOME>

KA   offers, payments, an account's settings, signer lists, checks, lines.
KB   NFTs, tokens, clawback, credentials, identities, prices, domains, preauthorization, tickets.
KC   escrows, channels, pools, vaults, what a loan broker lends on.
KD   what costs more than the usual fee: an escrow's code, the fuel to run it, many instalments of a loan at once.
...0 the same rows and the same expected results with our engine before it had these rules (its commit 75e71a15).

Expected: TABLE. What xrpld answers was written before the first run, from its code (each type's `.cpp`). Where our engine can
say the result beforehand and where not (`says(code, False)`: it says that it cannot) was corrected after a first run.
"""
import time

import clawback_drill as cd
from firewall_drill import Cast, close_time
from keymoves_drill import AM, NOT_AM, Acct
from options_drill import says
from second_signer_drill import created, final, held

FEE = 1000
OK, SEEN, BAD, NO = says("tesSUCCESS"), says("tesSUCCESS", False), final("temMALFORMED"), says("tecNO_PERMISSION")
NONE, FLAG, AMOUNT = says("tecNO_ENTRY"), final("temINVALID_FLAG"), final("temBAD_AMOUNT")


def silent(code):
    """A type our engine does not say results for."""
    return (code, code, "Valid", None, ())


XRP = {"currency": "XRP"}
KA = {
    # offers
    "O1": ("an offer that waits", SEEN), "O2": ("all or none, waits", SEEN), "O3": ("post only, waits", SEEN),
    "O4": ("post only, but it would meet one", says("tecWOULD_CROSS", False)), "O5": ("at least half of it at a time", SEEN),
    "O6": ("all or none, and at once", FLAG), "O7": ("post only, and selling", FLAG), "O8": ("post only, and at once", FLAG),
    "O9": ("at least more than all of it", BAD), "O10": ("at least so much of the other asset", BAD), "O11": ("all or none, and at least half", BAD),
    "O12": ("XRP for XRP", final("temBAD_OFFER")), "O13": ("a dollar for a dollar", final("temREDUNDANT")), "O14": ("expires at 0", final("temBAD_EXPIRATION")),
    "O15": ("in place of offer 0", final("temBAD_SEQUENCE")), "O16": ("a flag there is not", FLAG), "O17": ("at once, and all of it or nothing", FLAG),
    "O18": ("of euros one has not", says("tecUNFUNDED_OFFER")), "O19": ("expired already", says("tecEXPIRED")), "O20": ("offer 0 taken back", final("temBAD_SEQUENCE")),
    "O21": ("an offer taken back", OK), "O22": ("for nothing", final("temBAD_OFFER")),
    # payments
    "P1": ("5 drops", OK), "P2": ("to oneself", final("temREDUNDANT")), "P3": ("of nothing", AMOUNT), "P4": ("a new account, too little for it", says("tecNO_DST_INSUF_XRP")),
    "P5": ("more than there is", says("tecUNFUNDED_PAYMENT")), "P6": ("dollars", OK), "P7": ("dollars to who has no line", says("tecPATH_DRY")),
    "P8": ("XRP with a limit", final("temBAD_SEND_XRP_MAX")), "P9": ("some of the XRP", final("temBAD_SEND_XRP_PARTIAL")), "P10": ("at least 1, not in part", AMOUNT),
    "P11": ("without the tag it wants", says("tecDST_TAG_NEEDED")), "P12": ("a token", OK), "P13": ("a token to who did not ask for it", says("tecNO_AUTH")),
    "P14": ("a new account", OK), "P15": ("XRP, at a limited price", final("temBAD_SEND_XRP_LIMIT")),
    # settings
    "S1": ("a fee below nothing", final("temBAD_TRANSFER_RATE")), "S2": ("two digits", final("temBAD_TICK_SIZE")), "S3": ("one flag on and off", FLAG),
    "S4": ("a domain of 257 letters", held("telBAD_DOMAIN")), "S5": ("a domain", OK), "S6": ("a minter nobody named", BAD),
    # lists
    "L1": ("a list", OK), "L2": ("one account twice", final("temBAD_SIGNER")), "L3": ("a quorum they cannot reach", final("temBAD_QUORUM")),
    "L4": ("oneself on it", final("temBAD_SIGNER")), "L5": ("a voice of 0", final("temBAD_WEIGHT")), "L6": ("no list any more", OK), "L7": ("a quorum of nobody", BAD),
    # checks
    "C1": ("a check", OK), "C2": ("to oneself", final("temREDUNDANT")), "C3": ("cashed for more", says("tecPATH_PARTIAL")), "C4": ("cashed for so much and at least so much", BAD),
    "C5": ("cashed", OK), "C6": ("cashed again", NONE), "C7": ("one that has expired", says("tecEXPIRED")), "C8": ("taken back, there is none", NONE),
    # lines
    "T1": ("a line for XRP", final("temBAD_LIMIT")), "T2": ("a line", OK), "T3": ("a limit below 0", final("temBAD_LIMIT")), "T4": ("to oneself", final("temDST_IS_SRC")),
    "T5": ("to an account there is not", says("tecNO_DST")), "T6": ("a line for the letters XRP", final("temBAD_CURRENCY")),
    # keys, sponsors
    "R1": ("one's own key as another", final("temBAD_REGKEY")), "R2": ("a second key", OK), "R3": ("both sides of a sponsorship named", BAD),
    "R4": ("a sponsorship that changes nothing", final("temREDUNDANT")), "R5": ("a sponsorship of 0 drops", AMOUNT),
    # what is in the ledger
    "U1": ("an offer in place of one not made yet", final("temBAD_SEQUENCE")), "U2": ("one not made yet taken back", final("temBAD_SEQUENCE")),
    "U3": ("a line allowed, where nobody asks for it", final("tefNO_AUTH_REQUIRED")), "U4": ("a check over XRP cashed in dollars", BAD),
    "U5": ("a repair there is not", final("tefINVALID_LEDGER_FIX_TYPE")), "U6": ("a new account, paid in part", held("telNO_DST_PARTIAL")),
    "U7": ("seven paths", held("telBAD_PATH_COUNT"))}
KB = {
    "N1": ("an NFT with a fee that may not move", BAD), "N2": ("a fee above half", final("temBAD_NFTOKEN_TRANSFER_FEE")), "N3": ("an NFT", OK),
    "N4": ("another's offered", NONE), "N5": ("offered for 5 drops", OK), "N6": ("an offer to buy, from nobody", BAD), "N7": ("an offer to buy for nothing", AMOUNT),
    "N8": ("no offers taken back", BAD), "N9": ("no offer accepted", BAD), "N10": ("one's own offer accepted", says("tecCANT_ACCEPT_OWN_NFTOKEN_OFFER")),
    "N11": ("bought", OK), "N12": ("burned by who sold it", NONE), "N13": ("burned", OK), "N14": ("one's own offered to oneself", BAD),
    "M1": ("a token that says what its data mean", SEEN), "M2": ("data that mean something else", BAD), "M3": ("a schema nobody can read", BAD),
    "M4": ("a fee, but it may not move", BAD), "M5": ("a fee above half", final("temBAD_TRANSFER_FEE")), "M6": ("a token", OK), "M7": ("asked for", OK), "M8": ("asked for twice", says("tecDUPLICATE")),
    "M9": ("given back while one has some", says("tecHAS_OBLIGATIONS")), "M10": ("ended while it is out", says("tecHAS_OBLIGATIONS")), "M11": ("a schema and a holder at once", BAD),
    "M12": ("locked for all", OK), "M13": ("no such token", says("tecOBJECT_NOT_FOUND")), "M14": ("a schema of nine lists in a list", BAD),
    "K1": ("nothing taken back", AMOUNT), "K2": ("taken back, not allowed", NO), "K3": ("dollars taken back", OK), "K4": ("from a holder named twice", BAD),
    "R1": ("a credential of no type", BAD), "R2": ("a credential", OK), "R3": ("the same again", says("tecDUPLICATE")), "R4": ("accepted by another", NONE), "R5": ("accepted", OK),
    "R6": ("nobody's deleted", BAD), "R7": ("deleted", OK), "R8": ("a type of 65 letters", BAD),
    "D1": ("an identity of nothing", final("temEMPTY_DID")), "D2": ("an identity", OK), "D3": ("deleted", OK), "D4": ("deleted again", NONE), "D5": ("257 letters of it", BAD),
    "Q1": ("no prices", final("temARRAY_EMPTY")), "Q2": ("a price", OK), "Q3": ("a price from long ago", says("tecINVALID_UPDATE_TIME")), "Q4": ("deleted", OK), "Q5": ("deleted again", NONE),
    "Q6": ("eleven prices", final("temARRAY_TOO_LARGE")), "Q7": ("the price of XRP in XRP", BAD), "Q8": ("one price twice", BAD), "Q9": ("21 digits", BAD),
    "W1": ("a domain for nobody", final("temARRAY_EMPTY")), "W2": ("a domain", OK), "W3": ("one kind twice", BAD), "W4": ("another's deleted", NO), "W5": ("deleted", OK), "W6": ("domain 0 deleted", BAD),
    "X1": ("oneself let in", final("temCANNOT_PREAUTH_SELF")), "X2": ("one in and one out", BAD), "X3": ("one let in", OK), "X4": ("let in twice", says("tecDUPLICATE")), "X5": ("no more", OK),
    "X6": ("no more, again", NONE), "Y1": ("no tickets", final("temINVALID_COUNT")), "Y2": ("251 tickets", final("temINVALID_COUNT")), "Y3": ("two tickets", OK)}
KC = {
    "E1": ("an escrow for ever", final("temBAD_EXPIRATION")), "E2": ("it ends before it opens", final("temBAD_EXPIRATION")), "E3": ("an escrow", OK), "E4": ("dollars, whose issuer does not allow it", NO),
    "E5": ("dollars whose issuer signs no more", OK), "E6": ("of nothing", AMOUNT), "E7": ("taken back too early", NO), "E8": ("neither a time nor a condition", BAD),
    "E9": ("taken back, there is none", says("tecNO_TARGET")), "E10": ("finished with fuel, and there is no code", final("tefNO_BYTECODE")),
    "H1": ("a channel to oneself", final("temDST_IS_SRC")), "H2": ("a channel", OK), "H3": ("nothing added", AMOUNT), "H4": ("added by another", NO), "H5": ("to a channel there is not", NONE), "H6": ("5 drops added", OK),
    "A1": ("one asset twice", final("temBAD_AMM_TOKENS")), "A2": ("a fee above 1%", final("temBAD_FEE")), "A3": ("a curve there is not", BAD), "A4": ("a curve that is off", final("temDISABLED")),
    "A5": ("bins of a size there is not", BAD), "A6": ("ranges without a tier", BAD), "A7": ("a pool", OK), "A8": ("the same again", says("tecDUPLICATE")), "A9": ("no way to pay in named", BAD),
    "A10": ("paid in", OK), "A11": ("into a bin of a plain pool", BAD), "A12": ("a range the wrong way round", BAD), "A13": ("a vote", OK), "A14": ("a vote for 0 steepness", BAD),
    "A15": ("shares of no bin", BAD), "A16": ("1 dollar paid out", OK), "A17": ("a pool in bins", SEEN), "A18": ("paid out of a pool there is not", held("terNO_AMM")), "A19": ("a pool of dollars that do not ripple", held("terNO_RIPPLE")),
    "V1": ("a vault", silent("tesSUCCESS")), "V2": ("rolling, never closed", BAD), "V3": ("rolling, no first window", BAD), "V4": ("a fee above half", BAD), "V5": ("counted as it is earned", BAD),
    "V6": ("counted the old way", BAD), "V7": ("seven parts", BAD), "V8": ("nothing new", BAD), "V9": ("nothing put in", AMOUNT), "V10": ("a period without a fee", BAD),
    "V11": ("with a fee to come in", silent("tesSUCCESS")), "V12": ("a new fee", silent("tesSUCCESS")), "V13": ("a fee raised with money in it", silent("tecNO_PERMISSION")),
    "V14": ("rolling", silent("tesSUCCESS")), "V15": ("paid in before the window opens", silent("tecTOO_SOON")), "V16": ("in two parts", silent("tesSUCCESS")),
    "B1": ("lent on nothing", BAD), "B2": ("sold before it is called", BAD), "B3": ("a bonus above 15%", BAD), "B4": ("one source of prices twice", BAD), "B5": ("prices of any age", BAD),
    "B6": ("no such vault", silent("tecNO_ENTRY")), "B7": ("collateral in and out", FLAG), "B8": ("at least so much, nothing sold", BAD), "B9": ("called, and impaired", FLAG),
    "B10": ("more collateral for no loan", silent("tecNO_ENTRY")), "B11": ("terms changed", final("temINVALID"))}
KD = {
    "D1": ("an escrow with code, the fee a drop short", held("telINSUF_FEE_P")), "D2": ("an escrow whose code says yes, at its exact fee", SEEN),
    "D3": ("finished without fuel", final("tefBYTECODE_NOT_INCLUDED")), "D4": ("finished, the fee a drop short for the fuel", held("telINSUF_FEE_P")),
    "D5": ("finished, at the exact fee", silent("tesSUCCESS")), "D6": ("an escrow whose code says no", SEEN), "D7": ("finished: the code refuses", silent("tecBYTECODE_REJECTED")),
    "D8": ("a hundred instalments paid at once, the fee a drop short", held("telINSUF_FEE_P")), "D9": ("the same at the exact fee", silent("tesSUCCESS"))}
ALL = {"KA": KA, "KB": KB, "KC": KC, "KD": KD}


def cast(d):
    c = Cast(d, "G (issues dollars, euros, a token)", "A", "B", "Z (issues dollars, then signs no more)", "X (a stranger)")
    G, A, B, Z, X = c.more
    money = lambda code, v, by=G: {"currency": code, "issuer": by.address, "value": str(v)}  # noqa: E731
    d.setup("G ripples by default", d.tx("AccountSet", G, fee=FEE, SetFlag=8))
    c.together([(f"{a.label} trusts USD", d.tx("TrustSet", a, fee=FEE, LimitAmount=money("USD", 100_000))) for a in (A, B)])
    c.together([(f"{a.label} trusts EUR", d.tx("TrustSet", a, fee=FEE, LimitAmount=money("EUR", 100_000))) for a in (A, B)])
    for a in (A, B):
        d.setup(f"G pays {a.label}", d.tx("Payment", G, fee=FEE, Destination=a.address, Amount=money("USD", 1_000)))
    m = d.setup("G's token", d.tx("MPTokenIssuanceCreate", G, fee=FEE, Flags=0x22, MaximumAmount="1000000"))["meta"]["mpt_issuance_id"]
    d.setup("B takes it", d.tx("MPTokenAuthorize", B, fee=FEE, MPTokenIssuanceID=m))
    return c, money, m


def begin(d, table):
    c, money, m = cast(d)

    def one(rid, kind, src, fee=FEE, **f):
        if table[rid][1][0][:3] == "ter" or table[rid][1][0][:3] == "tel":
            f["LastLedgerSequence"] = d.net.current() + 3
        return d.one(rid, d.tx(kind, src, fee=fee, **f))
    return c, money, m, one


def run_KA(d):
    c, money, m, one = begin(d, KA)
    G, A, B, Z, X = c.more
    offer = lambda rid, pays, gets, **f: one(rid, "OfferCreate", A, TakerPays=pays, TakerGets=gets, **f)  # noqa: E731
    d.setup("A has euros", d.tx("Payment", G, fee=FEE, Destination=A.address, Amount=money("EUR", 100)))
    usd = lambda v: money("USD", v)  # noqa: E731
    first = offer("O1", usd(5), "10000000")
    offer("O2", usd(6), "10000000", Flags=0x200000)
    offer("O3", usd(7), "10000000", Flags=0x400000)
    d.setup("B sells dollars", d.tx("OfferCreate", B, fee=FEE, TakerPays="3000000", TakerGets=usd(1)))
    offer("O4", usd(1), "4000000", Flags=0x400000)
    offer("O5", usd(8), "10000000", MinQuantity="5000000")
    offer("O6", usd(8), "10000000", Flags=0x220000)
    offer("O7", usd(8), "10000000", Flags=0x480000)
    offer("O8", usd(8), "10000000", Flags=0x420000)
    offer("O9", usd(8), "10000000", MinQuantity="10000001")
    offer("O10", usd(8), "10000000", MinQuantity=usd(1))
    offer("O11", usd(8), "10000000", MinQuantity="5000000", Flags=0x200000)
    offer("O12", "5", "6")
    offer("O13", usd(5), usd(6))
    offer("O14", usd(5), "6", Expiration=0)
    offer("O15", usd(5), "6", OfferSequence=0)
    offer("O16", usd(5), "6", Flags=0x800000)
    offer("O17", usd(5), "6", Flags=0x60000)
    one("O18", "OfferCreate", B, TakerPays="5", TakerGets=money("EUR", 5))
    offer("O19", usd(5), "6", Expiration=close_time(d) - 100)
    one("O20", "OfferCancel", A, OfferSequence=0)
    one("O21", "OfferCancel", A, OfferSequence=first["sequence"])
    offer("O22", usd(5), "0")
    pay = lambda rid, to, amount, src=A, **f: one(rid, "Payment", src, Destination=to if isinstance(to, str) else to.address, Amount=amount, **f)  # noqa: E731
    new = [d.name(Acct(d.ref, "secp256k1"), n) for n in ("a new account", "another")]
    pay("P1", B, "5")
    pay("P2", A, "5")
    pay("P3", B, "0")
    pay("P4", new[0], "5")
    pay("P5", B, "90000000000000")
    pay("P6", B, usd(5))
    pay("P7", X, usd(5))
    pay("P8", B, "5", SendMax="6")
    pay("P9", B, "5", Flags=0x20000)
    pay("P10", B, usd(5), DeliverMin=usd(1))
    d.setup("X wants a tag", d.tx("AccountSet", X, fee=FEE, SetFlag=1))
    pay("P11", X, "5")
    pay("P12", B, {"mpt_issuance_id": m, "value": "5"}, src=G)
    pay("P13", A, {"mpt_issuance_id": m, "value": "5"}, src=G)
    pay("P14", new[1], str(20 * d.reserve_inc))
    pay("P15", B, "5", Flags=0x40000)
    one("S1", "AccountSet", A, TransferRate=5)
    one("S2", "AccountSet", A, TickSize=2)
    one("S3", "AccountSet", A, SetFlag=1, ClearFlag=1)
    one("S5", "AccountSet", A, Domain="61" * 20)
    one("S6", "AccountSet", A, SetFlag=10)
    who = lambda a, w=1: {"SignerEntry": {"Account": a.address, "SignerWeight": w}}  # noqa: E731
    one("L1", "SignerListSet", A, SignerQuorum=1, SignerEntries=[who(B)])
    one("L2", "SignerListSet", A, SignerQuorum=1, SignerEntries=[who(B), who(B)])
    one("L3", "SignerListSet", A, SignerQuorum=5, SignerEntries=[who(B), who(X)])
    one("L4", "SignerListSet", A, SignerQuorum=1, SignerEntries=[who(A)])
    one("L5", "SignerListSet", A, SignerQuorum=1, SignerEntries=[who(B, 0)])
    one("L6", "SignerListSet", A, SignerQuorum=0)
    one("L7", "SignerListSet", A, SignerQuorum=1)
    one("C1", "CheckCreate", A, Destination=B.address, SendMax="5000")
    check = d.net.rpc("account_objects", account=A.address, type="check", ledger_index="validated")["account_objects"][0]["index"]
    one("C2", "CheckCreate", A, Destination=A.address, SendMax="5000")
    one("C3", "CheckCash", B, CheckID=check, Amount="6000")
    one("C4", "CheckCash", B, CheckID=check, Amount="5000", DeliverMin="1")
    one("C5", "CheckCash", B, CheckID=check, Amount="5000")
    one("C6", "CheckCash", B, CheckID=check, Amount="5000")
    one("C7", "CheckCreate", A, Destination=B.address, SendMax="5000", Expiration=close_time(d) - 100)
    one("C8", "CheckCancel", A, CheckID=check)
    one("T1", "TrustSet", A, LimitAmount="5")
    one("T2", "TrustSet", X, LimitAmount=usd(100))
    one("T3", "TrustSet", A, LimitAmount=usd(-5))
    one("T4", "TrustSet", A, LimitAmount=money("USD", 5, A))
    one("T5", "TrustSet", A, LimitAmount=money("USD", 5, new[0]))
    one("T6", "TrustSet", A, LimitAmount=dict(usd(5), currency="0000000000000000000000005852500000000000"))
    one("R1", "SetRegularKey", A, RegularKey=A.address)
    one("R2", "SetRegularKey", A, RegularKey=B.address)
    one("R3", "SponsorshipSet", A, Sponsee=B.address, CounterpartySponsor=X.address, FeeAmountDelta="5")
    one("R4", "SponsorshipSet", A, Sponsee=B.address)
    one("R5", "SponsorshipSet", A, Sponsee=B.address, FeeAmountDelta="0")
    # refused for what is in the ledger
    offer("U1", usd(5), "6", OfferSequence=900_000_000)
    one("U2", "OfferCancel", A, OfferSequence=900_000_000)
    one("U3", "TrustSet", A, LimitAmount=usd(100_000), Flags=0x10000)
    d.setup("B writes A a check", d.tx("CheckCreate", B, fee=FEE, Destination=A.address, SendMax="5000"))
    check = d.net.rpc("account_objects", account=B.address, type="check", ledger_index="validated")["account_objects"][0]["index"]
    one("U4", "CheckCash", A, CheckID=check, Amount=usd(1))
    one("U5", "LedgerStateFix", A, fee=d.reserve_inc, LedgerFixType=9)
    # Last: our engine keeps what it holds.
    pay("U6", new[0], str(20 * d.reserve_inc), SendMax=usd(5), Flags=0x20000)
    pay("U7", B, money("EUR", 1), SendMax=usd(5), Paths=[[{"currency": "XRP"}]] * 7)
    one("S4", "AccountSet", A, Domain="61" * 257)
    d.save()


def run_KB(d):
    c, money, m, one = begin(d, KB)
    G, A, B, Z, X = c.more
    one("N1", "NFTokenMint", A, NFTokenTaxon=0, TransferFee=5)
    one("N2", "NFTokenMint", A, NFTokenTaxon=0, TransferFee=50_001, Flags=8)
    one("N3", "NFTokenMint", A, NFTokenTaxon=0, Flags=8)
    nft = d.net.rpc("account_nfts", account=A.address, ledger_index="validated")["account_nfts"][0]["NFTokenID"]
    one("N4", "NFTokenCreateOffer", B, NFTokenID=nft, Amount="5", Flags=1)
    one("N5", "NFTokenCreateOffer", A, NFTokenID=nft, Amount="5", Flags=1)
    offer = d.net.rpc("nft_sell_offers", nft_id=nft, ledger_index="validated")["offers"][0]["nft_offer_index"]
    one("N6", "NFTokenCreateOffer", B, NFTokenID=nft, Amount="5")
    one("N7", "NFTokenCreateOffer", B, NFTokenID=nft, Amount="0", Owner=A.address)
    one("N8", "NFTokenCancelOffer", A, NFTokenOffers=[])
    one("N9", "NFTokenAcceptOffer", B)
    one("N10", "NFTokenAcceptOffer", A, NFTokenSellOffer=offer)
    one("N14", "NFTokenCreateOffer", A, NFTokenID=nft, Amount="5", Flags=1, Destination=A.address)
    one("N11", "NFTokenAcceptOffer", B, NFTokenSellOffer=offer)
    one("N12", "NFTokenBurn", A, NFTokenID=nft)
    one("N13", "NFTokenBurn", B, NFTokenID=nft)
    make = lambda rid, **f: one(rid, "MPTokenIssuanceCreate", A, **f)  # noqa: E731
    make("M1", MPTokenSchema="0104", MPTokenMetadata="0100000005")
    make("M2", MPTokenSchema="0104", MPTokenMetadata="01000000")
    make("M3", MPTokenSchema="10")
    make("M4", TransferFee=5)
    make("M5", TransferFee=50_001, Flags=0x20)
    make("M6", Flags=0x02)
    one("M7", "MPTokenAuthorize", A, MPTokenIssuanceID=m)
    one("M8", "MPTokenAuthorize", A, MPTokenIssuanceID=m)
    d.setup("G gives A 5", d.tx("Payment", G, fee=FEE, Destination=A.address, Amount={"mpt_issuance_id": m, "value": "5"}))
    one("M9", "MPTokenAuthorize", A, MPTokenIssuanceID=m, Flags=1)
    one("M10", "MPTokenIssuanceDestroy", G, MPTokenIssuanceID=m)
    one("M11", "MPTokenIssuanceSet", G, MPTokenIssuanceID=m, MPTokenSchema="01", Holder=A.address)
    one("M12", "MPTokenIssuanceSet", G, MPTokenIssuanceID=m, Flags=1)
    one("M13", "MPTokenAuthorize", A, MPTokenIssuanceID="00000001" + m[8:])
    make("M14", MPTokenSchema="20" * 9 + "02")
    take = lambda rid, by, amount, **f: one(rid, "Clawback", by, Amount=amount, **f)  # noqa: E731
    take("K1", G, money("USD", 0, A))
    take("K2", G, money("USD", 1, A))
    d.setup("Z may take back", d.tx("AccountSet", Z, fee=FEE, SetFlag=16))
    d.setup("A trusts Z", d.tx("TrustSet", A, fee=FEE, LimitAmount=money("USD", 100, Z)))
    d.setup("Z pays A", d.tx("Payment", Z, fee=FEE, Destination=A.address, Amount=money("USD", 10, Z)))
    take("K3", Z, money("USD", 1, A))
    take("K4", Z, money("USD", 1, A), Holder=A.address)
    kind = "4B59"
    one("R1", "CredentialCreate", G, Subject=A.address, CredentialType="")
    one("R2", "CredentialCreate", G, Subject=A.address, CredentialType=kind)
    one("R3", "CredentialCreate", G, Subject=A.address, CredentialType=kind)
    one("R4", "CredentialAccept", B, Issuer=G.address, CredentialType=kind)
    one("R5", "CredentialAccept", A, Issuer=G.address, CredentialType=kind)
    one("R6", "CredentialDelete", A, CredentialType=kind)
    one("R7", "CredentialDelete", A, Issuer=G.address, CredentialType=kind)
    one("R8", "CredentialCreate", G, Subject=A.address, CredentialType="61" * 65)
    one("D1", "DIDSet", A)
    one("D2", "DIDSet", A, Data="61")
    one("D3", "DIDDelete", A)
    one("D4", "DIDDelete", A)
    one("D5", "DIDSet", A, Data="61" * 257)
    price = lambda cur: {"PriceData": {"BaseAsset": "XRP", "QuoteAsset": cur, "AssetPrice": "740", "Scale": 3}}  # noqa: E731
    unix = lambda: close_time(d) + 946684800  # noqa: E731
    feed = lambda rid, series, when: one(rid, "OracleSet", A, OracleDocumentID=1, Provider="61", AssetClass="62", LastUpdateTime=when, PriceDataSeries=series)  # noqa: E731
    feed("Q1", [], unix())
    feed("Q2", [price("USD")], unix())
    feed("Q3", [price("USD")], unix() - 10_000)
    one("Q4", "OracleDelete", A, OracleDocumentID=1)
    one("Q5", "OracleDelete", A, OracleDocumentID=1)
    feed("Q6", [price(x) for x in ("USD", "EUR", "GBP", "JPY", "CHF", "SEK", "NOK", "DKK", "PLN", "CZK", "HUF")], unix())
    feed("Q7", [price("XRP")], unix())
    feed("Q8", [price("USD"), price("USD")], unix())
    feed("Q9", [{"PriceData": dict(price("USD")["PriceData"], Scale=21)}], unix())
    ask = {"Credential": {"Issuer": G.address, "CredentialType": kind}}
    one("W1", "PermissionedDomainSet", A, AcceptedCredentials=[])
    one("W2", "PermissionedDomainSet", A, AcceptedCredentials=[ask])
    one("W3", "PermissionedDomainSet", A, AcceptedCredentials=[ask, ask])
    dom = d.net.rpc("account_objects", account=A.address, type="permissioned_domain", ledger_index="validated")["account_objects"][0]["index"]
    one("W4", "PermissionedDomainDelete", B, DomainID=dom)
    one("W5", "PermissionedDomainDelete", A, DomainID=dom)
    one("W6", "PermissionedDomainDelete", A, DomainID="0" * 64)
    one("X1", "DepositPreauth", A, Authorize=A.address)
    one("X2", "DepositPreauth", A, Authorize=B.address, Unauthorize=X.address)
    one("X3", "DepositPreauth", A, Authorize=B.address)
    one("X4", "DepositPreauth", A, Authorize=B.address)
    one("X5", "DepositPreauth", A, Unauthorize=B.address)
    one("X6", "DepositPreauth", A, Unauthorize=B.address)
    one("Y1", "TicketCreate", A, TicketCount=0)
    one("Y2", "TicketCreate", A, TicketCount=251)
    one("Y3", "TicketCreate", A, TicketCount=2)
    d.save()


def run_KC(d):
    c, money, m, one = begin(d, KC)
    G, A, B, Z, X = c.more
    inc = d.reserve_inc
    d.setup("A trusts Z", d.tx("TrustSet", A, fee=FEE, LimitAmount=money("USD", 100, Z)))
    d.setup("B trusts Z", d.tx("TrustSet", B, fee=FEE, LimitAmount=money("USD", 100, Z)))
    d.setup("Z pays A", d.tx("Payment", Z, fee=FEE, Destination=A.address, Amount=money("USD", 50, Z)))
    esc = lambda rid, amount, **f: one(rid, "EscrowCreate", A, Destination=B.address, Amount=amount, **f)  # noqa: E731
    t = lambda s: close_time(d) + s  # noqa: E731
    esc("E1", "5")
    esc("E2", "5", FinishAfter=t(500), CancelAfter=t(400))
    esc("E3", "5", FinishAfter=t(500), CancelAfter=t(900))
    esc("E4", money("USD", 5), FinishAfter=t(500), CancelAfter=t(900))
    d.setup("Z's key is nobody's", d.tx("SetRegularKey", Z, fee=FEE, RegularKey="rrrrrrrrrrrrrrrrrrrrBZbvji"))
    d.setup("Z signs no more", d.tx("AccountSet", Z, fee=FEE, SetFlag=4))
    esc("E5", money("USD", 5, Z), FinishAfter=t(500), CancelAfter=t(900))
    esc("E6", "0", FinishAfter=t(500))
    mine = [o for o in d.net.rpc("account_objects", account=A.address, type="escrow", ledger_index="validated")["account_objects"] if o["Amount"] == "5"]
    seq = d.net.rpc("tx", transaction=mine[0]["PreviousTxnID"])
    seq = seq.get("Sequence") or seq["tx_json"]["Sequence"]
    one("E7", "EscrowCancel", A, Owner=A.address, OfferSequence=seq)
    esc("E8", "5", CancelAfter=t(900))
    one("E9", "EscrowCancel", A, Owner=A.address, OfferSequence=1)
    one("E10", "EscrowFinish", A, fee=100_000, Owner=A.address, OfferSequence=seq, Gas=1000)
    chan = lambda rid, to, amount: one(rid, "PaymentChannelCreate", A, Destination=to.address, Amount=amount, SettleDelay=60, PublicKey=A.public_key)  # noqa: E731
    chan("H1", A, "5")
    chan("H2", B, "5")
    ch = d.net.rpc("account_channels", account=A.address, ledger_index="validated")["channels"][0]["channel_id"]
    fund = lambda rid, by, to, amount: one(rid, "PaymentChannelFund", by, Channel=to, Amount=amount)  # noqa: E731
    fund("H3", A, ch, "0")
    fund("H4", B, ch, "5")
    fund("H5", A, "1" * 64, "5")
    fund("H6", A, ch, "5")
    usd = lambda v: money("USD", v)  # noqa: E731
    USD = {"currency": "USD", "issuer": G.address}
    pool = lambda rid, **f: one(rid, "AMMCreate", A, fee=inc, **dict(dict(Amount="100000000", Amount2=usd(100), TradingFee=100), **f))  # noqa: E731
    pool("A1", Amount2="5")
    pool("A2", TradingFee=1001)
    pool("A3", CurveType=5)
    pool("A4", CurveType=4)
    pool("A5", CurveType=3, BinStep=7)
    pool("A6", CurveType=1)
    pool("A7")
    pool("A8")
    pair = dict(Asset=XRP, Asset2=USD)
    put = lambda rid, **f: one(rid, "AMMDeposit", B, **dict(pair, **f))  # noqa: E731
    put("A9", Amount="5", Amount2=usd(5))
    put("A10", Amount="1000000", Amount2=usd(1), Flags=0x100000)
    put("A11", Amount="1000000", Amount2=usd(1), Flags=0x100000, BinID=4)
    put("A12", Amount="1000000", Amount2=usd(1), Flags=0x100000, CurveType=1, TickLower=10, TickUpper=10)
    one("A13", "AMMVote", B, TradingFee=50, **pair)
    one("A14", "AMMVote", B, TradingFee=50, CurveType=2, Amplification=0, **pair)
    one("A15", "AMMWithdraw", B, CurveType=3, BinID=4, Shares="0", **pair)
    one("A16", "AMMWithdraw", A, Amount=usd(1), Flags=0x80000, **pair)
    pool("A17", CurveType=3, BinStep=25, Amount2=usd(100))
    vault = lambda rid, **f: one(rid, "VaultCreate", A, fee=inc, Asset=XRP, **f)  # noqa: E731
    vaults = lambda: {o["index"] for o in d.net.rpc("account_objects", account=A.address, type="vault", ledger_index="validated")["account_objects"]}  # noqa: E731

    def made(rid, **f):
        was = vaults()
        vault(rid, **f)
        return (vaults() - was).pop()
    made("V1")
    part = lambda rate, least=None: {"Tranche": {"InterestRate": rate, **({"SubordinationMinimum": least} if least else {})}}  # noqa: E731
    vault("V2", VaultKind=2, SubscriptionDate=t(100), DealingInterval=100, DealingWindow=100)
    vault("V3", VaultKind=2, DealingInterval=100, DealingWindow=10)
    vault("V4", RedemptionFee=50_001)
    vault("V5", AccountingMethod=2)
    vault("V6", AccountingMethod=0)
    vault("V7", Tranches=[part(1)] * 7)
    vault("V10", RedemptionPeriod=60)
    v = made("V11", DepositFee=100)
    one("V8", "VaultSet", A, VaultID=v)
    one("V9", "VaultDeposit", A, VaultID=v, Amount="0")
    one("V12", "VaultSet", A, VaultID=v, DepositFee=200)
    d.setup("A pays in", d.tx("VaultDeposit", A, fee=FEE, VaultID=v, Amount="1000000"))
    one("V13", "VaultSet", A, VaultID=v, DepositFee=300)
    w = made("V14", VaultKind=2, SubscriptionDate=t(100_000), DealingInterval=10_000, DealingWindow=100)
    one("V15", "VaultDeposit", A, VaultID=w, Amount="1000000")
    vault("V16", Tranches=[part(5_000, 20_000), part(9_000)])
    terms = dict(CollateralAsset=USD, LTVInitial=50_000, LTVMaintenance=70_000, LTVLiquidation=80_000)
    broker = lambda rid, **f: one(rid, "LoanBrokerSet", A, **dict(dict(VaultID=v, **terms), **f))  # noqa: E731
    src = lambda n: {"PriceOracle": {"Owner": G.address, "OracleDocumentID": n}}  # noqa: E731
    one("B1", "LoanBrokerSet", A, VaultID=v, LTVInitial=5)
    broker("B2", LTVLiquidation=70_000)
    broker("B3", LiquidationBonus=15_001)
    broker("B4", PriceOracles=[src(1), src(1)], PriceMaxAge=60)
    broker("B5", PriceOracles=[src(1)])
    broker("B6", VaultID="2" * 64)
    loan = lambda rid, kind, **f: one(rid, kind, A, LoanID="3" * 64, **f)  # noqa: E731
    loan("B7", "LoanPay", Amount="5", Flags=0x180000)
    loan("B8", "LoanPay", Amount="5", DeliverMin="1")
    loan("B9", "LoanManage", Flags=0xA0000)
    loan("B10", "LoanPay", Amount="5", Flags=0x80000)
    one("B11", "LoanBrokerSet", A, VaultID=v, LoanBrokerID="4" * 64, LTVInitial=5)
    # Last: our engine keeps what it holds.
    one("A18", "AMMWithdraw", A, Asset=XRP, Asset2=dict(USD, currency="GBP"), Flags=0x20000)
    pool("A19", Amount2=money("USD", 5, Z))
    d.save()


def program(answer):
    """The smallest escrow program: `escrow_finish` returns `answer` (0 or 1). As XRPLF's own test writes it."""
    return "0061736D01000000" "0105016000017F" "03020100" "071101" "0D" "657363726F775F66696E697368" "0000" f"0A06010400410{answer}0B"


def run_KD(d):
    c, money, m, one = begin(d, KD)
    G, A, B, Z, X = c.more
    # ---- a loan of 200 instalments, for later
    opens = close_time(d) + 60
    ids = {}

    def made(what, tx, kind):
        ids[kind] = created(d.setup(what, tx), kind)[0]["LedgerIndex"]
        return ids[kind]
    v = made("a vault", d.tx("VaultCreate", A, fee=d.reserve_inc, Asset=XRP, VaultKind=1, SubscriptionDate=opens, RedemptionDate=opens + 365 * 86400), "Vault")
    d.setup("B pays in", d.tx("VaultDeposit", B, fee=FEE, VaultID=v, Amount="50000000"))
    b = made("a broker", d.tx("LoanBrokerSet", A, fee=FEE, VaultID=v), "LoanBroker")
    # ---- escrows that code releases
    yes, no = program(1), program(0)
    price = 100 + 5 * (len(yes) // 2)
    lock = lambda rid, code, fee, **f: one(rid, "EscrowCreate", A, fee=fee, Destination=B.address, Amount="5000000", CancelAfter=close_time(d) + 5000, Bytecode=code, **f)  # noqa: E731
    first = lock("D2", yes, price)["sequence"]
    second = lock("D6", no, price)["sequence"]
    done = lambda rid, seq, fee, **f: one(rid, "EscrowFinish", B, fee=fee, Owner=A.address, OfferSequence=seq, **f)  # noqa: E731
    done("D3", first, FEE)
    done("D5", first, 10 + 1000, Gas=1000)
    done("D7", second, 10 + 1000, Gas=1000)
    while close_time(d) <= opens:
        time.sleep(2)
    loan = made("A lends X 1 XRP in 200 parts", c.second({"TransactionType": "LoanSet", "Counterparty": X.address, "LoanBrokerID": b, "PrincipalRequested": "1000000",
                                                         "PaymentTotal": 200, "PaymentInterval": 86400}, A, [X]), "Loan")
    d.setup("X has XRP to pay with", d.tx("Payment", A, fee=FEE, Destination=X.address, Amount="5000000"))
    pay = lambda rid, fee: one(rid, "LoanPay", X, fee=fee, LoanID=loan, Amount="500000")  # noqa: E731
    pay("D9", 200)
    # Last: our engine keeps what it holds.
    lock("D1", yes, price - 1)
    done("D4", second, 10 + 999, Gas=1000)
    pay("D8", 199)
    d.save()


cd.ROWS.clear()
cd.RULES.clear()
cd.NETS.clear()
for i, (n, table) in enumerate(ALL.items()):
    for z, checker, what in (("", "pq_mempool_check_own", ""), ("0", "pq_mempool_check_before", ", our engine before it had these rules")):
        cd.NETS[n + z] = ("xrpld-compose-1221", 18100 + 100 * i + (50 if z else 0), AM, NOT_AM, checker, [])
        cd.WHAT[n + z], cd.EXPECTED_ROWS[n + z], cd.RUNS[n + z] = "types the main network has too" + what, len(table), {"KA": run_KA, "KB": run_KB, "KC": run_KC, "KD": run_KD}[n]

if __name__ == "__main__":
    import sys
    cd.ROWS.update(ALL[sys.argv[sys.argv.index("--net") + 1][:2]])
    cd.od.ROWS.update(cd.ROWS)
    cd.main()
