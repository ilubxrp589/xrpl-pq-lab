#!/usr/bin/env python3
"""firewall_drill.py: what an account's firewall lets out, and what a delegate may do, with every algorithm. On private
networks of OUR merge of XRPLF's public branches, NOT AlphaNet's build; our engine is branch pq/in-flight-tickets.

    firewall_drill.py --net FA|FB|DG|FN|FA0|FB0|DG0 --dir <drill dir> --servers <xrpld builds> --r0home <RISC0_HOME>

FA  the firewall with AlphaNet's amendments (it is on there; its spending limits, FirewallLimits, are not).
FB  the same with FirewallLimits on: how much may leave, in which asset, in which period, and who may change that.
DG  delegates (PermissionDelegationV1_1, on there too): whole types and granular permissions.
Until 2026-12-23 our engine judged none of this: it called every such payment Valid, and said of a delegate that it does not
decide. FA0, FB0, DG0  the same rows and the same expected results with that engine (its commit eb3f2c60), run after the
others, to see that the drill finds it.
FN  the two branches XRPLF published on 5 December and AlphaNet does not run yet, merged into the same code (`xrplf/firewall`
172270878b, `xrplf/firewall-destination-limits` c2f773ea82), with our engine's rules for them switched on: the counterparty's
signature lifts the fee cap, nobody signs both sides, and each allowed destination may have limits of its own.

Expected, written before the run: TABLE. The rules, read in xrpld's code (Transactor::checkFirewall, checkPermission):
  - a type is let through, let through only to a destination (with its tag) the account preauthorized, or blocked;
  - whoever pays the fee pays at most its own firewall's MaxFee;
  - a limit counts what the transaction's own fields let out (SendMax, not Amount) beside what the period has spent; what
    goes to the backup account is not counted;
  - a delegate signs for the account with its own key, for the types or the parts of them the account gave it.
Some rows are held by our engine though xrpld applies them (the pairs): what the rule reads was changed a moment before, by a
transaction no validated ledger holds yet. Held is not a refusal: it says "not yet", and why.
"""
import hashlib, sys, time

import clawback_drill as cd
import second_signer_drill as ss
from keymoves_drill import AM, NOT_AM, Acct, account_id, need
from second_signer_drill import CHANGED, NAME, NEXT, created, final, firewall_index, held, taken  # noqa: F401

NET = (sys.argv[sys.argv.index("--net") + 1] if "--net" in sys.argv else "").rstrip("0")
FEE = 1000
OK = cd.od.OK
BLOCKED, OVER = final("tefFIREWALL_BLOCK"), final("tefFIREWALL_LIMIT")
STRANGER, NO, UNSIGNED = final("tefBAD_AUTH"), held("terNO_DELEGATE_PERMISSION"), final("temBAD_SIGNER")
MALFORMED = final("temMALFORMED")
ZERO = "rrrrrrrrrrrrrrrrrrrrrhoLvTp"
XRP = {"currency": "XRP"}


def pending(code, *names):
    """xrpld's open ledger has the change already; our engine names it and waits."""
    return ("tesSUCCESS", "tesSUCCESS", "Held:" + code, None, names)


TABLE = {"FA": {}, "FB": {}, "DG": {}, "FN": {}}
for k, n in NAME.items():
    x = NAME[NEXT[k]]
    TABLE["FA"].update({
        f"FP-{k}": (f"behind a firewall, key {n}: pays an allowed destination", OK),
        f"FN-{k}": (f"the {n} account pays another", BLOCKED),
        f"FM-{k}": (f"the {n} account pays the allowed one, the fee a drop above its firewall's MaxFee", BLOCKED),
        f"FO-{k}": (f"the {n} account makes a DEX offer", BLOCKED)})
    TABLE["FB"].update({
        f"LP-{k}": (f"5 XRP an hour, key {n}: pays 3", OK),
        f"LO-{k}": (f"the {n} account pays a drop more than the 2 left", OVER),
        f"LR-{k}": (f"the {n} account pays the 2 left", OK),
        f"LB-{k}": (f"the {n} account sends 9 XRP to its backup", OK)})
    TABLE["DG"].update({
        f"DN-{k}": (f"a delegate, key {n}, pays for A; nothing given", NO),
        f"DG-{k}": (f"A gives the {n} account Payment", OK),
        f"DP-{k}": (f"the {n} delegate pays for A", OK),
        f"DX-{k}": (f"the same payment signed by another account, {x}", STRANGER),
        f"DT-{k}": (f"the {n} delegate asks for a ticket, not given", NO)})
    TABLE["FN"].update({
        f"CX-{k}": (f"a cap of 15 drops raised for 1,000; the counterparty's key is {n}, another account signs, {x}", STRANGER),
        f"CL-{k}": (f"the same, the counterparty signs with {n}", OK),
        f"CD-{k}": (f"the firewall deleted for 1,000 drops above its cap, the counterparty signs with {n}", OK),
        f"DL-{k}": (f"5 XRP an hour to one destination, sender {n}: 5", OK),
        f"DO-{k}": (f"the {n} account sends it a drop more", OVER),
        f"AL-{k}": (f"5 XRP an hour to anybody, sender {n}: 5 to an account not allowed", OK),
        f"AO-{k}": (f"the {n} account sends a drop more to another", BLOCKED)})

TABLE["FA"].update({
    # destinations and tags
    "P1": ("allowed with tag 7, paid without a tag", BLOCKED),
    "P2": ("allowed with tag 7, paid with it", OK),
    "P3": ("allowed without a tag, paid with tag 7", BLOCKED),
    "P4": ("allowed without a tag, paid with tag 0", OK),
    "P5": ("issued dollars, SendMax in dollars, to the allowed destination", OK),
    "P6": ("the same with a path", BLOCKED),
    "P7": ("XRP sent, dollars delivered", BLOCKED),
    "P8": ("to itself, XRP into dollars", BLOCKED),
    "P9": ("to the backup account", OK),
    # the other types that name a destination
    "E1": ("an escrow to the allowed destination", OK), "E2": ("an escrow to another", BLOCKED),
    "C1": ("a channel to the allowed destination", OK), "C2": ("a channel to another", BLOCKED),
    "K1": ("a check to the allowed destination", OK), "K2": ("a check to another", BLOCKED),
    "N1": ("an NFT offered to the allowed destination", OK), "N2": ("an NFT offered to another", BLOCKED),
    "N3": ("an NFT offered to anybody", BLOCKED),
    "N4": ("an NFT minted and offered to the allowed destination", OK), "N5": ("an NFT minted", BLOCKED),
    # channels made before the firewall
    "H1": ("5 more in a channel to the allowed destination", OK), "H2": ("5 more in a channel to another", BLOCKED),
    "H3": ("5 more in a channel, its destination allowed with the channel's tag", OK),
    "H4": ("5 more in a channel that does not exist", BLOCKED),
    # Of a channel's claim our engine also predicts the result, where it can.
    "H5": ("paid from a channel to the allowed destination", ("tesSUCCESS", "tesSUCCESS", "Valid", "unknown:", ())), "H6": ("paid from a channel to another", BLOCKED),
    "H7": ("paid from a channel that does not exist", ("tecNO_TARGET", "tecNO_TARGET", "Valid", "code:tecNO_TARGET", ())),
    # let through, and what of them is not
    "A1": ("AccountSet: a Domain", OK), "A2": ("AccountSet: the master key disabled", BLOCKED),
    "A3": ("AccountSet: lines ripple by default", BLOCKED), "A4": ("AccountSet: no longer by default", OK),
    "A5": ("an offer from before the firewall, cancelled", OK), "A6": ("a ticket", OK), "A7": ("a check cashed", OK),
    "T1": ("a new trust line that ripples", BLOCKED), "T2": ("a new trust line that does not", OK),
    "T3": ("a line that does not ripple, another limit", OK), "T4": ("a line made to ripple again", BLOCKED),
    "T5": ("a line made to ripple again, its limit 0", OK),
    # blocked types
    "B1": ("NFTokenAcceptOffer", BLOCKED), "B2": ("AMMDeposit", BLOCKED), "B3": ("VaultDeposit", BLOCKED),
    "B4": ("LoanPay", BLOCKED), "B5": ("BeneficiarySet", BLOCKED), "B6": ("LoanTransfer", BLOCKED),
    # the fee
    "M1": ("the fee above the sender's cap, a sponsor pays it", OK),
    "M2": ("the fee above the sponsor's own cap", BLOCKED),
    "M3": ("the cap set to 15 drops, the counterparty signs", OK),
    "M4": ("the cap raised again, the counterparty signs: that costs 20 drops", BLOCKED),
    "M5": ("the same for 15 drops", held("telINSUF_FEE_P")),
    "M6": ("the firewall deleted, the counterparty signs", BLOCKED),
    "M7": ("the cap raised, the counterparty signs, a sponsor pays the 20 drops", OK),
    # its own types, malformed
    "M8": ("SetRegularKey: the counterparty's regular key is the account's, which signs both sides", OK),
    "W1": ("a new firewall without a counterparty", MALFORMED), "W2": ("its own counterparty", MALFORMED),
    "W3": ("a new firewall without a backup", MALFORMED), "W4": ("its own backup", MALFORMED),
    "W5": ("a cap in dollars", final("temBAD_AMOUNT")), "W6": ("UnlistedAssets, FirewallLimits off", final("temDISABLED")),
    "W7": ("a change of the backup", MALFORMED), "W8": ("a change nobody else signed", UNSIGNED),
    "W9": ("a destination both allowed and taken back", MALFORMED), "W10": ("itself allowed", final("temCANNOT_PREAUTH_SELF")),
    "W11": ("the zero account allowed", final("temINVALID_ACCOUNT_ID")),
    # at once
    "Q1a": ("another destination allowed, the counterparty signs", OK),
    "Q1": ("at once it is paid", pending("tefFIREWALL_BLOCK", "WithdrawPreauth")),
    "Q2a": ("a channel to the allowed destination", OK),
    "Q2": ("at once 5 more in it", pending("tefFIREWALL_BLOCK", "PaymentChannelCreate")),
    "Q3a": ("the cap raised to 9,000, the counterparty signs", OK),
    "Q3": ("at once a fee of 8,000", pending("tefFIREWALL_BLOCK", "FirewallSet")),
    # an account with a firewall cannot be deleted, so it cannot leave that way
    "Z1": ("the account deleted, all to an account not allowed: 256 ledgers old", taken("tecHAS_OBLIGATIONS"))})

TABLE["FB"].update({
    "S1": ("5 XRP a minute, the minute just begun: pays 5", OK), "S2": ("a drop more", OVER),
    "S3": ("the next minute: pays 5", OK), "S4": ("a drop more", OVER),
    # the other types that commit value, 5 XRP an hour
    "V1": ("an escrow above the limit", OVER), "V2": ("an escrow of 1", OK),
    "V3": ("a channel above the limit", OVER), "V4": ("a channel of 1", OK),
    "V5": ("a channel's funds above the limit", OVER), "V6": ("0.5 more in the channel", OK),
    "V7": ("a check above the limit", OVER), "V8": ("a check of 1", OK),
    "V9": ("an NFT bid above the limit", OVER), "V10": ("an NFT bid of 1", OK),
    "V11": ("a drop more than the 0.5 left", OVER),
    "V12": ("0.6 XRP into a Sponsorship: only what is measured shows it", taken("tecFIREWALL_LIMIT")),
    "V13": ("0.4 XRP into a Sponsorship", OK),
    # assets without a limit
    "U0": ("dollars, no limit on them", OK),
    "U1": ("assets without a limit are refused from now on, nobody else signs", OK),
    "U2": ("dollars", OVER), "U3": ("dollars to the backup", OK),
    "U4": ("a limit on dollars, nobody else signs: it lets more out", UNSIGNED),
    "U5": ("the same, the counterparty signs", OK),
    "U6": ("2 dollars, SendMax 3", OK), "U7": ("1 dollar, SendMax 4: 2 are spent, 5 the limit", OVER),
    "U8": ("the 3 left", OK), "U9": ("a millionth more", OVER),
    "U10": ("its own money", OVER),
    "U11": ("a token without a limit", OVER), "U12": ("a limit of 5 tokens, the counterparty signs", OK),
    "U13": ("5 tokens", OK), "U14": ("one more", OVER),
    # who may change a limit
    "X1": ("the dollar limit raised, nobody else signs", UNSIGNED), "X2": ("lowered to 4", OK),
    "X3": ("a longer period", OK), "X4": ("a shorter period", UNSIGNED),
    "X5": ("deleted while assets without a limit are refused", OK),
    "X6": ("assets without a limit let out again, nobody else signs", UNSIGNED),
    "X7": ("the same, the counterparty signs", OK),
    "X8": ("the XRP limit deleted, nobody else signs", UNSIGNED), "X9": ("the same, the counterparty signs", OK),
    # malformed
    "Y1": ("59 seconds", MALFORMED), "Y2": ("a second over a year", MALFORMED), "Y3": ("no amount", MALFORMED),
    "Y4": ("no period", MALFORMED), "Y5": ("an amount in another asset", final("temBAD_AMOUNT")),
    "Y6": ("deleted, with an amount", MALFORMED), "Y7": ("on its own money", final("temBAD_ISSUER")),
    "Y8": ("a flag it does not have", final("temINVALID_FLAG")), "Y9": ("UnlistedAssets 2", MALFORMED),
    "Y10": ("a limit to delete that is not there", taken("tecNO_ENTRY")),
    # at once
    "Q1a": ("the XRP limit raised to 50, the counterparty signs", OK),
    "Q1": ("at once 20 XRP are paid", pending("tefFIREWALL_LIMIT", "FirewallLimitSet")),
    "Q2a": ("20 of the 30 XRP left are paid", OK),
    "Q2": ("at once 20 more (our engine: Valid, naming the first)", ("tefFIREWALL_LIMIT", None, "Valid", None, ("Payment",)))})

TABLE["FN"].update({
    "K1": ("FirewallLimitSet above the cap, the counterparty signs: not lifted for it", BLOCKED),
    "K2": ("SetRegularKey: the counterparty's regular key is the account's, which signs both sides", MALFORMED),
    "K3": ("SetRegularKey: the account in the counterparty's signer list signs both sides", MALFORMED),
    "K4": ("the same, another of the list signs", OK),
    "R1": ("an allowed destination without limits: 9 XRP, more than the account's limit", OK),
    "R2": ("dollars to a destination limited in XRP", OVER), "R3": ("dollars to an account not allowed", BLOCKED),
    "R4": ("a destination allowed with a limit at once, the counterparty signs", OK),
    "R5": ("its 2 XRP", OK), "R6": ("a drop more", OVER),
    "R7": ("an escrow to it", OVER), "R8": ("a channel to an account not allowed, above the allowance", BLOCKED),
    "R9": ("a channel to it, within", OK),
    "L1": ("a destination's limit lowered, nobody else signs", OK), "L2": ("raised, nobody else signs", UNSIGNED),
    "L3": ("a second asset for it, nobody else signs", UNSIGNED), "L4": ("the same, the counterparty signs", OK),
    "L5": ("one of the two deleted, nobody else signs", OK), "L6": ("the last deleted, nobody else signs", UNSIGNED),
    "L7": ("a first limit for a destination, nobody else signs", OK),
    "L8": ("the backup's", taken("tecNO_PERMISSION")), "L9": ("a destination's that is not allowed", taken("tecNO_ENTRY")),
    "L10": ("the account's first limit, nobody else signs: an allowance for anybody", UNSIGNED),
    "L11": ("a tag without a destination", MALFORMED), "L12": ("a destination allowed with an amount and no period", MALFORMED),
    "Q1a": ("a destination's limit raised, the counterparty signs", OK),
    "Q1": ("at once more than the old limit is sent", pending("tefFIREWALL_LIMIT", "FirewallLimitSet"))})

GIVE = "A gives the delegate "
TABLE["DG"].update({
    # trust lines
    "G1": ("a line authorized, TrustlineAuthorize given", OK), "G2": ("the line frozen, only TrustlineAuthorize given", NO),
    "G3": ("the line frozen, TrustlineFreeze given", OK), "G4": ("the line thawed, only TrustlineFreeze given", NO),
    "G5": ("the line thawed, TrustlineUnfreeze given", OK), "G6": ("frozen with another limit", NO),
    "G7": ("a line that is not there, frozen", NO), "G8": ("frozen, with a QualityIn", NO),
    "G9": ("frozen and authorized at once, both given", OK),
    # an AccountSet's parts
    "S1": ("Domain, AccountDomainSet given", OK), "S2": ("EmailHash, AccountEmailHashSet given", OK),
    "S3": ("MessageKey, AccountMessageKeySet given", OK), "S4": ("TransferRate, AccountTransferRateSet given", OK),
    "S5": ("TickSize, AccountTickSizeSet given", OK), "S6": ("Domain and TickSize, only the Domain given", NO),
    "S7": ("a flag set, only the parts given", NO), "S8": ("Domain with a memo and a source tag", OK),
    # money issued and given back
    "P1": ("A's own money issued to a holder, PaymentMint given", OK), "P2": ("the same, only PaymentBurn given", NO),
    "P3": ("issued to an account that does not trust A", NO), "P4": ("5 dollars given back to their issuer, PaymentBurn given", OK),
    "P5": ("more than A holds given back", NO), "P6": ("dollars given back, only PaymentMint given", NO),
    "P7": ("dollars to a third account, both given", NO), "P8": ("XRP, both given", NO),
    "P9": ("dollars given back, XRP sent for them", NO), "P10": ("a partial payment", NO),
    "P11": ("A's own token issued, PaymentMint given", OK),
    # Of this type our engine says that it does not predict the result.
    "L1": ("A's token locked, MPTokenIssuanceLock given", ("tesSUCCESS", "tesSUCCESS", "Valid", "unknown:", ())), "L2": ("unlocked, only the lock given", NO),
    "L3": ("unlocked, MPTokenIssuanceUnlock given", ("tesSUCCESS", "tesSUCCESS", "Valid", "unknown:", ())),
    # never by a delegate, and what cannot be given
    "I1": ("SetRegularKey by a delegate", final("temINVALID")), "I2": ("SignerListSet by a delegate", final("temINVALID")),
    "I3": ("AccountDelete by a delegate", final("temINVALID")), "I4": ("FirewallSet by a delegate", final("temINVALID")),
    "I5": ("AccountSet given whole", MALFORMED), "I6": ("Payment given twice", MALFORMED),
    "I7": ("eleven permissions", final("temARRAY_TOO_LARGE")), "I8": ("a permission there is not", MALFORMED),
    "I9": ("a type there is not", MALFORMED), "I10": ("permissions for itself", MALFORMED),
    # who signs for the delegate
    "R1": ("the delegate's regular key signs", OK), "R2": ("its disabled master key signs", final("tefMASTER_DISABLED")),
    "R3": ("A's own key signs", STRANGER), "R4": ("the delegate's signer list signs, all eight algorithms", OK),
    # with a firewall, with a sponsor
    "F1": ("A is behind a firewall: the delegate pays an allowed destination", OK),
    "F2": ("the delegate pays another", BLOCKED), "F3": ("the fee is above the delegate's own cap", BLOCKED),
    "F4": ("the fee is above A's cap, the delegate pays it", OK),
    "Z1": ("a sponsor pays the fee and signs", OK),
    "Z2": ("a sponsor agreed with A, not with the delegate; it did not sign", held("terNO_PERMISSION")),
    "Z3": ("a sponsor agreed with the delegate; it did not sign", OK),
    "Z4": ("a sponsor for the reserve too", final("temINVALID")),
    # at once
    "Q1a": ("A gives a new delegate Payment", OK),
    "Q1": ("at once it pays for A", pending("terNO_DELEGATE_PERMISSION", "DelegateSet"))})

cd.ROWS.clear()
cd.ROWS.update(TABLE.get(NET) or {})
cd.od.ROWS.update(cd.ROWS)
cd.RULES.clear()
cd.RULES.update({
    "FA": {"left": "in every row that is blocked the account's XRP and sequence do not change"},
    "FB": {"spent": "after each algorithm's payments its ledger entry says 5,000,000 drops are spent, and still says so after "
                    "the 9 XRP to the backup"},
    "FN": {"spent": "what goes to a limited destination is counted on its entry and not on the account's limit; what goes to "
                    "anybody else on the account's"},
    "DG": {"payer": "in every DP row A's XRP falls by the amount, the delegate's by the fee"}}.get(NET, {}))


def drops(d, a):
    return int(d.net.account(a.address, "validated")["Balance"])


class Cast(ss.Cast):
    """second_signer_drill's accounts and second signatures, with what these rows need besides."""

    def raw(self, kind, src, **f):
        return dict({"TransactionType": kind, "Account": src.address}, **f)

    def signed(self, tx, sender, fee=FEE, second=None, sponsor=None, many=None, key=None):
        """`tx` with a counterparty's signature, a sponsor's, both or neither, then its sender's (`key`: the account whose
        key signs it; `many`: its signer list)."""
        d, key = self.d, key or sender
        t = d.fill(tx, sender, fee=fee)
        spec = lambda a: f"{a.seed}:{a.kt}:{'ref' if a.kt == 'uov' else 'key'}"  # noqa: E731
        if many:
            t["SigningPubKey"] = ""
            return self.listed(t, many)
        t["SigningPubKey"] = key.reference if key.kt == "uov" else key.public_key
        for place, by in (("sponsor", sponsor), ("counterparty", second)):
            if by:
                t = d.ref(["cosign", place, ss.json.dumps(t), spec(by)])["tx_json"]
        return d.sign(t, key)

    def listed(self, t, many):
        spec = [f"{a.seed}:{a.kt}:{'ref' if a.kt == 'uov' else 'key'}" for a in many]
        return self.d.ref(["multisign", ss.json.dumps(t), *spec])

    def firewall(self, owner, counterparty, backup, **more):
        return self.d.tx("FirewallSet", owner, fee=FEE, Counterparty=counterparty.address, Backup=backup.address, **more)

    def allow(self, owner, counterparty, to, tag=None):
        t = self.raw("WithdrawPreauth", owner, FirewallID=firewall_index(owner), Authorize=to.address)
        return self.signed(dict(t, **({"DestinationTag": tag} if tag else {})), owner, second=counterparty)

    def soon(self, kind, src, key=None, **f):
        """A transaction our engine and xrpld both hold: it expires in three ledgers, so the row ends."""
        return self.d.tx(kind, src, key=key, fee=FEE, LastLedgerSequence=self.d.net.current() + 3, **f)

    def unchanged(self, rid, a, make):
        """A blocked row: the account keeps its XRP and its sequence."""
        d = self.d
        before = d.net.account(a.address)
        r = d.one(rid, make)
        after = d.net.account(a.address)
        need(all(before[f] == after[f] for f in ("Balance", "Sequence")), f"{rid}: nothing left the account")
        d.notes["blocked_and_unchanged"] = d.notes.get("blocked_and_unchanged", 0) + 1
        return r


def channel_id(a, to, seq):
    b = b"\0x" + account_id(a.address) + account_id(to.address) + seq.to_bytes(4, "big")
    return hashlib.sha512(b).hexdigest()[:64].upper()


def usd(issuer, v):
    return {"currency": "USD", "issuer": issuer.address, "value": str(v)}


def close_time(d):
    return d.net.rpc("ledger", ledger_index="validated")["ledger"]["close_time"]


# ---- FA -----------------------------------------------------------------------------------------------------------------

def run_FA(d):
    c = Cast(d, "F (behind the firewall)", "CP (the counterparty)", "BK (the backup)", "D (allowed)", "N (allowed with tag 7)",
             "X (not allowed)", "I (issues dollars)", "J (another issuer)", "S (a sponsor with a firewall)", "L (its cap locks it)",
             "O (deleted at the end)")
    F, CP, BK, D, N, X, I, J, S, L, O = c.more
    # Before the firewalls: dollars, an NFT, an offer, channels, a check.
    d.setup("I's lines ripple by default", d.tx("AccountSet", I, fee=FEE, SetFlag=8))
    c.together([(f"{a.label} trusts I", d.tx("TrustSet", a, fee=FEE, LimitAmount=usd(I, 1000), Flags=0x20000)) for a in (F, D, BK)])
    d.setup("I pays F 100 dollars", d.tx("Payment", I, fee=FEE, Destination=F.address, Amount=usd(I, 100)))
    d.setup("F mints an NFT", d.tx("NFTokenMint", F, fee=FEE, NFTokenTaxon=0, Flags=8))
    nft = d.net.rpc("account_nfts", account=F.address)["account_nfts"][0]["NFTokenID"]
    old = d.net.seq(F.address)
    d.setup("F offers 1 XRP for 1,000 dollars", d.tx("OfferCreate", F, fee=FEE, TakerPays=usd(I, 1000), TakerGets="1000000"))
    opens = lambda to, **f: d.tx("PaymentChannelCreate", F, fee=FEE, Destination=to.address, Amount="1000000", SettleDelay=60,  # noqa: E731
                                 PublicKey=F.public_key, **f)
    ch = [created(d.setup(f"F opens a channel to {to.label}", opens(to, **f)), "PayChannel")[0]["LedgerIndex"]
          for to, f in ((D, {}), (X, {}), (N, {"DestinationTag": 7}))]
    check = created(d.setup("X writes F a check", d.tx("CheckCreate", X, fee=FEE, Destination=F.address, SendMax="1000000")),
                    "Check")[0]["LedgerIndex"]
    walled = [*c.K.values(), S]
    made = c.together([(f"a firewall, {a.label}", c.firewall(a, CP, BK, MaxFee="5000")) for a in walled]
                      + [(f"a firewall, {a.label}", c.firewall(a, CP, BK)) for a in (F, L, O)])
    born = max(t["ledger_index"] for t in made)
    c.together([(f"D allowed, {a.label}", c.allow(a, CP, D)) for a in (*walled, F, L)])
    d.setup("N allowed with tag 7", c.allow(F, CP, N, 7))

    pay = lambda a, to, fee=FEE, **f: d.tx("Payment", a, fee=fee, Destination=to.address, **dict({"Amount": "1000000"}, **f))  # noqa: E731
    for k, a in c.K.items():
        d.one(f"FP-{k}", pay(a, D, 5000))
        c.unchanged(f"FN-{k}", a, pay(a, X))
        c.unchanged(f"FM-{k}", a, pay(a, D, 5001))
        c.unchanged(f"FO-{k}", a, d.tx("OfferCreate", a, fee=FEE, TakerPays=usd(I, 1), TakerGets="1000000"))

    no = lambda rid, signed: c.unchanged(rid, F, signed)  # noqa: E731
    go = lambda rid, kind, **f: (no if TABLE["FA"][rid][1] == BLOCKED else d.one)(rid, d.tx(kind, F, fee=FEE, **f))  # noqa: E731
    no("P1", pay(F, N))
    d.one("P2", pay(F, N, DestinationTag=7))
    no("P3", pay(F, D, DestinationTag=7))
    d.one("P4", pay(F, D, DestinationTag=0))
    d.one("P5", pay(F, D, Amount=usd(I, 1), SendMax=usd(I, 2)))
    no("P6", pay(F, D, Amount=usd(I, 1), SendMax=usd(I, 2), Paths=[[{"account": I.address}]]))
    no("P7", pay(F, D, Amount=usd(I, 1), SendMax="2000000"))
    no("P8", pay(F, F, Amount=usd(I, 1), SendMax="2000000"))
    d.one("P9", pay(F, BK))
    later = close_time(d) + 86400
    for rid, to in (("E1", D), ("E2", X)):
        go(rid, "EscrowCreate", Destination=to.address, Amount="1000000", FinishAfter=later)
    for rid, to in (("C1", D), ("C2", X)):
        (d.one if to is D else no)(rid, opens(to))
    for rid, to in (("K1", D), ("K2", X)):
        go(rid, "CheckCreate", Destination=to.address, SendMax="1000000")
    for rid, more in (("N1", {"Destination": D.address}), ("N2", {"Destination": X.address}), ("N3", {})):
        go(rid, "NFTokenCreateOffer", NFTokenID=nft, Amount="1000000", Flags=1, **more)
    go("N4", "NFTokenMint", NFTokenTaxon=0, Flags=8, Amount="1000000", Destination=D.address)
    go("N5", "NFTokenMint", NFTokenTaxon=0, Flags=8)
    for rid, i in (("H1", ch[0]), ("H2", ch[1]), ("H3", ch[2]), ("H4", "AB" * 32)):
        go(rid, "PaymentChannelFund", Channel=i, Amount="5")
    for rid, i in (("H5", ch[0]), ("H6", ch[1]), ("H7", "AB" * 32)):
        go(rid, "PaymentChannelClaim", Channel=i, Balance="5")
    go("A1", "AccountSet", Domain="6162")
    go("A2", "AccountSet", SetFlag=4)
    go("A3", "AccountSet", SetFlag=8)
    go("A4", "AccountSet", ClearFlag=8)
    go("A5", "OfferCancel", OfferSequence=old)
    go("A6", "TicketCreate", TicketCount=1)
    go("A7", "CheckCash", CheckID=check, Amount="1000000")
    go("T1", "TrustSet", LimitAmount=usd(J, 10))
    go("T2", "TrustSet", LimitAmount=usd(J, 10), Flags=0x20000)
    go("T3", "TrustSet", LimitAmount=usd(I, 900))
    go("T4", "TrustSet", LimitAmount=usd(I, 900), Flags=0x40000)
    go("T5", "TrustSet", LimitAmount=usd(I, 0), Flags=0x40000)
    some = "AB" * 32
    go("B1", "NFTokenAcceptOffer", NFTokenSellOffer=some)
    go("B2", "AMMDeposit", Asset=XRP, Asset2={"currency": "USD", "issuer": I.address}, Amount="1000000", Flags=0x80000)
    go("B3", "VaultDeposit", VaultID=some, Amount="1000000")
    go("B4", "LoanPay", LoanID=some, Amount="1000000")
    go("B5", "BeneficiarySet", Beneficiary=X.address, TimeLock=100)
    go("B6", "LoanTransfer", LoanID=some, LoanBrokerID="CD" * 32)

    sponsored = lambda a, by, fee: c.signed(c.raw("Payment", a, Destination=D.address, Amount="1000000", Sponsor=by.address,  # noqa: E731
                                                  SponsorFlags=1), a, fee, sponsor=by)
    d.one("M1", sponsored(c.K["secp"], X, 5001))
    d.one("M2", sponsored(X, S, 5001))
    cap = lambda v, fee, **o: c.signed(dict(c.raw("FirewallSet", L, FirewallID=firewall_index(L), MaxFee=str(v)),  # noqa: E731
                                            **({"Sponsor": X.address, "SponsorFlags": 1} if o else {})), L, fee, second=CP, **o)
    d.one("M3", cap(15, 20))
    c.unchanged("M4", L, cap(2000, 20))
    c.unchanged("M6", L, c.signed(c.raw("FirewallDelete", L, FirewallID=firewall_index(L)), L, 20, second=CP))
    # After M6: our engine keeps what it holds, so M5 would be a pending change of the cap for M6.
    d.one("M5", cap(2000, 15))
    d.one("M7", cap(2000, 20, sponsor=X))

    d.setup("the counterparty's regular key is L's", d.tx("SetRegularKey", CP, fee=FEE, RegularKey=L.address))
    # XRPLF's `xrplf/firewall` branch refuses this since 5 December; AlphaNet's build does not have that yet.
    d.one("M8", c.signed(c.raw("SetRegularKey", L, RegularKey=J.address), L, second=L))

    new = lambda rid, **f: d.one(rid, d.tx("FirewallSet", X, fee=FEE, **f))  # noqa: E731
    new("W1", Backup=BK.address)
    new("W2", Backup=BK.address, Counterparty=X.address)
    new("W3", Counterparty=CP.address)
    new("W4", Counterparty=CP.address, Backup=X.address)
    new("W5", Counterparty=CP.address, Backup=BK.address, MaxFee=usd(I, 1))
    new("W6", Counterparty=CP.address, Backup=BK.address, UnlistedAssets=1)
    mine = {"FirewallID": firewall_index(F)}
    by_cp = lambda kind, **f: c.signed(c.raw(kind, F, **mine, **f), F, second=CP)  # noqa: E731
    d.one("W7", by_cp("FirewallSet", Backup=X.address))
    d.one("W8", d.tx("FirewallSet", F, fee=FEE, MaxFee="5000", **mine))
    d.one("W9", by_cp("WithdrawPreauth", Authorize=X.address, Unauthorize=N.address))
    d.one("W10", by_cp("WithdrawPreauth", Authorize=F.address))
    d.one("W11", by_cp("WithdrawPreauth", Authorize=ZERO))

    d.pair("Q1a", lambda: c.allow(F, CP, J), "Q1", lambda: pay(F, J))
    seq = {}

    def opened():
        seq["n"] = d.net.seq(F.address)
        return opens(D)
    d.pair("Q2a", opened, "Q2", lambda: d.tx("PaymentChannelFund", F, fee=FEE, Channel=channel_id(F, D, seq["n"]), Amount="5"))
    d.pair("Q3a", lambda: cap(9000, FEE), "Q3", lambda: pay(L, D, 8000))

    d.notes["the_firewall_to_delete_was_made_in_ledger"] = born
    while d.net.validated() < born + 260:
        d.check_abort()
        time.sleep(2)
    d.one("Z1", d.tx("AccountDelete", O, fee=d.reserve_inc, Destination=X.address))
    d.save()


# ---- FB -----------------------------------------------------------------------------------------------------------------

def run_FB(d):
    c = Cast(d, "F (dollars, tokens)", "CP (the counterparty)", "BK (the backup)", "D (allowed)", "X (not allowed)",
             "I (issues dollars and a token)", "M (5 XRP a minute)", "G (the other types)", "H (its limit is raised)")
    F, CP, BK, D, X, I, M, G, H = c.more
    d.setup("I's lines ripple by default", d.tx("AccountSet", I, fee=FEE, SetFlag=8))
    c.together([(f"{a.label} trusts I", d.tx("TrustSet", a, fee=FEE, LimitAmount=usd(I, 1000), Flags=0x20000)) for a in (F, D, BK)])
    d.setup("D trusts F", d.tx("TrustSet", D, fee=FEE, LimitAmount=usd(F, 1000)))
    d.setup("I pays F 100 dollars", d.tx("Payment", I, fee=FEE, Destination=F.address, Amount=usd(I, 100)))
    token = created(d.setup("I creates a token", d.tx("MPTokenIssuanceCreate", I, fee=FEE, Flags=0x20)), "MPTokenIssuance")[0]
    mpt = d.net.rpc("ledger_entry", index=token["LedgerIndex"], ledger_index="validated")["node"]["mpt_issuance_id"]
    c.together([(f"{a.label} takes the token", d.tx("MPTokenAuthorize", a, fee=FEE, MPTokenIssuanceID=mpt)) for a in (F, D)])
    tok = lambda v: {"mpt_issuance_id": mpt, "value": str(v)}  # noqa: E731
    d.setup("I pays F 100 tokens", d.tx("Payment", I, fee=FEE, Destination=F.address, Amount=tok(100)))
    d.setup("D mints an NFT", d.tx("NFTokenMint", D, fee=FEE, NFTokenTaxon=0, Flags=8))
    nft = d.net.rpc("account_nfts", account=D.address)["account_nfts"][0]["NFTokenID"]
    walled = [*c.K.values(), F, M, G, H]
    c.together([(f"a firewall, {a.label}", c.firewall(a, CP, BK)) for a in walled])
    c.together([(f"D allowed, {a.label}", c.allow(a, CP, D)) for a in walled])

    limit = lambda a, amount, period=3600, asset=XRP: c.raw("FirewallLimitSet", a, Asset=asset, LimitAmount=amount, Period=period)  # noqa: E731
    alone = lambda t, a: d.tx(fee=FEE, src=a, ttype=t.pop("TransactionType"), **{k: v for k, v in t.items() if k != "Account"})  # noqa: E731
    c.together([(f"5 XRP an hour, {a.label}", alone(limit(a, "5000000"), a)) for a in (*c.K.values(), F, G, H)])
    pay = lambda a, amount, to=D, **f: d.tx("Payment", a, fee=FEE, Destination=to.address, Amount=amount, **f)  # noqa: E731
    root = lambda a: d.net.account(a.address, "validated")  # noqa: E731

    def spent(rid, a, want):
        got = root(a)["FirewallLimit"]["Spent"]
        need(got == want, f"{rid}: {got} drops spent in the ledger, {want} expected")
        d.notes["spent_reads"] = d.notes.get("spent_reads", 0) + 1

    for k, a in c.K.items():
        d.one(f"LP-{k}", pay(a, "3000000"))
        spent(f"LP-{k}", a, "3000000")
        c.unchanged(f"LO-{k}", a, pay(a, "2000001"))
        d.one(f"LR-{k}", pay(a, "2000000"))
        spent(f"LR-{k}", a, "5000000")
        d.one(f"LB-{k}", pay(a, "9000000", BK))
        spent(f"LB-{k}", a, "5000000")

    # A limit's periods follow each other from its StartDate, by the parent ledger's close time.
    d.setup("5 XRP a minute", alone(limit(M, "5000000", 60), M))
    start = root(M)["FirewallLimit"]["StartDate"]

    def minute(n):
        while (close_time(d) - start) // 60 < n:
            d.check_abort()
            time.sleep(0.5)
        return (close_time(d) - start) // 60
    n = minute((close_time(d) - start) // 60 + 1)
    d.one("S1", pay(M, "5000000"))
    c.unchanged("S2", M, pay(M, "1"))
    need((close_time(d) - start) // 60 == n, "S2: still the same minute")
    minute(n + 1)
    d.one("S3", pay(M, "5000000"))
    c.unchanged("S4", M, pay(M, "1"))
    d.notes["minutes"] = {"start": start, "first": n}

    go = lambda rid, kind, a=G, **f: (c.unchanged(rid, a, d.tx(kind, a, fee=FEE, **f)) if TABLE["FB"][rid][1] == OVER  # noqa: E731
                                      else d.one(rid, d.tx(kind, a, fee=FEE, **f)))
    later = close_time(d) + 86400
    over, one = "5000001", "1000000"
    for rid, v in (("V1", over), ("V2", one)):
        go(rid, "EscrowCreate", Destination=D.address, Amount=v, FinishAfter=later)
    ch = None
    for rid, v in (("V3", over), ("V4", one)):
        at = d.net.seq(G.address)
        go(rid, "PaymentChannelCreate", Destination=D.address, Amount=v, SettleDelay=60, PublicKey=G.public_key)
        ch = channel_id(G, D, at)
    for rid, v in (("V5", over), ("V6", "500000")):
        go(rid, "PaymentChannelFund", Channel=ch, Amount=v)
    for rid, v in (("V7", over), ("V8", one)):
        go(rid, "CheckCreate", Destination=D.address, SendMax=v)
    for rid, v in (("V9", over), ("V10", one)):
        go(rid, "NFTokenCreateOffer", NFTokenID=nft, Owner=D.address, Destination=D.address, Amount=v)
    spent("V10", G, "4500000")
    c.unchanged("V11", G, pay(G, "500001"))
    go("V12", "SponsorshipSet", Sponsee=X.address, FeeAmountDelta="600000")
    go("V13", "SponsorshipSet", Sponsee=X.address, FeeAmountDelta="400000")
    spent("V13", G, "4900000")

    mine = {"FirewallID": firewall_index(F)}
    dollars = {"currency": "USD", "issuer": I.address}
    by_cp = lambda t, a=F: c.signed(t, a, second=CP)  # noqa: E731
    no = lambda rid, signed: c.unchanged(rid, F, signed)  # noqa: E731
    d.one("U0", pay(F, usd(I, 1)))
    d.one("U1", d.tx("FirewallSet", F, fee=FEE, UnlistedAssets=1, **mine))
    no("U2", pay(F, usd(I, 1)))
    d.one("U3", pay(F, usd(I, 9), BK))
    d.one("U4", alone(limit(F, usd(I, 5), asset=dollars), F))
    d.one("U5", by_cp(limit(F, usd(I, 5), asset=dollars)))
    d.one("U6", pay(F, usd(I, 2), SendMax=usd(I, 3)))
    no("U7", pay(F, usd(I, 1), SendMax=usd(I, 4)))
    d.one("U8", pay(F, usd(I, 3)))
    no("U9", pay(F, usd(I, "0.000001")))
    no("U10", pay(F, usd(F, 1)))
    no("U11", pay(F, tok(1)))
    d.one("U12", by_cp(limit(F, tok(5), asset={"mpt_issuance_id": mpt})))
    d.one("U13", pay(F, tok(5)))
    no("U14", pay(F, tok(1)))

    on_usd = lambda v, period=3600: alone(limit(F, usd(I, v), period, dollars), F)  # noqa: E731
    d.one("X1", on_usd(6))
    d.one("X2", on_usd(4))
    d.one("X3", on_usd(4, 7200))
    d.one("X4", on_usd(4, 7199))
    d.one("X5", d.tx("FirewallLimitSet", F, fee=FEE, Asset=dollars, Flags=1))
    d.one("X6", d.tx("FirewallSet", F, fee=FEE, UnlistedAssets=0, **mine))
    d.one("X7", by_cp(c.raw("FirewallSet", F, UnlistedAssets=0, **mine)))
    d.one("X8", d.tx("FirewallLimitSet", F, fee=FEE, Asset=XRP, Flags=1))
    d.one("X9", by_cp(c.raw("FirewallLimitSet", F, Asset=XRP, Flags=1)))

    bad = lambda rid, **f: d.one(rid, d.tx("FirewallLimitSet", F, fee=FEE, **dict({"Asset": XRP}, **f)))  # noqa: E731
    bad("Y1", LimitAmount="5", Period=59)
    bad("Y2", LimitAmount="5", Period=31_536_001)
    bad("Y3", Period=60)
    bad("Y4", LimitAmount="5")
    bad("Y5", LimitAmount=usd(I, 5), Period=60)
    bad("Y6", LimitAmount="5", Flags=1)
    bad("Y7", Asset={"currency": "USD", "issuer": F.address}, LimitAmount=usd(F, 5), Period=60)
    bad("Y8", LimitAmount="5", Period=60, Flags=2)
    d.one("Y9", d.tx("FirewallSet", X, fee=FEE, Counterparty=CP.address, Backup=BK.address, UnlistedAssets=2))
    bad("Y10", Flags=1)

    d.pair("Q1a", lambda: by_cp(limit(H, "50000000"), H), "Q1", lambda: pay(H, "20000000"))
    d.pair("Q2a", lambda: pay(H, "20000000"), "Q2", lambda: pay(H, "20000000"))
    spent("Q2", H, "40000000")
    d.save()


# ---- FN -----------------------------------------------------------------------------------------------------------------

def run_FN(d):
    d.image_ids = "XRPLF's"
    d.server_label = "xrpld-next-1223: the same merge with xrplf/firewall 172270878b and xrplf/firewall-destination-limits c2f773ea82"
    c = Cast(d, "F (its cap is 15 drops)", "CP (the counterparty)", "BK (the backup)", "D (limited)", "E (allowed, no limits)",
             "N (not allowed)", "X (not allowed)", "I (issues dollars)", "G (the rest)", "L (signs both sides)", "R (a regular key)")
    F, CP, BK, D, E, N, X, I, G, L, R = c.more
    mine = lambda a: {"FirewallID": firewall_index(a)}  # noqa: E731
    by_cp = lambda t, a, by=CP, fee=FEE: c.signed(t, a, fee, second=by)  # noqa: E731
    for k, a in c.K.items():
        d.setup(f"a firewall with a cap of 15 drops, counterparty {a.label}", c.firewall(F, a, BK, MaxFee="15"))
        up = c.raw("FirewallSet", F, MaxFee="20", **mine(F))
        c.unchanged(f"CX-{k}", F, by_cp(up, F, c.K[NEXT[k]]))
        d.one(f"CL-{k}", by_cp(up, F, a))
        d.one(f"CD-{k}", by_cp(c.raw("FirewallDelete", F, **mine(F)), F, a))

    d.setup("I's lines ripple by default", d.tx("AccountSet", I, fee=FEE, SetFlag=8))
    c.together([(f"{a.label} trusts I", d.tx("TrustSet", a, fee=FEE, LimitAmount=usd(I, 1000), Flags=0x20000)) for a in (G, D, N)])
    d.setup("I pays G 100 dollars", d.tx("Payment", I, fee=FEE, Destination=G.address, Amount=usd(I, 100)))
    walled = [*c.K.values(), G]
    c.together([(f"a firewall, {a.label}", c.firewall(a, CP, BK)) for a in walled])
    limit = lambda a, amount, to=None, asset=XRP, period=3600: c.raw(  # noqa: E731
        "FirewallLimitSet", a, Asset=asset, LimitAmount=amount, Period=period, **({"Destination": to.address} if to else {}))
    c.together([(f"D allowed, 5 XRP an hour, {a.label}", by_cp(c.raw("WithdrawPreauth", a, Authorize=D.address, LimitAmount="5000000",
                                                                     Period=3600, **mine(a)), a)) for a in walled])
    c.together([(f"5 XRP an hour to anybody, {a.label}", by_cp(limit(a, "5000000"), a)) for a in walled])
    pay = lambda a, to, amount: d.tx("Payment", a, fee=FEE, Destination=to.address, Amount=amount)  # noqa: E731

    def preauth(a, to):
        b = b"\0W" + account_id(a.address) + account_id(to.address) + bytes(4)
        return d.net.rpc("ledger_entry", index=hashlib.sha512(b).hexdigest()[:64].upper(), ledger_index="validated")["node"]

    def spent(rid, a, to, want):
        node = preauth(a, to) if to else d.net.account(a.address, "validated")
        lim = node["DestinationLimits"][0]["FirewallLimit"] if to else node["FirewallLimit"]
        need(lim["Spent"] == want, f"{rid}: {lim['Spent']} spent in the ledger, {want} expected")
        d.notes["spent_reads"] = d.notes.get("spent_reads", 0) + 1

    for k, a in c.K.items():
        d.one(f"DL-{k}", pay(a, D, "5000000"))
        spent(f"DL-{k}", a, D, "5000000")
        spent(f"DL-{k}", a, None, "0")
        c.unchanged(f"DO-{k}", a, pay(a, D, "1"))
        d.one(f"AL-{k}", pay(a, N, "5000000"))
        spent(f"AL-{k}", a, None, "5000000")
        c.unchanged(f"AO-{k}", a, pay(a, X, "1"))

    d.setup("a firewall with a cap of 15 drops, L", c.firewall(L, CP, BK, MaxFee="15"))
    c.unchanged("K1", L, by_cp(limit(L, "5000000"), L))
    d.setup("CP's regular key is L's", d.tx("SetRegularKey", CP, fee=FEE, RegularKey=L.address))
    key = c.raw("SetRegularKey", L, RegularKey=R.address)
    d.one("K2", by_cp(key, L, L))
    d.setup("CP's signer list: L and X", d.tx("SignerListSet", CP, fee=FEE, SignerQuorum=1, SignerEntries=[
        {"SignerEntry": {"Account": a.address, "SignerWeight": 1}} for a in sorted((L, X), key=lambda a: account_id(a.address))]))
    d.one("K3", c.second(key, L, [L], True))
    d.one("K4", c.second(key, L, [X], True))

    d.setup("E allowed", c.allow(G, CP, E))
    d.one("R1", pay(G, E, "9000000"))
    c.unchanged("R2", G, pay(G, D, usd(I, 1)))
    c.unchanged("R3", G, pay(G, N, usd(I, 1)))
    d.one("R4", by_cp(c.raw("WithdrawPreauth", G, Authorize=X.address, LimitAmount="2000000", Period=3600, **mine(G)), G))
    d.one("R5", pay(G, X, "2000000"))
    c.unchanged("R6", G, pay(G, X, "1"))
    later = close_time(d) + 86400
    c.unchanged("R7", G, d.tx("EscrowCreate", G, fee=FEE, Destination=X.address, Amount="1", FinishAfter=later))
    opens = lambda v: d.tx("PaymentChannelCreate", G, fee=FEE, Destination=N.address, Amount=v, SettleDelay=60, PublicKey=G.public_key)  # noqa: E731
    c.unchanged("R8", G, opens("5000001"))
    d.one("R9", opens("1000000"))

    alone = lambda t, a: d.tx(t["TransactionType"], a, fee=FEE, **{f: v for f, v in t.items() if f not in ("TransactionType", "Account")})  # noqa: E731
    dollars = {"currency": "USD", "issuer": I.address}
    gone = lambda asset: alone(c.raw("FirewallLimitSet", G, Asset=asset, Destination=D.address, Flags=1), G)  # noqa: E731
    d.one("L1", alone(limit(G, "4000000", D), G))
    d.one("L2", alone(limit(G, "4000001", D), G))
    d.one("L3", alone(limit(G, usd(I, 5), D, dollars), G))
    d.one("L4", by_cp(limit(G, usd(I, 5), D, dollars), G))
    d.one("L5", gone(dollars))
    d.one("L6", gone(XRP))
    d.one("L7", alone(limit(G, "4000000", E), G))
    d.one("L8", alone(limit(G, "1", BK), G))
    d.one("L9", alone(limit(G, "1", R), G))
    d.one("L10", alone(limit(G, usd(I, 5), None, dollars), G))
    d.one("L11", alone(dict(limit(G, "1"), DestinationTag=7), G))
    d.one("L12", by_cp(c.raw("WithdrawPreauth", G, Authorize=R.address, LimitAmount="5", **mine(G)), G))
    d.pair("Q1a", lambda: by_cp(limit(G, "20000000", D), G), "Q1", lambda: pay(G, D, "10000000"))
    spent("Q1", G, D, "10000000")
    d.save()


# ---- DG -----------------------------------------------------------------------------------------------------------------

def run_DG(d):
    c = Cast(d, "A (gives the permissions)", "G (the delegate)", "D (a holder)", "X (another account)", "I (issues dollars)",
             "R (G's regular key)", "W (behind a firewall)", "CP (its counterparty)", "BK (its backup)", "V (a delegate with a cap)",
             "S (a sponsor)", "T (a new delegate)", "B (another delegate)")
    A, G, D, X, I, R, W, CP, BK, V, S, T, B = c.more
    perms = lambda p: [{"Permission": {"PermissionValue": v}} for v in p]  # noqa: E731
    gives = lambda a, to, p: d.tx("DelegateSet", a, fee=FEE, Authorize=to.address, Permissions=perms(p))  # noqa: E731
    give = lambda *p: d.setup(f"{GIVE}{list(p)}", gives(A, G, p))  # noqa: E731

    # Before A owns anything (a Delegate entry is owned).
    d.setup("A's holders need its authorization", d.tx("AccountSet", A, fee=FEE, SetFlag=2))
    for k, a in c.K.items():
        pay = lambda key=a, soon=False: (c.soon if soon else lambda *x, **f: d.tx(*x, fee=FEE, **f))(  # noqa: E731
            "Payment", A, key=key, Delegate=a.address, Destination=X.address, Amount="1000000")
        d.one(f"DN-{k}", pay(soon=True))
        d.one(f"DG-{k}", gives(A, a, [1]))
        before = drops(d, A), drops(d, a)
        r = d.one(f"DP-{k}", pay())
        if r["xrpld"]["final"] == "tesSUCCESS":
            paid = before[0] - drops(d, A), before[1] - drops(d, a)
            need(paid == (1_000_000, FEE), f"DP-{k}: A pays the amount, the delegate the fee: {paid}")
            d.notes["delegate_paid_the_fee"] = d.notes.get("delegate_paid_the_fee", 0) + 1
        d.one(f"DX-{k}", pay(key=c.K[NEXT[k]]))
        d.one(f"DT-{k}", c.soon("TicketCreate", A, key=a, Delegate=a.address, TicketCount=1))

    by = lambda rid, kind, **f: d.one(rid, (c.soon(kind, A, key=G, Delegate=G.address, **f)  # noqa: E731
                                            if TABLE["DG"][rid][1] == NO else d.tx(kind, A, key=G, fee=FEE, Delegate=G.address, **f)))
    # A's money: its holders are authorized one by one.
    d.setup("I's lines ripple by default", d.tx("AccountSet", I, fee=FEE, SetFlag=8))
    c.together([(f"{a.label} trusts A", d.tx("TrustSet", a, fee=FEE, LimitAmount=usd(A, 100))) for a in (D, B)])
    d.setup("X has a line to A, no limit", d.tx("TrustSet", X, fee=FEE, LimitAmount=usd(A, 0), QualityIn=5))
    d.setup("A trusts I", d.tx("TrustSet", A, fee=FEE, LimitAmount=usd(I, 1000)))
    d.setup("I pays A 50 dollars", d.tx("Payment", I, fee=FEE, Destination=A.address, Amount=usd(I, 50)))
    auth, freeze, thaw = 0x10000, 0x100000, 0x200000
    line = lambda rid, flags, to=D, v=0, **f: by(rid, "TrustSet", LimitAmount=usd(to, v), Flags=flags, **f)  # noqa: E731
    give(65537)
    line("G1", auth)
    line("G2", freeze)
    give(65538)
    line("G3", freeze)
    line("G4", thaw)
    give(65539)
    line("G5", thaw)
    give(65537, 65538)
    line("G6", freeze, v=1)
    line("G7", freeze, to=R)
    line("G8", freeze, QualityIn=5)
    line("G9", freeze | auth, to=B)

    give(65540, 65541, 65542, 65543, 65544)
    by("S1", "AccountSet", Domain="6162")
    by("S2", "AccountSet", EmailHash="07" * 16)
    by("S3", "AccountSet", MessageKey=X.public_key)
    by("S4", "AccountSet", TransferRate=1_100_000_000)
    by("S5", "AccountSet", TickSize=5)
    by("S7", "AccountSet", SetFlag=1)
    give(65540)
    by("S6", "AccountSet", Domain="6163", TickSize=6)
    by("S8", "AccountSet", Domain="6164", SourceTag=3, Memos=[{"Memo": {"MemoData": "AB"}}])

    mint, burn = 65545, 65546
    pay = lambda rid, to, amount, **f: by(rid, "Payment", Destination=to.address, Amount=amount, **f)  # noqa: E731
    give(mint)
    pay("P1", D, usd(A, 5))
    pay("P3", X, usd(A, 5))
    pay("P6", I, usd(I, 5))
    give(burn)
    pay("P2", D, usd(A, 5))
    pay("P4", I, usd(I, 5))
    pay("P5", I, usd(I, 46))
    pay("P9", I, usd(I, 5), SendMax="9000000")
    pay("P10", I, usd(I, 5), SendMax=usd(I, 6), Flags=0x20000)
    give(mint, burn)
    pay("P7", D, usd(I, 5))
    pay("P8", X, "1000000")
    made = created(d.setup("A creates a token", d.tx("MPTokenIssuanceCreate", A, fee=FEE, Flags=0x22)), "MPTokenIssuance")[0]
    mpt = d.net.rpc("ledger_entry", index=made["LedgerIndex"], ledger_index="validated")["node"]["mpt_issuance_id"]
    d.setup("D takes it", d.tx("MPTokenAuthorize", D, fee=FEE, MPTokenIssuanceID=mpt))
    pay("P11", D, {"mpt_issuance_id": mpt, "value": "5"})
    give(65547)
    by("L1", "MPTokenIssuanceSet", MPTokenIssuanceID=mpt, Flags=1)
    by("L2", "MPTokenIssuanceSet", MPTokenIssuanceID=mpt, Flags=2)
    give(65548)
    by("L3", "MPTokenIssuanceSet", MPTokenIssuanceID=mpt, Flags=2)

    never = lambda rid, kind, fee=FEE, **f: d.one(rid, d.tx(kind, A, key=G, fee=fee, Delegate=G.address, **f))  # noqa: E731
    never("I1", "SetRegularKey", RegularKey=X.address)
    never("I2", "SignerListSet", SignerQuorum=0)
    never("I3", "AccountDelete", fee=d.reserve_inc, Destination=X.address)
    never("I4", "FirewallSet", Counterparty=CP.address, Backup=BK.address)
    for rid, p in (("I5", [4]), ("I6", [1, 1]), ("I7", [1, 2, 3, 5, 8, 9, 11, 14, 15, 16, 17]), ("I8", [65549]), ("I9", [7])):
        d.one(rid, gives(A, G, p))
    d.one("I10", gives(A, A, [1]))

    give(1)
    xrp = lambda key, a=A, by=G, to=X, fee=FEE, **f: d.tx("Payment", a, key=key, fee=fee, Delegate=by.address,  # noqa: E731
                                                          Destination=to.address, Amount="1000000", **f)
    d.setup("G's regular key is R", d.tx("SetRegularKey", G, fee=FEE, RegularKey=R.address))
    d.setup("G disables its master key", d.tx("AccountSet", G, fee=FEE, SetFlag=4))
    d.one("R1", xrp(R))
    d.one("R2", xrp(G))
    d.one("R3", xrp(A))
    d.setup("A gives ALL Payment", gives(A, c.ALL, [1]))
    t = c.raw("Payment", A, Delegate=c.ALL.address, Destination=X.address, Amount="1000000")
    d.one("R4", c.signed(t, A, many=list(c.K.values())))

    d.setup("W's firewall", c.firewall(W, CP, BK, MaxFee="5000"))
    d.setup("D allowed", c.allow(W, CP, D))
    # Granting a permission behind a firewall needs its counterparty only once FirewallLimits is on.
    c.together([("W gives B Payment", gives(W, B, [1]))])
    d.setup("V's firewall", c.firewall(V, CP, BK, MaxFee="5000"))
    d.setup("A gives V Payment", gives(A, V, [1]))
    d.one("F1", xrp(B, W, B, D))
    d.one("F2", xrp(B, W, B, X))
    d.one("F3", xrp(V, A, V, X, fee=5001))
    d.one("F4", xrp(B, W, B, D, fee=5001))

    d.setup("A gives B Payment", gives(A, B, [1]))
    pays = lambda flags: c.raw("Payment", A, Delegate=B.address, Destination=X.address, Amount="1000000", Sponsor=S.address,  # noqa: E731
                               SponsorFlags=flags)
    d.one("Z1", c.signed(pays(1), A, sponsor=S, key=B))
    d.setup("S agrees to pay A's fees", d.tx("SponsorshipSet", S, fee=FEE, Sponsee=A.address, FeeAmountDelta="1000000"))
    d.one("Z2", c.signed(dict(pays(1), LastLedgerSequence=d.net.current() + 3), A, key=B))
    d.setup("S agrees to pay B's fees", d.tx("SponsorshipSet", S, fee=FEE, Sponsee=B.address, FeeAmountDelta="1000000"))
    d.one("Z3", c.signed(pays(1), A, key=B))
    d.one("Z4", c.signed(pays(3), A, sponsor=S, key=B))

    d.pair("Q1a", lambda: gives(A, T, [1]), "Q1", lambda: xrp(T, A, T))
    d.save()


LIMITS = [a for a in NOT_AM if a != "FirewallLimits"]
cd.NETS.clear()
for n, port, run, amends, veto, what in (
        ("FA", 17300, run_FA, AM, NOT_AM, "what a firewall lets out"),
        ("FB", 17350, run_FB, [*AM, "FirewallLimits"], LIMITS, "a firewall's spending limits"),
        ("DG", 17400, run_DG, AM, NOT_AM, "what a delegate may do")):
    for x, p, checker, more in ((n, port, "pq_mempool_check_wall", ""), (n + "0", port + 150, "pq_mempool_check_second",
                                                                         ", our engine before it had these rules")):
        cd.NETS[x] = ("xrpld-compose-1221", p, amends, veto, checker, [])
        cd.WHAT[x], cd.EXPECTED_ROWS[x], cd.RUNS[x] = what + more, len(TABLE[n]), run

cd.NETS["FN"] = ("xrpld-next-1223", 17600, [*AM, "FirewallLimits"], LIMITS, "pq_mempool_check_wall",
                 ["--firewall-next", "on", "--definitions", "server"])
cd.WHAT["FN"], cd.EXPECTED_ROWS["FN"], cd.RUNS["FN"] = "a firewall as XRPLF has published it, not on AlphaNet yet", len(TABLE["FN"]), run_FN

if __name__ == "__main__":
    cd.main()
