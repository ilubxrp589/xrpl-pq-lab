#!/usr/bin/env python3
"""money_drill.py: vaults and loans on AlphaNet's terms, thousands of random steps, for an engine to apply again.

    money_drill.py <xrpld> <folder with keymoves-am.txt> <out.json.gz> [port] [seed] [steps] [kinds of vaults, by commas]

One server alone (`lone.py`); WITHOUT=LendingProtocolV1_2 has vaults as they were before they were counted by their parts. With EARN=1 too, most of them count interest
by the second. Vaults of XRP, of dollars and of a token: open, with fees, with windows, closed-ended, in classes; what goes
in, comes out, is clawed back; brokers with cover, with collateral ("secured": all of them) and for members of a domain only; loans paid
on time, late, early, too much, impaired, called, liquidated, defaulted, sold;
and stories of loans in trouble ("trouble"), which random steps rarely tell. What a step asks is random, and so is often refused: the refusal has to be the same too.
"""
import os
import random
import sys

from lone import Account, clock, close, drill, entry, made, result, rpc, send, wait_until

XRPLD, HERE, OUT = sys.argv[1:4]
PORT = int(sys.argv[4]) if len(sys.argv) > 4 else 29970
SEED = int(sys.argv[5]) if len(sys.argv) > 5 else 1
STEPS = int(sys.argv[6]) if len(sys.argv) > 6 else 60
KINDS = sys.argv[7].split(",") if len(sys.argv) > 7 else ["plain", "fees", "rolling", "classes", "closed", "closedfees", "closedclasses", "secured", "securedfees", "trouble"]
R = random.Random(SEED)
DEAR = 5_000_000
LONG = 400 * 86400    # seconds a closed-ended vault lends
PRICE = [1.0]         # dollars for an XRP


def cosigned(kind, who, other, **f):
    """A transaction of `who` that `other` signs too."""
    tx = dict({"TransactionType": kind, "Account": who.address, "Fee": str(f.pop("Fee", 20_000)), "Flags": 0}, **f)
    first = rpc("sign", tx_json=tx, seed=who.seed, key_type=who.kind)
    if "tx_json" not in first:
        return {}, first.get("error_message")
    both = rpc("sign", tx_json=first["tx_json"], seed=other.seed, key_type=other.kind, signature_target="CounterpartySignature")
    if "tx_blob" not in both:
        return {}, both.get("error_message")
    r = rpc("submit", tx_blob=both["tx_blob"])
    return r.get("tx_json", {}), r.get("engine_result")


EARN = os.environ.get("EARN", "") != ""


def run():
    close()
    M = Account("genesis")
    G, owner, A, B, C, L = (Account(f"{n}{SEED}", k) for n, k in (("g", "ed25519"), ("o", "secp256k1"), ("a", "ed25519"), ("b", "ed25519"), ("c", "secp256k1"), ("l", "ed25519")))
    everybody = [owner, A, B, C, L]
    for x in [G] + everybody:
        send("Payment", M, Destination=x.address, Amount="90000000000")
    close()
    send("AccountSet", G, SetFlag=8)
    if SEED % 4:
        send("AccountSet", G, SetFlag=16)
    close()
    if SEED % 2:
        send("AccountSet", G, TransferRate=1_002_000_000)
    usd = lambda v: {"currency": "USD", "issuer": G.address, "value": v}  # noqa: E731
    issue = send("MPTokenIssuanceCreate", G, AssetScale=0, TransferFee=250 if SEED % 2 else 0, Flags=0x7A if SEED % 4 else 0x3A)
    close()
    token_id = result(issue["hash"])["mpt_issuance_id"]
    token = lambda v: {"mpt_issuance_id": token_id, "value": v}  # noqa: E731
    for x in everybody:
        send("TrustSet", x, LimitAmount=usd("1000000000"))
        send("MPTokenAuthorize", x, MPTokenIssuanceID=token_id)
    close()
    for x in everybody:
        send("Payment", G, Destination=x.address, Amount=usd("200000"))
        send("Payment", G, Destination=x.address, Amount=token("50000000"))
    close()
    assets = {
        "XRP": ({"currency": "XRP"}, lambda v: str(int(v * 1_000_000)), 1_000_000),
        "USD": ({"currency": "USD", "issuer": G.address}, lambda v: usd(f"{v:.{R.choice((0, 2, 6, 9))}f}"), 1),
        "MPT": ({"mpt_issuance_id": token_id}, lambda v: token(str(int(v * 1000))), 1000),
    }
    price(G)
    domain = send("PermissionedDomainSet", G, AcceptedCredentials=[{"Credential": {"Issuer": G.address, "CredentialType": "AB"}}])
    for x in (A, B):
        send("CredentialCreate", G, Subject=x.address, CredentialType="AB")
    close()
    for x in (A, B):
        send("CredentialAccept", x, Issuer=G.address, CredentialType="AB")
    close()
    global DOMAIN
    DOMAIN = made(domain["hash"], "PermissionedDomain")["LedgerIndex"]
    for kind in KINDS:
        for name in assets:
            world(kind, name, assets[name], G, owner, A, B, C, L)


def world(kind, name, asset, G, owner, A, B, C, L):
    what, sum_, unit = asset
    now = clock()
    terms = {"plain": {}, "fees": {"DepositFee": R.randrange(1, 3000), "RedemptionFee": R.randrange(1, 3000), "RedemptionPeriod": 60},
             "rolling": {"VaultKind": 2, "SubscriptionDate": now + 20, "DealingInterval": 60, "DealingWindow": 20, "DepositFee": R.choice((0, 700))},
             "closed": {"VaultKind": 1, "SubscriptionDate": now + 25, "RedemptionDate": now + 25 + LONG},
             "classes": {"Tranches": [{"Tranche": dict({"InterestRate": R.randrange(100, 9000)}, **R.choice(({}, {"SubordinationMinimum": 20000})))},
                                      {"Tranche": {"InterestRate": R.randrange(100, 90000)}}]}}
    terms.update(closedfees=dict(terms["closed"], **terms["fees"]), closedclasses=dict(terms["closed"], **terms["classes"]), secured=terms["closed"])
    terms.update(securedfees=terms["closedfees"], trouble=dict(terms["closed"], RedemptionDate=now + 25 + 9 * LONG))
    terms = terms[kind]
    terms = {k: v for k, v in terms.items() if v != 0 or k == "VaultKind"}
    if name == "USD" and R.random() < 0.5:
        terms["Scale"] = R.choice((0, 2, 6, 9))
    if "LendingProtocolV1_2" in os.environ.get("WITHOUT", ""):    # the vaults of before: counted in one sum, interest when it comes
        terms["AccountingMethod"] = 1 if not EARN or R.random() < 0.15 else 2
        if terms["AccountingMethod"] == 2 and R.random() < 0.5:    # what such a network gives when nothing is said
            del terms["AccountingMethod"]
    if R.random() < 0.3:
        terms["AssetsMaximum"] = str(int(R.choice((3000, 50_000, 10**6)) * unit))
    v = send("VaultCreate", owner, None, Asset=what, Fee=DEAR, **terms)
    close()
    try:
        vault = made(v["hash"], "Vault")["LedgerIndex"]
    except (KeyError, StopIteration):
        print("no vault:", kind, name, terms, result(v["hash"]) if "hash" in v else v)
        return
    e = entry(vault)
    shares = [e["ShareMPTID"]] + [t["Tranche"].get("ShareMPTID") for t in e.get("Tranches", [])]
    shares = [s for s in shares if s]
    for who, much in ((A, 5000), (B, 1500), (C, 12.5)):
        send("VaultDeposit", who, None, VaultID=vault, Amount=sum_(much), **pick(shares))
    close()
    brokers, loans = [], []
    earns = EARN and terms.get("AccountingMethod") != 1    # then a vault may lend that is always open
    lends = kind.startswith(("closed", "secured", "trouble")) or earns
    if lends:
        on = [None, R.choice(("same", "other", None))] if not kind.startswith(("secured", "trouble")) else ["same", "other"] if kind == "trouble" else ["same", "other", "private"]
        for secured in on:
            more = {"ManagementFeeRate": R.choice((0, 100, 2500)), "CoverRateMinimum": R.choice((1000, 10_000)), "CoverRateLiquidation": R.choice((5000, 25_000, 100_000))}
            pledged = None
            if secured in ("same", "other"):
                pledged = what
                more.update(CollateralAsset=what, LTVInitial=60_000, LTVMaintenance=70_000, LTVLiquidation=80_000, MarginCallPeriod=60)
                if name != "MPT" and secured == "other":    # another asset, at the price an oracle gives
                    more.update(CollateralAsset={"currency": "XRP"} if name == "USD" else {"currency": "USD", "issuer": G.address}, LiquidationBonus=R.choice((0, 5000)),
                                PriceMaxAge=2**31, PriceOracles=[{"PriceOracle": {"Owner": G.address, "OracleDocumentID": 1}}])
                    pledged = more["CollateralAsset"]
            elif secured:
                more.update(Flags=0x10000, DomainID=DOMAIN)
            b = send("LoanBrokerSet", owner, None, VaultID=vault, Fee=20_000, **{k: x for k, x in more.items() if x})
            close()
            try:
                brokers.append((made(b["hash"], "LoanBroker")["LedgerIndex"], pledged))
            except (KeyError, StopIteration):
                print("no broker:", kind, name, more, b)
                continue
            send("LoanBrokerCoverDeposit", owner, None, LoanBrokerID=brokers[-1][0], Amount=sum_(400))
            close()
    if "SubscriptionDate" in terms:
        wait_until(terms["SubscriptionDate"])
    for _ in range(STEPS // 4 if kind == "trouble" and brokers else 0):
        story(vault, *R.choice(brokers), what, sum_, name, G, owner, A, B, C, L)
    for _ in range(0 if kind == "trouble" else STEPS):
        step(vault, shares, brokers, loans, what, sum_, unit, name, G, owner, A, B, C, L, kind.startswith("secured"))
        close()
    # The end: every loan is paid or defaulted, all is taken out, and the vault goes.
    for loan, _ in loans:
        node = entry(loan)
        if node and node.get("PaymentRemaining"):
            who = next(x for x in (A, B, C, L) if x.address == node["Borrower"])
            send("LoanPay", who, None, LoanID=loan, Amount=sum_(3000), Flags=0x20000)
            close()
            if (entry(loan) or {}).get("PaymentRemaining"):
                send("LoanPay", who, None, LoanID=loan, Amount=sum_(3000), Flags=0x40000)
                close()
        send("LoanDelete", owner, None, LoanID=loan)
        close()
    for b, _ in brokers:
        send("LoanBrokerCoverWithdraw", owner, None, LoanBrokerID=b, Amount=sum_(100))
        send("LoanBrokerDelete", owner, None, LoanBrokerID=b)
        close()
    if "RedemptionDate" in terms:
        wait_until(terms["RedemptionDate"])
    for who in (A, B, C, L, owner):
        for s in shares:
            r = rpc("ledger_entry", mptoken={"mpt_issuance_id": s, "account": who.address}, ledger_index="validated").get("node", {})
            if int(r.get("MPTAmount", 0)):
                send("VaultWithdraw", who, None, VaultID=vault, Amount={"mpt_issuance_id": s, "value": r["MPTAmount"]}, **({"ShareMPTID": s} if len(shares) > 1 and R.random() < 0.5 else {}))
                close()
    send("VaultDelete", owner, None, VaultID=vault, Fee=20_000)
    close()


def price(G, p=None):
    """Dollars for an XRP, as the oracle says from now on."""
    PRICE[0] = p or R.uniform(0.35, 2)
    send("OracleSet", G, None, OracleDocumentID=1, Provider="70", AssetClass="63", LastUpdateTime=clock() + 946684800,
         PriceDataSeries=[{"PriceData": {"BaseAsset": x, "QuoteAsset": y, "AssetPrice": f"{int(p):x}", "Scale": 6}}
                          for x, y, p in (("XRP", "USD", PRICE[0] * 10**6), ("USD", "XRP", 10**6 / PRICE[0]))])
    close()


def bare(a):
    return a if isinstance(a, str) else a["value"]


def story(vault, broker, pledged, what, sum_, name, G, owner, A, B, C, L):
    """One loan just inside its limit, and how it gets into trouble."""
    who, other = R.sample((A, B, C, L), 2)
    same = pledged == what
    much = R.choice((R.uniform(20, 400), float(R.randrange(20, 400))))
    worth = 1 if same else PRICE[0] if name == "USD" else 1 / PRICE[0]    # a unit of collateral, in units of the vault's asset
    secured = much / 0.6 * R.choice((1.001, 1.02, 1.2)) / worth
    collateral = lambda v: sum_(v) if same else pledge(pledged, what, sum_, G, v, True)  # noqa: E731
    long = R.random() < (0.5 if same else 0.2)
    f = {"LoanBrokerID": broker, "PrincipalRequested": bare(sum_(much)), "Counterparty": who.address, "CollateralAmount": collateral(secured), "GracePeriod": 60,
         "InterestRate": 100_000 if long else R.randrange(1, 50_000), "PaymentTotal": R.choice((1, 2, 3, 12)), "PaymentInterval": R.choice((30, 90, 180)) * 86400 if long else R.choice((60, 3600, 86400))}
    for x in ("LateInterestRate", "CloseInterestRate"):
        if R.random() < 0.5:
            f[x] = R.randrange(1, 30_000)
    for x in ("LoanServiceFee", "LatePaymentFee", "ClosePaymentFee"):
        if R.random() < 0.4:
            f[x] = bare(sum_(some(3)))
    t, _ = cosigned("LoanSet", owner, who, **f)
    close()
    try:
        loan = made(t["hash"], "Loan")["LedgerIndex"]
    except (KeyError, StopIteration):
        return
    pay = lambda x, a, flags, **more: (send("LoanPay", x, None, LoanID=loan, Amount=a, Fee=DEAR // 100, Flags=flags, **more), close())  # noqa: E731
    manage = lambda flags: (send("LoanManage", owner, None, LoanID=loan, Flags=flags), close())  # noqa: E731
    due = lambda: (entry(loan) or {}).get("NextPaymentDueDate", 0)  # noqa: E731
    if long:
        wait_until(clock() + int(f["PaymentInterval"] * R.uniform(0.5, 0.99)))
        close()
    elif not same:
        price(G, PRICE[0] * R.uniform(0.62, 0.99) ** (1 if name == "USD" else -1))
    manage(0x80000)
    for _ in range(R.randrange(0, 3)):
        k = R.random()
        if k < 0.25:
            pay(who, collateral(R.uniform(0.01, 0.4) * secured), 0x80000)
        elif k < 0.4:
            pay(who, collateral(R.uniform(0.001, 0.4) * secured), 0x100000)
        elif k < 0.55:
            pay(who, sum_(much * R.uniform(0.3, 0.9)), 0)
        elif k < 0.7:
            wait_until(clock() + 61)
            close()
        else:
            more = {"DeliverMin": collateral(secured * R.uniform(0.02, 0.3))} if R.random() < 0.3 else {}
            pay(R.choice((other, other, who)), sum_(much * R.choice((R.uniform(0.01, 0.6), 2))), 0x200000, **more)
    k = R.random()
    if k < 0.75:
        wait_until(due() + R.choice((1, 61, 62, 130)))
        close()
        if R.random() < 0.3:
            manage(0x20000)
            if R.random() < 0.3:
                manage(0x40000)
        if R.random() < 0.3:
            pay(other, sum_(much * R.choice((R.uniform(0.05, 1.1), 3))), 0x200000)
        if not same and R.random() < 0.3:
            price(G, PRICE[0] * R.uniform(0.3, 0.9) ** (1 if name == "USD" else -1))
        manage(0x10000)
        wait_until(due() + 130 if due() else clock() + 1)
        manage(0x10000)
        for _ in range(R.randrange(0, 4)):    # what is left to be recovered
            pay(R.choice((other, other, who)), sum_(much * R.choice((R.uniform(0.001, 0.7), 2))), 0x200000)
    else:
        pay(who, sum_(3 * much), 0x20000)
    for _ in range(4):
        send("LoanDelete", owner, None, LoanID=loan)
        close()
        node = entry(loan)
        if not node:
            break
        pay(who if node.get("PaymentRemaining") else other, sum_(4 * much), 0x40000 if node.get("PaymentRemaining") and clock() > due() else 0x20000 if node.get("PaymentRemaining") else 0x200000)
    if R.random() < 0.3:
        send(R.choice(("LoanBrokerCoverDeposit", "LoanBrokerCoverWithdraw")), owner, None, LoanBrokerID=broker, Amount=sum_(some(200)))
        close()


def pledge(pledged, what, sum_, G, top=1500, just=False):
    v = top if just else some(top)
    if pledged == what:
        return sum_(v)
    return str(int(v * 10**6)) if pledged == {"currency": "XRP"} else {"currency": "USD", "issuer": G.address, "value": f"{v:.4f}"}


def pick(shares):
    return {"ShareMPTID": R.choice(shares)} if len(shares) > 1 and R.random() < 0.8 else {}


def some(top):
    return R.choice((R.random() * top, R.random() * top / 50, float(R.randrange(1, max(2, int(top))))))


def step(vault, shares, brokers, loans, what, sum_, unit, name, G, owner, A, B, C, L, secured):
    if R.random() < (0.15 if secured else 0.05):
        price(G)
    who = R.choice((A, B, C))
    k = R.uniform(0.3 if secured else 0, 1)
    if k < 0.16:
        send("VaultDeposit", who, None, VaultID=vault, Amount=sum_(some(2000)), **pick(shares))
    elif k < 0.30:
        s = R.choice(shares)
        held = int(rpc("ledger_entry", mptoken={"mpt_issuance_id": s, "account": who.address}, ledger_index="validated").get("node", {}).get("MPTAmount", 0))
        amount = {"mpt_issuance_id": s, "value": str(R.randrange(1, held + 1) if held and R.random() < 0.95 else held + 1)} if R.random() < 0.5 else sum_(some(1500))
        more = dict(R.choice(({}, {}, {}, {"Destination": L.address}, {"Destination": G.address})))
        send("VaultWithdraw", who, None, VaultID=vault, Amount=amount, **more, **(pick(shares) if "mpt_issuance_id" not in amount or R.random() < 0.3 else {}))
    elif k < 0.34:
        more = {} if R.random() < 0.3 else {"Amount": sum_(some(300))}
        send("VaultClawback", G, None, VaultID=vault, Holder=who.address, **more, **pick(shares))
    elif k < 0.36:
        send("VaultSet", owner, None, VaultID=vault, **R.choice(({"DepositFee": R.randrange(0, 900)}, {"RedemptionFee": R.randrange(0, 900)}, {"AssetsMaximum": str(int(20000 * unit))}, {"Data": "AA"})))
    elif k < 0.40 and brokers:
        send(R.choice(("LoanBrokerCoverDeposit", "LoanBrokerCoverWithdraw")), owner, None, LoanBrokerID=R.choice(brokers)[0], Amount=sum_(some(200)))
    elif k < 0.41 and brokers:
        send("LoanBrokerCoverClawback", G, None, LoanBrokerID=R.choice(brokers)[0], Amount=sum_(some(30)))
    elif k < 0.60 and brokers:
        broker, pledged = R.choice(brokers)
        f = {"LoanBrokerID": broker, "PrincipalRequested": str(sum_(some(600)) if isinstance(sum_(1), str) else sum_(some(600))["value"]), "Counterparty": who.address}
        for x, top in (("InterestRate", 30_000), ("LateInterestRate", 30_000), ("CloseInterestRate", 10_000), ("OverpaymentInterestRate", 10_000), ("OverpaymentFee", 5000)):
            if R.random() < 0.6:
                f[x] = R.randrange(1, top)
        for x in ("LoanOriginationFee", "LoanServiceFee", "LatePaymentFee", "ClosePaymentFee"):
            if R.random() < 0.4:
                a = sum_(some(3))
                f[x] = a if isinstance(a, str) else a["value"]
        if R.random() < 0.85:
            f.update(PaymentTotal=R.randrange(1, 14), PaymentInterval=R.choice((60, 3600, 86400, 604800, 2592000)), GracePeriod=60)
        if R.random() < (0.95 if pledged else 0.05):
            f["CollateralAmount"] = pledge(pledged or what, what, sum_, G, 2500)
        if R.random() < 0.6:
            f["Flags"] = 0x10000 | (0x20000 if name == "XRP" and R.random() < 0.3 else 0)
        t, _ = cosigned("LoanSet", owner, who, **f)
        close()
        try:
            loans.append((made(t["hash"], "Loan")["LedgerIndex"], pledged or what))
        except (KeyError, StopIteration):
            pass
    elif loans:
        loan, pledged = R.choice(loans[-6:])
        node = entry(loan)
        if not node:
            return
        payer = next((x for x in (A, B, C, L) if x.address == node["Borrower"]), who)
        due = float(node.get("PeriodicPayment", 0)) / unit
        if k < 0.82:
            if R.random() < 0.2:
                wait_until(node.get("NextPaymentDueDate", 0) + R.choice((0, 1, 30)))
            much = due * R.choice((1, 1, 1.0001, 2, 3.7, 0.5)) + float(node.get("LoanServiceFee", 0)) / unit * R.choice((1, 1, 2, 0)) + R.choice((0, 0.01, 1))
            flags = R.choice((0, 0, 0, 0x10000, 0x10000, 0x20000, 0x40000, 0x80000, 0x100000, 0x200000) + ((0x100000, 0x200000, 0x200000, 0x200000) if secured else ()))
            if flags in (0x20000, 0x200000):
                much = 3000 if R.random() < 0.6 else much
            more = {"DeliverMin": pledge(pledged, what, sum_, G)} if flags == 0x200000 and R.random() < 0.3 else {}
            if flags == 0x200000:
                payer = R.choice((A, B, C, L, L))
            send("LoanPay", payer if R.random() < 0.95 else L, None, LoanID=loan, Amount=pledge(pledged, what, sum_, G) if flags in (0x80000, 0x100000) else sum_(much), Fee=DEAR // 100, Flags=flags, **more)
        elif k < 0.93:
            flags = R.choice((0x10000, 0x20000, 0x20000, 0x40000, 0x40000, 0x80000, 0x100000) + ((0x10000, 0x80000, 0x80000) if secured else ()))
            if flags == 0x10000 and R.random() < 0.7:
                wait_until(node.get("NextPaymentDueDate", 0) + node.get("GracePeriod", 0) + 1)
            send("LoanManage", owner, None, LoanID=loan, Flags=flags)
        elif k < 0.96:
            send("LoanDelete", R.choice((owner, payer)), None, LoanID=loan)
        else:
            send("LoanTransfer", owner, None, LoanID=loan, LoanBrokerID=R.choice(brokers)[0])


if __name__ == "__main__":
    drill(XRPLD, HERE, OUT, PORT, run)
