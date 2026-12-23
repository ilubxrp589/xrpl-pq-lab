#!/usr/bin/env python3
"""places_drill.py: a transaction's other signatures, made with every algorithm. Besides its sender's, a transaction may carry
a sponsor's signature (SponsorSignature), a loan's second party's (CounterpartySignature) and those of the accounts of a Batch
(BatchSigners), each by one key or by a signer list. Our earlier drills made the first two with ML-DSA-44 and secp256k1 only,
and never by one key alone. On a private network of OUR merge of XRPLF's public branches, NOT AlphaNet's build.

    places_drill.py --net P|PF --dir <drill dir> --servers <xrpld builds> --r0home <RISC0_HOME>

Every signature is our SDK's (`pq_referee cosign`). The key types: secp256k1, Ed25519, ML-DSA-44, ML-DSA-65, Falcon-512,
SLH-DSA-SHA2-128s, SHRINCS (stateless), and UOV by reference to a published key. Passkeys are left out. Expected, written
before the run:

  SP, SM   the sponsor signs, alone or through its signer list: tesSUCCESS, and the sponsor pays the fee, not the sender
  CP, CM   the borrower signs a LoanSet that the broker's owner sends, the same two ways: tesSUCCESS, and it owes the loan
  BM       an account of a Batch signs through its signer list: tesSUCCESS, and its inner payment applies
  *-all    the same with all eight algorithms in one list, all eight needed
  PP       a sender of one algorithm, a sponsor of the next: tesSUCCESS
  SX, CX   the signature is good, but by another account's key: tefBAD_AUTH. Our engine says Valid: its check of who may
           sign covers the sender only (`checkSponsor` and the loan's second party are not ported, its docs say)
           Net PF, the same rows after our engine learned both rules (branch pq/in-flight-tickets): Invalid, tefBAD_AUTH
  SC, CC   the fee is changed after the sponsor or borrower signed: invalidTransaction ("Invalid signature"); engine Invalid
  N13-N15  net PF only, added after its first run (below): the sender's own key, and its beneficiary (AlphaNet's Beneficiary)
  N1-N12   net PF only, the rest of those two rules, live: a loan that names no second party (the broker's owner must sign),
           a sponsor that signs with its regular key or a disabled master key, one that does not exist, one that did not
           sign (it needs a Sponsorship, which may ask for a signature all the same)

Net PF's first run gave 78 of 95: xrpld as expected 95 times, but our engine still called SX, CX and N2 Valid. While the
amendment Beneficiary is on, its check gave up on every foreign key, the sender's own included. The rows are unchanged since.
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
OK, BAD = cd.od.OK, ("invalidTransaction", None, "Invalid", None, ())
FIXED = "PF" in sys.argv
NOT_ITS_KEY = ("tefBAD_AUTH", None, "Invalid:tefBAD_AUTH" if FIXED else "Valid", None, ())
FEE = 1000

cd.ROWS.clear()
for k, n in NAME.items():
    cd.ROWS.update({
        f"SP-{k}": (f"an AccountSet whose sponsor signs with {n}", OK),
        f"SM-{k}": (f"the same, the sponsor's signer list: {n}", OK),
        f"CP-{k}": (f"a LoanSet whose borrower signs with {n}", OK),
        f"CM-{k}": (f"the same, the borrower's signer list: {n}", OK),
        f"BM-{k}": (f"a Batch, one account signs through its signer list: {n}", OK),
        f"PP-{k}": (f"sender {n}, sponsor {NAME[NEXT[k]]}", OK),
        f"SX-{k}": (f"the sponsor's key is {n}; the signature is another account's, {NAME[NEXT[k]]}", NOT_ITS_KEY),
        f"CX-{k}": (f"the borrower's key is {n}; the signature is another account's, {NAME[NEXT[k]]}", NOT_ITS_KEY),
        f"SC-{k}": (f"the fee is changed after the sponsor signed with {n}", BAD),
        f"CC-{k}": (f"the fee is changed after the borrower signed with {n}", BAD)})
for p, what in (("SM", "an AccountSet, the sponsor's signer list"), ("CM", "a LoanSet, the borrower's signer list"),
                ("BM", "a Batch, one account's signer list")):
    cd.ROWS[f"{p}-all"] = (f"{what}: all eight algorithms, all needed", OK)
held = lambda code: (code, None, "Held:" + code, None, ())  # noqa: E731
if FIXED:
    cd.ROWS.update({
        "N1": ("a LoanSet from the borrower that names no second party; the broker's owner signs", OK),
        "N2": ("the same, another account signs", NOT_ITS_KEY),
        "N3": ("the same, naming a loan broker that does not exist", ("temBAD_SIGNER", None, "Invalid:temBAD_SIGNER", None, ())),
        "N4": ("the borrower named has no account", held("terNO_ACCOUNT")),
        "N5": ("the sponsor signs with its regular key", OK),
        "N6": ("the sponsor signs with its disabled master key",
               ("tefMASTER_DISABLED", None, "Invalid:tefMASTER_DISABLED", None, ())),
        "N7": ("the sponsor has no account", held("terNO_ACCOUNT")),
        "N8": ("the sponsor did not sign, and there is no Sponsorship", held("terNO_PERMISSION")),
        "N9": ("the same with a Sponsorship: its prepaid amount pays the fee", OK),
        "N10": ("the same once the Sponsorship asks for a signature for fees", held("terNO_PERMISSION")),
        "N11": ("the same Sponsorship, and the sponsor signs", OK),
        "N12": ("the list below its quorum: seven of eight sign", ("tefBAD_QUORUM", None, "Invalid:tefBAD_QUORUM", None, ())),
        "N13": ("the sender's own signature is by another account's key", NOT_ITS_KEY),
        "N14": ("the sender's beneficiary signs for it, before the TimeLock has passed", NOT_ITS_KEY),
        "N15": ("the same after it", OK)})
cd.od.ROWS.update(cd.ROWS)
cd.RULES.clear()
cd.RULES.update({"payer": "in every SP, SM and PP row that applies the sponsor's XRP falls by the fee, the sender's does not change",
                 "loan": "every CP and CM row that applies creates a Loan whose Borrower is the second party",
                 "batch": "in every BM row that applies the signer-list account's inner payment applies too"})


def run_P(d):
    d.ref = Ref(os.path.join(d.a.bin, "pq_referee-cosign"), d.nid)
    K = {k: d.name(Acct(d.ref, kt), f"{k} ({n})") for k, kt, n in KTS}
    F, B, P, T, ONE, ALL = (d.name(Acct(d.ref, "secp256k1"), n) for n in (
        "F (sender)", "B (broker's owner)", "P (pace)", "T (payee)", "ONE (list, quorum 1)", "ALL (list, quorum 8)"))
    d.fund([*K.values(), F, B, P, T, ONE, ALL])
    d.traffic(P)
    U = K["uov"]
    d.setup("the UOV key, published", d.ref(["uov-pqkeyset-a", U.seed, json.dumps(
        d.fill({"TransactionType": "PQKeySet"}, U, fee=d.base_fee + 50_000))]))
    members = [{"SignerEntry": {"Account": a.address, "SignerWeight": 1}}
               for a in sorted(K.values(), key=lambda a: km.account_id(a.address))]
    for a, q in ((ONE, 1), (ALL, len(members))):
        d.setup(f"SignerListSet {a.label}", d.tx("SignerListSet", a, fee=FEE, SignerQuorum=q, SignerEntries=members))

    def created(t, kind):
        return [n["CreatedNode"] for n in t["meta"]["AffectedNodes"] if n.get("CreatedNode", {}).get("LedgerEntryType") == kind]
    # A loan broker needs a closed-ended vault (LendingProtocolV1_1): deposits before SubscriptionDate, loans after it.
    opens = km.now_ripple() + 60
    vault = created(d.setup("VaultCreate (XRP, closed-ended)", d.tx(
        "VaultCreate", B, fee=d.reserve_inc, Asset={"currency": "XRP"}, VaultKind=1, SubscriptionDate=opens,
        RedemptionDate=opens + 365 * 86400)), "Vault")[0]["LedgerIndex"]
    d.setup("VaultDeposit 1,000 XRP", d.tx("VaultDeposit", B, fee=FEE, VaultID=vault, Amount="1000000000"))
    broker = created(d.setup("LoanBrokerSet", d.tx("LoanBrokerSet", B, fee=FEE, VaultID=vault)), "LoanBroker")[0]["LedgerIndex"]
    d.notes.update(vault=vault, loan_broker=broker)
    while d.net.rpc("ledger", ledger_index="validated")["ledger"]["close_time"] <= opens:
        d.check_abort()
        time.sleep(1)
    d.log("   the vault may lend now")

    spec = lambda a: f"{a.seed}:{a.kt}:{'ref' if a.kt == 'uov' else 'key'}"  # noqa: E731
    pub = lambda a: a.reference if a.kt == "uov" else a.public_key  # noqa: E731
    xrp = lambda a: int(d.net.account(a.address, "validated")["Balance"])  # noqa: E731

    def cosigned(place, tx, sender, by, multi=False, change=None):
        """`tx` with its second signature by `by`, then its sender's."""
        t = d.fill(tx, sender, fee=FEE)
        if place in ("sponsor", "counterparty"):
            t["SigningPubKey"] = pub(sender)
        t = d.ref(["cosign", place, json.dumps(t), *(["--multi"] if multi else []), *map(spec, by)])["tx_json"]
        return d.sign(dict(t, **(change or {})), sender)

    def sponsored(rid, sponsor, by, multi=False, sender=F, change=None):
        before = xrp(sender), xrp(sponsor)
        r = d.one(rid, cosigned("sponsor", {"TransactionType": "AccountSet", "Sponsor": sponsor.address, "SponsorFlags": 1},
                                sender, by, multi, change))
        if r["xrpld"]["final"] == "tesSUCCESS":
            paid = [b - a for b, a in zip(before, (xrp(sender), xrp(sponsor)))]
            d.notes.setdefault("fee_paid_by_sender_and_sponsor", {})[rid] = paid
            need(paid == [0, FEE], f"{rid}: the sponsor pays the fee: {paid}")

    def loan(rid, borrower, by, multi=False, change=None):
        r = d.one(rid, cosigned("counterparty", {"TransactionType": "LoanSet", "Counterparty": borrower.address,
                                                 "LoanBrokerID": broker, "PrincipalRequested": "1000000"}, B, by, multi, change))
        if r["xrpld"]["final"] == "tesSUCCESS":
            who = [n["NewFields"].get("Borrower") for n in created(d.net.tx(r["hash"]), "Loan")]
            need(who == [borrower.address], f"{rid}: the borrower owes the loan: {who}")

    def batched(rid, account, by):
        seq, inner_seq, before = d.net.seq(F.address), d.net.seq(account.address), xrp(T)
        inner = lambda a, s: {"RawTransaction": {  # noqa: E731
            "TransactionType": "Payment", "Account": a.address, "Destination": T.address, "Amount": "1000000", "Fee": "0",
            "Sequence": s, "Flags": 0x40000000, "SigningPubKey": "", "NetworkID": d.nid}}
        r = d.one(rid, cosigned(f"batch:{account.address}", {
            "TransactionType": "Batch", "Flags": 0x00010000, "Sequence": seq,
            "RawTransactions": [inner(F, seq + 1), inner(account, inner_seq)]}, F, by, True))
        if r["xrpld"]["final"] == "tesSUCCESS":
            need(xrp(T) - before == 2_000_000, f"{rid}: both inner payments apply")

    every = list(K.values())
    for k, a in K.items():
        other = K[NEXT[k]]
        sponsored(f"SP-{k}", a, [a])
        sponsored(f"SM-{k}", ONE, [a], True)
        loan(f"CP-{k}", a, [a])
        loan(f"CM-{k}", ONE, [a], True)
        batched(f"BM-{k}", ONE, [a])
        sponsored(f"PP-{k}", other, [other], sender=a)
        sponsored(f"SX-{k}", a, [other])
        loan(f"CX-{k}", a, [other])
        sponsored(f"SC-{k}", a, [a], change={"Fee": str(FEE + 1)})
        loan(f"CC-{k}", a, [a], change={"Fee": str(FEE + 1)})
    sponsored("SM-all", ALL, every, True)
    loan("CM-all", ALL, every, True)
    batched("BM-all", ALL, every)
    if FIXED:
        rest(d, K, F, B, ALL, broker, cosigned)
    d.save()


def rest(d, K, F, B, ALL, broker, cosigned):
    X, S, R, nobody = (Acct(d.ref, "secp256k1") for _ in range(4))
    for a, n in ((X, "X (another account)"), (S, "S (a sponsor)"), (R, "R (S's regular key)"), (nobody, "nobody (no account)")):
        d.name(a, n)
    d.fund([X, S])
    ask = {"TransactionType": "LoanSet", "PrincipalRequested": "1000000"}
    d.one("N1", cosigned("counterparty", dict(ask, LoanBrokerID=broker), F, [B]))
    d.one("N2", cosigned("counterparty", dict(ask, LoanBrokerID=broker), F, [X]))
    d.one("N3", cosigned("counterparty", dict(ask, LoanBrokerID="AB" * 32), F, [B]))
    d.one("N4", cosigned("counterparty", dict(ask, LoanBrokerID=broker, Counterparty=nobody.address), B, [nobody]))
    by = lambda sponsor: {"TransactionType": "AccountSet", "Sponsor": sponsor.address, "SponsorFlags": 1}  # noqa: E731
    d.setup("S's regular key is R", d.tx("SetRegularKey", S, fee=FEE, RegularKey=R.address))
    d.setup("S disables its master key", d.tx("AccountSet", S, fee=FEE, SetFlag=4))
    d.one("N5", cosigned("sponsor", by(S), F, [R]))
    d.one("N6", cosigned("sponsor", by(S), F, [S]))
    d.one("N7", cosigned("sponsor", by(nobody), F, [nobody]))
    d.one("N8", d.tx("AccountSet", F, fee=FEE, Sponsor=S.address, SponsorFlags=1))
    d.setup("S sponsors F: 1 XRP for fees", d.tx("SponsorshipSet", S, key=R, fee=FEE, Sponsee=F.address, FeeAmountDelta="1000000"))
    d.one("N9", d.tx("AccountSet", F, fee=FEE, Sponsor=S.address, SponsorFlags=1))
    d.setup("S asks for a signature for fees", d.tx("SponsorshipSet", S, key=R, fee=FEE, Sponsee=F.address, Flags=0x00010000))
    d.one("N10", d.tx("AccountSet", F, fee=FEE, Sponsor=S.address, SponsorFlags=1))
    d.one("N11", cosigned("sponsor", by(S), F, [R]))
    d.one("N12", cosigned("sponsor", by(ALL), F, list(K.values())[:7], True))
    d.one("N13", d.sign(d.fill({"TransactionType": "AccountSet"}, F, fee=FEE), X))
    lock, set_at = 40, time.time()
    d.setup("X becomes F's beneficiary after 40 s of silence", d.tx("BeneficiarySet", F, fee=FEE, Beneficiary=X.address, TimeLock=lock))
    d.one("N14", d.sign(d.fill({"TransactionType": "AccountSet"}, F, fee=FEE), X))
    while time.time() - set_at < lock + 30:   # close times are rounded, and run behind the clock
        d.check_abort()
        time.sleep(1)
    d.one("N15", d.sign(d.fill({"TransactionType": "AccountSet"}, F, fee=FEE), X))


cd.NETS.clear()
cd.NETS["P"] = ("xrpld-compose-1221", 16750, cd.AM, NOT_AM, "pq_mempool_check_ov", [])
cd.NETS["PF"] = ("xrpld-compose-1221", 16800, cd.AM, NOT_AM, "pq_mempool_check_fixed", [])
for n in cd.NETS:
    cd.WHAT[n], cd.EXPECTED_ROWS[n], cd.RUNS[n] = "a transaction's other signatures, by every algorithm", len(cd.ROWS), run_P

if __name__ == "__main__":
    cd.main()
