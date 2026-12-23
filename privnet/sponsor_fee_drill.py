#!/usr/bin/env python3
"""sponsor_fee_drill.py: whose XRP pays a sponsored transaction's fee, at the limits. xrpld (`Transactor::getFeePayer`,
`checkFee`): what a Sponsorship between the two holds (FeeAmount, at most its MaxFee), even when the sponsor signs the
transaction; without one, the sponsor's XRP above its reserve. On a private network of OUR merge of XRPLF's public branches,
NOT AlphaNet's build; our engine is branch pq/in-flight-tickets with the same rule. Until then it did not judge such a fee.

    sponsor_fee_drill.py --net Y --dir <drill dir> --servers <xrpld builds> --r0home <RISC0_HOME>

Expected, written before the run: the rows below. The fee is 1,000 drops unless a row says otherwise. terINSUF_FEE_B is
`Held` in our engine: the XRP may still arrive.
"""
import json, os

import clawback_drill as cd
from keymoves_drill import Acct, NOT_AM, Ref, need

FEE = 1000
OK, SHORT = cd.od.OK, ("terINSUF_FEE_B", None, "Held:terINSUF_FEE_B", None, ())
cd.ROWS.clear()
cd.ROWS.update({
    "Y1": ("the sponsor signs; it holds its reserve and two fees", OK),
    "Y2": ("the same again; it holds its reserve and one fee", OK),
    "Y3": ("the same again; it holds its reserve only", SHORT),
    "Y4": ("a Sponsorship holds 1,500 drops; nobody else signs", OK),
    "Y5": ("the same again; it holds 500", SHORT),
    "Y6": ("the same, and the sponsor, who is rich, signs too", SHORT),
    "Y7": ("the Sponsorship holds enough again, its MaxFee is 999", SHORT),
    "Y8": ("the same with a fee of 999", OK),
    "Y9": ("a sender that holds its reserve only; its sponsor signs", OK)})
cd.od.ROWS.update(cd.ROWS)
cd.RULES.clear()
cd.RULES["payer"] = "in every row that applies the sender's XRP does not change, and the payer's falls by the fee"


def run_Y(d):
    d.ref = Ref(os.path.join(d.a.bin, "pq_referee-cosign"), d.nid)
    base = int(d.net.rpc("server_state")["state"]["validated_ledger"]["reserve_base"])
    d.notes["reserve_base"] = base
    F, S, P, Q, R = (d.name(Acct(d.ref, kt), n) for kt, n in (
        ("secp256k1", "F (sender)"), ("ml-dsa-65", "S (rich sponsor, ML-DSA-65)"), ("secp256k1", "P (pace)"),
        ("dilithium", "Q (sponsor at its reserve, ML-DSA-44)"), ("falcon", "R (sender at its reserve, Falcon-512)")))
    d.fund([F, S, P])
    d.fund([Q], drops=base + 2 * FEE)
    d.fund([R], drops=base)
    d.traffic(P)
    xrp = lambda a: int(d.net.account(a.address, "validated")["Balance"])  # noqa: E731

    def held():
        n = d.net.rpc("ledger_entry", sponsorship={"sponsor": S.address, "sponsee": F.address}, ledger_index="validated")
        if "node" not in n:   # by its key, if the server does not take the names
            import hashlib
            import keymoves_drill as km
            k = hashlib.sha512(b"\0>" + km.account_id(S.address) + km.account_id(F.address)).hexdigest()[:64].upper()
            n = d.net.rpc("ledger_entry", index=k, ledger_index="validated")
        return int(n["node"].get("FeeAmount", 0))

    def go(rid, sender, sponsor, signs, payer, fee=FEE):
        t = d.fill({"TransactionType": "AccountSet", "Sponsor": sponsor.address, "SponsorFlags": 1,
                    "SigningPubKey": sender.public_key}, sender, fee=fee)
        if signs:
            t = d.ref(["cosign", "sponsor", json.dumps(t), f"{sponsor.seed}:{sponsor.kt}:key"])["tx_json"]
        before = xrp(sender), payer()
        r = d.one(rid, d.sign(t, sender))
        paid = [b - a for b, a in zip(before, (xrp(sender), payer()))]
        d.notes.setdefault("paid_by_sender_and_payer", {})[rid] = paid
        need(paid == [0, fee if r["xrpld"]["final"] == "tesSUCCESS" else 0], f"{rid}: who paid: {paid}")

    for rid in ("Y1", "Y2", "Y3"):
        go(rid, F, Q, True, lambda: xrp(Q))
    d.setup("S prepays 1,500 drops of F's fees", d.tx("SponsorshipSet", S, fee=FEE, Sponsee=F.address, FeeAmountDelta="1500"))
    go("Y4", F, S, False, held)
    go("Y5", F, S, False, held)
    go("Y6", F, S, True, held)
    d.setup("S adds 1 XRP, with a MaxFee of 999", d.tx("SponsorshipSet", S, fee=FEE, Sponsee=F.address,
                                                       FeeAmountDelta="1000000", MaxFee="999"))
    go("Y7", F, S, False, held)
    go("Y8", F, S, False, held, fee=999)
    go("Y9", R, S, True, lambda: xrp(S))
    d.save()


cd.NETS.clear()
cd.NETS["Y"] = ("xrpld-compose-1221", 16850, cd.AM, NOT_AM, "pq_mempool_check_fixed", [])
cd.WHAT["Y"], cd.EXPECTED_ROWS["Y"], cd.RUNS["Y"] = "whose XRP pays a sponsored fee", len(cd.ROWS), run_Y

if __name__ == "__main__":
    cd.main()
