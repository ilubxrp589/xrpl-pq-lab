#!/usr/bin/env python3
"""code_drill.py: escrow code and contracts that ask xrpld everything code may ask, with every answer kept in the ledger.

    code_drill.py <xrpld> <folder with keymoves-am.txt> <xrpl-host-functions/src/lib.rs> <out.json.gz> [port] [seed]

One server alone (--standalone, 127.0.0.1 only), OUR merge of XRPLF's public branches with AlphaNet's amendments on, NOT AlphaNet's
build. An escrow's code puts what it is told into the escrow's data and says no, so the data stays; a contract keeps it. The ledgers
are written out for an engine to apply them again (`export_chain.py`'s form): an answer that differs is a byte that differs.
Accounts are throwaway ones of this run.
"""
import os
import random
import struct
import sys

from lone import LAYOUT, SHA, Account, account_id, close, drill, made, result, rpc, send
from wasm_asm import Module, Out, Raw, declarations, number, path, report_to_data, u32, u64

XRPLD, HERE, LIB, OUT = sys.argv[1:5]
PORT = int(sys.argv[5]) if len(sys.argv) > 5 else 29980
random.seed(int(sys.argv[6]) if len(sys.argv) > 6 else 1)
HOST = declarations(LIB)


# ---- the programs -----------------------------------------------------------------------------------------------------------------

def xfl(m, e):
    return struct.pack(">qi", m, e)


def some_float():
    k = random.random()
    if k < 0.08:
        return random.choice([xfl(0, 0), xfl(0, -2**31), xfl(1, 0), xfl(-1, 0), xfl(2**63 - 1, 0), xfl(-2**63, 0), xfl(10**18, 32768), xfl(9223372036854775807, 32750),
                              xfl(10**18, -32768), xfl(1, -32768), xfl(5, -1), xfl(15, -1), xfl(-25, -1), xfl(10**18, 32769), xfl(1, 40000)])
    m = random.randrange(10**18, 2**63) if k < 0.6 else random.randrange(1, 10**random.randrange(1, 19))
    return xfl(m * random.choice((1, 1, -1)), random.randrange(-40, 25) if k < 0.9 else random.randrange(-400, 400))


def float_calls(n):
    out = []
    for _ in range(n):
        mode = random.choice((0, 0, 1, 2, 3)) if random.random() < 0.97 else random.choice((-1, 4))
        x, y = some_float(), some_float()
        if random.random() < 0.02:
            x = x[:11]
        op = random.choice(("float_add", "float_sub", "float_mult", "float_div", "float_cmp", "float_pow", "float_to_int", "float_to_mant_exp", "float_from_int",
                            "float_from_uint", "float_from_mant_exp", "float_from_stnumber", "float_add", "float_div", "float_mult"))
        if op in ("float_add", "float_sub", "float_mult", "float_div"):
            if op == "float_sub" and random.random() < 0.3:
                y = xfl(struct.unpack(">qi", x.ljust(12, b"\0"))[0] ^ 1, struct.unpack(">qi", x.ljust(12, b"\0"))[1])
            out.append((op, x, y, Out(12), mode))
        elif op == "float_cmp":
            out.append((op, x, random.choice((x, y))))
        elif op == "float_pow":
            out.append((op, x, random.choice((0, 1, 2, 3, 5, 17, 100, 32768, 32769, -1)), Out(12), mode))
        elif op == "float_to_int":
            out.append((op, random.choice((x, xfl(random.randrange(-10**6, 10**6), random.randrange(-7, 9)))), Out(8), mode))
        elif op == "float_to_mant_exp":
            out.append((op, x, Out(8), Out(4)))
        elif op == "float_from_int":
            out.append((op, random.choice((0, 1, -1, 2**63 - 1, -2**63, random.randrange(-2**63, 2**63))), Out(12), mode))
        elif op == "float_from_uint":
            out.append((op, u64(random.choice((0, 1, 2**64 - 1, 2**63, random.randrange(2**64))))[: random.choice((8, 8, 8, 7))], Out(12), mode))
        elif op == "float_from_mant_exp":
            out.append((op, random.randrange(-2**63, 2**63), random.choice((0, 5, -5, 32768, -32768, 40000, -40000)), Out(12), mode))
        else:
            out.append((op, x if random.random() < 0.9 else x + b"\0", Out(12), mode))
    return out


def amounts(G, mpt):
    """Serialized STAmounts, good and bad."""
    iou = lambda m, e, sign=1: struct.pack(">Q", 1 << 63 | sign << 62 | (e + 97) << 54 | m) + b"\0" * 12 + b"USD" + b"\0" * 5 + G.id  # noqa: E731
    good = [struct.pack(">Q", 1 << 62 | d) for d in (0, 1, 10**17, 10**17 + 1)] + [struct.pack(">Q", 5)]
    good += [iou(10**15, -15), iou(9999999999999999, 80), iou(1234567890123456, -20, 0), struct.pack(">Q", 1 << 63) + b"\0" * 12 + b"USD" + b"\0" * 5 + G.id]
    good += [b"\x60" + struct.pack(">Q", v) + mpt for v in (0, 7, 2**63 - 1)] + [b"\x20" + struct.pack(">Q", 7) + mpt]
    bad = [b"", b"\x40", iou(5, 0), iou(10**15, -15)[:47], iou(10**15, -15) + b"\0", b"\x60" + struct.pack(">Q", 2**63) + mpt, iou(10**15, -15)[:8] + b"\0" * 40]
    return [("float_from_stamount", a, Out(12), 0) for a in good + bad]


def key_calls(A, B, G, mpt, loan_broker):
    zero = b"\0" * 20
    usd = b"\0" * 12 + b"USD" + b"\0" * 5
    out = []
    for f in ("accountroot_id", "did_id", "signers_id"):
        out += [(f, A.id, Out(32)), (f, zero, Out(32)), (f, A.id[:19], Out(32))]
    for f in ("check_id", "escrow_id", "mpt_issuance_id", "nft_offer_id", "offer_id", "oracle_id", "permissioned_domain_id", "ticket_id", "vault_id", "loan_broker_id"):
        out += [(f, A.id, u32(77), Out(32)), (f, zero, u32(1), Out(32)), (f, A.id, b"\1\2\3", Out(32))]
    for f in ("delegate_id", "deposit_preauth_id", "sponsorship_id"):
        out += [(f, A.id, B.id, Out(32)), (f, B.id, A.id, Out(32)), (f, A.id, A.id, Out(32)), (f, A.id, zero, Out(32)), (f, A.id, b"", Out(32))]
    out += [("paychan_id", A.id, B.id, u32(9), Out(32)), ("paychan_id", A.id, A.id, u32(9), Out(32)), ("credential_id", A.id, B.id, b"KYC", Out(32)),
            ("credential_id", A.id, A.id, b"KYC", Out(32)), ("credential_id", A.id, B.id, b"", Out(32)), ("credential_id", A.id, B.id, b"x" * 65, Out(32)),
            ("credential_id", A.id, B.id, b"x" * 64, Out(32)), ("trustline_id", A.id, G.id, usd, Out(32)), ("trustline_id", G.id, A.id, usd, Out(32)),
            ("trustline_id", A.id, A.id, usd, Out(32)), ("trustline_id", A.id, G.id, zero, Out(32)), ("trustline_id", A.id, G.id, usd[:3], Out(32)),
            ("mptoken_id", mpt, B.id, Out(32)), ("mptoken_id", b"\0" * 24, B.id, Out(32)), ("mptoken_id", mpt, zero, Out(32)), ("mptoken_id", mpt[:20], B.id, Out(32)),
            ("loan_id", loan_broker, u32(1), Out(32)), ("loan_id", b"\0" * 32, u32(1), Out(32)), ("amm_id", zero, usd + G.id, Out(32)), ("amm_id", usd + G.id, zero, Out(32)),
            ("amm_id", usd + G.id, usd + G.id, Out(32)), ("amm_id", zero, mpt, Out(32)), ("amm_id", usd, usd + G.id, Out(32)), ("amm_id", zero + G.id, usd + G.id, Out(32)),
            ("amm_id", usd + G.id, usd + A.id, Out(32)), ("amm_id", usd + zero, usd + A.id, Out(32)), ("accountroot_id", A.id, Out(31)), ("accountroot_id", A.id, Out(40))]
    return out


def run():
    close()
    fields = {f[0]: f[1] for f in rpc("server_definitions")["FIELDS"]}
    types = rpc("server_definitions")["TYPES"]
    code = lambda name: types[fields[name]["type"]] << 16 | fields[name]["nth"]  # noqa: E731
    fees = rpc("ledger_entry", index="4BC50C9B0D8515D3EAAE1E74B29A95804346C491EE1A95BF25E4AAB854A6A651", ledger_index="validated").get("node", {})
    print("fees:", {k: v for k, v in fees.items() if k[0] in "BGR"})
    price, gas_limit = fees.get("GasPrice", 0), fees.get("GasLimit", 0)
    M = Account("genesis")
    A, B, C, G = Account("a"), Account("b", "secp256k1"), Account("c"), Account("g")
    for x in (A, B, C, G):
        send("Payment", M, Destination=x.address, Amount="50000000000")
    close()
    usd = lambda v: {"currency": "USD", "issuer": G.address, "value": str(v)}  # noqa: E731
    send("AccountSet", G, SetFlag=8)
    send("AccountSet", A, Domain="6578616D706C65", MessageKey=C.key.hex(), TransferRate=1002000000, TickSize=5)
    close()
    for x in (A, B, C):
        send("TrustSet", x, LimitAmount=usd("1000000"))
    close()
    for x in (A, B, C):
        send("Payment", G, Destination=x.address, Amount=usd("12345.678901"))
    issue = send("MPTokenIssuanceCreate", G, MaximumAmount="9000000000000000000", AssetScale=2, TransferFee=314, Flags=0x7A, MPTokenMetadata="ABCD")
    close()
    mpt = struct.pack(">I", issue["Sequence"]) + G.id
    send("MPTokenAuthorize", B, MPTokenIssuanceID=mpt.hex().upper())
    close()
    send("Payment", G, Destination=B.address, Amount={"mpt_issuance_id": mpt.hex().upper(), "value": "123456789012345678"})
    nft = send("NFTokenMint", B, NFTokenTaxon=146999694, TransferFee=5000, Flags=8 | 1, URI="697066733A2F2F78")
    nft2 = send("NFTokenMint", B, NFTokenTaxon=0, Flags=0)
    offer = send("OfferCreate", C, TakerPays=usd("1.5"), TakerGets="7000000", Expiration=2**32 - 5)
    ticket = send("TicketCreate", C, TicketCount=2)
    send("SignerListSet", C, SignerQuorum=3, SignerEntries=[{"SignerEntry": {"Account": A.address, "SignerWeight": 1}}, {"SignerEntry": {"Account": B.address, "SignerWeight": 2}}])
    check = send("CheckCreate", C, Destination=B.address, SendMax=usd("3.25"), InvoiceID="AB" * 32)
    send("DIDSet", C, URI="6469643A78", Data="00FF")
    send("DepositPreauth", C, Authorize=A.address)
    cred = send("CredentialCreate", G, Subject=B.address, CredentialType="4B5943", URI="7A", Expiration=2**32 - 9)
    chan = send("PaymentChannelCreate", C, Destination=B.address, Amount="1000000", SettleDelay=60, PublicKey=C.key.hex())
    oracle = send("OracleSet", C, OracleDocumentID=7, Provider="70", AssetClass="63", LastUpdateTime=int(rpc("ledger", ledger_index="closed")["ledger"]["close_time"]) + 946684800,
                  PriceDataSeries=[{"PriceData": {"BaseAsset": "XRP", "QuoteAsset": "USD", "AssetPrice": "2e4", "Scale": 3}},
                                   {"PriceData": {"BaseAsset": "BTC", "QuoteAsset": "USD", "AssetPrice": "1", "Scale": 1}}])
    close()
    send("CredentialAccept", B, Issuer=G.address, CredentialType="4B5943")
    amm = send("AMMCreate", C, Amount="1000000000", Amount2=usd("500"), TradingFee=500, Fee=10_000_000)
    vault = send("VaultCreate", C, Asset={"currency": "USD", "issuer": G.address}, AssetsMaximum="1000000", Data="BEEF", Fee=10_000_000)
    domain = send("PermissionedDomainSet", C, AcceptedCredentials=[{"Credential": {"Issuer": G.address, "CredentialType": "4B5943"}}])
    close()
    vault_id = made(vault["hash"], "Vault")["LedgerIndex"]
    send("VaultDeposit", C, VaultID=vault_id, Amount=usd("77.125"))
    close()
    at = lambda tx, kind: bytes.fromhex(made(tx["hash"], kind)["LedgerIndex"])  # noqa: E731
    root = lambda x: SHA(b"\0a" + x.id)  # noqa: E731
    line = SHA(b"\0r" + min(B.id, G.id) + max(B.id, G.id) + b"\0" * 12 + b"USD" + b"\0" * 5)
    issuance, page = SHA(b"\0~" + mpt), B.id + b"\xFF" * 12
    entries = [root(A), root(B), root(C), root(G), line, at(issue, "MPTokenIssuance"), SHA(b"\0t" + issuance + B.id), at(offer, "Offer"), at(ticket, "Ticket"),
               SHA(b"\0S" + C.id + b"\0\0\0\0"), at(check, "Check"), SHA(b"\0I" + C.id), SHA(b"\0p" + C.id + A.id), at(cred, "Credential"), at(chan, "PayChannel"),
               at(oracle, "Oracle"), at(amm, "AMM"), bytes.fromhex(vault_id), at(domain, "PermissionedDomain"), page, SHA(b"\0O" + C.id), SHA(b"\0f"), SHA(b"\0e"), SHA(b"\0s"),
               root(M)]
    nft_id, nft2_id = (bytes.fromhex(result(t["hash"])["nftoken_id"]) for t in (nft, nft2))

    escrows = []

    def program(calls, answer=0, pre=(), fill=lambda m: b"", data="", more=None):
        """Escrows whose code makes these calls, as many as the reports need."""
        todo = list(calls)
        while todo:
            batch, size = [], 0
            probe = lambda cs: Module(HOST).program("x", list(pre) + cs, lambda m, n: b"")  # noqa: E731
            while todo and probe(batch + [todo[0]]) <= 1024:
                batch.append(todo.pop(0))
            m = Module(HOST)
            m.program("escrow_finish", list(pre) + batch, report_to_data(answer))
            escrows.append((m.build(), dict(more or {}), data, m.layout))

    # What the ledger and the server say.
    names = [b"SmartEscrow", b"fixCleanup3_4_0", b"NoSuchThing", b"AccountLeasing", b"", b"x" * 64, b"x" * 65, b"\xFF\xFE"]
    program([("ldgr_index", Out(4)), ("parent_ldgr_time", Out(4)), ("parent_ldgr_hash", Out(32)), ("base_fee", Out(4)), ("ldgr_index", Out(3)), ("base_fee", Out(9)),
             ("parent_ldgr_hash", Raw(-1, 32)), ("parent_ldgr_hash", Raw(262143, 32)), ("parent_ldgr_hash", Raw(0, -5))]
            + [("amendment_enabled", x) for x in names] + [("amendment_enabled", SHA(x)) for x in names[:4]] + [("amendment_enabled", SHA(names[0])[:31])]
            + [("sha512_half", x, Out(32)) for x in (b"", b"abc", b"y" * 1024, b"y" * 1025)] + [("trace", b"hello", 7, b"there"), ("trace", b"n", 9, b""), ("trace", b"x", 3, b"no")]
            + [("set_data", b"z" * 1024), ("set_data", b"z" * 1025), ("set_data", b"")])
    # Every field there is, of the transaction and of the escrow; then of each kind of entry.
    every = sorted({code(n) for n, f in fields.items() if f["isSerialized"] and code(n) < 2**31})
    odd = [0, -1, 1, 65535, 2**31 - 1, 5 << 16 | 257, 5 << 16 | 258, 16 << 16 | 255, 10001 << 16 | 257, 10002 << 16 | 257, 14 << 16 | 1, 15 << 16 | 1, -2, 6 << 16 | 258]
    tx_has = [code(n) for n in ("Account", "Fee", "Sequence", "Flags", "TransactionType", "SigningPubKey", "TxnSignature", "Owner", "OfferSequence", "Gas", "Memos", "NetworkID",
                                "LastLedgerSequence", "CredentialIDs", "SourceTag", "Condition", "Fulfillment", "TicketSequence")]
    le_has = [code(n) for n in ("Account", "Destination", "Amount", "CancelAfter", "FinishAfter", "Bytecode", "Data", "OwnerNode", "DestinationNode", "Sequence", "LedgerEntryType", "Flags",
                                "PreviousTxnID", "PreviousTxnLgrSeq", "Condition", "TransferRate", "SourceTag", "DestinationTag")]
    memos = {"Memos": [{"Memo": {"MemoType": "74", "MemoData": "AABBCC"}}, {"Memo": {"MemoData": "01"}}], "SourceTag": 5}
    program([("tx_field", c, Out(80)) for c in tx_has + odd] + [("tx_field", code("Account"), Out(19))], more=memos)
    program([("home_le_field", c, Out(40)) for c in le_has + odd], data="C0FFEE")
    program([("tx_arr_len", c) for c in tx_has + odd] + [("home_le_arr_len", c) for c in le_has + odd], more=memos)
    M_, D_, S_ = code("Memos"), code("MemoData"), code("Account")
    walks = [path(M_), path(M_, 0), path(M_, 0, D_), path(M_, 1, D_), path(M_, 1, code("MemoType")), path(M_, 2, D_), path(M_, -1), path(M_, 0, 7), path(M_, 0, D_, 1), path(S_),
             path(S_, 1), path(0), b"", b"\1\2\3", path(M_, 0, code("Memo")), path(D_), path(code("Amount")), path(code("Flags"))]
    program([("tx_inner", w, Out(40)) for w in walks] + [("tx_inner_arr_len", w) for w in walks] + [("home_le_inner", w, Out(40)) for w in walks]
            + [("home_le_inner_arr_len", w) for w in walks], more=memos)
    some = every if len(every) < 400 else random.sample(every, 400)
    for i, e in enumerate(entries):
        node = rpc("ledger_entry", index=e.hex().upper(), ledger_index="validated").get("node")
        if not node:
            print("no entry", i, e.hex())
            continue
        there = [code(n) for n in node if n in fields and fields[n]["isSerialized"]]
        program([("le_field", 1, c, Out(48)) for c in there + random.sample(some, 6)] + [("le_arr_len", 1, c) for c in there + random.sample(some, 3)], pre=[("cache_le", e, 1)])
        deep = []
        for n, v in node.items():
            if isinstance(v, list) and v and isinstance(v[0], dict):
                (wrap, inner), = v[0].items()
                deep += [path(code(n)), path(code(n), 0), path(code(n), len(v))] + [path(code(n), len(v) - 1, code(x)) for x in inner if x in fields]
                deep += [path(code(n), 0, code(x), 0, code(y)) for x in inner if isinstance(inner[x], list) and inner[x] and isinstance(inner[x][0], dict) for y in next(iter(inner[x][0].values()))]
            elif isinstance(v, list) and v:
                deep += [path(code(n)), path(code(n), 0), path(code(n), len(v)), path(code(n), 0, 5), path(code(n), -1)]
            elif isinstance(v, dict) and n in fields and fields[n]["type"] == "STObject":
                deep += [path(code(n))] + [path(code(n), code(x)) for x in v if x in fields]
        if deep:
            program([("le_inner", 1, w, Out(48)) for w in deep] + [("le_inner_arr_len", 1, w) for w in deep], pre=[("cache_le", e, 0)])
    program([("cache_le", entries[0], n) for n in (0, 0, 5, 0, 256, 257, -1)] + [("cache_le", SHA(b"nothing"), n) for n in (0, 9)] + [("cache_le", b"", 1)]
            + [("le_field", n, S_, Out(20)) for n in (0, 1, 2, 3, 4, 5, 256, 257, -1)] + [("le_field", 1, 0, Out(20)), ("le_arr_len", 3, code("Memos")), ("le_arr_len", 9, S_),
               ("le_inner", 9, path(S_), Out(20)), ("le_inner", 9, b"", Out(20)), ("le_inner_arr_len", 300, path(S_))])
    program([("cache_le", entries[0], 0)] * 250)
    program(key_calls(A, B, G, mpt, SHA(b"broker")))
    bad_id = bytearray(nft_id)
    bad_id[31] ^= 1
    ids = [nft_id, nft2_id, bytes(bad_id), b"\0" * 32, nft_id[:4] + b"\0" * 20 + nft_id[24:], nft_id[:31], b"\xFF" * 32]
    program([("nft_uri", o, i, Out(64)) for o in (B.id, A.id, b"\0" * 20, b"") for i in ids] + [(f, i, Out(20 if f == "nft_issuer" else 4)) for f in ("nft_issuer", "nft_taxon", "nft_serial") for i in ids]
            + [(f, i) for f in ("nft_flags", "nft_xfer_fee") for i in ids])
    # Signatures.
    msg = b"what is signed"
    sig = {}
    for x in (C, B):
        sig[x.address] = bytes.fromhex(rpc("channel_authorize", channel_id="AB" * 32, amount="5", seed=x.seed, key_type=x.kind)["signature"])
    claim = b"CLM\0" + bytes.fromhex("AB" * 32) + struct.pack(">Q", 5)
    checks = [("check_sig", m, s, k.key) for k in (C, B) for m, s in ((claim, sig[k.address]), (msg, sig[k.address]), (claim, sig[k.address][:-1]), (claim, b""), (claim, sig[k.address] + b"\0"))]
    checks += [("check_sig", claim, sig[C.address], k) for k in (b"", b"\xED" + b"\0" * 32, b"\x04" + b"\1" * 32, C.key[:32], b"\x02" + b"\xFF" * 32, b"\xF5" + b"\1" * 32, b"\xF7" + b"\1" * 48,
                                                                 b"\x09" + b"\1" * 896, b"\xF0" + b"\1" * 21, b"\xF1" + b"\1" * 32, b"\xF6" + b"\1" * 64, b"\xF1" + b"\1" * 20, b"\xF2" + b"\1" * 32, b"\1" * 1024)]
    program(checks)
    program(amounts(G, mpt))
    for _ in range(int(os.environ.get("FLOATS", "40"))):
        program(float_calls(60))

    # Endings: yes with data, yes without, a trap, no memory left, out of fuel, a number below zero.
    def ending(code_, calls=()):
        m = Module(HOST)
        m.program("escrow_finish", list(calls), lambda m, n: code_(m))
        escrows.append((m.build(), {"any": True}, "", m.layout))
    keep = lambda m: number(m.put(b"kept")) + number(4) + b"\x10" + bytes([m.imported("set_data")]) + b"\x1A"  # noqa: E731
    ending(lambda m: keep(m) + number(1))
    ending(lambda m: number(1))
    ending(lambda m: number(-7))
    ending(lambda m: keep(m) + number(-7))
    ending(lambda m: keep(m) + b"\x00" + number(1))                                    # unreachable
    ending(lambda m: keep(m) + b"\x03\x40\x0C\x00\x0B" + number(1))                    # for ever
    ending(lambda m: number(1) + number(0) + b"\x6D")                                  # by zero
    ending(lambda m: number(-4) + b"\x28\x02\x00")                                     # past the memory
    ending(lambda m: number(200) + b"\x40\x00" + b"\x1A" + number(1))                  # more memory than there may be
    ending(lambda m: number(3) + b"\x40\x00")                                          # a little more
    print(len(escrows), "escrows, code of", min(len(e[0]) for e in escrows), "to", max(len(e[0]) for e in escrows), "bytes")
    later = int(rpc("ledger", ledger_index="closed")["ledger"]["close_time"]) + 10_000_000
    waiting = []
    for n, (wasm, more, data, layout) in enumerate(escrows):
        f = {"Data": data} if data else {}
        t = send("EscrowCreate", A, Destination=B.address, Amount="1000000", CancelAfter=later, Bytecode=wasm.hex().upper(), Fee=5000 + 5 * len(wasm), **f)
        waiting.append((t["Sequence"], more, layout))
        if n % 10 == 9:
            close()
    close()
    gas = min(gas_limit, 1_000_000)
    for n, (seq, more, layout) in enumerate(waiting):
        g = 20_000 if more.pop("any", None) else gas
        t = send("EscrowFinish", C, None, Owner=A.address, OfferSequence=seq, Gas=g, Fee=5000 + (g * price + 999_999) // 1_000_000, **more)
        LAYOUT[t["hash"]] = layout
        if n % 5 == 4:
            close()
    close()
    contracts(A, B, C, G, mpt, nft_id, usd, code, types, gas, price)
    close()


def contracts(A, B, C, G, mpt, nft_id, usd, code, types, gas, price):
    """One contract: what it was made with and called with, what it keeps, and what it sends."""
    zero = lambda m, n: number(0)  # noqa: E731
    kept = lambda key, who: lambda m, n: (number(m.put(who)) + number(20) + number(m.put(key)) + number(len(key)) + number(m.put(PREFIX)) + number(0)  # noqa: E731,F841
                                          + b"\x1A" * 6 + number(0))

    def report(key, who):
        """The report, 32 bytes at a time, as fields of what the contract keeps for `who`: type VL, length, bytes."""
        def end(m, n):
            out = b""
            at = 60000
            for i in range(0, n, 128):
                size = min(128, n - i)
                name = key + bytes([97 + i // 128])
                # at: 07, the length, then the bytes one i64 at a time
                out += number(at) + number(7) + b"\x3A\0\0" + number(at + 1) + number(size) + b"\x3A\0\0"
                for w in range(0, size, 8):
                    out += number(at + 2 + w) + number(i + w) + b"\x29\0\0" + b"\x37\0\0"
                out += number(m.put(who)) + number(20) + number(m.put(name)) + number(len(name)) + number(at) + number(size + 2)
                out += b"\x10" + bytes([m.imported("set_data_object_field")]) + b"\x1A"
            return out + number(0)
        return end
    m = Module(HOST)
    kinds = [("UINT8", 7), ("UINT16", 700), ("UINT32", 70000), ("UINT64", "FEDCBA9876543210"), ("UINT128", "AB" * 16), ("UINT160", "AB" * 20), ("UINT192", mpt.hex().upper()), ("UINT256", "AB" * 32)]
    kinds2 = [("VL", "C0FFEE"), ("ACCOUNT", B.address), ("AMOUNT", "5"), ("AMOUNT", usd("1.5")), ("AMOUNT", {"mpt_issuance_id": mpt.hex().upper(), "value": "9"}), ("ISSUE", {"currency": "USD", "issuer": G.address}),
              ("CURRENCY", "USD"), ("NUMBER", "12345.678")]
    number_of = {"UINT8": 16, "UINT16": 1, "UINT32": 2, "UINT64": 3, "UINT128": 4, "UINT160": 17, "UINT192": 21, "UINT256": 5, "VL": 7, "ACCOUNT": 8, "AMOUNT": 6, "ISSUE": 24, "CURRENCY": 26, "NUMBER": 9}
    ask = lambda f, ks: [(f, i, number_of[k], Out(48)) for i, (k, _) in enumerate(ks)] + [(f, 0, 2, Out(4)), (f, 99, 2, Out(4)), (f, -1, 2, Out(4)), (f, 0, -1, Out(4)), (f, 1, 9999, Out(4))]  # noqa: E731
    m.program("made", ask("instance_param", kinds), report(b"m", A.id))
    m.program("called", ask("function_param", kinds2), report(b"f", A.id))
    leaf = lambda t, b: bytes([t]) + b  # noqa: E731
    obj = lambda *kv: b"".join([bytes([len(k)]) + k + bytes([len(v)]) + v for k, v in kv])  # noqa: E731
    js = lambda kind, body: bytes([29, len(body) + 1, kind]) + body  # noqa: E731
    who, other, nobody_ = A.id, B.id, b"\x77" * 20
    m.program("keeps", [
        ("get_data_object_field", other, b"x", Out(9)),
        ("set_data_object_field", other, b"count", leaf(2, b"\0\0\0\7")), ("get_data_object_field", other, b"count", Out(9)), ("get_data_object_field", other, b"none", Out(9)),
        ("set_data_object_field", other, b"big", leaf(3, b"\1" * 8)), ("set_data_object_field", other, b"text", leaf(7, b"\3abc")), ("get_data_object_field", other, b"text", Out(9)),
        ("set_data_object_field", other, b"acct", leaf(8, b"\x14" + who)), ("set_data_object_field", other, b"xrp", leaf(6, b"\x40" + b"\0" * 6 + b"\5")),
        ("set_data_object_field", other, b"usd", leaf(6, bytes.fromhex("D4838D7EA4C68000") + b"\0" * 12 + b"USD" + b"\0" * 5 + G.id)),
        ("set_data_object_field", other, b"bad", leaf(6, b"\x80" + b"\1" * 47)), ("set_data_object_field", other, b"bad", leaf(9, b"\0" * 12)), ("set_data_object_field", other, b"bad", b"\2\0\0"),
        ("set_data_object_field", other, b"bad", leaf(2, b"\0" * 5)), ("set_data_object_field", other, b"in", js(0, obj((b"a", leaf(16, b"\1")), (b"b", leaf(16, b"\2"))))),
        ("get_data_nested_object_field", other, b"in", b"b", Out(9)), ("set_data_nested_object_field", other, b"in", b"c", leaf(16, b"\3")),
        ("set_data_nested_object_field", other, b"new", b"c", leaf(1, b"\0\3")), ("set_data_nested_object_field", other, b"count", b"c", leaf(16, b"\3")),
        ("get_data_nested_object_field", other, b"count", b"c", Out(9)), ("get_data_object_field", other, b"in", Out(40)),
        ("set_data_nested_object_field", other, b"in", b"deep", js(0, obj((b"a", leaf(16, b"\1"))))),
        ("set_data_nested_array_element_field", other, b"list", 2, b"k", leaf(16, b"\4")), ("get_data_nested_array_element_field", other, b"list", 2, b"k", Out(9)),
        ("get_data_nested_array_element_field", other, b"list", 0, b"k", Out(9)), ("get_data_nested_array_element_field", other, b"list", -1, b"k", Out(9)),
        ("set_data_nested_array_element_field", other, b"list", 1024, b"k", leaf(16, b"\4")), ("set_data_nested_array_element_field", other, b"list", -1, b"k", leaf(16, b"\4")),
        ("set_data_object_field", other, b"text", b""), ("get_data_object_field", other, b"text", Out(9)), ("set_data_object_field", nobody_, b"x", leaf(16, b"\1")),
        ("set_data_object_field", b"\1", b"x", leaf(16, b"\1")), ("set_data_array_element_field", other, b"k", 0, leaf(16, b"\1")), ("get_data_array_element_field", other, b"k", 0, Out(9)),
        ("set_data_object_field", other, b"huge", leaf(7, b"\xC1\x30" + b"q" * 497)), ("set_data_object_field", other, b"huge2", leaf(7, b"\xC1\x30" + b"q" * 497)),
    ], report(b"k", A.id))
    m.program("lists", [
        ("set_data_array_element_field", C.id, b"k", 1, leaf(2, b"\0\0\0\1")), ("get_data_array_element_field", C.id, b"k", 1, Out(9)), ("get_data_array_element_field", C.id, b"k", 0, Out(9)),
        ("get_data_array_element_field", C.id, b"k", 7, Out(9)), ("set_data_array_element_field", C.id, b"j", 1, leaf(16, b"\1")), ("set_data_object_field", C.id, b"o", leaf(16, b"\1")),
        ("get_data_object_field", C.id, b"o", Out(9)), ("get_data_nested_array_element_field", C.id, b"o", 1, b"x", Out(9)), ("set_data_array_element_field", C.id, b"d", 0, js(0, b"")),
        ("set_data_array_element_field", C.id, b"d", 1500, leaf(16, b"\1"))], zero)
    m.program("less", [("set_data_object_field", other, x, b"") for x in (b"count", b"big", b"acct", b"xrp", b"usd", b"in", b"new", b"list", b"huge")], zero)
    m.program("no", [("set_data_object_field", other, b"never", leaf(16, b"\1"))], lambda m, n: number(-3))
    m.program("trap", [("set_data_object_field", other, b"never", leaf(16, b"\1"))], lambda m, n: b"\x00" + number(0))
    pay = 0
    dest, amt, sig = code("Destination"), code("Amount"), code("SigningPubKey")
    build = [("build_txn", pay), ("add_txn_field", 0, dest, b"\x14" + C.id), ("add_txn_field", 0, amt, b"\x40" + b"\0" * 5 + b"\1\2")]
    odd = [("build_txn", 5), ("build_txn", 3), ("build_txn", 71), ("build_txn", 30000), ("build_txn", -1), ("build_txn", 65536), ("add_txn_field", 5, dest, b"\x14" + C.id),
           ("add_txn_field", -1, dest, b""), ("add_txn_field", 0, code("TakerPays"), b"\x40" + b"\0" * 7), ("add_txn_field", 0, dest, b"\x13" + C.id), ("add_txn_field", 0, 12345, b""),
           ("add_txn_field", 0, dest, b"\x14" + C.id + b"\0"), ("emit_built_txn", 9, Out(4)), ("emit_built_txn", -1, Out(4))]
    m.program("sends", build + odd + [("emit_built_txn", 0, Out(4)), ("build_txn", pay), ("add_txn_field", 1, dest, b"\x14" + B.id), ("add_txn_field", 1, amt, b"\x40" + b"\0" * 6 + b"\3"),
                                      ("emit_built_txn", 1, Out(4)), ("emit_event", b"paid", b"\7\0" + obj((b"a", leaf(16, b"\1")))), ("emit_event", b"bad", b"\1"), ("emit_event", b"empty", b"\1\0")], report(b"s", A.id))
    m.program("fails", build + [("emit_built_txn", 0, Out(4)), ("build_txn", pay), ("add_txn_field", 1, dest, b"\x14" + b"\x55" * 20), ("add_txn_field", 1, amt, b"\x40" + b"\0" * 6 + b"\3"),
                                ("emit_built_txn", 1, Out(4))], report(b"q", A.id))
    m.program("half", [("build_txn", pay), ("add_txn_field", 0, dest, b"\x14" + C.id), ("emit_built_txn", 0, Out(4))], report(b"h", A.id))
    m.program("lines", [("build_txn", 20), ("add_txn_field", 0, code("LimitAmount"), bytes.fromhex("D6838D7EA4C68000") + b"\0" * 12 + b"USD" + b"\0" * 5 + G.id), ("emit_built_txn", 0, Out(4)),
                        ("build_txn", 7), ("add_txn_field", 1, code("TakerPays"), bytes.fromhex("D4838D7EA4C68000") + b"\0" * 12 + b"USD" + b"\0" * 5 + G.id),
                        ("add_txn_field", 1, code("TakerGets"), b"\x40" + b"\0" * 5 + b"\1\0"), ("emit_built_txn", 1, Out(4))], report(b"l", A.id))
    m.program("raw", [("function_param", 0, 7, Out(100)), ("function_param", 1, 2, Out(4)), ("emit_txn", Raw(4, 82), Out(4)), ("emit_txn", Raw(4, 81), Out(4)), ("emit_txn", Raw(4, 0), Out(4)),
                      ("emit_txn", Raw(4, 82), Out(2))], report(b"r", A.id))
    m.program("paid", [], zero)
    wasm = m.build()
    flag = lambda t: 0x10000 if t == "PAY" else 0x20000 if t == "NFT" else 0  # noqa: E731
    asks = lambda ks, fl=0: [{"Parameter": {"ParameterFlag": fl, "ParameterType": {"type": k}}} for k, _ in ks]  # noqa: E731
    gives = lambda ks, fl=0: [{"Parameter": {"ParameterFlag": fl, "ParameterValue": {"type": k, "value": v}}} for k, v in ks]  # noqa: E731
    fn = lambda name, ps=(): {"Function": dict({"FunctionName": name.encode().hex().upper()}, **({"Parameters": list(ps)} if ps else {}))}  # noqa: E731
    pays = asks([("AMOUNT", 0)], 0x10000) + asks([("AMOUNT", 0)], 0x10000) + asks([("UINT256", 0)], 0x20000)
    names = ["made", "keeps", "lists", "less", "no", "trap", "sends", "fails", "half", "lines"]
    price_of = 2_000_000 + len(wasm) * 500 + 5000
    c = send("ContractCreate", A, ContractCode=wasm.hex().upper(), Functions=[fn(x) for x in names] + [fn("called", asks(kinds2)), fn("paid", pays), fn("raw", asks([("VL", 0), ("UINT32", 0)]))],
             InstanceParameters=asks(kinds), InstanceParameterValues=gives(kinds), Fee=price_of, URI="7A7A")
    close()
    made_ = made(c["hash"], "Contract")["NewFields"]
    it = made_["ContractAccount"]
    print("a contract of", len(wasm), "bytes at", it)
    second = send("ContractCreate", C, ContractHash=made_["ContractHash"], InstanceParameterValues=gives([("AMOUNT", "2000000")], 0x10000) + gives(kinds[1:]), Fee=2_005_000)
    close()
    at2 = made(second["hash"], "Contract")["NewFields"]["ContractAccount"]

    def call(who_, name, want=None, to=it, **f):
        t = send("ContractCall", who_, want, ContractAccount=to, FunctionName=name.encode().hex().upper(), Gas=f.pop("Gas", gas), Fee=5000 + (gas * price + 999_999) // 1_000_000, **f)
        return t
    call(C, "made")
    call(C, "called", Parameters=gives(kinds2))
    call(C, "called", Parameters=gives(kinds2[:3]))
    call(C, "called", Parameters=gives(list(reversed(kinds2))))
    close()
    for name in ("keeps", "lists", "less", "no", "trap", "keeps", "less", "nothing"):
        call(C, name)
        close()
    call(C, "sends")                                                                    # it has nothing yet
    close()
    call(B, "paid", Parameters=gives([("AMOUNT", "30000000"), ("AMOUNT", {"mpt_issuance_id": mpt.hex().upper(), "value": "5"})], 0x10000) + gives([("UINT256", nft_id.hex().upper())], 0x20000))
    call(B, "paid", Parameters=gives([("AMOUNT", "30000000"), ("AMOUNT", "1000000")], 0x10000) + gives([("UINT256", nft_id.hex().upper())], 0x20000))
    call(B, "paid", Parameters=gives([("AMOUNT", "9" * 14), ("AMOUNT", "9" * 14)], 0x10000) + gives([("UINT256", nft_id.hex().upper())], 0x20000))
    close()
    for name in ("sends", "fails", "half", "lines", "sends"):
        call(C, name)
        close()
    call(B, "paid", Parameters=gives([("AMOUNT", usd("7.5")), ("AMOUNT", usd("0.25"))], 0x10000) + gives([("UINT256", nft_id.hex().upper())], 0x20000))
    seq = lambda: rpc("account_info", account=it, ledger_index="current")["account_data"]["Sequence"]  # noqa: E731
    tx = lambda n, kind=0, flags=0x40000000, who_=None: (b"\x12" + struct.pack(">H", kind) + b"\x21" + struct.pack(">I", 24199) + b"\x22" + struct.pack(">I", flags) + b"\x24"  # noqa: E731
                                                         + struct.pack(">I", n) + b"\x61\x40" + b"\0" * 5 + b"\0\x09\x68\x40" + b"\0" * 7 + b"\x73\0\x81\x14" + (who_ or account_id(it)) + b"\x83\x14" + C.id)
    for blob in (tx(seq()), tx(seq() + 1, flags=0), tx(seq() + 7), tx(seq(), kind=21), tx(seq(), who_=B.id), tx(seq(), kind=3)):
        call(C, "raw", Parameters=gives([("VL", blob.hex().upper()), ("UINT32", 7)]))
        close()
    call(C, "sends", Gas=3000)
    call(C, "made", to=at2)
    close()
    send("ContractModify", C, None, ContractAccount=at2, InstanceParameterValues=gives(kinds))
    send("ContractModify", C, None, ContractAccount=at2, Owner=B.address)
    close()
    call(C, "made", to=at2)
    send("ContractDelete", C, None, ContractAccount=at2)
    send("ContractDelete", B, None, ContractAccount=at2)
    send("ContractDelete", A, None, ContractAccount=it)
    close()


PREFIX = b"\7"


if __name__ == "__main__":
    drill(XRPLD, HERE, OUT, PORT, run)
