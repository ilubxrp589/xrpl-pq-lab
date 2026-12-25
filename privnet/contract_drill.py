#!/usr/bin/env python3
"""contract_drill.py: contracts and escrows whose code is made up at random, thousands of steps, for an engine to apply again.

    contract_drill.py <xrpld> <folder with keymoves-am.txt and lib.rs> <out.json.gz> [port] [seed] [steps] [forms|raw]

One server alone (`lone.py`). `code_drill.py` asks every function code may call, in the order of a script. Here the programs are random: each
function of a contract makes a few calls that keep something for somebody, read it, change it or take it away, look at what the contract was
made with and called with, and build transactions that the contract then sends: payments of XRP, dollars and a token, trust lines, offers,
checks, escrows, tickets, settings. People pay the contracts, call them with the right and the wrong parameters, with enough fuel and too
little, give them away, give them other code, and delete them. `lib.rs` is that of XRPLF's crate `xrpl-host-functions`. The accounts are
throwaway ones of this run. With `forms` the contracts send transactions of every type there is, well formed or not (`forms.py`), and keep the code
each is answered with. With `raw` they are handed whole transactions in bytes and pass them on (`emit_txn`).
"""
import os
import random
import struct
import sys

from forms import Forms
from lone import LAYOUT, Account, account_id, clock, close, drill, rpc, send, wait_until
from wasm_asm import Module, Out, Raw, declarations, number, report_to_data

XRPLD, HERE, OUT = sys.argv[1:4]
PORT = int(sys.argv[4]) if len(sys.argv) > 4 else 29910
SEED = int(sys.argv[5]) if len(sys.argv) > 5 else 1
STEPS = int(sys.argv[6]) if len(sys.argv) > 6 else 80
R = random.Random(SEED)
HOST = declarations(os.path.join(HERE, "lib.rs"))
DEAR = 5_000_000
maybe = lambda p: R.random() < p  # noqa: E731
leaf = lambda t, b: bytes([t]) + b  # noqa: E731
obj = lambda *kv: b"".join([bytes([len(k)]) + k + bytes([len(v)]) + v for k, v in kv])  # noqa: E731
js = lambda kind, body: bytes([29, len(body) + 1, kind]) + body if len(body) < 190 else leaf(16, b"\1")  # noqa: E731
NUMBER_OF = {"UINT8": 16, "UINT16": 1, "UINT32": 2, "UINT64": 3, "UINT128": 4, "UINT160": 17, "UINT192": 21, "UINT256": 5, "VL": 7, "ACCOUNT": 8, "AMOUNT": 6, "ISSUE": 24, "CURRENCY": 26, "NUMBER": 9}


def much(top):
    return R.choice((R.randrange(1, max(2, int(top))), R.random() * top, top, R.choice((0, top * 50, 1e-6))))


class World:
    KEYS = (b"a", b"b", b"count", b"list", b"in", b"a key of twenty four bytes")

    def __init__(self):
        close()
        M = Account("genesis")
        self.G, *self.people = (Account(f"ct{n}{SEED}") for n in "gabcde")
        for x in (self.G, *self.people):
            send("Payment", M, Destination=x.address, Amount="90000000000")
        close()
        send("AccountSet", self.G, SetFlag=8)
        t = send("MPTokenIssuanceCreate", self.G, Flags=0x7A, MaximumAmount="900000000000")
        close()
        self.token = rpc("tx", transaction=t["hash"])["meta"]["mpt_issuance_id"]
        for x in self.people:
            send("TrustSet", x, LimitAmount=self.usd(10**9))
            send("MPTokenAuthorize", x, MPTokenIssuanceID=self.token)
        close()
        for x in self.people:
            send("Payment", self.G, Destination=x.address, Amount=self.usd(100_000))
            send("Payment", self.G, Destination=x.address, Amount=self.tokens(1_000_000))
        close()
        d = rpc("server_definitions")
        self.types, fields = d["TRANSACTION_TYPES"], dict(d["FIELDS"])
        self.code = lambda n: d["TYPES"][fields[n]["type"]] << 16 | fields[n]["nth"]
        fee = next(e for e in rpc("ledger_data", ledger_index="closed", limit=2048)["state"] if e["LedgerEntryType"] == "FeeSettings")
        self.price, self.most = int(fee.get("GasPrice", 1_000_000)), min(int(fee.get("GasLimit", 1_000_000)), 1_000_000)
        self.contracts, self.escrows, self.sources = [], [], []

    usd = lambda self, v: {"currency": "USD", "issuer": self.G.address, "value": f"{v:.15g}"}  # noqa: E731
    tokens = lambda self, v: {"mpt_issuance_id": self.token, "value": str(int(v))}  # noqa: E731

    # ---- what code may do -----------------------------------------------------------------------------------------------------------

    def value(self, deep=True):
        """Something to keep, in its bytes: a type and a value; now and then one that is not right."""
        k = R.randrange(13 if deep else 9)
        if k < 4:
            t, n = R.choice(((16, 1), (1, 2), (2, 4), (3, 8), (4, 16), (17, 20), (21, 24), (5, 32)))
            return leaf(t, R.randbytes(n) if maybe(0.97) else R.randbytes(n + 1))
        if k == 4:
            n = R.choice((0, 1, 5, 40, 192))
            return leaf(7, bytes([n]) + R.randbytes(n))
        if k == 5:
            return leaf(8, b"\x14" + self.somebody())
        if k in (6, 7):
            return leaf(6, self.amount())
        if k == 8:
            return leaf(9, R.choice((struct.pack(">qi", R.randrange(10**18, 9 * 10**18), R.randrange(-30, 5)), b"\0" * 8 + struct.pack(">i", -2**31), R.randbytes(12))))
        return js(R.choice((0, 0, 1)), obj(*[(R.choice(self.KEYS)[:9], self.value(False)) for _ in range(R.randrange(0, 3))]))

    def somebody(self):
        return R.choice([x.id for x in self.people] + [self.G.id] + [account_id(c["ContractAccount"]) for c in self.contracts[-3:]] + [b"\x77" * 20, R.randbytes(20)])

    def amount(self):
        k = R.randrange(10)
        if k < 5:
            return struct.pack(">Q", 0x4000000000000000 | R.choice((1, 50, 1_000_000, 5_000_000, R.randrange(10**8))))
        if k < 8:
            m, e = R.randrange(10**15, 10**16), R.choice((-15, -15, -14, -13, -20))
            return struct.pack(">Q", 0xC000000000000000 | (e + 97) << 54 | m) + b"\0" * 12 + b"USD" + b"\0" * 5 + self.G.id
        return b"\x60" + struct.pack(">Q", R.choice((1, 7, 500, R.randrange(10**5)))) + bytes.fromhex(self.token)

    def keeping(self):
        who, key, sub, n = self.somebody() if maybe(0.4) else self.people[0].id, R.choice(self.KEYS), R.choice(self.KEYS), R.choice((0, 0, 1, 2, 5, 40, 1023, 1024, -1))
        what = b"" if maybe(0.12) else self.value()
        return R.choice((("set_data_object_field", who, key, what), ("set_data_object_field", who, key, what), ("get_data_object_field", who, key, Out(R.choice((9, 48)))), ("set_data_nested_object_field", who, key, sub, what),
                         ("get_data_nested_object_field", who, key, sub, Out(9)), ("set_data_array_element_field", who, key, n, what), ("get_data_array_element_field", who, key, n, Out(9)),
                         ("set_data_nested_array_element_field", who, key, n, sub, what), ("get_data_nested_array_element_field", who, key, n, sub, Out(9))))

    def sending(self, slot):
        """The calls that build one transaction and send it."""
        c, d, a = self.code, b"\x14" + self.somebody(), self.amount
        soon = lambda: struct.pack(">I", clock() + R.choice((-10, 50, 5000, 90_000)))  # noqa: E731
        kind, fields = R.choice((
            ("Payment", [("Destination", d), ("Amount", a())]), ("Payment", [("Destination", d), ("Amount", a())]), ("Payment", [("Destination", d), ("Amount", a()), ("SendMax", a())]),
            ("TrustSet", [("LimitAmount", struct.pack(">Q", 0xC000000000000000 | (-9 + 97) << 54 | 10**15) + b"\0" * 12 + b"USD" + b"\0" * 5 + self.G.id)]), ("MPTokenAuthorize", [("MPTokenIssuanceID", bytes.fromhex(self.token))]),
            ("OfferCreate", [("TakerPays", a()), ("TakerGets", a())]), ("OfferCancel", [("OfferSequence", struct.pack(">I", R.randrange(1, 40)))]), ("CheckCreate", [("Destination", d), ("SendMax", a())]),
            ("EscrowCreate", [("Destination", d), ("Amount", a()), ("FinishAfter", soon()), ("CancelAfter", soon())]), ("TicketCreate", [("TicketCount", struct.pack(">I", R.choice((1, 3, 0, 251))))]),
            ("AccountSet", [("SetFlag", struct.pack(">I", R.choice((1, 3, 8, 9, 4, 99))))]), ("AccountSet", [("Domain", b"\x03abc")]), ("DepositPreauth", [("Authorize", d)]), ("NFTokenMint", [("NFTokenTaxon", b"\0\0\0\7")]),
            ("SetRegularKey", [("RegularKey", d)]), ("AccountDelete", [("Destination", d)]), ("Batch", []), ("ContractCall", [("ContractAccount", d)])))
        if maybe(0.08) and fields:
            fields = fields[:-1]
        return [("build_txn", self.types[kind])] + [("add_txn_field", slot, c(n), v) for n, v in fields] + ([("emit_built_txn", slot, Out(4))] if maybe(0.93) else [])

    def fair(self, slot):
        """One transaction that a contract with some XRP, dollars and tokens can send."""
        c, d = self.code, b"\x14" + R.choice(self.people).id
        xrp = lambda: struct.pack(">Q", 0x4000000000000000 | R.randrange(1, 4_000_000))  # noqa: E731
        some = lambda: next(a for a in iter(self.amount, None) if any(a[1:9]))  # noqa: E731
        now = clock()
        kind, fields = R.choice((
            ("Payment", [("Destination", d), ("Amount", xrp())]), ("Payment", [("Destination", d), ("Amount", some())]), ("Payment", [("Destination", d), ("Amount", some())]),
            ("OfferCreate", [("TakerPays", some()), ("TakerGets", some())]), ("OfferCreate", [("TakerPays", xrp()), ("TakerGets", self.amount())]), ("CheckCreate", [("Destination", d), ("SendMax", some())]),
            ("EscrowCreate", [("Destination", d), ("Amount", xrp()), ("FinishAfter", struct.pack(">I", now + 90_000)), ("CancelAfter", struct.pack(">I", now + 990_000))]),
            ("TicketCreate", [("TicketCount", struct.pack(">I", R.choice((1, 2))))]), ("AccountSet", [("Domain", b"\x03abc")]), ("DepositPreauth", [("Authorize", d)]), ("NFTokenMint", [("NFTokenTaxon", b"\0\0\0\7")]),
            *self.ventures(d, now)))
        return [("build_txn", self.types[kind])] + [("add_txn_field", slot, c(n), v) for n, v in fields] + [("emit_built_txn", slot, Out(4))]

    def ventures(self, d, now):
        """What an account of any kind can set up, a contract's too."""
        time, n32 = (lambda t: struct.pack(">I", t)), (lambda n: struct.pack(">I", n))  # noqa: E731
        usd, token = b"\0" * 12 + b"USD" + b"\0" * 5 + self.G.id, bytes.fromhex(self.token)
        dollars = lambda n: struct.pack(">Q", 0xC000000000000000 | (-15 + 97) << 54 | n * 10**15) + usd  # noqa: E731
        some_xrp, some_tokens = struct.pack(">Q", 0x4000000000000000 | R.randrange(10**6, 10**7)), b"\x60" + struct.pack(">Q", R.randrange(1, 5000)) + token
        mpt_asset = token[4:] + b"\0" * 19 + b"\1" + token[3::-1]
        key = b"\x21\xED" + R.choice(self.people).key[-32:]
        credential = b"\xE0\x21\x70\x1F\x02ab\x84\x14" + self.people[0].id + b"\xE1\xF1"
        price = b"\xE0\x20\x30\x17" + struct.pack(">Q", R.randrange(1, 10**6)) + b"\x01\x1A" + b"\0" * 20 + b"\x02\x1A" + usd[:20] + b"\x04\x10\x02\xE1\xF1"
        return (
            ("DIDSet", [("URI", b"\x02ab")]), ("CredentialCreate", [("Subject", d), ("CredentialType", b"\x02ab")]), ("PermissionedDomainSet", [("AcceptedCredentials", credential)]),
            ("OracleSet", [("OracleDocumentID", n32(R.randrange(3))), ("LastUpdateTime", time(now + 946684800)), ("Provider", b"\x02ab"), ("AssetClass", b"\x02ab"), ("PriceDataSeries", price)]),
            ("MPTokenIssuanceCreate", [("MaximumAmount", struct.pack(">Q", 10**6)), ("Flags", n32(0x7A))]), ("PaymentChannelCreate", [("Destination", d), ("Amount", some_xrp), ("SettleDelay", n32(60)), ("PublicKey", key)]),
            ("AMMCreate", [("Amount", some_xrp), ("Amount2", dollars(R.randrange(1, 9))), ("TradingFee", b"\0\x64")]), ("AMMCreate", [("Amount", some_tokens), ("Amount2", dollars(R.randrange(1, 9))), ("TradingFee", b"\0\x64")]),
            ("AMMDeposit", [("Asset", b"\0" * 20), ("Asset2", usd), ("Amount", some_xrp), ("Flags", n32(0x80000))]), ("AMMWithdraw", [("Asset", b"\0" * 20), ("Asset2", usd), ("Flags", n32(0x20000))]),
            ("AMMVote", [("Asset", b"\0" * 20), ("Asset2", usd), ("TradingFee", b"\0\x32")]), ("AMMBid", [("Asset", b"\0" * 20), ("Asset2", usd)]),
            ("VaultCreate", [("Asset", R.choice((b"\0" * 20, usd, mpt_asset)))]), ("NFTokenMint", [("NFTokenTaxon", n32(3)), ("Flags", n32(8)), ("Amount", some_xrp)]), ("TicketCreate", [("TicketCount", n32(3))]),
            ("SubscriptionSet", [("Destination", d), ("Amount", some_xrp), ("Frequency", n32(3600))]),
            ("OptionPairCreate", [("Asset", usd), ("Asset2", b"\0" * 20)]), ("RepoCreate", [("Counterparty", d), ("CollateralAmount", some_xrp), ("PurchasePrice", dollars(2)), ("InterestRate", n32(500)), ("MaturityDate", time(now + 90_000)),
                                                                                       ("Expiration", time(now + 9_000)), ("GracePeriod", n32(600))]))

    def asking(self):
        """What makes a contract able to hold dollars and tokens."""
        line = struct.pack(">Q", 0xC000000000000000 | (-9 + 97) << 54 | 10**15) + b"\0" * 12 + b"USD" + b"\0" * 5 + self.G.id
        return [("build_txn", self.types["TrustSet"]), ("add_txn_field", 0, self.code("LimitAmount"), line), ("emit_built_txn", 0, Out(4)),
                ("build_txn", self.types["MPTokenAuthorize"]), ("add_txn_field", 1, self.code("MPTokenIssuanceID"), bytes.fromhex(self.token)), ("emit_built_txn", 1, Out(4))]

    def reading(self):
        c = self.code
        return R.choice((("function_param", R.randrange(-1, 4), R.choice(list(NUMBER_OF.values())), Out(48)), ("instance_param", R.randrange(-1, 4), R.choice(list(NUMBER_OF.values())), Out(48)), ("ldgr_index", Out(4)),
                         ("tx_field", c(R.choice(("Account", "Fee", "Sequence", "Gas", "FunctionName", "ContractAccount", "Flags"))), Out(48)), ("sha512_half", R.randbytes(R.randrange(40)), Out(32)),
                         ("emit_event", R.choice((b"paid", b"", b"x" * 65)), b"\7\0" + obj((b"a", leaf(16, b"\1")))), ("parent_ldgr_time", Out(4)), ("base_fee", Out(4)), ("get_data_object_field", Raw(-1, 20), b"a", Out(9))))

    def calls(self):
        out, slot, fair = [], 0, maybe(0.7)
        if maybe(0.35):
            # One thing done, so that nothing else spoils it.
            return ([self.keeping()] if maybe(0.3) else []) + self.fair(0) + ([self.reading()] if maybe(0.3) else [])
        for _ in range(R.choice((1, 2, 3, 4, 6, 9))):
            k = R.random()
            if k < 0.5:
                out.append(self.keeping())
            elif k < 0.8:
                out += self.fair(slot) if fair else self.sending(slot)
                slot += 1
            else:
                out.append(self.reading())
        return out

    def end(self, key, who):
        """How a function ends: well, with its report kept for `who` or not; with a number below zero; in a trap; never."""
        k = R.random()

        def kept(m, n):
            out, at = b"", 60000
            for i in range(0, n, 128):
                size, name = min(128, n - i), key + bytes([97 + i // 128])
                out += number(at) + number(7) + b"\x3A\0\0" + number(at + 1) + number(size) + b"\x3A\0\0"
                for w in range(0, size, 8):
                    out += number(at + 2 + w) + number(i + w) + b"\x29\0\0" + b"\x37\0\0"
                out += number(m.put(who)) + number(20) + number(m.put(name)) + number(len(name)) + number(at) + number(size + 2)
                out += b"\x10" + bytes([m.imported("set_data_object_field")]) + b"\x1A"
            return out + number(0)
        if k < 0.7:
            return kept
        if k < 0.85:
            return lambda m, n: number(0)
        return R.choice((lambda m, n: number(-3), lambda m, n: number(5), lambda m, n: b"\x00" + number(0), lambda m, n: b"\x03\x40\x0C\x00\x0B" + number(0)))

    # ---- transactions of every type, well formed or not -------------------------------------------------------------------------------

    def itself(self):
        return account_id(self.contracts[-1]["ContractAccount"]) if self.contracts else b"\1" * 20

    def forms(self, forms):
        """A contract whose every function sends a few of them; each function is called once."""
        m, names = Module(HOST), ["ask"] + [f"f{i}" for i in range(31)]
        m.program("ask", self.asking(), lambda m, n: number(0))
        who = self.people[0].id

        def kept(m, n):
            out, at = b"", 60000
            for i in range(0, n, 128):
                size, name = min(128, n - i), b"r" + bytes([97 + i // 128])
                out += number(at) + number(7) + b"\x3A\0\0" + number(at + 1) + number(size) + b"\x3A\0\0"
                for w in range(0, size, 8):
                    out += number(at + 2 + w) + number(i + w) + b"\x29\0\0" + b"\x37\0\0"
                out += number(m.put(who)) + number(20) + number(m.put(name)) + number(len(name)) + number(at) + number(size + 2)
                out += b"\x10" + bytes([m.imported("set_data_object_field")]) + b"\x1A"
            return out + number(0)
        for name in names[1:]:
            forms.program(m, name, [forms.one() for _ in range(R.choice((1, 2, 3, 4)))], kept)
        wasm, who = m.build(), R.choice(self.people)
        t = send("ContractCreate", who, None, Fee=2_005_000 + len(wasm) * 500, ContractCode=wasm.hex().upper(), Functions=[{"Function": {"FunctionName": n.encode().hex().upper()}} for n in names])
        close()
        made = [n["CreatedNode"]["NewFields"] for n in (rpc("tx", transaction=t["hash"]).get("meta") or {}).get("AffectedNodes", []) if n.get("CreatedNode", {}).get("LedgerEntryType") == "Contract"]
        if not made:
            print("no contract of", len(wasm), "bytes")
            return
        to = made[0]["ContractAccount"]
        self.contracts.append(dict(made[0], functions={}, made_with=[], funds=[]))
        for a in (str(R.choice((3, 900)) * 1_000_000), self.usd(500), self.tokens(100_000)):
            send("Payment", self.people[1], None, Destination=to, Amount=a)
            if a.__class__ is str:
                self.run_one(to, "ask")
        close()
        for i, name in enumerate(names[1:]):
            self.run_one(to, name)
            if i % 4 == 3:
                close()
        close()

    def raws(self, forms, count):
        """A contract that sends what its caller hands it, and keeps what it is told: twice in a row in every third call."""
        m, who = Module(HOST), self.people[0].id
        load = lambda at: number(at) + b"\x28\x02\x00"  # noqa: E731
        fn = lambda n: b"\x10" + bytes([m.imported(n)])  # noqa: E731

        def passes(times):
            code = b""
            for i in range(times):
                at, buf = 12 * i, 20000 + 4000 * i
                code += number(at) + number(i) + number(7) + number(buf) + number(4000) + fn("function_param") + b"\x36\x02\x00"
                code += number(at + 4) + number(buf) + load(at) + number(at + 8) + number(4) + fn("emit_txn") + b"\x36\x02\x00"
            n = 12 * times
            code += number(60000) + number(7) + b"\x3A\0\0" + number(60001) + number(n) + b"\x3A\0\0"
            for w in range(0, n, 4):
                code += number(60002 + w) + load(w) + b"\x36\0\0"
            return code + number(m.put(who)) + number(20) + number(m.put(b"ra")) + number(2) + number(60000) + number(n + 2) + fn("set_data_object_field") + b"\x1A" + number(0)
        m.program("ask", self.asking(), lambda m, n: number(0))
        m.funcs += [("one", passes(1)), ("two", passes(2))]
        wasm, vl = m.build(), {"Parameter": {"ParameterFlag": 0, "ParameterType": {"type": "VL"}}}
        t = send("ContractCreate", R.choice(self.people), None, Fee=2_005_000 + len(wasm) * 500, ContractCode=wasm.hex().upper(),
                 Functions=[{"Function": dict({"FunctionName": n.encode().hex().upper()}, **({"Parameters": [vl] * k} if k else {}))} for n, k in (("ask", 0), ("one", 1), ("two", 2))])
        close()
        made = next(n["CreatedNode"]["NewFields"] for n in rpc("tx", transaction=t["hash"])["meta"]["AffectedNodes"] if n.get("CreatedNode", {}).get("LedgerEntryType") == "Contract")
        to = made["ContractAccount"]
        self.contracts.append(dict(made, functions={}, made_with=[], funds=[]))
        for a in ("5000000", "9000000", self.usd(500), self.tokens(100_000)):
            send("Payment", self.people[1], None, Destination=to, Amount=a)
            if a == "9000000":
                self.run_one(to, "ask")
        close()
        for i in range(count):
            n = rpc("account_info", account=to, ledger_index="current")["account_data"]["Sequence"]
            blobs = [forms.whole(account_id(to), n + k, 24199)[1] for k in range(2 if i % 3 == 2 else 1)]
            ps = self.gives([("VL", b.hex().upper()) for b in blobs])
            send("ContractCall", R.choice(self.people), None, ContractAccount=to, FunctionName=(b"two" if len(blobs) == 2 else b"one").hex().upper(), Gas=self.most, Fee=5000 + (self.most * self.price + 999_999) // 1_000_000, Parameters=ps)
            close()

    def run_one(self, to, name):
        send("ContractCall", R.choice(self.people), None, ContractAccount=to, FunctionName=name.encode().hex().upper(), Gas=self.most, Fee=5000 + (self.most * self.price + 999_999) // 1_000_000)
        close()

    # ---- contracts ------------------------------------------------------------------------------------------------------------------

    def kinds(self):
        """Parameters: their kinds with a value each."""
        many = [("UINT8", R.randrange(256)), ("UINT16", R.randrange(65536)), ("UINT32", R.randrange(2**32)), ("UINT64", f"{R.randrange(2**64):X}"), ("UINT128", R.randbytes(16).hex().upper()), ("UINT160", R.randbytes(20).hex().upper()),
                ("UINT192", self.token), ("UINT256", R.randbytes(32).hex().upper()), ("VL", R.randbytes(R.choice((1, 9, 40))).hex().upper()), ("ACCOUNT", R.choice(self.people).address), ("AMOUNT", str(R.randrange(10**7))),
                ("AMOUNT", self.usd(1.5)), ("AMOUNT", self.tokens(9)), ("ISSUE", {"currency": "USD", "issuer": self.G.address}), ("CURRENCY", "USD"), ("NUMBER", "12345.678")]
        return R.sample(many, R.randrange(0, 4))

    asks = staticmethod(lambda ks, fl=0: [{"Parameter": {"ParameterFlag": fl, "ParameterType": {"type": k}}} for k, _ in ks])
    gives = staticmethod(lambda ks, fl=0: [{"Parameter": {"ParameterFlag": fl, "ParameterValue": {"type": k, "value": v}}} for k, v in ks])

    def program(self):
        """A contract's code, its functions with what they ask for, and what an instance is made with."""
        m, functions = Module(HOST), {"ask": ([], [])}
        m.program("ask", self.asking(), lambda m, n: number(0))
        for i in range(R.randrange(2, 6)):
            name, paid = f"f{i}", maybe(0.35)
            m.program(name, self.calls(), self.end(b"r%d" % i, self.people[0].id))
            functions[name] = (self.kinds(), [("AMOUNT", None)] * R.choice((1, 1, 2)) if paid else [])
        made_with, funds = self.kinds(), [("AMOUNT", None)] if maybe(0.4) else []
        listed = [{"Function": dict({"FunctionName": n.encode().hex().upper()}, **({"Parameters": self.asks(p, 0x10000) + self.asks(k)} if p or k else {}))} for n, (k, p) in functions.items()]
        return m.build(), listed, functions, made_with, funds

    def sum(self):
        return R.choice((str(int(much(20) * 1_000_000)), str(int(much(20) * 1_000_000)), self.usd(much(50)), self.tokens(much(500))))

    def paid(self, ps):
        return [("AMOUNT", self.sum()) for _ in ps]

    def make(self):
        who = R.choice(self.people)
        if self.sources and maybe(0.35):
            s = R.choice(self.sources)
            f, fee = {"ContractHash": s["hash"]}, 2_005_000
            functions, made_with, funds = s["functions"], s["made_with"], s["funds"]
        else:
            wasm, listed, functions, made_with, funds = self.program()
            f, fee = {"ContractCode": wasm.hex().upper(), "Functions": listed}, 2_005_000 + len(wasm) * 500
            if made_with or funds:
                f["InstanceParameters"] = self.asks(funds, 0x10000) + self.asks(made_with)
        values = self.gives(self.paid(funds), 0x10000) + self.gives(made_with)
        t = send("ContractCreate", who, None, Fee=fee, **f, **({"InstanceParameterValues": values} if values else {}))
        close()
        meta = (rpc("tx", transaction=t["hash"]).get("meta") or {}) if t.get("hash") else {}
        for n in meta.get("AffectedNodes", []):
            e = n.get("CreatedNode", {})
            if e.get("LedgerEntryType") == "Contract":
                e = e["NewFields"]
                self.contracts.append(dict(e, functions=functions, made_with=made_with, funds=funds))
                if "ContractCode" in f:
                    self.sources.append({"hash": e["ContractHash"], "functions": functions, "made_with": made_with, "funds": funds})
                # Its account may hold dollars and tokens only once it has asked for them; some XRP it gets at once.
                if maybe(0.85):
                    send("Payment", R.choice(self.people), None, Destination=e["ContractAccount"], Amount=str(R.choice((5, 50, 500)) * 1_000_000))
                    if maybe(0.8):
                        send("ContractCall", R.choice(self.people), None, ContractAccount=e["ContractAccount"], FunctionName=b"ask".hex().upper(), Gas=self.most, Fee=5000 + (self.most * self.price + 999_999) // 1_000_000)
                        close()
                        for a in (self.usd(500), self.tokens(100_000)):
                            send("Payment", R.choice(self.people), None, Destination=e["ContractAccount"], Amount=a)

    def call(self):
        c, who = R.choice(self.contracts), R.choice(self.people)
        name = R.choice(list(c["functions"])) if maybe(0.97) else "nothing"
        kinds, paid = c["functions"].get(name, ([], []))
        if maybe(0.06):
            kinds = self.kinds()
        ps = self.gives(self.paid(paid), 0x10000) + self.gives(kinds)
        gas = R.choice((self.most, self.most, self.most, 200_000, 20_000, 3_000, 1))
        send("ContractCall", who, None, ContractAccount=c["ContractAccount"], FunctionName=name.encode().hex().upper(), Gas=gas, Fee=5000 + (gas * self.price + 999_999) // 1_000_000, **({"Parameters": ps} if ps else {}))

    def change(self):
        c = R.choice(self.contracts)
        owner = next((x for x in self.people if x.address == c["Owner"]), self.people[0]) if maybe(0.92) else R.choice(self.people)
        k = R.random()
        if k < 0.3:
            to = R.choice(self.people)
            send("ContractModify", owner, None, ContractAccount=c["ContractAccount"], Owner=to.address)
            c["Owner"] = to.address
        elif k < 0.6 and self.sources:
            s = R.choice(self.sources)
            values = self.gives(self.paid(s["funds"]), 0x10000) + self.gives(s["made_with"])
            send("ContractModify", owner, None, ContractAccount=c["ContractAccount"], ContractHash=s["hash"], **({"InstanceParameterValues": values} if values else {}))
            c.update(functions=s["functions"], made_with=s["made_with"], funds=s["funds"])
        elif k < 0.8:
            values = self.gives(self.paid(c["funds"]), 0x10000) + self.gives(self.kinds() if maybe(0.3) else c["made_with"])
            send("ContractModify", owner, None, ContractAccount=c["ContractAccount"], **({"InstanceParameterValues": values} if values else {"URI": "7A7A"}))
        else:
            send("ContractDelete", owner, None, ContractAccount=c["ContractAccount"])
            if maybe(0.5) and len(self.contracts) > 1:
                self.contracts.remove(c)

    # ---- escrows whose code decides ---------------------------------------------------------------------------------------------------

    def lock(self):
        m, c = Module(HOST), self.code
        asked = [R.choice((("ldgr_index", Out(4)), ("parent_ldgr_time", Out(4)), ("home_le_field", c(R.choice(("Account", "Destination", "Amount", "Data", "Sequence", "Bytecode"))), Out(40)), ("sha512_half", R.randbytes(9), Out(32)),
                           ("tx_field", c(R.choice(("Account", "Gas", "Sequence", "Owner", "Memos"))), Out(40)), ("set_data", R.randbytes(R.choice((0, 9, 300, 1024)))))) for _ in range(R.randrange(1, 6))]
        m.program("escrow_finish", asked, R.choice((report_to_data(1), report_to_data(1), report_to_data(0), lambda m, n: number(1), lambda m, n: number(-7), lambda m, n: b"\x00" + number(1))))
        wasm, who = m.build(), R.choice(self.people)
        t = send("EscrowCreate", who, None, Destination=R.choice([x for x in self.people if x is not who]).address, Amount=self.sum(), CancelAfter=clock() + R.choice((300, 90_000)), Bytecode=wasm.hex().upper(), Fee=5000 + 5 * len(wasm),
                 **({"Data": R.randbytes(5).hex()} if maybe(0.4) else {}), **({"FinishAfter": clock() + 60} if maybe(0.3) else {}))
        close()
        if t.get("hash") and (rpc("tx", transaction=t["hash"]).get("meta") or {}).get("TransactionResult") == "tesSUCCESS":
            self.escrows.append((who, t["Sequence"], m.layout))

    def open(self):
        who, n, layout = R.choice(self.escrows[-8:])
        if maybe(0.12):
            return send("EscrowCancel", R.choice(self.people), None, Owner=who.address, OfferSequence=n)
        gas = R.choice((self.most, 100_000, 2_000))
        t = send("EscrowFinish", R.choice(self.people), None, Owner=who.address, OfferSequence=n, Gas=gas, Fee=5000 + (gas * self.price + 999_999) // 1_000_000, **({"Memos": [{"Memo": {"MemoData": "AA"}}]} if maybe(0.3) else {}))
        if t.get("hash"):
            LAYOUT[t["hash"]] = layout
        return t

    def step(self):
        k = R.random()
        if len(self.contracts) < 2 or k < 0.08:
            return self.make()
        if k < 0.66:
            return self.call()
        if k < 0.74:
            return self.change()
        if k < 0.82:
            a = R.choice(self.contracts)["ContractAccount"]
            return send("Payment", R.choice(self.people), None, Destination=a, Amount=self.sum())
        if k < 0.91 or not self.escrows:
            return self.lock()
        return self.open()


def run():
    w = World()
    if "forms" in sys.argv[7:]:
        forms = Forms(rpc("server_definitions"), R, w, clock)
        for _ in range(STEPS):
            w.forms(forms)
        return
    if "raw" in sys.argv[7:]:
        forms = Forms(rpc("server_definitions"), R, w, clock)
        for _ in range(2):
            w.raws(forms, STEPS // 2)
        return
    for n in range(STEPS):
        w.step()
        if maybe(0.6):
            close()
        if n % 25 == 24:
            wait_until(clock() + R.choice((10, 100, 400, 6000)))
    close(2)


if __name__ == "__main__":
    drill(XRPLD, HERE, OUT, PORT, run)
