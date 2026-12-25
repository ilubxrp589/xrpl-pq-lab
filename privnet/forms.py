"""forms.py: transactions of every type a contract may send, field by field in bytes, some as they should be and some not (for contract_drill.py).

A server refuses what is not well formed, so no ledger shows how. A contract may build such a transaction all the same: it is told the code, and
can keep it. The types, their fields and flags are those of the server's own `server_definitions`; the shapes of the inner objects are XRPLF's
(`InnerObjectFormats.cpp`). Nothing with a passkey is made.
"""
import struct

from wasm_asm import number, sleb

NOT_SENT = {"SetRegularKey", "SignerListSet", "DepositPreauth", "AccountDelete", "DelegateSet", "Batch", "LoanSet", "ContractUserDelete", "ContractCall", "EnableAmendment", "SetFee", "UNLModify"}
INSIDE = {  # array: its element, and what that has to have and may have
    "AcceptedCredentials": ("Credential", "Issuer CredentialType", ""), "AuthAccounts": ("AuthAccount", "Account", ""), "PriceDataSeries": ("PriceData", "BaseAsset QuoteAsset", "AssetPrice Scale"),
    "PriceOracles": ("PriceOracle", "Owner OracleDocumentID", ""), "IndexOracles": ("IndexOracle", "Owner OracleDocumentID", ""), "Mandate": ("MandateEntry", "Asset", "PositionMaximum DomainID MarkSource"),
    "Tranches": ("Tranche", "InterestRate", "SubordinationMinimum ShareMPTID MPTokenMetadata"), "MarginTiers": ("MarginTier", "NotionalMax InitialMarginRate MaintenanceMarginRate", ""),
    "Memos": ("Memo", "MemoData", "MemoType MemoFormat"), "SignerEntries": ("SignerEntry", "Account SignerWeight", "WalletLocator"), "Permissions": ("Permission", "PermissionValue", "")}
SKIPPED = {"TransactionType", "Account", "Fee", "Sequence", "SigningPubKey", "Flags", "NetworkID", "ProposedTransaction", "Manifest", "TxnSignature", "Signers", "PreviousTxnID"}
TIMES = ("Expiration", "CancelAfter", "FinishAfter", "OpenTime", "CloseTime", "MaturityDate", "EarliestCallTime", "FirstCouponTime", "RedemptionDate", "StartTime", "LastUpdateTime")
SIZES = {"CredentialType": 64, "Domain": 256, "MPTokenMetadata": 1024, "URI": 256, "DIDDocument": 256, "Data": 256, "Provider": 256, "AssetClass": 16, "MemoData": 40, "MemoType": 9, "MemoFormat": 9}
ZERO20 = b"\0" * 20
INNER = 0x40000000


def vl(b):
    n = len(b)
    return (bytes([n]) if n <= 192 else bytes([193 + (n - 193 >> 8), n - 193 & 255]) if n <= 12480 else bytes([241 + (n - 12481 >> 16), n - 12481 >> 8 & 255, n - 12481 & 255])) + b


class Forms:
    def __init__(self, definitions, r, world, clock):
        self.r, self.w, self.clock = r, world, clock
        self.fields, self.types, self.flags = dict(definitions["FIELDS"]), definitions["TRANSACTION_TYPES"], definitions.get("TRANSACTION_FLAGS", {})
        self.type_codes = definitions["TYPES"]
        self.formats = {k: v for k, v in definitions["TRANSACTION_FORMATS"].items() if k != "common" and "Passkey" not in k and k in self.types}
        self.sent = sorted(set(self.formats) - NOT_SENT)
        self.own = {}

    def code(self, name):
        return self.type_codes[self.fields[name]["type"]] << 16 | self.fields[name]["nth"]

    def head(self, name):
        t, n = self.type_codes[self.fields[name]["type"]], self.fields[name]["nth"]
        return bytes([t << 4 | n]) if t < 16 and n < 16 else bytes([t << 4, n]) if t < 16 else bytes([n, t]) if n < 16 else bytes([0, t, n])

    # ---- one field's bytes: `bad` is how likely it is not as it should be

    def value(self, name, bad):
        r = self.r
        odd, kind = r.random() < bad, self.fields[name]["type"]
        pick = lambda fine, no: r.choice(no if odd else fine)  # noqa: E731
        if kind == "AccountID":
            who = r.choice(self.w.people).id
            return pick((b"\x14" + who, b"\x14" + who, b"\x14" + self.w.G.id), (b"\x14" + ZERO20, b"\x14" + self.w.itself(), b"\0", b"\x14" + r.randbytes(20), b"\x14" + who[:-1]))
        if kind == "UInt8":
            return bytes([pick((0, 1, 1, 2, 3, 6), (4, 5, 7, 10, 15, 16, 17, 19, 20, 99, 255))])
        if kind == "UInt16":
            return struct.pack(">H", pick((0, 1, 5, 100, 500, 1000), (1001, 10_000, 10_001, 50_000, 50_001, 65_535, 0)))
        if kind == "UInt32":
            if name in TIMES:
                return struct.pack(">I", pick((self.clock() + 100, self.clock() + 90_000, self.clock() + 4_000_000), (0, 1, self.clock() - 10, 2**32 - 1)))
            if name in ("SetFlag", "ClearFlag"):
                return struct.pack(">I", pick((1, 2, 3, 6, 7, 8, 9, 12, 13), (0, 4, 5, 10, 11, 14, 15, 16, 17, 255)))
            return struct.pack(">I", pick((1, 5, 60, 100, 1000, 3600, 10_000, 86_400), (0, 1, 50_000, 50_001, 100_000, 100_001, 1_000_000, 1_000_000_001, 2_000_000_000, 2_000_000_001, 2**31, 2**32 - 1)))
        if kind == "UInt64":
            return struct.pack(">Q", pick((1, 100, 10**9), (0, 2**63 - 1, 2**63, 2**64 - 1)))
        if kind == "Int32":
            return struct.pack(">i", pick((-100, -10, 0, 10, 100), (1, 2**31 - 1, -2**31, 887_272, 887_273, -887_273, 443_637)))
        if kind in ("Hash128", "Hash160", "Hash256"):
            n = {"Hash128": 16, "Hash160": 20, "Hash256": 32}[kind]
            return pick((r.randbytes(n),), (b"\0" * n, b"\0" * n, r.randbytes(n - 1)))
        if kind == "Hash192":
            return pick((bytes.fromhex(self.w.token),), (b"\0" * 24, r.randbytes(24), b"\0\0\0\1" + ZERO20))
        if kind == "Currency":
            return pick((b"\0" * 12 + b"USD" + b"\0" * 5, b"\0" * 12 + b"EUR" + b"\0" * 5, ZERO20), (b"\0" * 12 + b"XRP" + b"\0" * 5, b"\0" * 19 + b"\1", r.randbytes(20)))
        if kind == "Issue":
            usd, token = b"\0" * 12 + b"USD" + b"\0" * 5 + self.w.G.id, bytes.fromhex(self.w.token)
            return pick((ZERO20, usd, usd, token[4:] + b"\0" * 19 + b"\1" + token[3::-1]), (b"\0" * 12 + b"XRP" + b"\0" * 5 + self.w.G.id, usd[:20] + ZERO20, usd[:20] + b"\0" * 19 + b"\1", b"\0" * 19 + b"\1" + self.w.G.id))
        if kind == "Number":
            n = lambda m, e: struct.pack(">qi", m, e)  # noqa: E731
            return pick((n(10**18, -18), n(5 * 10**18, -16), n(10**18, -12), n(25 * 10**17, -20)), (b"\0" * 8 + struct.pack(">i", -2**31), n(-10**18, -18), n(10**18, 20), n(5, 0), n(10**18, -40), n(123456789012345678 * 9, -19)))
        if kind == "Amount":
            return self.amount(odd)
        if kind == "Vector256":
            n = pick((1, 2), (0, 8, 9, 3))
            ids = [r.randbytes(32) for _ in range(n)]
            return vl(b"".join(ids + (ids[:1] if odd and maybe(r, 0.4) else [])))
        if kind == "PathSet":
            usd = b"\0" * 12 + b"USD" + b"\0" * 5
            steps = (b"\x30" + usd + self.w.G.id, b"\x10" + ZERO20, b"\1" + self.w.G.id, b"\1" + r.choice(self.w.people).id)
            path = lambda n: b"".join(r.choice(steps) for _ in range(n))  # noqa: E731
            return pick((path(1), path(2)), (b"\xFF".join(path(1) for _ in range(7)), path(9), b"\x31" + usd + self.w.G.id * 2, b"\x10" + usd)) + b"\0"
        if kind == "STArray":
            wrap, must, may = INSIDE[name]
            count = pick((1, 1, 2, 3), (0, 4, 7, 9, 11))
            many = [self.head(wrap) + self.inside(must, may, bad) + b"\xE1" for _ in range(count)]
            return b"".join(many) + b"\xF1"
        if kind == "STObject":
            return self.inside("", "SigningPubKey TxnSignature", bad) + b"\xE1"
        if kind == "Blob":
            key = r.choice((b"\xED", b"\2", b"\3")) + r.choice(self.w.people).id + b"\1" * 12
            if name in ("SigningPubKey", "PublicKey", "MessageKey"):
                return vl(pick((key,), (b"", key[:-1], b"\4" + key[1:], b"\xED" + b"\0" * 32)))
            if name == "Condition":
                fine = bytes.fromhex("A0258020") + r.randbytes(32) + bytes.fromhex("810120")
                return vl(pick((fine,), (b"", fine[:-1], fine + b"\0", b"\xA0" * 40)))
            most = SIZES.get(name, 33)
            return vl(pick((b"a", b"ab" * 4, b"q" * (most // 2)), (b"", b"z" * most, b"z" * (most + 1), r.randbytes(20))))
        return None

    def amount(self, odd):
        """Amounts: of XRP, dollars and the token, or none that there may be."""
        r, usd, token = self.r, b"\0" * 12 + b"USD" + b"\0" * 5 + self.w.G.id, bytes.fromhex(self.w.token)
        q = lambda v: struct.pack(">Q", v)  # noqa: E731
        iou = lambda m, e, sign=1: q(1 << 63 | sign << 62 | e + 97 << 54 | m)  # noqa: E731
        if not odd:
            return r.choice((q(1 << 62 | r.randrange(1, 10**7)), q(1 << 62 | 10**6), iou(r.randrange(10**15, 10**16), -15) + usd, iou(10**15, -13) + usd, b"\x60" + q(r.randrange(1, 10**4)) + token))
        return r.choice((q(1 << 62), q(1 << 62), q(5), q(1 << 62 | 10**17 + 1), q(1 << 63) + usd, iou(10**15, -15, 0) + usd, b"\x60" + q(0) + token, b"\x20" + q(7) + token, b"\x60" + q(2**63 - 1) + token,
                         iou(10**15, -15) + b"\0" * 12 + b"XRP" + b"\0" * 5 + self.w.G.id, iou(10**15, -15) + usd[:20] + r.choice(self.w.people).id, iou(9 * 10**15, 80) + usd, iou(10**15, -96) + usd, b"\x60" + q(5) + b"\0" * 24))

    def inside(self, must, may, bad):
        names = [n for n in must.split() if self.r.random() > bad * 0.05] + [n for n in may.split() if maybe(self.r, 0.4)]
        parts = []
        for n in sorted(names, key=self.code):
            v = (struct.pack(">Q", self.r.choice((0, 1, 740, 2**63))) if self.fields[n]["type"] == "UInt64" else self.value(n, bad))
            if v is not None:
                parts.append(self.head(n) + v)
        return b"".join(parts)

    # ---- a transaction: its type and its fields

    def one(self):
        r = self.r
        kind = r.choice(self.sent)
        bad = r.choice((0.0, 0.08, 0.15, 0.4))
        fields = []
        for f in self.formats[kind]:
            n = f["name"]
            must = f["optionality"] == 0
            if n in SKIPPED or "Passkey" in n or self.fields[n]["type"] == "STArray" and n not in INSIDE or not maybe(r, 0.985 if must else 0.22):
                continue
            v = self.value(n, bad)
            if v is not None:
                fields.append((n, v))
        flags = list(self.flags.get(kind, {}).values())
        if maybe(r, 0.35):
            fl = 0
            for _ in range(r.choice((1, 1, 2, 3))):
                fl |= r.choice(flags) if flags and maybe(r, 0.85) else 1 << r.randrange(32)
            fields.append(("Flags", struct.pack(">I", fl & 0xFFFFFFFF)))
        if maybe(r, 0.12):
            n = r.choice(("SourceTag", "Memos", "LastLedgerSequence", "AccountTxnID", "TicketSequence", "Fee", "Sequence", "SigningPubKey", "TxnSignature", "NetworkID", "Delegate", "OperationLimit", "TransactionType", "Account"))
            fields.append((n, struct.pack(">H", self.types[r.choice(list(self.types))] & 0xFFFF) if n == "TransactionType" else self.value(n, 0.5)))
        r.shuffle(fields)
        return kind, [(n, v) for n, v in fields if v is not None]

    def whole(self, account, sequence, network):
        """The bytes of one, as a contract would hand it over finished; now and then not what a transaction's bytes are."""
        r = self.r
        kind, fields = self.one()
        all_ = {"TransactionType": struct.pack(">H", self.types[kind]), "Flags": struct.pack(">I", INNER if maybe(r, 0.7) else 0), "Sequence": struct.pack(">I", sequence + r.choice((0, 0, 0, 0, 0, 1, 9, -1)) & 0xFFFFFFFF),
                "Fee": struct.pack(">Q", 1 << 62), "SigningPubKey": b"\0", "Account": b"\x14" + account, "NetworkID": struct.pack(">I", network)}
        for n, v in fields:
            all_[n] = struct.pack(">I", struct.unpack(">I", v)[0] | r.choice((0, INNER))) if n == "Flags" else v
        parts = [self.head(n) + all_[n] for n in sorted(all_, key=self.code)]
        k = r.random()
        if k < 0.05:
            del parts[r.randrange(len(parts))]
        elif k < 0.09:
            i, j = r.randrange(len(parts)), r.randrange(len(parts))
            parts[i], parts[j] = parts[j], parts[i]
        elif k < 0.12:
            parts.insert(r.randrange(len(parts)), r.choice(parts))
        elif k < 0.14:
            parts.append(r.choice((b"\0", b"\xE1", b"\xF1", b"\x2F\x7F\0\0\0\1", r.randbytes(4))))
        b = b"".join(parts)
        if 0.14 <= k < 0.16:
            b = b[:r.randrange(len(b))]
        if 0.16 <= k < 0.2:
            i = r.randrange(len(b))
            b = b[:i] + bytes([b[i] ^ 1 << r.randrange(8)]) + b[i + 1:]
        return kind, b

    def program(self, m, name, transactions, finish):
        """A function that builds and sends these, whatever it is told: a byte for each answer, and four for each code."""
        code, at = b"", m.REPORT
        store = b"\x3A\0\0"
        for slot, (kind, fields) in enumerate(transactions):
            calls = [("build_txn", self.types[kind])] + [("add_txn_field", slot, self.code(n), v) for n, v in fields]
            for c in calls:
                whole, _ = m.call(c[0], c[1:], 0)
                code += number(at) + whole[2:-3] + store
                at += 1
            i = m.imported("emit_built_txn")
            code += number(at) + number(slot) + number(at + 1) + number(4) + b"\x10" + bytes([i]) + store
            at += 5
        m.funcs.append((name, code + finish(m, at)))


def maybe(r, p):
    return r.random() < p


assert sleb(0) == b"\0"
