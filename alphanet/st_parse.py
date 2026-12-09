#!/usr/bin/env python3
"""Read an XRPL binary object (a transaction) with a network's own definitions, to classify what arrived.

    from st_parse import Defs, parse_tx
    alphanet = Defs(json.load(open("server_definitions.json"))["result"])
    engine = Defs(json.load(open("definitions.json")))          # the codec the engine builds with
    info = parse_tx(blob_bytes, alphanet, engine)

Every field is read by the network's TYPES and FIELDS (AlphaNet's `server_definitions`), including the types its
feature branches add (Hash384/Hash512, Data, DataType, Json: `STData.cpp:250`, `STDataType.cpp:89`, `STJson.cpp:556` in
the `alphanet` tree). The result names the transaction type, every field (at any depth) and whether the engine's codec
knows it under the same type and number, and the algorithm of each signing key. Nothing here judges a signature.
"""
import json

VL_TYPES = {"Blob", "AccountID", "Vector256", "Json"}
FIXED = {"UInt8": 1, "UInt16": 2, "UInt32": 4, "UInt64": 8, "Hash128": 16, "Hash160": 20, "Hash192": 24,
         "Hash256": 32, "Hash384": 48, "Hash512": 64, "UInt384": 48, "UInt512": 64, "UInt96": 12, "Int32": 4,
         "Int64": 8, "Currency": 20, "Number": 12, "DataType": 2}
NO_ACCOUNT = bytes(19) + b"\x01"


class Defs:
    """A definitions file: `server_definitions`' result, or the codec's definitions.json."""

    def __init__(self, d):
        self.types = {k: v for k, v in d["TYPES"].items()}
        self.type_name = {v: k for k, v in self.types.items()}
        self.fields = {}
        for name, f in d["FIELDS"]:
            tc = self.types.get(f["type"])
            if tc is None or tc < 0 or f.get("isSerialized") is False:
                continue
            self.fields[(tc, f["nth"])] = (name, f["type"])
        self.tx_types = {v: k for k, v in d["TRANSACTION_TYPES"].items() if v >= 0}


class Reader:
    def __init__(self, b):
        self.b, self.i = b, 0

    def take(self, n):
        if self.i + n > len(self.b):
            raise ValueError(f"short read: {n} at {self.i} of {len(self.b)}")
        out = self.b[self.i:self.i + n]
        self.i += n
        return out

    def byte(self):
        return self.take(1)[0]

    def vl_len(self):
        b0 = self.byte()
        if b0 <= 192:
            return b0
        if b0 <= 240:
            return 193 + (b0 - 193) * 256 + self.byte()
        b1, b2 = self.byte(), self.byte()
        return 12481 + (b0 - 241) * 65536 + b1 * 256 + b2

    def header(self):
        b0 = self.byte()
        t, f = b0 >> 4, b0 & 0x0F
        if t == 0:
            t = self.byte()
        if f == 0:
            f = self.byte()
        return t, f


def read_value(r, tname, defs, path, out):
    """Read one value of type `tname`; record nested fields in `out`."""
    if tname in FIXED:
        return r.take(FIXED[tname])
    if tname in VL_TYPES:
        return r.take(r.vl_len())
    if tname == "Amount":
        first = r.b[r.i] if r.i < len(r.b) else 0
        if first & 0x80:
            return r.take(48)
        if first & 0x20:
            return r.take(33)
        return r.take(8)
    if tname == "Issue":
        cur = r.take(20)
        if cur == bytes(20):
            return cur
        acct = r.take(20)
        if acct == NO_ACCOUNT:
            return cur + acct + r.take(4)
        return cur + acct
    if tname == "XChainBridge":
        parts = b""
        for _ in range(2):
            parts += r.take(r.vl_len())
            cur = r.take(20)
            parts += cur
            if cur != bytes(20):
                parts += r.take(20)
        return parts
    if tname == "PathSet":
        start = r.i
        while True:
            t = r.byte()
            if t == 0x00:
                break
            if t == 0xFF:
                continue
            if t & 0x01:
                r.take(20)
            if t & 0x10:
                r.take(20)
            if t & 0x20:
                r.take(20)
            if t & 0x40:
                r.take(24)
        return r.b[start:r.i]
    if tname == "Data":
        inner = int.from_bytes(r.take(2), "big")
        iname = defs.type_name.get(inner)
        if iname is None:
            raise ValueError(f"Data with inner type {inner}")
        return read_value(r, iname, defs, path, out)
    if tname == "STObject":
        return read_fields(r, defs, path, out, end=0xE1)
    if tname == "STArray":
        items = []
        while True:
            if r.b[r.i] == 0xF1:
                r.i += 1
                return items
            t, f = r.header()
            name, ftype = defs.fields.get((t, f), (None, None))
            if name is None:
                raise ValueError(f"unknown array element field ({t},{f}) at {path}")
            out.setdefault("fields", []).append((path + "/" + name, t, f))
            items.append({name: read_fields(r, defs, path + "/" + name, out, end=0xE1)})
    raise ValueError(f"no reader for type {tname} at {path}")


def read_fields(r, defs, path, out, end=None):
    obj = {}
    while r.i < len(r.b):
        if end is not None and r.b[r.i] == end:
            r.i += 1
            return obj
        t, f = r.header()
        entry = defs.fields.get((t, f))
        if entry is None:
            raise ValueError(f"unknown field ({t},{f}) at {path or '/'}")
        name, tname = entry
        out.setdefault("fields", []).append((path + "/" + name, t, f))
        obj[name] = read_value(r, tname, defs, path + "/" + name, out)
    if end is not None:
        raise ValueError(f"no end marker at {path}")
    return obj


def key_algo(k):
    """The algorithm of a signing key as a transaction carries it."""
    if not k:
        return "none (multi-signed)"
    n, h = len(k), k[0]
    if n == 33 and h in (2, 3):
        return "secp256k1"
    if n == 33 and h == 0xED:
        return "Ed25519"
    if n == 897 and h == 0x09:
        return "Falcon-512"
    if n == 1312:
        return "ML-DSA-44"
    if n == 21 and h == 0xF1:
        return "UOV (F1 reference)"
    if n == 33 and h == 0xF2:
        return "F2 reference"
    if n == 65 and h == 0x04:
        return "P-256 (uncompressed)"
    return f"other ({n} bytes, {h:02X})"


PQ_ALGOS = {"Falcon-512", "ML-DSA-44", "UOV (F1 reference)", "F2 reference"}


def parse_tx(blob, net, engine=None, pq_types=("PQKeySet", "SetManifest")):
    """Classify one transaction blob: type, fields, signing keys, and what the engine's codec knows of it."""
    out = {"bytes": len(blob)}
    r = Reader(blob)
    try:
        obj = read_fields(r, net, "", out)
        out["parsed"] = True
    except Exception as e:  # noqa: BLE001 - a field this reader cannot size: classify by what was read
        obj, out["parsed"], out["parse_error"] = None, False, str(e)
    if blob[:1] == b"\x12" and len(blob) >= 3:
        code = int.from_bytes(blob[1:3], "big")
    else:
        code = None
    out["type_code"] = code
    out["type"] = net.tx_types.get(code, f"unknown {code}")
    fields = out.pop("fields", [])
    out["field_names"] = sorted({p for p, _, _ in fields})
    if engine is not None:
        same_type = code is not None and engine.tx_types.get(code) == out["type"]
        out["engine_type_known"] = same_type or out["type"] in pq_types
        out["engine_pq_type"] = out["type"] in pq_types
        unknown = sorted({p for p, t, f in fields
                          if engine.fields.get((t, f), (None,))[0] != net.fields.get((t, f), (None,))[0]})
        out["engine_unknown_fields"] = unknown
    if obj is not None:
        sig_keys = []

        def walk(o, where):
            if isinstance(o, dict):
                if "SigningPubKey" in o and isinstance(o["SigningPubKey"], (bytes, bytearray)):
                    sig_keys.append((where or "/", key_algo(o["SigningPubKey"])))
                for k, v in o.items():
                    walk(v, f"{where}/{k}")
            elif isinstance(o, list):
                for x in o:
                    walk(x, where)
        walk(obj, "")
        out["signing_keys"] = sig_keys
        out["sig_algo"] = key_algo(obj.get("SigningPubKey", b""))
        out["pq_signed"] = any(a in PQ_ALGOS for _, a in sig_keys)
        u32 = lambda k: int.from_bytes(obj[k], "big") if k in obj else None  # noqa: E731
        out["sequence"] = u32("Sequence")
        out["ticket"] = u32("TicketSequence")
        out["last_ledger_sequence"] = u32("LastLedgerSequence")
        out["flags"] = u32("Flags")
        fee = obj.get("Fee")
        out["fee_drops"] = int.from_bytes(fee, "big") & 0x3FFFFFFFFFFFFFFF if fee and len(fee) == 8 else None
        out["network_id"] = u32("NetworkID")
        out["signature_bytes"] = len(obj.get("TxnSignature", b""))
    return out


if __name__ == "__main__":
    import sys
    net = Defs(json.load(open(sys.argv[1]))["result"])
    eng = Defs(json.load(open(sys.argv[2])))
    print(json.dumps(parse_tx(bytes.fromhex(sys.argv[3]), net, eng), indent=1))
