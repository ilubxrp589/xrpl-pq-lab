#!/usr/bin/env python3
"""contract_notes_drill.py: four things to know when a contract sends transactions (AlphaNet's SmartContract), each shown by one call.

    contract_notes_drill.py <xrpld> <folder with keymoves-am.txt and lib.rs> <out.json.gz> [port]

One server alone (`lone.py`). The accounts are throwaway ones of this run."""
import os
import struct
import sys

from lone import Account, close, drill, rpc, send
from wasm_asm import Module, Out, declarations, number

XRPLD, HERE, OUT = sys.argv[1:4]
PORT = int(sys.argv[4]) if len(sys.argv) > 4 else 29940
HOST = declarations(os.path.join(HERE, "lib.rs"))


def run():
    close()
    M = Account("genesis")
    A, B, C, G = (Account("notes " + n) for n in "abcg")
    for x in (A, B, C, G):
        send("Payment", M, Destination=x.address, Amount="90000000000")
    close()
    d = rpc("server_definitions")
    fields, types = dict(d["FIELDS"]), d["TRANSACTION_TYPES"]
    results = {v: k for k, v in d["TRANSACTION_RESULTS"].items()}
    code = lambda n: d["TYPES"][fields[n]["type"]] << 16 | fields[n]["nth"]  # noqa: E731
    xrp = lambda n: struct.pack(">Q", 1 << 62 | n)  # noqa: E731
    usd = struct.pack(">Q", 0xD4838D7EA4C68000) + b"\0" * 12 + b"USD" + b"\0" * 5 + G.id
    pay = lambda slot, to, n: [("build_txn", types["Payment"]), ("add_txn_field", slot, code("Destination"), b"\x14" + to), ("add_txn_field", slot, code("Amount"), xrp(n)), ("emit_built_txn", slot, Out(4))]  # noqa: E731
    bad = [("build_txn", types["OfferCreate"]), ("add_txn_field", 0, code("TakerPays"), xrp(5)), ("add_txn_field", 0, code("TakerGets"), xrp(6)), ("emit_built_txn", 0, Out(4))]
    parts = {
        "good": pay(0, C.id, 5) + pay(1, C.id, 6),
        "one fails": pay(0, C.id, 5) + pay(1, b"\x55" * 20, 6),
        "one malformed": bad + pay(1, C.id, 7),
        "malformed, then mended": bad + [("add_txn_field", 0, code("TakerPays"), usd), ("emit_built_txn", 0, Out(4))] + pay(1, C.id, 7)}
    m, places = Module(HOST), {}

    def keep(m, n):
        """The report, kept for B under one name, as one field of bytes."""
        out = number(60000) + number(7) + b"\x3A\0\0" + number(60001) + number(n) + b"\x3A\0\0"
        for w in range(0, n, 4):
            out += number(60002 + w) + number(w) + b"\x28\x02\x00" + b"\x36\0\0"
        return out + number(m.put(B.id)) + number(20) + number(m.put(b"said")) + number(4) + number(60000) + number(n + 2) + b"\x10" + bytes([m.imported("set_data_object_field")]) + b"\x1A" + number(0)
    m.program("fund", [], lambda m, n: number(0))
    for i, (what, calls) in enumerate(parts.items()):
        before = len(m.layout)
        m.program(f"f{i}", calls, keep)
        places[what] = [(at, name) for _, at, name, _ in m.layout[before:] if name == "emit_built_txn"]
    wasm = m.build()
    names = ["fund"] + [f"f{i}" for i in range(len(parts))]
    money = {"Parameters": [{"Parameter": {"ParameterFlag": 0x10000, "ParameterType": {"type": "AMOUNT"}}}]}
    t = send("ContractCreate", A, ContractCode=wasm.hex().upper(), Functions=[{"Function": dict({"FunctionName": n.encode().hex().upper()}, **(money if n == "fund" else {}))} for n in names], Fee=2_005_000 + 500 * len(wasm))
    close()
    it = next(n["CreatedNode"]["NewFields"]["ContractAccount"] for n in rpc("tx", transaction=t["hash"])["meta"]["AffectedNodes"] if n.get("CreatedNode", {}).get("LedgerEntryType") == "Contract")
    result = lambda t: rpc("tx", transaction=t["hash"])["meta"]["TransactionResult"]  # noqa: E731
    for n in ("500000000", "1000000"):
        t = send("Payment", A, None, Destination=it, Amount=n)
        close()
        print(f"paid straight to the contract, {int(n) // 10**6} XRP: {result(t)}")
    t = send("ContractCall", A, None, ContractAccount=it, FunctionName=b"fund".hex().upper(), Gas=100_000, Fee=105_000, Parameters=[{"Parameter": {"ParameterFlag": 0x10000, "ParameterValue": {"type": "AMOUNT", "value": "500000000"}}}])
    close()
    print("500 XRP that come with a call:", result(t))
    for i, what in enumerate(parts):
        t = send("ContractCall", B, None, ContractAccount=it, FunctionName=f"f{i}".encode().hex().upper(), Gas=200_000, Fee=205_000)
        close()
        r = rpc("tx", transaction=t["hash"])["meta"]
        said = None
        for n in r["AffectedNodes"]:
            e = next(iter(n.values()))
            if e["LedgerEntryType"] == "ContractData":
                said = (e.get("NewFields") or e.get("FinalFields"))["ContractJson"]
        text = str(said)
        report = bytes.fromhex(max((x for x in text.replace("'", '"').split('"') if len(x) > 20 and all(c in "0123456789ABCDEFabcdef" for c in x)), key=len, default=""))
        told = [results.get(int.from_bytes(report[at + 4:at + 8], "little", signed=True)) for at, _ in places[what]] if report else "nothing is kept"
        led = rpc("ledger", ledger_index=rpc("tx", transaction=t["hash"])["ledger_index"], transactions=True)["ledger"]["transactions"]
        print(f"{what}: {r['TransactionResult']}, told {told}, {len(led) - 1} sent")


if __name__ == "__main__":
    drill(XRPLD, HERE, OUT, PORT, run)
