#!/usr/bin/env python3
"""contract_first_token_drill.py: a contract whose very first transaction creates a token, and what a server can tell about that ledger.

    contract_first_token_drill.py <xrpld> <folder with keymoves-am.txt and lib.rs> <out.json.gz> [port]

One server alone (`lone.py`), with a listener on its websocket (Python's websocket-client). Two contracts create a token each: one as the first thing it
sends, one after another transaction. In the same ledger people pay each other. Asked each time: the ledger's transactions by id and in full, the
token's creation, the contract's history; and what the listener heard. The accounts are throwaway ones of this run."""
import json
import os
import struct
import sys
import threading
import time

import lone
import websocket
from lone import Account, close, drill, rpc, send
from wasm_asm import Module, Out, declarations, number

XRPLD, HERE, OUT = sys.argv[1:4]
PORT = int(sys.argv[4]) if len(sys.argv) > 4 else 29950
HOST = declarations(os.path.join(HERE, "lib.rs"))
lone.MORE[:] = ["[server]", "port_ws", "", "[port_ws]", f"port = {PORT + 1}", "ip = 127.0.0.1", "admin = 127.0.0.1", "protocol = ws", ""]
HEARD = []


def listen():
    ws = websocket.create_connection(f"ws://127.0.0.1:{PORT + 1}")
    ws.send(json.dumps({"id": 1, "command": "subscribe", "streams": ["transactions"]}))
    ws.recv()

    def run():
        try:
            while True:
                m = json.loads(ws.recv())
                if m.get("type") == "transaction":
                    HEARD.append((m["ledger_index"], m["transaction"].get("hash") or m.get("hash")))
        except (OSError, ValueError, websocket.WebSocketException):
            pass
    threading.Thread(target=run, daemon=True).start()


def run():
    close()
    M = Account("genesis")
    people = [Account(f"token {n}") for n in "abcdefgh"]
    for x in people:
        send("Payment", M, Destination=x.address, Amount="90000000000")
    close()
    d = rpc("server_definitions")
    fields, types = dict(d["FIELDS"]), d["TRANSACTION_TYPES"]
    code = lambda n: d["TYPES"][fields[n]["type"]] << 16 | fields[n]["nth"]  # noqa: E731
    make = lambda slot: [("build_txn", types["MPTokenIssuanceCreate"]), ("add_txn_field", slot, code("MaximumAmount"), struct.pack(">Q", 10**6)), ("emit_built_txn", slot, Out(4))]  # noqa: E731
    m = Module(HOST)
    m.program("token", make(0), lambda m, n: number(0))
    m.program("other", [("build_txn", types["AccountSet"]), ("emit_built_txn", 0, Out(4))], lambda m, n: number(0))
    m.program("fund", [], lambda m, n: number(0))
    wasm = m.build()
    names = [{"Function": {"FunctionName": n.encode().hex().upper()}} for n in ("token", "other")]
    names.append({"Function": {"FunctionName": b"fund".hex().upper(), "Parameters": [{"Parameter": {"ParameterFlag": 0x10000, "ParameterType": {"type": "AMOUNT"}}}]}})
    made = []
    for who in people[:2]:
        t = send("ContractCreate", who, ContractCode=wasm.hex().upper(), Functions=names, Fee=2_005_000 + 500 * len(wasm))
        close()
        made.append(lone.made(t["hash"], "Contract")["NewFields"]["ContractAccount"])
    call = lambda who, to, f, **more: send("ContractCall", who, ContractAccount=to, FunctionName=f.encode().hex().upper(), Gas=100_000, Fee=105_000, **more)  # noqa: E731
    for who, it in zip(people, made):
        call(who, it, "fund", Parameters=[{"Parameter": {"ParameterFlag": 0x10000, "ParameterValue": {"type": "AMOUNT", "value": "50000000"}}}])
    close()
    call(people[1], made[1], "other")
    close()
    listen()
    for what, it, who in (("the token comes first", made[0], people[0]), ("the token comes second", made[1], people[1])):
        call(who, it, "token")
        for i, x in enumerate(people):
            send("Payment", x, Destination=people[(i + 1) % len(people)].address, Amount="7")
        close()
        time.sleep(1)
        n = int(rpc("ledger", ledger_index="closed")["ledger"]["ledger_index"])
        ids = rpc("ledger", ledger_index=n, transactions=True)["ledger"]["transactions"]
        full = rpc("ledger", ledger_index=n, transactions=True, expand=True)
        blobs = {hashed(t): t for t in rpc("ledger", ledger_index=n, transactions=True, expand=True, binary=True)["ledger"]["transactions"]}
        token = next(h for h, t in blobs.items() if int(t["tx_blob"][2:6], 16) == types["MPTokenIssuanceCreate"])
        history = rpc("account_tx", account=it)
        asked = rpc("tx", transaction=token)
        print(f"{what} (ledger {n}):")
        print(f"  in the ledger: {len(ids)} transactions; `ledger` in full gives {len(full['ledger']['transactions'])}, status {full['status']}; `ledger` in binary gives {len(blobs)}")
        print(f"  the listener heard {sum(1 for k, _ in HEARD if k == n)}")
        print(f"  `tx` of the token's creation: {asked.get('error') or asked['meta']['TransactionResult'] + ', ' + asked['meta'].get('mpt_issuance_id', 'no id')}")
        print(f"  `account_tx` of the contract: {history.get('error') or str(len(history['transactions'])) + ' transactions'}; in binary: {len(rpc('account_tx', account=it, binary=True).get('transactions', []))}")
    send("Payment", people[0], Destination=people[1].address, Amount="7")
    close()
    time.sleep(1)
    print("and in the ledger after it the listener heard", sum(1 for k, _ in HEARD if k == int(rpc("ledger", ledger_index="closed")["ledger"]["ledger_index"])), "of 1")
    print("the server's log:")
    print("\n".join(sorted({"  " + line.split("UTC ")[1].strip()[:150] for line in open(lone.SERVER["log"], errors="replace") if "Field not found" in line or "doAdvance throws" in line})))


def hashed(t):
    return lone.SHA(b"TXN\0" + bytes.fromhex(t["tx_blob"])).hex().upper()


if __name__ == "__main__":
    drill(XRPLD, HERE, OUT, PORT, run)
