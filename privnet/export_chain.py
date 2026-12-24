#!/usr/bin/env python3
"""export_chain.py: a drill network's ledgers as one file, from a stopped node's database, for an engine to apply them again.

    export_chain.py <xrpld> <the node's folder, with db/> <amendments file> <out.json.gz> [port [network id]]

Starts xrpld alone (--standalone --load, 127.0.0.1 only) on a copy of the database, reads its first complete ledger with the whole
state, and every ledger after it with its transactions, their metadata and the entries that changed, all in the ledger's own bytes, and stops it.
"""
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request


def main(xrpld, node, amendments, out, port="29990", network="24199"):
    work = tempfile.mkdtemp(prefix="chain-", dir=os.path.dirname(os.path.abspath(out)))
    shutil.copytree(os.path.join(node, "db"), os.path.join(work, "db"))
    amends = json.load(open(amendments))
    ident = lambda a: hashlib.sha512(a.encode()).digest()[:32].hex().upper()  # noqa: E731
    cfg = "\n".join(["[server]", "port_rpc", "", "[port_rpc]", f"port = {port}", "ip = 127.0.0.1", "admin = 127.0.0.1", "protocol = http", "",
                     "[network_id]", network, "", "[node_size]", "tiny", "", "[ledger_history]", "full", "",
                     "[node_db]", "type=NuDB", f"path={work}/db/nudb", "", "[database_path]", f"{work}/db", "",
                     "[debug_logfile]", f"{work}/debug.log", "", "[amendments]", *[f"{ident(a)} {a}" for a in amends], "", "[ssl_verify]", "0", ""])
    open(os.path.join(work, "xrpld.cfg"), "w").write(cfg)
    log = open(os.path.join(work, "out.log"), "w")
    p = subprocess.Popen(["nice", "-n", "10", xrpld, "--conf", os.path.join(work, "xrpld.cfg"), "--standalone", "--load"], stdout=log, stderr=log,
                         stdin=subprocess.DEVNULL)

    def rpc(method, **params):
        body = json.dumps({"method": method, "params": [params]}).encode()
        r = urllib.request.Request(f"http://127.0.0.1:{port}", body, {"Content-Type": "application/json"})
        return json.load(urllib.request.urlopen(r, timeout=60))["result"]
    try:
        for _ in range(60):
            try:
                info = rpc("server_info")["info"]
                break
            except OSError:
                time.sleep(1)
                if p.poll() is not None:
                    sys.exit(f"xrpld ended ({p.returncode}): " + open(log.name).read()[-600:])
        last = rpc("ledger", ledger_index="closed").get("ledger", {}).get("ledger_index") or info["closed_ledger"]["seq"]
        keep = ("ledger_hash", "parent_hash", "account_hash", "transaction_hash", "total_coins", "close_time", "parent_close_time", "close_time_resolution",
                "close_flags")

        def ledger(n):
            r = rpc("ledger", ledger_index=n, transactions=True, expand=True, binary=True)
            head = rpc("ledger", ledger_index=n).get("ledger")
            if not head or "ledger" not in r:
                return None
            txs = [{"blob": t.get("tx_blob"), "meta": t.get("meta_blob") or t.get("meta")} for t in r["ledger"].get("transactions") or []]
            return dict({k: head[k] for k in keep}, seq=n, txs=txs)
        first = next(n for n in range(2, 60) if ledger(n) and "state" in rpc("ledger_data", ledger_index=n, limit=1, binary=True))

        def entries(n):
            state, marker = {}, None
            while True:
                r = rpc("ledger_data", ledger_index=n, binary=True, limit=2048, **({"marker": marker} if marker else {}))
                state.update({o["index"]: o["data"] for o in r["state"]})
                marker = r.get("marker")
                if not marker:
                    return state
        now = entries(first)
        state = list(now.items())
        chain, n = [], first
        while n <= int(last):
            one = ledger(n)
            if not one:
                break
            was, now = now, entries(n)
            one["changed"] = {k: now.get(k) for k in was.keys() | now.keys() if was.get(k) != now.get(k)}   # null: gone
            chain.append(one)
            n += 1
        with gzip.open(out, "wt") as f:
            json.dump({"version": info["build_version"], "network_id": int(network), "state": state, "ledgers": chain}, f)
        print(os.path.basename(out), f"ledgers {chain[0]['seq']} to {chain[-1]['seq']}, {sum(len(c['txs']) for c in chain)} transactions,"
              f" {len(state)} entries at the start, {os.path.getsize(out) // 1024} kB")
    finally:
        p.terminate()
        p.wait(30)
        log.close()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main(*sys.argv[1:])
