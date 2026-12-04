#!/usr/bin/env python3
"""Public proof on XRPLF's AlphaNet (2026-12-04).

Our Rust SDK and XRPLF's xrpl.js each make a throwaway dilithium (ML-DSA-44) account, AlphaNet's public faucet funds
both, then:
  p1  the SDK signs a Payment A → B (xrpl.js verifies it first), AlphaNet validates it;
  p2  xrpl.js signs a Payment B → A (the SDK verifies it first), AlphaNet validates it;
and both tools verify both blobs as the ledger holds them. Everything public is saved (tx JSON + binary + meta, the
ledger headers), so the proof stays checkable after the public server's ~1-day history window. Seeds are never saved.

  python3 -I alphanet_proof.py --sdk <pq_referee> --js "node xrpljs_tool.cjs" --out <proof.json>
"""
import argparse, json, shlex, subprocess, sys, time, urllib.request

RPC = "https://alphanet.rpc.xrplf.org"
FAUCET = "https://alphanet.faucet.xrplf.org/accounts"
EXPLORER = "https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/"
NETWORK_ID = 24100
XRP = 1_000_000


def post(url, body):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def rpc(method, **params):
    return post(RPC, {"method": method, "params": [params]})["result"]


def tool(cmd, *args):
    p = subprocess.run([*shlex.split(cmd), *args], capture_output=True, text=True, timeout=120)
    out = json.loads(p.stdout) if p.stdout.strip() else {"error": p.stderr}
    if p.returncode != 0:
        sys.exit(f"tool failed: {cmd.split()[-1]} {args[0]}: {out}")
    return out


def need(cond, what):
    print(("  ok    " if cond else "  FAIL  ") + what, flush=True)
    if not cond:
        sys.exit(f"STOP: {what}")


def wait_account(addr, secs=90):
    for _ in range(secs // 3):
        r = rpc("account_info", account=addr, ledger_index="validated")
        if "account_data" in r:
            return r["account_data"]
        time.sleep(3)
    sys.exit(f"STOP: {addr} not funded after {secs}s")


def wait_validated(h, secs=120):
    for _ in range(secs // 3):
        r = rpc("tx", transaction=h, binary=False)
        if r.get("validated"):
            return r
        time.sleep(3)
    sys.exit(f"STOP: {h} not validated after {secs}s")


def pay(signer_cmd, checker_cmd, seed, src, dst, amount, label):
    st = rpc("server_state")["state"]
    vseq = st["validated_ledger"]["seq"]
    acct = rpc("account_info", account=src, ledger_index="validated")["account_data"]
    tx = {"TransactionType": "Payment", "Account": src, "Destination": dst, "Amount": str(amount), "Fee": "20",
          "Sequence": acct["Sequence"], "Flags": 0, "NetworkID": NETWORK_ID, "LastLedgerSequence": vseq + 20}
    s = tool(signer_cmd, "sign", seed, json.dumps(tx))
    need(s["signature_len"] == 2420 and s["self_verify"], f"{label}: signer self-verifies a 2420-byte ML-DSA-44 signature")
    v = tool(checker_cmd, "verify", s["tx_blob"])
    need(v["verify"] and v["reencodes_to_same_blob"] and v["hash"] == s["hash"],
         f"{label}: the other implementation verifies it before submit, same hash")
    r = rpc("submit", tx_blob=s["tx_blob"])
    need(r.get("engine_result") == "tesSUCCESS", f"{label}: AlphaNet submit → {r.get('engine_result')} {r.get('engine_result_message', '')}")
    t = wait_validated(s["hash"])
    need(t["meta"]["TransactionResult"] == "tesSUCCESS", f"{label}: validated in ledger {t['ledger_index']}, tesSUCCESS")
    tb = rpc("tx", transaction=s["hash"], binary=True)
    blob = (tb.get("tx_blob") or tb.get("tx")).upper()
    need(blob == s["tx_blob"], f"{label}: the ledger holds exactly the signed blob")
    for name, cmd in (("SDK", SDK), ("xrpl.js", JS)):
        vv = tool(cmd, "verify", blob)
        need(vv["verify"] is True, f"{label}: {name} verifies the blob from the ledger")
    led = rpc("ledger", ledger_index=t["ledger_index"], transactions=False, expand=False)["ledger"]
    return {"label": label, "hash": s["hash"], "explorer": EXPLORER + s["hash"], "ledger_index": t["ledger_index"],
            "tx_json": t, "tx_blob": blob, "ledger_header": led}


def main():
    global SDK, JS
    ap = argparse.ArgumentParser()
    ap.add_argument("--sdk", required=True)
    ap.add_argument("--js", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    SDK, JS = a.sdk, a.js

    si = rpc("server_info")["info"]
    need(si.get("network_id") == NETWORK_ID, f"AlphaNet {si.get('build_version')}, network {si.get('network_id')}")
    q = rpc("feature", feature="Quantum")
    q = next((v for v in q.values() if isinstance(v, dict) and v.get("name") == "Quantum"), {})
    need(q.get("enabled") is True, "Quantum amendment enabled on AlphaNet")

    A = tool(SDK, "keygen")
    B = tool(JS, "keygen")
    need(tool(JS, "derive", A["seed"])["address"] == A["address"], f"A (made by the SDK) {A['address']}: xrpl.js derives the same")
    need(tool(SDK, "derive", B["seed"])["address"] == B["address"], f"B (made by xrpl.js) {B['address']}: the SDK derives the same")
    for who in (A, B):
        f = post(FAUCET, {"destination": who["address"]})
        print(f"  faucet → {who['address']}: {json.dumps(f)[:160]}", flush=True)
    da, db = wait_account(A["address"]), wait_account(B["address"])
    need(int(da["Balance"]) > 20 * XRP and int(db["Balance"]) > 20 * XRP,
         f"both funded: A {int(da['Balance']) / XRP} XRP, B {int(db['Balance']) / XRP} XRP")

    p1 = pay(SDK, JS, A["seed"], A["address"], B["address"], 10 * XRP, "p1 SDK-signed A→B 10 XRP")
    p2 = pay(JS, SDK, B["seed"], B["address"], A["address"], 5 * XRP, "p2 xrpl.js-signed B→A 5 XRP")

    proof = {"when": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "network": "XRPLF AlphaNet", "network_id": NETWORK_ID,
             "server": si.get("build_version"), "rpc": RPC,
             "accounts": {"A_sdk": {k: A[k] for k in ("address", "public_key")},
                          "B_xrpljs": {k: B[k] for k in ("address", "public_key")}},
             "payments": [p1, p2]}
    with open(a.out, "w") as fh:
        json.dump(proof, fh, indent=1)
    print("\nPASS")
    for p in (p1, p2):
        print(f"{p['label']}: {p['hash']} (ledger {p['ledger_index']})\n  {p['explorer']}")


if __name__ == "__main__":
    main()
