#!/usr/bin/env python3
"""Proof P4, the referee: a standalone xrpld of XRPLF `xrplf/quantum` judges the SDK, and the SDK judges xrpld.

Runs on the build machine against an xrpld already started standalone and offline (see run.sh), at 127.0.0.1 only.
The SDK side is the `pq_referee` example (crates/xrpl-core/examples/pq_referee.rs, feature `pq`).

  python3 -I referee.py --rpc http://127.0.0.1:15905 --tool <pq_referee> --out <transcript.json>

Checks
  0  Quantum is enabled in the referee's ledger (`feature`).
  a  The genesis account funds a dilithium account the SDK made from a random seed.
  b  The SDK signs a Payment from it (hedged ML-DSA-44); xrpld: tesSUCCESS, validated, right balances.
  c  A second SDK payment: a copy with one signature byte flipped is submitted first and must be refused,
     then the genuine one must succeed.
  d  xrpld signs (`sign`, key_type dilithium, a seed from `wallet_propose`): the SDK derives the same account
     and key from that seed, decodes the blob and verifies the signature; the blob is then applied too.
  e  Multisign: a SignerList with one dilithium signer (the SDK's account); the SDK signs as that signer;
     xrpld's `submit_multisigned` must accept it.

It stops at the first failed expectation and writes the transcript up to that point. Expected results are fixed
here, before the run. The keys are throwaway test keys on a throwaway standalone ledger.
"""
import argparse, json, shlex, subprocess, sys, time, urllib.request

GENESIS = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
GENESIS_SECRET = "snoPBrXtMeMyMHUVTgbuqAfg1SUTb"  # push-guard: allow (public test vector) the well-known standalone genesis seed ("masterpassphrase")
QUANTUM_ID = "8BDE7A46A94C208C968B694659D99F89D5552A1F89F1879B7315AF2ADB3F390B"
XRP = 1_000_000

log = []          # every request/response, in order
checks = []       # (id, description, verdict, detail)


class Fail(Exception):
    pass


def rpc(step, method, params, rpc_url):
    body = json.dumps({"method": method, "params": [params]}).encode()
    req = urllib.request.Request(rpc_url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        resp = json.load(r)
    log.append({"step": step, "kind": "xrpld", "method": method, "request": params, "response": resp.get("result", resp)})
    return resp.get("result", resp)


def sdk(step, tool, *args, label=None):
    """Runs a signing tool (the SDK's pq_referee, or xrpljs_tool.cjs; `tool` may be "node /path/x.cjs")."""
    label = label or LABELS[0]
    p = subprocess.run([*shlex.split(tool), *args], capture_output=True, text=True, timeout=120)
    out = json.loads(p.stdout) if p.stdout.strip() else {"error": p.stderr}
    log.append({"step": step, "kind": label, "command": [label, *args], "exit": p.returncode, "output": out})
    if p.returncode != 0:
        raise Fail(f"{step}: {label} tool failed: {out}")
    return out


LABELS = ["SDK", None]   # the tool under test, and the cross-check tool (set from --label/--label2)


def expect(step, cond, what):
    log.append({"step": step, "kind": "expect", "what": what, "ok": bool(cond)})
    if not cond:
        raise Fail(f"{step}: expected {what}")


def check(cid, desc, detail):
    checks.append({"id": cid, "check": desc, "verdict": "PASS", "detail": detail})


def balance(step, rpc_url, account):
    r = rpc(step, "account_info", {"account": account, "ledger_index": "validated"}, rpc_url)
    d = r["account_data"]
    return int(d["Balance"]), d["Sequence"]


def accept(step, rpc_url):
    r = rpc(step, "ledger_accept", {}, rpc_url)
    expect(step, r.get("status") == "success", "ledger_accept success")
    return r["ledger_current_index"]


def tx_validated(step, rpc_url, h):
    r = rpc(step, "tx", {"transaction": h, "binary": False}, rpc_url)
    expect(step, r.get("validated") is True, f"tx {h} validated")
    res = r["meta"]["TransactionResult"]
    expect(step, res == "tesSUCCESS", f"tx {h} meta TransactionResult tesSUCCESS (got {res})")
    rb = rpc(step, "tx", {"transaction": h, "binary": True}, rpc_url)
    return r, rb["tx_blob"] if "tx_blob" in rb else rb.get("tx")


def fund(step, rpc_url, dest, drops):
    r = rpc(step, "submit", {"secret": GENESIS_SECRET, "tx_json": {
        "TransactionType": "Payment", "Account": GENESIS, "Destination": dest, "Amount": str(drops)}}, rpc_url)
    expect(step, r.get("engine_result") == "tesSUCCESS", f"funding {dest}: tesSUCCESS (got {r.get('engine_result')})")
    accept(step, rpc_url)
    tx_validated(step, rpc_url, r["tx_json"]["hash"])
    return r


def flip_signature_byte(blob_hex, sig_hex, at=1000):
    i = blob_hex.find(sig_hex)
    if i < 0:
        raise Fail("signature not found in blob")
    pos = i + 2 * at
    b = int(blob_hex[pos:pos + 2], 16) ^ 0x01
    return blob_hex[:pos] + f"{b:02X}" + blob_hex[pos + 2:], at


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc", default="http://127.0.0.1:15905")
    ap.add_argument("--tool", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--label", default="SDK", help="name of --tool in the report (e.g. xrpl.js)")
    ap.add_argument("--tool2", help="optional second tool for check x (cross-check: derive, verify, sign both ways)")
    ap.add_argument("--label2", default="xrpl.js")
    a = ap.parse_args()
    LABELS[:] = [a.label, a.label2]
    U, T = a.rpc, a.tool
    ok = True
    try:
        # ---- 0. the referee itself
        si = rpc("0", "server_info", {}, U)["info"]
        expect("0", si.get("peers", 0) == 0, "0 peers")
        f = rpc("0", "feature", {"feature": "Quantum"}, U)
        q = f.get(QUANTUM_ID) or next(iter(v for k, v in f.items() if isinstance(v, dict) and v.get("name") == "Quantum"), {})
        expect("0", q.get("enabled") is True, "feature Quantum enabled: true")
        check("0", "Quantum enabled on the standalone referee", f"feature → {QUANTUM_ID} enabled:{q.get('enabled')}, "
              f"supported:{q.get('supported')}; build_version {si.get('build_version')}; peers {si.get('peers')}")
        st = rpc("0", "server_state", {}, U)["state"]["validated_ledger"]
        base_fee, reserve = int(st["base_fee"]), int(st["reserve_base"])

        # ---- a. fund a fresh dilithium account the SDK made from a random seed
        A = sdk("a", T, "keygen")
        expect("a", A["public_key_len"] == 1312, "SDK dilithium public key is 1312 bytes")
        wp = rpc("a", "wallet_propose", {"seed": A["seed"], "key_type": "dilithium"}, U)
        expect("a", wp["account_id"] == A["address"], "xrpld derives the SDK's address from the SDK's seed")
        expect("a", wp["public_key_hex"].upper() == A["public_key"], "xrpld derives the SDK's 1312-byte public key")
        r = fund("a", U, A["address"], 1000 * XRP)
        bal_a, seq_a = balance("a", U, A["address"])
        expect("a", bal_a == 1000 * XRP, "dilithium account holds 1000 XRP")
        check("a", "Genesis (secp256k1) funds a dilithium account made by the SDK from a random seed",
              f"{A['address']}: funding {r['tx_json']['hash']} tesSUCCESS, validated; balance {bal_a} drops; "
              f"xrpld wallet_propose(seed, dilithium) gives the same address and key")

        # ---- b. the SDK signs a Payment from the dilithium account
        D = sdk("b", T, "keygen")   # destination: another fresh SDK account
        amt1 = 100 * XRP
        tx1 = {"TransactionType": "Payment", "Account": A["address"], "Destination": D["address"],
               "Amount": str(amt1), "Fee": str(base_fee + 2), "Sequence": seq_a, "Flags": 0}
        s1 = sdk("b", T, "sign", A["seed"], json.dumps(tx1))
        expect("b", s1["self_verify"] and s1["signature_len"] == 2420, "SDK self-verifies a 2420-byte signature")
        r1 = rpc("b", "submit", {"tx_blob": s1["tx_blob"]}, U)
        expect("b", r1.get("engine_result") == "tesSUCCESS", f"engine_result tesSUCCESS (got {r1.get('engine_result')}: {r1.get('engine_result_message') or r1.get('error_exception') or r1.get('error')})")
        expect("b", r1["tx_json"]["hash"] == s1["hash"], "xrpld's tx hash = the SDK's")
        accept("b", U)
        _, blob1 = tx_validated("b", U, s1["hash"])
        expect("b", blob1.upper() == s1["tx_blob"], "the ledger holds the SDK's exact blob")
        bal_a1, seq_a1 = balance("b", U, A["address"])
        bal_d1, _ = balance("b", U, D["address"])
        expect("b", bal_a1 == bal_a - amt1 - (base_fee + 2), "sender balance = before - amount - fee")
        expect("b", bal_d1 == amt1, "destination balance = amount")
        expect("b", seq_a1 == seq_a + 1, "sender Sequence advanced by 1")
        check("b", "SDK-signed dilithium Payment accepted and validated",
              f"submit → {r1['engine_result']}; hash {s1['hash']}; validated in a closed ledger, meta tesSUCCESS; "
              f"balances {bal_a}→{bal_a1} (−{amt1}−{base_fee + 2}), dest 0→{bal_d1}")

        # ---- c. a second SDK payment; its tampered copy first, then the genuine one
        amt2 = 5 * XRP
        tx2 = dict(tx1, Amount=str(amt2), Sequence=seq_a1)
        s2 = sdk("c", T, "sign", A["seed"], json.dumps(tx2))
        bad_blob, at = flip_signature_byte(s2["tx_blob"], s2["tx_json"]["TxnSignature"])
        vbad = sdk("c", T, "verify", bad_blob)
        expect("c", vbad["verify"] is False, "the SDK itself rejects the tampered copy")
        rbad = rpc("c", "submit", {"tx_blob": bad_blob}, U)
        bad_verdict = rbad.get("engine_result") or rbad.get("error")
        expect("c", rbad.get("engine_result") != "tesSUCCESS" and rbad.get("applied") is not True,
               f"tampered copy refused (got {json.dumps(rbad)[:400]})")
        _, seq_after_bad = balance("c", U, A["address"])
        accept("c", U)
        bal_a_bad, seq_after_bad2 = balance("c", U, A["address"])
        expect("c", seq_after_bad2 == seq_a1 and bal_a_bad == bal_a1, "tampered copy changed nothing (Sequence, balance)")
        r2 = rpc("c", "submit", {"tx_blob": s2["tx_blob"]}, U)
        expect("c", r2.get("engine_result") == "tesSUCCESS", f"genuine 2nd payment tesSUCCESS (got {r2.get('engine_result')})")
        accept("c", U)
        tx_validated("c", U, s2["hash"])
        bal_a2, seq_a2 = balance("c", U, A["address"])
        bal_d2, _ = balance("c", U, D["address"])
        expect("c", bal_a2 == bal_a1 - amt2 - (base_fee + 2) and bal_d2 == bal_d1 + amt2, "balances after 2nd payment")
        check("c", "Second SDK payment accepted; a copy with one signature byte flipped refused",
              f"tampered (signature byte {at} XOR 0x01) → {bad_verdict}: "
              f"{rbad.get('error_exception') or rbad.get('engine_result_message') or rbad.get('error_message')}; "
              f"SDK verify of it: false; genuine → {r2['engine_result']}, validated, hash {s2['hash']}")

        # ---- d. xrpld signs; the SDK verifies
        wpe = rpc("d", "wallet_propose", {"key_type": "dilithium"}, U)
        E = sdk("d", T, "derive", wpe["master_seed"])
        expect("d", E["address"] == wpe["account_id"], "SDK derives xrpld's address from xrpld's seed")
        expect("d", E["public_key"] == wpe["public_key_hex"].upper(), "SDK derives xrpld's 1312-byte public key")
        fund("d", U, E["address"], 1000 * XRP)
        _, seq_e = balance("d", U, E["address"])
        tx3 = {"TransactionType": "Payment", "Account": E["address"], "Destination": D["address"],
               "Amount": str(7 * XRP), "Fee": str(base_fee + 2), "Sequence": seq_e, "Flags": 0}
        r3 = rpc("d", "sign", {"tx_json": tx3, "seed": wpe["master_seed"], "key_type": "dilithium"}, U)
        expect("d", "tx_blob" in r3, f"xrpld sign returns a blob (got {json.dumps(r3)[:300]})")
        v3 = sdk("d", T, "verify", r3["tx_blob"])
        expect("d", v3["verify"] is True, "SDK verifies xrpld's dilithium signature")
        expect("d", v3["is_dilithium_key"] and v3["tx_json"]["SigningPubKey"] == E["public_key"], "blob's key = the SDK-derived key")
        expect("d", v3["reencodes_to_same_blob"], "SDK decode → encode reproduces xrpld's blob")
        expect("d", v3["hash"] == r3["tx_json"]["hash"], "SDK's tx hash = xrpld's")
        bad3, _ = flip_signature_byte(r3["tx_blob"], r3["tx_json"]["TxnSignature"])
        v3bad = sdk("d", T, "verify", bad3)
        expect("d", v3bad["verify"] is False, "SDK rejects xrpld's blob with one signature byte flipped")
        r3s = rpc("d", "submit", {"tx_blob": r3["tx_blob"]}, U)
        expect("d", r3s.get("engine_result") == "tesSUCCESS", "xrpld's own dilithium blob applies")
        accept("d", U)
        tx_validated("d", U, r3["tx_json"]["hash"])
        check("d", "xrpld-signed dilithium Payment verified by the SDK",
              f"wallet_propose(dilithium) seed → SDK derives {E['address']} and the same key; "
              f"xrpld sign → SDK decode/verify true, re-encodes byte-exact, same hash {v3['hash']}; "
              f"flipped byte → SDK verify false; blob then submitted → tesSUCCESS, validated")

        # ---- e. multisign with one dilithium signer
        wpm = rpc("e", "wallet_propose", {"key_type": "secp256k1"}, U)
        M = wpm["account_id"]
        fund("e", U, M, 1000 * XRP)
        rs = rpc("e", "submit", {"secret": wpm["master_seed"], "tx_json": {
            "TransactionType": "SignerListSet", "Account": M, "SignerQuorum": 1,
            "SignerEntries": [{"SignerEntry": {"Account": A["address"], "SignerWeight": 1}}]}}, U)
        expect("e", rs.get("engine_result") == "tesSUCCESS", f"SignerListSet tesSUCCESS (got {rs.get('engine_result')})")
        accept("e", U)
        tx_validated("e", U, rs["tx_json"]["hash"])
        bal_m, seq_m = balance("e", U, M)
        fee_ms = base_fee * 2 + 4
        tx4 = {"TransactionType": "Payment", "Account": M, "Destination": D["address"], "Amount": str(3 * XRP),
               "Fee": str(fee_ms), "Sequence": seq_m, "Flags": 0, "SigningPubKey": ""}
        sg = sdk("e", T, "msign", A["seed"], json.dumps(tx4))
        tx4m = dict(tx4, Signers=[sg])
        r4 = rpc("e", "submit_multisigned", {"tx_json": tx4m}, U)
        expect("e", r4.get("engine_result") == "tesSUCCESS", f"submit_multisigned tesSUCCESS (got {json.dumps(r4)[:400]})")
        accept("e", U)
        _, blob4 = tx_validated("e", U, r4["tx_json"]["hash"])
        v4 = sdk("e", T, "verify", blob4)
        expect("e", v4["verify"] is True, "SDK verifies the multisigned blob from the ledger")
        bal_m2, _ = balance("e", U, M)
        expect("e", bal_m2 == bal_m - 3 * XRP - fee_ms, "multisig account balance")
        check("e", "Multisigned Payment with one dilithium signer (SDK) accepted",
              f"{M} SignerList [{A['address']} weight 1, quorum 1]; submit_multisigned → {r4['engine_result']}, "
              f"validated, hash {r4['tx_json']['hash']}; SDK verifies the ledger's blob")

        # ---- x. cross-check against a second implementation, both ways (only with --tool2)
        if a.tool2:
            T2, L2 = a.tool2, a.label2
            X = sdk("x", T2, "derive", A["seed"], label=L2)
            expect("x", X["address"] == A["address"] and X["public_key"] == A["public_key"],
                   f"{L2} derives the same address and 1312-byte key from SDK's seed")
            vx = sdk("x", T2, "verify", s1["tx_blob"], label=L2)
            expect("x", vx["verify"] is True and vx["reencodes_to_same_blob"] and vx["hash"] == s1["hash"],
                   f"{L2} verifies SDK's signed payment from check b, re-encodes it byte-exact, same hash")
            vxb = sdk("x", T2, "verify", bad_blob, label=L2)
            expect("x", vxb["verify"] is False, f"{L2} rejects the tampered copy from check c")
            vx4 = sdk("x", T2, "verify", blob4, label=L2)
            expect("x", vx4["verify"] is True, f"{L2} verifies the multisigned blob from check e")
            _, seq_ax = balance("x", U, A["address"])
            tx5 = dict(tx1, Amount=str(2 * XRP), Sequence=seq_ax)
            s5 = sdk("x", T2, "sign", A["seed"], json.dumps(tx5), label=L2)
            v5 = sdk("x", T, "verify", s5["tx_blob"])
            expect("x", v5["verify"] is True and v5["reencodes_to_same_blob"] and v5["hash"] == s5["hash"],
                   f"SDK verifies {L2}'s signed payment, re-encodes it byte-exact, same hash")
            r5 = rpc("x", "submit", {"tx_blob": s5["tx_blob"]}, U)
            expect("x", r5.get("engine_result") == "tesSUCCESS", f"{L2}-signed payment tesSUCCESS (got {r5.get('engine_result')})")
            accept("x", U)
            tx_validated("x", U, s5["hash"])
            check("x", f"SDK and {L2} agree both ways on the same dilithium account",
                  f"{L2} derives {A['address']} and the same key from SDK's seed; {L2} verifies SDK's payment (b) and "
                  f"multisign (e), rejects the tampered copy (c); SDK verifies {L2}'s payment {s5['hash']}, "
                  f"which xrpld then applies: {r5['engine_result']}, validated")
    except Fail as e:
        ok = False
        checks.append({"id": "STOP", "check": "stopped", "verdict": "FAIL", "detail": str(e)})
    except Exception as e:  # noqa: BLE001
        ok = False
        checks.append({"id": "STOP", "check": "error", "verdict": "FAIL", "detail": f"{type(e).__name__}: {e}"})
    with open(a.out, "w") as fh:
        json.dump({"when": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "ok": ok, "checks": checks, "log": log}, fh, indent=1)
    if LABELS[0] != "SDK":   # the tool under test is not the SDK: name it in the report
        for c in checks:
            if c["id"] != "x":
                c["check"], c["detail"] = (c[k].replace("SDK", LABELS[0]) for k in ("check", "detail"))
    for c in checks:
        print(f"{c['id']:5} {c['verdict']:4} {c['check']}\n      {c['detail']}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
