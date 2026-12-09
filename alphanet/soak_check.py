#!/usr/bin/env python3
"""The soak's ten-minute check: AlphaNet's own answers against what our engine's listener recorded.

    python3 -I soak_check.py batch <out dir>     one pass (the soak runs it every 10 minutes)
    python3 -I soak_check.py final <out dir>     passes until every sampled transaction has its outcome

Every RPC request goes through the soak's proxy (`rpc_proxy.py`, PROXY below): one at a time, at least 2 s apart, and
answers that cannot change are served from its cache. A pass:
1. **Checkpoint.** The status feed (its `last_deploy`, generation, validator keys, amendments, health), `server_info`,
   and in the newest validated ledger B its `Amendments` object and its skip list (`LedgerHashes`: the hashes of the
   256 ledgers before B) plus B's own hash. Changes from the last pass are written as events.
2. **Ledgers.** Every ledger the engine's tally saw reach quorum since the last pass (the listener's `q` events) is held
   against the skip list (an older skip list when the batch reaches further back), and three of them, picked at random,
   also against `ledger` by index: the same hash, and AlphaNet calls the ledger validated.
3. **Transactions.** Every relayed transaction since the last pass is classified with AlphaNet's own definitions
   (`st_parse.py`: its type, its fields, its signing keys' algorithms, what the engine's codec knows of it), then judged
   by the engine's mempool (`pq_mempool_check`) against AlphaNet's state in the ledger the engine's tally had validated
   when the transaction arrived.
4. **Outcomes.** For the transactions sampled (below) whose `LastLedgerSequence` has passed, `tx` by hash within the
   ledgers it could have reached: applied (validated, with its result) or never (`searched_all`).
   Sample: every post-quantum-signed transaction and every PQKeySet / SetManifest; every transaction of a type the
   engine knows that it did not call Valid; of the rest, by the first 32 bits of the hash, RATE_KNOWN % of the known
   types the engine called Valid and RATE_UNKNOWN % of the types it does not know. A pass spends at most BUDGET upstream
   requests; what is left waits for the next pass.
"""
import json
import os
import random
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from st_parse import Defs, parse_tx  # noqa: E402

MODE, OUT = (sys.argv[1], sys.argv[2]) if __name__ == "__main__" else (None, None)
PROXY = os.environ.get("PROXY", "http://127.0.0.1:15999")
STATUS_URL = "https://alphanet.ws.xrplf.org/status/api/network"
CHECKER = os.environ.get("MEMPOOL_CHECK", os.path.expanduser("~/pq-work/alphanet-soak/bin/pq_mempool_check"))
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"
AMENDMENTS = "7DB0788C020F02780A673DC74757F23823FA3014C1866E72CC4CD8B226CD6EF4"
SKIP = "B4979A36CDC7F3D3D5C31A4EAE2AC7D7209DDA877588B9AFC66799692AB0D66B"
BUDGET = int(os.environ.get("BUDGET", "180"))
RATE_KNOWN = int(os.environ.get("RATE_KNOWN", "25"))
RATE_UNKNOWN = int(os.environ.get("RATE_UNKNOWN", "10"))
SPOT = 3
P = lambda *a: os.path.join(OUT, *a)  # noqa: E731


def jl_append(name, obj):
    with open(P(name), "a") as f:
        f.write(json.dumps(obj) + "\n")


def read_new(name, offset):
    """New complete lines of a JSON-lines file from byte `offset`; returns (objects, new offset)."""
    path = P(name)
    if not os.path.exists(path):
        return [], offset
    with open(path, "rb") as f:
        f.seek(offset)
        data = f.read()
    end = data.rfind(b"\n") + 1
    out = []
    for line in data[:end].splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            pass
    return out, offset + end


def rpc(method, **params):
    req = urllib.request.Request(PROXY, json.dumps({"method": method, "params": [params]}).encode(),
                                 {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=300)).get("result", {})


def proxy_stats():
    return json.load(urllib.request.urlopen(PROXY + "/stats", timeout=30))


def status_feed():
    req = urllib.request.Request(STATUS_URL, headers={"User-Agent": UA})
    return json.load(urllib.request.urlopen(req, timeout=40))


def sha512half(b):
    import hashlib
    return hashlib.sha512(b).hexdigest()[:64].upper()


def load_state():
    if os.path.exists(P("state.json")):
        return json.load(open(P("state.json")))
    return {"events_off": 0, "tx_off": 0, "pending_q": [], "passes": 0, "status_sig": None, "amendments": None,
            "build": None, "list_keys": None, "outcome_queue": [], "compared": 0, "agree": 0, "differ": 0,
            "spot": 0, "spot_agree": 0, "upstream_at_start": None, "status_requests": 0}


def save_state(s):
    tmp = P("state.json.tmp")
    json.dump(s, open(tmp, "w"))
    os.replace(tmp, P("state.json"))


def status_signature(st):
    net = st.get("network", {})
    nodes = sorted((n.get("name"), n.get("build_version"), n.get("validator_key")) for n in st.get("nodes", []))
    return json.dumps({"last_deploy": net.get("last_deploy"), "generation": net.get("generation"),
                       "genesis": net.get("genesis_ledger_hash"), "definitions_hash": net.get("definitions_hash"),
                       "validator_keys": net.get("validator_keys"), "amendments": sorted(net.get("amendments", {}).get("enabled", [])),
                       "nodes": nodes, "vl_expiration": net.get("vl", {}).get("expiration")}, sort_keys=True)


def checkpoint(s, log):
    row = {"pass": s["passes"], "unix": int(time.time())}
    # The status feed: a different host from the RPC; one request a pass.
    try:
        st = status_feed()
        s["status_requests"] += 1
        sig = status_signature(st)
        net = st.get("network", {})
        row["status"] = {"healthy": st.get("healthy"), "agreement": st.get("agreement"), "validated": st.get("validated_ledger"),
                         "generation": net.get("generation"), "last_deploy": (net.get("last_deploy") or {}).get("date"),
                         "deploy_sha": ((net.get("last_deploy") or {}).get("sha") or "")[:10],
                         "nodes": {n["name"]: n.get("server_state") for n in st.get("nodes", [])}}
        if sig != s["status_sig"]:
            name = f"status-{s['passes']:03d}.json"
            json.dump(st, open(P("status", name), "w"))
            if s["status_sig"] is not None:
                old, new = json.loads(s["status_sig"]), json.loads(sig)
                changed = sorted(k for k in new if new[k] != old.get(k))
                log.append({"k": "status_change", "changed": changed, "file": name})
                jl_append("findings.jsonl", {"pass": s["passes"], "unix": row["unix"], "what": "status feed changed", "fields": changed, "file": name})
            s["status_sig"] = sig
    except Exception as e:  # noqa: BLE001
        row["status_error"] = str(e)
    si = rpc("server_info").get("info", {})
    b = (si.get("validated_ledger") or {}).get("seq")
    row["server"] = {"build": si.get("build_version"), "state": si.get("server_state"), "peers": si.get("peers"),
                     "quorum": si.get("validation_quorum"), "complete": si.get("complete_ledgers"), "validated": b,
                     "load_factor": si.get("load_factor")}
    if s["build"] and si.get("build_version") != s["build"]:
        log.append({"k": "build_change", "was": s["build"], "now": si.get("build_version")})
        jl_append("findings.jsonl", {"pass": s["passes"], "unix": row["unix"], "what": "server build changed", "was": s["build"], "now": si.get("build_version")})
    s["build"] = si.get("build_version") or s["build"]
    if not b:
        row["error"] = "no validated ledger in server_info"
        return row, None, None
    am = rpc("ledger_entry", index=AMENDMENTS, ledger_index=b)
    enabled = sorted((am.get("node") or {}).get("Amendments") or [])
    majorities = (am.get("node") or {}).get("Majorities") or []
    row["amendments"] = {"enabled": len(enabled), "majorities": len(majorities),
                         "prev_txn_lgr_seq": (am.get("node") or {}).get("PreviousTxnLgrSeq")}
    if s["amendments"] is not None and enabled != s["amendments"]:
        added, removed = sorted(set(enabled) - set(s["amendments"])), sorted(set(s["amendments"]) - set(enabled))
        log.append({"k": "amendments_change", "added": added, "removed": removed})
        jl_append("findings.jsonl", {"pass": s["passes"], "unix": row["unix"], "what": "amendments changed", "added": added, "removed": removed})
    s["amendments"] = enabled
    sk = rpc("ledger_entry", index=SKIP, ledger_index=b)
    hashes = {}
    if sk.get("validated") is True and "node" in sk:
        last = sk["node"]["LastLedgerSequence"]
        hs = sk["node"]["Hashes"]
        for i, h in enumerate(hs):
            hashes[last - (len(hs) - 1 - i)] = h
        hashes[b] = sk.get("ledger_hash")
    row["skip_list"] = {"ledger": b, "covers": [min(hashes) if hashes else None, b]}
    return row, b, hashes


def compare_ledgers(s, b, hashes, qs):
    """Each q event against AlphaNet's hashes; returns rows, keeps later ones pending."""
    rows, pending = [], []
    need_older = sorted(q["s"] for q in qs if q["s"] < (min(hashes) if hashes else b + 1))
    extra = {}
    while need_older:
        lo = need_older[0]
        m = min(b, lo + 256)
        r = rpc("ledger_entry", index=SKIP, ledger_index=m)
        if r.get("validated") is True and "node" in r:
            last, hs = r["node"]["LastLedgerSequence"], r["node"]["Hashes"]
            for i, h in enumerate(hs):
                extra[last - (len(hs) - 1 - i)] = h
            extra[m] = r.get("ledger_hash")
        covered = [x for x in need_older if x in extra]
        if not covered:
            break  # history gone or no answer: left as no-answer below
        need_older = [x for x in need_older if x not in extra]
    for q in qs:
        seq = q["s"]
        if seq > b:
            pending.append(q)
            continue
        theirs = hashes.get(seq) or extra.get(seq)
        ok = theirs is not None and theirs.upper() == q["h"].upper()
        rows.append({"ledger_index": seq, "ours": q["h"], "rpc": theirs, "agree": ok, "via": "skip list",
                     "count_at_quorum": q.get("n"), "quorum": q.get("quorum"), "at_unix_ms": q.get("u")})
    for r in random.sample(rows, min(SPOT, len(rows))):
        led = rpc("ledger", ledger_index=r["ledger_index"])
        theirs = led.get("ledger_hash") or (led.get("ledger") or {}).get("ledger_hash")
        r["spot"] = {"rpc": theirs, "validated": led.get("validated"),
                     "agree": theirs is not None and theirs.upper() == r["ours"].upper() and led.get("validated") is True}
    return rows, pending


def sampled(c, verdict):
    """Which outcome tier a transaction falls in, or None (not looked up)."""
    h = int(c["hash"][:8], 16) % 100
    if c.get("pq_signed") or c.get("engine_pq_type"):
        return "A: post-quantum"
    if c.get("engine_type_known") and not c.get("engine_unknown_fields") and verdict not in ("Valid", None):
        return "B: known type, not Valid"
    if c.get("engine_type_known") and c.get("engine_unknown_fields"):
        return "C: known type, fields the engine does not know"
    if c.get("engine_type_known"):
        return "D: known type, Valid (sample)" if h < RATE_KNOWN else None
    return "E: type the engine does not know (sample)" if h < RATE_UNKNOWN else None


B58 = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"


def account_of(raw):
    """The classic address of a 20-byte account ID (for an account_tx request; never in a result file)."""
    if not raw:
        return None
    import hashlib
    body = b"\x00" + raw
    data = body + hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4]
    n, out = int.from_bytes(data, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return B58[0] * (len(data) - len(data.lstrip(b"\x00"))) + out


def account_bytes(blob, net):
    from st_parse import Reader, read_fields
    try:
        return read_fields(Reader(blob), net, "", {}).get("Account")
    except Exception:  # noqa: BLE001
        return None


def run_engine(reqs):
    if not reqs:
        return {}
    inp = "".join(json.dumps(r) + "\n" for r in reqs)
    env = {k: v for k, v in os.environ.items() if not k.startswith("XRPL_FEATURE_")}
    with open(P("engine-stderr.log"), "a") as err:
        p = subprocess.run([CHECKER, "--rpc", PROXY, "--network-id", "24100", "--profile", "alphanet"], input=inp,
                           capture_output=False, stdout=subprocess.PIPE, stderr=err, text=True, env=env, timeout=7200)
    out = {}
    for line in p.stdout.splitlines():
        try:
            o = json.loads(line)
        except ValueError:
            continue
        out[o.get("id")] = o
    return out


def one_pass(s, defs):
    net, eng = defs
    s["passes"] += 1
    log = []
    st0 = proxy_stats()
    if s["upstream_at_start"] is None:
        s["upstream_at_start"] = st0["upstream"]
    row, b, hashes = checkpoint(s, log)
    # Events from the listener since the last pass.
    evs, s["events_off"] = read_new("events.jsonl", s["events_off"])
    qs = s["pending_q"] + [e for e in evs if e.get("k") == "q"]
    other = [e for e in evs if e.get("k") not in ("q", "v")]
    for e in other:
        log.append(e)
    vals = [e for e in evs if e.get("k") == "v"]
    row["validations"] = len(vals)
    row["validations_not_valid"] = sum(1 for e in vals if e.get("o") != "Valid")
    if b:
        rows, s["pending_q"] = compare_ledgers(s, b, hashes, qs)
        for r in rows:
            jl_append("ledgers.jsonl", r)
        s["compared"] += len(rows)
        s["agree"] += sum(r["agree"] for r in rows)
        s["differ"] += sum(1 for r in rows if r["rpc"] is not None and not r["agree"])
        sp = [r for r in rows if "spot" in r]
        s["spot"] += len(sp)
        s["spot_agree"] += sum(r["spot"]["agree"] for r in sp)
        row["ledgers"] = {"compared": len(rows), "agree": sum(r["agree"] for r in rows), "pending": len(s["pending_q"]),
                          "first": rows[0]["ledger_index"] if rows else None, "last": rows[-1]["ledger_index"] if rows else None,
                          "spot": len(sp), "spot_agree": sum(r["spot"]["agree"] for r in sp)}
        for r in rows:
            if not r["agree"]:
                jl_append("findings.jsonl", {"pass": s["passes"], "what": "ledger hash disagreement or no answer", "row": r})
    # New transactions: classify, judge, queue for outcomes.
    txs, s["tx_off"] = read_new("tx.jsonl", s["tx_off"])
    reqs, classes = [], {}
    for t in txs:
        blob = bytes.fromhex(t["blob"])
        c = parse_tx(blob, net, eng)
        c["_account"] = account_bytes(blob, net)
        c.update({"hash": t["hash"], "n": t["n"], "at_ms": t["at_ms"], "unix_ms": t["unix_ms"], "validated_seq": t.get("validated_seq"),
                  "status": t.get("status"), "deferred": t.get("deferred")})
        classes[t["hash"]] = c
        if t.get("validated_seq"):
            reqs.append({"id": t["hash"], "blob": t["blob"], "ledgers": [t["validated_seq"]]})
    verdicts = run_engine(reqs)
    for h, c in classes.items():
        v = verdicts.get(h)
        chk = (v or {}).get("checks", [{}])[0] if v else {}
        c["engine"] = {"verdict": chk.get("verdict"), "reason": chk.get("reason"), "ledger_index": chk.get("ledger_index"),
                       "state_reads": len(chk.get("state_reads") or []), "error": chk.get("error") or (v or {}).get("error")}
        if v:
            jl_append("engine.jsonl", v)
        tier = sampled(c, c["engine"]["verdict"])
        c["tier"] = tier
        account = account_of(c.pop("_account", None))
        jl_append("classified.jsonl", c)
        if tier:
            s["outcome_queue"].append({"hash": h, "tier": tier, "from": max(1, (c["validated_seq"] or b or 1) - 10),
                                       "lls": c.get("last_ledger_sequence"), "tries": 0, "account": account})
    row["transactions"] = {"new": len(txs), "judged": sum(1 for c in classes.values() if c["engine"]["verdict"]),
                           "queued_for_outcome": sum(1 for c in classes.values() if c["tier"])}
    # Outcomes, in tier order, within the pass's budget.
    used = proxy_stats()["upstream"] - st0["upstream"]
    left, done = [], 0
    order = sorted(s["outcome_queue"], key=lambda q: (q["tier"], q["from"]))
    for q in order:
        due = b and ((q["lls"] is not None and q["lls"] < b - 1) or (q["lls"] is None and q["from"] + 70 < b))
        if not due or used >= BUDGET:
            left.append(q)
            continue
        hi = min(b, q["lls"] if q["lls"] is not None else q["from"] + 999, q["from"] + 999)
        r = rpc("tx", transaction=q["hash"], binary=False, min_ledger=q["from"], max_ledger=hi)
        used = proxy_stats()["upstream"] - st0["upstream"]
        q["tries"] += 1
        if r.get("validated") is True:
            meta = r.get("meta") or {}
            res = {"outcome": "applied", "result": meta.get("TransactionResult"), "ledger_index": r.get("ledger_index"),
                   "type": r.get("TransactionType")}
        elif r.get("error") == "txnNotFound" and r.get("searched_all") is True:
            res = {"outcome": "never", "searched": [q["from"], hi], "by": "tx searched_all"}
        elif r.get("error") == "txnNotFound" and q.get("account"):
            # AlphaNet's `tx` does not say `searched_all` (seen 12-09 even inside its complete ledgers): the account's own
            # transactions over the same ledgers decide. The account is kept only while the lookup waits (state.json, in
            # the raw evidence) and never written to a result file.
            a = rpc("account_tx", account=q["account"], ledger_index_min=q["from"], ledger_index_max=hi, binary=False, limit=400)
            used = proxy_stats()["upstream"] - st0["upstream"]
            hs = {(t.get("hash") or (t.get("tx") or {}).get("hash") or (t.get("tx_json") or {}).get("hash") or "").upper()
                  for t in a.get("transactions") or []}
            if a.get("error") or a.get("marker"):
                if q["tries"] < 6:
                    left.append(q)
                    continue
                res = {"outcome": "unknown", "error": a.get("error") or "account_tx has more pages"}
            elif q["hash"] in hs:
                res = {"outcome": "unknown", "error": "account_tx lists it but tx did not find it"}
            else:
                res = {"outcome": "never", "searched": [q["from"], hi], "by": "account_tx",
                       "account_transactions_in_range": len(hs)}
        elif q["tries"] < 6:
            left.append(q)
            continue
        else:
            res = {"outcome": "unknown", "error": r.get("error"), "searched_all": r.get("searched_all")}
        jl_append("outcomes.jsonl", {"hash": q["hash"], "tier": q["tier"], **res})
        done += 1
    s["outcome_queue"] = left
    row["outcomes"] = {"looked_up": done, "waiting": len(left)}
    st1 = proxy_stats()
    row["upstream_this_pass"] = st1["upstream"] - st0["upstream"]
    row["upstream_total"] = st1["upstream"] - s["upstream_at_start"]
    row["upstream_per_s_overall"] = st1.get("upstream_per_s")
    row["events"] = log
    jl_append("checkpoints.jsonl", row)
    return row


def main():
    os.makedirs(P("status"), exist_ok=True)
    net = Defs(json.load(open(P("server_definitions.json")))["result"])
    eng = Defs(json.load(open(P("engine_definitions.json"))))
    s = load_state()
    if MODE == "batch":
        row = one_pass(s, (net, eng))
        save_state(s)
        lg = row.get("ledgers", {})
        print(f"pass {s['passes']}: ledgers {lg.get('compared')} compared, {lg.get('agree')} agree (spot {lg.get('spot_agree')}/{lg.get('spot')}); "
              f"total {s['agree']}/{s['compared']}; txs {row['transactions']}; outcomes {row['outcomes']}; "
              f"upstream {row['upstream_this_pass']} this pass, {row['upstream_total']} total; events {[e.get('k') for e in row['events']]}", flush=True)
    elif MODE == "final":
        for _ in range(int(os.environ.get("FINAL_PASSES", "12"))):
            row = one_pass(s, (net, eng))
            save_state(s)
            print(f"final pass {s['passes']}: outcomes {row['outcomes']}, ledgers pending {len(s['pending_q'])}, upstream {row['upstream_this_pass']}", flush=True)
            if not s["outcome_queue"] and not s["pending_q"]:
                break
            time.sleep(int(os.environ.get("FINAL_WAIT", "120")))


if __name__ == "__main__":
    main()
