#!/usr/bin/env python3
"""GAP B (2026-12-17): validators on ML-DSA-65 and SLH-DSA, xrpld 5f17c29 against the engine.

The engine doc validators-mldsa65-slhdsa-2026-12-17.md holds the design (its §2) and the expected results (its §3),
written before the first validator started. three.sh (mode vk) runs this in three steps:

  keys     On a key server (a standalone xrpld with no peers, logging at warning, so no RPC call is logged):
           - validation_create for ml-dsa-65, with a seed and without (expected: badKeyType);
           - validation_create for sphincs, with each validator's master seed and signing seed.
           Our SDK (pq_referee vl-sign) signs each SLH-DSA manifest (sequence 1) from the same two seeds. The step checks
           that the SDK's keys equal xrpld's and that no seed or secret reached the key server's logs. Then it writes
           each token (mode 600) as XRPLF's validator-keys tool writes one: the manifest, and the signing secret from
           validation_create. The seeds are drawn here (pq_referee uov-keygen), held in memory and never written.
  watch    Samples server_info on n1-n3 every second.
  collect  Writes the record:
           - the keys (public parts only);
           - the ML-DSA-65 attempts;
           - the network, its ledgers and the watch;
           - the listener's verdicts and message sizes;
           - each row against the expected results.
           Paths are cut to file names.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import statistics
import subprocess
import sys
import time
import urllib.request

RIPPLE_EPOCH = 946_684_800
B58 = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
NODE_PUBLIC, NODE_PRIVATE = 0x1C, 0x20
PORTS = {"kg": 15924, "n1": 15921, "n2": 15922, "n3": 15923}


# ---- helpers ---------------------------------------------------------------------------------------------------
def b58encode(version, body):
    raw = bytes([version]) + body
    raw += hashlib.sha256(hashlib.sha256(raw).digest()).digest()[:4]
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "r" * (len(raw) - len(raw.lstrip(b"\0"))) + out


def b58decode(text, version):
    n = 0
    for c in text:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    raw = b"\0" * (len(text) - len(text.lstrip("r"))) + raw
    body, check = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] != check or body[0] != version:
        raise SystemExit("STOP: a base58 key did not decode")
    return body[1:]


def manifest_fields(b):
    """A manifest's fields, by (type, field): UInt16, UInt32 and VL only, as a manifest has."""
    i, out = 0, {}
    while i < len(b):
        t, f = b[i] >> 4, b[i] & 15
        i += 1
        if t == 0:
            t, i = b[i], i + 1
        if f == 0:
            f, i = b[i], i + 1
        if t in (1, 2):
            n = 2 if t == 1 else 4
        elif t == 7:
            n0, i = b[i], i + 1
            if n0 <= 192:
                n = n0
            elif n0 <= 240:
                n, i = 193 + ((n0 - 193) << 8) + b[i], i + 1
            else:
                n, i = 12481 + ((n0 - 241) << 16) + (b[i] << 8) + b[i + 1], i + 2
        else:
            raise ValueError(f"field type {t}")
        out[(t, f)] = b[i:i + n]
        i += n
    return out


def tool(ref, *args, ok=True):
    p = subprocess.run([ref, *args], capture_output=True, text=True, timeout=600)
    try:
        out = json.loads(p.stdout) if p.stdout.strip() else {}
    except ValueError:
        out = {}
    if ok and p.returncode != 0:
        raise SystemExit(f"STOP: pq_referee {args[0]} failed: {(out.get('error') or p.stderr)[:300]}")
    return p.returncode, out


def rpc(port, method, timeout=20, **params):
    body = json.dumps({"method": method, "params": [params] if params else [{}]}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}", data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)["result"]


def scrub(text):
    """Paths cut to file names; the host name out."""
    text = re.sub(r"/(?:home|tmp|tank)/[^\s\"',]*/([^/\s\"',]+)", r"…/\1", text)
    return re.sub(r'"hostid"\s*:\s*"[^"]*"', '"hostid": "…"', text)


def short(hexkey):
    return hexkey[:16] + "…"


def write_private(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)


# ---- keys ------------------------------------------------------------------------------------------------------
def keys(a):
    os.makedirs(a.keys, mode=0o700, exist_ok=True)
    port = PORTS["kg"]
    secrets = []  # every seed and secret this step handled, to look for in the key server's logs

    def seed():
        s = tool(a.ref, "uov-keygen")[1]["seed"]
        secrets.append(s)
        return s

    def refused(params):
        r = rpc(port, "validation_create", **params)
        # Only these fields: an error reply echoes the request, seed and all.
        return {k: r.get(k) for k in ("status", "error", "error_code", "error_message")}

    m65 = {"no_seed": refused({"key_type": "ml-dsa-65"}), "with_seed": refused({"key_type": "ml-dsa-65", "secret": seed()})}
    print(f"  validation_create ml-dsa-65, no seed: {m65['no_seed']}", flush=True)
    print(f"  validation_create ml-dsa-65, a seed:  {m65['with_seed']}", flush=True)

    pub, hexes = [], []
    now = int(time.time()) - RIPPLE_EPOCH
    for n in (1, 2, 3):
        ms, ss = seed(), seed()
        t0 = time.time()
        _, ans = tool(a.ref, "vl-sign", ms, "sphincs", ss, "sphincs", "1",
                      json.dumps({"sequence": 1, "expiration": now + 86400, "validators": []}))
        sign_ms = int((time.time() - t0) * 1000)
        m_b64 = ans["vl"]["manifest"]
        m = base64.b64decode(m_b64)
        fl = manifest_fields(m)
        mk, sk = fl[(7, 1)], fl[(7, 3)]
        msig, sig = fl.get((7, 18), b""), fl.get((7, 6), b"")
        seq = int.from_bytes(fl.get((2, 4), b"\0\0\0\0"), "big")
        xm = rpc(port, "validation_create", secret=ms, key_type="sphincs")
        xs = rpc(port, "validation_create", secret=ss, key_type="sphincs")
        if xm.get("status") != "success" or xs.get("status") != "success":
            raise SystemExit(f"STOP: validation_create sphincs: {xm.get('error')} {xs.get('error')}")
        x_master = b58decode(xm["validation_public_key"], NODE_PUBLIC)
        x_signing = b58decode(xs["validation_public_key"], NODE_PUBLIC)
        priv = b58decode(xs["validation_private_key"], NODE_PRIVATE)
        secrets += [xm["validation_private_key"], xs["validation_private_key"], priv.hex(), priv.hex().upper()]
        del xm, xs
        token = base64.b64encode(json.dumps({"manifest": m_b64, "validation_secret_key": priv.hex().upper()},
                                            separators=(",", ":")).encode()).decode()
        del priv
        vpk = b58encode(NODE_PUBLIC, mk)
        D = os.path.join(a.keys, f"v{n}")
        os.makedirs(D, mode=0o700, exist_ok=True)
        lines = "\n".join(token[i:i + 72] for i in range(0, len(token), 72))
        write_private(os.path.join(D, "token.txt"),
                      f"validator public key: {vpk}\n\n[validator_token]\n{lines}\n\n")
        row = {"name": f"n{n}", "validator_public_key": vpk, "master_key": mk.hex().upper(), "master_key_len": len(mk),
               "master_key_first_byte": mk[:1].hex().upper(), "signing_key": sk.hex().upper(),
               "signing_key_len": len(sk), "manifest_sequence": seq, "manifest_len": len(m),
               "master_signature_len": len(msig), "signing_signature_len": len(sig),
               "sdk_master_equals_xrpld": mk == x_master, "sdk_signing_equals_xrpld": sk == x_signing,
               "token_secret_bytes": 64, "sdk_sign_ms": sign_ms,
               "manifest_sha256": hashlib.sha256(m).hexdigest()}
        pub.append(row)
        hexes.append(m.hex().upper())
        print(f"  n{n}: {vpk[:10]}…, master {len(mk)} B ({row['master_key_first_byte']}), signing key {len(sk)} B, "
              f"master signature {len(msig):,} B, signing signature {len(sig):,} B, manifest {len(m):,} B; "
              f"SDK = xrpld: master {row['sdk_master_equals_xrpld']}, signing {row['sdk_signing_equals_xrpld']}",
              flush=True)

    with open(os.path.join(a.keys, "public.json"), "w") as fh:
        json.dump(pub, fh, indent=1)
    with open(os.path.join(a.keys, "manifests.hex"), "w") as fh:
        fh.write("".join(h + "\n" for h in hexes))
    # The key server's logs: none of the strings this step handled may be in them.
    found = 0
    for f in ("debug.log", "stdout.log"):
        p = os.path.join(a.run0, "kg", f)
        if os.path.exists(p):
            text = open(p, errors="replace").read()
            found += sum(text.count(s) for s in secrets)
    summary = {"validation_create_ml_dsa_65": m65, "key_server_log_check": {"strings": len(secrets), "found": found}}
    with open(os.path.join(a.keys, "keys-summary.json"), "w") as fh:
        json.dump(summary, fh, indent=1)
    secrets.clear()
    print(f"  the key server's logs: {summary['key_server_log_check']}", flush=True)
    if found:
        raise SystemExit("STOP: a seed or secret reached the key server's logs")


# ---- watch -----------------------------------------------------------------------------------------------------
def watch(a):
    samples, t0 = [], time.time()
    while time.time() - t0 < a.secs and not os.path.exists(a.stop_file or "/nonexistent"):
        tick = time.time()
        for n in ("n1", "n2", "n3"):
            try:
                i = rpc(PORTS[n], "server_info", timeout=3)["info"]
                v = i.get("validated_ledger") or {}
                lc = i.get("last_close") or {}
                samples.append({"t": round(tick - t0, 2), "n": n, "state": i.get("server_state"),
                                "peers": i.get("peers"), "validated": v.get("seq"), "hash": (v.get("hash") or "")[:16],
                                "converge_s": lc.get("converge_time_s"), "proposers": lc.get("proposers"),
                                "load_factor": i.get("load_factor")})
            except Exception as e:  # noqa: BLE001 - a missed sample is recorded, not fatal
                samples.append({"t": round(tick - t0, 2), "n": n, "error": type(e).__name__})
        time.sleep(max(0.0, 1.0 - (time.time() - tick)))
    with open(a.out_file, "w") as fh:
        json.dump(samples, fh)
    print(f"  watch: {len(samples)} samples over {time.time() - t0:.0f} s", flush=True)


def watch_stats(samples):
    """Per node: when each validated ledger was first seen, the gaps between them, converge times, proposers."""
    out = {}
    for n in ("n1", "n2", "n3"):
        rows = [s for s in samples if s["n"] == n and s.get("validated")]
        first = {}
        for s in rows:
            first.setdefault(s["validated"], s["t"])
        seqs = sorted(first)
        gaps = [first[b] - first[a] for a, b in zip(seqs, seqs[1:])]
        conv = [s["converge_s"] for s in rows if s.get("converge_s") is not None]
        q = lambda xs, p: sorted(xs)[min(len(xs) - 1, int(p * len(xs)))] if xs else None
        out[n] = {"samples": len([s for s in samples if s["n"] == n]),
                  "missed_samples": len([s for s in samples if s["n"] == n and "error" in s]),
                  "first_validated": seqs[0] if seqs else None, "last_validated": seqs[-1] if seqs else None,
                  "ledgers_seen": len(seqs),
                  "gap_s": {"n": len(gaps), "p50": q(gaps, 0.5), "p95": q(gaps, 0.95), "max": max(gaps) if gaps else None,
                            "mean": round(statistics.mean(gaps), 3) if gaps else None},
                  "gaps_60s_or_more": sum(1 for g in gaps if g >= 60),
                  "converge_s": {"p50": q(conv, 0.5), "p95": q(conv, 0.95), "max": max(conv) if conv else None},
                  "proposers_seen": sorted({s["proposers"] for s in rows if s.get("proposers") is not None}),
                  "states_seen": sorted({s["state"] for s in rows if s.get("state")}),
                  "peers_seen": sorted({s["peers"] for s in rows if s.get("peers") is not None})}
    return out


# ---- collect ---------------------------------------------------------------------------------------------------
def log_digest(path, pattern=r"malformed|Malformed|anifest|FTL|ERR|stall|Stall|charge|validator_key_type|Invalid"):
    import collections
    c, ex = collections.Counter(), {}
    if not os.path.exists(path):
        return []
    for line in open(path, errors="replace"):
        if not re.search(pattern, line):
            continue
        body = scrub(re.sub(r"^\S+ \S+ \S+ ", "", line.rstrip()))
        if body.startswith("Server:") or body.lstrip().startswith('"command"'):
            continue
        key = re.sub(r"[0-9A-Za-z]{30,}", "<key>", re.sub(r"\b\d+\b", "<n>", body))
        c[key] += 1
        ex.setdefault(key, re.sub(r"([0-9A-Za-z]{16})[0-9A-Za-z]{30,}", r"\1…", body)[:300])
    return [{"count": k, "line": ex[key]} for key, k in c.most_common(20)]


def key_kind(b58):
    try:
        k = b58decode(b58, NODE_PUBLIC)
    except SystemExit:
        return {"bytes": None}
    kind = ("secp256k1" if len(k) == 33 and k[0] in (2, 3) else "SLH-DSA-SHA2-128s" if len(k) == 33 and k[0] == 0xF5
            else "Ed25519" if len(k) == 33 and k[0] == 0xED else "other")
    return {"bytes": len(k), "first_byte": k[:1].hex().upper(), "kind": kind}


def collect(a):
    pub = json.load(open(os.path.join(a.keys, "public.json")))
    ks = json.load(open(os.path.join(a.keys, "keys-summary.json")))
    rec = {"date": a.date, "doc": "docs/post-quantum/validators-mldsa65-slhdsa-2026-12-17.md",
           "xrpld": a.xrpld_version, "sdk_referee_sha256": a.ref_sha, "listener_sha256": a.listen_sha,
           "amendments": a.amends.split(), "network_id": 24199}
    rec["keys"] = [{**{k: v for k, v in r.items() if k not in ("master_key", "signing_key", "validator_public_key")},
                    "master_key": short(r["master_key"]), "signing_key": short(r["signing_key"]),
                    "validator_public_key": r["validator_public_key"][:10] + "…"} for r in pub]
    rec["validation_create_ml_dsa_65"] = ks["validation_create_ml_dsa_65"]
    rec["key_server_log_check"] = ks["key_server_log_check"]
    # Again after the key server stopped (its last lines are written then): the tokens' signing secrets, from the
    # tokens; the seeds went with the keys step.
    found = n_sec = 0
    for n in (1, 2, 3):
        t = open(os.path.join(a.keys, f"v{n}", "token.txt")).read()
        tok = "".join(t.split("[validator_token]", 1)[1].strip().split("\n\n", 1)[0].split())
        sec = json.loads(base64.b64decode(tok))["validation_secret_key"]
        n_sec += 1
        for f in ("debug.log", "stdout.log"):
            p = os.path.join(a.run0, "kg", f)
            if os.path.exists(p):
                found += open(p, errors="replace").read().upper().count(sec.upper())
        del sec, tok, t
    rec["key_server_log_check_after_stop"] = {"secrets": n_sec, "found": found}

    # ML-DSA-65 validators
    m65 = []
    for i in (1, 2, 3):
        D = os.path.join(a.run0, f"m{i}")
        ex = open(os.path.join(D, "exit")).read().strip() if os.path.exists(os.path.join(D, "exit")) else "running"
        lines = log_digest(os.path.join(D, "debug.log"), r"FTL|ERR|validator_key_type") + \
            log_digest(os.path.join(D, "stdout.log"), r"FTL|ERR|validator_key_type|terminate|what\(\)")
        m65.append({"validator": f"m{i}", "exit": ex, "log": lines})
    rec["ml_dsa_65_validators"] = m65

    # the SLH-DSA network
    formed = json.load(open(os.path.join(a.out, "formed.json"))).get("formed")
    nodes = {}
    for n in ("n1", "n2", "n3"):
        try:
            i = rpc(PORTS[n], "server_info")["info"]
            v = rpc(PORTS[n], "validators")
        except Exception as e:  # noqa: BLE001
            nodes[n] = {"error": type(e).__name__}
            continue
        vl = i.get("validated_ledger") or {}
        nodes[n] = {"server_state": i.get("server_state"), "peers": i.get("peers"), "validated": vl.get("seq"),
                    "validation_quorum": i.get("validation_quorum"), "build_version": i.get("build_version"),
                    "pubkey_node": key_kind(i.get("pubkey_node", "")),
                    "pubkey_validator": key_kind(i.get("pubkey_validator", "")),
                    "trusted_validator_keys": len(v.get("trusted_validator_keys") or []),
                    "signing_keys_known": len(v.get("signing_keys") or {}),
                    "log": log_digest(os.path.join(a.run, n, "debug.log"))}
    rec["network"] = {"formed_within_240s": formed, "nodes": nodes}

    # the ledgers: n1's validated ledgers, their transactions, and the same hash on n2 and n3
    led = []
    top = min((nodes[n].get("validated") or 0) for n in nodes) if nodes else 0
    for seq in range(2, top + 1):
        try:
            l1 = rpc(PORTS["n1"], "ledger", ledger_index=seq, transactions=True, expand=True)["ledger"]
            hashes = {n: rpc(PORTS[n], "ledger", ledger_index=seq)["ledger"].get("ledger_hash") for n in ("n2", "n3")}
        except Exception as e:  # noqa: BLE001
            led.append({"seq": seq, "error": type(e).__name__})
            continue
        types = {}
        for t in l1.get("transactions") or []:
            types[t.get("TransactionType", "?")] = types.get(t.get("TransactionType", "?"), 0) + 1
        led.append({"seq": seq, "hash": l1.get("ledger_hash", "")[:16], "close_time": l1.get("close_time"),
                    "same_on_n2_n3": all(h == l1.get("ledger_hash") for h in hashes.values()), "tx": types})
    rec["ledgers"] = {"checked": len(led), "same_hash_everywhere": sum(1 for x in led if x.get("same_on_n2_n3")),
                      "tx_types": {}, "list": led}
    for x in led:
        for t, k in (x.get("tx") or {}).items():
            rec["ledgers"]["tx_types"][t] = rec["ledgers"]["tx_types"].get(t, 0) + k

    wpath = os.path.join(a.out, "watch.json")
    samples = json.load(open(wpath)) if os.path.exists(wpath) else []
    rec["watch"] = watch_stats(samples)

    # the engine's listener
    lpath = os.path.join(a.out, "listen-vk.json")
    L = json.load(open(lpath)) if os.path.exists(lpath) else {}
    agg = {}
    for c in L.get("counts", []):
        k = f"{c['kind']} {c['form']} {c['outcome']}"
        agg[k] = agg.get(k, 0) + c["n"]
    rec["engine"] = {"listener_exit": a.listen_exit, "failed_checks": L.get("failed_checks"),
                     "ran_secs": L.get("ran_secs"), "counts": agg,
                     "keys": sorted({c["key"] for c in L.get("counts", []) if c["form"] == "SLH-DSA-SHA2-128s"}),
                     "forgeries": {k: v for k, v in (L.get("forgeries") or {}).items() if k.startswith("slhdsa_")},
                     "distinct_proposals": L.get("distinct_proposals"),
                     "distinct_validations": L.get("distinct_validations"),
                     "peer_identity_bytes": len(L.get("peer_identity", "")) // 2,
                     "manifests_loaded": [scrub(x)[:160] for x in (L.get("manifests") or [])],
                     "manifest_messages": L.get("manifest_messages"),
                     "message_sizes": L.get("message_sizes")}
    lconsole = os.path.join(a.out, "listen-vk.log")
    rec["engine"]["checks"] = [l.strip() for l in open(lconsole, errors="replace") if re.match(r"\s+(ok  |FAIL) ", l)] \
        if os.path.exists(lconsole) else []

    rec["rows"] = rows(rec)
    ok = sum(1 for r in rec["rows"] if r["as_expected"])
    rec["summary"] = {"rows": len(rec["rows"]), "as_expected": ok}
    text = scrub(json.dumps(rec, indent=1))
    path = os.path.join(a.out, f"drill-validators-{a.date}-mldsa65-slhdsa.json")
    with open(path, "w") as fh:
        fh.write(text)
    print(f"== {ok}/{len(rec['rows'])} as expected", flush=True)
    for r in rec["rows"]:
        print(f"  {'ok  ' if r['as_expected'] else 'ODD '} {r['what']}: {r['got']}", flush=True)


def rows(rec):
    out = []

    def row(what, expected, got, ok):
        out.append({"what": what, "expected": expected, "got": got, "as_expected": bool(ok)})

    for k, r in rec["validation_create_ml_dsa_65"].items():
        row(f"validation_create ml-dsa-65 ({k.replace('_', ' ')})", "badKeyType", r.get("error"), r.get("error") == "badKeyType")
    for m in rec["ml_dsa_65_validators"]:
        said = " | ".join(x["line"] for x in m["log"])
        row(f"ML-DSA-65 validator {m['validator']}", "does not start; names [validator_key_type]",
            f"exit {m['exit']}: {said[:200]}", m["exit"] not in ("running", "0") and "[validator_key_type]" in said)
    for k in rec["keys"]:
        row(f"{k['name']} keys: SDK = xrpld", "master and signing equal",
            f"master {k['sdk_master_equals_xrpld']}, signing {k['sdk_signing_equals_xrpld']}",
            k["sdk_master_equals_xrpld"] and k["sdk_signing_equals_xrpld"])
    lc = rec["key_server_log_check"]
    row("the key server's logs", "no seed or secret", f"{lc['found']} of {lc['strings']} strings found", lc["found"] == 0)
    la = rec["key_server_log_check_after_stop"]
    row("the key server's logs, after it stopped", "no signing secret", f"{la['found']} found ({la['secrets']} secrets)",
        la["found"] == 0)
    nodes = rec["network"]["nodes"]
    for n, x in nodes.items():
        good = (x.get("pubkey_validator", {}).get("kind") == "SLH-DSA-SHA2-128s"
                and x.get("pubkey_node", {}).get("kind") == "secp256k1")
        row(f"{n} keys", "validator key SLH-DSA (F5, 33 B), node identity secp256k1",
            f"validator {x.get('pubkey_validator')}, node {x.get('pubkey_node')}", good)
    row("the network forms", "proposing, 2 peers, validated 3+ within 240 s on each node",
        rec["network"]["formed_within_240s"], rec["network"]["formed_within_240s"])
    for n, w in rec["watch"].items():
        row(f"{n} keeps validating", "no gap of 60 s or more over 600 s",
            f"ledgers {w['first_validated']}-{w['last_validated']}, gaps p50 {w['gap_s']['p50']} s, max {w['gap_s']['max']} s",
            w["ledgers_seen"] >= 10 and w["gaps_60s_or_more"] == 0)
    for n, x in nodes.items():
        row(f"{n} trust", "3 trusted keys, 3 signing keys learned from manifests",
            f"{x.get('trusted_validator_keys')} trusted, {x.get('signing_keys_known')} signing keys",
            x.get("trusted_validator_keys") == 3 and x.get("signing_keys_known") == 3)
    L = rec["ledgers"]
    row("the same ledgers on all three", "every validated ledger has the same hash on n1, n2, n3",
        f"{L['same_hash_everywhere']} of {L['checked']}", L["checked"] > 0 and L["same_hash_everywhere"] == L["checked"])
    E = rec["engine"]
    sizes = {(s["kind"], s["algo"]): s for s in (E.get("message_sizes") or [])}
    p = sizes.get(("proposal", "SLH-DSA-SHA2-128s"))
    v = sizes.get(("validation", "SLH-DSA-SHA2-128s"))
    row("proposal messages", "about 7.9 KB, every one over 1,024 bytes",
        p and f"n {p['n']}, {p['min']}-{p['max']} B, over 1,024: {p['over_1024']}", p and p["n"] > 0 and p["over_1024"] == p["n"])
    row("validation messages", "about 8 KB", v and f"n {v['n']}, {v['min']}-{v['max']} B",
        v and v["n"] > 0 and 7_000 < v["min"] and v["max"] < 9_000)
    loaded = E.get("manifests_loaded") or []
    row("manifests", "about 15.8 KB each, the engine verifies all three",
        f"{[k['manifest_len'] for k in rec['keys']]} B; {sum(1 for x in loaded if 'verified' in x)} verified",
        all(15_000 < k["manifest_len"] < 16_500 for k in rec["keys"]) and sum(1 for x in loaded if "verified" in x) == 3)
    row("the engine", "every SLH-DSA proposal and validation Valid, from 3 keys; forgeries Invalid; QuantumSphincs off: Unsupported",
        f"listener exit {E['listener_exit']}, failed checks {E['failed_checks']}, {E['counts']}",
        E["listener_exit"] == 0 and E["failed_checks"] == 0)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=["keys", "watch", "collect"])
    ap.add_argument("--ref", default="")
    ap.add_argument("--keys", default="")
    ap.add_argument("--run", default="")
    ap.add_argument("--run0", default="")
    ap.add_argument("--out", default="")
    ap.add_argument("--out-file", default="")
    ap.add_argument("--secs", type=int, default=600)
    ap.add_argument("--stop-file", default="")
    ap.add_argument("--date", default=time.strftime("%Y-%m-%d", time.gmtime()))
    ap.add_argument("--amends", default="")
    ap.add_argument("--xrpld-version", default="")
    ap.add_argument("--ref-sha", default="")
    ap.add_argument("--listen-sha", default="")
    ap.add_argument("--listen-exit", type=int, default=None)
    a = ap.parse_args()
    {"keys": keys, "watch": watch, "collect": collect}[a.step](a)


if __name__ == "__main__":
    main()
