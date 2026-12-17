#!/usr/bin/env python3
"""GAP A (2026-12-17): validator-list publisher keys of every type, xrpld 5f17c29 against the engine.

The engine doc publisher-keys-2026-12-17.md holds the design (its §2) and the expected verdicts (its §3), committed
before the first list was served. three.sh (mode pl) runs this in two steps:

  make     Our SDK (pq_referee vl-sign) makes the publishers and signs every list. Per type there are three publishers:
           the main one, a second for W (configured nowhere) and an expiry one. The seeds are drawn here (pq_referee
           uov-keygen: a fresh family seed from the OS), passed to the referee on its command line, and never written.
           The documents are written to <run>/lists, with the configs of the four list-reading servers:
             n4  peers with the validators, no [validators]: sites G, F, W, S of the 7 main publishers, in that order
             n5  alone: the 7 expiry publishers, sites E
             n6  alone, no key-type amendment in [features]: the 7 main publishers, sites G
             n7  alone: an ML-DSA-65 publisher (expected: the server does not start)
  collect  Reads each server's view (validator_list_sites, validators, server_info; n7's exit and log), runs the
           engine's pq_vl_check on the same documents in the same order with the same publisher keys and amendments,
           and writes the record. Paths are cut to file names.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.request

RIPPLE_EPOCH = 946_684_800
TYPES = ["secp256k1", "ed25519", "dilithium", "falcon", "shrincs", "uov", "sphincs"]
NAME = {"secp256k1": "secp256k1", "ed25519": "Ed25519", "dilithium": "ML-DSA-44", "falcon": "Falcon-512",
        "shrincs": "SHRINCS", "uov": "UOV", "sphincs": "SLH-DSA-SHA2-128s", "ml-dsa-65": "ML-DSA-65"}
KEY_TYPE_AMENDS = ["Quantum", "QuantumUOV", "QuantumFalcon", "QuantumShrincs", "QuantumSphincs", "QuantumMLDSA65"]
PORT = {"n4": 4, "n5": 5, "n6": 6, "n7": 7}
CLOSED_PORT = 15919
B58 = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"


def expected(node, kind, t):
    """The engine doc's §3: (xrpld's word, the engine's word)."""
    if node == "n7":
        return ("not started", "invalid")
    if node == "n6":
        if t in ("secp256k1", "ed25519"):
            return ("accepted", "accepted")
        return ("kept", "invalid") if t == "uov" else ("invalid", "invalid")
    return {"G": ("accepted",) * 2, "F": ("invalid",) * 2, "W": ("untrusted",) * 2, "S": ("stale",) * 2,
            "E": ("expired",) * 2}[kind]


def agree(node, t, xrpld, engine):
    """The engine's word equals xrpld's; n6's UOV list pairs "kept" with "invalid" (neither applies it)."""
    if node == "n6" and t == "uov":
        return xrpld == "kept" and engine == "invalid"
    if node == "n7":
        return xrpld == "not started" and engine == "invalid"
    return xrpld == engine


def b58_node_public_hex(text):
    n = 0
    for c in text:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    pad = len(text) - len(text.lstrip("r"))
    raw = b"\0" * pad + raw
    body, check = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] != check or body[0] != 0x1C:
        raise SystemExit(f"STOP: {text[:8]}… is not a node public key")
    return body[1:].hex().upper()


def tool(ref, *args, ok=True):
    p = subprocess.run([ref, *args], capture_output=True, text=True, timeout=600)
    try:
        out = json.loads(p.stdout) if p.stdout.strip() else {}
    except ValueError:
        out = {}
    if ok and p.returncode != 0:
        raise SystemExit(f"STOP: pq_referee {args[0]} failed: {(p.stderr or p.stdout)[:300]}")
    return p.returncode, out, p.stderr


def scrub(text):
    """Paths cut to file names (records hold no local path)."""
    text = re.sub(r"file://(?:/[^\s\"',]*)?/([^/\s\"',]+)", r"file://…/\1", text)
    return re.sub(r"/(?:home|tmp|tank)/[^\s\"',]*/([^/\s\"',]+)", r"…/\1", text)


# ---- make ------------------------------------------------------------------------------------------------------
def make(a):
    lists = os.path.join(a.run, "lists")
    os.makedirs(lists, exist_ok=True)
    validators = [b58_node_public_hex(k) for k in a.validators.split(",")]
    now = int(time.time()) - RIPPLE_EPOCH
    blob = lambda seq, exp: json.dumps({"sequence": seq, "expiration": exp,
                                        "validators": [{"validation_public_key": v} for v in validators]})
    good, old = now + 7 * 86400, now - 3600
    docs, keys = {}, {"main": {}, "wrong": {}, "expiry": {}}

    def seed():
        return tool(a.ref, "uov-keygen")[1]["seed"]

    def sign(name, kind, t, role, master, signing, seq, exp, extra=()):
        t0 = time.time()
        _, ans, _ = tool(a.ref, "vl-sign", master, t, signing, t, "1", blob(seq, exp), *extra)
        ms = int((time.time() - t0) * 1000)
        vl = ans["vl"]
        if kind == "F":
            # One byte flipped after signing: a hex digit of the first listed validator's key, so the blob is still
            # JSON and still names three validators, one of them not the publisher's.
            raw = base64.b64decode(vl["blob"])
            at = re.search(rb'"validation_public_key"\s*:\s*"', raw).end() + 10
            raw = raw[:at] + (b"0" if raw[at:at + 1] != b"0" else b"1") + raw[at + 1:]
            vl = dict(vl, blob=base64.b64encode(raw).decode())
        text = json.dumps(vl, separators=(",", ":"))
        with open(os.path.join(lists, name), "w") as fh:
            fh.write(text)
        docs[name] = {"kind": kind, "type": t, "role": role, "sequence": seq, "expiration": exp,
                      "publisher_key": vl["public_key"], "publisher_key_len": ans["publisher_key_len"],
                      "manifest_len": ans["manifest_len"], "blob_len": len(base64.b64decode(vl["blob"])),
                      "signature_len": ans["signature_len"], "document_bytes": len(text),
                      "sdk_verify": ans["verify"], "sdk_expired": ans["expired"], "sdk_unchecked": ans["unchecked"],
                      "sdk_refused": ans.get("sdk_refused"), "sign_ms": ms,
                      "sha256": hashlib.sha256(text.encode()).hexdigest()}
        print(f"  {name:26} {NAME[t]:18} {role:6} seq {seq:2}  manifest {ans['manifest_len']:6,} B  "
              f"signature {ans['signature_len']:5,} B  document {len(text):7,} B  {ms:5} ms", flush=True)
        return vl["public_key"]

    print("== the lists (our SDK: pq_referee vl-sign)", flush=True)
    for t in TYPES:
        pub = {}
        for role in ("main", "wrong", "expiry"):
            pub[role] = (seed(), seed())
        m, w, e = pub["main"], pub["wrong"], pub["expiry"]
        keys["main"][t] = sign(f"G-{t}.json", "G", t, "main", *m, 10, good)
        sign(f"F-{t}.json", "F", t, "main", *m, 11, good)
        keys["wrong"][t] = sign(f"W-{t}.json", "W", t, "wrong", *w, 12, good)
        sign(f"S-{t}.json", "S", t, "main", *m, 9, good)
        keys["expiry"][t] = sign(f"E-{t}.json", "E", t, "expiry", *e, 10, old)
        del pub, m, w, e
    # ML-DSA-65: the SDK refuses it, then makes it unchecked for the two refusals of §3.
    m65 = (seed(), seed())
    rc, out, err = tool(a.ref, "vl-sign", m65[0], "ml-dsa-65", m65[1], "ml-dsa-65", "1", blob(10, good), ok=False)
    said = (err.strip() or str(out.get("error", out)))[:300]
    refusal = {"exit": rc, "said": said}
    print(f"  ML-DSA-65 without --unchecked: exit {rc}: {said[:160]}", flush=True)
    keys["m65"] = sign("M65-ml-dsa-65.json", "M65", "ml-dsa-65", "main", *m65, 10, good, ("--unchecked",))
    del m65

    def site(name):
        return "file://" + os.path.abspath(os.path.join(lists, name))

    nodes = {
        "n4": {"keys": [keys["main"][t] for t in TYPES],
               "docs": [f"{k}-{t}.json" for k in "GFWS" for t in TYPES], "features": "all", "peers": True},
        "n5": {"keys": [keys["expiry"][t] for t in TYPES], "docs": [f"E-{t}.json" for t in TYPES],
               "features": "all", "peers": False},
        "n6": {"keys": [keys["main"][t] for t in TYPES], "docs": [f"G-{t}.json" for t in TYPES],
               "features": "no key-type amendment", "peers": False},
        "n7": {"keys": [keys["m65"]], "docs": ["M65-ml-dsa-65.json"], "features": "all", "peers": False},
    }
    amends = a.amends.split()
    for n, spec in nodes.items():
        d = os.path.join(a.run, n)
        os.makedirs(os.path.join(d, "db"), exist_ok=True)
        i = PORT[n]
        feats = [x for x in amends if spec["features"] == "all" or x not in KEY_TYPE_AMENDS]
        ips = [f"127.0.0.1 1591{m}" for m in (1, 2, 3)] if spec["peers"] else [f"127.0.0.1 {CLOSED_PORT}"]
        cfg = ["[server]", "port_peer", "port_rpc", "port_ws", "",
               "[port_peer]", f"port = 1591{i}", "ip = 127.0.0.1", "protocol = peer", "",
               "[port_rpc]", f"port = 1592{i}", "ip = 127.0.0.1", "admin = 127.0.0.1", "protocol = http", "",
               "[port_ws]", f"port = 1593{i}", "ip = 127.0.0.1", "admin = 127.0.0.1", "protocol = ws", "",
               "[network_id]", str(a.network_id), "", "[peer_private]", "1", "", "[ips_fixed]", *ips, "",
               "[node_size]", "tiny", "", "[node_db]", "type=NuDB", f"path={d}/db/nudb", "",
               "[database_path]", f"{d}/db", "", "[debug_logfile]", f"{d}/debug.log", "",
               "[validator_list_sites]", *[site(x) for x in spec["docs"]], "",
               "[validator_list_keys]", *spec["keys"], "",
               "[features]", *feats, "", "[ssl_verify]", "0", ""]
        with open(os.path.join(d, "xrpld.cfg"), "w") as fh:
            fh.write("\n".join(cfg))
        os.chmod(os.path.join(d, "xrpld.cfg"), 0o600)
        spec["features_on"] = len(feats)
    plan = {"made_at_ripple": now, "validators": validators, "nodes": nodes, "documents": docs,
            "sdk_refused_ml_dsa_65": refusal}
    with open(os.path.join(lists, "plan.json"), "w") as fh:
        json.dump(plan, fh, indent=1)
    print(f"== {len(docs)} documents, plan written", flush=True)


# ---- collect ---------------------------------------------------------------------------------------------------
def rpc(n, method, **params):
    body = json.dumps({"method": method, "params": [params] if params else [{}]}).encode()
    req = urllib.request.Request(f"http://127.0.0.1:1592{PORT[n]}", data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)["result"]


def sites_of(n):
    out = {}
    for s in rpc(n, "validator_list_sites").get("validator_sites", []):
        out[os.path.basename(s.get("uri", ""))] = s
    return out


def log_digest(path):
    """Every log line naming a list or a publisher: counted, hex and numbers folded, first example kept."""
    import collections
    c, ex = collections.Counter(), {}
    if not os.path.exists(path):
        return []
    for line in open(path, errors="replace"):
        if not re.search(r"UNL|validator list|publisher|Validator list|validator_list|FTL", line):
            continue
        body = scrub(re.sub(r"^\S+ \S+ \S+ ", "", line.rstrip()))
        # The RPC echo (the driver's own queries and their replies, which name the host) is not the server's view.
        if body.startswith("Server:") or body.lstrip().startswith('"command"'):
            continue
        key = re.sub(r"[0-9A-Fa-f]{16,}", "<hex>", re.sub(r"\b\d+\b", "<n>", body))
        c[key] += 1
        ex.setdefault(key, re.sub(r"([0-9A-Fa-f]{24})[0-9A-Fa-f]{40,}", r"\1…", body)[:300])
    return [{"count": k, "line": ex[key]} for key, k in c.most_common(20)]


def relog(a):
    """The log digests of a record again, from the run's logs (after a change to log_digest)."""
    path = os.path.join(a.out, f"drill-lists-{a.date}-publisher-keys.json")
    rec = json.load(open(path))
    for n in ("n4", "n5", "n6"):
        rec["nodes"][n]["log"] = log_digest(os.path.join(a.run, n, "debug.log"))
    rec["nodes"]["n7"]["log"] = log_digest(os.path.join(a.run, "n7", "debug.log"))
    rec["log_digest_note"] = ("log digests recomputed from the run's logs without the RPC echo lines (the driver's "
                              "own queries and their replies) and with fatal lines")
    with open(path, "w") as fh:
        fh.write(scrub(json.dumps(rec, indent=1)))


def collect(a):
    lists = os.path.join(a.run, "lists")
    plan = json.load(open(os.path.join(lists, "plan.json")))
    nodes, docs = plan["nodes"], plan["documents"]
    rec = {"drill": "publisher keys of every type (GAP A)", "date": a.date,
           "doc": "docs/post-quantum/publisher-keys-2026-12-17.md (engine)",
           "xrpld": a.xrpld_version, "sdk_referee_sha256": a.ref_sha, "engine_pq_vl_check_sha256": a.check_sha,
           "validators": plan["validators"], "documents": docs, "sdk_refused_ml_dsa_65": plan["sdk_refused_ml_dsa_65"],
           "nodes": {}, "rows": []}

    # xrpld: wait until every site of n4, n5, n6 has been read once.
    views = {}
    for n in ("n4", "n5", "n6"):
        want = set(nodes[n]["docs"])
        for _ in range(120):
            try:
                s = sites_of(n)
            except Exception:
                s = {}
            if want <= {k for k, v in s.items() if v.get("last_refresh_status")}:
                break
            time.sleep(1)
        views[n] = s
    # n4: trusts the validators and validates ledgers through the lists.
    for _ in range(180):
        info = rpc("n4", "server_info")["info"]
        if (info.get("validated_ledger") or {}).get("seq", 0) > 1 and info.get("server_state") == "full":
            break
        time.sleep(1)
    for n in ("n4", "n5", "n6"):
        info = rpc(n, "server_info")["info"]
        val = rpc(n, "validators")
        s = sites_of(n)
        rec["nodes"][n] = {
            "keys": [k[:16] + "…" for k in nodes[n]["keys"]], "features": nodes[n]["features"],
            "features_on": nodes[n]["features_on"], "peers": info.get("peers"),
            "server_state": info.get("server_state"), "validated_ledger": (info.get("validated_ledger") or {}).get("seq"),
            "validator_list": info.get("validator_list"),
            "trusted_validator_keys": len(val.get("trusted_validator_keys") or []),
            "validation_quorum": val.get("validation_quorum"), "validator_list_threshold": val.get("validator_list_threshold"),
            "publisher_lists": [{"pubkey_publisher": (p.get("pubkey_publisher") or "")[:16] + "…",
                                 "available": p.get("available"), "seq": p.get("seq"), "expiration": p.get("expiration"),
                                 "version": p.get("version"), "list": len(p.get("list") or []),
                                 "uri": scrub(p.get("uri", ""))} for p in val.get("publisher_lists") or []],
            "sites": {k: {f: v.get(f) for f in ("last_refresh_status", "last_refresh_message", "refresh_interval_min")}
                      for k, v in s.items()},
            "sites_read_twice": [k for k, v in s.items()
                                 if v.get("last_refresh_time") and views[n].get(k, {}).get("last_refresh_time")
                                 and v["last_refresh_time"] != views[n][k]["last_refresh_time"]],
            "log": log_digest(os.path.join(a.run, n, "debug.log")),
        }
    rec["nodes"]["n7"] = {"keys": [k[:16] + "…" for k in nodes["n7"]["keys"]], "exit": a.n7_exit,
                          "started": a.n7_exit is None,
                          "log": log_digest(os.path.join(a.run, "n7", "debug.log"))}

    # The engine: the same documents, in the same order, with the same publisher keys and amendments.
    engine = {}
    for n in ("n4", "n5", "n6", "n7"):
        files = [os.path.join(lists, d) for d in nodes[n]["docs"]]
        args = [a.check, "--profile", "alphanet",
                "--key-types", "off" if nodes[n]["features"] != "all" else "on",
                "--pin", ",".join(nodes[n]["keys"]), *files]
        p = subprocess.run(args, capture_output=True, text=True, timeout=900)
        if p.returncode != 0:
            raise SystemExit(f"STOP: pq_vl_check for {n}: {p.stderr[:300]}")
        out = json.loads(p.stdout)
        rec["nodes"][n]["engine_switches"] = out["switches"]
        for v in out["lists"]:
            engine[(n, v["file"])] = v

    ok_exp = ok_agree = 0
    for n in ("n4", "n5", "n6", "n7"):
        for d in nodes[n]["docs"]:
            info = docs[d]
            t = info["type"]
            if n == "n7":
                xw = "not started" if a.n7_exit is not None else "started"
            else:
                xw = (views[n].get(d) or {}).get("last_refresh_status") or "not read"
            e = engine[(n, d)]
            exp = expected(n, info["kind"], t)
            as_exp = (xw, e["word"]) == exp
            ag = agree(n, t, xw, e["word"])
            ok_exp += as_exp
            ok_agree += ag
            rec["rows"].append({"node": n, "document": d, "kind": info["kind"], "type": NAME[t],
                                "sequence": info["sequence"], "xrpld": xw, "engine": e["word"],
                                "engine_reason": e.get("reason"), "engine_validators": e.get("validators"),
                                "expected": list(exp), "as_expected": as_exp, "agree": ag})
            print(f"  {n} {d:26} {NAME[t]:18} xrpld {xw:12} engine {e['word']:10} "
                  f"{'ok' if as_exp else 'NOT AS EXPECTED'}{'' if ag else ' DISAGREE'}", flush=True)
    rec["summary"] = {"documents": len(rec["rows"]), "as_expected": ok_exp, "agree": ok_agree,
                      "n4_trusted": rec["nodes"]["n4"]["trusted_validator_keys"],
                      "n4_validated_ledger": rec["nodes"]["n4"]["validated_ledger"],
                      "n4_server_state": rec["nodes"]["n4"]["server_state"],
                      "n7_exit": a.n7_exit}
    print(f"== {ok_exp}/{len(rec['rows'])} as expected, {ok_agree}/{len(rec['rows'])} agree; n4 trusts "
          f"{rec['summary']['n4_trusted']}, state {rec['summary']['n4_server_state']}, validated "
          f"{rec['summary']['n4_validated_ledger']}; n7 exit {a.n7_exit}", flush=True)
    text = scrub(json.dumps(rec, indent=1))
    with open(os.path.join(a.out, f"drill-lists-{a.date}-publisher-keys.json"), "w") as fh:
        fh.write(text)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=["make", "collect", "relog"])
    ap.add_argument("--ref", required=True)
    ap.add_argument("--run", required=True)
    ap.add_argument("--validators", default="")
    ap.add_argument("--amends", default="")
    ap.add_argument("--network-id", type=int, default=24199)
    ap.add_argument("--check", default="")
    ap.add_argument("--out", default="")
    ap.add_argument("--date", default=time.strftime("%Y-%m-%d", time.gmtime()))
    ap.add_argument("--xrpld-version", default="")
    ap.add_argument("--ref-sha", default="")
    ap.add_argument("--check-sha", default="")
    ap.add_argument("--n7-exit", type=int, default=None)
    a = ap.parse_args()
    {"make": make, "collect": collect, "relog": relog}[a.step](a)


if __name__ == "__main__":
    main()
