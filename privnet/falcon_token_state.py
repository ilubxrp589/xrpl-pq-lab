#!/usr/bin/env python3
"""What each node of a Falcon validator-token network knows (2026-12-09; falcon-token.sh).

For each node: server_info (state, peers, validated ledger, last_close, quorum); the `validators` method (the listed
masters it trusts and the master -> signing key map, which lists a master only once the node holds its manifest); the
`manifest` method for each of the three masters; the amendments; and what its debug log says about peers' manifests
("Malformed manifest #i: <hex>", the line xrpld logs when a peer's manifest does not parse within the bound).

  python3 -I falcon_token_state.py <public.json> <run dir holding n1/ n2/ n3/> <out.json>
Read-only. Python standard library only. Prints a summary.
"""
import json
import re
import sys
import urllib.request

AMENDMENTS = ("QuantumFalcon", "QuantumUOV", "Quantum")
MALFORMED = re.compile(r"Malformed manifest #(\d+): ([0-9A-Fa-f]+)")


def rpc(port, method, params=None):
    body = json.dumps({"method": method, "params": [params or {}]}).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}", body), timeout=10) as r:
            return json.load(r).get("result", {})
    except Exception as e:
        return {"error": f"rpc failed: {e}"}


def short(k):
    return f"{k[:6]}…({len(k)})" if isinstance(k, str) else k


def main():
    pub, rundir, out = sys.argv[1], sys.argv[2], sys.argv[3]
    vals = json.load(open(pub))
    masters = {v["name"]: v["master_node_public"] for v in vals}
    signing = {v["name"]: v.get("signing_node_public") for v in vals}
    manifests_hex = {v.get("manifest", "").upper(): v["name"] for v in vals if v.get("manifest")}
    rec = {"nodes": {}}
    for i, n in enumerate(("n1", "n2", "n3")):
        port = 15921 + i
        si = rpc(port, "server_info").get("info", {})
        va = rpc(port, "validators")
        node = {
            "server_state": si.get("server_state"),
            "peers": si.get("peers"),
            "validated_seq": (si.get("validated_ledger") or {}).get("seq", 0),
            "complete_ledgers": si.get("complete_ledgers"),
            "last_close": si.get("last_close"),
            "validation_quorum": si.get("validation_quorum"),
            "pubkey_validator_is": next((m for m, k in masters.items() if k == si.get("pubkey_validator")), None)
            or next((f"{m} signing key" for m, k in signing.items() if k == si.get("pubkey_validator")), None)
            or short(si.get("pubkey_validator")),
            "pubkey_node_chars": len(si.get("pubkey_node", "")),
            "trusted_validator_keys": [next((m for m, k in masters.items() if k == t), short(t))
                                       for t in va.get("trusted_validator_keys", [])],
            "signing_keys_known_for": sorted(next((m for m, k in masters.items() if k == mk), short(mk))
                                             for mk in (va.get("signing_keys") or {})),
            "manifest_rpc": {},
            "amendments": {},
        }
        for m, k in masters.items():
            r = rpc(port, "manifest", {"public_key": k})
            d = r.get("details") or {}
            node["manifest_rpc"][m] = {
                "has_manifest": "manifest" in r,
                "details": bool(d),
                "ephemeral_key_is_expected_signing_key": (d.get("ephemeral_key") == signing.get(m)) if d else None,
                "seq": d.get("seq"),
                "error": r.get("error"),
            }
        for a in AMENDMENTS:
            f = rpc(port, "feature", {"feature": a})
            node["amendments"][a] = next((v.get("enabled") for v in f.values() if isinstance(v, dict) and v.get("name") == a), None)
        lines = open(f"{rundir}/{n}/debug.log", errors="replace").read().splitlines()
        mal = []
        for l in lines:
            mm = MALFORMED.search(l)
            if mm:
                h = mm.group(2).upper()
                mal.append({"bytes": len(h) // 2, "whose": manifests_hex.get(h, "unknown"), "line_head": l[:120]})
        node["log"] = {
            "malformed_manifest_lines": len(mal),
            "malformed_manifests": sorted({(x["whose"], x["bytes"]) for x in mal}),
            "malformed_example": mal[0]["line_head"] + "…" if mal else None,
            "a_key_the_rules_do_not_accept": sum("Manifest: a key the rules do not accept" in l for l in lines),
            "fails_handshake": sum("fails handshake" in l for l in lines),
            "signing_gate_waits": sum("waits for Quantum" in l for l in lines),
            "proposal_malformed": sum("Proposal: malformed" in l for l in lines),
            "untrusted_validation_lines": sum("Untrusted" in l and "alidation" in l for l in lines),
            "err_ftl": sum(":ERR" in l or ":FTL" in l for l in lines),
        }
        rec["nodes"][n] = node
    json.dump(rec, open(out, "w"), indent=1, default=list)
    for n, d in rec["nodes"].items():
        print(f"   {n}: {d['server_state']}, {d['peers']} peers, validated {d['validated_seq']}, quorum {d['validation_quorum']},"
              f" signs as {d['pubkey_validator_is']}, last_close {d['last_close']}")
        print(f"       validators: trusts {d['trusted_validator_keys']}; signing keys known for {d['signing_keys_known_for']}")
        print("       manifest RPC: " + ", ".join(
            f"{m} {'details' if x['details'] else 'none'}" + (" (signing key as expected)" if x["ephemeral_key_is_expected_signing_key"] else "")
            for m, x in d["manifest_rpc"].items()))
        print(f"       amendments {d['amendments']}")
        lg = d["log"]
        print(f"       log: {lg['malformed_manifest_lines']} x 'Malformed manifest #i: <hex>' {lg['malformed_manifests']},"
              f" {lg['a_key_the_rules_do_not_accept']} x 'a key the rules do not accept', {lg['fails_handshake']} x 'fails handshake',"
              f" {lg['signing_gate_waits']} x signing gate, {lg['proposal_malformed']} x 'Proposal: malformed', {lg['err_ftl']} ERR/FTL")
        if lg["malformed_example"]:
            print(f"       e.g. {lg['malformed_example']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
