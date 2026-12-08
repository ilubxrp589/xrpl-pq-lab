#!/usr/bin/env python3
"""The transaction drill (2026-12-08): real transactions on a private network of XRPLF xrpld validators
(xrplf/quantum @683bd971f0) whose validators sign with ML-DSA-44 keys from [validator_token]s.

Run by drill.sh on the build machine; standard library only. Subcommands:
  keys     --keys DIR --tool T                          make the three validator tokens (the SDK's manifest code)
  configs  --keys DIR --run DIR --mode M [--no-features]  write n1..n3 xrpld.cfg (tokens inside: never commit them)
  drill    --keys DIR --out DIR --tool T --mode M       the transactions; every ledger as binary; the SDK's check
  summary  --out DIR                                    join the drill, the listener and the engine's tree check
  table    --out DIR                                    the transaction table as Markdown
  ledgers  --out DIR --tool T --rpc-list P1,P2          fetch and verify every ledger again (after a run)

Every transaction is recorded with its intent, hash, preliminary result (submit), final result and ledger
(tx, validated), and whether both matched what xrpld's source says should happen. Keys and seeds stay in
--keys (mode 700); --out holds public data only (keys, signatures, blobs, results).
"""
import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys
import time
import urllib.request

NETWORK_ID = 24199
# The genesis account of a fresh ledger (rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh): the well-known seed of the
# passphrase "masterpassphrase", in every rippled test.
GENESIS_SEED = "snoPBrXtMeMyMHUVTgbuqAfg1SUTb"  # push-guard: allow (public test vector) the well-known genesis seed
GENESIS = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
NOT_IN_LEDGER = "not in a validated ledger"
TF_ALL_OR_NOTHING = 0x00010000
TF_INNER_BATCH_TXN = 0x40000000


def amendment_id(name):
    return hashlib.sha512(name.encode()).hexdigest()[:64].upper()


assert amendment_id("Quantum").startswith("8BDE7A46"), "amendment IDs are SHA-512Half of the name"
AMENDMENTS = {n: amendment_id(n) for n in ("Quantum", "WitnessSeparation", "OnChainManifests", "BatchV1_1")}


def tx_id(blob_hex):
    return hashlib.sha512(b"TXN\x00" + bytes.fromhex(blob_hex)).hexdigest()[:64].upper()


def flip(hexstr, inside):
    """`hexstr` with one hex digit flipped in the middle of the first copy of `inside` (a field's value)."""
    i = hexstr.find(inside)
    assert i >= 0, "field value not found in the blob"
    p = i + len(inside) // 2
    return hexstr[:p] + ("1" if hexstr[p] == "0" else "0") + hexstr[p + 1:]


class Tool:
    """The SDK's pq_referee example: one JSON object per call."""

    def __init__(self, path):
        self.path = path

    def __call__(self, *args):
        r = subprocess.run([self.path, *[a if isinstance(a, str) else json.dumps(a) for a in args]],
                           capture_output=True, text=True, timeout=120)
        out = json.loads(r.stdout)
        if "error" in out:
            raise RuntimeError(f"pq_referee {args[0]}: {out['error']}")
        return out


# ---- keys and configs -----------------------------------------------------------------------------------------

VALIDATOR_MASTER_TYPES = ("dilithium", "secp256k1", "ed25519")


def cmd_keys(a):
    tool = Tool(a.tool)
    os.makedirs(a.keys, mode=0o700, exist_ok=True)
    vals = []
    for n, mtype in enumerate(VALIDATOR_MASTER_TYPES, 1):
        master_seed, signing_seed = tool("keygen")["seed"], tool("keygen")["seed"]
        t = tool("validator-token", master_seed, mtype, signing_seed, "1")
        assert t["verify"] and t["signing"]["public_key_len"] == 1312
        vals.append({"name": f"v{n}", "master_type": mtype, "master_seed": master_seed, "signing_seed": signing_seed,
                     "token": t["validator_token"], "manifest": t["manifest"], "manifest_len": t["manifest_len"],
                     "master": t["master"], "signing": t["signing"],
                     "master_entry_index": t["master_entry_index"], "signing_entry_index": t["signing_entry_index"]})
    path = os.path.join(a.keys, "validators.json")
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(vals, f, indent=1)
    for v in vals:
        print(f"  {v['name']}: master {v['master_type']} {v['master']['node_public'][:10]}… (account "
              f"{v['master']['address']}), signing ML-DSA-44 {v['signing']['public_key'][:12]}…, "
              f"manifest {v['manifest_len']} bytes, reference {v['signing']['validator_reference'][:12]}…")


def public_validators(vals):
    return [{k: v[k] for k in ("name", "master_type", "manifest", "manifest_len", "master", "signing",
                               "master_entry_index", "signing_entry_index")} for v in vals]


def cmd_configs(a):
    vals = json.load(open(os.path.join(a.keys, "validators.json")))
    amend = dict(AMENDMENTS)
    if a.mode == "control":
        del amend["OnChainManifests"]
    nodes = a.nodes.split(",")
    for n in nodes:
        d = os.path.join(a.run, f"n{n}")
        os.makedirs(os.path.join(d, "db"), exist_ok=True)
        token = vals[int(n) - 1]["token"]
        lines = [
            "[server]", "port_peer", "port_rpc", "port_ws", "",
            "[port_peer]", f"port = 1591{n}", "ip = 127.0.0.1", "protocol = peer", "",
            "[port_rpc]", f"port = 1592{n}", "ip = 127.0.0.1", "admin = 127.0.0.1", "protocol = http", "",
            "[port_ws]", f"port = 1593{n}", "ip = 127.0.0.1", "admin = 127.0.0.1", "protocol = ws", "",
            "[network_id]", str(NETWORK_ID), "", "[peer_private]", "1", "",
            "[ips_fixed]", *[f"127.0.0.1 1591{m}" for m in ("1", "2", "3") if m != n], "",
            "[node_size]", "tiny", "", "[node_db]", "type=NuDB", f"path={d}/db/nudb", "",
            "[database_path]", f"{d}/db", "", "[debug_logfile]", f"{d}/debug.log", "",
            "[validator_key_type]", "dilithium", "",
            "[validator_token]", *[token[i:i + 76] for i in range(0, len(token), 76)], "",
            "[validators]", *[v["master"]["node_public"] for v in vals], "",
        ]
        if not a.no_features:
            lines += ["[features]", "Quantum", ""]
        lines += ["[amendments]", *[f"{i} {name}" for name, i in amend.items()], "", "[ssl_verify]", "0", ""]
        path = os.path.join(d, "xrpld.cfg")
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write("\n".join(lines))
    print(f"  configs for n{',n'.join(nodes)}: [validator_token] (ML-DSA-44 signing key), "
          f"{'no [features]' if a.no_features else '[features] Quantum'}, [amendments] {' '.join(amend)}")


# ---- the drill --------------------------------------------------------------------------------------------------

class Net:
    def __init__(self, port):
        self.url = f"http://127.0.0.1:{port}"

    def rpc(self, method, params=None):
        body = json.dumps({"method": method, "params": [params or {}]}).encode()
        for attempt in range(5):
            try:
                with urllib.request.urlopen(urllib.request.Request(self.url, body), timeout=30) as r:
                    return json.loads(r.read())["result"]
            except Exception:
                if attempt == 4:
                    raise
                time.sleep(1)

    def validated(self):
        v = self.rpc("server_info").get("info", {}).get("validated_ledger") or {}
        return v.get("seq", 0)

    def current(self):
        return self.rpc("ledger_current")["ledger_current_index"]

    def wait_validated(self, seq, timeout=300):
        t0 = time.time()
        while self.validated() < seq:
            if time.time() - t0 > timeout:
                raise RuntimeError(f"no validated ledger {seq} after {timeout} s")
            time.sleep(0.5)

    def account(self, address, ledger="current"):
        r = self.rpc("account_info", {"account": address, "ledger_index": ledger})
        return r.get("account_data")

    def entry(self, index, ledger="validated"):
        r = self.rpc("ledger_entry", {"index": index, "ledger_index": ledger})
        return r.get("node"), r.get("error")


class Drill:
    def __init__(self, a):
        self.a, self.net, self.tool = a, Net(a.rpc), Tool(a.tool)
        self.vals = json.load(open(os.path.join(a.keys, "validators.json")))
        self.rows, self.pending, self.accounts, self.notes = [], [], {}, {}
        self.secrets = {}
        st = self.net.rpc("server_state")["state"]["validated_ledger"]
        self.base, self.reserve, self.inc = st["base_fee"], st["reserve_base"], st["reserve_inc"]
        print(f"  fees: base {self.base} drops, reserve {self.reserve} + {self.inc} per object")

    # -- keys
    def new_account(self, name, key_type):
        seed = self.tool("keygen")["seed"]
        pub = self.tool("keys-as", seed, key_type)
        self.secrets[name] = {"seed": seed, "type": key_type}
        self.accounts[name] = {"name": name, "type": key_type, **pub}
        return self.accounts[name]

    def seed(self, name):
        return self.secrets[name]["seed"]

    def addr(self, name):
        return GENESIS if name == "G" else self.accounts[name]["address"]

    def save_secrets(self):
        path = os.path.join(self.a.keys, f"accounts-{self.a.mode}.json")
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(self.secrets, f, indent=1)

    # -- transactions
    def fields(self, account, tx, fee=None, lls=6, seq=None):
        if seq is None:
            seq = self.net.account(account)["Sequence"]
        return {"Account": account, **tx, "Sequence": seq, "Fee": str(fee if fee is not None else self.base * 2),
                "LastLedgerSequence": self.net.current() + lls, "NetworkID": NETWORK_ID}

    def sign(self, name, tx, how="key"):
        """Sign as account `name`: "key" with its own key (any type), "ref" by its ML-DSA-44 key's F1 reference."""
        if name == "G":
            return self.tool("sign-as", GENESIS_SEED, "secp256k1", tx)
        if how == "ref":
            return self.tool("sign-ref", self.seed(name), tx)
        return self.tool("sign-as", self.seed(name), self.secrets[name]["type"], tx)

    def submit(self, rid, group, intent, signed_by, blob, expect_prelim, expect_final, tx_type=None, note="",
               manifest=None):
        params = {"manifest": manifest} if manifest else {"tx_blob": blob}
        r = self.net.rpc("submit", params)
        if "engine_result" in r:
            prelim = r["engine_result"]
            detail = r.get("engine_result_message", "")
        else:
            prelim = r.get("error", "?")
            detail = r.get("error_exception") or r.get("error_message") or ""
        if manifest and "tx_blob" in r:
            blob = r["tx_blob"]
        h = tx_id(blob) if blob else None
        tj = r.get("tx_json") or {}
        lls = tj.get("LastLedgerSequence")
        row = {"id": rid, "group": group, "intent": intent, "tx_type": tx_type or tj.get("TransactionType"),
               "signed_by": signed_by, "hash": h, "prelim": prelim, "prelim_detail": detail,
               "expected_prelim": expect_prelim, "expected_final": expect_final, "final": None,
               "ledger_index": None, "note": note, "blob": blob,
               "submitted_at_ledger": self.net.current(), "last_ledger_sequence": lls,
               "fee": tj.get("Fee")}
        # The same bytes as an earlier submission are the same transaction: a SetManifest envelope does not consume
        # the account's Sequence, so submitting one manifest twice builds the identical envelope (and ID).
        first = next((x for x in self.rows if h and x.get("hash") == h), None)
        if first:
            row["same_id_as"] = first["id"]
            row["note"] = (row["note"] + " " if row["note"] else "") + f"byte-identical to {first['id']}: the same transaction ID"
        self.rows.append(row)
        self.pending.append(row)
        print(f"  {rid:<6} {intent[:70]:<70} -> {prelim}")
        return row

    def send(self, rid, group, intent, signed_by, signed, expect_prelim, expect_final, note=""):
        lls = signed["tx_json"].get("LastLedgerSequence")
        row = self.submit(rid, group, intent, signed_by, signed["tx_blob"], expect_prelim, expect_final,
                          tx_type=signed["tx_json"].get("TransactionType"), note=note)
        row["last_ledger_sequence"] = lls
        if signed.get("hash"):
            assert signed["hash"].upper() == row["hash"], "the SDK's ID is the SHA-512Half of the blob"
        return row

    def settle(self, timeout=240):
        """Wait until every pending transaction is in a validated ledger, or can no longer be (its
        LastLedgerSequence validated without it, or 8 ledgers passed for one with none)."""
        t0 = time.time()
        while self.pending:
            v = self.net.validated()
            for row in list(self.pending):
                if not row["hash"]:  # refused before it became a transaction (an RPC error with no blob)
                    row["final"] = NOT_IN_LEDGER
                    self.pending.remove(row)
                    continue
                if row.get("same_id_as"):  # its ID's outcome belongs to the first submission
                    row["final"] = f"same ID as {row['same_id_as']}"
                    self.pending.remove(row)
                    continue
                r = self.net.rpc("tx", {"transaction": row["hash"]})
                if r.get("validated"):
                    row["final"] = r["meta"]["TransactionResult"]
                    row["ledger_index"] = r["ledger_index"]
                    row["meta"] = r["meta"]
                    self.pending.remove(row)
                    continue
                last = row["last_ledger_sequence"] or row["submitted_at_ledger"] + 8
                if v > last:
                    row["final"] = NOT_IN_LEDGER
                    row["tx_status"] = r.get("error") or ("known, not validated" if r.get("hash") else "?")
                    self.pending.remove(row)
            if self.pending:
                if time.time() - t0 > timeout:
                    for row in self.pending:
                        row["final"] = f"undecided after {timeout} s"
                    self.pending.clear()
                    break
                time.sleep(1)
        for row in self.rows:
            if "match" not in row and row["final"] is not None:
                ep = row["expected_prelim"]
                ep = ep if isinstance(ep, list) else [ep]
                row["match"] = (any(row["prelim"] == e or e in (row["prelim"] + " " + row["prelim_detail"]) for e in ep)
                                and row["final"] == row["expected_final"])
                mark = "ok " if row["match"] else "MISMATCH"
                print(f"  {mark} {row['id']:<6} prelim {row['prelim']:<20} final {row['final']:<26} "
                      f"ledger {row['ledger_index']}")

    def pay(self, rid, group, src, dst, drops, how="key", expect=("tesSUCCESS", "tesSUCCESS"), intent=None,
            signed_by=None, fee=None, lls=6):
        tx = self.fields(self.addr(src), {"TransactionType": "Payment", "Destination": self.addr(dst),
                                          "Amount": str(drops)}, fee=fee, lls=lls)
        s = self.sign(src, tx, how)
        return self.send(rid, group, intent or f"{src} pays {dst} {drops} drops", signed_by, s, *expect)

    # -- the scenario
    def run(self):
        a, net, t = self.a, self.net, self.tool
        mode = a.mode
        info = {f"n{i}": Net(15920 + i).rpc("server_info")["info"] for i in (1, 2, 3)}
        self.notes["server_info_start"] = {k: {"build_version": v.get("build_version"),
                                               "server_state": v.get("server_state"),
                                               "pubkey_node_chars": len(v.get("pubkey_node", "")),
                                               "pubkey_validator": v.get("pubkey_validator"),
                                               "validation_quorum": v.get("validation_quorum"),
                                               "peers": v.get("peers")} for k, v in info.items()}
        feats = net.rpc("feature")["features"]
        self.notes["features"] = {name: feats.get(i, {}).get("enabled") for name, i in AMENDMENTS.items()}
        print(f"  enabled: {self.notes['features']}")
        self.notes["first_ledger"] = net.validated()

        # -- A. accounts, funded by the genesis account (secp256k1)
        print("== A. accounts")
        V = {}
        for v in self.vals:
            V[v["name"]] = v
            self.accounts[f"{v['name']}m"] = {"name": f"{v['name']}m", "type": v["master_type"], **v["master"]}
            self.secrets[f"{v['name']}m"] = {"seed": v["master_seed"], "type": v["master_type"]}
        specs = [("S", "secp256k1"), ("E", "ed25519"), ("D1", "dilithium"), ("B", "dilithium"), ("C", "dilithium"),
                 ("M", "secp256k1"), ("W", "dilithium"), ("X", "dilithium"), ("Y", "dilithium"), ("Z", "secp256k1"),
                 ("K2", "dilithium"), ("K3", "dilithium"), ("K4", "dilithium"), ("K7", "dilithium"),
                 ("Kbad", "dilithium"), ("KZ", "dilithium"), ("Q", "dilithium"), ("Q2", "dilithium"),
                 ("Q2s", "dilithium"), ("U", "dilithium"), ("Us", "dilithium")]
        for name, kt in specs:
            self.new_account(name, kt)
        self.save_secrets()
        fund = ["v1m", "v2m", "v3m", "S", "E", "D1", "B", "C", "M", "W", "X", "Y", "Q", "Q2"]
        if mode == "control":
            fund = ["v1m", "v2m", "v3m", "S", "D1"]
        for i, name in enumerate(fund, 1):
            self.pay(f"A{i}", "A setup", "G", name, 1000_000_000, signed_by="secp256k1 (genesis)",
                     intent=f"fund {name} ({self.accounts[name]['type']}) with 1000 XRP")
        if mode != "control":
            self.pay(f"A{len(fund) + 1}", "A setup", "G", "Z", self.reserve + 5000, signed_by="secp256k1 (genesis)",
                     intent="fund Z with the base reserve + 5000 drops (too little for one more object)")
        self.settle()
        self.notes["accounts_created_at"] = {r["intent"].split()[1]: r["ledger_index"] for r in self.rows
                                             if r["group"] == "A setup"}

        if mode == "control":
            return self.run_control(V)

        # -- B. ordinary signatures of three key types
        print("== B. one payment per key type")
        self.pay("B1", "B key types", "S", "G", 1_000_000, signed_by="secp256k1 (33 bytes)")
        self.pay("B2", "B key types", "E", "G", 1_000_000, signed_by="Ed25519 (33 bytes)")
        self.pay("B3", "B key types", "D1", "G", 1_000_000, signed_by="ML-DSA-44, plain 1312-byte key")
        self.settle()

        # -- C. validator manifests on the ledger (OnChainManifests)
        print("== C. validator manifests (SetManifest through submit {manifest})")
        for i, name in enumerate(("v1", "v2", "v3"), 1):
            v = V[name]
            self.submit(f"C{i}", "C manifests", f"publish {name}'s manifest ({v['master_type']} master, ML-DSA-44 "
                        f"signing key, {v['manifest_len']} bytes)", "none: the manifest's two signatures", None,
                        "tesSUCCESS", "tesSUCCESS", manifest=v["manifest"])
        self.settle()
        self.notes["manifests_validated_in"] = max(r["ledger_index"] for r in self.rows if r["id"] in ("C1", "C2", "C3"))
        net.wait_validated(self.notes["manifests_validated_in"])
        self.check_manifest_entries(V)
        self.submit("C4", "C manifests", "publish v1's manifest again (same sequence)", "none", None,
                    "tefPAST_MANIFEST_SEQ", "same ID as C1", manifest=V["v1"]["manifest"])
        q = t("manifest", self.seed("Q"), V["v1"]["signing_seed"], "1")
        self.submit("C5", "C manifests", "a new master Q claims v1's signing key", "none", None,
                    "tefMANIFEST_KEY_IN_USE", NOT_IN_LEDGER, manifest=q["manifest"])
        u = t("manifest", self.seed("U"), self.seed("Us"), "1")
        self.submit("C6", "C manifests", "a manifest whose master's account does not exist", "none", None,
                    "terNO_ACCOUNT", NOT_IN_LEDGER, manifest=u["manifest"])
        q2 = t("manifest", self.seed("Q2"), self.seed("Q2s"), "1")
        self.submit("C7", "C manifests", "master Q2 (not a validator) publishes a manifest", "none", None,
                    "tesSUCCESS", "tesSUCCESS", manifest=q2["manifest"])
        self.settle()
        q2r = t("manifest-revoke", self.seed("Q2"), "dilithium")
        self.submit("C8", "C manifests", "master Q2 revokes itself (sequence 2^32-1)", "none", None,
                    "tesSUCCESS", "tesSUCCESS", manifest=q2r["manifest"])
        self.settle()
        tx = self.fields(self.addr("Q2"), {"TransactionType": "AccountDelete", "Destination": GENESIS}, fee=self.inc)
        self.send("C9", "C manifests", "AccountDelete of Q2, whose manifest is a revocation", "ML-DSA-44 plain",
                  self.sign("Q2", tx), "tecHAS_OBLIGATIONS", "tecHAS_OBLIGATIONS")
        self.settle()

        # -- D. PQKeySet
        print("== D. PQKeySet")
        k1_fee = t("fee", str(self.base), {"TransactionType": "PQKeySet", "PQPublicKey": "F002" + self.accounts["D1"]["public_key"]})["fee_drops"]
        self.notes["pq_key_set_fee"] = k1_fee
        for rid, fee, exp in (("D1", k1_fee - 1, ("telINSUF_FEE_P", NOT_IN_LEDGER)), ("D2", k1_fee, ("tesSUCCESS", "tesSUCCESS"))):
            tx = self.fields(self.addr("D1"), {}, fee=fee)
            s = t("pqkeyset-a", self.seed("D1"), tx)
            self.send(rid, "D PQKeySet", f"D1 publishes its own key, proof (a) self-reference, fee {fee} "
                      f"({'one drop under' if fee < k1_fee else 'exact'})", "F1 reference to the key it publishes", s, *exp)
            self.settle()
        for rid, fee, exp in (("D3", k1_fee - 1, ("telINSUF_FEE_P", NOT_IN_LEDGER)), ("D4", k1_fee, ("tesSUCCESS", "tesSUCCESS"))):
            tx = self.fields(self.addr("S"), {}, fee=fee)
            s = t("pqkeyset-b", self.seed("K2"), self.seed("S"), "secp256k1", tx)
            self.send(rid, "D PQKeySet", f"S publishes key K2, proof (b) PQKeySignature, fee {fee} "
                      f"({'one drop under' if fee < k1_fee else 'exact'})", "secp256k1 + PQKeySignature", s, *exp)
            self.settle()
        tx = self.fields(self.addr("S"), {}, fee=k1_fee)
        self.send("D5", "D PQKeySet", "S publishes D1's key again (an entry exists)", "secp256k1 + PQKeySignature",
                  t("pqkeyset-b", self.seed("D1"), self.seed("S"), "secp256k1", tx), "tecDUPLICATE", "tecDUPLICATE")
        both = self.fields(self.addr("S"), {"TransactionType": "PQKeySet", "PQPublicKey": "F002" + self.accounts["K7"]["public_key"],
                                           "PQKeyID": self.accounts["K7"]["key_id"]}, fee=k1_fee)
        self.send("D6", "D PQKeySet", "PQKeySet with both PQPublicKey and PQKeyID", "secp256k1",
                  self.sign("S", both), "temMALFORMED", NOT_IN_LEDGER)
        uov = self.fields(self.addr("S"), {"TransactionType": "PQKeySet", "PQPublicKey": "F001" + self.accounts["K7"]["public_key"],
                                          "PQKeySignature": "00" * 2420}, fee=k1_fee)
        self.send("D7", "D PQKeySet", "PQKeySet with a type-01 (UOV) key form", "secp256k1",
                  self.sign("S", uov), "temMALFORMED", NOT_IN_LEDGER)
        tx = self.fields(self.addr("Z"), {}, fee=k1_fee)
        self.send("D8", "D PQKeySet", "Z publishes key KZ with too little XRP for one more owner reserve",
                  "secp256k1 + PQKeySignature", t("pqkeyset-b", self.seed("KZ"), self.seed("Z"), "secp256k1", tx),
                  "tecINSUFFICIENT_RESERVE", "tecINSUFFICIENT_RESERVE")
        for rid, who in (("D9", "C"), ("D10", "W")):
            tx = self.fields(self.addr(who), {}, fee=k1_fee)
            self.send(rid, "D PQKeySet", f"{who} publishes its own key, proof (a)", "F1 reference to the key it publishes",
                      t("pqkeyset-a", self.seed(who), tx), "tesSUCCESS", "tesSUCCESS")
        tx = self.fields(self.addr("M"), {}, fee=k1_fee)
        self.send("D11", "D PQKeySet", "M publishes key K3 (for its signer list), proof (b)", "secp256k1 + PQKeySignature",
                  t("pqkeyset-b", self.seed("K3"), self.seed("M"), "secp256k1", tx), "tesSUCCESS", "tesSUCCESS")
        self.settle()
        self.check_pq_entry("D1", "D1")
        self.check_pq_entry("K2", "S")

        # -- E. signing by reference, everywhere a signature goes
        print("== E. signing by reference")
        self.pay("E1", "E references", "D1", "G", 1_000_000, how="ref", signed_by="F1 reference (21 bytes), master key")
        self.settle()
        self.pay("E2", "E references", "D1", "G", 1_000_000, signed_by="ML-DSA-44 plain 1312-byte key, after its entry exists")
        tx = self.fields(self.addr("E"), {"TransactionType": "SetRegularKey", "RegularKey": self.accounts["K2"]["address"]})
        self.send("E3", "E references", "E sets its regular key to K2's account (K2's key id)", "Ed25519", self.sign("E", tx),
                  "tesSUCCESS", "tesSUCCESS")
        tx = self.fields(self.addr("M"), {"TransactionType": "SignerListSet", "SignerQuorum": 3, "SignerEntries": [
            {"SignerEntry": {"Account": self.accounts[k]["address"], "SignerWeight": 1}} for k in ("K3", "K4", "S")]})
        self.send("E4", "E references", "M sets a signer list: K3 (by reference), K4 (plain ML-DSA-44), S (secp256k1); quorum 3",
                  "secp256k1", self.sign("M", tx), "tesSUCCESS", "tesSUCCESS")
        self.settle()
        tx = self.fields(self.addr("E"), {"TransactionType": "Payment", "Destination": GENESIS, "Amount": "1000000"})
        self.send("E5", "E references", "E pays, signed by K2's F1 reference as its regular key", "F1 reference, regular key",
                  t("sign-ref", self.seed("K2"), tx), "tesSUCCESS", "tesSUCCESS")
        ms = self.fields(self.addr("M"), {"TransactionType": "Payment", "Destination": GENESIS, "Amount": "1000000"},
                         fee=self.base * 4 * 2)
        msigned = t("multisign", ms, f"{self.seed('K3')}:dilithium:ref", f"{self.seed('K4')}:dilithium:key",
                    f"{self.seed('S')}:secp256k1:key")
        self.send("E6", "E references", "M pays, multi-signed by K3 (F1 reference), K4 (plain ML-DSA-44) and S (secp256k1)",
                  "3 signers: F1, ML-DSA-44, secp256k1", msigned, "tesSUCCESS", "tesSUCCESS")
        self.settle()
        batch_signed = self.batch()
        self.send("E7", "E references", "Batch (all or nothing) from D1: D1, B and C each pay S 1 XRP; BatchSigners "
                  "B (plain ML-DSA-44) and C (F1 reference)", "outer F1 reference; BatchSigners ML-DSA-44 + F1",
                  batch_signed, "tesSUCCESS", "tesSUCCESS")
        self.settle()
        self.batch_inners()
        tx = self.fields(self.addr("D1"), {"TransactionType": "PaymentChannelCreate", "Destination": self.addr("S"),
                                           "Amount": "10000000", "SettleDelay": 60,
                                           "PublicKey": self.accounts["D1"]["public_key"]})
        self.send("E8", "E references", "D1 opens a payment channel to S whose key is D1's ML-DSA-44 key (1312 bytes)",
                  "F1 reference", self.sign("D1", tx, "ref"), "tesSUCCESS", "tesSUCCESS")
        self.settle()
        chan = next((n["CreatedNode"]["LedgerIndex"] for n in self.rows[-1].get("meta", {}).get("AffectedNodes", [])
                     if n.get("CreatedNode", {}).get("LedgerEntryType") == "PayChannel"), None)
        self.notes["channel"] = chan
        if chan:
            claim = t("channel-claim", self.seed("D1"), "dilithium", chan, "1000000")
            tx = self.fields(self.addr("S"), {"TransactionType": "PaymentChannelClaim", "Channel": chan, "Balance": "1000000",
                                              "Amount": "1000000", "Signature": claim["signature"], "PublicKey": claim["public_key"]})
            self.send("E9", "E references", "S claims 1 XRP from the channel with D1's ML-DSA-44 claim signature (2420 bytes)",
                      "secp256k1; claim Signature ML-DSA-44", self.sign("S", tx), "tesSUCCESS", "tesSUCCESS")
            self.settle()

        # -- F. forgeries: one hex digit flipped in a signature
        print("== F. forgeries")
        forged = []
        for rid, src, how, label, sb in (("F1", "S", "key", "secp256k1 TxnSignature", "secp256k1"),
                                         ("F2", "E", "key", "Ed25519 TxnSignature", "Ed25519 (master)"),
                                         ("F3", "D1", "key", "ML-DSA-44 TxnSignature (plain key)", "ML-DSA-44 plain"),
                                         ("F4", "D1", "ref", "ML-DSA-44 TxnSignature by F1 reference", "F1 reference")):
            tx = self.fields(self.addr(src), {"TransactionType": "Payment", "Destination": GENESIS, "Amount": "1000"})
            s = self.sign(src, tx, how)
            forged.append((rid, f"a forged {label}", sb, s["tx_blob"], s["tx_json"]["TxnSignature"], "Payment"))
        tx = self.fields(self.addr("S"), {}, fee=k1_fee)
        s = t("pqkeyset-b", self.seed("K7"), self.seed("S"), "secp256k1", tx)
        forged.append(("F5", "a forged PQKeySignature (S publishes K7)", "secp256k1 + PQKeySignature", s["tx_blob"],
                       s["tx_json"]["PQKeySignature"], "PQKeySet"))
        ms = self.fields(self.addr("M"), {"TransactionType": "Payment", "Destination": GENESIS, "Amount": "1000"}, fee=self.base * 8)
        s = t("multisign", ms, f"{self.seed('K3')}:dilithium:ref", f"{self.seed('K4')}:dilithium:key", f"{self.seed('S')}:secp256k1:key")
        k3sig = next(e["Signer"]["TxnSignature"] for e in s["tx_json"]["Signers"]
                     if e["Signer"]["SigningPubKey"].upper() == self.accounts["K3"]["account_reference"])
        forged.append(("F6", "a forged multi-signature by F1 reference (K3)", "3 signers", s["tx_blob"], k3sig, "Payment"))
        s = self.batch(record=False)
        csig = next(e["BatchSigner"]["TxnSignature"] for e in s["tx_json"]["BatchSigners"]
                    if e["BatchSigner"]["Account"] == self.addr("C"))
        forged.append(("F7", "a forged BatchSigner signature by F1 reference (C)", "Batch", s["tx_blob"], csig, "Batch"))
        for rid, intent, sb, blob, sig, ttype in forged:
            bad = flip(blob, sig.upper())
            exp = "PQKeySignature: Invalid signature" if rid == "F5" else "invalidTransaction"
            self.submit(rid, "F forgeries", intent, sb, bad, exp, NOT_IN_LEDGER, tx_type=ttype)
        wrong = self.fields(self.addr("D1"), {"TransactionType": "Payment", "Destination": GENESIS, "Amount": "1000",
                                              "SigningPubKey": self.accounts["D1"]["account_reference"]})
        s = t("sign-raw", self.seed("Kbad"), "dilithium", wrong)
        self.submit("F8", "F forgeries", "D1's F1 reference, signed by another ML-DSA-44 key", "F1 reference, wrong key",
                    s["tx_blob"], "invalidTransaction", NOT_IN_LEDGER, tx_type="Payment")
        if chan:
            s = self.sign("S", self.fields(self.addr("S"), {"TransactionType": "PaymentChannelClaim", "Channel": chan,
                          "Balance": "2000000", "Amount": "2000000", "Signature": t("channel-claim", self.seed("D1"),
                          "dilithium", chan, "2000000")["signature"], "PublicKey": self.accounts["D1"]["public_key"]}))
            self.submit("F9", "F forgeries", "a forged ML-DSA-44 payment-channel claim signature",
                        "secp256k1; claim ML-DSA-44", flip(s["tx_blob"], s["tx_json"]["Signature"].upper()),
                        "temBAD_SIGNATURE", NOT_IN_LEDGER, tx_type="PaymentChannelClaim")
        for rid, spk, what in (("F10", "F002" + self.accounts["D1"]["public_key"], "the 1314-byte key form"),
                               ("F11", self.accounts["D1"]["validator_reference"], "a 33-byte validator reference (F2)")):
            tx = self.fields(self.addr("D1"), {"TransactionType": "Payment", "Destination": GENESIS, "Amount": "1000",
                                               "SigningPubKey": spk})
            s = t("sign-raw", self.seed("D1"), "dilithium", tx)
            self.submit(rid, "F forgeries", f"SigningPubKey = {what}, signed by its key", what, s["tx_blob"],
                        ["invalidTransaction", "temBAD_SIGNATURE"], NOT_IN_LEDGER, tx_type="Payment")
        self.settle()

        # -- G. unresolved references
        print("== G. references to keys that are not on the ledger")
        self.pay("G1", "G unresolved", "X", "G", 1000, how="ref", expect=("terNO_PQ_KEY", NOT_IN_LEDGER),
                 signed_by="F1 reference, never published", lls=4)
        self.pay("G2", "G unresolved", "Y", "G", 1000, how="ref", expect=("terNO_PQ_KEY", "tesSUCCESS"),
                 signed_by="F1 reference, published one ledger later", lls=10,
                 intent="Y pays G by F1 reference before its key is published; held, then the key is published")
        net.wait_validated(net.validated() + 1)
        tx = self.fields(self.addr("S"), {}, fee=k1_fee)
        self.send("G3", "G unresolved", "S publishes Y's key while Y's payment is held", "secp256k1 + PQKeySignature",
                  t("pqkeyset-b", self.seed("Y"), self.seed("S"), "secp256k1", tx), "tesSUCCESS", "tesSUCCESS")
        self.settle()

        # -- H. deleting a published key
        print("== H. PQKeySet deletes")
        for rid, who, kt, exp, intent in (("H1", "E", "ed25519", "tecNO_PERMISSION", "E (not the owner) deletes K2's entry"),
                                          ("H2", "S", "secp256k1", "tesSUCCESS", "S (the owner) deletes K2's entry")):
            tx = self.fields(self.addr(who), {})
            self.send(rid, "H deletes", intent, kt, t("pqdelete", self.seed(who), kt, tx, self.accounts["K2"]["key_id"]), exp, exp)
            self.settle()
        tx = self.fields(self.addr("S"), {})
        self.send("H3", "H deletes", "S deletes K2's entry again", "secp256k1",
                  t("pqdelete", self.seed("S"), "secp256k1", tx, self.accounts["K2"]["key_id"]), "tecNO_ENTRY", "tecNO_ENTRY")
        tx = self.fields(self.addr("E"), {"TransactionType": "Payment", "Destination": GENESIS, "Amount": "1000"}, lls=4)
        self.send("H4", "H deletes", "E pays by K2's reference (regular key) after the entry is gone", "F1 reference, regular key",
                  t("sign-ref", self.seed("K2"), tx), "terNO_PQ_KEY", NOT_IN_LEDGER)
        self.settle()

        # -- I. AccountDelete
        print("== I. AccountDelete")
        tx = self.fields(self.addr("W"), {"TransactionType": "AccountDelete", "Destination": GENESIS}, fee=self.inc)
        self.send("I1", "I AccountDelete", "W (owns a PQPublicKey entry) deletes itself too soon", "F1 reference",
                  self.sign("W", tx, "ref"), "tecTOO_SOON", "tecTOO_SOON")
        self.settle()
        w_seq = net.account(self.addr("W"))["Sequence"]
        v3_seq = net.account(self.addr("v3m"))["Sequence"]
        need = max(w_seq, v3_seq) + 256
        self.notes["account_delete_wait"] = {"W_sequence": w_seq, "v3_master_sequence": v3_seq, "open_ledger_needed": need,
                                             "started_at_validated": net.validated(), "started": time.time()}
        print(f"  waiting for the open ledger to reach {need} (W sequence {w_seq}, v3 master sequence {v3_seq})")
        self.wait_open(need)
        self.notes["account_delete_wait"]["ended_at_validated"] = net.validated()
        self.notes["account_delete_wait"]["seconds"] = round(time.time() - self.notes["account_delete_wait"]["started"])
        tx = self.fields(self.addr("W"), {"TransactionType": "AccountDelete", "Destination": GENESIS}, fee=self.inc)
        self.send("I2", "I AccountDelete", "W deletes itself; it owns a PQPublicKey entry", "F1 reference",
                  self.sign("W", tx, "ref"), "tesSUCCESS", "tesSUCCESS")
        self.settle()
        self.notes["after_W_deleted"] = {"pq_entry": self.entry_state(self.accounts["W"]["pq_entry_index"]),
                                         "deleted_types": self.deleted_types(self.rows[-1])}
        self.pay("I3", "I AccountDelete", "G", "W", 1000_000_000, signed_by="secp256k1 (genesis)",
                 intent="fund W again (a new account at the same address)")
        self.settle()
        self.pay("I4", "I AccountDelete", "W", "G", 1000, how="ref", expect=("terNO_PQ_KEY", NOT_IN_LEDGER),
                 signed_by="F1 reference to the deleted entry", lls=4,
                 intent="the new W pays by its old key's F1 reference (entry deleted with the old account)")
        self.settle()
        tx = self.fields(self.addr("v3m"), {"TransactionType": "AccountDelete", "Destination": GENESIS}, fee=self.inc)
        self.send("I5", "I AccountDelete", "validator v3's master account deletes itself; it holds v3's two Manifest entries",
                  "Ed25519 (v3's master key)", self.sign("v3m", tx), "tesSUCCESS", "tesSUCCESS")
        self.settle()
        self.notes["v3_master_deleted_in"] = self.rows[-1]["ledger_index"]
        self.notes["after_v3_master_deleted"] = {
            "master_entry": self.entry_state(V["v3"]["master_entry_index"]),
            "signing_entry": self.entry_state(V["v3"]["signing_entry_index"]),
            "deleted_types": self.deleted_types(self.rows[-1])}
        # Ledgers for the listener to see v3 sign with its full key again.
        net.wait_validated(self.notes["v3_master_deleted_in"] + 8)

    def run_control(self, V):
        net = self.net
        print("== control: OnChainManifests is off")
        for i, name in enumerate(("v1", "v2", "v3"), 1):
            r = net.rpc("submit", {"manifest": V[name]["manifest"]})
            self.notes.setdefault("submit_manifest", {})[name] = {k: r.get(k) for k in ("error", "error_message", "engine_result")}
            print(f"  submit {{manifest}} for {name}: {r.get('error') or r.get('engine_result')} {r.get('error_message', '')}")
        self.pay("R1", "control", "S", "G", 1_000_000, signed_by="secp256k1")
        self.pay("R2", "control", "D1", "G", 1_000_000, signed_by="ML-DSA-44 plain")
        self.settle()
        net.wait_validated(net.validated() + 15)

    # -- pieces
    def batch(self, record=True):
        d1 = self.net.account(self.addr("D1"))["Sequence"]
        inner = lambda src, seq: {"TransactionType": "Payment", "Account": self.addr(src), "Destination": self.addr("S"),
                                  "Amount": "1000000", "Sequence": seq, "Fee": "0", "SigningPubKey": "",
                                  "Flags": TF_INNER_BATCH_TXN, "NetworkID": NETWORK_ID}
        inners = [inner("D1", d1 + 1), inner("B", self.net.account(self.addr("B"))["Sequence"]),
                  inner("C", self.net.account(self.addr("C"))["Sequence"])]
        if record:
            self.notes["batch_inners"] = inners
        outer = self.fields(self.addr("D1"), {"TransactionType": "Batch", "Flags": TF_ALL_OR_NOTHING,
                                              "RawTransactions": [{"RawTransaction": x} for x in inners]},
                            fee=self.base * 12, seq=d1)
        with_signers = self.tool("batch-signers", outer, f"{self.seed('B')}:dilithium:{self.addr('B')}:key",
                                 f"{self.seed('C')}:dilithium:{self.addr('C')}:ref")["tx_json"]
        return self.tool("sign-ref", self.seed("D1"), with_signers)

    def batch_inners(self):
        for i, x in enumerate(self.notes["batch_inners"], 1):
            h = self.tool("encode", x)["hash"].upper()
            r = self.net.rpc("tx", {"transaction": h})
            row = {"id": f"E7.{i}", "group": "E references", "intent": f"inner: {x['Account'][:8]}… pays S 1 XRP",
                   "tx_type": "Payment (inner)", "signed_by": "none (the Batch's signers)", "hash": h,
                   "prelim": "(inside E7)", "prelim_detail": "", "expected_prelim": "(inside E7)",
                   "expected_final": "tesSUCCESS", "final": r.get("meta", {}).get("TransactionResult") if r.get("validated") else NOT_IN_LEDGER,
                   "ledger_index": r.get("ledger_index"), "note": "", "blob": self.tool("encode", x)["tx_blob"],
                   "submitted_at_ledger": None, "last_ledger_sequence": None, "fee": "0"}
            row["match"] = row["final"] == "tesSUCCESS"
            self.rows.append(row)
            print(f"  {'ok ' if row['match'] else 'MISMATCH'} {row['id']:<6} final {row['final']} ledger {row['ledger_index']}")

    def wait_open(self, need):
        """Wait until the open ledger is `need`. Keeps ledgers closing with a 1-drop filler payment whenever no ledger
        validated for 6 s (none was needed if the count stays 0)."""
        last, seen = self.net.validated(), time.time()
        fillers = []
        while self.net.current() < need:
            v = self.net.validated()
            if v != last:
                last, seen = v, time.time()
            elif time.time() - seen > 6:
                tx = self.fields(GENESIS, {"TransactionType": "Payment", "Destination": self.addr("S"), "Amount": "1"})
                r = self.net.rpc("submit", {"tx_blob": self.sign("G", tx)["tx_blob"]})
                fillers.append(r.get("engine_result"))
                seen = time.time()
            time.sleep(1)
        self.notes["account_delete_wait"]["filler_payments"] = len(fillers)

    def check_manifest_entries(self, V):
        out = {}
        for name, v in V.items():
            m, me = self.net.entry(v["master_entry_index"])
            s, se = self.net.entry(v["signing_entry_index"])
            acct = self.net.account(v["master"]["address"], "validated") or {}
            ok = (m is not None and s is not None and m.get("LedgerEntryType") == "Manifest"
                  and m["PublicKey"].upper() == v["master"]["public_key"] and m.get("SigningPubKey", "").upper() == v["signing"]["public_key"]
                  and s["PublicKey"].upper() == v["master"]["public_key"] and s.get("SigningPubKey", "").upper() == v["signing"]["public_key"]
                  and m.get("ManifestID") == v["signing_entry_index"] and s.get("ManifestID") == v["master_entry_index"]
                  and acct.get("ManifestID") == v["master_entry_index"])
            out[name] = {"ok": ok, "master_entry": me or "present", "signing_entry": se or "present",
                         "sequence": (m or {}).get("Sequence"), "owner_count": acct.get("OwnerCount"),
                         "account_manifest_id_is_master_entry": acct.get("ManifestID") == v["master_entry_index"],
                         "entry_fields": sorted((m or {}).keys())}
            print(f"  {'ok ' if ok else 'BAD'} {name}: both Manifest entries in the validated ledger, each naming the other; "
                  f"account OwnerCount {acct.get('OwnerCount')}")
        self.notes["manifest_entries"] = out

    def check_pq_entry(self, key, owner):
        node, err = self.net.entry(self.accounts[key]["pq_entry_index"])
        ok = (node is not None and node.get("Owner") == self.addr(owner) and node.get("PQPublicKeyType") == 2
              and node.get("PQPublicKeyData", "").upper() == self.accounts[key]["public_key"])
        self.notes.setdefault("pq_entries", {})[key] = {"ok": ok, "owner": (node or {}).get("Owner"), "error": err,
                                                        "fields": sorted((node or {}).keys())}
        print(f"  {'ok ' if ok else 'BAD'} PQPublicKey entry of {key}: owner {owner}, type 2, 1312-byte key")

    def entry_state(self, index):
        node, err = self.net.entry(index)
        return err or ("present" if node else "?")

    @staticmethod
    def deleted_types(row):
        return sorted(n["DeletedNode"]["LedgerEntryType"] for n in row.get("meta", {}).get("AffectedNodes", [])
                      if "DeletedNode" in n)

    # -- WitnessSeparation: every ledger, binary, checked by the SDK
    def ledgers(self):
        self.notes["ledger_verify"] = fetch_and_verify(self.a.out, [self.net], self.tool, self.rows, self.net.validated())

    def write(self):
        self.notes["last_ledger"] = self.net.validated()
        self.notes["server_info_end"] = {f"n{i}": Net(15920 + i).rpc("server_info")["info"].get("server_state") for i in (1, 2, 3)}
        rec = {"what": "transaction drill on a private network of XRPLF xrpld (xrplf/quantum @683bd971f0) validators "
                       "signing with ML-DSA-44 keys from validator tokens", "mode": self.a.mode,
               "network_id": NETWORK_ID, "fees": {"base": self.base, "reserve": self.reserve, "increment": self.inc},
               "validators": public_validators(self.vals), "accounts": self.accounts, "notes": self.notes,
               "transactions": self.rows}
        json.dump(rec, open(os.path.join(self.a.out, f"drill-transactions-{self.a.mode}.json"), "w"), indent=1)
        n = len(self.rows)
        m = sum(bool(r.get("match")) for r in self.rows)
        print(f"== {n} transactions, {m} as expected, {n - m} not")
        for r in self.rows:
            if not r.get("match"):
                print(f"  MISMATCH {r['id']}: {r['intent']}: prelim {r['prelim']} ({r['prelim_detail']}), final "
                      f"{r['final']}; expected {r['expected_prelim']} / {r['expected_final']}")
        return n - m


# ---- WitnessSeparation: every ledger, binary, checked by the SDK ------------------------------------------------

def fetch_and_verify(out, nets, tool, rows, last):
    """Fetch every ledger 2..last as a binary `ledger` answer in both API versions (the first node that has it):
    API v1 (`meta`), the form the engine's ws_sync reads, for pq_tx_tree_check; API v2 (`meta_blob`), the form the
    SDK's verify_ledger_response reads (as the referee asks). Verify each v2 answer with the SDK, and check that every
    drill transaction's stored blob is the submitted blob without its signatures."""
    print("== every ledger as binary; the SDK's verify_ledger_response")
    d1, d2 = os.path.join(out, "ledgers"), os.path.join(out, "ledgers-v2")
    os.makedirs(d1, exist_ok=True)
    os.makedirs(d2, exist_ok=True)
    results, stored_checks = [], []
    by_hash = {r["hash"]: r for r in rows if r.get("hash") and not r.get("same_id_as")}
    for seq in range(2, last + 1):
        q = {"ledger_index": seq, "transactions": True, "expand": True, "binary": True}
        ans1 = ans2 = None
        for net in nets:
            a1 = net.rpc("ledger", q)
            if "ledger" in a1:
                ans1, ans2 = a1, net.rpc("ledger", {**q, "api_version": 2})
                break
        if ans1 is None:
            results.append({"ledger_index": seq, "verified": False, "error": "no node holds this ledger"})
            continue
        json.dump({"result": ans1}, open(os.path.join(d1, f"ledger-{seq:06d}.json"), "w"))
        path = os.path.join(d2, f"ledger-{seq:06d}.json")
        json.dump({"result": ans2}, open(path, "w"))
        try:
            v = tool("ledger-verify", path)
            results.append({"ledger_index": seq, "verified": True, "transactions": len(v["transactions"]),
                            "omitted": v["omitted"], "old_rule_matches": v["old_rule_matches"],
                            "ledger_hash": v["ledger_hash"]})
        except Exception as e:
            results.append({"ledger_index": seq, "verified": False, "error": str(e)})
        for tx in ans2.get("ledger", {}).get("transactions", []):
            row = by_hash.get(tx.get("hash", "").upper())
            if row and row.get("blob"):
                stored = tool("strip", row["blob"])["stored_blob"]
                stored_checks.append({"id": row["id"], "ledger_index": seq,
                                      "stored_is_blob_without_signatures": stored == tx["tx_blob"].upper(),
                                      "stored_equals_submitted": tx["tx_blob"].upper() == row["blob"].upper()})
    ok = sum(r["verified"] for r in results)
    with_tx = [r for r in results if r.get("transactions")]
    print(f"  {ok} of {len(results)} ledgers verify ({len(with_tx)} hold transactions; "
          f"{sum(r['omitted'] for r in with_tx)} transactions stored without signatures; the old leaf rule matches "
          f"{sum(r['old_rule_matches'] for r in with_tx)} of the {len(with_tx)} with transactions)")
    for r in results:
        if not r["verified"]:
            print(f"  ledger {r['ledger_index']}: {r['error']}")
    print(f"  stored blob = the submitted blob without its signatures: "
          f"{sum(c['stored_is_blob_without_signatures'] for c in stored_checks)} of {len(stored_checks)} "
          f"(byte-identical to the submitted blob: {sum(c['stored_equals_submitted'] for c in stored_checks)})")
    json.dump(results, open(os.path.join(out, "sdk-ledger-verify.json"), "w"), indent=1)
    return {"ledgers": len(results), "verified": ok, "with_transactions": len(with_tx),
            "transactions": sum(r["transactions"] for r in with_tx), "omitted": sum(r["omitted"] for r in with_tx),
            "old_rule_matches": sum(r["old_rule_matches"] for r in with_tx), "range": [2, last],
            "stored_checks": stored_checks}


def cmd_ledgers(a):
    """Fetch and verify the ledgers again from nodes started on the drill's databases (after a run)."""
    path = os.path.join(a.out, f"drill-transactions-{a.mode}.json")
    rec = json.load(open(path))
    nets = [Net(int(p)) for p in a.rpc_list.split(",")]
    rec["notes"]["ledger_verify"] = fetch_and_verify(a.out, nets, Tool(a.tool), rec["transactions"],
                                                     rec["notes"]["last_ledger"])
    rec["notes"]["ledger_verify"]["refetched_from_stopped_nodes"] = True
    json.dump(rec, open(path, "w"), indent=1)


def cmd_drill(a):
    os.makedirs(a.out, exist_ok=True)
    d = Drill(a)
    try:
        d.run()
    finally:
        d.ledgers()
        bad = d.write()
    return 1 if bad else 0


def cmd_summary(a):
    """Join the drill with the listener's capture and the engine's tree check."""
    drill = json.load(open(os.path.join(a.out, f"drill-transactions-{a.mode}.json")))
    listen = json.load(open(os.path.join(a.out, f"pq-peer-capture-{a.mode}.json")))
    out = {"mode": a.mode, "listener_failed_checks": listen["failed_checks"], "validators": []}
    notes = drill["notes"]
    for v in drill["validators"]:
        label = f"ML-DSA-44 {v['signing']['public_key'][:12]}…"
        runs = next((x["runs"] for x in listen["validator_runs"] if x["key"] == label), [])
        out["validators"].append({"name": v["name"], "master_type": v["master_type"], "label": label, "runs": runs})
        print(f"  {v['name']} ({v['master_type']} master): " + ", ".join(f"{r['form']} {r['first']}-{r['last']}" for r in runs))
    if a.mode == "reference":
        m = notes.get("manifests_validated_in")
        firsts = {}
        for v in out["validators"]:
            f2 = [r for r in v["runs"] if r["form"] == "F2 reference"]
            firsts[v["name"]] = f2[0]["first"] if f2 else None
        out["manifests_validated_in"] = m
        out["first_f2_validation"] = firsts
        out["f2_only_after_manifests_validated"] = all(f is not None and f > m for f in firsts.values())
        d3 = notes.get("v3_master_deleted_in")
        v3 = next(v for v in out["validators"] if v["name"] == "v3")
        after = [r for r in v3["runs"] if r["form"] == "full key" and r["first"] > (d3 or 10**9)]
        out["v3_master_deleted_in"] = d3
        out["v3_full_key_again_from"] = after[0]["first"] if after else None
        print(f"  manifests validated in ledger {m}; first validation by reference: {firsts}; "
              f"all after it: {out['f2_only_after_manifests_validated']}")
        print(f"  v3's master account deleted in ledger {d3}; v3 signs with its full key again from ledger "
              f"{out['v3_full_key_again_from']}")
    tree_path = os.path.join(a.out, f"engine-tree-check-{a.mode}.json")
    if os.path.exists(tree_path):
        tree = json.load(open(tree_path))
        with_tx = [l for l in tree["ledgers"] if l.get("transactions")]
        out["engine_tree_check"] = {"pass": tree["pass"], "fail": tree["fail"], "errors": tree["errors"],
                                    "with_transactions": len(with_tx),
                                    "with_transactions_pass": sum(bool(l.get("root_ok") and l.get("ids_ok")) for l in with_tx),
                                    "empty_pass": sum(bool(l.get("root_ok") and l.get("ids_ok")) for l in tree["ledgers"] if not l.get("transactions"))}
        print(f"  engine tree check: {out['engine_tree_check']}")
    json.dump(out, open(os.path.join(a.out, f"summary-{a.mode}.json"), "w"), indent=1)


def cmd_table(a):
    """The transaction table as Markdown, from the drill's record."""
    drill = json.load(open(os.path.join(a.out, f"drill-transactions-{a.mode}.json")))
    lines = ["| # | Intent | Signed by | Hash | Preliminary | Final | Ledger | Expected | Match |",
             "|---|---|---|---|---|---|---|---|---|"]
    for r in drill["transactions"]:
        ep = r["expected_prelim"] if isinstance(r["expected_prelim"], str) else " or ".join(r["expected_prelim"])
        prelim = r["prelim"] + (f" ({r['prelim_detail']})" if r.get("prelim_detail") and r["prelim"] in
                                ("invalidTransaction", "notEnabled") else "")
        lines.append(f"| {r['id']} | {r['intent']}{' — ' + r['note'] if r.get('note') else ''} | {r['signed_by']} | "
                     f"`{(r['hash'] or '-')[:16]}…` | {prelim} | {r['final']} | {r['ledger_index'] or '—'} | "
                     f"{ep} / {r['expected_final']} | {'yes' if r.get('match') else '**no**'} |")
    open(os.path.join(a.out, f"drill-table-{a.mode}.md"), "w").write("\n".join(lines) + "\n")
    print("\n".join(lines))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("cmd", choices=["keys", "configs", "drill", "summary", "table", "ledgers"])
    p.add_argument("--keys")
    p.add_argument("--out")
    p.add_argument("--run")
    p.add_argument("--tool")
    p.add_argument("--rpc", type=int, default=15921)
    p.add_argument("--rpc-list", default="15921")
    p.add_argument("--mode", default="reference", choices=["reference", "control"])
    p.add_argument("--nodes", default="1,2,3")
    p.add_argument("--no-features", action="store_true")
    a = p.parse_args()
    return {"keys": cmd_keys, "configs": cmd_configs, "drill": cmd_drill, "summary": cmd_summary,
            "table": cmd_table, "ledgers": cmd_ledgers}[a.cmd](a) or 0


if __name__ == "__main__":
    sys.exit(main())
