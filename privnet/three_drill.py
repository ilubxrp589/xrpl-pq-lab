#!/usr/bin/env python3
"""The three-algorithm drill (2026-12-14): ML-DSA-65, SLH-DSA-SHA2-128s and SHRINCS transactions through XRPLF's xrpld
5f17c29 (AlphaNet's build, built here) and through our engine's mempool check, compared verdict by verdict.

The plumbing, the mapping and the record format are the 12-08 mempool drill's (mempool_drill.py, imported here); the
rows and their expected answers are the engine doc's §9.1 (docs/post-quantum/three-algorithms-2026-12-14.md), written
and committed before this ran. Every transaction is signed by our SDK's pq_referee (pq/shrincs @e8df739, told the
network with `--profile alphanet --network-id 24199`).

    python3 -I three_drill.py smoke --ref <pq_referee>                    every SDK command used, offline
    python3 -I -u three_drill.py run --mode on|off --ref <pq_referee> --check <pq_mempool_check> --out <dir> \
        --keys <dir, mode 700, for the leaf files>

`on` (net 1): the three amendments on, with Quantum, QuantumUOV, QuantumFalcon, OnChainManifests and BatchV1_1.
`off` (net 2): the three off, the others on.
`kt-off`, `kt-on`, `kt-mix` (open question Q4, the engine doc's §10): every key type in the three fields xrpld holds to
`enabledPublicKeyType` (a channel's PublicKey at create and at claim, an AccountSet MessageKey), with the key-type
amendments all off, all on, and mixed (Quantum, QuantumMLDSA65, QuantumShrincs on; QuantumFalcon, QuantumSphincs,
Passkey, QuantumUOV off). Classic secp256k1 validators; the expected verdicts are §10.5, committed before the run.
`pk-on`, `pk-off` (2026-12-14, the engine doc docs/post-quantum/passkey-2026-12-14.md §8): P-256 keys and passkey
signatures in every place xrpld 5f17c29 checks one, Passkey on or vetoed (BatchV1_1 on); this driver is the
authenticator (software P-256 keys from python3 `cryptography`, in memory only). `smoke-passkey` checks its signing-data
constructions offline against SDK secp256k1 signatures; `pk-table` prints the expected verdicts.
`lp-on`, `lp-off`, `lp-ctoff` (Lether L4, 2026-12-15, the engine doc docs/post-quantum/lether-l4-2026-12-15.md §5):
confidential MPT transactions with GENUINE lattice proofs, made by XRPLF's C prover through the test-only driver
lattice-proof-driver.c (`--driver`, built on the build machine; the secrets live in its memory only), and forgeries of
them; `smoke-lattice-proofs` checks the driver's five proofs offline (with `--oracle`, against the C verifier);
`lp-table` prints the expected verdicts.
`lo-on`, `lo-off`, `lo-ctoff` (Lether L6, 2026-12-15, the engine doc lether-l4-2026-12-15.md §7): the same with every
lattice proof made by OUR SDK's prover through pq_referee's lattice-* commands (`--ref`: a referee built with the
`lattice` feature), the lattice secrets drawn here and given to it on standard input only; `smoke-lattice-ours` runs
every command offline; `lo-table` prints the expected verdicts.
`lc-on` (Lether L7, 2026-12-15, the engine doc lether-l4-2026-12-15.md §9): a confidential Send's CredentialIDs, our
prover's proofs, the engine's checker built from the L7 code; `lc-table` prints the expected verdicts.
`sa-on` (L8, 2026-12-15, the engine doc signing-authority-2026-12-15.md §4): who may sign (regular keys secp256k1 and
ML-DSA-65, a disabled master, a random key, multi-signing, a confidential Send by a regular key); `--pq-ref` is a
referee with the ML-DSA-65 commands; the checker runs with `--signing-authority on`; `sa-table` prints the expected
verdicts.
`ol-on` (L9, 2026-12-15, the engine doc open-ledger-2026-12-15.md §6): the open ledger, back to back: pairs of dependent
transactions, the second submitted before the first is validated; the checker runs with `--signing-authority on
--in-flight on`, a second one with `--in-flight off`; `ol-table` prints the expected verdicts.
`vl` (GAP E, 2026-12-17, the engine doc vote-lock-2026-12-17.md §5): ConfidentialVoting's vote lock against the
engine's ConfidentialMPTConvert prediction; `--driver` is the test-only ballot-proof-driver.c; `vl-table` prints the
expected verdicts.
`bl`, `bl-off` (2026-12-17, the engine doc ballots-2026-12-17.md §5): ConfidentialVoting's four ballot types in the
engine, with ConfidentialVoting on and off; `--driver` as for `vl`; `bl-table` prints the expected verdicts.
`bo` (2026-12-17, the same doc's §7): ballots of 2, 3, 4 and 8 options and a vote on each, on `bl`'s network;
`bo-table` prints the expected verdicts.
Seeds stay in this process's memory; leaf files (a SHRINCS key's used-leaf counter, no seed) stay in --keys. No record
holds a seed or a secret key.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mempool_drill as md  # noqa: E402
from mempool_drill import (ACCOUNTS, CHECKER, OUT, REF, TXS, TF_ALL_OR_NOTHING, TF_INNER_BATCH_TXN, XRP,  # noqa: E402
                           NETWORK_ID, need, rpc, submit, tool)

THREE = ("QuantumMLDSA65", "QuantumSphincs", "QuantumShrincs")
OTHERS = ("Quantum", "QuantumUOV", "QuantumFalcon", "OnChainManifests", "BatchV1_1")
KEYGEN = {"ml-dsa-65": "mldsa65-keygen", "sphincs": "slhdsa-keygen", "shrincs": "shrincs-keygen"}
SIGN = {"ml-dsa-65": "mldsa65-sign", "sphincs": "slhdsa-sign", "shrincs": "shrincs-sign"}
PFX = {"ml-dsa-65": "mldsa65", "sphincs": "slhdsa", "shrincs": "shrincs"}
NAME = {"ml-dsa-65": "ML-DSA-65", "sphincs": "SLH-DSA", "shrincs": "SHRINCS", "secp256k1": "secp256k1",
        "falcon": "Falcon-512"}
KEY_LEN = {"ml-dsa-65": 1952, "sphincs": 33, "shrincs": 49}
SIG_LEN = {"ml-dsa-65": 3309, "sphincs": 7856, "shrincs": 5777}
TF_CLOSE = 0x00020000
GATE = {"ml-dsa-65": "ML-DSA-65 key before QuantumMLDSA65",
        "sphincs": "SLH-DSA-SHA2-128s (sphincs) key before QuantumSphincs",
        "shrincs": "SHRINCS key before QuantumShrincs"}
SEED, KIND, LEAVES = {}, {}, {}           # in memory only; LEAVES: label -> leaf file
KEYDIR = [None]

# The row §9.1 adds to the 12-08 mapping.
md.MAPPING.append(("submit {manifest} refused by the RPC itself (invalidParams, \"The manifest does not parse or "
                   "verify, or it has no canonical Fee.\": xrpld builds no transaction)",
                   "Invalid, on the envelope the driver built"))
_xrpld_class = md.xrpld_class

# ---- Q4: every key type (2026-12-14) --------------------------------------------------------------------------------
KT_GATES = ("Quantum", "QuantumUOV", "QuantumFalcon", "QuantumMLDSA65", "QuantumSphincs", "QuantumShrincs", "Passkey")
KT_NETS = {"kt-off": (), "kt-on": KT_GATES, "kt-mix": ("Quantum", "QuantumMLDSA65", "QuantumShrincs")}
# (number, name, how the key is made, the amendment xrpld 5f17c29's enabledPublicKeyType needs: None always, "never").
KT_FORMS = [
    (1, "secp256k1", "secp256k1", None),
    (2, "Ed25519", "ed25519", None),
    (3, "ML-DSA-44", "dilithium", "Quantum"),
    (4, "Falcon-512", "falcon", "QuantumFalcon"),
    (5, "UOV account reference (F1)", "uov-ref", "never"),
    (6, "UOV validator reference (F2)", "uov-vref", "never"),
    (7, "ML-DSA-65", "ml-dsa-65", "QuantumMLDSA65"),
    (8, "SLH-DSA-SHA2-128s", "sphincs", "QuantumSphincs"),
    (9, "SHRINCS", "shrincs", "QuantumShrincs"),
    (10, "P-256", "p256", "Passkey"),
]
P256_HELD = "the engine does not verify P-256"


def kt_enabled(gate, on):
    return gate is None or (gate != "never" and gate in on)


def kt_expected(form, field, on):
    """(xrpld prelim, xrpld final or None, engine verdict, known) for one key form in one field under `on`: §10.5."""
    _, _, how, gate = form
    ok = kt_enabled(gate, on)
    if field == "create":
        return ("tesSUCCESS", "tesSUCCESS", "Valid", "") if ok else ("temMALFORMED", None, "Invalid:temMALFORMED", "")
    if field == "claim":
        if ok and how == "p256":
            return "temBAD_SIGNATURE", None, "Held:" + P256_HELD, "p256-claim"
        return ("tesSUCCESS", "tesSUCCESS", "Valid", "") if ok else ("temMALFORMED", None, "Invalid:temMALFORMED", "")
    return ("tesSUCCESS", "tesSUCCESS", "Valid", "") if ok else ("telBAD_PUBLIC_KEY", None, "Held:telBAD_PUBLIC_KEY", "")


md.MAPPING.append(("DOCUMENTED: a P-256 channel claim under Passkey: xrpld verifies its signature (here a wrong one: "
                   "temBAD_SIGNATURE)", "Held (\"the engine does not verify P-256 (Passkey) claim signatures\"): the "
                   "engine has no P-256 verification, so it never relays one"))
_judge = md.judge


def judge(rec):
    e = rec["engine"].get("validated", {})
    if (rec.get("known") == "ballot-type" and e.get("verdict") == "Invalid"
            and (e.get("reason") or "").startswith("invalidTransaction: Invalid transaction type 21")
            and xrpld_class(rec["prelim"], rec["final"], rec.get("prelim_detail")) == "accepted"):
        return "documented", ("the ballot types (214-217) are not ported (GAP E, vote-lock-2026-12-17.md §2): the "
                              "engine refuses the type, xrpld applies it")
    if (rec.get("known") == "p256-claim" and rec["engine"].get("validated", {}).get("verdict") == "Held"
            and xrpld_class(rec["prelim"], rec["final"], rec.get("prelim_detail")) == "refused"):
        return "documented", "the engine verifies no P-256 signature: held, never relayed; xrpld verifies it"
    return _judge(rec)


md.judge = judge


def xrpld_class(prelim, final, detail):
    if prelim == "invalidParams" and "manifest does not parse" in (detail or ""):
        return "refused"
    return _xrpld_class(prelim, final, detail)


md.xrpld_class = xrpld_class


def tool_raw(*args):
    """pq_referee without the stop on a non-zero exit (its verify commands exit 1 on a forgery)."""
    p = subprocess.run([REF[0], *md.NUMBERING, *args], capture_output=True, text=True, timeout=300)
    try:
        out = json.loads(p.stdout) if p.stdout.strip() else {}
    except ValueError:
        out = {}
    return p.returncode, out


def vl(n):
    if n <= 192:
        return f"{n:02X}"
    if n <= 12480:
        a = n - 193
        return f"{193 + (a >> 8):02X}{a & 0xFF:02X}"
    a = n - 12481
    return f"{241 + (a >> 16):02X}{(a >> 8) & 0xFF:02X}{a & 0xFF:02X}"


def make(labels):
    """Keys made by the SDK; seeds kept in memory. `kind` secp256k1 makes a classic key from a fresh family seed."""
    out = {}
    for label, kind in labels:
        if kind == "secp256k1":
            s = tool("uov-keygen")["seed"]
            k = dict(tool("keys-as", s, "secp256k1"), seed=s)
        else:
            k = tool(KEYGEN[kind])
            need(k["key_type"] == kind and k["public_key_len"] == KEY_LEN[kind], f"{label}: a {NAME[kind]} key")
        SEED[label], KIND[label] = k["seed"], kind
        out[label] = md.keep(label, k, kind)
    return out


def leaves(label):
    path = os.path.join(KEYDIR[0], f"leaves-{label}-{int(time.time())}.json")
    i = tool("shrincs-leaves-init", SEED[label], path)
    need(i.get("next") == 0, f"{label}: a fresh leaf file (next leaf 0, {i.get('budget')} leaves)")
    LEAVES[label] = path


def sign(label, tx, step, want=None):
    """`tx` signed by `label`'s key (stateful when it has a leaf file); the SDK must verify its own signature."""
    kind = KIND[label]
    if kind == "secp256k1":
        return tool("sign-as", SEED[label], "secp256k1", json.dumps(tx))
    args = [SIGN[kind]] + (["--leaves", LEAVES[label]] if label in LEAVES else []) + [SEED[label], json.dumps(tx)]
    s = tool(*args)
    ok = s.get("verify") is True and s.get("numbering") == "alphanet"
    if label in LEAVES:
        used = (s.get("leaves") or {}).get("used") or []
        ok = ok and len(used) == 1 and used[0].get("path") == "stateful"
        if want is not None:
            ok = ok and used[0].get("counter") == want
    else:
        ok = ok and s.get("signature_len") == SIG_LEN[kind]
    need(ok, f"{step}: the SDK verifies its {NAME[kind]} signature"
         + (" (stateful, from the leaf file)" if label in LEAVES else "") + " under AlphaNet's numbers")
    return s


def by(label, stateful=None):
    kind = KIND[label]
    if kind == "secp256k1":
        return "secp256k1, our SDK `sign-as`"
    st = " (stateful, `--leaves`)" if label in LEAVES else (" (stateless)" if kind == "shrincs" else "")
    return f"{NAME[kind]}{st}, our SDK `{SIGN[kind]}`"


def forged(g, blob, what):
    """A forgery of the genuine `g`: the SDK must refuse it."""
    kind = next(k for k, v in KEY_LEN.items() if len(g["tx_json"]["SigningPubKey"]) // 2 == v)
    rc, v = tool_raw(f"{PFX[kind]}-verify", blob)
    need(v.get("verify") is not True, f"the SDK refuses the forgery ({what}): exit {rc}, verify {v.get('verify')}")
    return {"tx_blob": blob, "hash": md.txid(blob), "tx_json": g["tx_json"]}


def re_encode(tx_json, **changes):
    return tool("encode", json.dumps(dict(tx_json, **changes)))["tx_blob"].upper()


def forge_index(g):
    """The stateful signature's leaf index changed (its last index byte, low bit), as the lab's stateful drill did."""
    sig = g["tx_json"]["TxnSignature"].upper()
    depth = 255 - int(sig[:2], 16)
    return md.flip(g["tx_blob"].upper(), sig, 17 + (min(depth, 64) + 7) // 8 - 1)


def inner(addr, src, seq, dst, amt):
    return {"RawTransaction": {"TransactionType": "Payment", "Account": addr[src], "Destination": addr[dst],
                               "Amount": str(amt * XRP), "Sequence": seq, "Fee": "0", "SigningPubKey": "",
                               "Flags": TF_INNER_BATCH_TXN, "NetworkID": NETWORK_ID}}


def channel_of(rec):
    return next(n["CreatedNode"]["LedgerIndex"] for n in (rpc("tx", transaction=rec["hash"])["meta"]["AffectedNodes"])
                if n.get("CreatedNode", {}).get("LedgerEntryType") == "PayChannel")


def base_fee():
    return int(rpc("server_state")["state"]["validated_ledger"]["base_fee"])


def manifest_rows(labels):
    """The SetManifest rows: a SHRINCS and a SLH-DSA master, each with a Falcon-512 signing key (the SDK's
    `falcon-manifest`), and an ML-DSA-65 master the SDK will not make (the first manifest, its master key replaced)."""
    rows = []
    for step, kind, acct in labels:
        m, f = tool(KEYGEN[kind]), tool("falcon-keygen")
        man = tool("falcon-manifest", m["seed"], kind, f["seed"], "1")
        need(man["verify"] is True and man["master_public_key_len"] == KEY_LEN[kind],
             f"{step}: the SDK's manifest ({NAME[kind]} master, Falcon-512 signing key, {man['manifest_len']:,} bytes) "
             "verifies")
        rows.append((step, kind, acct, man))
    return rows


def submit_manifest(step, kind, man, fee_base, expect_prelim, expect_final, expect_engine, note=""):
    fee = fee_base * (100 + 10 * man["manifest_len"])
    env = tool("uov-envelope", man["manifest"], str(fee))
    return submit(step, "SetManifest", f"submit {{manifest}}: a {NAME[kind]} master + Falcon-512 signing key "
                  f"({man['manifest_len']:,} bytes) at the canonical fee ({fee:,} drops); the engine checks our SDK's "
                  "identical envelope", env, "none on the envelope (xrpld builds SetManifest)", [NAME[kind], "Falcon-512"],
                  expect_prelim, expect_final, expect_engine, manifest=man["manifest"], note=note,
                  signing_tool="our SDK `falcon-manifest`; the envelope our SDK's `uov-envelope`")


def mldsa65_manifest(steps, man, fee_base):
    """`man` with its master key replaced by an ML-DSA-65 key; the envelope built here from the SDK's, its Account and
    Fee changed to match (xrpld refuses the key's type before it reads a signature, and so does the engine)."""
    k = tool("mldsa65-keygen")
    old_key = man["master_public_key"].upper()
    old = "71" + vl(len(old_key) // 2) + old_key
    need(man["manifest"].upper().count(old) == 1, "the master key field is in the manifest once")
    new_man = man["manifest"].upper().replace(old, "71" + vl(1952) + k["public_key"].upper())
    fee = fee_base * (100 + 10 * (len(new_man) // 2))
    e0 = tool("uov-envelope", man["manifest"], str(fee_base * (100 + 10 * man["manifest_len"])))
    env = e0["tx_blob"].upper()
    acct_old = md.b58decode(e0["tx_json"]["Account"])[1:21].hex().upper()
    acct_new = md.b58decode(k["address"])[1:21].hex().upper()
    fee_old = f"68{0x4000000000000000 | (fee_base * (100 + 10 * man['manifest_len'])):016X}"
    need(env.count("8114" + acct_old) == 1 and env.count(fee_old) == 1 and env.count(man["manifest"].upper()) == 1,
         "the envelope's Account, Fee and manifest are each in it once")
    blob = env.replace(man["manifest"].upper(), new_man).replace("8114" + acct_old, "8114" + acct_new)
    blob = blob.replace(fee_old, f"68{0x4000000000000000 | fee:016X}")
    signed = {"tx_blob": blob, "hash": md.txid(blob), "tx_json": {"TransactionType": "SetManifest"}}
    a, b = steps
    intent = (f"{{manifest}}: an ML-DSA-65 master (1,952 bytes) + Falcon-512 signing key ({len(new_man) // 2:,} bytes), "
              "the SDK's manifest with its master key replaced (the SDK will not make one)")
    submit(a, "SetManifest", "submit " + intent + "; the engine checks the envelope built here", signed,
           "none (built by this driver)", ["ML-DSA-65", "Falcon-512"], "invalidParams", None, "Invalid",
           manifest=new_man, signing_tool="none: built by this driver from our SDK's manifest")
    if b:
        submit(b, "SetManifest", "the same envelope, submitted as a blob", signed, "none (built by this driver)",
               ["ML-DSA-65", "Falcon-512"], "invalidTransaction", None, "Invalid",
               signing_tool="none: built by this driver from our SDK's manifest")


# ---- net 1 ----------------------------------------------------------------------------------------------------------
def drill_on(a):
    b = md.base
    made = make([("MA", "ml-dsa-65"), ("MB", "ml-dsa-65"), ("SA", "sphincs"), ("SB", "sphincs"), ("HA", "shrincs"),
                  ("LB", "shrincs"), ("K1", "sphincs"), ("K2", "ml-dsa-65"), ("K3", "shrincs")])
    leaves("LB")
    leaves("K3")
    (q1, q2) = manifest_rows([("Q1", "shrincs", "QH"), ("Q2", "sphincs", "QS")])
    for step, kind, acct, man in (q1, q2):
        made[acct] = md.keep(acct, {"address": man["master_account"], "public_key": man["master_public_key"]},
                             f"{kind} (a manifest's master)")
    md.fund(made, ["MA", "MB", "SA", "SB", "HA", "LB", "QH", "QS"])
    addr = {k: v["address"] for k, v in ACCOUNTS.items()}
    addr.update({k: made[k]["address"] for k in ("K1", "K2", "K3")})
    pk = {k: made[k]["public_key"] for k in made if "public_key" in made[k]}

    # P. one payment per algorithm (SHRINCS both ways)
    for step, src, dst, amt, want in (("P1", "MA", "SA", 10, None), ("P2", "SA", "HA", 10, None),
                                      ("P3", "HA", "MB", 10, None), ("P4", "LB", "MA", 10, 0)):
        s = sign(src, b(addr[src], "Payment", Destination=addr[dst], Amount=str(amt * XRP)), step, want)
        submit(step, NAME[KIND[src]], f"Payment {src} → {dst} ({amt} XRP), {by(src)}", s, by(src), [NAME[KIND[src]]],
               "tesSUCCESS", "tesSUCCESS", "Valid")

    # R. regular keys of each algorithm
    for st, acct, key, amt, want in (("R1", "MA", "K1", 1, None), ("R3", "SA", "K3", 1, 0), ("R5", "HA", "K2", 1, None)):
        s = sign(acct, b(addr[acct], "SetRegularKey", RegularKey=addr[key]), st)
        r = submit(st, "regular key", f"SetRegularKey: {acct} ({NAME[KIND[acct]]}) sets {key} ({NAME[KIND[key]]}, no "
                   "account of its own)", s, by(acct), [NAME[KIND[acct]]], "tesSUCCESS", "tesSUCCESS", "Valid")
        st2 = f"R{int(st[1]) + 1}"
        if r["final"] == "tesSUCCESS":
            s = sign(key, b(addr[acct], "Payment", Destination=addr["MB"], Amount=str(amt * XRP)), st2, want)
            need(s["tx_json"]["SigningPubKey"].upper() == pk[key].upper(), f"{st2}: signed by the regular key")
            submit(st2, "regular key", f"Payment from {acct} ({amt} XRP) signed by its regular key {key}, {by(key)}",
                   s, by(key) + " (regular key)", [NAME[KIND[key]]], "tesSUCCESS", "tesSUCCESS", "Valid")

    # M. multi-signing: ML-DSA-65, SLH-DSA and SHRINCS (stateful) signers on MB
    s = sign("MB", b(addr["MB"], "SignerListSet", SignerQuorum=3, SignerEntries=[
        {"SignerEntry": {"Account": addr[x], "SignerWeight": 1}} for x in ("MA", "SB", "LB")]), "M1")
    m1 = submit("M1", "multi-sign", "SignerListSet on MB: MA (ML-DSA-65), SB (SLH-DSA), LB (SHRINCS), quorum 3", s,
                by("MB"), ["ML-DSA-65"], "tesSUCCESS", "tesSUCCESS", "Valid")
    if m1["final"] == "tesSUCCESS":
        tx = b(addr["MB"], "Payment", n_sig=4, Destination=addr["SA"], Amount=str(4 * XRP))
        s = tool("shrincs-multisign", json.dumps(tx), f"{SEED['MA']}:ml-dsa-65", f"{SEED['SB']}:sphincs",
                 f"{SEED['LB']}:shrincs", "--leaves", LEAVES["LB"])
        signers = {e["Signer"]["SigningPubKey"].upper(): e["Signer"] for e in s["tx_json"]["Signers"]}
        need(s["verify"] is True and sorted(len(k) // 2 for k in signers) == [33, 49, 1952],
             "M2: three Signers (SLH-DSA 33 B, SHRINCS 49 B, ML-DSA-65 1,952 B) verify")
        sb_sig = signers[pk["SB"].upper()]["TxnSignature"]
        fb = md.flip(s["tx_blob"].upper(), sb_sig.upper(), 100)
        fg = {"tx_blob": fb, "hash": md.txid(fb), "tx_json": s["tx_json"]}
        submit("M3", "forgery", "forgery: M2 with SB's Signer signature one byte flipped (sent before M2)", fg,
               "our SDK `shrincs-multisign --leaves`, then one byte flipped by this driver",
               ["ML-DSA-65", "SLH-DSA", "SHRINCS"], "invalidTransaction", None, "Invalid", note="byte 100 XOR 0x01")
        submit("M2", "multi-sign", "Payment from MB (4 XRP) multi-signed by MA (ML-DSA-65), SB (SLH-DSA) and LB "
               "(SHRINCS, stateful)", s, "our SDK `shrincs-multisign --leaves`", ["ML-DSA-65", "SLH-DSA", "SHRINCS"],
               "tesSUCCESS", "tesSUCCESS", "Valid")

    # B. Batch, each algorithm outside and as a BatchSigner
    for step, outer, signer, cmd in (("B1", "MA", "SA", "slhdsa-batch"), ("B2", "LB", "MB", "shrincs-batch"),
                                     ("B3", "SB", "HA", "shrincs-batch")):
        so, ss = md.seq_of(addr[outer]), md.seq_of(addr[signer])
        bt = b(addr[outer], "Batch", n_sig=5, Flags=TF_ALL_OR_NOTHING, Sequence=so,
               RawTransactions=[inner(addr, outer, so + 1, "SA" if outer != "SA" else "MA", 1),
                                inner(addr, signer, ss, "SA" if signer != "SA" else "MA", 1)])
        extra = ["--leaves", LEAVES[outer]] if outer in LEAVES else []
        s = tool(cmd, SEED[outer], KIND[outer], json.dumps(bt), f"{SEED[signer]}:{KIND[signer]}:{addr[signer]}",
                 *extra)
        need(s["verify"] is True and s["batch_signers_verify"] is True and len(s["inner_transactions"]) == 2,
             f"{step}: the outer {NAME[KIND[outer]]} signature and the {NAME[KIND[signer]]} BatchSigner verify")
        what = (f"Batch (all or nothing), outer {NAME[KIND[outer]]} ({outer}"
                f"{', stateful' if outer in LEAVES else ''}), BatchSigner {NAME[KIND[signer]]} ({signer}); 2 inner "
                "payments")
        if step == "B3":
            bsig = s["tx_json"]["BatchSigners"][0]["BatchSigner"]["TxnSignature"].upper()
            fb = md.flip(s["tx_blob"].upper(), bsig, 100)
            submit("B4", "forgery", "forgery: B3 with its BatchSigner signature one byte flipped (sent before B3)",
                   {"tx_blob": fb, "hash": md.txid(fb), "tx_json": s["tx_json"]},
                   f"our SDK `{cmd}`, then one byte flipped by this driver", [NAME[KIND[outer]], NAME[KIND[signer]]],
                   "invalidTransaction", None, "Invalid", note="BatchSigner signature byte 100 XOR 0x01")
        r = submit(step, "Batch", what, s, f"our SDK `{cmd}`" + (" --leaves" if extra else ""),
                   [NAME[KIND[outer]], NAME[KIND[signer]]], "tesSUCCESS", "tesSUCCESS", "Valid")
        if r["final"] == "tesSUCCESS":
            md.inner_rows(r, s, [f"{outer} pays 1 XRP", f"{signer} pays 1 XRP"])

    # C. payment channels with a key of each algorithm
    s = sign("SA", b(addr["SA"], "PaymentChannelCreate", Destination=addr["MA"], Amount=str(10 * XRP),
                     SettleDelay=3600, PublicKey=pk["SA"]), "C1")
    c1 = submit("C1", "channel", "PaymentChannelCreate SA → MA (10 XRP), the 33-byte SLH-DSA key as the channel key", s,
                by("SA"), ["SLH-DSA"], "tesSUCCESS", "tesSUCCESS", "Valid")
    if c1["final"] == "tesSUCCESS":
        chan = channel_of(c1)
        cl = tool("slhdsa-claim", SEED["SA"], chan, str(2 * XRP))
        need(cl["verify"] is True and cl["signature_len"] == 7856, "C2: the SDK's SLH-DSA claim signature verifies")
        at = 3928
        bad = cl["signature"][:2 * at] + f"{int(cl['signature'][2 * at:2 * at + 2], 16) ^ 1:02X}" + \
            cl["signature"][2 * at + 2:]
        claim = lambda sig: b(addr["MA"], "PaymentChannelClaim", Channel=chan, Balance=str(2 * XRP),  # noqa: E731
                              Amount=str(2 * XRP), Signature=sig, PublicKey=pk["SA"])
        submit("C2", "forgery", "forgery: MA claims C1 with the SLH-DSA claim signature one byte flipped",
               sign("MA", claim(bad), "C2"), by("MA") + " (claim signature from `slhdsa-claim`, one byte flipped)",
               ["ML-DSA-65", "SLH-DSA"], "temBAD_SIGNATURE", None, "Invalid:temBAD_SIGNATURE",
               note=f"the claim signature's byte {at} XOR 0x01")
        submit("C3", "channel", "MA claims 2 XRP of C1 with our SDK's 7,856-byte SLH-DSA claim signature",
               sign("MA", claim(cl["signature"]), "C3"), by("MA") + " (claim signature from `slhdsa-claim`)",
               ["ML-DSA-65", "SLH-DSA"], "tesSUCCESS", "tesSUCCESS", "Valid")
    for cs, owner, dest, cmd in (("C4", "MB", "SB", "mldsa65-claim"), ("C6", "LB", "MA", "shrincs-claim")):
        s = sign(owner, b(addr[owner], "PaymentChannelCreate", Destination=addr[dest], Amount=str(10 * XRP),
                          SettleDelay=3600, PublicKey=pk[owner]), cs)
        c = submit(cs, "channel", f"PaymentChannelCreate {owner} → {dest} (10 XRP), the "
                   f"{KEY_LEN[KIND[owner]]:,}-byte {NAME[KIND[owner]]} key as the channel key", s, by(owner),
                   [NAME[KIND[owner]]], "tesSUCCESS", "tesSUCCESS", "Valid")
        st2 = f"C{int(cs[1]) + 1}"
        if c["final"] == "tesSUCCESS":
            chan = channel_of(c)
            extra = ["--leaves", LEAVES[owner]] if owner in LEAVES else []
            cl = tool(cmd, SEED[owner], chan, str(2 * XRP), *extra)
            need(cl["verify"] is True, f"{st2}: the SDK's {NAME[KIND[owner]]} claim signature verifies "
                 f"({cl.get('signature_len')} bytes)")
            s = sign(dest, b(addr[dest], "PaymentChannelClaim", Channel=chan, Balance=str(2 * XRP),
                             Amount=str(2 * XRP), Signature=cl["signature"], PublicKey=pk[owner]), st2)
            submit(st2, "channel", f"{dest} claims 2 XRP with our SDK's {cl.get('signature_len'):,}-byte "
                   f"{NAME[KIND[owner]]} claim signature" + (" (stateful)" if extra else ""), s,
                   by(dest) + f" (claim signature from `{cmd}`{' --leaves' if extra else ''})",
                   [NAME[KIND[dest]], NAME[KIND[owner]]], "tesSUCCESS", "tesSUCCESS", "Valid")

    # X. forgeries, refused at submit; then the genuine payments they were made from (G1-G4)
    gs = {"G1": ("MB", "MA"), "G2": ("SB", "MA"), "G3": ("HA", "SA"), "G4": ("LB", "SB")}
    # 80 ledgers of room: seventeen forgeries go to both sides before the four genuine payments do.
    lls = md.validated_seq() + 80
    g = {k: sign(src, b(addr[src], "Payment", Destination=addr[dst], Amount=str(XRP), LastLedgerSequence=lls), k)
         for k, (src, dst) in gs.items()}
    xn = [0]

    def x(gk, blob, what):
        xn[0] += 1
        step = f"X{xn[0]}"
        src = gs[gk][0]
        fg = forged(g[gk], blob, what)
        submit(step, "forgery", f"forgery of {gk} ({NAME[KIND[src]]}"
               f"{', stateful' if src in LEAVES else ''}): {what}", fg,
               f"{by(src)}, then changed by this driver", [NAME[KIND[src]]], "invalidTransaction", None, "Invalid",
               note=what)
    for gk in ("G1", "G2", "G3"):
        t, src = g[gk]["tx_json"], gs[gk][0]
        sig, key = t["TxnSignature"].upper(), t["SigningPubKey"].upper()
        x(gk, md.flip(g[gk]["tx_blob"].upper(), sig, 100), "one signature byte flipped")
        x(gk, re_encode(t, TxnSignature=sig[:-2]), f"signature cut to {len(sig) // 2 - 1:,} bytes")
        x(gk, re_encode(t, TxnSignature=sig + "00"), f"one byte added ({len(sig) // 2 + 1:,} bytes)")
        if KIND[src] == "sphincs":
            x(gk, re_encode(t, SigningPubKey="F7" + key[2:]), "the key's header F5 changed to F7")
        if KIND[src] == "shrincs":
            x(gk, re_encode(t, SigningPubKey="F5" + key[2:]), "the key's header F7 changed to F5")
        x(gk, re_encode(t, Amount=str(int(t["Amount"]) + 1)), "the amount raised by one drop under the same signature")
    t4 = g["G4"]["tx_json"]
    x("G4", md.flip(g["G4"]["tx_blob"].upper(), t4["TxnSignature"].upper(), 100), "one signature byte flipped")
    x("G4", forge_index(g["G4"]), "its leaf index changed (the signature claims another leaf)")
    x("G4", re_encode(t4, Amount=str(int(t4["Amount"]) + 1)), "the amount raised by one drop under the same signature")
    for gk, (src, dst) in gs.items():
        submit(gk, NAME[KIND[src]], f"the genuine payment {src} → {dst} (1 XRP) the forgeries were made from, "
               f"{by(src)}", g[gk], by(src), [NAME[KIND[src]]], "tesSUCCESS", "tesSUCCESS", "Valid")

    # Q. SetManifest
    fee_base = base_fee()
    for step, kind, acct, man in (q1, q2):
        submit_manifest(step, kind, man, fee_base, "tesSUCCESS", "tesSUCCESS", "Valid")
        OUT["notes"].setdefault("set_manifest", {})[step] = {k: man[k] for k in (
            "manifest_len", "manifest_sha256", "master_account", "master_entry_index", "signing_entry_index")}
    mldsa65_manifest(("Q3", "Q4"), q1[3], fee_base)
    for step in ("Q1", "Q2"):
        man = (q1 if step == "Q1" else q2)[3]
        e = rpc("ledger_entry", index=man["master_entry_index"], ledger_index="validated")
        OUT["notes"]["set_manifest"][step]["manifest_entry"] = (e.get("node") or {}).get("LedgerEntryType") or e.get("error")


# ---- net 2 ----------------------------------------------------------------------------------------------------------
def drill_off(a):
    b = md.base
    made = make([("MA", "ml-dsa-65"), ("SA", "sphincs"), ("HA", "shrincs"), ("LB", "shrincs"), ("K1", "sphincs"),
                  ("CA", "secp256k1"), ("CB", "secp256k1")])
    leaves("LB")
    md.fund(made, ["MA", "SA", "HA", "LB", "CA", "CB"])
    addr = {k: v["address"] for k, v in ACCOUNTS.items()}
    addr["K1"] = made["K1"]["address"]
    pk = {k: made[k]["public_key"] for k in made}
    for step, src in (("N1", "MA"), ("N2", "SA"), ("N3", "HA"), ("N4", "LB")):
        s = sign(src, b(addr[src], "Payment", Destination=addr["CA"], Amount=str(XRP)), step, 0 if src == "LB" else None)
        submit(step, "gate", f"Payment {src} → CA (1 XRP), {by(src)}, with {THREE[('ml-dsa-65', 'sphincs', 'shrincs').index(KIND[src])]} off",
               s, by(src), [NAME[KIND[src]]], "invalidTransaction", None, "Invalid:" + GATE[KIND[src]])
    s = sign("CA", b(addr["CA"], "SetRegularKey", RegularKey=addr["K1"]), "N5")
    submit("N5", "regular key", "SetRegularKey: CA (secp256k1) sets K1 (an SLH-DSA key's account ID)", s, by("CA"),
           ["secp256k1"], "tesSUCCESS", "tesSUCCESS", "Valid")
    s = sign("K1", b(addr["CA"], "Payment", Destination=addr["CB"], Amount=str(XRP)), "N6")
    submit("N6", "gate", "Payment from CA signed by its SLH-DSA regular key K1", s, by("K1") + " (regular key)",
           ["SLH-DSA"], "invalidTransaction", None, "Invalid:" + GATE["sphincs"])
    s = sign("CA", b(addr["CA"], "SignerListSet", SignerQuorum=2, SignerEntries=[
        {"SignerEntry": {"Account": addr[x], "SignerWeight": 1}} for x in ("MA", "CB")]), "N7")
    n7 = submit("N7", "multi-sign", "SignerListSet on CA: MA (an ML-DSA-65 key's account) and CB, quorum 2", s, by("CA"),
                ["secp256k1"], "tesSUCCESS", "tesSUCCESS", "Valid")
    if n7["final"] == "tesSUCCESS":
        tx = b(addr["CA"], "Payment", n_sig=3, Destination=addr["CB"], Amount=str(XRP))
        s = tool("mldsa65-multisign", json.dumps(tx), f"{SEED['MA']}:ml-dsa-65", f"{SEED['CB']}:secp256k1")
        need(sorted(len(e["Signer"]["SigningPubKey"]) // 2 for e in s["tx_json"]["Signers"]) == [33, 1952],
             "N8: two Signers (secp256k1, ML-DSA-65)")
        submit("N8", "gate", "Payment from CA multi-signed by MA (ML-DSA-65) and CB (secp256k1)", s,
               "our SDK `mldsa65-multisign`", ["ML-DSA-65", "secp256k1"], "invalidTransaction", None,
               "Invalid:" + GATE["ml-dsa-65"])
    so, ss = md.seq_of(addr["CB"]), md.seq_of(addr["HA"])
    bt = b(addr["CB"], "Batch", n_sig=5, Flags=TF_ALL_OR_NOTHING, Sequence=so,
           RawTransactions=[inner(addr, "CB", so + 1, "CA", 1), inner(addr, "HA", ss, "CA", 1)])
    s = tool("shrincs-batch", SEED["CB"], "secp256k1", json.dumps(bt), f"{SEED['HA']}:shrincs:{addr['HA']}")
    need(len(s["tx_json"].get("BatchSigners", [])) == 1, "N9: one BatchSigner (SHRINCS)")
    submit("N9", "gate", "Batch, outer CB (secp256k1), BatchSigner HA (SHRINCS)", s, "our SDK `shrincs-batch`",
           ["secp256k1", "SHRINCS"], "invalidTransaction", None, "Invalid:" + GATE["shrincs"])
    for step, key in (("N10", "SA"), ("N11", "HA"), ("N12", "MA")):
        s = sign("CB", b(addr["CB"], "PaymentChannelCreate", Destination=addr["CA"], Amount=str(XRP), SettleDelay=60,
                         PublicKey=pk[key]), step)
        submit(step, "channel key", f"PaymentChannelCreate by CB with a {NAME[KIND[key]]} channel key "
               f"({KEY_LEN[KIND[key]]:,} bytes)", s, by("CB"), ["secp256k1"], "temMALFORMED", None,
               "Invalid:temMALFORMED")
    for step, key in (("N13", "HA"), ("N14", "SA")):
        s = sign("CB", b(addr["CB"], "AccountSet", MessageKey=pk[key]), step)
        submit(step, "message key", f"AccountSet by CB with MessageKey a {NAME[KIND[key]]} key", s, by("CB"),
               ["secp256k1"], "telBAD_PUBLIC_KEY", None, "Held:telBAD_PUBLIC_KEY")
    (q5, q6) = manifest_rows([("Q5", "shrincs", None), ("Q6", "sphincs", None)])
    fee_base = base_fee()
    for step, kind, _, man in (q5, q6):
        submit_manifest(step, kind, man, fee_base, "temMALFORMED", None, "Invalid:temMALFORMED",
                        note="preflight: validatorKeysEnabled (the master's amendment is off)")
    mldsa65_manifest(("Q7", None), q5[3], fee_base)


def drill_keytypes(a):
    """Q4: for each key form, a PaymentChannelCreate with it as the channel key (CA → CB), a PaymentChannelClaim by CB
    with it and its own claim signature (on its channel when the create succeeded, else on the secp256k1 channel: the
    type is checked before the channel), and an AccountSet MessageKey of it (CA). Expected: §10.5, kt_expected."""
    b = md.base
    on = KT_NETS[a.mode]
    made = make([("CA", "secp256k1"), ("CB", "secp256k1")])
    md.fund(made, ["CA", "CB"])
    addr = {k: v["address"] for k, v in ACCOUNTS.items()}
    keys, seeds = {}, {}
    for n, name, how, _ in KT_FORMS:
        if how in ("uov-ref", "uov-vref"):
            u = tool("uov-keygen")
            keys[n] = (u["reference"] if how == "uov-ref" else u["validator_reference"]).upper()
        elif how == "p256":
            keys[n] = "F6" + os.urandom(64).hex().upper()
        else:
            seeds[n] = tool("uov-keygen")["seed"]
            keys[n] = tool("keys-as", seeds[n], how)["public_key"].upper()
        OUT["notes"].setdefault("keys", {})[f"K{n}"] = {"form": name, "bytes": len(keys[n]) // 2,
                                                         "first_byte": keys[n][:2], "public_key": keys[n],
                                                         "made_by": "our SDK `uov-keygen`" if how.startswith("uov")
                                                         else "this driver (65 bytes, F6 and 64 random bytes: the "
                                                         "shape only)" if how == "p256" else f"our SDK `keys-as {how}`"}
    shape = {"5": 21, "6": 33, "10": 65}
    for n, name, how, _ in KT_FORMS:
        if str(n) in shape:
            need(len(keys[n]) // 2 == shape[str(n)], f"K{n}: {name} is {shape[str(n)]} bytes")
    secp_channel = None
    for form in KT_FORMS:
        n, name, how, gate = form
        rule = "always" if gate is None else ("never (enabledPublicKeyType: KeyType::UOV is nullopt)"
                                              if gate == "never" else f"{gate} {'on' if gate in on else 'off'}")
        # C: the create
        p, f, e, k = kt_expected(form, "create", on)
        s = sign("CA", b(addr["CA"], "PaymentChannelCreate", Destination=addr["CB"], Amount=str(10 * XRP),
                         SettleDelay=3600, PublicKey=keys[n]), f"C{n}")
        c = submit(f"C{n}", "channel create", f"PaymentChannelCreate CA → CB (10 XRP), the channel key {name} "
                   f"({len(keys[n]) // 2} bytes); {rule}", s, by("CA"), ["secp256k1", name], p, f, e, known=k)
        chan = channel_of(c) if c["final"] == "tesSUCCESS" else None
        if n == 1:
            secp_channel = chan
            need(chan is not None, "C1: the secp256k1 channel exists (the claims of refused types name it)")
        target = chan or secp_channel
        # L: the claim
        p, f, e, k = kt_expected(form, "claim", on)
        if n in seeds:
            cl = tool("channel-claim", seeds[n], how, target, str(XRP))
            need(cl["public_key"].upper() == keys[n], f"L{n}: the claim signature is by the channel key")
            rc, v = tool_raw("claim-verify", target, str(XRP), cl["signature"], keys[n])
            need(v.get("verify") is True, f"L{n}: the SDK verifies its own {name} claim signature")
            sig, signer = cl["signature"].upper(), f"our SDK `channel-claim {how}`"
        else:
            sig, signer = "AB" * 64, "64 bytes of AB: no signature (the type is refused before it is read)" \
                if how != "p256" else "64 bytes of AB: not a P-256 signature"
        s = sign("CB", b(addr["CB"], "PaymentChannelClaim", Channel=target, Balance=str(XRP), Amount=str(XRP),
                         Signature=sig, PublicKey=keys[n]), f"L{n}")
        submit(f"L{n}", "channel claim", f"PaymentChannelClaim by CB of 1 XRP on "
               f"{'its own channel' if chan else 'the secp256k1 channel C1'}, PublicKey {name}, signature: {signer}; "
               f"{rule}", s, by("CB"), ["secp256k1", name], p, f, e, known=k)
        # M: the MessageKey
        p, f, e, k = kt_expected(form, "message", on)
        s = sign("CA", b(addr["CA"], "AccountSet", MessageKey=keys[n]), f"M{n}")
        submit(f"M{n}", "message key", f"AccountSet by CA, MessageKey {name} ({len(keys[n]) // 2} bytes); {rule}", s,
               by("CA"), ["secp256k1", name], p, f, e, known=k)


def smoke_keytypes(a):
    """Offline: every key type the drill makes, its claim signature, and the SDK's own check of it."""
    REF[0] = a.ref
    chan = "5DB01B7FFED6B67E6B0414DED11E051D2EE2B7619CE0EAA6286D67A3A4D5BDB3"
    for n, name, how, _ in KT_FORMS:
        if how in ("uov-ref", "uov-vref", "p256"):
            if how != "p256":
                u = tool("uov-keygen")
                k = u["reference"] if how == "uov-ref" else u["validator_reference"]
                print(f"K{n} {name}: {len(k) // 2} bytes, {k[:2]}")
            continue
        seed = tool("uov-keygen")["seed"]
        k = tool("keys-as", seed, how)["public_key"].upper()
        cl = tool("channel-claim", seed, how, chan, str(XRP))
        rc, v = tool_raw("claim-verify", chan, str(XRP), cl["signature"], k)
        rc2, v2 = tool_raw("claim-verify", chan, str(XRP + 1), cl["signature"], k)
        print(f"K{n} {name}: {len(k) // 2} bytes, {k[:2]}; claim signature {len(cl['signature']) // 2} bytes, by the "
              f"key {cl['public_key'].upper() == k}, verifies {v.get('verify')}, another amount {v2.get('verify')}")
        need(cl["public_key"].upper() == k and v.get("verify") is True and v2.get("verify") is False, f"smoke K{n}")
    print("SMOKE KEYTYPES OK")


# ---- Passkey (2026-12-14) -------------------------------------------------------------------------------------------
# P-256 keys and passkey (WebAuthn) signatures, xrpld 5f17c29 against the engine (pq/algorithms, the engine doc
# docs/post-quantum/passkey-2026-12-14.md). Our SDK cannot make P-256 signatures, so this driver is the authenticator:
# software P-256 keys (python3 `cryptography`, OpenSSL), kept in this process's memory only; authenticatorData (the
# SHA-256 of an rpId, flags UP|UV, a counter); a clientDataJSON whose challenge is the base64url of the transaction's
# whole signing data; ECDSA over authenticatorData ‖ SHA-256(clientDataJSON), its S made low as xrpld requires. The
# SDK encodes every transaction (`encode`, AlphaNet's numbers) and signs the secp256k1 parts; each signing-data
# construction here is checked against an SDK secp256k1 signature over the same data before it is used.
PK_RP_ID = "wallet.example"
PK_ORIGIN = "https://wallet.example"
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
PK_KEYS = {}                      # label -> the private key object (memory only)
PK_PUB = {}                       # label -> its public key (F6 ‖ x ‖ y, hex)


def pk_crypto():
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    return hashes, ec, utils


def sha512half(b):
    import hashlib
    return hashlib.sha512(b).digest()[:32]


def b58check(payload):
    import hashlib
    data = payload + hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    n, out = int.from_bytes(data, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = md.B58[r] + out
    return md.B58[0] * (len(data) - len(data.lstrip(b"\0"))) + out


def account_id(addr):
    return md.b58decode(addr)[1:21]


def p256_new(label):
    """A software authenticator's key: 65 bytes F6 ‖ x ‖ y (xrpld's P-256 form), its account's address."""
    import hashlib
    hashes, ec, utils = pk_crypto()
    k = ec.generate_private_key(ec.SECP256R1())
    n = k.public_key().public_numbers()
    pk = b"\xF6" + n.x.to_bytes(32, "big") + n.y.to_bytes(32, "big")
    PK_KEYS[label] = k
    acct = hashlib.new("ripemd160", hashlib.sha256(pk).digest()).digest()
    return {"public_key": pk.hex().upper(), "address": b58check(b"\0" + acct)}


def p256_sign(label, msg, high_s=False):
    """DER ECDSA over SHA-256(msg) by `label`'s key, S low (or high, for the forgery rows)."""
    hashes, ec, utils = pk_crypto()
    r, s = utils.decode_dss_signature(PK_KEYS[label].sign(msg, ec.ECDSA(hashes.SHA256())))
    s = min(s, P256_N - s)
    if high_s:
        s = P256_N - s
    return utils.encode_dss_signature(r, s)


def p256_verifies(pk_hex, msg, der):
    hashes, ec, utils = pk_crypto()
    pk = bytes.fromhex(pk_hex)
    pub = ec.EllipticCurvePublicNumbers(int.from_bytes(pk[1:33], "big"), int.from_bytes(pk[33:], "big"),
                                        ec.SECP256R1()).public_key()
    try:
        pub.verify(der, msg, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


def secp_verifies(pk_hex, data, der_hex):
    """An SDK secp256k1 signature over `data` (ECDSA over its SHA-512Half): the check of a signing-data construction."""
    hashes, ec, utils = pk_crypto()
    pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), bytes.fromhex(pk_hex))
    try:
        pub.verify(bytes.fromhex(der_hex), sha512half(data), ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        return True
    except Exception:
        return False


def enc(tx):
    return bytes.fromhex(tool("encode", json.dumps(tx))["tx_blob"])


def unsigned(tx):
    return {k: v for k, v in tx.items() if k not in ("TxnSignature", "PasskeySignature", "Signers", "BatchSigners")}


def stx_data(tx):
    return b"STX\0" + enc(unsigned(tx))


def smt_data(tx, signer_addr):
    return b"SMT\0" + enc(unsigned(dict(tx, SigningPubKey=""))) + account_id(signer_addr)


def batch_data(tx, signer_addr):
    """serializeBatch (BCH\\0, the outer account, sequence, flags, the inner count and IDs) and the signer's account."""
    ids = [sha512half(b"TXN\0" + enc(r["RawTransaction"])) for r in tx["RawTransactions"]]
    return (b"BCH\0" + account_id(tx["Account"]) + int(tx["Sequence"]).to_bytes(4, "big")
            + int(tx["Flags"]).to_bytes(4, "big") + len(ids).to_bytes(4, "big") + b"".join(ids)
            + account_id(signer_addr))


def auth_data(counter=1):
    import hashlib
    return hashlib.sha256(PK_RP_ID.encode()).digest() + b"\x05" + counter.to_bytes(4, "big")


def b64url(b):
    import base64
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def client_data(challenge, kind="webauthn.get", form="{}"):
    """A browser's clientDataJSON (`form` "{}"), or one of the drill's variants of its text."""
    body = f'"type":"{kind}","challenge":"{challenge}","origin":"{PK_ORIGIN}","crossOrigin":false'
    return form.replace("{}", "{" + body + "}", 1).encode()


def assertion(label, cdj, counter=1, high_s=False):
    ad = auth_data(counter)
    import hashlib
    return ad, p256_sign(label, ad + hashlib.sha256(cdj).digest(), high_s)


def passkey_tx(label, tx, cred, cdj=None, sign_label=None, high_s=False, change=None):
    """`tx` signed by the passkey `label` (SigningPubKey its key, a PasskeySignature, no TxnSignature). `cdj` the
    clientDataJSON (default: the browser's form with the right challenge); `sign_label` another key's assertion;
    `change` (field, offset) a byte flipped in the PasskeySignature after signing."""
    tx = dict(tx, SigningPubKey=PK_PUB[label])
    tx.pop("TxnSignature", None)
    cdj = cdj if cdj is not None else client_data(b64url(stx_data(tx)))
    ad, sig = assertion(sign_label or label, cdj, high_s=high_s)
    pks = {"PasskeyID": cred, "AuthenticatorData": ad.hex().upper(), "ClientDataJSON": cdj.hex().upper(),
           "Signature": sig.hex().upper()}
    if change:
        f, at = change
        b = bytearray.fromhex(pks[f])
        b[at] ^= 1
        pks[f] = b.hex().upper()
    return signed_of(dict(tx, PasskeySignature=pks))


def signed_of(tx):
    blob = enc(tx).hex().upper()
    return {"tx_json": tx, "tx_blob": blob, "hash": md.txid(blob)}


def plain_tx(label, tx, high_s=False):
    tx = dict(tx, SigningPubKey=PK_PUB[label])
    tx.pop("PasskeySignature", None)
    return signed_of(dict(tx, TxnSignature=p256_sign(label, stx_data(tx), high_s).hex().upper()))


# The rows and their expected verdicts, per network (on: Passkey enabled; off: Passkey vetoed), written before the
# run: (xrpld's preliminary result, its final result or None for "never in a validated ledger", the engine's verdict,
# known). The engine doc's §8 is printed from this table (`three_drill.py pk-table`).
OK_ = ("tesSUCCESS", "tesSUCCESS", "Valid", "")
BAD = ("invalidTransaction", None, "Invalid", "")
DIS = ("temDISABLED", None, "Invalid:temDISABLED", "")
MAL = ("temMALFORMED", None, "Invalid:temMALFORMED", "")
BADSIG = ("temBAD_SIGNATURE", None, "Invalid:temBAD_SIGNATURE", "")
AUTH = ("tefBAD_AUTH", None, "Valid", "authority")
PK_ROWS = [
    ("P1", "PA (a P-256 account) pays SB 5 XRP, a plain P-256 TxnSignature (DER, low S)", OK_, DIS),
    ("F1", "forgery of P2: the clientDataJSON's challenge taken from another transaction (P2 for 6 XRP), genuinely "
     "signed", BAD, BAD),
    ("F2", "forgery of P2: clientDataJSON type \"webauthn.create\", genuinely signed", BAD, BAD),
    ("F3", "forgery of P2: one byte of the PasskeySignature's Signature flipped", BAD, BAD),
    ("F4", "forgery of P2: one byte of the AuthenticatorData flipped", BAD, BAD),
    ("F5", "forgery of P2: one byte of the ClientDataJSON flipped (in the origin)", BAD, BAD),
    ("F6", "forgery of P2: the assertion made by another P-256 key (Q), SigningPubKey still PA's", BAD, BAD),
    ("F7", "P2 with its passkey signature's S high (n - s)", BAD, BAD),
    ("X1", "P2 with a TxnSignature beside its PasskeySignature (both genuine)", MAL, DIS),
    ("P2", "PA pays SB 5 XRP with a passkey signature (PasskeySignature, no TxnSignature)", OK_, DIS),
    ("J5", "a passkey payment whose clientDataJSON names \"type\" twice", BAD, BAD),
    ("J6", "a passkey payment whose clientDataJSON ends in a trailing comma", BAD, BAD),
    ("J1", "a passkey payment whose clientDataJSON has text after its object", OK_, DIS),
    ("J2", "a passkey payment whose clientDataJSON holds a /* comment */", OK_, DIS),
    ("J3", "a passkey payment whose challenge is in base64's standard alphabet, padded with =", OK_, DIS),
    ("J4", "a passkey payment whose type is \"webauthn.get\\u0000x\" (xrpld reads it as a C string)", OK_, DIS),
    ("X2", "SB (secp256k1) pays with its own TxnSignature and a PasskeySignature beside it", MAL, DIS),
    ("L1", "PasskeyListSet on SA with an empty Passkeys array", MAL, DIS),
    ("L2", "PasskeyListSet on SA: the same PasskeyID twice", MAL, DIS),
    ("L3", "PasskeyListSet on SA: a secp256k1 key as a passkey", MAL, DIS),
    ("L4", "PasskeyListSet on SA (secp256k1): Q's key", OK_, DIS),
    ("L5", "SA pays SB 1 XRP signed with Q's passkey (SA's PasskeyList holds Q)", OK_, DIS),
    ("L6", "SB pays SA 1 XRP signed with Q's passkey (SB has no PasskeyList)", AUTH, DIS),
    ("M1", "SignerListSet on SA: PA (P-256) and SB (secp256k1), quorum 2", OK_, OK_),
    ("M3", "forgery of M2: PA's Signer signature, one byte flipped", BAD, BAD),
    ("M4", "M2 with a PasskeySignature inside PA's Signer", BAD, BAD),
    ("M2", "SA pays SB 2 XRP multi-signed by PA (P-256, plain) and SB (secp256k1)", OK_, DIS),
    ("B2", "forgery of B1: PA's BatchSigner signature, one byte flipped", BAD, BAD),
    ("B3", "B1 with a PasskeySignature inside PA's BatchSigner", BAD, BAD),
    ("B1", "Batch by SB (all or nothing): SB pays PA 1 XRP, PA pays SB 1 XRP; PA's BatchSigner P-256 (plain)",
     OK_, DIS),
    ("C0", "PaymentChannelCreate SA → SB (10 XRP), channel key SA's secp256k1 key", OK_, OK_),
    ("C1", "PaymentChannelCreate SA → SB (10 XRP), channel key PA's P-256 key", OK_, MAL),
    ("C3", "claim of C2 with one byte of the P-256 claim signature flipped", BADSIG, MAL),
    ("C4", "claim of C2 with the claim signature's S high", BADSIG, MAL),
    ("C5", "claim of C2 signed by Q, PublicKey still PA's", BADSIG, MAL),
    ("C2", "PaymentChannelClaim by SB of 1 XRP, PublicKey PA's P-256 key, its claim signature (on C1's channel; "
     "with Passkey off on C0's: the type is refused before the channel is read)", OK_, MAL),
]
PK_BY_ID = {r[0]: r for r in PK_ROWS}

md.MAPPING.append(("DOCUMENTED: tefBAD_AUTH, a key with no authority over the account (here a P-256 key in no "
                   "PasskeyList)", "Valid: the engine checks no signing authority for any key (engine "
                   "docs/post-quantum/mempool-complete-2026-12-09.md §3; passkey-2026-12-14.md §5)"))
_judge_kt = md.judge


def judge_pk(rec):
    if (rec.get("known") == "authority" and rec["prelim"] == "tefBAD_AUTH"
            and rec["engine"].get("validated", {}).get("verdict") == "Valid"):
        return "documented", "the engine checks no signing authority (a P-256 key in no PasskeyList)"
    return _judge_kt(rec)


md.judge = judge_pk


def pk_submit(step, on, signed, signed_by, algorithms, intent_extra="", **kw):
    what, e_on, e_off = PK_BY_ID[step][1], PK_BY_ID[step][2], PK_BY_ID[step][3]
    p, f, e, k = e_on if on else e_off
    group = {"P": "P-256 payment", "F": "forgery", "X": "misplaced", "J": "clientDataJSON", "L": "PasskeyList",
             "M": "multi-sign", "B": "batch", "C": "channel"}[step[0]]
    return submit(step, group, what + intent_extra, signed, signed_by, algorithms, p, f, e, known=k, **kw)


def drill_passkey(a):
    """The Passkey rows (PK_ROWS), on a network with Passkey on (`pk-on`) or vetoed (`pk-off`)."""
    on = a.mode == "pk-on"
    b = md.base
    made = make([("SA", "secp256k1"), ("SB", "secp256k1")])
    p = p256_new("PA")
    PK_PUB["PA"] = p["public_key"]
    made["PA"] = md.keep("PA", p, "P-256 (this driver's software authenticator)")
    q = p256_new("Q")
    PK_PUB["Q"] = q["public_key"]
    md.fund(made, ["SA", "SB", "PA"])
    addr = {k: v["address"] for k, v in ACCOUNTS.items()}
    cred = {"PA": os.urandom(16).hex().upper(), "Q": os.urandom(16).hex().upper()}
    OUT["notes"]["passkeys"] = {
        "PA": {"public_key": PK_PUB["PA"], "passkey_id": cred["PA"], "address": addr["PA"]},
        "Q": {"public_key": PK_PUB["Q"], "passkey_id": cred["Q"], "address (its key's account, never funded)":
              q["address"]},
        "authenticator": {"rp_id": PK_RP_ID, "authenticator_data": auth_data().hex().upper() + " (SHA-256 of the "
                          "rpId, flags 05 = UP|UV, counter 1)", "origin": PK_ORIGIN,
                          "made_by": "this driver: python3 cryptography (OpenSSL) P-256 keys in memory, S made low"}}
    by_pk = "P-256, this driver's software authenticator"
    alg = ["P-256"]

    # The signing-data constructions against SDK secp256k1 signatures over the same data.
    t = b(addr["SA"], "AccountSet")
    s = tool("sign-as", SEED["SA"], "secp256k1", json.dumps(t))
    need(secp_verifies(ACCOUNTS["SA"]["public_key"], stx_data(s["tx_json"]), s["tx_json"]["TxnSignature"]),
         "STX\\0 ‖ encode(fields): an SDK secp256k1 signature verifies over this driver's signing data")

    # P. a P-256 account, plain then passkey
    s = plain_tx("PA", b(addr["PA"], "Payment", Destination=addr["SB"], Amount=str(5 * XRP)))
    need(p256_verifies(PK_PUB["PA"], stx_data(s["tx_json"]), bytes.fromhex(s["tx_json"]["TxnSignature"])),
         "P1: the P-256 signature verifies here")
    pk_submit("P1", on, s, by_pk + " (plain TxnSignature)", alg)
    t = b(addr["PA"], "Payment", Destination=addr["SB"], Amount=str(5 * XRP))
    good = passkey_tx("PA", t, cred["PA"])
    chal = b64url(stx_data(good["tx_json"]))
    # F1's other transaction: P2 for 6 XRP. (The first run took P1's; with Passkey off P1 is refused, keeps PA's
    # sequence, and was then the same transaction as P2, so F1 carried P2's own challenge: no forgery.)
    other = stx_data(dict(good["tx_json"], Amount=str(6 * XRP)))
    need(b64url(other) != chal, "F1: the other transaction's challenge is not P2's")
    need(json.loads(bytes.fromhex(good["tx_json"]["PasskeySignature"]["ClientDataJSON"]))["challenge"] == chal,
         "P2: the clientDataJSON's challenge is the base64url of the whole signing data")
    forg = [("F1", passkey_tx("PA", t, cred["PA"], cdj=client_data(b64url(other)))),
            ("F2", passkey_tx("PA", t, cred["PA"], cdj=client_data(chal, "webauthn.create"))),
            ("F3", passkey_tx("PA", t, cred["PA"], change=("Signature", 10))),
            ("F4", passkey_tx("PA", t, cred["PA"], change=("AuthenticatorData", 0))),
            ("F5", passkey_tx("PA", t, cred["PA"], change=("ClientDataJSON",
                                                           client_data(chal).index(b"wallet")))),
            ("F6", passkey_tx("PA", t, cred["PA"], sign_label="Q")),
            ("F7", passkey_tx("PA", t, cred["PA"], high_s=True))]
    for step, f in forg:
        pk_submit(step, on, f, by_pk + ", then changed by this driver" if step in ("F3", "F4", "F5") else by_pk, alg)
    x1 = dict(good["tx_json"], TxnSignature=p256_sign("PA", stx_data(good["tx_json"])).hex().upper())
    pk_submit("X1", on, signed_of(x1), by_pk + " (both forms)", alg)
    pk_submit("P2", on, good, by_pk, alg)

    # J. clientDataJSON as xrpld's json::Reader reads it
    t = b(addr["PA"], "Payment", Destination=addr["SB"], Amount=str(XRP))
    ch = b64url(stx_data(dict(t, SigningPubKey=PK_PUB["PA"])))
    body = f'"challenge":"{ch}","origin":"{PK_ORIGIN}","crossOrigin":false'
    for step, cdj in (("J5", '{"type":"webauthn.get","type":"webauthn.get",' + body + '}'),
                      ("J6", '{"type":"webauthn.get",' + body + ',}')):
        pk_submit(step, on, passkey_tx("PA", t, cred["PA"], cdj=cdj.encode()), by_pk, alg)
    import base64
    for step, form in (("J1", "{} trailing text"), ("J2", "{}"), ("J3", "{}"), ("J4", "{}")):
        t = b(addr["PA"], "Payment", Destination=addr["SB"], Amount=str(XRP))
        data = stx_data(dict(t, SigningPubKey=PK_PUB["PA"]))
        if step == "J2":
            cdj = ('{"type":"webauthn.get",/* a comment */"challenge":"' + b64url(data) + '","origin":"'
                   + PK_ORIGIN + '"}').encode()
        elif step == "J3":
            cdj = client_data(base64.b64encode(data).decode())
        elif step == "J4":
            cdj = client_data(b64url(data), "webauthn.get\\u0000x")
        else:
            cdj = client_data(b64url(data), form=form)
        pk_submit(step, on, passkey_tx("PA", t, cred["PA"], cdj=cdj), by_pk, alg,
                  intent_extra=f"; clientDataJSON {cdj[:90].decode(errors='replace')}…")

    # X2. a secp256k1 signature with a PasskeySignature beside it (not signed: the SDK signs without it)
    t = b(addr["SB"], "Payment", Destination=addr["SA"], Amount=str(XRP))
    s = tool("sign-as", SEED["SB"], "secp256k1", json.dumps(t))
    pks = passkey_tx("PA", t, cred["PA"])["tx_json"]["PasskeySignature"]
    pk_submit("X2", on, signed_of(dict(s["tx_json"], PasskeySignature=pks)),
              "secp256k1, our SDK `sign-as`; the PasskeySignature added by this driver", ["secp256k1", "P-256"])

    # L. PasskeyListSet, and what a list grants
    def list_set(entries):
        tx = b(addr["SA"], "PasskeyListSet", Passkeys=[{"Passkey": {"PasskeyID": i, "PublicKey": k}}
                                                       for i, k in entries])
        return tool("sign-as", SEED["SA"], "secp256k1", json.dumps(tx))
    for step, entries in (("L1", []), ("L2", [(cred["Q"], PK_PUB["Q"]), (cred["Q"], PK_PUB["PA"])]),
                          ("L3", [(cred["Q"], ACCOUNTS["SB"]["public_key"])]), ("L4", [(cred["Q"], PK_PUB["Q"])])):
        pk_submit(step, on, list_set(entries), "secp256k1, our SDK `sign-as`", ["secp256k1"])
    pk_submit("L5", on, passkey_tx("Q", b(addr["SA"], "Payment", Destination=addr["SB"], Amount=str(XRP)), cred["Q"]),
              by_pk + " (Q)", alg)
    pk_submit("L6", on, passkey_tx("Q", b(addr["SB"], "Payment", Destination=addr["SA"], Amount=str(XRP)), cred["Q"]),
              by_pk + " (Q)", alg)

    # M. a P-256 multi-signer
    s = tool("sign-as", SEED["SA"], "secp256k1", json.dumps(b(addr["SA"], "SignerListSet", SignerQuorum=2,
             SignerEntries=[{"SignerEntry": {"Account": addr[x], "SignerWeight": 1}} for x in ("PA", "SB")])))
    pk_submit("M1", on, s, "secp256k1, our SDK `sign-as`", ["secp256k1"])
    t = b(addr["SA"], "Payment", n_sig=3, Destination=addr["SB"], Amount=str(2 * XRP))
    ms = tool("multisign", json.dumps(t), f"{SEED['SB']}:secp256k1:key")
    sb = ms["tx_json"]["Signers"][0]["Signer"]
    need(secp_verifies(sb["SigningPubKey"], smt_data(ms["tx_json"], addr["SB"]), sb["TxnSignature"]),
         "SMT\\0 ‖ encode(fields) ‖ signer: the SDK's secp256k1 Signer verifies over this driver's data")

    def with_pa(extra=None, flip=False):
        sig = bytearray(p256_sign("PA", smt_data(ms["tx_json"], addr["PA"])))
        if flip:
            sig[10] ^= 1
        e = {"Account": addr["PA"], "SigningPubKey": PK_PUB["PA"], "TxnSignature": sig.hex().upper(), **(extra or {})}
        signers = ms["tx_json"]["Signers"] + [{"Signer": e}]
        signers.sort(key=lambda x: account_id(x["Signer"]["Account"]))
        return signed_of(dict(ms["tx_json"], Signers=signers))
    by_ms = "P-256 (this driver) and secp256k1 (our SDK `multisign`)"
    pk_submit("M3", on, with_pa(flip=True), by_ms + ", then one byte flipped", ["P-256", "secp256k1"])
    pk_submit("M4", on, with_pa({"PasskeySignature": pks}), by_ms, ["P-256", "secp256k1"])
    pk_submit("M2", on, with_pa(), by_ms, ["P-256", "secp256k1"])

    # B. a P-256 BatchSigner
    seq_sb, seq_pa = md.seq_of(addr["SB"]), md.seq_of(addr["PA"])
    bt = b(addr["SB"], "Batch", seq=seq_sb, Flags=TF_ALL_OR_NOTHING, Fee=str(100),
           RawTransactions=[inner(addr, "SB", seq_sb + 1, "PA", 1), inner(addr, "PA", seq_pa, "SB", 1)])
    chk = tool("batch-signers", json.dumps(bt), f"{SEED['SA']}:secp256k1:{addr['SA']}:key")
    ck = chk["tx_json"]["BatchSigners"][0]["BatchSigner"]
    need(secp_verifies(ck["SigningPubKey"], batch_data(bt, addr["SA"]), ck["TxnSignature"]),
         "BCH\\0 ‖ batch ‖ signer: the SDK's secp256k1 BatchSigner verifies over this driver's data")
    outer = tool("sign-as", SEED["SB"], "secp256k1", json.dumps(bt))["tx_json"]

    def with_bs(extra=None, flip=False):
        sig = bytearray(p256_sign("PA", batch_data(bt, addr["PA"])))
        if flip:
            sig[10] ^= 1
        e = {"Account": addr["PA"], "SigningPubKey": PK_PUB["PA"], "TxnSignature": sig.hex().upper(), **(extra or {})}
        s = signed_of(dict(outer, BatchSigners=[{"BatchSigner": e}]))
        s["inner_transactions"] = [{"tx_blob": enc(r["RawTransaction"]).hex().upper(),
                                    "hash": md.txid(enc(r["RawTransaction"]).hex())} for r in bt["RawTransactions"]]
        return s
    by_b = "secp256k1 outer (our SDK `sign-as`), P-256 BatchSigner (this driver)"
    pk_submit("B2", on, with_bs(flip=True), by_b + ", then one byte flipped", ["secp256k1", "P-256"])
    pk_submit("B3", on, with_bs({"PasskeySignature": pks}), by_b, ["secp256k1", "P-256"])
    b1 = with_bs()
    r = pk_submit("B1", on, b1, by_b, ["secp256k1", "P-256"])
    if r["final"] == "tesSUCCESS":
        md.inner_rows(r, b1, ["SB pays PA 1 XRP", "PA pays SB 1 XRP"])

    # C. a P-256 channel
    def create(key):
        return tool("sign-as", SEED["SA"], "secp256k1", json.dumps(b(
            addr["SA"], "PaymentChannelCreate", Destination=addr["SB"], Amount=str(10 * XRP), SettleDelay=3600,
            PublicKey=key)))
    c0 = pk_submit("C0", on, create(ACCOUNTS["SA"]["public_key"]), "secp256k1, our SDK `sign-as`", ["secp256k1"])
    c1 = pk_submit("C1", on, create(PK_PUB["PA"]), "secp256k1, our SDK `sign-as`", ["secp256k1", "P-256"])
    chan = channel_of(c1) if c1["final"] == "tesSUCCESS" else channel_of(c0)
    msg = b"CLM\0" + bytes.fromhex(chan) + XRP.to_bytes(8, "big")

    def claim(sig):
        return tool("sign-as", SEED["SB"], "secp256k1", json.dumps(b(addr["SB"], "PaymentChannelClaim", Channel=chan,
                    Balance=str(XRP), Amount=str(XRP), Signature=sig.hex().upper(), PublicKey=PK_PUB["PA"])))
    flipped = bytearray(p256_sign("PA", msg))
    flipped[10] ^= 1
    for step, sig in (("C3", bytes(flipped)), ("C4", p256_sign("PA", msg, high_s=True)), ("C5", p256_sign("Q", msg)),
                      ("C2", p256_sign("PA", msg))):
        pk_submit(step, on, claim(sig), "secp256k1 (our SDK `sign-as`); the claim signature P-256 (this driver)",
                  ["secp256k1", "P-256"])


def pk_table():
    """The engine doc's §8: the expected verdicts, from PK_ROWS."""
    show = lambda e: f"{e[0]}{' → ' + e[1] if e[1] else ''} / `{e[2]}`" + (" (documented)" if e[3] else "")  # noqa
    print("| Row | What | Passkey on: xrpld / engine | Passkey off: xrpld / engine |")
    print("|---|---|---|---|")
    for i, what, e_on, e_off in PK_ROWS:
        print(f"| {i} | {what} | {show(e_on)} | {show(e_off)} |")


def smoke_passkey(a):
    """Offline: the SDK commands and every construction the Passkey rows use."""
    REF[0] = a.ref
    import tempfile
    KEYDIR[0] = tempfile.mkdtemp(prefix="pk-smoke-")
    made = make([("SA", "secp256k1"), ("SB", "secp256k1")])
    p = p256_new("PA")
    PK_PUB["PA"] = p["public_key"]
    md.keep("PA", p, "P-256")
    ad = {k: v["address"] for k, v in ACCOUNTS.items()}
    tx = lambda src, ttype="Payment", n=1, **f: dict({"TransactionType": ttype, "Account": ad[src], "Sequence": 5,  # noqa
                                                      "Fee": str(20 * n), "Flags": 0, "NetworkID": NETWORK_ID,
                                                      "LastLedgerSequence": 99}, **f)
    s = tool("sign-as", SEED["SA"], "secp256k1", json.dumps(tx("SA", Destination=ad["SB"], Amount="1")))
    need(secp_verifies(made["SA"]["public_key"], stx_data(s["tx_json"]), s["tx_json"]["TxnSignature"]), "smoke: STX")
    g = passkey_tx("PA", tx("PA", Destination=ad["SB"], Amount="1"), "AB" * 16)
    need(enc(g["tx_json"]).hex().upper() == g["tx_blob"] and "PasskeySignature" in g["tx_json"],
         "smoke: encode passkey")
    pks = g["tx_json"]["PasskeySignature"]
    cdj = bytes.fromhex(pks["ClientDataJSON"])
    import hashlib
    need(p256_verifies(PK_PUB["PA"], bytes.fromhex(pks["AuthenticatorData"]) + hashlib.sha256(cdj).digest(),
                       bytes.fromhex(pks["Signature"])), "smoke: the assertion verifies")
    t = tx("SA", n=3, Destination=ad["SB"], Amount="1")
    ms = tool("multisign", json.dumps(t), f"{SEED['SB']}:secp256k1:key")
    sb = ms["tx_json"]["Signers"][0]["Signer"]
    need(secp_verifies(sb["SigningPubKey"], smt_data(ms["tx_json"], ad["SB"]), sb["TxnSignature"]), "smoke: SMT")
    bt = tx("SB", "Batch", 5, Flags=TF_ALL_OR_NOTHING, RawTransactions=[inner(ad, "SB", 6, "PA", 1),
                                                                         inner(ad, "PA", 5, "SB", 1)])
    chk = tool("batch-signers", json.dumps(bt), f"{SEED['SA']}:secp256k1:{ad['SA']}:key")
    ck = chk["tx_json"]["BatchSigners"][0]["BatchSigner"]
    need(secp_verifies(ck["SigningPubKey"], batch_data(bt, ad["SA"]), ck["TxnSignature"]), "smoke: BCH")
    outer = tool("sign-as", SEED["SB"], "secp256k1", json.dumps(bt))["tx_json"]
    e = {"Account": ad["PA"], "SigningPubKey": PK_PUB["PA"],
         "TxnSignature": p256_sign("PA", batch_data(bt, ad["PA"])).hex().upper()}
    signed_of(dict(outer, BatchSigners=[{"BatchSigner": e}]))
    for entries in ([], [("AB" * 16, PK_PUB["PA"])]):
        tool("sign-as", SEED["SA"], "secp256k1", json.dumps(tx("SA", "PasskeyListSet", Passkeys=[
            {"Passkey": {"PasskeyID": i, "PublicKey": k}} for i, k in entries])))
    signed_of(dict(ms["tx_json"], Signers=ms["tx_json"]["Signers"] + [{"Signer": dict(e, PasskeySignature=pks)}]))
    print("SMOKE PASSKEY OK", flush=True)


# ---- Lether L2: the confidential MPT rows that need no proof (2026-12-14) ---------------------------------------------
# ConfidentialTransferLattice ("Lether"), xrpld 5f17c29 against the engine (pq/lattice, the engine doc
# docs/post-quantum/lether-l2-2026-12-14.md §7, written and committed before the run). Three networks of classic
# secp256k1 validators: `lt-on` (MPTokensV1, Credentials, ConfidentialTransfer, ConfidentialTransferLattice),
# `lt-off` (the same, ConfidentialTransferLattice vetoed) and `ct-off` (MPTokensV1, Credentials; ConfidentialTransfer
# and ConfidentialTransferLattice vetoed). ConfidentialMPTKeyRotation is Supported::No in 5f17c29: off everywhere.
# Every row runs on every network. No genuine lattice proof exists here (the engine verifies none before phase L4, and
# our SDK makes none yet), so the proofs are junk of the right lengths and no issuer key can be registered: with the
# lattice on, a row reaches at most the first preclaim check that needs the issuer key, or the issuer key's proof
# (tecBAD_PROOF). Each row's expected answers: xrpld's preliminary and final result, the engine's verdict, and what the
# engine predicts xrpld will apply (`predicted` of pq_mempool_check: a code, or why it cannot say, or nothing).
LT_NETS = {"lt-on": {"MPTokensV1": True, "Credentials": True, "ConfidentialTransfer": True,
                     "ConfidentialTransferLattice": True, "ConfidentialMPTKeyRotation": False},
           "lt-off": {"MPTokensV1": True, "Credentials": True, "ConfidentialTransfer": True,
                      "ConfidentialTransferLattice": False, "ConfidentialMPTKeyRotation": False},
           "ct-off": {"MPTokensV1": True, "Credentials": True, "ConfidentialTransfer": False,
                      "ConfidentialTransferLattice": False, "ConfidentialMPTKeyRotation": False}}
LT_NAME = {"lt-on": "lattice-on", "lt-off": "lattice-off", "ct-off": "lattice-ct-off"}
LT_KEY, LT_CT, LT_PART = 8_800, 10_208, 352
LT_PROOF = "proof not verified"
LT_OFF = "the lattice rules are off"


def lt_ok(code, predicted):
    """Applied with `code` (tes or tec); the engine says Valid and predicts `predicted`."""
    return (code, code, "Valid", predicted, "")


def lt_no(code, engine=None):
    """Refused or held: xrpld's preliminary `code`, never in a validated ledger; the engine's verdict (default: Invalid
    with the same code; tel codes Held), nothing predicted."""
    if engine is None:
        engine = ("Held:" if code.startswith("tel") else "Invalid:") + code
    return (code, None, engine, None, "")


TEM_MAL, TEM_DIS, TEM_AMT, TEM_CT = (lt_no("temMALFORMED"), lt_no("temDISABLED"), lt_no("temBAD_AMOUNT"),
                                     lt_no("temBAD_CIPHERTEXT"))
INSUF = lt_no("telINSUF_FEE_P")
INVALID = lt_no("invalidTransaction")
PERM_ON = lt_ok("tecNO_PERMISSION", "code:tecNO_PERMISSION")
PERM_OFF = lt_ok("tecNO_PERMISSION", "unknown:" + LT_OFF)
SETUP = lt_ok("tesSUCCESS", None)

# (id, what, lt-on, lt-off, ct-off). The rows run in this order; the setup rows (S) first.
LT_ROWS = [
    ("S1", "SI creates issuance #1: CanLock, CanTransfer, CanClawback and (not on ct-off) CanHoldConfidentialBalance",
     SETUP, SETUP, SETUP),
    ("S2", "SI creates issuance #2: CanLock, CanTransfer, CanClawback, no confidential balances", SETUP, SETUP, SETUP),
    ("S3", "SA authorizes issuance #1 (MPTokenAuthorize)", SETUP, SETUP, SETUP),
    ("S4", "SB authorizes issuance #1", SETUP, SETUP, SETUP),
    ("S5", "SI pays SA 100 of issuance #1", SETUP, SETUP, SETUP),
    ("S6", "SI pays SB 100 of issuance #1", SETUP, SETUP, SETUP),
    ("S7", "SE sets asfRequireDest", SETUP, SETUP, SETUP),
    # E1: the template (xrpld throws while it builds the transaction, whatever the rules)
    ("T1", "SA pays SB 1 XRP with ConfidentialAdds (UInt8 245) appended to the signed blob (the signature does not "
     "cover it)", INVALID, INVALID, INVALID),
    ("T2", "a lattice Send SA → SB without ZKProof (soeREQUIRED)", INVALID, INVALID, INVALID),
    # E2: the gates (ConfidentialMPTKeyRotation is Supported::No: the type gate refuses 92 and 93 on every network)
    ("G1", "ConfidentialMPTMirrorUpdate by SA (a 64-byte ZKProof)", TEM_DIS, TEM_DIS, TEM_DIS),
    ("G2", "ConfidentialMPTHolderKeyUpdate by SA", TEM_DIS, TEM_DIS, TEM_DIS),
    # Convert (85)
    ("V1", "Convert SA 10 of #1, a lattice HolderEncryptionKey (8,800 B) and a junk 1,000-byte proof, fee 100: no "
     "issuer key on #1", PERM_ON, TEM_MAL, TEM_DIS),
    ("V2", "Convert by the issuer SI (lattice form)", TEM_MAL, TEM_MAL, TEM_DIS),
    ("V3", "Convert SA 2^32 (lattice form)", TEM_AMT, TEM_MAL, TEM_DIS),
    ("V4", "Convert SA 10, a lattice key without ZKProof", TEM_MAL, TEM_MAL, TEM_DIS),
    ("V5", "Convert SA 10, the key's first coefficient 2^44 - 1 (not below q)", TEM_MAL, TEM_MAL, TEM_DIS),
    ("V6", "Convert SA 10, a 49,153-byte proof", TEM_MAL, TEM_MAL, TEM_DIS),
    ("V7", "V1 with fee 99 (the floor is 10 + 9 × 10)", INSUF, TEM_MAL, TEM_DIS),
    ("V8", "Convert SA 10, the EC form (two 66-byte ElGamal ciphertexts of curve points, a BlindingFactor, no key), "
     "fee 100", TEM_MAL, PERM_OFF, TEM_DIS),
    ("V9", "V8 with a point off the curve (02 ‖ FF×32) in IssuerEncryptedAmount", TEM_MAL, TEM_CT, TEM_DIS),
    ("V10", "V8 with fee 99", TEM_MAL, INSUF, TEM_DIS),
    ("V11", "Convert SA 10 (lattice form) of an issuance that does not exist (SB's sequence 999)",
     lt_ok("tecOBJECT_NOT_FOUND", "code:tecOBJECT_NOT_FOUND"), TEM_MAL, TEM_DIS),
    # MergeInbox (86)
    ("M1", "MergeInbox SA, plain (no fields), fee 100: SA has no inbox", PERM_ON, PERM_OFF, TEM_DIS),
    ("M2", "M1 with fee 99", INSUF, INSUF, TEM_DIS),
    ("M3", "MergeInbox SA, a refresh (HolderEncryptedAmount 10,208 B, IssuerEncryptedAmount 352 B, a junk proof), "
     "fee 350", PERM_ON, TEM_MAL, TEM_DIS),
    ("M4", "M3 with the issuer part 351 B and the holder part 10,209 B", TEM_CT, TEM_MAL, TEM_DIS),
    ("M5", "M3 with fee 349 (the floor is 10 + 34 × 10)", INSUF, TEM_MAL, TEM_DIS),
    ("M6", "MergeInbox by the issuer SI, plain", TEM_MAL, TEM_MAL, TEM_DIS),
    # ConvertBack (87)
    ("B1", "ConvertBack SA 10, a junk 2,000-byte proof, fee 350", PERM_ON, TEM_MAL, TEM_DIS),
    ("B2", "ConvertBack SA 0", TEM_AMT, TEM_AMT, TEM_DIS),
    ("B3", "B1 with a BalanceCommitment (a curve point)", TEM_MAL, TEM_MAL, TEM_DIS),
    ("B4", "B1 with fee 349", INSUF, TEM_MAL, TEM_DIS),
    ("B5", "ConvertBack SA 2^32", TEM_AMT, TEM_MAL, TEM_DIS),
    # Send (88)
    ("D1", "Send SA → SB (sender 10,208 B, destination 352 B, issuer 352 B, a junk proof), fee 350", PERM_ON, TEM_MAL,
     TEM_DIS),
    ("D2", "Send SA → SD (SD has no account)", lt_ok("tecNO_TARGET", "code:tecNO_TARGET"), TEM_MAL, TEM_DIS),
    ("D3", "Send SA → SE (lsfRequireDestTag), no DestinationTag", lt_ok("tecDST_TAG_NEEDED", "code:tecDST_TAG_NEEDED"),
     TEM_MAL, TEM_DIS),
    ("D4", "D1 with the destination part 351 B and the sender part 10,209 B", TEM_CT, TEM_MAL, TEM_DIS),
    ("D5", "Send SA → SA", TEM_MAL, TEM_MAL, TEM_DIS),
    ("D6", "D1 with CredentialIDs naming one ID twice", TEM_MAL, TEM_MAL, TEM_DIS),
    ("D7", "D1 with fee 349", INSUF, TEM_MAL, TEM_DIS),
    ("D8", "D1 with an AuditorEncryptedAmount (352 B)", TEM_MAL, TEM_MAL, TEM_DIS),
    # Clawback (89)
    ("C1", "Clawback SI from SA 10 (a junk 1,000-byte proof and the 64-byte message of 10), fee 350", PERM_ON,
     TEM_MAL, TEM_DIS),
    ("C2", "C1 from SD (no account)", lt_ok("tecNO_TARGET", "code:tecNO_TARGET"), TEM_MAL, TEM_DIS),
    ("C3", "C1 with the message of 11 (amount 10)", TEM_AMT, TEM_MAL, TEM_DIS),
    ("C4", "C1 with a message byte 47", TEM_MAL, TEM_MAL, TEM_DIS),
    ("C5", "Clawback by SA (not the issuer) from SB", TEM_MAL, TEM_MAL, TEM_DIS),
    ("C6", "C1 with fee 349", INSUF, TEM_MAL, TEM_DIS),
    ("C7", "Clawback SI from SA 10, the EC form (a 64-byte proof), fee 100", TEM_MAL, PERM_OFF, TEM_DIS),
    # MPTokenIssuanceSet (56)
    ("I1", "IssuanceSet SI on #1: a lattice IssuerEncryptionKey and a junk 1,000-byte proof, fee 100",
     ("tecBAD_PROOF", "tecBAD_PROOF", "Valid", "unknown:" + LT_PROOF, "proof"), TEM_MAL, TEM_DIS),
    ("I2", "I1 on #2 (no confidential balances)", PERM_ON, TEM_MAL, TEM_DIS),
    ("I3", "I1 without ZKProof", TEM_MAL, TEM_MAL, TEM_DIS),
    ("I4", "I1 with an AuditorEncryptionKey (8,800 B)", TEM_MAL, TEM_MAL, TEM_DIS),
    ("I5", "I1 with fee 99", INSUF, TEM_MAL, TEM_DIS),
    ("I7", "IssuanceSet SI: lock issuance #2 (tfMPTLock)", lt_ok("tesSUCCESS", "unknown:MPTokenIssuanceSet's other rules"),
     lt_ok("tesSUCCESS", "unknown:" + LT_OFF), lt_ok("tesSUCCESS", "unknown:" + LT_OFF)),
    ("I6", "IssuanceSet SI on #1: an EC IssuerEncryptionKey (a 33-byte point), no proof, fee 10 (last: on lt-off it "
     "registers the key)", TEM_MAL, lt_ok("tesSUCCESS", "unknown:" + LT_OFF), TEM_DIS),
]
LT_BY_ID = {r[0]: r for r in LT_ROWS}

md.MAPPING.append(("DOCUMENTED: tecBAD_PROOF, a lattice proof xrpld verifies and refuses (applied, the fee taken)",
                   "Valid, predicted unknown (\"proof not verified\"): the engine has no lattice verifier before "
                   "phase L4 (engine docs/post-quantum/lether-l2-2026-12-14.md, known difference 3)"))
md.MAPPING.append(("the result xrpld applied (tes, tec)", "the engine's prediction (pq_mempool_check `predicted`): "
                   "the same code when it names one; why not when it cannot"))


def lt_table():
    """The engine doc's §7: the expected verdicts, from LT_ROWS."""
    def show(e):
        p = e[3] or "—"
        return f"{e[0]}{' → ' + e[1] if e[1] else ''} / `{e[2]}` / {p}" + (" (documented)" if e[4] else "")
    print("| Row | What | lt-on: xrpld / engine / predicted | lt-off | ct-off |")
    print("|---|---|---|---|---|")
    for i, what, on, off, ct in LT_ROWS:
        print(f"| {i} | {what} | {show(on)} | {show(off)} | {show(ct)} |")


def lt_pred_ok(want, got):
    """The engine's prediction against the row's: None, "code:<code>" (the code before ":"), "unknown:<start>"."""
    if want is None:
        return got is None
    kind, _, text = want.partition(":")
    if not isinstance(got, dict) or kind not in got:
        return False
    return got[kind].split(":")[0] == text if kind == "code" else got[kind].startswith(text)


def lt_submit(step, net, signed, signed_by, algorithms, intent_extra="", **kw):
    row = LT_BY_ID[step]
    p, f, e, pred, k = row[{"lt-on": 2, "lt-off": 3, "ct-off": 4}[net]]
    group = {"S": "setup", "T": "template", "G": "gates", "V": "Convert", "M": "MergeInbox", "B": "ConvertBack",
             "D": "Send", "C": "Clawback", "I": "IssuanceSet"}[step[0]]
    rec = submit(step, group, row[1] + intent_extra, signed, signed_by, algorithms, p, f, e, known=k, **kw)
    got = rec["engine"].get("validated", {}).get("predicted")
    ok = lt_pred_ok(pred, got)
    vs = None
    if isinstance(got, dict) and "code" in got:
        vs = "same" if got["code"].split(":")[0] == rec["final"] else f"DIFFERENT: xrpld {rec['final']}"
    rec.update(expected_predicted=pred, engine_predicted=got, predicted_as_expected=ok, predicted_vs_xrpld=vs,
               match=bool(rec["match"] and ok))
    print(f"        {step:5} predicted {json.dumps(got)[:90]} {'ok' if ok else 'NOT AS EXPECTED'}"
          f"{' (vs xrpld: ' + vs + ')' if vs else ''}", flush=True)
    md.save()
    return rec


def lt_message(v):
    return "".join(f"{23 + ((v >> j) & 1) if j < 32 else 23:02X}" for j in range(64))


def drill_lattice(a):
    """The rows of LT_ROWS on this network (lt-on, lt-off or ct-off)."""
    net = a.mode
    b = md.base
    made = make([("SI", "secp256k1"), ("SA", "secp256k1"), ("SB", "secp256k1"), ("SE", "secp256k1"),
                 ("SD", "secp256k1")])
    md.fund(made, ["SI", "SA", "SB", "SE"])
    addr = {k: v["address"] for k, v in ACCOUNTS.items()}
    pt = {k: ACCOUNTS[k]["public_key"].upper() for k in ("SI", "SA", "SB", "SE", "SD")}
    off_curve = "02" + "FF" * 32
    fee0 = base_fee()
    need(fee0 == 10, f"the base fee is 10 drops (it is {fee0}): the rows' fees are written for it")
    fee = lambda m: str(fee0 + m * fee0)  # noqa: E731
    key, ct, part = "11" * LT_KEY, "11" * LT_CT, "11" * LT_PART
    bad = lambda n: "FF" * 6 + "11" * (n - 6)  # noqa: E731
    proof = lambda n: "AB" * n  # noqa: E731
    by_s = "secp256k1, our SDK `sign-as`"
    alg = ["secp256k1"]
    OUT["notes"]["lattice_bytes"] = {
        "polynomials": "every lattice field is 0x11 bytes: each 44-bit coefficient 0x111_1111_1111 < q",
        "not_reduced": "the first 6 bytes FF: coefficient 0 is 2^44 - 1 (not below q = 8,796,093,022,933)",
        "proofs": "junk bytes AB of the stated length", "clawback_message": "m_j = 23 + bit j of the amount, j < 32",
        "ec_points": "the accounts' own secp256k1 public keys (compressed points on the curve)",
        "off_curve": off_curve}

    def go(step, src, ttype, extra=None, **fields):
        s = tool("sign-as", SEED[src], "secp256k1", json.dumps(b(addr[src], ttype, **fields)))
        return lt_submit(step, net, s, by_s, alg, intent_extra=extra or "")

    # S. setup
    seq1 = md.seq_of(addr["SI"])
    hold = 0 if net == "ct-off" else 0x80
    go("S1", "SI", "MPTokenIssuanceCreate", Flags=0x62 | hold)
    iss1 = f"{seq1:08X}" + account_id(addr["SI"]).hex().upper()
    seq2 = md.seq_of(addr["SI"])
    go("S2", "SI", "MPTokenIssuanceCreate", Flags=0x62)
    iss2 = f"{seq2:08X}" + account_id(addr["SI"]).hex().upper()
    nowhere = f"{999:08X}" + account_id(addr["SB"]).hex().upper()
    OUT["notes"]["issuances"] = {"#1": iss1, "#2": iss2, "nonexistent": nowhere}
    go("S3", "SA", "MPTokenAuthorize", MPTokenIssuanceID=iss1)
    go("S4", "SB", "MPTokenAuthorize", MPTokenIssuanceID=iss1)
    go("S5", "SI", "Payment", Destination=addr["SA"], Amount={"mpt_issuance_id": iss1, "value": "100"})
    go("S6", "SI", "Payment", Destination=addr["SB"], Amount={"mpt_issuance_id": iss1, "value": "100"})
    go("S7", "SE", "AccountSet", SetFlag=1)
    for r in TXS:
        if r["id"].startswith("S"):
            need(r["final"] == "tesSUCCESS", f"setup {r['id']} applied")

    # T. the template
    s = tool("sign-as", SEED["SA"], "secp256k1", json.dumps(b(addr["SA"], "Payment", Destination=addr["SB"],
                                                              Amount=str(XRP))))
    blob = s["tx_blob"].upper() + "0010F501"
    lt_submit("T1", net, {"tx_json": s["tx_json"], "tx_blob": blob, "hash": md.txid(blob)},
              by_s + ", then ConfidentialAdds appended by this driver", alg)
    send = dict(MPTokenIssuanceID=iss1, Destination=addr["SB"], SenderEncryptedAmount=ct,
                DestinationEncryptedAmount=part, IssuerEncryptedAmount=part, Fee=fee(34))
    go("T2", "SA", "ConfidentialMPTSend", **send)

    # G. the gates
    go("G1", "SA", "ConfidentialMPTMirrorUpdate", MPTokenIssuanceID=iss1, ZKProof=proof(64), Fee=fee(9))
    go("G2", "SA", "ConfidentialMPTHolderKeyUpdate", MPTokenIssuanceID=iss1, Fee=fee(9))

    # V. Convert
    conv = dict(MPTokenIssuanceID=iss1, MPTAmount="10", HolderEncryptionKey=key, ZKProof=proof(1000), Fee=fee(9))
    go("V1", "SA", "ConfidentialMPTConvert", **conv)
    go("V2", "SI", "ConfidentialMPTConvert", **conv)
    go("V3", "SA", "ConfidentialMPTConvert", **dict(conv, MPTAmount=str(2 ** 32)))
    go("V4", "SA", "ConfidentialMPTConvert", **{k: v for k, v in conv.items() if k != "ZKProof"})
    go("V5", "SA", "ConfidentialMPTConvert", **dict(conv, HolderEncryptionKey=bad(LT_KEY)))
    go("V6", "SA", "ConfidentialMPTConvert", **dict(conv, ZKProof=proof(49_153)))
    go("V7", "SA", "ConfidentialMPTConvert", **dict(conv, Fee=str(int(fee(9)) - 1)))
    ec = dict(MPTokenIssuanceID=iss1, MPTAmount="10", HolderEncryptedAmount=pt["SA"] + pt["SB"],
              IssuerEncryptedAmount=pt["SI"] + pt["SE"], BlindingFactor="05" * 32, Fee=fee(9))
    go("V8", "SA", "ConfidentialMPTConvert", **ec)
    go("V9", "SA", "ConfidentialMPTConvert", **dict(ec, IssuerEncryptedAmount=pt["SI"] + off_curve))
    go("V10", "SA", "ConfidentialMPTConvert", **dict(ec, Fee=str(int(fee(9)) - 1)))
    go("V11", "SA", "ConfidentialMPTConvert", **dict(conv, MPTokenIssuanceID=nowhere))

    # M. MergeInbox
    go("M1", "SA", "ConfidentialMPTMergeInbox", MPTokenIssuanceID=iss1, Fee=fee(9))
    go("M2", "SA", "ConfidentialMPTMergeInbox", MPTokenIssuanceID=iss1, Fee=str(int(fee(9)) - 1))
    ref = dict(MPTokenIssuanceID=iss1, HolderEncryptedAmount=ct, IssuerEncryptedAmount=part, ZKProof=proof(3000),
               Fee=fee(34))
    go("M3", "SA", "ConfidentialMPTMergeInbox", **ref)
    go("M4", "SA", "ConfidentialMPTMergeInbox", **dict(ref, HolderEncryptedAmount=ct + "11",
                                                       IssuerEncryptedAmount=part[:-2]))
    go("M5", "SA", "ConfidentialMPTMergeInbox", **dict(ref, Fee=str(int(fee(34)) - 1)))
    go("M6", "SI", "ConfidentialMPTMergeInbox", MPTokenIssuanceID=iss1, Fee=fee(9))

    # B. ConvertBack
    back = dict(MPTokenIssuanceID=iss1, MPTAmount="10", ZKProof=proof(2000), Fee=fee(34))
    go("B1", "SA", "ConfidentialMPTConvertBack", **back)
    go("B2", "SA", "ConfidentialMPTConvertBack", **dict(back, MPTAmount="0"))
    go("B3", "SA", "ConfidentialMPTConvertBack", **dict(back, BalanceCommitment=pt["SB"]))
    go("B4", "SA", "ConfidentialMPTConvertBack", **dict(back, Fee=str(int(fee(34)) - 1)))
    go("B5", "SA", "ConfidentialMPTConvertBack", **dict(back, MPTAmount=str(2 ** 32)))

    # D. Send
    send = dict(send, ZKProof=proof(2000))
    go("D1", "SA", "ConfidentialMPTSend", **send)
    go("D2", "SA", "ConfidentialMPTSend", **dict(send, Destination=addr["SD"]))
    go("D3", "SA", "ConfidentialMPTSend", **dict(send, Destination=addr["SE"]))
    go("D4", "SA", "ConfidentialMPTSend", **dict(send, DestinationEncryptedAmount=part[:-2],
                                                 SenderEncryptedAmount=ct + "11"))
    go("D5", "SA", "ConfidentialMPTSend", **dict(send, Destination=addr["SA"]))
    cid = os.urandom(32).hex().upper()
    go("D6", "SA", "ConfidentialMPTSend", **dict(send, CredentialIDs=[cid, cid]))
    go("D7", "SA", "ConfidentialMPTSend", **dict(send, Fee=str(int(fee(34)) - 1)))
    go("D8", "SA", "ConfidentialMPTSend", **dict(send, AuditorEncryptedAmount=part))

    # C. Clawback
    claw = dict(MPTokenIssuanceID=iss1, Holder=addr["SA"], MPTAmount="10", ZKProof=proof(1000) + lt_message(10),
                Fee=fee(34))
    go("C1", "SI", "ConfidentialMPTClawback", **claw)
    go("C2", "SI", "ConfidentialMPTClawback", **dict(claw, Holder=addr["SD"]))
    go("C3", "SI", "ConfidentialMPTClawback", **dict(claw, ZKProof=proof(1000) + lt_message(11)))
    go("C4", "SI", "ConfidentialMPTClawback", **dict(claw, ZKProof=proof(1000) + lt_message(10)[:-2] + "2F"))
    go("C5", "SA", "ConfidentialMPTClawback", **dict(claw, Holder=addr["SB"]))
    go("C6", "SI", "ConfidentialMPTClawback", **dict(claw, Fee=str(int(fee(34)) - 1)))
    go("C7", "SI", "ConfidentialMPTClawback", **dict(claw, ZKProof=proof(64), Fee=fee(9)))

    # I. MPTokenIssuanceSet
    iset = dict(MPTokenIssuanceID=iss1, IssuerEncryptionKey=key, ZKProof=proof(1000), Fee=fee(9))
    go("I1", "SI", "MPTokenIssuanceSet", **iset)
    go("I2", "SI", "MPTokenIssuanceSet", **dict(iset, MPTokenIssuanceID=iss2))
    go("I3", "SI", "MPTokenIssuanceSet", **{k: v for k, v in iset.items() if k != "ZKProof"})
    go("I4", "SI", "MPTokenIssuanceSet", **dict(iset, AuditorEncryptionKey=key))
    go("I5", "SI", "MPTokenIssuanceSet", **dict(iset, Fee=str(int(fee(9)) - 1)))
    go("I7", "SI", "MPTokenIssuanceSet", MPTokenIssuanceID=iss2, Flags=1, Fee=fee(0))
    go("I6", "SI", "MPTokenIssuanceSet", MPTokenIssuanceID=iss1, IssuerEncryptionKey=pt["SI"], Fee=fee(0))


def smoke_lattice(a):
    """Offline: every row's transaction shape signed and encoded by the SDK (AlphaNet's numbers), no network."""
    REF[0] = a.ref
    made = make([("SI", "secp256k1"), ("SA", "secp256k1")])
    ad = {k: v["address"] for k, v in made.items()}
    iss = f"{5:08X}" + account_id(ad["SI"]).hex().upper()
    tx = lambda src, ttype, **f: dict({"TransactionType": ttype, "Account": ad[src], "Sequence": 5, "Fee": "350",  # noqa
                                       "Flags": 0, "NetworkID": NETWORK_ID, "LastLedgerSequence": 99}, **f)
    shapes = [
        tx("SA", "ConfidentialMPTConvert", MPTokenIssuanceID=iss, MPTAmount="10", HolderEncryptionKey="11" * LT_KEY,
           ZKProof="AB" * 49_153),
        tx("SA", "ConfidentialMPTMergeInbox", MPTokenIssuanceID=iss, HolderEncryptedAmount="11" * LT_CT,
           IssuerEncryptedAmount="11" * LT_PART, ZKProof="AB" * 3000),
        tx("SA", "ConfidentialMPTConvertBack", MPTokenIssuanceID=iss, MPTAmount="10", ZKProof="AB" * 2000,
           BalanceCommitment=made["SA"]["public_key"]),
        tx("SA", "ConfidentialMPTSend", MPTokenIssuanceID=iss, Destination=ad["SI"], SenderEncryptedAmount="11" * LT_CT,
           DestinationEncryptedAmount="11" * LT_PART, IssuerEncryptedAmount="11" * LT_PART, ZKProof="AB" * 2000,
           CredentialIDs=["CD" * 32, "CD" * 32]),
        tx("SI", "ConfidentialMPTClawback", MPTokenIssuanceID=iss, Holder=ad["SA"], MPTAmount="10",
           ZKProof="AB" * 1000 + lt_message(10)),
        tx("SI", "MPTokenIssuanceSet", MPTokenIssuanceID=iss, IssuerEncryptionKey="11" * LT_KEY,
           AuditorEncryptionKey="11" * LT_KEY, ZKProof="AB" * 1000),
        tx("SA", "ConfidentialMPTMirrorUpdate", MPTokenIssuanceID=iss, ZKProof="AB" * 64),
        tx("SA", "ConfidentialMPTHolderKeyUpdate", MPTokenIssuanceID=iss),
        tx("SI", "MPTokenIssuanceCreate", Flags=0xE2),
        tx("SA", "MPTokenAuthorize", MPTokenIssuanceID=iss),
        tx("SI", "Payment", Destination=ad["SA"], Amount={"mpt_issuance_id": iss, "value": "100"}),
        tx("SA", "AccountSet", SetFlag=1),
        tx("SI", "MPTokenIssuanceSet", MPTokenIssuanceID=iss, Flags=1),
        tx("SI", "MPTokenIssuanceSet", MPTokenIssuanceID=iss, IssuerEncryptionKey=made["SI"]["public_key"]),
    ]
    for t in shapes:
        label = "SI" if t["Account"] == ad["SI"] else "SA"
        s = tool("sign-as", SEED[label], "secp256k1", json.dumps(t))
        back = s["tx_json"]
        same = all(str(back.get(k)).upper() == str(v).upper() for k, v in t.items() if isinstance(v, (str, int)))
        same = same and all(back.get(k) == v for k, v in t.items() if isinstance(v, (dict, list)))
        need(same and s["tx_blob"], f"smoke: {t['TransactionType']} signed, its fields kept "
             f"({len(s['tx_blob']) // 2:,} bytes)")
    need(lt_message(10)[:4] == "1718" and len(lt_message(10)) == 128, "smoke: the clawback message of 10")
    print("SMOKE LATTICE OK", flush=True)


# ---- Lether L4: genuine lattice proofs (2026-12-15) -----------------------------------------------------------------
# The engine verifies the lattice proofs since phase L4 (engine doc docs/post-quantum/lether-l4-2026-12-15.md; the
# expected verdicts below are its §5, committed before the first submission). The proofs here are GENUINE: made by
# XRPLF's own C prover (XRPLF/lether e873392, the liblether.a of xrpld's build) through a small test-only driver
# (privnet/lattice-proof-driver.c; built on the build machine, never committed as a binary). The driver draws every
# secret (each slot's s and e, the encryption randomness, the proof coins, the witnesses) from getrandom(2), keeps them
# in its own memory and prints only public keys, ciphertexts, messages and proofs; nothing secret reaches this script,
# a file or a record. The statements are built from the ledger as xrpld's transactors read them (keys, spending, inbox,
# mirror, version), and the contexts are computed here from the engine doc's §1 (an implementation separate from the
# engine's and the SDK's). Three networks: `lp-on` (the lattice rules: every row), `lp-off` (ConfidentialTransfer
# without the lattice) and `lp-ctoff` (neither), where only the setup and two genuine proofs run: they say whether a
# genuine proof changes anything there (the doc expects not).
LP_NETS = {"lp-on": LT_NETS["lt-on"], "lp-off": LT_NETS["lt-off"], "lp-ctoff": LT_NETS["ct-off"]}
LP_NAME = {"lp-on": "lattice-proofs", "lp-off": "lattice-proofs-off", "lp-ctoff": "lattice-proofs-ct-off"}
LP_Q = 8_796_093_022_933
LP_D = 64
LP_MAX = 2 ** 32 - 1
LP_DRIVER = [None]
LP_CRED = "4C4554484552"             # CredentialType "LETHER"

BADP = lt_ok("tecBAD_PROOF", "code:tecBAD_PROOF")
OKP = lt_ok("tesSUCCESS", "code:tesSUCCESS")
LP_TEC = lambda code: lt_ok(code, "code:" + code)  # noqa: E731
CREDS = ("tesSUCCESS", "tesSUCCESS", "Valid", "unknown:credentials", "credentials")

# (id, what, lp-on, lp-off, lp-ctoff); None: the row does not run on that network.
LP_ROWS = [
    ("S1", "SI creates issuance #1: CanLock, CanTransfer, CanClawback and (not on lp-ctoff) "
     "CanHoldConfidentialBalance", SETUP, SETUP, SETUP),
    ("S2", "SA authorizes #1", SETUP, SETUP, SETUP),
    ("S3", "SB authorizes #1", SETUP, None, None),
    ("S4", "SC authorizes #1", SETUP, None, None),
    ("S5", "SD authorizes #1", SETUP, None, None),
    ("S6", "SI pays SA 5,000,000,000 of #1 (over 2^32: the supply-limit rows)", SETUP, SETUP, SETUP),
    ("S7", "SI pays SB 1,000 of #1", SETUP, None, None),
    ("S8", "SI pays SC 1,000 of #1", SETUP, None, None),
    ("S9", "SI pays SD 1,000 of #1", SETUP, None, None),
    ("S10", "SB sets asfDepositAuth", SETUP, None, None),
    ("S11", "SD sets asfDepositAuth", SETUP, None, None),
    ("S12", "SI issues SA a credential (CredentialCreate, type LETHER)", SETUP, None, None),
    ("S13", "SA accepts it (CredentialAccept)", SETUP, None, None),
    ("S14", "SD preauthorizes the credential (DepositPreauth AuthorizeCredentials: SI, LETHER)", SETUP, None, None),
    # R. the issuer's key (register proof, MPTokenIssuanceSet: context 56 ‖ SI ‖ #1 ‖ sequence)
    ("R1", "IssuanceSet SI #1: a genuine key, its genuine proof with one byte flipped (fee 100)", BADP, None, None),
    ("R2", "the genuine key, the proof made for the next sequence", BADP, None, None),
    ("R3", "the genuine key, the proof made under Convert's type (85) for the same account, issuance and sequence",
     BADP, None, None),
    ("R4", "the genuine key, a genuine proof of another key (SA's) under the right context", BADP, None, None),
    ("R5", "IssuanceSet SI #1: the genuine key and proof", OKP, TEM_MAL, TEM_DIS),
    ("R6", "IssuanceSet SI #1 again: a second genuine key and proof (an issuer key is never replaced)",
     LP_TEC("tecNO_PERMISSION"), None, None),
    # V. Convert with key registration (register proof: context 85 ‖ holder ‖ #1 ‖ sequence)
    ("V1", "Convert SA 100: SA's genuine key and proof (fee 100)", OKP, TEM_MAL, TEM_DIS),
    ("V2", "Convert SB 100: SB's key, its proof with one byte flipped", BADP, None, None),
    ("V3", "Convert SB 100 with SA's key and SA's proof of V1 (another account's proof)", BADP, None, None),
    ("V4", "Convert SB 100: SB's key, the proof made for the next sequence", BADP, None, None),
    ("V5", "Convert SB 100: SB's genuine key and proof", OKP, None, None),
    ("V6", "Convert SC 100: SC's genuine key and proof", OKP, None, None),
    ("V7", "Convert SD 100: SD's genuine key and proof", OKP, None, None),
    ("V8", "Convert SA 50 with a second genuine key and proof", LP_TEC("tecDUPLICATE"), None, None),
    ("V9", "Convert SA 50, no key", OKP, None, None),
    ("V10", "Convert SC 2,000, no key (SC holds 900 in the clear)", LP_TEC("tecINSUFFICIENT_FUNDS"), None, None),
    ("V11", "Convert SA (2^32 - 1) - COA + 1, no key (one past the confidential supply limit)",
     LP_TEC("tecLIMIT_EXCEEDED"), None, None),
    # M. MergeInbox (refresh proof: context 86 ‖ holder ‖ #1 ‖ sequence ‖ version)
    ("M1", "MergeInbox SA, plain (fee 100)", OKP, None, None),
    ("M2", "MergeInbox SB, a refresh, the proof with one byte flipped (fee 350)", BADP, None, None),
    ("M3", "MergeInbox SB, a refresh, the proof made for the next sequence", BADP, None, None),
    ("M4", "MergeInbox SB, a genuine refresh", OKP, None, None),
    ("M5", "MergeInbox SB, a refresh made before M4 (version 0, the old balances), submitted after it", BADP, None,
     None),
    # D. Send (send proof: context 88 ‖ sender ‖ #1 ‖ sequence ‖ destination ‖ the sender's version)
    ("D1", "Send SA → SC 20, genuine (SC has no asfDepositAuth; fee 350)", LP_TEC("tecNO_PERMISSION"), None, None),
    ("D2", "Send SA → SB 20, genuine (SB has asfDepositAuth and has not preauthorized SA)",
     LP_TEC("tecNO_PERMISSION"), None, None),
    ("D3", "SB preauthorizes SA (DepositPreauth Authorize)", SETUP, None, None),
    ("D4", "Send SA → SB 20, the proof with one byte flipped", BADP, None, None),
    ("D5", "Send SA → SB 20, the destination and issuer parts swapped", BADP, None, None),
    ("D6", "Send SA → SB 20, the proof made for the next sequence", BADP, None, None),
    ("D7", "Send SA → SB 20, the proof made for destination SC (with SB's keys)", BADP, None, None),
    ("M6", "MergeInbox SA, plain, with an empty inbox (the spending's bytes stay; the version moves)", OKP, None, None),
    ("D8", "Send SA → SB 20, made before M6 for this sequence (the old version), submitted after it", BADP, None, None),
    ("D9", "Send SA → SB 20, genuine", OKP, None, None),
    ("D10", "Send SA → SB 10,000 (SA's spending is less): the C prover makes no proof; submitted with the parts of "
     "10,000 and the proof of a Send of 10", BADP, None, None),
    ("D11", "Send SA → SD 20, genuine, no CredentialIDs (SD preauthorizes the credential only)",
     LP_TEC("tecNO_PERMISSION"), None, None),
    ("D12", "Send SA → SD 20, genuine, CredentialIDs [SA's LETHER credential]", CREDS, None, None),
] + [
    # K. the counter: SB's ConfidentialAdds is 2 after M4 (the refresh sets 1) and D9; 21 Converts take it to 23
    (f"K{i}", f"Convert SB 1, no key (ConfidentialAdds {i + 1} → {i + 2})", OKP, None, None) for i in range(1, 22)
] + [
    ("K22", "Convert SB 1 (ConfidentialAdds 23)", LP_TEC("tecLIMIT_EXCEEDED"), None, None),
    ("K23", "Send SA → SB 5, genuine (the destination's ConfidentialAdds 23)", LP_TEC("tecLIMIT_EXCEEDED"), None, None),
    ("K24", "ConvertBack SB 1, genuine (SB's ConfidentialAdds 23)", LP_TEC("tecLIMIT_EXCEEDED"), None, None),
    ("K25", "MergeInbox SB, a genuine refresh (the counter starts again at 1)", OKP, None, None),
    ("K26", "Send SA → SB 5, genuine", OKP, None, None),
    # B. ConvertBack (convert-back proof: context 87 ‖ holder ‖ #1 ‖ sequence ‖ holder ‖ version)
    ("B1", "ConvertBack SA 10, the proof with one byte flipped (fee 350)", BADP, None, None),
    ("B2", "ConvertBack SA 9 with the genuine proof of 10", BADP, None, None),
    ("B3", "ConvertBack SA 10, the proof made for the next sequence", BADP, None, None),
    ("B4", "ConvertBack SA COA + 1 (with the proof of 10)", LP_TEC("tecINSUFFICIENT_FUNDS"), None, None),
    ("B5", "ConvertBack SA COA (all that COA allows; SA's spending is far less): the C prover makes no proof; "
     "submitted with the proof of 10 (run 1 had 1,000 here, over COA: tecINSUFFICIENT_FUNDS, §6)", BADP, None, None),
    ("B6", "ConvertBack SA 10, genuine", OKP, None, None),
    # C. Clawback (clawback proof: context 89 ‖ SI ‖ #1 ‖ sequence ‖ holder ‖ 0; ZKProof = proof ‖ message)
    ("C1", "Clawback SI from SC 100, the proof with one byte flipped (fee 350)", BADP, None, None),
    ("C2", "Clawback SI from SC 100, the proof made for the next sequence", BADP, None, None),
    ("C3", "Clawback SI from SA 100 with the proof and message made for SC's mirror", BADP, None, None),
    ("C4", "Clawback SI from SC 100, genuine", OKP, None, None),
    # L. the confidential supply limit, reached
    ("L1", "Convert SA (2^32 - 1) - COA, no key (the limit exactly)", OKP, None, None),
    ("L2", "Convert SB 1, no key (one past it)", LP_TEC("tecLIMIT_EXCEEDED"), None, None),
    ("L3", "MergeInbox SA, plain", OKP, None, None),
    ("L4", "ConvertBack SA the L1 amount, genuine (a balance near 2^32)", OKP, None, None),
]
LP_BY_ID = {r[0]: r for r in LP_ROWS}
LP_COL = {"lp-on": 2, "lp-off": 3, "lp-ctoff": 4}

md.MAPPING.append(("tecBAD_PROOF (L4: genuine proofs and forgeries)", "Valid, predicted tecBAD_PROOF: the engine "
                   "verifies the proof (engine docs/post-quantum/lether-l4-2026-12-15.md)"))


def lp_table():
    """The engine doc's L4 §5: the expected verdicts, from LP_ROWS."""
    def show(e):
        if e is None:
            return "(not run)"
        p = e[3] or "—"
        return f"{e[0]}{' → ' + e[1] if e[1] else ''} / `{e[2]}` / {p}" + (" (documented)" if e[4] else "")
    print("| Row | What | lp-on: xrpld / engine / predicted | lp-off | lp-ctoff |")
    print("|---|---|---|---|---|")
    for i, what, on, off, ct in LP_ROWS:
        print(f"| {i} | {what} | {show(on)} | {show(off)} | {show(ct)} |")


def lp_submit(step, net, signed, signed_by, algorithms, intent_extra="", **kw):
    row = LP_BY_ID[step]
    p, f, e, pred, k = row[LP_COL[net]]
    group = {"S": "setup", "R": "issuer key", "V": "Convert", "M": "MergeInbox", "D": "Send", "K": "counter",
             "B": "ConvertBack", "C": "Clawback", "L": "supply limit"}[step[0]]
    rec = submit(step, group, row[1] + intent_extra, signed, signed_by, algorithms, p, f, e, known=k, **kw)
    v = rec["engine"].get("validated", {})
    got = v.get("predicted")
    ok = lt_pred_ok(pred, got)
    vs = None
    if isinstance(got, dict) and "code" in got:
        vs = "same" if got["code"].split(":")[0] == rec["final"] else f"DIFFERENT: xrpld {rec['final']}"
    rec.update(expected_predicted=pred, engine_predicted=got, predicted_as_expected=ok, predicted_vs_xrpld=vs,
               engine_verify_us=v.get("verify_us"), match=bool(rec["match"] and ok))
    print(f"        {step:5} predicted {json.dumps(got)[:90]} {'ok' if ok else 'NOT AS EXPECTED'}"
          f"{' (vs xrpld: ' + vs + ')' if vs else ''}{' verify ' + str(v.get('verify_us')) + ' us' if v.get('verify_us') else ''}",
          flush=True)
    md.save()
    return rec


# The byte forms (engine doc L2 §E4; LatticeConfidential.cpp): a polynomial is 64 coefficients of 44 bits, little-endian.
def lp_unpack(hexstr, npolys):
    b = bytes.fromhex(hexstr)
    need(len(b) == npolys * 352, f"{npolys} polynomials ({len(b)} bytes)")
    out = []
    for i in range(npolys):
        x = int.from_bytes(b[i * 352:(i + 1) * 352], "little")
        out += [(x >> (44 * j)) & ((1 << 44) - 1) for j in range(LP_D)]
    return out


def lp_pack(coeffs):
    out = b""
    for i in range(0, len(coeffs), LP_D):
        x = 0
        for j, c in enumerate(coeffs[i:i + LP_D]):
            x |= c << (44 * j)
        out += x.to_bytes(352, "little")
    return out.hex().upper()


# The contexts (engine doc L4 §1): SHA-512Half; integers big-endian; an account its 20 bytes, the issuance its 24.
def lp_ctx(ty, account, issuance, seq, *tail):
    import hashlib
    b = ty.to_bytes(2, "big") + account_id(account) + bytes.fromhex(issuance) + seq.to_bytes(4, "big")
    for t in tail:
        b += t if isinstance(t, bytes) else t.to_bytes(4, "big")
    return hashlib.sha512(b).digest()[:32]


class Prover:
    """The test-only driver (lattice-proof-driver.c): a child process that holds the secrets; see its header."""

    def __init__(self, path):
        import struct
        self.st = struct
        self.p = subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.slots = {}

    def _w(self, *parts):
        self.p.stdin.write(b"".join(parts))
        self.p.stdin.flush()

    def _r(self, n):
        b = self.p.stdout.read(n)
        need(len(b) == n, "the proof driver answered")
        return b

    def _polys(self, vals):
        return self.st.pack("<%dq" % len(vals), *vals)

    def _unpolys(self, n):
        return list(self.st.unpack("<%dq" % (n * LP_D), self._r(n * LP_D * 8)))

    def _proof(self):
        n = self.st.unpack("<I", self._r(4))[0]
        return self._r(n)

    def new(self, label):
        slot = len(self.slots)
        self._w(b"N", bytes([slot]))
        self.slots[label] = (slot, self._unpolys(25))
        return lp_pack(self.slots[label][1])

    def key(self, label):
        return lp_pack(self.slots[label][1])

    def register(self, label, ctx):
        self._w(b"R", bytes([self.slots[label][0]]), ctx)
        ok = self._r(1)[0]
        need(ok == 1, f"the driver made {label}'s register proof")
        return self._proof().hex().upper()

    def send(self, label, ctx, keys, spending, amount):
        """keys: (sender, destination, issuer) as ledger hex; spending: the sender's ledger hex. None: no proof."""
        ks = sum((lp_unpack(k, 25) for k in keys), [])
        self._w(b"S", bytes([self.slots[label][0]]), ctx, self._polys(ks), self._polys(lp_unpack(spending, 29)),
                self.st.pack("<I", amount))
        ok = self._r(1)[0]
        need(ok != 2, f"the send's first key is {label}'s")
        if ok != 1:
            return None
        c, parts = self._unpolys(28), self._unpolys(3)
        proof = self._proof().hex().upper()
        return {"SenderEncryptedAmount": lp_pack(c + parts[:LP_D]), "DestinationEncryptedAmount":
                lp_pack(parts[LP_D:2 * LP_D]), "IssuerEncryptedAmount": lp_pack(parts[2 * LP_D:]), "ZKProof": proof}

    def encrypt3(self, label, keys, amount):
        ks = sum((lp_unpack(k, 25) for k in keys), [])
        self._w(b"E", bytes([self.slots[label][0]]), self._polys(ks), self.st.pack("<I", amount))
        c, parts = self._unpolys(28), self._unpolys(3)
        return {"SenderEncryptedAmount": lp_pack(c + parts[:LP_D]), "DestinationEncryptedAmount":
                lp_pack(parts[LP_D:2 * LP_D]), "IssuerEncryptedAmount": lp_pack(parts[2 * LP_D:])}

    def refresh(self, label, ctx, keys, spending, inbox):
        ks = sum((lp_unpack(k, 25) for k in keys), [])
        self._w(b"F", bytes([self.slots[label][0]]), ctx, self._polys(ks), self._polys(lp_unpack(spending, 29)),
                self._polys(lp_unpack(inbox, 29)))
        ok = self._r(1)[0]
        need(ok == 1, f"the driver made {label}'s refresh (answer {ok})")
        c, parts = self._unpolys(28), self._unpolys(2)
        return {"HolderEncryptedAmount": lp_pack(c + parts[:LP_D]), "IssuerEncryptedAmount": lp_pack(parts[LP_D:]),
                "ZKProof": self._proof().hex().upper()}

    def convert_back(self, label, ctx, spending, amount):
        self._w(b"B", bytes([self.slots[label][0]]), ctx, self._polys(lp_unpack(spending, 29)),
                self.st.pack("<I", amount))
        ok = self._r(1)[0]
        return self._proof().hex().upper() if ok == 1 else None

    def clawback(self, label, ctx, mirror):
        """The proof ‖ the message (ZKProof), and the message's value (MPTAmount)."""
        self._w(b"C", bytes([self.slots[label][0]]), ctx, self._polys(lp_unpack(mirror, 29)))
        ok = self._r(1)[0]
        need(ok == 1, f"the driver made {label}'s clawback proof")
        msg = self._unpolys(1)
        proof = self._proof().hex().upper()
        value = sum((1 << j) * (msg[j] - 23) for j in range(32))
        return proof + bytes(msg).hex().upper(), value

    def close(self):
        if self.p.poll() is None:
            self._w(b"Q")
            self.p.wait(timeout=30)


def lp_flip(hexstr, at=None):
    b = bytearray(bytes.fromhex(hexstr))
    i = len(b) // 2 if at is None else at
    b[i] ^= 0x01
    return b.hex().upper()


def lp_entry(**query):
    r = rpc("ledger_entry", ledger_index="validated", **query)
    need("node" in r, f"ledger_entry {query}")
    return r["node"]


def drill_lattice_proofs(a):
    """LP_ROWS on this network (lp-on, lp-off or lp-ctoff), with genuine proofs from the driver."""
    net = a.mode
    b = md.base
    pv = Prover(a.driver)
    try:
        _drill_lattice_proofs(a, net, b, pv)
    finally:
        pv.close()


def _drill_lattice_proofs(a, net, b, pv):
    col = LP_COL[net]
    made = make([(x, "secp256k1") for x in ("SI", "SA", "SB", "SC", "SD")])
    md.fund(made, ["SI", "SA", "SB", "SC", "SD"])
    addr = {k: v["address"] for k, v in ACCOUNTS.items()}
    fee0 = base_fee()
    need(fee0 == 10, f"the base fee is 10 drops (it is {fee0}): the rows' fees are written for it")
    fee = lambda m: str(fee0 + m * fee0)  # noqa: E731
    by_s = "secp256k1, our SDK `sign-as`; lattice fields and proofs by XRPLF's C prover through the test-only driver"
    alg = ["secp256k1"]
    OUT["notes"]["lattice_proofs"] = {
        "prover": "XRPLF/lether e873392 (the liblether.a of xrpld 5f17c29's build) through privnet/lattice-proof-"
                  "driver.c, test-only; secrets drawn from getrandom(2) and kept in the driver's memory",
        "driver_sha256": md.sha256(open(a.driver, "rb").read()),
        "contexts": "computed by this script from the engine doc L4 §1",
        "statements": "built from the validated ledger's entries, as xrpld's transactors read them"}

    def runs(step):
        return LP_BY_ID[step][col] is not None

    def go(step, src, ttype, extra=None, seq=None, **fields):
        if not runs(step):
            return None
        s = tool("sign-as", SEED[src], "secp256k1", json.dumps(b(addr[src], ttype, seq=seq, **fields)))
        return lp_submit(step, net, s, by_s, alg, intent_extra=extra or "")

    nxt = lambda who: md.seq_of(addr[who])  # noqa: E731

    # S. setup
    seq1 = nxt("SI")
    go("S1", "SI", "MPTokenIssuanceCreate", Flags=0x62 | (0 if net == "lp-ctoff" else 0x80))
    iss = f"{seq1:08X}" + account_id(addr["SI"]).hex().upper()
    OUT["notes"]["issuance"] = iss
    for st, who in (("S2", "SA"), ("S3", "SB"), ("S4", "SC"), ("S5", "SD")):
        go(st, who, "MPTokenAuthorize", MPTokenIssuanceID=iss)
    pay = lambda who, v: {"mpt_issuance_id": iss, "value": str(v)}  # noqa: E731
    go("S6", "SI", "Payment", Destination=addr["SA"], Amount=pay("SA", 5_000_000_000))
    for st, who in (("S7", "SB"), ("S8", "SC"), ("S9", "SD")):
        go(st, "SI", "Payment", Destination=addr[who], Amount=pay(who, 1000))
    go("S10", "SB", "AccountSet", SetFlag=9)
    go("S11", "SD", "AccountSet", SetFlag=9)
    go("S12", "SI", "CredentialCreate", Subject=addr["SA"], CredentialType=LP_CRED)
    go("S13", "SA", "CredentialAccept", Issuer=addr["SI"], CredentialType=LP_CRED)
    go("S14", "SD", "DepositPreauth", AuthorizeCredentials=[{"Credential": {"Issuer": addr["SI"],
                                                                           "CredentialType": LP_CRED}}])
    for r in TXS:
        if r["id"].startswith("S"):
            need(r["final"] == "tesSUCCESS", f"setup {r['id']} applied")

    keys = {who: pv.new(who) for who in ("SI", "SA", "SB", "SC", "SD")}
    extra_key = {who: pv.new(who + "-2") for who in ("SI", "SA")}

    # R. the issuer's key
    def iset(step, key, proof, seq):
        return go(step, "SI", "MPTokenIssuanceSet", seq=seq, MPTokenIssuanceID=iss, IssuerEncryptionKey=key,
                  ZKProof=proof, Fee=fee(9))

    if net == "lp-on":
        s = nxt("SI")
        iset("R1", keys["SI"], lp_flip(pv.register("SI", lp_ctx(56, addr["SI"], iss, s))), s)
        s = nxt("SI")
        iset("R2", keys["SI"], pv.register("SI", lp_ctx(56, addr["SI"], iss, s + 1)), s)
        s = nxt("SI")
        iset("R3", keys["SI"], pv.register("SI", lp_ctx(85, addr["SI"], iss, s)), s)
        s = nxt("SI")
        iset("R4", keys["SI"], pv.register("SA", lp_ctx(56, addr["SI"], iss, s)), s)
    s = nxt("SI")
    iset("R5", keys["SI"], pv.register("SI", lp_ctx(56, addr["SI"], iss, s)), s)
    if net == "lp-on":
        s = nxt("SI")
        iset("R6", extra_key["SI"], pv.register("SI-2", lp_ctx(56, addr["SI"], iss, s)), s)

    # V. Convert with key registration
    def conv(step, who, amount, key=None, proof=None, seq=None):
        f = dict(MPTokenIssuanceID=iss, MPTAmount=str(amount), Fee=fee(9))
        if key:
            f.update(HolderEncryptionKey=key, ZKProof=proof)
        return go(step, who, "ConfidentialMPTConvert", seq=seq, **f)

    s = nxt("SA")
    v1_proof = pv.register("SA", lp_ctx(85, addr["SA"], iss, s))
    conv("V1", "SA", 100, keys["SA"], v1_proof, s)
    if net != "lp-on":
        return
    s = nxt("SB")
    conv("V2", "SB", 100, keys["SB"], lp_flip(pv.register("SB", lp_ctx(85, addr["SB"], iss, s))), s)
    s = nxt("SB")
    conv("V3", "SB", 100, keys["SA"], v1_proof, s)
    s = nxt("SB")
    conv("V4", "SB", 100, keys["SB"], pv.register("SB", lp_ctx(85, addr["SB"], iss, s + 1)), s)
    for st, who in (("V5", "SB"), ("V6", "SC"), ("V7", "SD")):
        s = nxt(who)
        conv(st, who, 100, keys[who], pv.register(who, lp_ctx(85, addr[who], iss, s)), s)
    s = nxt("SA")
    conv("V8", "SA", 50, extra_key["SA"], pv.register("SA-2", lp_ctx(85, addr["SA"], iss, s)), s)
    conv("V9", "SA", 50)
    conv("V10", "SC", 2000)
    coa = lambda: int(lp_entry(mpt_issuance=iss).get("ConfidentialOutstandingAmount", "0"))  # noqa: E731
    conv("V11", "SA", LP_MAX - coa() + 1)

    # the ledger's view of a holder
    def mpt(who):
        return lp_entry(mptoken={"mpt_issuance_id": iss, "account": addr[who]})

    def ver(m):
        return int(m.get("ConfidentialBalanceVersion", 0))

    issuer_key = lambda: lp_entry(mpt_issuance=iss)["IssuerEncryptionKey"]  # noqa: E731

    # M. MergeInbox
    go("M1", "SA", "ConfidentialMPTMergeInbox", MPTokenIssuanceID=iss, Fee=fee(9))

    def refresh_fields(who, seq, version=None, m=None):
        m = m or mpt(who)
        ctx = lp_ctx(86, addr[who], iss, seq, ver(m) if version is None else version)
        return pv.refresh(who, ctx, (m["HolderEncryptionKey"], issuer_key()), m["ConfidentialBalanceSpending"],
                          m["ConfidentialBalanceInbox"])

    def merge(step, who, seq, f):
        return go(step, who, "ConfidentialMPTMergeInbox", seq=seq, MPTokenIssuanceID=iss, Fee=fee(34), **f)

    s = nxt("SB")
    f = refresh_fields("SB", s)
    merge("M2", "SB", s, dict(f, ZKProof=lp_flip(f["ZKProof"])))
    s = nxt("SB")
    merge("M3", "SB", s, refresh_fields("SB", s + 1))
    s = nxt("SB")
    stale = refresh_fields("SB", s + 1)            # made now (version 0), for M5's sequence
    merge("M4", "SB", s, refresh_fields("SB", s))
    merge("M5", "SB", s + 1, stale)

    # D. Send
    def send_fields(who, to, amount, seq, version=None, ctx_to=None, m=None):
        m = m or mpt(who)
        ctx = lp_ctx(88, addr[who], iss, seq, account_id(addr[ctx_to or to]), ver(m) if version is None else version)
        return pv.send(who, ctx, (m["HolderEncryptionKey"], mpt(to)["HolderEncryptionKey"], issuer_key()),
                       m["ConfidentialBalanceSpending"], amount)

    def send(step, who, to, seq, f, **more):
        return go(step, who, "ConfidentialMPTSend", seq=seq, MPTokenIssuanceID=iss, Destination=addr[to],
                  Fee=fee(34), **f, **more)

    for st, to in (("D1", "SC"), ("D2", "SB")):
        s = nxt("SA")
        send(st, "SA", to, s, send_fields("SA", to, 20, s))
    go("D3", "SB", "DepositPreauth", Authorize=addr["SA"])
    s = nxt("SA")
    f = send_fields("SA", "SB", 20, s)
    send("D4", "SA", "SB", s, dict(f, ZKProof=lp_flip(f["ZKProof"])))
    s = nxt("SA")
    f = send_fields("SA", "SB", 20, s)
    send("D5", "SA", "SB", s, dict(f, DestinationEncryptedAmount=f["IssuerEncryptedAmount"],
                                   IssuerEncryptedAmount=f["DestinationEncryptedAmount"]))
    s = nxt("SA")
    send("D6", "SA", "SB", s, send_fields("SA", "SB", 20, s + 1))
    s = nxt("SA")
    send("D7", "SA", "SB", s, send_fields("SA", "SB", 20, s, ctx_to="SC"))
    s = nxt("SA")
    m_before = mpt("SA")
    stale = send_fields("SA", "SB", 20, s + 1, m=m_before)       # the version before M6, D8's sequence
    go("M6", "SA", "ConfidentialMPTMergeInbox", seq=s, MPTokenIssuanceID=iss, Fee=fee(9))
    m_after = mpt("SA")
    need(m_after["ConfidentialBalanceSpending"] == m_before["ConfidentialBalanceSpending"]
         and ver(m_after) == ver(m_before) + 1, "M6 left the spending's bytes and moved the version by one")
    send("D8", "SA", "SB", s + 1, stale)
    s = nxt("SA")
    send("D9", "SA", "SB", s, send_fields("SA", "SB", 20, s))
    s = nxt("SA")
    need(send_fields("SA", "SB", 10_000, s) is None, "the C prover makes no proof of a Send over the spending")
    over = pv.encrypt3("SA", (mpt("SA")["HolderEncryptionKey"], mpt("SB")["HolderEncryptionKey"], issuer_key()),
                       10_000)
    send("D10", "SA", "SB", s, dict(over, ZKProof=send_fields("SA", "SB", 10, s)["ZKProof"]))
    s = nxt("SA")
    send("D11", "SA", "SD", s, send_fields("SA", "SD", 20, s))
    cred = rpc("account_objects", account=addr["SA"], type="credential", ledger_index="validated")
    cid = [o["index"] for o in cred.get("account_objects", []) if o.get("CredentialType") == LP_CRED]
    need(len(cid) == 1, "SA holds the LETHER credential")
    OUT["notes"]["credential"] = cid[0]
    s = nxt("SA")
    send("D12", "SA", "SD", s, send_fields("SA", "SD", 20, s), CredentialIDs=cid)

    # K. the counter
    need(int(mpt("SB").get("ConfidentialAdds", 0)) == 2, "SB's ConfidentialAdds is 2 before the K rows")
    for i in range(1, 22):
        conv(f"K{i}", "SB", 1)
    need(int(mpt("SB").get("ConfidentialAdds", 0)) == 23, "SB's ConfidentialAdds is 23 after K21")
    conv("K22", "SB", 1)
    s = nxt("SA")
    send("K23", "SA", "SB", s, send_fields("SA", "SB", 5, s))
    s = nxt("SB")
    m = mpt("SB")
    pr = pv.convert_back("SB", lp_ctx(87, addr["SB"], iss, s, account_id(addr["SB"]), ver(m)),
                         m["ConfidentialBalanceSpending"], 1)
    need(pr is not None, "the driver made SB's convert-back proof of 1")
    go("K24", "SB", "ConfidentialMPTConvertBack", seq=s, MPTokenIssuanceID=iss, MPTAmount="1", ZKProof=pr, Fee=fee(34))
    s = nxt("SB")
    merge("K25", "SB", s, refresh_fields("SB", s))
    s = nxt("SA")
    send("K26", "SA", "SB", s, send_fields("SA", "SB", 5, s))

    # B. ConvertBack
    def back_proof(who, amount, seq):
        m = mpt(who)
        return pv.convert_back(who, lp_ctx(87, addr[who], iss, seq, account_id(addr[who]), ver(m)),
                               m["ConfidentialBalanceSpending"], amount)

    def back(step, who, amount, proof, seq):
        return go(step, who, "ConfidentialMPTConvertBack", seq=seq, MPTokenIssuanceID=iss, MPTAmount=str(amount),
                  ZKProof=proof, Fee=fee(34))

    s = nxt("SA")
    back("B1", "SA", 10, lp_flip(back_proof("SA", 10, s)), s)
    s = nxt("SA")
    back("B2", "SA", 9, back_proof("SA", 10, s), s)
    s = nxt("SA")
    back("B3", "SA", 10, back_proof("SA", 10, s + 1), s)
    s = nxt("SA")
    back("B4", "SA", coa() + 1, back_proof("SA", 10, s), s)
    s = nxt("SA")
    all_coa = coa()
    need(back_proof("SA", all_coa, s) is None, "the C prover makes no proof of a ConvertBack over the spending")
    back("B5", "SA", all_coa, back_proof("SA", 10, s), s)
    s = nxt("SA")
    back("B6", "SA", 10, back_proof("SA", 10, s), s)

    # C. Clawback
    def claw_fields(holder, seq, mirror_of=None):
        ctx = lp_ctx(89, addr["SI"], iss, seq, account_id(addr[holder]), 0)
        return pv.clawback("SI", ctx, mpt(mirror_of or holder)["IssuerEncryptedBalance"])

    def claw(step, holder, seq, field, value):
        return go(step, "SI", "ConfidentialMPTClawback", seq=seq, MPTokenIssuanceID=iss, Holder=addr[holder],
                  MPTAmount=str(value), ZKProof=field, Fee=fee(34))

    s = nxt("SI")
    field, value = claw_fields("SC", s)
    need(value == 100, f"SC's mirror holds 100 (the message says {value})")
    claw("C1", "SC", s, lp_flip(field[:-128]) + field[-128:], value)
    s = nxt("SI")
    field, value = claw_fields("SC", s + 1)
    claw("C2", "SC", s, field, value)
    s = nxt("SI")
    field, value = claw_fields("SC", s)
    claw("C3", "SA", s, field, value)
    s = nxt("SI")
    field, value = claw_fields("SC", s)
    claw("C4", "SC", s, field, value)

    # L. the supply limit
    big = LP_MAX - coa()
    OUT["notes"]["limit_amount"] = big
    conv("L1", "SA", big)
    conv("L2", "SB", 1)
    go("L3", "SA", "ConfidentialMPTMergeInbox", MPTokenIssuanceID=iss, Fee=fee(9))
    s = nxt("SA")
    pr = back_proof("SA", big, s)
    need(pr is not None, "the driver made the convert-back proof of the L1 amount")
    back("L4", "SA", big, pr, s)
    need(coa() <= LP_MAX - big, "L4 brought the confidential outstanding amount back down")


def smoke_lattice_proofs(a):
    """Offline: the driver's five proofs for contexts and statements built here (trivial balances), each checked by
    the C verifier when --oracle names the SDK's test-only C oracle; the byte forms round-trip; every lattice shape is
    signed and encoded by the SDK with genuine sizes. No network."""
    REF[0] = a.ref
    import hashlib
    import struct
    pv = Prover(a.driver)
    try:
        made = make([("SI", "secp256k1"), ("SA", "secp256k1"), ("SB", "secp256k1")])
        ad = {k: v["address"] for k, v in made.items()}
        iss = f"{5:08X}" + account_id(ad["SI"]).hex().upper()
        k = {w: pv.new(w) for w in ("SI", "SA", "SB")}
        need(all(len(x) == 2 * 8_800 for x in k.values()) and lp_pack(lp_unpack(k["SA"], 25)) == k["SA"],
             "smoke: keys of 8,800 bytes, the byte form round-trips")
        delta = (2 * LP_Q + 48) // 96
        bal = lambda v: lp_pack([0] * (28 * LP_D) + [(delta * (23 + ((v >> j) & 1 if j < 32 else 0))) % LP_Q  # noqa
                                                     for j in range(LP_D)])
        inbox = lp_pack([0] * (28 * LP_D) + [(delta * ((7 >> j) & 1 if j < 32 else 0)) % LP_Q for j in range(LP_D)])
        ctx = lambda ty, *t: lp_ctx(ty, ad["SA"], iss, 7, *t)  # noqa: E731
        reg = pv.register("SA", ctx(85))
        snd = pv.send("SA", ctx(88, account_id(ad["SB"]), 1), (k["SA"], k["SB"], k["SI"]), bal(50), 20)
        need(snd is not None and len(snd["SenderEncryptedAmount"]) == 2 * 10_208
             and len(snd["DestinationEncryptedAmount"]) == len(snd["IssuerEncryptedAmount"]) == 2 * 352,
             "smoke: a Send's parts (10,208 + 352 + 352 bytes)")
        need(pv.send("SA", ctx(88, account_id(ad["SB"]), 1), (k["SA"], k["SB"], k["SI"]), bal(50), 60) is None,
             "smoke: no proof of a Send over the balance")
        ref = pv.refresh("SA", ctx(86, 1), (k["SA"], k["SI"]), bal(50), inbox)
        bk = pv.convert_back("SA", ctx(87, account_id(ad["SA"]), 1), bal(50), 15)
        need(pv.convert_back("SA", ctx(87, account_id(ad["SA"]), 1), bal(50), 51) is None,
             "smoke: no proof of a ConvertBack over the balance")
        cl, value = pv.clawback("SI", lp_ctx(89, ad["SI"], iss, 7, account_id(ad["SA"]), 0), bal(50))
        need(value == 50, f"smoke: the clawback message's value is 50 ({value})")
        if a.oracle:
            o = subprocess.Popen([a.oracle], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

            def verify(rel, c, polys, proof_hex):
                pr = bytes.fromhex(proof_hex)
                o.stdin.write(b"V" + bytes([rel]) + c + struct.pack("<%dq" % len(polys), *polys)
                              + struct.pack("<I", len(pr)) + pr)
                o.stdin.flush()
                return o.stdout.read(1)[0]
            u = lambda h, n: lp_unpack(h, n)  # noqa: E731
            sa, sb, si = u(k["SA"], 25), u(k["SB"], 25), u(k["SI"], 25)
            sp = snd["SenderEncryptedAmount"]
            c28, p0 = u(sp, 29)[:28 * LP_D], u(sp, 29)[28 * LP_D:]
            parts = p0 + u(snd["DestinationEncryptedAmount"], 1) + u(snd["IssuerEncryptedAmount"], 1)
            rc = u(ref["HolderEncryptedAmount"], 29)
            summed = [(x + y) % LP_Q for x, y in zip(u(bal(50), 29), u(inbox, 29))]
            m15 = [((15 >> j) & 1) if j < 32 else 0 for j in range(LP_D)]
            msg = list(bytes.fromhex(cl[-128:]))
            got = {"register": verify(5, ctx(85), sa, reg),
                   "send": verify(1, ctx(88, account_id(ad["SB"]), 1), sa + sa + sb + si + c28 + parts + u(bal(50), 29),
                                  snd["ZKProof"]),
                   "refresh": verify(2, ctx(86, 1), sa + sa + si + rc[:28 * LP_D] + rc[28 * LP_D:]
                                     + u(ref["IssuerEncryptedAmount"], 1) + summed, ref["ZKProof"]),
                   "convertback": verify(3, ctx(87, account_id(ad["SA"]), 1), sa + u(bal(50), 29) + m15, bk),
                   "clawback": verify(4, lp_ctx(89, ad["SI"], iss, 7, account_id(ad["SA"]), 0),
                                      si + u(bal(50), 29) + msg, cl[:-128]),
                   "register flipped": verify(5, ctx(85), sa, lp_flip(reg))}
            o.stdin.write(b"Q")
            o.stdin.flush()
            o.wait(timeout=30)
            need(got == {"register": 1, "send": 1, "refresh": 1, "convertback": 1, "clawback": 1,
                         "register flipped": 0}, f"smoke: the C verifier's verdicts {got}")
        tx = lambda src, ttype, **f: dict({"TransactionType": ttype, "Account": ad[src], "Sequence": 7, "Fee": "350",  # noqa
                                           "Flags": 0, "NetworkID": NETWORK_ID, "LastLedgerSequence": 99}, **f)
        shapes = [
            tx("SI", "MPTokenIssuanceSet", MPTokenIssuanceID=iss, IssuerEncryptionKey=k["SI"], ZKProof=reg),
            tx("SA", "ConfidentialMPTConvert", MPTokenIssuanceID=iss, MPTAmount="10", HolderEncryptionKey=k["SA"],
               ZKProof=reg),
            tx("SA", "ConfidentialMPTMergeInbox", MPTokenIssuanceID=iss, **ref),
            tx("SA", "ConfidentialMPTConvertBack", MPTokenIssuanceID=iss, MPTAmount="15", ZKProof=bk),
            tx("SA", "ConfidentialMPTSend", MPTokenIssuanceID=iss, Destination=ad["SB"], **snd,
               CredentialIDs=["CD" * 32]),
            tx("SI", "ConfidentialMPTClawback", MPTokenIssuanceID=iss, Holder=ad["SA"], MPTAmount="50", ZKProof=cl),
            tx("SI", "CredentialCreate", Subject=ad["SA"], CredentialType=LP_CRED),
            tx("SA", "CredentialAccept", Issuer=ad["SI"], CredentialType=LP_CRED),
            tx("SB", "DepositPreauth", AuthorizeCredentials=[{"Credential": {"Issuer": ad["SI"],
                                                                             "CredentialType": LP_CRED}}]),
            tx("SB", "DepositPreauth", Authorize=ad["SA"]),
            tx("SB", "AccountSet", SetFlag=9),
        ]
        for t in shapes:
            label = {ad["SI"]: "SI", ad["SA"]: "SA", ad["SB"]: "SB"}[t["Account"]]
            s = tool("sign-as", SEED[label], "secp256k1", json.dumps(t))
            back_ = s["tx_json"]
            same = all(str(back_.get(x)).upper() == str(v).upper() for x, v in t.items() if isinstance(v, (str, int)))
            same = same and all(back_.get(x) == v for x, v in t.items() if isinstance(v, (dict, list)))
            need(same and s["tx_blob"], f"smoke: {t['TransactionType']} signed, its fields kept "
                 f"({len(s['tx_blob']) // 2:,} bytes)")
        need(hashlib.sha512(b"").digest()[:2].hex() == "cf83", "smoke: SHA-512")
    finally:
        pv.close()
    print("SMOKE LATTICE PROOFS OK", flush=True)


# ---- Lether L6: OUR OWN proofs (2026-12-15) -------------------------------------------------------------------------
# L4's genuine-proof drill again, with every proof made by the SDK's own prover (halcyon-xrpl-lattice `prove`, Rust)
# through pq_referee's lattice-* commands instead of XRPLF's C prover. Each command reads the ledger entries this script
# hands it (the validated ledger's MPToken and MPTokenIssuance), builds the statement and the context as xrpld's
# transactor does, proves, fills the lattice fields and the fee the amendment asks, checks the transaction as xrpld's
# preflight does, signs it and prints the blob. Forgeries are those transactions changed in one way and signed again
# (sign-as), or proved under another context (`--context`, computed here by lp_ctx, separately from the SDK's).
# Secrets: each lattice key is a 32-byte seed drawn here (secrets.token_bytes: the OS's random source), held in this
# process's memory only and handed to pq_referee on standard input; it is never in an argument, a file, a log or a
# record. The expected verdicts are the engine doc L4 §7, committed before the first submission: L4's lp-on table
# (B5 as corrected), plus the rows only our prover makes possible on a second issuance (edge amounts, a large mirror).
import secrets as _secrets

LO_NETS = {"lo-on": LT_NETS["lt-on"], "lo-off": LT_NETS["lt-off"], "lo-ctoff": LT_NETS["ct-off"]}
LO_NAME = {"lo-on": "lattice-ours", "lo-off": "lattice-ours-off", "lo-ctoff": "lattice-ours-ct-off"}
LO_COL = {"lo-on": 2, "lo-off": 3, "lo-ctoff": 4}
LO_SECRET = {}          # label -> 64 hex digits; memory only
LO_ARGDIR = []


def _lo_text(what):
    """L4's row text, said of our prover."""
    what = what.replace("the C prover", "our prover").replace(
        " (run 1 had 1,000 here, over COA: tecINSUFFICIENT_FUNDS, §6)", "")
    return what


LO_ROWS = [(i, _lo_text(w), on, off, ct) for i, w, on, off, ct in LP_ROWS]
LO_ROWS = LO_ROWS[:14] + [
    ("S15", "SI creates issuance #2 (the edge rows): CanLock, CanTransfer, CanClawback, CanHoldConfidentialBalance",
     SETUP, None, None),
    ("S16", "SA authorizes #2", SETUP, None, None),
    ("S17", "SB authorizes #2", SETUP, None, None),
    ("S18", "SI pays SA 9,000,000,000 of #2", SETUP, None, None),
] + LO_ROWS[14:]
LO_ROWS = [(i, w.replace("(at ConfidentialAdds 23)", "") if i != "K25" else
            "MergeInbox SB, a refresh at ConfidentialAdds 23 (the counter starts again at 1)", on, off, ct)
           for i, w, on, off, ct in LO_ROWS] + [
    # E. what only our prover was asked to make: edge amounts and a large mirror, on issuance #2
    ("E1", "IssuanceSet SI #2: SI's key, its register proof under #2's context", OKP, None, None),
    ("E2", "Convert SA 0 with SA's key (an amount of 0; the register proof)", OKP, None, None),
    ("E3", "Convert SB 0 with SB's key", OKP, None, None),
    ("E4", "Convert SA 4,294,967,295 (2^32 - 1: COA reaches the limit exactly)", OKP, None, None),
    ("E5", "MergeInbox SA, plain (spending 2^32 - 1)", OKP, None, None),
    ("E6", "ConvertBack SA 4,294,967,295: 2^32 - 1, the whole balance", OKP, None, None),
    ("E7", "Convert SA 4,294,967,295 again", OKP, None, None),
    ("E8", "MergeInbox SA, plain", OKP, None, None),
    ("E9", "Send SA → SB 0 (a proof of an amount of 0)", OKP, None, None),
    ("E10", "Send SA → SB 1", OKP, None, None),
    ("E11", "Send SA → SB 4,294,967,294: SA's whole balance (to 0)", OKP, None, None),
    ("E12", "MergeInbox SB, a refresh of 2^32 - 1 (4 adds in the inbox)", OKP, None, None),
    ("E13", "ConvertBack SB 1", OKP, None, None),
    ("E14", "Clawback SI from SB: the mirror of 4,294,967,294 (a large mirror; MPTAmount is its value)", OKP, None,
     None),
]
LO_BY_ID = {r[0]: r for r in LO_ROWS}


def lo_table():
    """The engine doc L4 §7: the expected verdicts, from LO_ROWS."""
    def show(e):
        if e is None:
            return "(not run)"
        p = e[3] or "—"
        return f"{e[0]}{' → ' + e[1] if e[1] else ''} / `{e[2]}` / {p}" + (" (documented)" if e[4] else "")
    print("| Row | What | lo-on: xrpld / engine / predicted | lo-off | lo-ctoff |")
    print("|---|---|---|---|---|")
    for i, what, on, off, ct in LO_ROWS:
        print(f"| {i} | {what} | {show(on)} | {show(off)} | {show(ct)} |")


def lo_submit(step, net, signed, signed_by, algorithms, prover=None, forged=None):
    row = LO_BY_ID[step]
    p, f, e, pred, k = row[LO_COL[net]]
    group = {"S": "setup", "R": "issuer key", "V": "Convert", "M": "MergeInbox", "D": "Send", "K": "counter",
             "B": "ConvertBack", "C": "Clawback", "L": "supply limit", "E": "edges"}[step[0]]
    rec = submit(step, group, row[1], signed, signed_by, algorithms, p, f, e, known=k)
    v = rec["engine"].get("validated", {})
    got = v.get("predicted")
    ok = lt_pred_ok(pred, got)
    vs = None
    if isinstance(got, dict) and "code" in got:
        vs = "same" if got["code"].split(":")[0] == rec["final"] else f"DIFFERENT: xrpld {rec['final']}"
    rec.update(expected_predicted=pred, engine_predicted=got, predicted_as_expected=ok, predicted_vs_xrpld=vs,
               engine_verify_us=v.get("verify_us"), match=bool(rec["match"] and ok))
    if prover:
        rec["prover"] = {k2: prover.get(k2) for k2 in ("relation", "context_is_the_transactions", "proof_len",
                                                        "tables_ms", "prove_ms", "rounds", "fee_drops")}
        rec["prover"]["made_by"] = "our prover: pq_referee lattice-* (halcyon-xrpl-lattice prove)"
        if forged:
            rec["prover"]["forged"] = forged
    pm = (prover or {}).get("prove_ms")
    print(f"        {step:5} predicted {json.dumps(got)[:90]} {'ok' if ok else 'NOT AS EXPECTED'}"
          f"{' (vs xrpld: ' + vs + ')' if vs else ''}"
          f"{' verify ' + str(v.get('verify_us')) + ' us' if v.get('verify_us') else ''}"
          f"{' prove %.0f ms' % pm if pm else ''}", flush=True)
    md.save()
    return rec


def lo_args(args):
    """Arguments past 100,000 characters go in a file (public ledger data only: entries and transactions)."""
    out = []
    for x in args:
        if len(x) > 100_000:
            if not LO_ARGDIR:
                LO_ARGDIR.append(tempfile.mkdtemp(prefix="lattice-ours-args-"))
            path = os.path.join(LO_ARGDIR[0], f"arg-{len(os.listdir(LO_ARGDIR[0]))}.json")
            with open(path, "w") as fh:
                fh.write(x)
            out.append("@" + path)
        else:
            out.append(x)
    return out


def lo_call(label, *args):
    """pq_referee lattice-*: the lattice secret `label` (None: none) on standard input. (exit code, answer)."""
    stdin = (LO_SECRET[label] + "\n") if label else ""
    p = subprocess.run([REF[0], *md.NUMBERING, *lo_args(args)], input=stdin, capture_output=True, text=True,
                       timeout=600)
    try:
        out = json.loads(p.stdout) if p.stdout.strip() else {"error": p.stderr[-400:]}
    except ValueError:
        out = {"error": "not JSON"}
    return p.returncode, out


def lo_key(label):
    """A new lattice key: its seed drawn here and kept in memory; the referee gives the public key."""
    need(label not in LO_SECRET, f"a new lattice key {label}")
    LO_SECRET[label] = _secrets.token_bytes(32).hex()
    rc, out = lo_call(label, "lattice-keygen")
    need(rc == 0 and out.get("public_key_len") == 8800, f"the referee made {label}'s lattice public key")
    return out["public_key"]


def drill_lattice_ours(a):
    try:
        _drill_lattice_ours(a, a.mode)
    finally:
        # The secrets end with the run; the argument files hold public data only.
        LO_SECRET.clear()
        for d in LO_ARGDIR:
            shutil.rmtree(d, ignore_errors=True)


def _drill_lattice_ours(a, net):
    col = LO_COL[net]
    b = md.base
    made = make([(x, "secp256k1") for x in ("SI", "SA", "SB", "SC", "SD")])
    md.fund(made, ["SI", "SA", "SB", "SC", "SD"])
    addr = {k: v["address"] for k, v in ACCOUNTS.items()}
    fee0 = base_fee()
    need(fee0 == 10, f"the base fee is 10 drops (it is {fee0}): the referee's fees are written for it")
    by_s = ("secp256k1, our SDK; the lattice fields, proofs and fees by our SDK (pq_referee lattice-*, "
            "halcyon-xrpl-lattice prove)")
    by_f = "secp256k1, our SDK `sign-as` (a forgery: our SDK's lattice transaction changed, then signed again)"
    alg = ["secp256k1"]
    OUT["notes"]["lattice_ours"] = {
        "prover": "our SDK's (halcyon-xrpl-lattice prove, Rust) through pq_referee lattice-*",
        "referee_sha256": md.sha256(open(a.ref, "rb").read()),
        "secrets": "each lattice key a 32-byte seed drawn by the drill (the OS's random source), kept in its "
                   "memory, given to pq_referee on standard input; never in an argument, a file or a record",
        "contexts": "the referee's own (as xrpld builds them); forgeries' other contexts computed by the drill "
                    "(lp_ctx, from the engine doc L4 §1)",
        "statements": "the referee reads the validated ledger's MPToken and MPTokenIssuance entries"}

    def runs(step):
        return LO_BY_ID[step][col] is not None

    def go(step, src, ttype, seq=None, **fields):
        """A transaction without lattice parts, signed by sign-as."""
        if not runs(step):
            return None
        s = tool("sign-as", SEED[src], "secp256k1", json.dumps(b(addr[src], ttype, seq=seq, **fields)))
        return lo_submit(step, net, s, by_s, alg)

    def make_l(who, cmd, ttype, label=None, entries=(), opts=(), lead=(), seq=None, ok=True, **fields):
        """A lattice transaction by the referee (not submitted): its answer, or (rc, answer) when ok is False."""
        tx = b(addr[who], ttype, seq=seq, **fields)
        tx.pop("Fee", None)
        rc, out = lo_call(label, cmd, SEED[who], "secp256k1", json.dumps(tx), *lead,
                          *[json.dumps(e) for e in entries], *opts)
        if not ok:
            return rc, out
        need(rc == 0 and out.get("tx_blob"), f"the referee made {cmd} for {who}: {str(out.get('error', ''))[:200]}")
        return out

    def sub(step, out):
        return lo_submit(step, net, out, by_s, alg, prover=out.get("lattice"))

    def lgo(step, who, cmd, ttype, **kw):
        if not runs(step):
            return None
        return sub(step, make_l(who, cmd, ttype, **kw))

    def forged(step, who, out, change, what):
        """`out`'s transaction changed by `change`, signed again by `who`'s key, submitted."""
        t = {k: v for k, v in out["tx_json"].items() if k not in ("TxnSignature", "SigningPubKey")}
        change(t)
        s = tool("sign-as", SEED[who], "secp256k1", json.dumps(t))
        return lo_submit(step, net, s, by_f, alg, prover=out.get("lattice"), forged=what)

    def flip_field(name, keep_tail=0):
        def change(t):
            h = t[name]
            if keep_tail:
                t[name] = lp_flip(h[:-keep_tail]) + h[-keep_tail:]
            else:
                t[name] = lp_flip(h)
        return change

    nxt = lambda who: md.seq_of(addr[who])  # noqa: E731
    ctx = lambda *x: lp_ctx(*x).hex().upper()  # noqa: E731

    # S. setup
    seq1 = nxt("SI")
    go("S1", "SI", "MPTokenIssuanceCreate", Flags=0x62 | (0 if net == "lo-ctoff" else 0x80))
    iss = f"{seq1:08X}" + account_id(addr["SI"]).hex().upper()
    OUT["notes"]["issuance"] = iss
    for st, who in (("S2", "SA"), ("S3", "SB"), ("S4", "SC"), ("S5", "SD")):
        go(st, who, "MPTokenAuthorize", MPTokenIssuanceID=iss)
    pay = lambda i, v: {"mpt_issuance_id": i, "value": str(v)}  # noqa: E731
    go("S6", "SI", "Payment", Destination=addr["SA"], Amount=pay(iss, 5_000_000_000))
    for st, who in (("S7", "SB"), ("S8", "SC"), ("S9", "SD")):
        go(st, "SI", "Payment", Destination=addr[who], Amount=pay(iss, 1000))
    go("S10", "SB", "AccountSet", SetFlag=9)
    go("S11", "SD", "AccountSet", SetFlag=9)
    go("S12", "SI", "CredentialCreate", Subject=addr["SA"], CredentialType=LP_CRED)
    go("S13", "SA", "CredentialAccept", Issuer=addr["SI"], CredentialType=LP_CRED)
    go("S14", "SD", "DepositPreauth", AuthorizeCredentials=[{"Credential": {"Issuer": addr["SI"],
                                                                           "CredentialType": LP_CRED}}])
    iss2 = None
    if runs("S15"):
        seq2 = nxt("SI")
        go("S15", "SI", "MPTokenIssuanceCreate", Flags=0xE2)
        iss2 = f"{seq2:08X}" + account_id(addr["SI"]).hex().upper()
        OUT["notes"]["issuance_2"] = iss2
        go("S16", "SA", "MPTokenAuthorize", MPTokenIssuanceID=iss2)
        go("S17", "SB", "MPTokenAuthorize", MPTokenIssuanceID=iss2)
        go("S18", "SI", "Payment", Destination=addr["SA"], Amount=pay(iss2, 9_000_000_000))
    for r in TXS:
        if r["id"].startswith("S"):
            need(r["final"] == "tesSUCCESS", f"setup {r['id']} applied")

    keys = {who: lo_key(who) for who in ("SI", "SA", "SB", "SC", "SD")}
    extra_key = {who: lo_key(who + "-2") for who in ("SI", "SA")}

    def issuance(i=None):
        return lp_entry(mpt_issuance=i or iss)

    def mpt(who, i=None):
        return lp_entry(mptoken={"mpt_issuance_id": i or iss, "account": addr[who]})

    def ver(m):
        return int(m.get("ConfidentialBalanceVersion", 0))

    coa = lambda i=None: int(issuance(i).get("ConfidentialOutstandingAmount", "0"))  # noqa: E731

    # R. the issuer's key
    def iset(step, label="SI", opts=(), seq=None, i=None):
        return make_l("SI", "lattice-issuer-key", "MPTokenIssuanceSet", label=label, opts=opts, seq=seq,
                      MPTokenIssuanceID=i or iss)

    if net == "lo-on":
        forged("R1", "SI", iset("R1"), flip_field("ZKProof"), "one byte of the proof flipped")
        s = nxt("SI")
        sub("R2", iset("R2", opts=("--context", ctx(56, addr["SI"], iss, s + 1)), seq=s))
        s = nxt("SI")
        sub("R3", iset("R3", opts=("--context", ctx(85, addr["SI"], iss, s)), seq=s))
        forged("R4", "SI", iset("R4", label="SA"), lambda t: t.update(IssuerEncryptionKey=keys["SI"]),
               "SA's key and its proof under SI's context, then SI's key in IssuerEncryptionKey")
    if runs("R5"):
        sub("R5", iset("R5"))
    if net == "lo-on":
        sub("R6", iset("R6", label="SI-2"))

    # V. Convert with key registration
    def conv(who, amount, label=None, opts=(), seq=None, i=None):
        return make_l(who, "lattice-convert", "ConfidentialMPTConvert", label=label,
                      opts=(("--with-key",) if label else ()) + tuple(opts), seq=seq,
                      MPTokenIssuanceID=i or iss, MPTAmount=str(amount))

    v1 = conv("SA", 100, label="SA")
    sub("V1", v1)
    if net != "lo-on":
        return
    forged("V2", "SB", conv("SB", 100, label="SB"), flip_field("ZKProof"), "one byte of the proof flipped")
    forged("V3", "SB", conv("SB", 100), lambda t: t.update(HolderEncryptionKey=v1["tx_json"]["HolderEncryptionKey"],
                                                         ZKProof=v1["tx_json"]["ZKProof"]),
           "SA's key and SA's proof of V1 put in SB's Convert")
    s = nxt("SB")
    sub("V4", conv("SB", 100, label="SB", opts=("--context", ctx(85, addr["SB"], iss, s + 1)), seq=s))
    for st, who in (("V5", "SB"), ("V6", "SC"), ("V7", "SD")):
        sub(st, conv(who, 100, label=who))
    sub("V8", conv("SA", 50, label="SA-2"))
    sub("V9", conv("SA", 50))
    sub("V10", conv("SC", 2000))
    sub("V11", conv("SA", LP_MAX - coa() + 1))

    # M. MergeInbox
    def merge(who, i=None, seq=None):
        return make_l(who, "lattice-merge", "ConfidentialMPTMergeInbox", seq=seq, MPTokenIssuanceID=i or iss)

    def refresh(who, opts=(), seq=None, i=None):
        return make_l(who, "lattice-refresh", "ConfidentialMPTMergeInbox", label=who, opts=opts, seq=seq,
                      entries=(mpt(who, i), issuance(i)), MPTokenIssuanceID=i or iss)

    sub("M1", merge("SA"))
    forged("M2", "SB", refresh("SB"), flip_field("ZKProof"), "one byte of the proof flipped")
    s = nxt("SB")
    sub("M3", refresh("SB", opts=("--context", ctx(86, addr["SB"], iss, s + 1, ver(mpt("SB")))), seq=s))
    s = nxt("SB")
    stale = refresh("SB", seq=s + 1)           # made now (version 0), for M5's sequence
    sub("M4", refresh("SB", seq=s))
    sub("M5", stale)

    # D. Send
    def send(who, to, amount, opts=(), seq=None, ok=True, i=None, **more):
        return make_l(who, "lattice-send", "ConfidentialMPTSend", label=who, opts=opts, seq=seq, ok=ok,
                      lead=(str(amount),), entries=(mpt(who, i), mpt(to, i), issuance(i)),
                      MPTokenIssuanceID=i or iss, Destination=addr[to], **more)

    sub("D1", send("SA", "SC", 20))
    sub("D2", send("SA", "SB", 20))
    go("D3", "SB", "DepositPreauth", Authorize=addr["SA"])
    forged("D4", "SA", send("SA", "SB", 20), flip_field("ZKProof"), "one byte of the proof flipped")
    forged("D5", "SA", send("SA", "SB", 20),
           lambda t: t.update(DestinationEncryptedAmount=t["IssuerEncryptedAmount"],
                              IssuerEncryptedAmount=t["DestinationEncryptedAmount"]),
           "the destination and issuer parts swapped")
    s = nxt("SA")
    m = mpt("SA")
    sub("D6", send("SA", "SB", 20, opts=("--context", ctx(88, addr["SA"], iss, s + 1, account_id(addr["SB"]),
                                                            ver(m))), seq=s))
    s = nxt("SA")
    sub("D7", send("SA", "SB", 20, opts=("--context", ctx(88, addr["SA"], iss, s, account_id(addr["SC"]), ver(m))),
                   seq=s))
    s = nxt("SA")
    m_before = mpt("SA")
    stale = send("SA", "SB", 20, seq=s + 1)   # the version before M6, D8's sequence
    sub("M6", merge("SA", seq=s))
    m_after = mpt("SA")
    need(m_after["ConfidentialBalanceSpending"] == m_before["ConfidentialBalanceSpending"]
         and ver(m_after) == ver(m_before) + 1, "M6 left the spending's bytes and moved the version by one")
    sub("D8", stale)
    sub("D9", send("SA", "SB", 20))
    s = nxt("SA")
    rc, out = send("SA", "SB", 10_000, seq=s, ok=False)
    need(rc != 0 and "the prover refused" in str(out.get("error")), "our prover refuses a Send over the spending")
    rc, parts = lo_call(None, "lattice-send", SEED["SA"], "secp256k1",
                        json.dumps(dict(b(addr["SA"], "ConfidentialMPTSend", seq=s, MPTokenIssuanceID=iss,
                                          Destination=addr["SB"]))),
                        "10000", json.dumps(mpt("SA")), json.dumps(mpt("SB")), json.dumps(issuance()), "--unproved")
    need(rc == 0 and parts.get("unproved") is True, "the referee gave the parts of 10,000 (no proof)")
    forged("D10", "SA", send("SA", "SB", 10, seq=s),
           lambda t: t.update({k: parts[k] for k in ("SenderEncryptedAmount", "DestinationEncryptedAmount",
                                                     "IssuerEncryptedAmount")}),
           "the parts of 10,000 with the proof of a Send of 10")
    sub("D11", send("SA", "SD", 20))
    cred = rpc("account_objects", account=addr["SA"], type="credential", ledger_index="validated")
    cid = [o["index"] for o in cred.get("account_objects", []) if o.get("CredentialType") == LP_CRED]
    need(len(cid) == 1, "SA holds the LETHER credential")
    OUT["notes"]["credential"] = cid[0]
    sub("D12", send("SA", "SD", 20, CredentialIDs=cid))

    # K. the counter
    need(int(mpt("SB").get("ConfidentialAdds", 0)) == 2, "SB's ConfidentialAdds is 2 before the K rows")
    for k in range(1, 22):
        sub(f"K{k}", conv("SB", 1))
    need(int(mpt("SB").get("ConfidentialAdds", 0)) == 23, "SB's ConfidentialAdds is 23 after K21")
    sub("K22", conv("SB", 1))
    sub("K23", send("SA", "SB", 5))

    def back(who, amount, opts=(), seq=None, ok=True, i=None):
        return make_l(who, "lattice-convert-back", "ConfidentialMPTConvertBack", label=who, opts=opts, seq=seq,
                      ok=ok, entries=(mpt(who, i),), MPTokenIssuanceID=i or iss, MPTAmount=str(amount))

    sub("K24", back("SB", 1))
    need(int(mpt("SB").get("ConfidentialAdds", 0)) == 23, "SB's ConfidentialAdds is 23 before K25's refresh")
    sub("K25", refresh("SB"))
    sub("K26", send("SA", "SB", 5))

    # B. ConvertBack
    forged("B1", "SA", back("SA", 10), flip_field("ZKProof"), "one byte of the proof flipped")
    forged("B2", "SA", back("SA", 10), lambda t: t.update(MPTAmount="9"), "the proof of 10, MPTAmount 9")
    s = nxt("SA")
    sub("B3", back("SA", 10, opts=("--context", ctx(87, addr["SA"], iss, s + 1, account_id(addr["SA"]),
                                                      ver(mpt("SA")))), seq=s))
    forged("B4", "SA", back("SA", 10), lambda t: t.update(MPTAmount=str(coa() + 1)), "the proof of 10, MPTAmount COA+1")
    all_coa = coa()
    rc, out = back("SA", all_coa, ok=False)
    need(rc != 0 and "the prover refused" in str(out.get("error")),
         "our prover refuses a ConvertBack over the spending")
    forged("B5", "SA", back("SA", 10), lambda t: t.update(MPTAmount=str(all_coa)), "the proof of 10, MPTAmount COA")
    sub("B6", back("SA", 10))

    # C. Clawback
    def claw(holder, opts=(), seq=None, i=None):
        return make_l("SI", "lattice-clawback", "ConfidentialMPTClawback", label="SI", opts=opts, seq=seq,
                      entries=(mpt(holder, i),), MPTokenIssuanceID=i or iss, Holder=addr[holder])

    c = claw("SC")
    need(c["tx_json"]["MPTAmount"] == "100", f"SC's mirror holds 100 (the message says {c['tx_json']['MPTAmount']})")
    forged("C1", "SI", c, flip_field("ZKProof", keep_tail=128), "one byte of the proof (not the message) flipped")
    s = nxt("SI")
    sub("C2", claw("SC", opts=("--context", ctx(89, addr["SI"], iss, s + 1, account_id(addr["SC"]), 0)), seq=s))
    forged("C3", "SI", claw("SC"), lambda t: t.update(Holder=addr["SA"]),
           "the proof and message made for SC's mirror, Holder SA")
    sub("C4", claw("SC"))

    # L. the supply limit
    big = LP_MAX - coa()
    OUT["notes"]["limit_amount"] = big
    sub("L1", conv("SA", big))
    sub("L2", conv("SB", 1))
    sub("L3", merge("SA"))
    sub("L4", back("SA", big))
    need(coa() <= LP_MAX - big, "L4 brought the confidential outstanding amount back down")

    # E. the edges, on issuance #2
    sub("E1", iset("E1", i=iss2))
    sub("E2", conv("SA", 0, label="SA", i=iss2))
    sub("E3", conv("SB", 0, label="SB", i=iss2))
    sub("E4", conv("SA", LP_MAX, i=iss2))
    need(coa(iss2) == LP_MAX, "COA of #2 is 2^32 - 1")
    sub("E5", merge("SA", i=iss2))
    sub("E6", back("SA", LP_MAX, i=iss2))
    sub("E7", conv("SA", LP_MAX, i=iss2))
    sub("E8", merge("SA", i=iss2))
    sub("E9", send("SA", "SB", 0, i=iss2))
    sub("E10", send("SA", "SB", 1, i=iss2))
    sub("E11", send("SA", "SB", LP_MAX - 1, i=iss2))
    sub("E12", refresh("SB", i=iss2))
    sub("E13", back("SB", 1, i=iss2))
    e14 = claw("SB", i=iss2)
    need(e14["tx_json"]["MPTAmount"] == str(LP_MAX - 1), "SB's mirror on #2 holds 2^32 - 2")
    sub("E14", e14)
    need(coa(iss2) == 0, "COA of #2 is back to 0")


def smoke_lattice_ours(a):
    """Offline: keys in memory, every lattice-* command on a made-up state, each answer's blob a lattice
    transaction; refusals; no secret in any answer. No network."""
    REF[0] = a.ref
    made = make([("SI", "secp256k1"), ("SA", "secp256k1"), ("SB", "secp256k1")])
    ad = {k: v["address"] for k, v in made.items()}
    iss = f"{5:08X}" + account_id(ad["SI"]).hex().upper()
    try:
        k = {w: lo_key(w) for w in ("SI", "SA", "SB")}
        base = lambda src, ttype, **f: dict({"TransactionType": ttype, "Account": ad[src], "Sequence": 7,  # noqa
                                             "Flags": 0, "NetworkID": NETWORK_ID, "LastLedgerSequence": 99,
                                             "MPTokenIssuanceID": iss}, **f)
        answers = []

        def call(label, *args):
            rc, out = lo_call(label, *args)
            need(rc == 0, f"smoke: {args[0]}: {str(out.get('error', ''))[:200]}")
            answers.append(out)
            return out
        r = call("SI", "lattice-issuer-key", SEED["SI"], "secp256k1", json.dumps(base("SI", "MPTokenIssuanceSet")))
        need(r["tx_json"]["Fee"] == "100" and r["tx_json"]["IssuerEncryptionKey"] == k["SI"],
             "smoke: IssuanceSet with SI's key, fee 100")
        c = call("SA", "lattice-convert", SEED["SA"], "secp256k1",
                 json.dumps(base("SA", "ConfidentialMPTConvert", MPTAmount="0")), "--with-key")
        need(c["tx_json"]["HolderEncryptionKey"] == k["SA"], "smoke: Convert with SA's key")
        # A made-up state: the trivial ciphertexts of the zero balance (every key decrypts them).
        delta = (2 * LP_Q + 48) // 96
        zero_bal = lp_pack([0] * (28 * LP_D) + [(delta * 23) % LP_Q] * LP_D)
        zero_tr = lp_pack([0] * (29 * LP_D))
        ent = lambda who, **f: dict({"LedgerEntryType": "MPToken", "Account": ad[who], "MPTokenIssuanceID": iss,  # noqa
                                     "HolderEncryptionKey": k[who], "ConfidentialBalanceSpending": zero_bal,
                                     "ConfidentialBalanceInbox": zero_tr, "IssuerEncryptedBalance": zero_bal}, **f)
        ie = {"LedgerEntryType": "MPTokenIssuance", "IssuerEncryptionKey": k["SI"]}
        s = call("SA", "lattice-send", SEED["SA"], "secp256k1",
                 json.dumps(base("SA", "ConfidentialMPTSend", Destination=ad["SB"])), "0", json.dumps(ent("SA")),
                 json.dumps(ent("SB")), json.dumps(ie))
        need(s["tx_json"]["Fee"] == "350" and len(s["tx_json"]["SenderEncryptedAmount"]) == 2 * 10_208,
             "smoke: a Send of 0 from the zero balance, fee 350")
        rc, out = lo_call("SA", "lattice-send", SEED["SA"], "secp256k1",
                          json.dumps(base("SA", "ConfidentialMPTSend", Destination=ad["SB"])), "1",
                          json.dumps(ent("SA")), json.dumps(ent("SB")), json.dumps(ie))
        need(rc != 0 and "the prover refused" in out.get("error", ""), "smoke: a Send of 1 from 0 is refused")
        call("SA", "lattice-refresh", SEED["SA"], "secp256k1", json.dumps(base("SA", "ConfidentialMPTMergeInbox")),
             json.dumps(ent("SA")), json.dumps(ie))
        rc, out = lo_call("SA", "lattice-convert-back", SEED["SA"], "secp256k1",
                          json.dumps(base("SA", "ConfidentialMPTConvertBack", MPTAmount="1")), json.dumps(ent("SA")))
        need(rc != 0 and "the prover refused" in out.get("error", ""), "smoke: a ConvertBack of 1 from 0 is refused")
        call(None, "lattice-merge", SEED["SA"], "secp256k1", json.dumps(base("SA", "ConfidentialMPTMergeInbox")))
        rc, out = lo_call("SI", "lattice-clawback", SEED["SI"], "secp256k1",
                          json.dumps(base("SI", "ConfidentialMPTClawback", Holder=ad["SA"])), json.dumps(ent("SA")))
        need(rc != 0 or out.get("tx_json", {}).get("MPTAmount") == "0",
             "smoke: a Clawback of a zero mirror has nothing to take")
        for out in answers:
            t = json.dumps(out).lower()
            need(all(v not in t for v in LO_SECRET.values()), "smoke: no lattice secret in an answer")
            need("tx_blob" in out and out["lattice"]["fee_drops"], "smoke: each answer a signed blob with its fee")
    finally:
        for key in list(LO_SECRET):
            del LO_SECRET[key]
        for d in LO_ARGDIR:
            shutil.rmtree(d, ignore_errors=True)
    print("SMOKE LATTICE OURS OK", flush=True)


# ---- Lether L7: a Send's credentials (2026-12-15) ---------------------------------------------------------------------
# The engine now judges ConfidentialMPTSend's CredentialIDs as xrpld 5f17c29 does (credentials::valid, then
# checkDepositPreauth by account or by the credentials' sorted (Issuer, CredentialType), then the lattice rules and the
# proof, then doApply's expired-credential cleanup: tecEXPIRED). Every proof is our prover's (pq_referee lattice-*), the
# lattice secrets only in this process's memory and on the referee's standard input, as in L6. The expected verdicts
# are the engine doc L4 §9, committed before the first submission; the checker is built from the L7 code.
LC_NETS = {"lc-on": LT_NETS["lt-on"]}
LC_NAME = {"lc-on": "lattice-credentials"}
LC_SOON = "534F4F4E"           # CredentialType "SOON"
LC_PENDING = "50454E44494E47"  # CredentialType "PENDING"
LC_ROWS = [
    ("S1", "SI creates the issuance: CanLock, CanTransfer, CanClawback, CanHoldConfidentialBalance", SETUP),
    ("S2", "SA authorizes it", SETUP),
    ("S3", "SB authorizes it", SETUP),
    ("S4", "SD authorizes it", SETUP),
    ("S5", "SI pays SA 1,000", SETUP),
    ("S6", "SB sets asfDepositAuth", SETUP),
    ("S7", "SD sets asfDepositAuth", SETUP),
    ("S8", "SI issues SA a LETHER credential (CredentialCreate)", SETUP),
    ("S9", "SA accepts it (CredentialAccept)", SETUP),
    ("S10", "SI issues SB a LETHER credential", SETUP),
    ("S11", "SB accepts it", SETUP),
    ("S12", "SI issues SA a PENDING credential, never accepted", SETUP),
    ("S13", "SD preauthorizes the credential (SI, LETHER) (DepositPreauth AuthorizeCredentials)", SETUP),
    ("S14", "SD preauthorizes the credential (SI, SOON)", SETUP),
    ("S15", "IssuanceSet SI: SI's key and its register proof (our prover)", OKP),
    ("S16", "Convert SA 500 with SA's key and register proof", OKP),
    ("S17", "Convert SB 0 with SB's key", OKP),
    ("S18", "Convert SD 0 with SD's key", OKP),
    ("S19", "MergeInbox SA, plain (SA's spending 500)", OKP),
    ("Q1", "Send SA → SD 10, CredentialIDs [an ID no entry has]: credentials::valid", LP_TEC("tecBAD_CREDENTIALS")),
    ("Q2", "Send SA → SD 10, CredentialIDs [SB's LETHER credential]: another subject", LP_TEC("tecBAD_CREDENTIALS")),
    ("Q3", "Send SA → SD 10, CredentialIDs [SA's PENDING credential]: not accepted", LP_TEC("tecBAD_CREDENTIALS")),
    ("D11", "Send SA → SD 10, no CredentialIDs (SD preauthorizes credentials only)", LP_TEC("tecNO_PERMISSION")),
    ("Q4", "Send SA → SB 10, CredentialIDs [SA's LETHER] (SB preauthorizes neither SA nor the credential)",
     LP_TEC("tecNO_PERMISSION")),
    ("D12", "Send SA → SD 10, CredentialIDs [SA's LETHER] (SD preauthorizes (SI, LETHER)): applies", OKP),
    ("Q5", "SB preauthorizes SA by account (DepositPreauth Authorize)", SETUP),
    ("Q6", "Send SA → SB 10, CredentialIDs [SA's LETHER] (preauthorized by account; the credential valid): applies",
     OKP),
    ("Q7", "Send SA → SB 10, CredentialIDs [SA's PENDING] (preauthorized by account: credentials::valid still refuses)",
     LP_TEC("tecBAD_CREDENTIALS")),
    ("Q8", "SI issues SA a SOON credential, Expiration 40 s after the validated ledger's close", SETUP),
    ("Q9", "SA accepts it before it expires", SETUP),
    ("Q10", "Send SA → SD 10, CredentialIDs [SA's SOON] once expired, the proof's first byte flipped: the proof is "
     "judged first (preclaim), so tecBAD_PROOF and the credential stays", BADP),
    ("Q11", "Send SA → SD 10, CredentialIDs [SA's SOON] expired, genuine: tecEXPIRED in doApply; xrpld deletes the "
     "credential and keeps the deletion", LP_TEC("tecEXPIRED")),
]
LC_BY_ID = {r[0]: r for r in LC_ROWS}


def lc_table():
    """The engine doc L4 §9: the expected verdicts, from LC_ROWS."""
    print("| Row | What | xrpld | engine | predicted |")
    print("|---|---|---|---|---|")
    for i, what, e in LC_ROWS:
        print(f"| {i} | {what} | {e[0]}{' → ' + e[1] if e[1] else ''} | `{e[2]}` | {e[3] or '—'} |")


def lc_submit(step, signed, signed_by, algorithms, prover=None, forged=None):
    row = LC_BY_ID[step]
    p, f, e, pred, k = row[2]
    group = {"S": "setup", "Q": "credentials", "D": "Send"}[step[0]]
    rec = submit(step, group, row[1], signed, signed_by, algorithms, p, f, e, known=k)
    eng = rec["engine"].get("validated", {})
    got = eng.get("predicted")
    ok = lt_pred_ok(pred, got)
    vs = None
    if isinstance(got, dict) and "code" in got:
        vs = "same" if got["code"].split(":")[0] == rec["final"] else f"DIFFERENT: xrpld {rec['final']}"
    rec.update(expected_predicted=pred, engine_predicted=got, predicted_as_expected=ok, predicted_vs_xrpld=vs,
               engine_verify_us=eng.get("verify_us"), engine_parent_close_time=eng.get("parent_close_time"),
               match=bool(rec["match"] and ok))
    if prover:
        rec["prover"] = {k2: prover.get(k2) for k2 in ("relation", "context_is_the_transactions", "proof_len",
                                                        "tables_ms", "prove_ms", "rounds", "fee_drops")}
        rec["prover"]["made_by"] = "our prover: pq_referee lattice-* (halcyon-xrpl-lattice prove)"
        if forged:
            rec["prover"]["forged"] = forged
    print(f"        {step:5} predicted {json.dumps(got)[:100]} {'ok' if ok else 'NOT AS EXPECTED'}"
          f"{' (vs xrpld: ' + vs + ')' if vs else ''}", flush=True)
    md.save()
    return rec


def drill_lattice_credentials(a):
    try:
        _drill_lattice_credentials(a)
    finally:
        LO_SECRET.clear()
        for d in LO_ARGDIR:
            shutil.rmtree(d, ignore_errors=True)


def _drill_lattice_credentials(a):
    b = md.base
    made = make([(x, "secp256k1") for x in ("SI", "SA", "SB", "SD")])
    md.fund(made, ["SI", "SA", "SB", "SD"])
    addr = {k: v["address"] for k, v in ACCOUNTS.items()}
    need(base_fee() == 10, "the base fee is 10 drops (the referee's fees are written for it)")
    by_s = ("secp256k1, our SDK; the lattice fields, proofs and fees by our SDK (pq_referee lattice-*, "
            "halcyon-xrpl-lattice prove)")
    by_f = "secp256k1, our SDK `sign-as` (a forgery: our SDK's lattice transaction changed, then signed again)"
    alg = ["secp256k1"]
    OUT["notes"]["lattice_credentials"] = {
        "prover": "our SDK's (halcyon-xrpl-lattice prove, Rust) through pq_referee lattice-*",
        "referee_sha256": md.sha256(open(a.ref, "rb").read()),
        "secrets": "each lattice key a 32-byte seed drawn by the drill (the OS's random source), kept in its "
                   "memory, given to pq_referee on standard input; never in an argument, a file or a record",
        "checker": "pq_mempool_check built from the L7 code: it passes the pinned ledger's close time (a closed "
                   "ledger's close_time, the open ledger's parent_close_time) as the parent close time"}

    def go(step, src, ttype, **fields):
        s = tool("sign-as", SEED[src], "secp256k1", json.dumps(b(addr[src], ttype, **fields)))
        return lc_submit(step, s, by_s, alg)

    def make_l(who, cmd, ttype, label=None, entries=(), opts=(), lead=(), **fields):
        tx = b(addr[who], ttype, **fields)
        tx.pop("Fee", None)
        rc, out = lo_call(label, cmd, SEED[who], "secp256k1", json.dumps(tx), *lead,
                          *[json.dumps(e) for e in entries], *opts)
        need(rc == 0 and out.get("tx_blob"), f"the referee made {cmd} for {who}: {str(out.get('error', ''))[:200]}")
        return out

    def sub(step, out):
        return lc_submit(step, out, by_s, alg, prover=out.get("lattice"))

    seq1 = md.seq_of(addr["SI"])
    go("S1", "SI", "MPTokenIssuanceCreate", Flags=0xE2)
    iss = f"{seq1:08X}" + account_id(addr["SI"]).hex().upper()
    OUT["notes"]["issuance"] = iss
    for st, who in (("S2", "SA"), ("S3", "SB"), ("S4", "SD")):
        go(st, who, "MPTokenAuthorize", MPTokenIssuanceID=iss)
    go("S5", "SI", "Payment", Destination=addr["SA"], Amount={"mpt_issuance_id": iss, "value": "1000"})
    go("S6", "SB", "AccountSet", SetFlag=9)
    go("S7", "SD", "AccountSet", SetFlag=9)
    go("S8", "SI", "CredentialCreate", Subject=addr["SA"], CredentialType=LP_CRED)
    go("S9", "SA", "CredentialAccept", Issuer=addr["SI"], CredentialType=LP_CRED)
    go("S10", "SI", "CredentialCreate", Subject=addr["SB"], CredentialType=LP_CRED)
    go("S11", "SB", "CredentialAccept", Issuer=addr["SI"], CredentialType=LP_CRED)
    go("S12", "SI", "CredentialCreate", Subject=addr["SA"], CredentialType=LC_PENDING)
    for st, ct in (("S13", LP_CRED), ("S14", LC_SOON)):
        go(st, "SD", "DepositPreauth", AuthorizeCredentials=[{"Credential": {"Issuer": addr["SI"],
                                                                           "CredentialType": ct}}])
    keys = {who: lo_key(who) for who in ("SI", "SA", "SB", "SD")}
    need(len(keys) == 4, "four lattice keys")

    def issuance():
        return lp_entry(mpt_issuance=iss)

    def mpt(who):
        return lp_entry(mptoken={"mpt_issuance_id": iss, "account": addr[who]})

    def cred_id(subject, ct):
        return lp_entry(credential={"subject": addr[subject], "issuer": addr["SI"], "credential_type": ct})["index"]

    sub("S15", make_l("SI", "lattice-issuer-key", "MPTokenIssuanceSet", label="SI", MPTokenIssuanceID=iss))
    for st, who, amount in (("S16", "SA", 500), ("S17", "SB", 0), ("S18", "SD", 0)):
        sub(st, make_l(who, "lattice-convert", "ConfidentialMPTConvert", label=who, opts=("--with-key",),
                       MPTokenIssuanceID=iss, MPTAmount=str(amount)))
    sub("S19", make_l("SA", "lattice-merge", "ConfidentialMPTMergeInbox", MPTokenIssuanceID=iss))
    for r in TXS:
        if r["id"].startswith("S"):
            need(r["final"] == "tesSUCCESS", f"setup {r['id']} applied")

    def send(to, ids=None, seq=None):
        more = {"CredentialIDs": ids} if ids is not None else {}
        return make_l("SA", "lattice-send", "ConfidentialMPTSend", label="SA", lead=("10",), seq=seq,
                      entries=(mpt("SA"), mpt(to), issuance()), MPTokenIssuanceID=iss, Destination=addr[to], **more)

    a_lether, b_lether, a_pending = cred_id("SA", LP_CRED), cred_id("SB", LP_CRED), cred_id("SA", LC_PENDING)
    OUT["notes"]["credentials"] = {"SA LETHER": a_lether, "SB LETHER": b_lether, "SA PENDING": a_pending}
    nowhere = md.sha256(b"no such credential").upper()
    need(rpc("ledger_entry", index=nowhere, ledger_index="validated").get("node") is None, "no entry at Q1's ID")
    sub("Q1", send("SD", [nowhere]))
    sub("Q2", send("SD", [b_lether]))
    sub("Q3", send("SD", [a_pending]))
    sub("D11", send("SD"))
    sub("Q4", send("SB", [a_lether]))
    sub("D12", send("SD", [a_lether]))
    go("Q5", "SB", "DepositPreauth", Authorize=addr["SA"])
    sub("Q6", send("SB", [a_lether]))
    sub("Q7", send("SB", [a_pending]))
    close = int(rpc("ledger", ledger_index="validated")["ledger"]["close_time"])
    expires = close + 40
    OUT["notes"]["soon_expiration"] = expires
    go("Q8", "SI", "CredentialCreate", Subject=addr["SA"], CredentialType=LC_SOON, Expiration=expires)
    go("Q9", "SA", "CredentialAccept", Issuer=addr["SI"], CredentialType=LC_SOON)
    a_soon = cred_id("SA", LC_SOON)
    OUT["notes"]["credentials"]["SA SOON"] = a_soon
    deadline = time.time() + 180
    while int(rpc("ledger", ledger_index="validated")["ledger"]["close_time"]) <= expires:
        need(time.time() < deadline, "the validated ledger closed after the SOON credential's Expiration")
        time.sleep(2)
    out = send("SD", [a_soon])
    t = {k: v for k, v in out["tx_json"].items() if k not in ("TxnSignature", "SigningPubKey")}
    t["ZKProof"] = lp_flip(t["ZKProof"], 0)
    lc_submit("Q10", tool("sign-as", SEED["SA"], "secp256k1", json.dumps(t)), by_f, alg, prover=out.get("lattice"),
              forged="the proof's first byte flipped")
    need(rpc("ledger_entry", index=a_soon, ledger_index="validated").get("node") is not None,
         "the expired credential is still there after Q10 (its preclaim failed)")
    sub("Q11", send("SD", [a_soon]))
    gone = rpc("ledger_entry", index=a_soon, ledger_index="validated").get("node") is None
    OUT["notes"]["soon_deleted_by_q11"] = gone
    need(gone, "Q11 deleted the expired credential (tecEXPIRED keeps the deletion)")


# ---- L8: who may sign (2026-12-15) -------------------------------------------------------------------------------
# The engine doc docs/post-quantum/signing-authority-2026-12-15.md: xrpld 5f17c29's checkSingleSign and checkMultiSign,
# which the engine's mempool now runs (pq_mempool_check --signing-authority on). One private network: the lattice
# amendments as lc-on, and QuantumMLDSA65 for a post-quantum regular key.
SA_NETS = {"sa-on": dict(LT_NETS["lt-on"], QuantumMLDSA65=True)}
SA_NAME = {"sa-on": "signing-authority"}
PQ_REF = [None]            # the referee with the ML-DSA-65 commands (the lattice referee is built without them)
SA_AUTH, SA_MASTER = lt_no("tefBAD_AUTH"), lt_no("tefMASTER_DISABLED")
SA_ROWS = [
    ("R1", "SetRegularKey: SA sets RK (a secp256k1 key with no account of its own)", SETUP),
    ("R2", "Payment SA → SB 1 XRP signed by RK, SA's regular key", SETUP),
    ("R3", "Payment SA → SB 1 XRP signed by SA's master key (enabled; a regular key set)", SETUP),
    ("R4", "Payment SA → SB 1 XRP signed by X, a random secp256k1 key (no account, nobody's regular key)", SA_AUTH),
    ("Q1", "SetRegularKey: SQ sets KQ's account (an ML-DSA-65 key with no account of its own)", SETUP),
    ("Q2", "AccountSet SQ asfDisableMaster, signed by SQ's master key", SETUP),
    ("Q3", "Payment SQ → SB 1 XRP signed by KQ (ML-DSA-65), SQ's regular key, master disabled: the migration path",
     SETUP),
    ("Q4", "Payment SQ → SB 1 XRP signed by SQ's master key, disabled", SA_MASTER),
    ("Q5", "Payment SB → SA 1 XRP signed by KQ (ML-DSA-65; SQ's regular key, nothing to SB)", SA_AUTH),
    ("M1", "SignerListSet on SM: SB, SC, SD weight 1 each, quorum 2", SETUP),
    ("M2", "Payment SM → SA 1 XRP multi-signed by SB and SC (2 of quorum 2)", SETUP),
    ("M3", "Payment SM → SA 1 XRP multi-signed by SB alone (1, below quorum 2)", lt_no("tefBAD_QUORUM")),
    ("M4", "Payment SM → SA 1 XRP multi-signed by SB and SA (SA is not in SM's list)", lt_no("tefBAD_SIGNATURE")),
    ("M5", "Payment SA → SB 1 XRP multi-signed by SB and SC (SA has no SignerList)", lt_no("tefNOT_MULTI_SIGNING")),
    ("L1", "SI creates the issuance: CanLock, CanTransfer, CanClawback, CanHoldConfidentialBalance", SETUP),
    ("L2", "SA authorizes it", SETUP),
    ("L3", "SB authorizes it", SETUP),
    ("L4", "SI pays SA 1,000", SETUP),
    ("L5", "IssuanceSet SI: SI's key and its register proof (our prover)", OKP),
    ("L6", "Convert SA 500 with SA's key and register proof, signed by RK (SA's regular key)", OKP),
    ("L7", "Convert SB 0 with SB's key", OKP),
    ("L8", "MergeInbox SA, signed by RK", OKP),
    ("D1", "Send SA → SB 10, our prover's proof, signed by X (a random key): refused before the proof", SA_AUTH),
    ("D2", "Send SA → SB 10, our prover's proof, signed by RK (SA's regular key): applies", OKP),
]
SA_BY_ID = {r[0]: r for r in SA_ROWS}


def sa_table():
    """The engine doc signing-authority-2026-12-15.md §4: the expected verdicts, from SA_ROWS."""
    print("| Row | What | xrpld | engine | predicted |")
    print("|---|---|---|---|---|")
    for i, what, e in SA_ROWS:
        print(f"| {i} | {what} | {e[0]}{' → ' + e[1] if e[1] else ''} | `{e[2]}` | {e[3] or '—'} |")


def sa_submit(step, signed, signed_by, algorithms, prover=None):
    row = SA_BY_ID[step]
    p, f, e, pred, k = row[2]
    group = {"R": "regular key", "Q": "ML-DSA-65 regular key", "M": "multi-sign", "L": "lattice setup",
             "D": "Send"}[step[0]]
    rec = submit(step, group, row[1], signed, signed_by, algorithms, p, f, e, known=k)
    eng = rec["engine"].get("validated", {})
    got = eng.get("predicted")
    ok = lt_pred_ok(pred, got)
    vs = None
    if isinstance(got, dict) and "code" in got:
        vs = "same" if got["code"].split(":")[0] == rec["final"] else f"DIFFERENT: xrpld {rec['final']}"
    rec.update(expected_predicted=pred, engine_predicted=got, predicted_as_expected=ok, predicted_vs_xrpld=vs,
               engine_authority_note=eng.get("authority_note"), match=bool(rec["match"] and ok))
    if prover:
        rec["prover"] = {k2: prover.get(k2) for k2 in ("relation", "context_is_the_transactions", "proof_len",
                                                        "tables_ms", "prove_ms", "rounds", "fee_drops")}
        rec["prover"]["made_by"] = "our prover: pq_referee lattice-* (halcyon-xrpl-lattice prove)"
    print(f"        {step:5} predicted {json.dumps(got)[:100]} {'ok' if ok else 'NOT AS EXPECTED'}"
          f"{' (vs xrpld: ' + vs + ')' if vs else ''}"
          f"{' NOTE ' + str(eng.get('authority_note')) if eng.get('authority_note') else ''}", flush=True)
    md.save()
    return rec


def with_pq_ref(fn):
    """`fn()` with the ML-DSA-65 referee as md's referee."""
    old = REF[0]
    REF[0] = PQ_REF[0]
    try:
        return fn()
    finally:
        REF[0] = old


def drill_signing_authority(a):
    try:
        _drill_signing_authority(a)
    finally:
        LO_SECRET.clear()
        for d in LO_ARGDIR:
            shutil.rmtree(d, ignore_errors=True)


def _drill_signing_authority(a):
    b = md.base
    made = make([(x, "secp256k1") for x in ("SA", "SB", "SC", "SD", "SM", "SQ", "SI", "RK", "X")])
    made.update(with_pq_ref(lambda: make([("KQ", "ml-dsa-65")])))
    md.fund(made, ["SA", "SB", "SC", "SD", "SM", "SQ", "SI"])
    addr = {k: v["address"] for k, v in ACCOUNTS.items()}
    need(base_fee() == 10, "the base fee is 10 drops (the referee's fees are written for it)")
    by_s = "secp256k1, our SDK `sign-as`"
    by_l = ("secp256k1, our SDK; the lattice fields, proofs and fees by our SDK (pq_referee lattice-*, "
            "halcyon-xrpl-lattice prove)")
    alg = ["secp256k1"]
    OUT["notes"]["signing_authority"] = {
        "checker": "pq_mempool_check built from the L8 code, run with --signing-authority on (xrpld 5f17c29's "
                   "checkSingleSign and checkMultiSign in the engine's mempool)",
        "ml_dsa_65_referee_sha256": md.sha256(open(PQ_REF[0], "rb").read()),
        "keys_without_accounts": {"RK": "secp256k1, SA's regular key", "X": "secp256k1, nobody's key",
                                  "KQ": "ML-DSA-65, SQ's regular key"},
        "secrets": "every seed in this process's memory; each lattice key a 32-byte seed drawn here, given to "
                   "pq_referee on standard input; never in an argument, a file or a record"}

    def go(step, key, src, ttype, n_sig=1, **fields):
        s = tool("sign-as", SEED[key], "secp256k1", json.dumps(b(addr[src], ttype, n_sig=n_sig, **fields)))
        need(s["tx_json"]["Account"] == addr[src], f"{step}: the transaction is {src}'s")
        return sa_submit(step, s, by_s + ("" if key == src else f" ({key}'s key)"), alg)

    go("R1", "SA", "SA", "SetRegularKey", RegularKey=addr["RK"])
    pay = {"Destination": addr["SB"], "Amount": str(XRP)}
    go("R2", "RK", "SA", "Payment", **pay)
    go("R3", "SA", "SA", "Payment", **pay)
    go("R4", "X", "SA", "Payment", **pay)
    go("Q1", "SQ", "SQ", "SetRegularKey", RegularKey=addr["KQ"])
    go("Q2", "SQ", "SQ", "AccountSet", SetFlag=4)
    s = with_pq_ref(lambda: sign("KQ", b(addr["SQ"], "Payment", **pay), "Q3"))
    need(s["tx_json"]["SigningPubKey"].upper() == made["KQ"]["public_key"].upper(), "Q3: signed by KQ")
    sa_submit("Q3", s, by("KQ") + " (SQ's regular key)", ["ML-DSA-65"])
    go("Q4", "SQ", "SQ", "Payment", **pay)
    s = with_pq_ref(lambda: sign("KQ", b(addr["SB"], "Payment", Destination=addr["SA"], Amount=str(XRP)), "Q5"))
    sa_submit("Q5", s, by("KQ"), ["ML-DSA-65"])

    go("M1", "SM", "SM", "SignerListSet", SignerQuorum=2, SignerEntries=[
        {"SignerEntry": {"Account": addr[x], "SignerWeight": 1}} for x in ("SB", "SC", "SD")])

    def multi(step, src, signers):
        t = b(addr[src], "Payment", n_sig=len(signers) + 1, Destination=addr["SA" if src != "SA" else "SB"],
              Amount=str(XRP))
        s = tool("multisign", json.dumps(t), *[f"{SEED[x]}:secp256k1:key" for x in signers])
        got = sorted(e["Signer"]["Account"] for e in s["tx_json"]["Signers"])
        need(got == sorted(addr[x] for x in signers), f"{step}: Signers {', '.join(signers)}")
        return sa_submit(step, s, "secp256k1, our SDK `multisign`", alg)

    multi("M2", "SM", ("SB", "SC"))
    multi("M3", "SM", ("SB",))
    multi("M4", "SM", ("SB", "SA"))
    multi("M5", "SA", ("SB", "SC"))

    seq1 = md.seq_of(addr["SI"])
    go("L1", "SI", "SI", "MPTokenIssuanceCreate", Flags=0xE2)
    iss = f"{seq1:08X}" + account_id(addr["SI"]).hex().upper()
    OUT["notes"]["issuance"] = iss
    go("L2", "SA", "SA", "MPTokenAuthorize", MPTokenIssuanceID=iss)
    go("L3", "SB", "SB", "MPTokenAuthorize", MPTokenIssuanceID=iss)
    go("L4", "SI", "SI", "Payment", Destination=addr["SA"], Amount={"mpt_issuance_id": iss, "value": "1000"})
    for who in ("SI", "SA", "SB"):
        lo_key(who)

    def make_l(who, key, cmd, ttype, label=None, entries=(), opts=(), lead=(), **fields):
        tx = b(addr[who], ttype, **fields)
        tx.pop("Fee", None)
        rc, out = lo_call(label, cmd, SEED[key], "secp256k1", json.dumps(tx), *lead,
                          *[json.dumps(e) for e in entries], *opts)
        need(rc == 0 and out.get("tx_blob"), f"the referee made {cmd} for {who}: {str(out.get('error', ''))[:200]}")
        need(out["tx_json"]["Account"] == addr[who] and out["tx_json"]["SigningPubKey"].upper()
             == made[key]["public_key"].upper(), f"{cmd}: {who}'s transaction signed by {key}")
        return out

    def sub(step, out, key):
        return sa_submit(step, out, by_l + ("" if key in ("SI", "SB") else f" ({key}'s key)"), alg,
                         prover=out.get("lattice"))

    def mpt(who):
        return lp_entry(mptoken={"mpt_issuance_id": iss, "account": addr[who]})

    sub("L5", make_l("SI", "SI", "lattice-issuer-key", "MPTokenIssuanceSet", label="SI", MPTokenIssuanceID=iss), "SI")
    sub("L6", make_l("SA", "RK", "lattice-convert", "ConfidentialMPTConvert", label="SA", opts=("--with-key",),
                     MPTokenIssuanceID=iss, MPTAmount="500"), "RK")
    sub("L7", make_l("SB", "SB", "lattice-convert", "ConfidentialMPTConvert", label="SB", opts=("--with-key",),
                     MPTokenIssuanceID=iss, MPTAmount="0"), "SB")
    sub("L8", make_l("SA", "RK", "lattice-merge", "ConfidentialMPTMergeInbox", MPTokenIssuanceID=iss), "RK")
    for r in TXS:
        if r["id"].startswith("L"):
            need(r["final"] == "tesSUCCESS", f"setup {r['id']} applied")

    def send(key):
        return make_l("SA", key, "lattice-send", "ConfidentialMPTSend", label="SA", lead=("10",),
                      entries=(mpt("SA"), mpt("SB"), lp_entry(mpt_issuance=iss)), MPTokenIssuanceID=iss,
                      Destination=addr["SB"])

    sub("D1", send("X"), "X")
    sub("D2", send("RK"), "RK")


# ---- L9: the open ledger, back to back (2026-12-15) -------------------------------------------------------------------
# The engine doc docs/post-quantum/open-ledger-2026-12-15.md: the engine judges against the validated ledger and keeps
# what it judged that no validated ledger holds yet (pq_mempool_check --in-flight on, L9's option A). Each pair: the
# first submitted, the second made and submitted at once, before the first is in a validated ledger, so xrpld judges the
# second against its open ledger, which holds the first. Per row: the engine's verdict and note against the validated
# ledger with the in-flight record, the same without it (a second checker, --in-flight off: what L8 said), and against
# xrpld's open ledger (the "current" column: what option B, an engine that applies what is in flight, could at best
# say), against xrpld's result.
OL_NETS = {"ol-on": LT_NETS["lt-on"], "ol-b": LT_NETS["lt-on"]}
OL_NAME = {"ol-on": "open-ledger", "ol-b": "open-ledger-b"}
OL_MODE = ["ol-on"]         # L10b: "ol-b", the checker with --in-flight overlay
CHECKER_OFF = [None]       # the second checker: the in-flight record off


def OL_HELD(code):
    """Applied (the open ledger held what it needed); the engine holds it: `code` is not final while in flight."""
    return ("tesSUCCESS", "tesSUCCESS", "Held:" + code, None, "open-ledger")


OL_UNK = ("tesSUCCESS", "tesSUCCESS", "Valid", "unknown:in flight", "")
OL_ROWS = [
    ("S1", "SI creates the issuance: CanLock, CanTransfer, CanClawback, CanHoldConfidentialBalance", SETUP),
    ("S2", "SA authorizes it", SETUP),
    ("S3", "SB authorizes it", SETUP),
    ("S4", "SD authorizes it", SETUP),
    ("S5", "SI pays SA 1,000", SETUP),
    ("S6", "SA sets asfDepositAuth", SETUP),
    ("S7", "SB sets asfDepositAuth", SETUP),
    ("S8", "SD sets asfDepositAuth", SETUP),
    ("S9", "SB preauthorizes SA (DepositPreauth Authorize)", SETUP),
    ("S10", "SA preauthorizes SB", SETUP),
    ("S11", "SI issues SA a LETHER credential (CredentialCreate); not accepted yet", SETUP),
    ("S12", "SD preauthorizes the credential (SI, LETHER) (DepositPreauth AuthorizeCredentials)", SETUP),
    ("S13", "IssuanceSet SI: SI's key and its register proof (our prover)", OKP),
    ("S14", "Convert SA 500 with SA's key and register proof", OKP),
    ("S15", "Convert SB 0 with SB's key", OKP),
    ("S16", "Convert SD 0 with SD's key", OKP),
    ("S17", "MergeInbox SA, plain (SA's spending 500)", OKP),
    ("K1a", "SetRegularKey: SK sets RK (a secp256k1 key with no account)", SETUP),
    ("K1b", "Payment SK → SB 1 XRP signed by RK, made and submitted at once (K1a not yet validated)",
     OL_HELD("tefBAD_AUTH")),
    ("K2a", "AccountSet SK asfDisableMaster, signed by SK's master key", SETUP),
    ("K2b", "Payment SK → SB 1 XRP signed by SK's master key, at once: the open ledger's master key is disabled",
     ("tefMASTER_DISABLED", None, "Valid", None, "open-ledger-refusal")),
    ("K3a", "AccountSet SK clears asfDisableMaster, signed by RK", SETUP),
    ("K3b", "Payment SK → SB 1 XRP signed by SK's master key, at once (K3a not yet validated)",
     OL_HELD("tefMASTER_DISABLED")),
    ("M1a", "SignerListSet on SM: SC and SE, weight 1 each, quorum 2", SETUP),
    ("M1b", "Payment SM → SB 1 XRP multi-signed by SC and SE, at once (M1a not yet validated)",
     OL_HELD("tefNOT_MULTI_SIGNING")),
    ("L1a", "Send SA → SB 10 (our prover's proof)", OKP),
    ("L1b", "Send SA → SB 10, its proof made from the open ledger's entries (after L1a), at once", OL_UNK),
    ("L2a", "MergeInbox SB (its inbox 20), plain", OKP),
    ("L2b", "Send SB → SA 5, its proof made from the open ledger's entries (SB's spending is 20 only after L2a), at "
     "once", OL_UNK),
    ("L3a", "CredentialAccept: SA accepts SI's LETHER credential", SETUP),
    ("L3b", "Send SA → SD 10, CredentialIDs [SA's LETHER] (SD preauthorizes (SI, LETHER)), at once (L3a not yet "
     "validated)", OL_UNK),
]
OL_BY_ID = {r[0]: r for r in OL_ROWS}
# The in-flight transaction each second row's note names (a word of the note), and the rows where the open ledger's
# column is expected to give xrpld's answer while the validated ledger's (with the record) is not final or not it.
OL_NOTE = {"K1b": "SetRegularKey", "K2b": "AccountSet", "K3b": "AccountSet", "M1b": "SignerListSet",
           "L1b": "ConfidentialMPTSend", "L2b": "ConfidentialMPTMergeInbox", "L3b": "CredentialAccept"}
OL_B_BETTER = ("K1b", "K2b", "K3b", "M1b", "L1b", "L2b", "L3b")

# L10b (ol-b, the engine doc §8): who may sign judged on the in-flight overlay. The open ledger applied K1b, K3b and M1b
# (tecNO_PERMISSION: SB's DepositAuth, as in L9) and the overlay passes them; it refused K2b (the master key disabled by
# K2a, in flight), and the overlay holds it, naming K2a.
OL_B_ROWS = {
    "K1b": ("tesSUCCESS", "tecNO_PERMISSION", "Valid", None, ""),
    "K2b": ("tefMASTER_DISABLED", None, "Held:tefMASTER_DISABLED", None, "open-ledger-held"),
    "K3b": ("tesSUCCESS", "tecNO_PERMISSION", "Valid", None, ""),
    "M1b": ("tesSUCCESS", "tecNO_PERMISSION", "Valid", None, ""),
}
OL_B_NOTE = {"K2b": "AccountSet"}   # the Held reason names K2a (and the note, as in L9)


def ol_use_b():
    OL_MODE[0] = "ol-b"
    for i, r in enumerate(OL_ROWS):
        if r[0] in OL_B_ROWS:
            OL_ROWS[i] = (r[0], r[1], OL_B_ROWS[r[0]])
            OL_BY_ID[r[0]] = OL_ROWS[i]


def ol_keys():
    """The record's names for the three columns: L9's (option A in the validated column) or L10b's (the overlay)."""
    if OL_MODE[0] == "ol-b":
        return ("validated_with_overlay (option B for who may sign)", "open_ledger (the engine against xrpld's current "
                "ledger)", "current_better", "overlay_better")
    return ("validated_with_in_flight (option A)", "open_ledger (option B at best)", "option_b_better",
            "option_a_better")


md.MAPPING.append(("DOCUMENTED (L10b): an open-ledger refusal that depends on an in-flight change; the engine holds it "
                   "(not final), naming that transaction", "Held, the reason naming the in-flight transaction"))
md.MAPPING.append(("DOCUMENTED (L9): an open-ledger refusal; the engine adds none (it says Valid, and its note names the "
                   "in-flight transaction that changes who may sign)", "Valid with an in_flight_note"))
_judge_ol = md.judge


def judge_ol(rec):
    v_ = rec["engine"].get("validated", {})
    if (rec.get("known") == "open-ledger-held" and v_.get("verdict") == "Held"
            and "in flight" in (v_.get("reason") or "") and OL_B_NOTE.get(rec["id"], "") in (v_.get("reason") or "")
            and xrpld_class(rec["prelim"], rec["final"], rec.get("prelim_detail")) == "refused"):
        return "documented", "option B holds it: the open ledger refuses because of an in-flight change, which could fail"
    if (rec.get("known") == "open-ledger-refusal" and rec["engine"].get("validated", {}).get("verdict") == "Valid"
            and rec["engine"].get("validated", {}).get("in_flight_note")
            and xrpld_class(rec["prelim"], rec["final"], rec.get("prelim_detail")) == "refused"):
        return "documented", "option A adds no refusal: the open ledger refuses; the engine's note names the cause"
    return _judge_ol(rec)


md.judge = judge_ol


def ol_table():
    """The engine doc open-ledger-2026-12-15.md §6: the expected verdicts, from OL_ROWS."""
    print("| Row | What | xrpld | engine (validated + in flight) | predicted | note names |")
    print("|---|---|---|---|---|---|")
    for i, what, e in OL_ROWS:
        print(f"| {i} | {what} | {e[0]}{' → ' + e[1] if e[1] else ''} | `{e[2]}` | {e[3] or '—'} | "
              f"{OL_NOTE.get(i, '—')} |")
    if OL_MODE[0] == "ol-b":
        return
    print(f"\nOption B (xrpld's open ledger, the `current` column) expected to answer better on {len(OL_B_BETTER)} "
          f"rows: {', '.join(OL_B_BETTER)}.")


def ol_engine_off(blob):
    """The second checker's verdict against the validated ledger: the engine without the in-flight record (L8)."""
    p = CHECKER_OFF[0]
    p.stdin.write(json.dumps({"id": len(TXS), "blob": blob, "ledgers": ["validated"]}) + "\n")
    p.stdin.flush()
    line = p.stdout.readline()
    need(bool(line), "the second checker answered")
    c = (json.loads(line).get("checks") or [{}])[0]
    return {k: c.get(k) for k in ("ledger_index", "verdict", "reason", "predicted", "authority_note", "in_flight")}


def ol_right(rec, e):
    """Whether the engine's answer `e` is xrpld's: Valid with no prediction or xrpld's code, for an applied row;
    Invalid for a refused one; Held for a held one. A held verdict or an unknown prediction is not an answer."""
    cls = xrpld_class(rec["prelim"], rec["final"], rec.get("prelim_detail"))
    v, p = (e or {}).get("verdict"), (e or {}).get("predicted")
    if cls == "accepted":
        return v == "Valid" and (p is None or ("code" in p and p["code"].split(":")[0] == rec["final"]))
    return v == {"refused": "Invalid", "held": "Held"}.get(cls, "?")


def ol_submit(step, signed, signed_by, algorithms, prover=None, wait=True):
    row = OL_BY_ID[step]
    p, f, e, pred, k = row[2]
    group = {"S": "setup", "K": "who may sign: single", "M": "who may sign: multi", "L": "lattice"}[step[0]]
    off = ol_engine_off((signed["tx_blob"]).upper())
    rec = submit(step, group, row[1], signed, signed_by, algorithms, p, f, e, known=k, wait=wait)
    rec["engine_without_in_flight"] = off
    if prover:
        rec["prover"] = {k2: prover.get(k2) for k2 in ("relation", "context_is_the_transactions", "proof_len",
                                                        "tables_ms", "prove_ms", "rounds", "fee_drops")}
        rec["prover"]["made_by"] = "our prover: pq_referee lattice-* (halcyon-xrpl-lattice prove)"
    rec["submitted_at"] = time.time()
    if rec["final"] != "(pending)":
        ol_done(rec)
        md.save()
    return rec


def ol_wait(rec):
    """A row submitted without waiting: its final result, then the comparisons."""
    if rec["final"] == "(pending)":
        t = md.wait_final(rec["hash"], rec["last_ledger_sequence"]) if rec["prelim"].startswith(("tes", "tec", "ter")) \
            else None
        if t:
            rec.update(final=t["meta"]["TransactionResult"], validated=True, ledger_index=int(t["ledger_index"]))
            rb = rpc("tx", transaction=rec["hash"], binary=True)
            rec["meta"] = rb.get("meta")
            rec["ledger_blob_equal"] = str(rb.get("tx") or rb.get("tx_blob") or "").upper() == rec["blob"]
        else:
            rec.update(final="not in a validated ledger", validated=False, ledger_index=None)
        md.finish(rec)
        ol_done(rec)
    md.save()


def ol_done(rec):
    row = OL_BY_ID[rec["id"]]
    pred = row[2][3]
    v = rec["engine"].get("validated", {})
    cur = rec["engine"].get("current", {})
    got = v.get("predicted")
    ok = lt_pred_ok(pred, got)
    note = v.get("in_flight_note")
    word = OL_NOTE.get(rec["id"])
    note_ok = word is None or bool(note and word in note)
    a_right, b_right = ol_right(rec, v), ol_right(rec, cur)
    l8_right = ol_right(rec, rec.get("engine_without_in_flight"))
    ka, kb, kbb, kab = ol_keys()
    rec.update(expected_predicted=pred, engine_predicted=got, predicted_as_expected=ok,
               engine_in_flight_note=note, expected_note_names=word, note_as_expected=note_ok,
               engine_current_predicted=cur.get("predicted"), engine_in_flight_count=v.get("in_flight"),
               answers_xrpld={ka: a_right, "validated_alone (L8, no record)": l8_right, kb: b_right},
               **{kbb: bool(b_right and not a_right), kab: bool(a_right and not b_right)},
               match=bool(rec["match"] and ok and note_ok))
    print(f"        {rec['id']:5} predicted {json.dumps(got)[:80]} {'ok' if ok else 'NOT AS EXPECTED'}; current "
          f"{cur.get('verdict')} {json.dumps(cur.get('predicted'))[:50]}; without the record "
          f"{rec['engine_without_in_flight'].get('verdict')} {json.dumps(rec['engine_without_in_flight'].get('predicted'))[:50]}"
          f"{'; NOTE ' + note[:110] if note else ''}{'' if note_ok else ' (NOTE NOT AS EXPECTED)'}"
          f"{'; current better' if rec[kbb] else ''}{'; validated better' if rec[kab] else ''}", flush=True)


def ol_pair(first, second):
    """`first()` submitted without waiting, then `second()` made and submitted at once; then both followed to their
    final results. Records whether the first was still out of the validated ledger when the second was checked."""
    a = first()
    b = second()
    for r in (a, b):
        ol_wait(r)
    seen = (b["engine"].get("validated") or {}).get("ledger_index")
    b["pair"] = {"first": a["id"], "first_ledger": a.get("ledger_index"), "second_ledger": b.get("ledger_index"),
                 "validated_ledger_at_second_check": seen,
                 "first_in_flight_at_second_check": bool(seen and a.get("ledger_index") and seen < a["ledger_index"]),
                 "seconds_between_submissions": round(b["submitted_at"] - a["submitted_at"], 3),
                 "same_ledger": a.get("ledger_index") is not None and a.get("ledger_index") == b.get("ledger_index")}
    print(f"        pair {a['id']}/{b['id']}: {json.dumps(b['pair'])}", flush=True)
    md.save()
    return a, b


def drill_open_ledger(a):
    try:
        _drill_open_ledger(a)
    finally:
        LO_SECRET.clear()
        for d in LO_ARGDIR:
            shutil.rmtree(d, ignore_errors=True)


def _drill_open_ledger(a):
    b = md.base
    made = make([(x, "secp256k1") for x in ("SA", "SB", "SD", "SI", "SK", "SM", "SC", "SE", "RK")])
    md.fund(made, ["SA", "SB", "SD", "SI", "SK", "SM", "SC", "SE"])
    addr = {k: v["address"] for k, v in ACCOUNTS.items()}
    need(base_fee() == 10, "the base fee is 10 drops (the referee's fees are written for it)")
    by_s = "secp256k1, our SDK `sign-as`"
    by_l = ("secp256k1, our SDK; the lattice fields, proofs and fees by our SDK (pq_referee lattice-*, "
            "halcyon-xrpl-lattice prove)")
    alg = ["secp256k1"]
    OUT["notes"]["open_ledger"] = {
        "checker": "pq_mempool_check built from the L9 code, run with --signing-authority on --in-flight on; a second "
                   "instance of the same build with --in-flight off answers each row against the validated ledger "
                   "first (engine_without_in_flight: what L8 said)",
        "current_column": "the same checker against xrpld's open ledger (the in-flight record not consulted there): "
                          "what option B could at best say, if its own apply matched xrpld's",
        "secrets": "every seed in this process's memory; each lattice key a 32-byte seed drawn here, given to "
                   "pq_referee on standard input; never in an argument, a file or a record"}

    def go(step, key, src, ttype, n_sig=1, wait=True, **fields):
        s = tool("sign-as", SEED[key], "secp256k1", json.dumps(b(addr[src], ttype, n_sig=n_sig, **fields)))
        need(s["tx_json"]["Account"] == addr[src], f"{step}: the transaction is {src}'s")
        return ol_submit(step, s, by_s + ("" if key == src else f" ({key}'s key)"), alg, wait=wait)

    def entry(ledger, **query):
        r = rpc("ledger_entry", ledger_index=ledger, **query)
        need("node" in r, f"ledger_entry {query} ({ledger})")
        return r["node"]

    def make_l(who, cmd, ttype, label=None, entries=(), opts=(), lead=(), **fields):
        tx = b(addr[who], ttype, **fields)
        tx.pop("Fee", None)
        rc, out = lo_call(label, cmd, SEED[who], "secp256k1", json.dumps(tx), *lead,
                          *[json.dumps(e) for e in entries], *opts)
        need(rc == 0 and out.get("tx_blob"), f"the referee made {cmd} for {who}: {str(out.get('error', ''))[:200]}")
        return out

    def sub(step, out, wait=True):
        return ol_submit(step, out, by_l, alg, prover=out.get("lattice"), wait=wait)

    seq1 = md.seq_of(addr["SI"])
    go("S1", "SI", "SI", "MPTokenIssuanceCreate", Flags=0xE2)
    iss = f"{seq1:08X}" + account_id(addr["SI"]).hex().upper()
    OUT["notes"]["issuance"] = iss
    for st, who in (("S2", "SA"), ("S3", "SB"), ("S4", "SD")):
        go(st, who, who, "MPTokenAuthorize", MPTokenIssuanceID=iss)
    go("S5", "SI", "SI", "Payment", Destination=addr["SA"], Amount={"mpt_issuance_id": iss, "value": "1000"})
    for st, who in (("S6", "SA"), ("S7", "SB"), ("S8", "SD")):
        go(st, who, who, "AccountSet", SetFlag=9)
    go("S9", "SB", "SB", "DepositPreauth", Authorize=addr["SA"])
    go("S10", "SA", "SA", "DepositPreauth", Authorize=addr["SB"])
    go("S11", "SI", "SI", "CredentialCreate", Subject=addr["SA"], CredentialType=LP_CRED)
    go("S12", "SD", "SD", "DepositPreauth", AuthorizeCredentials=[{"Credential": {"Issuer": addr["SI"],
                                                                               "CredentialType": LP_CRED}}])
    for who in ("SI", "SA", "SB", "SD"):
        lo_key(who)
    sub("S13", make_l("SI", "lattice-issuer-key", "MPTokenIssuanceSet", label="SI", MPTokenIssuanceID=iss))
    for st, who, amount in (("S14", "SA", 500), ("S15", "SB", 0), ("S16", "SD", 0)):
        sub(st, make_l(who, "lattice-convert", "ConfidentialMPTConvert", label=who, opts=("--with-key",),
                       MPTokenIssuanceID=iss, MPTAmount=str(amount)))
    sub("S17", make_l("SA", "lattice-merge", "ConfidentialMPTMergeInbox", MPTokenIssuanceID=iss))
    for r in TXS:
        if r["id"].startswith("S"):
            need(r["final"] == "tesSUCCESS", f"setup {r['id']} applied")

    # Who may sign, back to back.
    pay = {"Destination": addr["SB"], "Amount": str(XRP)}
    ol_pair(lambda: go("K1a", "SK", "SK", "SetRegularKey", wait=False, RegularKey=addr["RK"]),
            lambda: go("K1b", "RK", "SK", "Payment", wait=False, **pay))
    ol_pair(lambda: go("K2a", "SK", "SK", "AccountSet", wait=False, SetFlag=4),
            lambda: go("K2b", "SK", "SK", "Payment", wait=False, **pay))
    ol_pair(lambda: go("K3a", "RK", "SK", "AccountSet", wait=False, ClearFlag=4),
            lambda: go("K3b", "SK", "SK", "Payment", wait=False, **pay))

    def multi(step):
        t = b(addr["SM"], "Payment", n_sig=3, Destination=addr["SB"], Amount=str(XRP))
        s = tool("multisign", json.dumps(t), *[f"{SEED[x]}:secp256k1:key" for x in ("SC", "SE")])
        need(sorted(e["Signer"]["Account"] for e in s["tx_json"]["Signers"]) == sorted([addr["SC"], addr["SE"]]),
             f"{step}: Signers SC, SE")
        return ol_submit(step, s, "secp256k1, our SDK `multisign`", alg, wait=False)

    ol_pair(lambda: go("M1a", "SM", "SM", "SignerListSet", wait=False, SignerQuorum=2, SignerEntries=[
                {"SignerEntry": {"Account": addr[x], "SignerWeight": 1}} for x in ("SC", "SE")]),
            lambda: multi("M1b"))

    # Lattice, back to back: the second's proof made from xrpld's open ledger (the entries after the first).
    def send(who, to, amount, ledger, ids=None):
        more = {"CredentialIDs": ids} if ids is not None else {}
        m = lambda x: entry(ledger, mptoken={"mpt_issuance_id": iss, "account": addr[x]})  # noqa: E731
        return make_l(who, "lattice-send", "ConfidentialMPTSend", label=who, lead=(str(amount),),
                      entries=(m(who), m(to), entry(ledger, mpt_issuance=iss)), MPTokenIssuanceID=iss,
                      Destination=addr[to], **more)

    ol_pair(lambda: sub("L1a", send("SA", "SB", 10, "validated"), wait=False),
            lambda: sub("L1b", send("SA", "SB", 10, "current"), wait=False))
    ol_pair(lambda: sub("L2a", make_l("SB", "lattice-merge", "ConfidentialMPTMergeInbox", MPTokenIssuanceID=iss),
                        wait=False),
            lambda: sub("L2b", send("SB", "SA", 5, "current"), wait=False))
    if OL_MODE[0] == "ol-b":
        OUT["notes"]["open_ledger"]["checker"] = (
            "pq_mempool_check built from the L10b code, run with --signing-authority on --in-flight overlay (the record, "
            "and who may sign judged on the validated state plus the in-flight SetRegularKey, AccountSet "
            "asfDisableMaster, SignerListSet and PasskeyListSet); a second instance with --in-flight off answers each "
            "row against the validated ledger alone (engine_without_in_flight)")
        OUT["head"]["what"] = (
            "the L10b drill: L9's open-ledger drill (the same 39 rows) again, the engine's checker built from the L10b "
            "code with --in-flight overlay: option B for who may sign (a pass through the in-flight changes is Valid, "
            "a refusal that depends on one is Held naming it). Through XRPLF's xrpld 5f17c29 (AlphaNet's build, built "
            "here); proofs by OUR SDK's prover (pq_referee lattice-*); every seed in the drill's memory; the expected "
            "answers are the engine doc docs/post-quantum/open-ledger-2026-12-15.md §8, written before the run")
    a_lether = entry("validated", credential={"subject": addr["SA"], "issuer": addr["SI"],
                                              "credential_type": LP_CRED})["index"]
    OUT["notes"]["credentials"] = {"SA LETHER": a_lether}
    ol_pair(lambda: go("L3a", "SA", "SA", "CredentialAccept", wait=False, Issuer=addr["SI"], CredentialType=LP_CRED),
            lambda: sub("L3b", send("SA", "SD", 10, "current", [a_lether]), wait=False))
    pairs = [t for t in TXS if t.get("pair")]
    OUT["notes"]["open_ledger_counts"] = {
        "second_rows": len(pairs),
        "first_in_flight_at_second_check": sum(1 for t in pairs if t["pair"]["first_in_flight_at_second_check"]),
        "same_ledger": sum(1 for t in pairs if t["pair"]["same_ledger"]),
        ol_keys()[2]: [t["id"] for t in TXS if t.get(ol_keys()[2])],
        ol_keys()[3]: [t["id"] for t in TXS if t.get(ol_keys()[3])],
        **({} if OL_MODE[0] == "ol-b" else {"expected_option_b_better": list(OL_B_BETTER)}),
        "validated_alone_wrong": [t["id"] for t in TXS if t.get("answers_xrpld") and not t["answers_xrpld"][
            "validated_alone (L8, no record)"]],
        "with_record_wrong_or_not_final": [t["id"] for t in TXS if t.get("answers_xrpld") and not t["answers_xrpld"][
            ol_keys()[0]]],
    }
    print(f"== open ledger: {json.dumps(OUT['notes']['open_ledger_counts'])}", flush=True)


# ---- L11: every place a key signs (2026-12-16) ---------------------------------------------------------------------
# XRPLF's migration page (pages.xrpl.foundation/quantum-migration/, updated 16 Dec 2026 23:52 UTC), "Every place a key
# signs": for each key type, (1) a new account of that type signs one Payment with its master key; (2) SetRegularKey
# names a key of that type on a secp256k1 account, and that key signs one Payment (the address stays the same); (3) two
# signers of that type, on a signer list with a quorum of 2, sign one Payment; (4) a payment channel whose key is of that
# type: it signs a claim, the claim is paid, the channel is closed. Their six columns and ML-DSA-65 and SLH-DSA-SHA2-128s;
# then Lether (convert, send, convert back) from a Falcon-512 account and from an ML-DSA-44 one. Every signature and
# proof by OUR SDK (pq_referee built with every key type and the lattice prover); the engine checks each row (L10's
# checker, --signing-authority on --in-flight overlay). Expected: the engine doc account-matrix-2026-12-16.md §3.
AM_NAME = {"am": "account-matrix", "am-lether": "account-matrix-lether"}
AM_TYPES = [  # (column letter, name, the referee's key type, in XRPLF's table)
    ("S", "secp256k1", "secp256k1", True),
    ("E", "Ed25519", "ed25519", True),
    ("D", "ML-DSA-44", "dilithium", True),
    ("F", "Falcon-512", "falcon", True),
    ("H", "SHRINCS", "shrincs", True),
    ("U", "UOV", "uov", True),
    ("M", "ML-DSA-65", "ml-dsa-65", False),
    ("P", "SLH-DSA-SHA2-128s", "sphincs", False),
]
AM_COL = {c: (n, how, x) for c, n, how, x in AM_TYPES}
# The key field's length: a public key, or UOV's 21-byte F1 reference to the published key.
AM_KEY_LEN = {"secp256k1": 33, "ed25519": 33, "dilithium": 1312, "falcon": 897, "shrincs": 49, "uov": 21,
              "ml-dsa-65": 1952, "sphincs": 33}
AM_ROW_NAME = {1: "master key", 2: "regular key", 3: "multi-signed", 4: "payment channel claim", 5: "Lether"}
# XRPLF's published cells (rows 1-4 for their six columns; Lether: only Falcon-512 has a record, 13 transactions on
# 11 December 2026, convert, send and convert back, each tesSUCCESS).
AM_XRPLF = {(r, c): ("refused by rule" if (r, c) == (4, "U") else "pass") for r in (1, 2, 3, 4)
            for c, _, _, x in AM_TYPES if x}
AM_XRPLF.update({(5, c): ("ran" if c == "F" else "no record") for c, _, _, x in AM_TYPES if x})
# AlphaNet's enabled amendments (read-only `feature` on its public RPC, 16 Dec 2026): 80. Two are VoteBehavior::Obsolete
# in 5f17c29 (the server vetoes them, so no genesis vote enables them); the private network has the other 78. The 13
# that 5f17c29's features.macro marks Supported::No are supported in this build (as on AlphaNet), and are on.
AM_ALPHANET_NOT_HERE = ("XChainBridge", "fixXChainRewardRounding")
AM_OK = ("tesSUCCESS", "tesSUCCESS", "Valid", None, "")
AM_OKP = ("tesSUCCESS", "tesSUCCESS", "Valid", "code:tesSUCCESS", "")
AM_UOV_CHANNEL = ("temMALFORMED", None, "Invalid:temMALFORMED", None, "")
TF_CLOSE_CHANNEL = 0x00020000


def am_rows():
    """(id, what, expected (xrpld prelim, final, engine, prediction, known), matrix row, column, role)."""
    rows = []
    for c, n, how, _ in AM_TYPES:
        if how == "uov":
            rows.append((f"{c}0", "PQKeySet proof (a): the new UOV account publishes its key (base + 1 drop per key-form "
                         "byte)", AM_OK, 1, c, "setup"))
        rows.append((f"{c}1", f"Payment (1 XRP) by a new {n} account, signed with its master key", AM_OK, 1, c, "cell"))
        if how == "uov":
            rows.append((f"{c}2p", "PQKeySet proof (b): the secp256k1 account publishes the UOV key it then names, with a "
                         "135-byte PQKeySignature", AM_OK, 2, c, "setup"))
        rows.append((f"{c}2a", f"SetRegularKey on a secp256k1 account: a {n} key with no account of its own", AM_OK, 2,
                     c, "setup"))
        rows.append((f"{c}2b", f"Payment (1 XRP) from that account, signed by the {n} regular key; the address the same",
                     AM_OK, 2, c, "cell"))
        rows.append((f"{c}3a", f"SignerListSet on a secp256k1 account: two {n} signers (the row-1 account and the row-2 "
                     "key), weight 1 each, quorum 2", AM_OK, 3, c, "setup"))
        rows.append((f"{c}3b", f"Payment (1 XRP) multi-signed by the two {n} signers", AM_OK, 3, c, "cell"))
        if how == "uov":
            rows.append((f"{c}4a", "PaymentChannelCreate by the UOV account, its 21-byte F1 reference as the channel key: "
                         "refused by rule (a channel takes no UOV key)", AM_UOV_CHANNEL, 4, c, "cell"))
        else:
            rows.append((f"{c}4a", f"PaymentChannelCreate (10 XRP) by the {n} account, its {n} key as the channel key",
                         AM_OK, 4, c, "setup"))
            rows.append((f"{c}4b", f"PaymentChannelClaim (2 XRP) by the destination with a claim signed by the {n} "
                         "channel key: paid", AM_OK, 4, c, "cell"))
            rows.append((f"{c}4c", "PaymentChannelClaim tfClose by the destination: the channel closed", AM_OK, 4, c,
                         "cell"))
    return [r + ({},) for r in rows] + lether_rows()


LSF_DEPOSIT_AUTH = 0x01000000


def lether_rows(holders=("F", "D"), sends=(("F", "D", 100), ("D", "F", 50)), back=200, deposit_auth=True):
    """The Lether rows (issuer SI, holders A<c>), in the order they run, each with what it does (its 7th element).

    xrpld 5f17c29 applies a confidential Send only when its destination has DepositAuth and the sender is preauthorized
    (or carries credentials); without them it is tecNO_PERMISSION (the engine: "a lattice destination needs
    DepositAuth"). Four tables forgot it (L8 D2, L9 K1b/K3b/M1b, L10, L11's first run), so it is now the default: each
    Send's destination sets asfDepositAuth and preauthorizes its sender before the Send, after the issuer's MPT payments
    (which DepositAuth would refuse). The assertion at the end refuses a table that expects a Send to apply without
    them."""
    nm = lambda c: AM_COL[c][0]  # noqa: E731
    rows = [("X1", "MPTokenIssuanceCreate by the issuer (secp256k1): CanLock, CanTransfer, CanClawback, "
             "CanHoldConfidentialBalance", AM_OK, 5, "-", "setup", {"op": "issuance"})]
    rows += [(f"X{c}1", f"MPTokenAuthorize by the {nm(c)} account", AM_OK, 5, c, "cell", {"op": "authorize", "who": c})
             for c in holders]
    rows += [(f"X{c}2", f"Payment of 1,000 of the MPT from the issuer to the {nm(c)} account", AM_OK, 5, c, "setup",
              {"op": "fund", "who": c}) for c in holders]
    if deposit_auth:
        for to in [h for h in holders if any(t == h for _, t, _ in sends)]:
            rows.append((f"X{to}d", f"AccountSet asfDepositAuth by the {nm(to)} account (a confidential Send's "
                         "destination needs it)", AM_OK, 5, to, "cell", {"op": "deposit_auth", "who": to}))
        for c, to, _ in sends:
            rows.append((f"X{to}p{c}", f"DepositPreauth by the {nm(to)} account: it authorizes the {nm(c)} account",
                         AM_OK, 5, to, "cell", {"op": "preauth", "who": to, "for": c}))
    rows.append(("X2", "MPTokenIssuanceSet: the issuer's lattice key and its register proof (our prover)", AM_OKP, 5,
                 "-", "setup", {"op": "issuer_key"}))
    rows += [(f"X{c}3", f"ConfidentialMPTConvert 500 by the {nm(c)} account, with its lattice key and register proof",
              AM_OKP, 5, c, "cell", {"op": "convert", "who": c}) for c in holders]
    rows += [(f"X{c}4", f"ConfidentialMPTMergeInbox by the {nm(c)} account", AM_OKP, 5, c, "cell",
              {"op": "merge", "who": c}) for c in holders]
    for c, to, amt in sends:
        ready = deposit_auth
        rows.append((f"X{c}5", f"ConfidentialMPTSend {amt} from the {nm(c)} account to the {nm(to)} account" +
                     ("" if ready else " (no DepositAuth: refused)"),
                     AM_OKP if ready else ("tecNO_PERMISSION", "tecNO_PERMISSION", "Valid", "code:tecNO_PERMISSION",
                                           ""), 5, c, "cell", {"op": "send", "who": c, "to": to, "amount": amt}))
    rows += [(f"X{c}6", f"ConfidentialMPTConvertBack {back} by the {nm(c)} account", AM_OKP, 5, c, "cell",
              {"op": "convert_back", "who": c, "amount": back}) for c in holders]
    seen = set()
    for r in rows:
        m = r[6]
        if m["op"] == "send" and r[2][1] == "tesSUCCESS":
            assert ("deposit_auth", m["to"]) in seen and ("preauth", m["to"], m["who"]) in seen, \
                f"{r[0]}: a Send expected to apply needs DepositAuth on its destination and its sender preauthorized"
        seen.add((m["op"], m.get("who")) if m["op"] != "preauth" else ("preauth", m["who"], m["for"]))
    return rows


def lether_send_ready(dest_addr, sender_addr):
    """None when the validated ledger lets `sender` Send to `dest` (DepositAuth set, the sender preauthorized), else why
    not."""
    root = rpc("account_info", account=dest_addr, ledger_index="validated")["account_data"]
    if not int(root.get("Flags", 0)) & LSF_DEPOSIT_AUTH:
        return "the destination has no DepositAuth"
    r = rpc("deposit_authorized", source_account=sender_addr, destination_account=dest_addr, ledger_index="validated")
    return None if r.get("deposit_authorized") else "the sender is not preauthorized"


AM_ROWS = am_rows()
AM_BY_ID = {r[0]: r for r in AM_ROWS}


def am_use_lether():
    """The am-lether mode: the Lether rows alone."""
    AM_ROWS[:] = lether_rows()
    AM_BY_ID.clear()
    AM_BY_ID.update({r[0]: r for r in AM_ROWS})


def am_table():
    """The engine doc account-matrix-2026-12-16.md §3: the expected verdicts, from AM_ROWS."""
    print("| Row | Column | What | xrpld | engine | predicted | XRPLF's cell |")
    print("|---|---|---|---|---|---|---|")
    for i, what, e, r, c, role, _ in AM_ROWS:
        col = AM_COL[c][0] if c in AM_COL else "issuer"
        cell = AM_XRPLF.get((r, c), "not in their table" if c in AM_COL else "—") if role == "cell" else "(setup)"
        print(f"| {i} | {col} | {what} | {e[0]}{' → ' + e[1] if e[1] else ''} | `{e[2]}` | {e[3] or '—'} | {cell} |")
    print(f"\n{len(AM_ROWS)} rows, after the fundings.")


def am_submit(step, signed, signed_by, algorithms, prover=None, note=""):
    i, what, e, r, c, role, _ = AM_BY_ID[step]
    p, f, v, pred, k = e
    col = AM_COL[c][0] if c in AM_COL else "issuer"
    rec = submit(step, f"{col}: {AM_ROW_NAME[r]}", what, signed, signed_by, algorithms, p, f, v, known=k, note=note)
    got = rec["engine"].get("validated", {}).get("predicted")
    ok = lt_pred_ok(pred, got)
    sp = signed["tx_json"].get("SigningPubKey") or ""
    rec.update(expected_predicted=pred, engine_predicted=got, predicted_as_expected=ok, match=bool(rec["match"] and ok),
               matrix={"row": r, "row_name": AM_ROW_NAME[r], "column": col, "role": role,
                       "xrplf_cell": AM_XRPLF.get((r, c)) if role == "cell" else None,
                       "signing_pub_key_bytes": len(sp) // 2,
                       "signers": len(signed["tx_json"].get("Signers") or []),
                       "blob_bytes": len(signed["tx_blob"]) // 2})
    if prover:
        rec["prover"] = {k2: prover.get(k2) for k2 in ("relation", "context_is_the_transactions", "proof_len",
                                                        "tables_ms", "prove_ms", "rounds", "fee_drops")}
        rec["prover"]["made_by"] = "our prover: pq_referee lattice-* (halcyon-xrpl-lattice prove)"
    print(f"        {step:5} predicted {json.dumps(got)[:60]} {'ok' if ok else 'NOT AS EXPECTED'}; "
          f"{rec['matrix']['blob_bytes']} bytes", flush=True)
    md.save()
    return rec


def am_key(label, how):
    """A key of type `how`, made by the SDK; its seed kept in memory only."""
    if how == "uov":
        k = tool("uov-keygen")
        need(len(k.get("reference", "")) // 2 == 21, f"{label}: a UOV key and its 21-byte F1 reference")
        k["key_field"] = k["reference"]
    else:
        s = tool("uov-keygen")["seed"]           # a fresh family seed, read as `how`'s seed
        k = dict(tool("keys-as", s, how), seed=s)
        k["key_field"] = k["public_key"]
    need(len(k["key_field"]) // 2 == AM_KEY_LEN[how], f"{label}: the {how} key field is {AM_KEY_LEN[how]} bytes")
    SEED[label], KIND[label] = k["seed"], how
    md.keep(label, k, how)
    ACCOUNTS[label]["key_field"] = k["key_field"]
    return k


def am_sign(label, tx, step):
    how = KIND[label]
    s = tool("uov-sign", SEED[label], json.dumps(tx)) if how == "uov" else \
        tool("sign-as", SEED[label], how, json.dumps(tx))
    need(s["tx_json"]["SigningPubKey"].upper() == ACCOUNTS[label]["key_field"].upper(),
         f"{step}: signed by {label}'s {how} key")
    return s


def am_by(label):
    how = KIND[label]
    return f"{NAME_AM[how]}, our SDK `{'uov-sign' if how == 'uov' else 'sign-as ' + how}`"


NAME_AM = {how: n for _, n, how, _ in AM_TYPES}


def drill_account_matrix(a):
    try:
        _drill_account_matrix(a)
    finally:
        LO_SECRET.clear()
        for d in LO_ARGDIR:
            shutil.rmtree(d, ignore_errors=True)


def _drill_account_matrix(a):
    b = md.base
    # Keys: A<c> the column's account (master key), K<c> a key of the column's type without an account, G<c> and W<c>
    # secp256k1 accounts (the regular-key and multi-signed rows), DD the destination, SI the Lether issuer.
    for c, n, how, _ in AM_TYPES:
        am_key(f"A{c}", how)
        am_key(f"K{c}", how)
        am_key(f"G{c}", "secp256k1")
        am_key(f"W{c}", "secp256k1")
    am_key("DD", "secp256k1")
    am_key("SI", "secp256k1")
    made = {k: {"address": v["address"]} for k, v in ACCOUNTS.items()}
    funded = [f"{x}{c}" for c, _, _, _ in AM_TYPES for x in ("A", "G", "W")] + ["DD", "SI"]
    md.fund(made, funded)
    addr = {k: v["address"] for k, v in ACCOUNTS.items()}
    need(all(TXS[i]["final"] == "tesSUCCESS" for i in range(len(funded))), "every funding applied")
    fee_u = base_fee() + md.UOV_FORM_LEN
    OUT["notes"]["account_matrix"] = {
        "accounts": {k: {"address": v["address"], "key_type": v["key_type"],
                         "key_field_bytes": len(v.get("key_field", "")) // 2} for k, v in ACCOUNTS.items()},
        "uov_pq_key_set_fee": fee_u,
        "secrets": "every family seed in this process's memory (on the referee's command line, as every drill here); "
                   "each lattice key a 32-byte seed drawn here, given to pq_referee on standard input; never in a "
                   "file or a record"}
    pay = lambda src, **kw: b(addr[src], "Payment", Destination=addr["DD"], Amount=str(XRP), **kw)  # noqa: E731

    def pq_fields(src):
        f = b(addr[src], "PQKeySet")
        return json.dumps({x: f[x] for x in ("Account", "Sequence", "Flags", "NetworkID", "LastLedgerSequence")}
                          | {"Fee": str(fee_u)})

    for c, n, how, _ in AM_TYPES:
        A, K, G, W = (f"{x}{c}" for x in "AKGW")
        # 1. the master key
        if how == "uov":
            s = tool("uov-pqkeyset-a", SEED[A], pq_fields(A))
            am_submit(f"{c}0", s, "UOV, its own F1 reference, our SDK `uov-pqkeyset-a`", ["UOV"])
        am_submit(f"{c}1", am_sign(A, pay(A), f"{c}1"), am_by(A), [n])
        # 2. the regular key
        if how == "uov":
            s = tool("uov-pqkeyset-b", SEED[K], SEED[G], "secp256k1", pq_fields(G))
            need(s.get("pq_key_signature_verifies") is True, f"{c}2p: the 135-byte PQKeySignature verifies")
            am_submit(f"{c}2p", s, "secp256k1 + PQKeySignature (UOV), our SDK `uov-pqkeyset-b`", ["secp256k1", "UOV"])
        am_submit(f"{c}2a", am_sign(G, b(addr[G], "SetRegularKey", RegularKey=addr[K]), f"{c}2a"), am_by(G),
                  ["secp256k1"])
        s = am_sign(K, pay(G), f"{c}2b")
        need(s["tx_json"]["Account"] == addr[G], f"{c}2b: the Payment is {G}'s, the address unchanged")
        am_submit(f"{c}2b", s, am_by(K) + " (regular key)", [n], note=f"Account {addr[G]} (unchanged)")
        # 3. multi-signed
        am_submit(f"{c}3a", am_sign(W, b(addr[W], "SignerListSet", SignerQuorum=2, SignerEntries=[
            {"SignerEntry": {"Account": addr[x], "SignerWeight": 1}} for x in (A, K)]), f"{c}3a"), am_by(W),
            ["secp256k1"])
        mode = "ref" if how == "uov" else "key"
        s = tool("multisign", json.dumps(pay(W, n_sig=3)), f"{SEED[A]}:{how}:{mode}", f"{SEED[K]}:{how}:{mode}")
        need(sorted(e["Signer"]["Account"] for e in s["tx_json"]["Signers"]) == sorted([addr[A], addr[K]])
             and all(len(e["Signer"]["SigningPubKey"]) // 2 == AM_KEY_LEN[how] for e in s["tx_json"]["Signers"]),
             f"{c}3b: two {n} Signers")
        am_submit(f"{c}3b", s, f"{n}, our SDK `multisign` ({mode})", [n])
        # 4. the payment channel
        r = am_submit(f"{c}4a", am_sign(A, b(addr[A], "PaymentChannelCreate", Destination=addr["DD"],
                                             Amount=str(10 * XRP), SettleDelay=3600,
                                             PublicKey=ACCOUNTS[A]["key_field"]), f"{c}4a"), am_by(A), [n])
        if how == "uov" or r["final"] != "tesSUCCESS":
            continue
        chan = channel_of(r)
        cl = tool("channel-claim", SEED[A], how, chan, str(2 * XRP))
        need(cl["public_key"].upper() == ACCOUNTS[A]["key_field"].upper(), f"{c}4b: the claim is by the channel key")
        rc, v = tool_raw("claim-verify", chan, str(2 * XRP), cl["signature"], cl["public_key"])
        need(v.get("verify") is True, f"{c}4b: the SDK verifies its own {n} claim signature")
        s = tool("sign-as", SEED["DD"], "secp256k1", json.dumps(b(
            addr["DD"], "PaymentChannelClaim", Channel=chan, Balance=str(2 * XRP), Amount=str(2 * XRP),
            Signature=cl["signature"].upper(), PublicKey=cl["public_key"].upper())))
        am_submit(f"{c}4b", s, f"secp256k1 (DD), the claim signature {n} from our SDK `channel-claim {how}` "
                  f"({len(cl['signature']) // 2} bytes)", ["secp256k1", n])
        s = tool("sign-as", SEED["DD"], "secp256k1", json.dumps(b(addr["DD"], "PaymentChannelClaim", Channel=chan,
                                                                  Flags=TF_CLOSE_CHANNEL)))
        r = am_submit(f"{c}4c", s, "secp256k1 (DD), our SDK `sign-as`", ["secp256k1"])
        gone = rpc("ledger_entry", ledger_index="validated", payment_channel=chan)
        r["channel_after"] = {"channel": chan, "in_the_validated_ledger": "node" in gone,
                              "error": gone.get("error")}
        need("node" not in gone, f"{c}4c: the channel is gone from the validated ledger")
        md.save()

    am_lether(addr)
    am_cells()


def am_lether(addr):
    """The Lether rows (AM_ROWS with row 5), in order: the issuer SI is secp256k1; AF is Falcon-512, AD ML-DSA-44."""
    b = md.base
    by_l = lambda who: (f"{NAME_AM[KIND[who]]}, our SDK; the lattice fields, proofs and fees by our SDK "  # noqa: E731
                        "(pq_referee lattice-*, halcyon-xrpl-lattice prove)")

    def entry(**query):
        rr = rpc("ledger_entry", ledger_index="validated", **query)
        need("node" in rr, f"ledger_entry {query}")
        return rr["node"]

    def make_l(who, cmd, ttype, label=None, entries=(), opts=(), lead=(), **fields):
        tx = b(addr[who], ttype, **fields)
        tx.pop("Fee", None)
        rc, out = lo_call(label, cmd, SEED[who], KIND[who], json.dumps(tx), *lead, *[json.dumps(e) for e in entries],
                          *opts)
        need(rc == 0 and out.get("tx_blob"), f"the referee made {cmd} for {who}: {str(out.get('error', ''))[:200]}")
        need(out["tx_json"]["SigningPubKey"].upper() == ACCOUNTS[who]["key_field"].upper(),
             f"{cmd} for {who}: signed by its {KIND[who]} key")
        return out

    def go(step, who, ttype, **fields):
        return am_submit(step, am_sign(who, b(addr[who], ttype, **fields), step), am_by(who), [NAME_AM[KIND[who]]])

    def lat(step, out, who):
        return am_submit(step, out, by_l(who), [NAME_AM[KIND[who]]], prover=out.get("lattice"))

    iss = None
    m = lambda x: entry(mptoken={"mpt_issuance_id": iss, "account": addr[x]})  # noqa: E731
    for step, _, e, r, _, _, op in AM_ROWS:
        if r != 5:
            continue
        o = op["op"]
        A = f"A{op['who']}" if "who" in op else None
        if o == "issuance":
            seq1 = md.seq_of(addr["SI"])
            go(step, "SI", "MPTokenIssuanceCreate", Flags=0xE2)
            iss = f"{seq1:08X}" + account_id(addr["SI"]).hex().upper()
            OUT["notes"]["issuance"] = iss
        elif o == "authorize":
            go(step, A, "MPTokenAuthorize", MPTokenIssuanceID=iss)
        elif o == "fund":
            go(step, "SI", "Payment", Destination=addr[A], Amount={"mpt_issuance_id": iss, "value": "1000"})
        elif o == "deposit_auth":
            go(step, A, "AccountSet", SetFlag=9)
        elif o == "preauth":
            go(step, A, "DepositPreauth", Authorize=addr[f"A{op['for']}"])
        elif o == "issuer_key":
            for who in ["SI"] + [f"A{c}" for c in ("F", "D") if f"A{c}" in addr]:
                lo_key(who)
            lat(step, make_l("SI", "lattice-issuer-key", "MPTokenIssuanceSet", label="SI", MPTokenIssuanceID=iss), "SI")
        elif o == "convert":
            lat(step, make_l(A, "lattice-convert", "ConfidentialMPTConvert", label=A, opts=("--with-key",),
                             MPTokenIssuanceID=iss, MPTAmount="500"), A)
        elif o == "merge":
            lat(step, make_l(A, "lattice-merge", "ConfidentialMPTMergeInbox", MPTokenIssuanceID=iss), A)
        elif o == "send":
            T = f"A{op['to']}"
            why = lether_send_ready(addr[T], addr[A])
            need(why is None or e[1] != "tesSUCCESS", f"{step}: the table expects the Send to apply: {why or 'ready'}")
            lat(step, make_l(A, "lattice-send", "ConfidentialMPTSend", label=A, lead=(str(op["amount"]),),
                             entries=(m(A), m(T), entry(mpt_issuance=iss)), MPTokenIssuanceID=iss,
                             Destination=addr[T]), A)
        elif o == "convert_back":
            lat(step, make_l(A, "lattice-convert-back", "ConfidentialMPTConvertBack", label=A, entries=(m(A),),
                             MPTokenIssuanceID=iss, MPTAmount=str(op["amount"])), A)


def drill_account_matrix_lether(a):
    """L11's second record: the Lether rows alone, with DepositAuth (the default now)."""
    try:
        am_use_lether()
        for k, how in (("AF", "falcon"), ("AD", "dilithium"), ("SI", "secp256k1")):
            am_key(k, how)
        made = {k: {"address": v["address"]} for k, v in ACCOUNTS.items()}
        md.fund(made, ["AF", "AD", "SI"])
        need(all(t["final"] == "tesSUCCESS" for t in TXS), "every funding applied")
        addr = {k: v["address"] for k, v in ACCOUNTS.items()}
        OUT["notes"]["account_matrix"] = {
            "accounts": {k: {"address": v["address"], "key_type": v["key_type"],
                             "key_field_bytes": len(v.get("key_field", "")) // 2} for k, v in ACCOUNTS.items()},
            "secrets": "every family seed in this process's memory (on the referee's command line, as every drill "
                       "here); each lattice key a 32-byte seed drawn here, given to pq_referee on standard input; "
                       "never in a file or a record"}
        am_lether(addr)
        am_cells()
    finally:
        LO_SECRET.clear()
        for d in LO_ARGDIR:
            shutil.rmtree(d, ignore_errors=True)


def am_cells():
    """Each cell of the matrix: ours (every row of it as expected, xrpld and the engine) against XRPLF's."""
    order = [n for _, n, _, _ in AM_TYPES]
    cells = {}
    for t in TXS:
        mx = t.get("matrix")
        if mx and mx["column"] in order:
            cells.setdefault((mx["row"], mx["column"]), []).append(t)
    out = []
    for (r, col) in sorted(cells, key=lambda k: (k[0], order.index(k[1]))):
        ts = cells[(r, col)]
        c = next(x for x, n, _, _ in AM_TYPES if n == col)
        refused = any(str(t.get("expected_engine", "")).startswith("Invalid") for t in ts)
        ok = all(t["match"] for t in ts)
        ours = ("refused by rule" if refused else "pass") if ok else "differs"
        xr = AM_XRPLF.get((r, c), "not in their table")
        same = None if xr in ("not in their table", "no record") else (ours == xr or (xr == "ran" and ours == "pass"))
        out.append({"row": r, "row_name": AM_ROW_NAME[r], "column": col, "ours": ours, "xrplf": xr,
                    "same_as_xrplf": same, "rows": [t["id"] for t in ts],
                    "engine_agrees_with_xrpld": all(t.get("comparison") in ("agree", "documented") for t in ts)})
    OUT["notes"]["matrix_cells"] = out
    for x in out:
        print(f"   cell {x['row']} {x['column']:18} ours {x['ours']:16} XRPLF {x['xrplf']:18} engine agrees "
              f"{x['engine_agrees_with_xrpld']} rows {','.join(x['rows'])}", flush=True)
    md.save()


def smoke_account_matrix(a):
    """Offline: every key the drill makes, each signature form it uses (sign-as, uov-sign, multisign, channel-claim,
    PQKeySet a and b), on made-up fields; no network."""
    REF[0] = a.ref
    tx = lambda acct, tt, **kw: {"TransactionType": tt, "Account": acct, "Sequence": 5, "Fee": "60", "Flags": 0,  # noqa
                                 "NetworkID": NETWORK_ID, "LastLedgerSequence": 99, **kw}
    am_key("DD", "secp256k1")
    am_key("SX", "secp256k1")
    dd = ACCOUNTS["DD"]["address"]
    for c, n, how, _ in AM_TYPES:
        A, K = am_key(f"A{c}", how), am_key(f"K{c}", how)
        s = am_sign(f"A{c}", tx(A["address"], "Payment", Destination=dd, Amount="1000000"), f"{c}1")
        s2 = am_sign(f"K{c}", tx(dd, "Payment", Destination=A["address"], Amount="1000000"), f"{c}2b")
        mode = "ref" if how == "uov" else "key"
        ms = tool("multisign", json.dumps(tx(dd, "Payment", Destination=A["address"], Amount="1000000")),
                  f"{SEED[f'A{c}']}:{how}:{mode}", f"{SEED[f'K{c}']}:{how}:{mode}")
        need(sorted(e["Signer"]["Account"] for e in ms["tx_json"]["Signers"]) == sorted([A["address"], K["address"]]),
             f"{c}: multisign Signers are the two {n} accounts")
        line = f"{n}: payment {len(s['tx_blob']) // 2} B, regular {len(s2['tx_blob']) // 2} B, multi " \
               f"{len(ms['tx_blob']) // 2} B"
        if how == "uov":
            pa = tool("uov-pqkeyset-a", SEED[f"A{c}"], json.dumps(tx(A["address"], "PQKeySet", Fee="46603")))
            pb = tool("uov-pqkeyset-b", SEED[f"K{c}"], SEED["SX"], "secp256k1",
                      json.dumps(tx(ACCOUNTS["SX"]["address"], "PQKeySet", Fee="46603")))
            need(pb.get("pq_key_signature_verifies") is True, "UOV: proof (b) verifies")
            line += f", PQKeySet a {len(pa['tx_blob']) // 2} B, b {len(pb['tx_blob']) // 2} B"
        else:
            chan = "AB" * 32
            cl = tool("channel-claim", SEED[f"A{c}"], how, chan, str(2 * XRP))
            rc, v = tool_raw("claim-verify", chan, str(2 * XRP), cl["signature"], cl["public_key"])
            need(v.get("verify") is True and cl["public_key"].upper() == A["key_field"].upper(),
                 f"{c}: the claim signature verifies, by the channel key")
            line += f", claim signature {len(cl['signature']) // 2} B"
        print("  " + line, flush=True)
    print("SMOKE account-matrix: ok", flush=True)


# ---- GAP E: ConfidentialVoting's vote lock (2026-12-17) ----------------------------------------------------------------
# xrpld 5f17c29 takes a vote lock off an MPToken's spendable balance (activeVoteLock in accountHolds,
# TokenHelpers.cpp:417-438, 506-512): BallotCastVote on a token-mode ballot locks the voter's whole spendable balance
# (its weight) until the ballot's CloseTime, and the lock lapses by itself then, with no transaction. The engine now
# takes the lock off in its ConfidentialMPTConvert prediction (the engine doc docs/post-quantum/vote-lock-2026-12-17.md;
# its §5 is this table, committed before the run). The ballot's proofs (the tally key's Schnorr proof; a cast's
# ciphertexts, commitments, range proof and linkage proofs) are made by a test-only driver, ballot-proof-driver.c
# (`--driver`, built on the build machine against the mpt-crypto library of xrpld's build; the tally key and each
# option's randomness stay in its memory). Every signature and every lattice proof is OUR SDK's. AlphaNet's 78
# amendments (ConfidentialVoting among them); the engine's checker built from the GAP E code (--signing-authority on
# --in-flight overlay).
VL_NAME = {"vl": "vote-lock"}
VL_FUNDS = ("tecINSUFFICIENT_FUNDS", "tecINSUFFICIENT_FUNDS", "Valid", "code:tecINSUFFICIENT_FUNDS", "")
VL_WINDOW = 300     # seconds from the ballot's OpenTime to its CloseTime
VL_PAST = 10        # the closed-ballot row waits for a validated ledger this far past CloseTime
VL_FEE = "100"      # the ballot types' fee: base 10 + 9 x 10 (kConfidentialFeeMultiplier, Protocol.h:658)


def vl_type(n):
    """A ballot type: xrpld applies it; the engine refuses a type it does not have (not ported: the doc's §2)."""
    return ("tesSUCCESS", "tesSUCCESS", f"Invalid:invalidTransaction: Invalid transaction type {n}", None,
            "ballot-type")


VL_ROWS = [  # (id, what, expected (xrpld prelim, final, engine, prediction, known), before the port, op)
    ("V1", "MPTokenIssuanceCreate by the issuer: CanLock, CanTransfer, CanClawback, CanHoldConfidentialBalance",
     AM_OK, None, {"op": "issuance"}),
    ("V2a", "MPTokenAuthorize by the voter (AV)", AM_OK, None, {"op": "authorize", "who": "AV"}),
    ("V2b", "MPTokenAuthorize by the holder who does not vote (AW)", AM_OK, None, {"op": "authorize", "who": "AW"}),
    ("V3a", "Payment of 1,000 of the MPT from the issuer to AV", AM_OK, None, {"op": "fund", "who": "AV", "amount": 1000}),
    ("V3b", "Payment of 1,000 of the MPT from the issuer to AW", AM_OK, None, {"op": "fund", "who": "AW", "amount": 1000}),
    ("V4", "MPTokenIssuanceSet: the issuer's lattice key and its register proof (our prover)", AM_OKP, None,
     {"op": "issuer_key"}),
    ("V5", f"BallotCreate by the issuer: token mode (the issuance), 2 options, OpenTime the validated ledger's close "
     f"time, CloseTime {VL_WINDOW} s later; the tally key's Schnorr proof bound to the ballot's key (the driver)",
     vl_type(214), None, {"op": "ballot"}),
    ("V6", "BallotCastVote by AV: weight 1,000 (its spendable balance) on option 0, with the ciphertexts, commitments, "
     "range proof, linkage proofs and BlindingFactor (the driver); xrpld locks 1,000 on AV's MPToken",
     vl_type(215), None, {"op": "vote"}),
    ("V7", "ConfidentialMPTConvert 500 by AV, with its lattice key and register proof: 1,000 held, 1,000 locked",
     VL_FUNDS, "unknown:a vote lock", {"op": "convert", "who": "AV", "amount": 500, "key": True}),
    ("V8", "ConfidentialMPTConvert 500 by AW, with its key and proof: no lock (the control)", AM_OKP, None,
     {"op": "convert", "who": "AW", "amount": 500, "key": True}),
    ("V9", "Payment of 300 more of the MPT from the issuer to AV: 1,300 held, 1,000 locked", AM_OK, None,
     {"op": "fund", "who": "AV", "amount": 300}),
    ("V10", "ConfidentialMPTConvert 301 by AV, with its key and proof: 300 spendable", VL_FUNDS, "unknown:a vote lock",
     {"op": "convert", "who": "AV", "amount": 301, "key": True}),
    ("V11", "ConfidentialMPTConvert 300 by AV, with its key and proof: exactly the 300 spendable", AM_OKP,
     "unknown:a vote lock", {"op": "convert", "who": "AV", "amount": 300, "key": True}),
    ("V12", f"ConfidentialMPTConvert 400 by AV, registered now (no key, no proof), once a validated ledger closes "
     f"{VL_PAST} s past CloseTime: 1,000 held, the lock lapsed (its fields stay on the MPToken)", AM_OKP,
     "unknown:a vote lock", {"op": "convert", "who": "AV", "amount": 400, "key": False, "after_close": True}),
]
VL_BY_ID = {r[0]: r for r in VL_ROWS}


def vl_table():
    """The engine doc vote-lock-2026-12-17.md §5: the expected answers, from VL_ROWS."""
    print("| Row | What | xrpld | engine | predicted | before the port |")
    print("|---|---|---|---|---|---|")
    for i, what, e, before, _ in VL_ROWS:
        print(f"| {i} | {what} | {e[0]}{' → ' + e[1] if e[1] else ''} | `{e[2]}` | {e[3] or '—'} | "
              f"{before or 'the same'} |")
    print(f"\n{len(VL_ROWS)} rows, after the fundings.")


class BallotDriver:
    """The test-only driver (ballot-proof-driver.c): a child process that holds the tally key and the cast randomness."""

    def __init__(self, path):
        self.p = subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def ask(self, line):
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()
        out = self.p.stdout.readline().strip()
        need(out and not out.startswith("ERR"), f"the ballot driver answered {line.split()[0]}: {out[:80]}")
        return out

    def close(self):
        if self.p.poll() is None:
            self.p.stdin.write("Q\n")
            self.p.stdin.flush()
            self.p.wait(timeout=30)


def vl_ballot_id(owner_addr, seq):
    """keylet::ballot(owner, seq) (Indexes.cpp:795-798): SHA-512Half of the space 'X' (u16), the owner, the sequence."""
    return sha512half(b"\x00X" + account_id(owner_addr) + seq.to_bytes(4, "big")).hex().upper()


def vl_cast_ctx(voter_addr, ballot_id, seq):
    """getBallotCastContextHash (ConfidentialTransfer.cpp:736-740): SHA-512Half of 0x4243, account, ballot, sequence."""
    return sha512half(b"\x42\x43" + account_id(voter_addr) + bytes.fromhex(ballot_id) + seq.to_bytes(4, "big")).hex()


def vl_close_time():
    """The validated ledger's close time (the engine's parent close time for its checks)."""
    return int(rpc("ledger", ledger_index="validated")["ledger"]["close_time"])


def vl_submit(step, signed, signed_by, algorithms, prover=None, note=""):
    i, what, e, before, op = VL_BY_ID[step]
    p, f, v, pred, k = e
    rec = submit(step, "vote lock", what, signed, signed_by, algorithms, p, f, v, known=k, note=note)
    got = rec["engine"].get("validated", {}).get("predicted")
    ok = lt_pred_ok(pred, got)
    rec.update(expected_predicted=pred, engine_predicted=got, predicted_as_expected=ok, match=bool(rec["match"] and ok),
               before_the_port=before, engine_close_time=VL_SEEN.get("close_time"),
               blob_bytes=len(signed["tx_blob"]) // 2)
    if prover:
        rec["prover"] = {k2: prover.get(k2) for k2 in ("relation", "context_is_the_transactions", "proof_len",
                                                        "tables_ms", "prove_ms", "rounds", "fee_drops")}
        rec["prover"]["made_by"] = "our prover: pq_referee lattice-* (halcyon-xrpl-lattice prove)"
    print(f"        {step:5} predicted {json.dumps(got)[:70]} {'ok' if ok else 'NOT AS EXPECTED'}", flush=True)
    md.save()
    return rec


VL_SEEN = {}


def drill_vote_lock(a):
    drv = BallotDriver(a.driver)
    try:
        _drill_vote_lock(a, drv)
    finally:
        drv.close()
        LO_SECRET.clear()
        for d in LO_ARGDIR:
            shutil.rmtree(d, ignore_errors=True)


def _drill_vote_lock(a, drv):
    for k in ("SI", "AV", "AW"):
        am_key(k, "secp256k1")
    made = {k: {"address": v["address"]} for k, v in ACCOUNTS.items()}
    md.fund(made, ["SI", "AV", "AW"])
    need(all(t["final"] == "tesSUCCESS" for t in TXS), "every funding applied")
    addr = {k: v["address"] for k, v in ACCOUNTS.items()}
    b = md.base
    notes = OUT["notes"]["vote_lock"] = {
        "accounts": {k: {"address": addr[k], "key_type": "secp256k1"} for k in ("SI", "AV", "AW")},
        "secrets": "every family seed in this process's memory; each lattice key a 32-byte seed drawn here, given to "
                   "pq_referee on standard input; the tally key and each option's randomness in the ballot driver's "
                   "memory only; never in a file or a record",
        "ballot_driver_sha256": md.sha256(open(a.driver, "rb").read())}

    def entry(**query):
        rr = rpc("ledger_entry", ledger_index="validated", **query)
        need("node" in rr, f"ledger_entry {query}")
        return rr["node"]

    def make_l(who, cmd, ttype, label=None, opts=(), **fields):
        tx = b(addr[who], ttype, **fields)
        tx.pop("Fee", None)
        rc, out = lo_call(label, cmd, SEED[who], KIND[who], json.dumps(tx), *opts)
        need(rc == 0 and out.get("tx_blob"), f"the referee made {cmd} for {who}: {str(out.get('error', ''))[:200]}")
        return out

    def by_l(who):
        return "secp256k1, our SDK; the lattice fields, proofs and fees by our SDK (pq_referee lattice-*)"

    def go(step, who, ttype, **fields):
        VL_SEEN["close_time"] = vl_close_time()
        return vl_submit(step, am_sign(who, b(addr[who], ttype, **fields), step), am_by(who), ["secp256k1"])

    def lat(step, out, who):
        VL_SEEN["close_time"] = vl_close_time()
        return vl_submit(step, out, by_l(who), ["secp256k1"], prover=out.get("lattice"))

    iss = ballot = close = None
    m = lambda x: entry(mptoken={"mpt_issuance_id": iss, "account": addr[x]})  # noqa: E731
    for step, _, e, _, op in VL_ROWS:
        o = op["op"]
        if o == "issuance":
            seq1 = md.seq_of(addr["SI"])
            go(step, "SI", "MPTokenIssuanceCreate", Flags=0xE2)
            iss = f"{seq1:08X}" + account_id(addr["SI"]).hex().upper()
            notes["issuance"] = iss
        elif o == "authorize":
            go(step, op["who"], "MPTokenAuthorize", MPTokenIssuanceID=iss)
        elif o == "fund":
            go(step, "SI", "Payment", Destination=addr[op["who"]],
               Amount={"mpt_issuance_id": iss, "value": str(op["amount"])})
        elif o == "issuer_key":
            for who in ("SI", "AV", "AW"):
                lo_key(who)
            lat(step, make_l("SI", "lattice-issuer-key", "MPTokenIssuanceSet", label="SI", MPTokenIssuanceID=iss), "SI")
        elif o == "ballot":
            tally = drv.ask("K")
            seq = md.seq_of(addr["SI"])
            ballot = vl_ballot_id(addr["SI"], seq)
            opened = vl_close_time()
            close = opened + VL_WINDOW
            digest = hashlib.sha256(b"GAP E drill ballot: two options").hexdigest().upper()
            proof = drv.ask(f"S {ballot}")
            go(step, "SI", "BallotCreate", seq=seq, Fee=VL_FEE, MPTokenIssuanceID=iss, Digest=digest, OptionCount=2,
               TallyPublicKey=tally, OpenTime=opened, CloseTime=close, ZKProof=proof)
            bl = entry(index=ballot)
            need(entry(mpt_issuance=iss).get("BallotID", "").upper() == ballot,
                 "the issuance names the ballot whose key the drill computed")
            notes["ballot"] = {"id": ballot, "open_time": opened, "close_time": close, "option_count": 2,
                               "tally_public_key": tally, "ledger_entry_type": bl.get("LedgerEntryType"),
                               "entry_close_time": bl.get("CloseTime")}
        elif o == "vote":
            seq = md.seq_of(addr["AV"])
            held = int(m("AV").get("MPTAmount", "0"))
            need(held == 1000, f"AV holds 1,000 before it votes: {held}")
            cast = json.loads(drv.ask(f"V 2 0 {held} {vl_cast_ctx(addr['AV'], ballot, seq)}"))
            votes = [{"BallotOption": {"EncryptedVote": c, "AmountCommitment": p_, "ZKProof": lk}}
                     for c, p_, lk in zip(cast["cts"], cast["pcs"], cast["links"])]
            go(step, "AV", "BallotCastVote", seq=seq, Fee=VL_FEE, BallotID=ballot, EncryptedVotes=votes,
               ZKProof=cast["proof"], BlindingFactor=cast["blinding"])
            mv = m("AV")
            notes["after_vote"] = {"VoteLockedAmount": mv.get("VoteLockedAmount"), "BallotID": mv.get("BallotID"),
                                   "MPTAmount": mv.get("MPTAmount"), "ballot_vote_count": entry(index=ballot).get(
                                       "VoteCount"), "range_proof_bytes": len(cast["proof"]) // 2}
            need(str(mv.get("VoteLockedAmount")) == "1000" and str(mv.get("BallotID", "")).upper() == ballot,
                 f"xrpld locked 1,000 on AV's MPToken under the ballot: {notes['after_vote']}")
        elif o == "convert":
            if op.get("after_close"):
                t0 = time.time()
                while vl_close_time() < close + VL_PAST:
                    need(time.time() - t0 < VL_WINDOW + 300, "a validated ledger past the ballot's CloseTime")
                    time.sleep(5)
                notes["closed_wait_s"] = round(time.time() - t0, 1)
            else:
                need(close is None or vl_close_time() + 60 < close, f"{step}: well inside the voting window")
            who = op["who"]
            lat(step, make_l(who, "lattice-convert", "ConfidentialMPTConvert", label=who if op["key"] else None,
                             opts=("--with-key",) if op["key"] else (), MPTokenIssuanceID=iss,
                             MPTAmount=str(op["amount"])), who)
    mv = m("AV")
    notes["end"] = {"AV": {k: mv.get(k) for k in ("MPTAmount", "VoteLockedAmount", "BallotID")},
                    "validated_close_time": vl_close_time()}


def smoke_vote_lock(a):
    """Offline: the driver's tally key, Schnorr proof and cast; BallotCreate and BallotCastVote signed by the SDK and
    decoded back; a Convert with key and one without by the lattice commands; no network."""
    REF[0] = a.ref
    tx = lambda acct, tt, **kw: {"TransactionType": tt, "Account": acct, "Sequence": 5, "Fee": VL_FEE, "Flags": 0,  # noqa
                                 "NetworkID": NETWORK_ID, "LastLedgerSequence": 99, **kw}
    am_key("SI", "secp256k1")
    am_key("AV", "secp256k1")
    si, av = ACCOUNTS["SI"]["address"], ACCOUNTS["AV"]["address"]
    iss = f"{1:08X}" + account_id(si).hex().upper()
    drv = BallotDriver(a.driver)
    try:
        tally = drv.ask("K")
        ballot = vl_ballot_id(si, 5)
        proof = drv.ask(f"S {ballot}")
        c = am_sign("SI", tx(si, "BallotCreate", MPTokenIssuanceID=iss, Digest="AB" * 32, OptionCount=2,
                              TallyPublicKey=tally, OpenTime=1000, CloseTime=1300, ZKProof=proof), "smoke-create")
        r = tool("verify", c["tx_blob"])
        need(r.get("verify") is True and r.get("reencodes_to_same_blob") is True,
             "the SDK verifies its BallotCreate signature and re-encodes it to the same blob")
        d = r["tx_json"]
        need(d.get("TransactionType") == "BallotCreate" and d.get("ZKProof", "").upper() == proof
             and d.get("TallyPublicKey", "").upper() == tally, "BallotCreate decodes back")
        cast = json.loads(drv.ask(f"V 2 0 1000 {vl_cast_ctx(av, ballot, 5)}"))
        votes = [{"BallotOption": {"EncryptedVote": x, "AmountCommitment": y, "ZKProof": z}}
                 for x, y, z in zip(cast["cts"], cast["pcs"], cast["links"])]
        v = am_sign("AV", tx(av, "BallotCastVote", BallotID=ballot, EncryptedVotes=votes, ZKProof=cast["proof"],
                              BlindingFactor=cast["blinding"]), "smoke-vote")
        r = tool("verify", v["tx_blob"])
        need(r.get("verify") is True and r.get("reencodes_to_same_blob") is True,
             "the SDK verifies its BallotCastVote signature and re-encodes it to the same blob")
        d = r["tx_json"]
        need(d.get("TransactionType") == "BallotCastVote" and len(d.get("EncryptedVotes", [])) == 2
             and d["EncryptedVotes"][1]["BallotOption"]["ZKProof"].upper() == cast["links"][1]
             and d.get("BlindingFactor", "").upper() == cast["blinding"], "BallotCastVote decodes back")
        lo_key("AV")
        rc, k = lo_call("AV", "lattice-convert", SEED["AV"], "secp256k1",
                        json.dumps(tx(av, "ConfidentialMPTConvert", MPTokenIssuanceID=iss, MPTAmount="500")), "--with-key")
        need(rc == 0 and k.get("tx_blob") and k["tx_json"].get("HolderEncryptionKey"), "a Convert with key and proof")
        rc, n = lo_call(None, "lattice-convert", SEED["AV"], "secp256k1",
                        json.dumps(tx(av, "ConfidentialMPTConvert", MPTokenIssuanceID=iss, MPTAmount="400")))
        need(rc == 0 and n.get("tx_blob") and not n["tx_json"].get("HolderEncryptionKey"), "a Convert without key")
        print(f"  BallotCreate {len(c['tx_blob']) // 2} B; BallotCastVote {len(v['tx_blob']) // 2} B (range proof "
              f"{len(cast['proof']) // 2} B, linkage {len(cast['links'][0]) // 2} B x 2); Convert with key "
              f"{len(k['tx_blob']) // 2} B, fee {k['tx_json'].get('Fee')}; without {len(n['tx_blob']) // 2} B, fee "
              f"{n['tx_json'].get('Fee')}", flush=True)
    finally:
        drv.close()
        LO_SECRET.clear()
        for x in LO_ARGDIR:
            shutil.rmtree(x, ignore_errors=True)
    print("SMOKE vote-lock: ok", flush=True)


# ---- Ballots: ConfidentialVoting's four types in the engine (2026-12-17) --------------------------------------------
# The engine doc docs/post-quantum/ballots-2026-12-17.md §5: BallotCreate, BallotCastVote, BallotFinalize and
# BallotDelete (214-217) through xrpld 5f17c29 and the engine's checker built from that doc's code (the checks before
# each type's first proof; BallotDelete whole): preflight forgeries with xrpld's tem codes, the ledger reads before the
# first proof, a ConfidentialMPTConvert while the voter's vote is in flight (with the in-flight record, and a second
# checker without it), and a ballot finalized with decryption proofs and deleted. `bl`: AlphaNet's 78 amendments;
# `bl-off`: the same less ConfidentialVoting (vetoed). The proofs (the tally key's Schnorr proof, each cast, each
# option's decryption proof) by the test-only ballot-proof-driver.c (`--driver`); every signature and lattice proof by
# OUR SDK.
BL_NAME = {"bl": "ballots", "bl-off": "ballots-off"}
BL_WINDOW = 240     # seconds from the ballot's OpenTime to its CloseTime
BL_FEE = VL_FEE     # BallotCreate, BallotCastVote, BallotFinalize: base 10 + 9 x 10; BallotDelete pays the base fee
SCHNORR = "the tally key's Schnorr proof"
RANGE = "the cast's range proof"
DECRYPT = "the decryption proofs"


def bl_tem(code):
    return (code, None, f"Invalid:{code}", None, "")


def bl_tec(code, pred=None):
    return (code, code, "Valid", pred or f"code:{code}", "")


def bl_unk(prefix):
    return ("tesSUCCESS", "tesSUCCESS", "Valid", f"unknown:{prefix}", "")


def bl_type(n):
    return f"Invalid: Invalid transaction type {n}"


BL_ROWS = [  # (id, what, expected (xrpld prelim, final, engine, prediction, known), before the port, op)
    ("S1", "MPTokenIssuanceCreate by the issuer (SI): CanLock, CanTransfer, CanClawback, CanHoldConfidentialBalance",
     AM_OK, None, {"op": "issuance"}),
    ("S2a", "MPTokenAuthorize by the voter (AV)", AM_OK, None, {"op": "authorize", "who": "AV"}),
    ("S2b", "MPTokenAuthorize by a holder (AW)", AM_OK, None, {"op": "authorize", "who": "AW"}),
    ("S3a", "Payment of 1,000 of the MPT from SI to AV", AM_OK, None, {"op": "fund", "who": "AV", "amount": 1000}),
    ("S3b", "Payment of 1,000 of the MPT from SI to AW", AM_OK, None, {"op": "fund", "who": "AW", "amount": 1000}),
    ("S4", "MPTokenIssuanceSet: the issuer's lattice key and its register proof (our prover)", AM_OKP, None,
     {"op": "issuer_key"}),
    ("F1", "forgery: BallotCreate with OptionCount 1", bl_tem("temINVALID_COUNT"), bl_type(214),
     {"op": "create", "who": "SI", "set": {"OptionCount": 1}}),
    ("F2", "forgery: BallotCreate with OptionCount 9", bl_tem("temINVALID_COUNT"), bl_type(214),
     {"op": "create", "who": "SI", "set": {"OptionCount": 9}}),
    ("F3", "forgery: BallotCreate with CloseTime 60 s before OpenTime", bl_tem("temMALFORMED"), bl_type(214),
     {"op": "create", "who": "SI", "close_before_open": True}),
    ("F4", "forgery: BallotCreate with a 63-byte ZKProof (the Schnorr proof less its last byte)",
     bl_tem("temMALFORMED"), bl_type(214), {"op": "create", "who": "SI", "short_proof": True}),
    ("F5", "forgery: BallotCreate with Flags 0x4 (only tfVoterRecoverable, 0x2, is BallotCreate's)",
     bl_tem("temINVALID_FLAG"), bl_type(214), {"op": "create", "who": "SI", "set": {"Flags": 4}}),
    ("F6", "forgery: BallotCreate naming both the issuance and a DomainID", bl_tem("temMALFORMED"), bl_type(214),
     {"op": "create", "who": "SI", "domain": True}),
    ("F7", "forgery: BallotCastVote whose first EncryptedVote is 65 bytes (the driver's, less its last byte)",
     bl_tem("temBAD_CIPHERTEXT"), bl_type(215), {"op": "cast", "who": "AV", "short_vote": True}),
    ("F8", "forgery: BallotFinalize with 2 results and a 127-byte ZKProof", bl_tem("temMALFORMED"), bl_type(216),
     {"op": "finalize", "who": "SI", "weights": [1000, 0], "proof_len": 127}),
    ("F9", "forgery: BallotDelete with a zero BallotID", bl_tem("temMALFORMED"), bl_type(217),
     {"op": "delete", "who": "SI", "zero": True}),
    ("F10", "BallotCastVote by AX at fee 10 drops (100 due), LastLedgerSequence 4 past the validated ledger (the engine "
     "keeps a held transaction in flight until then)",
     ("telINSUF_FEE_P", None, "Held:telINSUF_FEE_P", None, ""), bl_type(215),
     {"op": "cast", "who": "AX", "fee": "10", "short_lls": True}),
    ("B1", f"BallotCreate by SI: token mode, 2 options, OpenTime the validated ledger's close time, CloseTime "
     f"{BL_WINDOW} s later; the tally key's Schnorr proof bound to the ballot's key (the driver)", bl_unk(SCHNORR),
     bl_type(214), {"op": "create", "who": "SI", "the_ballot": True}),
    ("B2", "BallotCreate by AW on SI's issuance (its own valid Schnorr proof): only the issuer creates a token-mode "
     "ballot, a check after the proof", bl_tec("tecNO_PERMISSION", f"unknown:{SCHNORR}"), bl_type(214),
     {"op": "create", "who": "AW"}),
    ("B3", "BallotCreate by SI again while B1 is open: one open ballot per issuance, a check after the proof",
     bl_tec("tecBALLOT_EXISTS", f"unknown:{SCHNORR}"), bl_type(214), {"op": "create", "who": "SI"}),
    ("B4", "BallotCastVote by AV: weight 1,000 on option 0 (the driver's ciphertexts, commitments, range proof, "
     "linkage proofs, BlindingFactor); sent without waiting", bl_unk(RANGE), bl_type(215),
     {"op": "vote_and_convert"}),
    ("B5", "ConfidentialMPTConvert 500 by AV with its lattice key and register proof (made before B4, AV's next "
     "sequence), sent right after B4: xrpld applies B4 first, so 1,000 is locked",
     ("tecINSUFFICIENT_FUNDS", "tecINSUFFICIENT_FUNDS", "Valid", "unknown:in flight: BallotCastVote", ""),
     "code:tesSUCCESS (B4 refused, so never kept)", {"op": "(with B4)", "without": "code:tesSUCCESS"}),
    ("B6", "BallotCastVote by AV again", bl_tec("tecBALLOT_VOTED"), bl_type(215),
     {"op": "cast", "who": "AV", "weight": 1000}),
    ("B7", "BallotCastVote by AW with 4 options on the 2-option ballot (the driver's 2-option cast with its two members "
     "given twice: mpt-crypto's aggregated range proof takes at most 2 values, and xrpld refuses before the proof)",
     bl_tec("tecBALLOT_BAD_OPTIONS"), bl_type(215), {"op": "cast", "who": "AW", "repeat": 2, "weight": 1000}),
    ("B8", "BallotCastVote by AX, which holds no MPToken", bl_tec("tecNO_ENTRY"), bl_type(215),
     {"op": "cast", "who": "AX", "weight": 1}),
    ("B9", "BallotCastVote by AW on a BallotID no ballot has", bl_tec("tecNO_ENTRY"), bl_type(215),
     {"op": "cast", "who": "AW", "weight": 1000, "no_ballot": True}),
    ("B10", "BallotFinalize by SI before CloseTime (2 results, 128-byte proof)", bl_tec("tecTOO_SOON"), bl_type(216),
     {"op": "finalize", "who": "SI", "weights": [1000, 0], "proof_len": 128}),
    ("B11", "BallotDelete by SI, the ballot's owner, before CloseTime (not finalized)", bl_tec("tecTOO_SOON"),
     bl_type(217), {"op": "delete", "who": "SI"}),
    ("B12", "BallotDelete by AV, its own vote, before CloseTime", bl_tec("tecTOO_SOON"), bl_type(217),
     {"op": "delete", "who": "AV"}),
    ("B13", "BallotDelete by AW, neither the owner nor a voter", bl_tec("tecNO_PERMISSION"), bl_type(217),
     {"op": "delete", "who": "AW"}),
    ("B14", "BallotCastVote by AW once a validated ledger closes past CloseTime", bl_tec("tecBALLOT_CLOSED"),
     bl_type(215), {"op": "cast", "who": "AW", "weight": 1000, "after_close": True}),
    ("B15", "BallotFinalize by SI with 3 results and 3 proofs on the 2-option ballot", bl_tec("tecBALLOT_BAD_OPTIONS"),
     bl_type(216), {"op": "finalize", "who": "SI", "weights": [1000, 0, 0], "proof_len": 192}),
    ("B16", "BallotFinalize by SI: results 1,000 and 0, each with its decryption proof of the tally (the driver)",
     bl_unk(DECRYPT), bl_type(216), {"op": "finalize", "who": "SI", "proved": True}),
    ("B17", "BallotFinalize by SI again", bl_tec("tecDUPLICATE"), bl_type(216),
     {"op": "finalize", "who": "SI", "weights": [1000, 0], "proof_len": 128}),
    ("B18", "BallotDelete by AV: its vote, the ballot closed", bl_tec("tesSUCCESS"), bl_type(217),
     {"op": "delete", "who": "AV"}),
    ("B19", "BallotDelete by SI: the finalized ballot", bl_tec("tesSUCCESS"), bl_type(217),
     {"op": "delete", "who": "SI"}),
]
BL_OFF_ROWS = [
    ("O1", "BallotCreate by SI, well formed (the driver's tally key and Schnorr proof)", bl_tem("temDISABLED"),
     bl_type(214), {"op": "create", "who": "SI", "no_issuance": True}),
    ("O2", "BallotCastVote by AV, well formed (the driver's cast)", bl_tem("temDISABLED"), bl_type(215),
     {"op": "cast", "who": "AV", "weight": 1000, "no_ballot": True}),
    ("O3", "BallotFinalize by SI, 2 results and a 128-byte proof", bl_tem("temDISABLED"), bl_type(216),
     {"op": "finalize", "who": "SI", "weights": [1000, 0], "proof_len": 128}),
    ("O4", "BallotDelete by SI", bl_tem("temDISABLED"), bl_type(217), {"op": "delete", "who": "SI"}),
]
BL_BY_ID = {r[0]: r for r in BL_ROWS + BL_OFF_ROWS}


def bl_table():
    """The engine doc ballots-2026-12-17.md §5: the expected answers, from BL_ROWS and BL_OFF_ROWS."""
    for title, rows in (("`bl`: AlphaNet's 78 amendments", BL_ROWS),
                        ("`bl-off`: the same less ConfidentialVoting", BL_OFF_ROWS)):
        print(f"\n{title}\n")
        print("| Row | What | xrpld | engine | predicted | before the port |")
        print("|---|---|---|---|---|---|")
        for i, what, e, before, op in rows:
            pred = e[3] or "—"
            if op.get("without"):
                pred += f"; without the record: {op['without']}"
            print(f"| {i} | {what} | {e[0]}{' → ' + e[1] if e[1] else ''} | `{e[2]}` | {pred} | "
                  f"{before or 'the same'} |")
    print(f"\n{len(BL_ROWS)} + {len(BL_OFF_ROWS)} rows, after the fundings.")


def bl_finalize_ctx(account_addr, ballot_id, seq):
    """getBallotFinalizeContextHash (ConfidentialTransfer.cpp:743-749): SHA-512Half of 0x4246, account, ballot, seq."""
    return sha512half(b"\x42\x46" + account_id(account_addr) + bytes.fromhex(ballot_id) + seq.to_bytes(4, "big")).hex()


def bl_submit(step, signed, signed_by, algorithms, prover=None, wait=True, off=False):
    i, what, e, before, op = BL_BY_ID[step]
    p, f, v, pred, k = e
    group = {"S": "setup", "F": "preflight", "B": "ballots", "O": "amendment off"}[step[0]]
    without = ol_engine_off(signed["tx_blob"].upper()) if off else None
    rec = submit(step, group, what, signed, signed_by, algorithms, p, f, v, known=k, wait=wait)
    rec.update(expected_predicted=pred, before_the_port=before, engine_close_time=VL_SEEN.get("close_time"),
               blob_bytes=len(signed["tx_blob"]) // 2)
    if off:
        rec.update(engine_without_in_flight=without, expected_without_in_flight=op.get("without"))
    if prover:
        rec["prover"] = {k2: prover.get(k2) for k2 in ("relation", "context_is_the_transactions", "proof_len",
                                                        "tables_ms", "prove_ms", "rounds", "fee_drops")}
        rec["prover"]["made_by"] = "our prover: pq_referee lattice-* (halcyon-xrpl-lattice prove)"
    rec["submitted_at"] = time.time()
    if rec["final"] != "(pending)":
        bl_done(rec)
    return rec


def bl_done(rec):
    got = rec["engine"].get("validated", {}).get("predicted")
    ok = lt_pred_ok(rec["expected_predicted"], got)
    w_ok = True
    if rec.get("expected_without_in_flight"):
        w_ok = lt_pred_ok(rec["expected_without_in_flight"], (rec.get("engine_without_in_flight") or {}).get("predicted"))
    rec.update(engine_predicted=got, predicted_as_expected=ok, without_in_flight_as_expected=w_ok,
               match=bool(rec["match"] and ok and w_ok))
    print(f"        {rec['id']:5} predicted {json.dumps(got)[:70]} {'ok' if ok else 'NOT AS EXPECTED'}"
          + (f"; without the record {json.dumps((rec.get('engine_without_in_flight') or {}).get('predicted'))[:50]} "
             f"{'ok' if w_ok else 'NOT AS EXPECTED'}" if rec.get("expected_without_in_flight") else ""), flush=True)
    md.save()


def bl_wait(rec):
    """A row sent without waiting: its final result, then the comparisons."""
    if rec["final"] == "(pending)":
        t = md.wait_final(rec["hash"], rec["last_ledger_sequence"]) if rec["prelim"].startswith(("tes", "tec", "ter")) \
            else None
        if t:
            rec.update(final=t["meta"]["TransactionResult"], validated=True, ledger_index=int(t["ledger_index"]))
            rb = rpc("tx", transaction=rec["hash"], binary=True)
            rec["meta"] = rb.get("meta")
            rec["ledger_blob_equal"] = str(rb.get("tx") or rb.get("tx_blob") or "").upper() == rec["blob"]
        else:
            rec.update(final="not in a validated ledger", validated=False, ledger_index=None)
        md.finish(rec)
        bl_done(rec)


def drill_ballots(a, off):
    drv = BallotDriver(a.driver)
    try:
        _drill_ballots(a, drv, off)
    finally:
        drv.close()
        LO_SECRET.clear()
        for d in LO_ARGDIR:
            shutil.rmtree(d, ignore_errors=True)


def _drill_ballots(a, drv, off):
    who_all = ("SI", "AV") if off else ("SI", "AV", "AW", "AX")
    for k in who_all:
        am_key(k, "secp256k1")
    made = {k: {"address": v["address"]} for k, v in ACCOUNTS.items()}
    md.fund(made, list(who_all))
    need(all(t["final"] == "tesSUCCESS" for t in TXS), "every funding applied")
    addr = {k: v["address"] for k, v in ACCOUNTS.items()}
    b = md.base
    notes = OUT["notes"]["ballots"] = {
        "accounts": {k: {"address": addr[k], "key_type": "secp256k1"} for k in who_all},
        "secrets": "every family seed in this process's memory; each lattice key a 32-byte seed drawn here, given to "
                   "pq_referee on standard input; the tally key and each option's randomness in the ballot driver's "
                   "memory only; never in a file or a record",
        "ballot_driver_sha256": md.sha256(open(a.driver, "rb").read())}

    def entry(**query):
        rr = rpc("ledger_entry", ledger_index="validated", **query)
        need("node" in rr, f"ledger_entry {query}")
        return rr["node"]

    def make_l(who, cmd, ttype, label=None, opts=(), **fields):
        tx = b(addr[who], ttype, **fields)
        tx.pop("Fee", None)
        rc, out = lo_call(label, cmd, SEED[who], KIND[who], json.dumps(tx), *opts)
        need(rc == 0 and out.get("tx_blob"), f"the referee made {cmd} for {who}: {str(out.get('error', ''))[:200]}")
        return out

    def go(step, who, ttype, wait=True, off_too=False, **fields):
        VL_SEEN["close_time"] = vl_close_time()
        return bl_submit(step, am_sign(who, b(addr[who], ttype, **fields), step), am_by(who), ["secp256k1"],
                         wait=wait, off=off_too)

    tally = drv.ask("K")
    notes["tally_public_key"] = tally
    iss = ballot = close = None
    no_ballot = hashlib.sha256(b"ballots drill: no ballot has this ID").hexdigest().upper()
    m = lambda x: entry(mptoken={"mpt_issuance_id": iss, "account": addr[x]})  # noqa: E731

    def cast_fields(who, seq, ballot_id, options=2, weight=1000):
        c = json.loads(drv.ask(f"V {options} 0 {weight} {vl_cast_ctx(addr[who], ballot_id, seq)}"))
        votes = [{"BallotOption": {"EncryptedVote": x, "AmountCommitment": y, "ZKProof": z}}
                 for x, y, z in zip(c["cts"], c["pcs"], c["links"])]
        return c, dict(BallotID=ballot_id, EncryptedVotes=votes, ZKProof=c["proof"], BlindingFactor=c["blinding"])

    def results(weights):
        return [{"BallotResult": {"BallotWeight": f"{w:X}"}} for w in weights]

    rows = BL_OFF_ROWS if off else BL_ROWS
    for step, _, e, _, op in rows:
        o = op["op"]
        who = op.get("who")
        if o == "issuance":
            seq1 = md.seq_of(addr["SI"])
            go(step, "SI", "MPTokenIssuanceCreate", Flags=0xE2)
            iss = f"{seq1:08X}" + account_id(addr["SI"]).hex().upper()
            notes["issuance"] = iss
        elif o == "authorize":
            go(step, who, "MPTokenAuthorize", MPTokenIssuanceID=iss)
        elif o == "fund":
            go(step, "SI", "Payment", Destination=addr[who], Amount={"mpt_issuance_id": iss, "value": str(op["amount"])})
        elif o == "issuer_key":
            for x in ("SI", "AV"):
                lo_key(x)
            VL_SEEN["close_time"] = vl_close_time()
            out = make_l("SI", "lattice-issuer-key", "MPTokenIssuanceSet", label="SI", MPTokenIssuanceID=iss)
            bl_submit(step, out, "secp256k1, our SDK; the lattice fields, proofs and fees by our SDK (pq_referee "
                      "lattice-*)", ["secp256k1"], prover=out.get("lattice"))
        elif o == "create":
            seq = md.seq_of(addr[who])
            key = vl_ballot_id(addr[who], seq)
            opened = vl_close_time()
            shut = opened - 60 if op.get("close_before_open") else opened + BL_WINDOW
            proof = drv.ask(f"S {key}")
            if op.get("short_proof"):
                proof = proof[:-2]
            mode = {"MPTokenIssuanceID": iss or ("00000001" + account_id(addr["SI"]).hex().upper())}
            if op.get("domain"):
                mode["DomainID"] = hashlib.sha256(b"ballots drill: a domain").hexdigest().upper()
            fields = dict(seq=seq, Fee=BL_FEE, **mode, Digest=hashlib.sha256(b"ballots drill: two options").hexdigest()
                          .upper(), OptionCount=2, TallyPublicKey=tally, OpenTime=opened, CloseTime=shut, ZKProof=proof)
            fields.update(op.get("set", {}))
            go(step, who, "BallotCreate", **fields)
            if op.get("the_ballot"):
                ballot, close = key, shut
                bl = entry(index=ballot)
                need(entry(mpt_issuance=iss).get("BallotID", "").upper() == ballot,
                     "the issuance names the ballot whose key the drill computed")
                notes["ballot"] = {"id": ballot, "open_time": opened, "close_time": close, "option_count": 2,
                                   "ledger_entry_type": bl.get("LedgerEntryType"), "entry_close_time": bl.get("CloseTime")}
        elif o == "vote_and_convert":
            need(vl_close_time() + 60 < close, f"{step}: well inside the voting window")
            seq = md.seq_of(addr["AV"])
            held = int(m("AV").get("MPTAmount", "0"))
            need(held == 1000, f"AV holds 1,000 before it votes: {held}")
            c, fields = cast_fields("AV", seq, ballot, weight=held)
            vote = am_sign("AV", b(addr["AV"], "BallotCastVote", seq=seq, Fee=BL_FEE, **fields), step)
            conv = make_l("AV", "lattice-convert", "ConfidentialMPTConvert", label="AV", opts=("--with-key",),
                          seq=seq + 1, MPTokenIssuanceID=iss, MPTAmount="500")
            VL_SEEN["close_time"] = vl_close_time()
            r4 = bl_submit(step, vote, am_by("AV"), ["secp256k1"], wait=False, off=True)
            r5 = bl_submit("B5", conv, "secp256k1, our SDK; the lattice fields, proofs and fees by our SDK (pq_referee "
                           "lattice-*)", ["secp256k1"], prover=conv.get("lattice"), wait=False, off=True)
            r5["sent_after_b4_s"] = round(r5.get("submitted_at", time.time()) - r4.get("submitted_at", time.time()), 3)
            bl_wait(r4)
            bl_wait(r5)
            mv = m("AV")
            notes["after_vote"] = {"VoteLockedAmount": mv.get("VoteLockedAmount"), "BallotID": mv.get("BallotID"),
                                   "MPTAmount": mv.get("MPTAmount"), "ballot_vote_count": entry(index=ballot).get(
                                       "VoteCount"), "range_proof_bytes": len(c["proof"]) // 2,
                                   "b4_ledger": r4.get("ledger_index"), "b5_ledger": r5.get("ledger_index")}
            need(str(mv.get("VoteLockedAmount")) == "1000" and str(mv.get("BallotID", "")).upper() == ballot,
                 f"xrpld locked 1,000 on AV's MPToken under the ballot: {notes['after_vote']}")
        elif o == "cast":
            if op.get("after_close"):
                t0 = time.time()
                while vl_close_time() < close + VL_PAST:
                    need(time.time() - t0 < BL_WINDOW + 300, "a validated ledger past the ballot's CloseTime")
                    time.sleep(5)
                notes["closed_wait_s"] = round(time.time() - t0, 1)
            elif close is not None and not off:
                need(vl_close_time() + 30 < close, f"{step}: inside the voting window")
            seq = md.seq_of(addr[who])
            target = no_ballot if op.get("no_ballot") or ballot is None else ballot
            _, fields = cast_fields(who, seq, target, weight=op.get("weight", 1000))
            fields["EncryptedVotes"] = fields["EncryptedVotes"] * op.get("repeat", 1)
            if op.get("short_vote"):
                ev = fields["EncryptedVotes"][0]["BallotOption"]
                ev["EncryptedVote"] = ev["EncryptedVote"][:-2]
            extra = {}
            if op.get("short_lls"):
                extra["LastLedgerSequence"] = md.validated_seq() + 4
            go(step, who, "BallotCastVote", seq=seq, Fee=op.get("fee", BL_FEE), **fields, **extra)
        elif o == "finalize":
            if close is not None and not op.get("proved") and step in ("B10",):
                need(vl_close_time() + 30 < close, f"{step}: inside the voting window")
            seq = md.seq_of(addr[who])
            target = ballot or no_ballot
            if op.get("proved"):
                bl = entry(index=ballot)
                cts = [x.get("BallotOption", x).get("EncryptedVote") for x in bl.get("EncryptedTally", [])]
                need(len(cts) == 2 and all(cts), f"{step}: the ballot's two tally ciphertexts")
                weights = [int(drv.ask(f"D {ct} 5000")) for ct in cts]
                notes["tally_decrypted"] = weights
                need(weights == [1000, 0], f"{step}: the tally decrypts to 1,000 and 0: {weights}")
                ctx = bl_finalize_ctx(addr[who], ballot, seq)
                proof = "".join(drv.ask(f"F {w} {ct} {ctx}") for w, ct in zip(weights, cts))
            else:
                weights = op["weights"]
                proof = hashlib.sha512(f"ballots drill {step}".encode()).hexdigest().upper() * 4
                proof = proof[:2 * op["proof_len"]]
            go(step, who, "BallotFinalize", seq=seq, Fee=BL_FEE, BallotID=target, Results=results(weights),
               ZKProof=proof)
            if op.get("proved"):
                bl = entry(index=ballot)
                notes["after_finalize"] = {k: bl.get(k) for k in ("Flags", "VoteCount", "Results")}
        elif o == "delete":
            if close is not None and step in ("B11", "B12", "B13"):
                need(vl_close_time() + 15 < close, f"{step}: inside the voting window")
            target = "00" * 32 if op.get("zero") else (ballot or no_ballot)
            go(step, who, "BallotDelete", BallotID=target)
    if not off:
        notes["end"] = {"ballot_after": rpc("ledger_entry", ledger_index="validated", index=ballot).get("error"),
                        "AV": {k: m("AV").get(k) for k in ("MPTAmount", "VoteLockedAmount", "BallotID")},
                        "validated_close_time": vl_close_time()}


def smoke_ballots(a):
    """Offline: the four types signed by the SDK and decoded back (the forgeries' shapes too); the driver's decryption
    and decryption proof on a cast's ciphertext; no network."""
    REF[0] = a.ref
    tx = lambda acct, tt, **kw: {"TransactionType": tt, "Account": acct, "Sequence": 5, "Fee": BL_FEE, "Flags": 0,  # noqa
                                 "NetworkID": NETWORK_ID, "LastLedgerSequence": 99, **kw}
    am_key("SI", "secp256k1")
    am_key("AV", "secp256k1")
    si, av = ACCOUNTS["SI"]["address"], ACCOUNTS["AV"]["address"]
    iss = f"{1:08X}" + account_id(si).hex().upper()
    drv = BallotDriver(a.driver)

    def back(label, t, check):
        s = am_sign(label, t, "smoke")
        r = tool("verify", s["tx_blob"])
        need(r.get("verify") is True and r.get("reencodes_to_same_blob") is True,
             f"the SDK verifies its {t['TransactionType']} and re-encodes it to the same blob")
        need(check(r["tx_json"]), f"{t['TransactionType']} decodes back: {json.dumps(r['tx_json'])[:300]}")
        return s

    try:
        tally = drv.ask("K")
        ballot = vl_ballot_id(si, 5)
        proof = drv.ask(f"S {ballot}")
        c = back("SI", tx(si, "BallotCreate", MPTokenIssuanceID=iss, Digest="AB" * 32, OptionCount=9,
                          TallyPublicKey=tally, OpenTime=1300, CloseTime=1000, ZKProof=proof[:-2], Flags=4,
                          DomainID="CD" * 32),
                 lambda d: d.get("OptionCount") == 9 and len(d.get("ZKProof", "")) == 126 and d.get("Flags") == 4
                 and d.get("DomainID", "").upper() == "CD" * 32)
        cast = json.loads(drv.ask(f"V 2 0 1000 {vl_cast_ctx(av, ballot, 5)}"))
        votes = [{"BallotOption": {"EncryptedVote": x, "AmountCommitment": y, "ZKProof": z}}
                 for x, y, z in zip(cast["cts"], cast["pcs"], cast["links"])]
        votes[0]["BallotOption"]["EncryptedVote"] = cast["cts"][0][:-2]
        v = back("AV", tx(av, "BallotCastVote", BallotID=ballot, EncryptedVotes=votes, ZKProof=cast["proof"],
                          BlindingFactor=cast["blinding"]),
                 lambda d: len(d["EncryptedVotes"][0]["BallotOption"]["EncryptedVote"]) == 130)
        got = int(drv.ask(f"D {cast['cts'][0]} 5000"))
        need(got == 1000, f"the driver decrypts option 0 of a 1,000 cast: {got}")
        need(int(drv.ask(f"D {cast['cts'][1]} 5000")) == 0, "the driver decrypts option 1 to 0")
        ctx = bl_finalize_ctx(si, ballot, 5)
        fp = drv.ask(f"F 1000 {cast['cts'][0]} {ctx}") + drv.ask(f"F 0 {cast['cts'][1]} {ctx}")
        need(len(fp) == 256, "two 64-byte decryption proofs, each verified by the driver")
        f = back("SI", tx(si, "BallotFinalize", BallotID=ballot,
                          Results=[{"BallotResult": {"BallotWeight": "3E8"}}, {"BallotResult": {"BallotWeight": "0"}}],
                          ZKProof=fp),
                 lambda d: [int(r["BallotResult"]["BallotWeight"], 16) for r in d["Results"]] == [1000, 0]
                 and len(d["ZKProof"]) == 256)
        z = back("SI", dict(tx(si, "BallotDelete", BallotID="00" * 32), Fee="20"),
                 lambda d: d.get("BallotID", "").upper() == "00" * 32)
        print(f"  BallotCreate {len(c['tx_blob']) // 2} B; BallotCastVote {len(v['tx_blob']) // 2} B; BallotFinalize "
              f"{len(f['tx_blob']) // 2} B; BallotDelete {len(z['tx_blob']) // 2} B; decrypt and decryption proofs ok",
              flush=True)
    finally:
        drv.close()
    print("SMOKE ballots: ok", flush=True)


# ---- Ballot options: votes on 3, 4 and 8 options (2026-12-17) ---------------------------------------------------------
# The engine doc docs/post-quantum/ballots-2026-12-17.md §7: can a ballot of 3 to 8 options be voted on in xrpld 5f17c29?
# The `bl` network (AlphaNet's 78 amendments). One issuance per ballot (one open ballot per issuance), the voter AV
# holding 1,000 of each; a ballot of 2 (the control), 3, 4 and 8 options; a vote of 1,000 on option 0 of each, built as
# xrpld's test helper builds a cast (src/test/jtx/Ballot.h makeBallotCast; the driver's X command), with the range
# proof's two checks recorded (mpt-crypto's verifier as xrpld calls it, and the library's own).
BO_NAME = {"bo": "ballot-options"}
BO_COUNTS = (2, 3, 4, 8)
BO_ROWS = [  # (id, what, expected (xrpld prelim, final, engine, prediction, known), op)
    *[(f"S{i + 1}", f"MPTokenIssuanceCreate by SI: the issuance of the {k}-option ballot", AM_OK,
       {"op": "issuance", "k": k}) for i, k in enumerate(BO_COUNTS)],
    *[(f"S{i + 5}", f"MPTokenAuthorize by AV of the {k}-option ballot's issuance", AM_OK, {"op": "authorize", "k": k})
      for i, k in enumerate(BO_COUNTS)],
    *[(f"S{i + 9}", f"Payment of 1,000 of that issuance from SI to AV ({k} options)", AM_OK, {"op": "fund", "k": k})
      for i, k in enumerate(BO_COUNTS)],
    *[(f"C{k}", f"BallotCreate by SI: {k} options on its own issuance, closing {BL_WINDOW} s later", bl_unk(SCHNORR),
       {"op": "create", "k": k}) for k in BO_COUNTS],
    ("V2", "BallotCastVote by AV: 1,000 on option 0 of 2 (the control), the range proof prove_agg over the 2 values as "
     "Ballot.h's rangeProof makes it (754 bytes)", bl_unk(RANGE), {"op": "vote", "k": 2}),
    ("V3", "BallotCastVote by AV: 1,000 on option 0 of 3. prove_agg refuses 3 values (Ballot.h's rangeProof would "
     "throw); the range proof is the 3 values padded with a zero to 4 (820 bytes, which the library's own verifier "
     "accepts over the 4 commitments)", ("tecBAD_PROOF", "tecBAD_PROOF", "Valid", f"unknown:{RANGE}", ""),
     {"op": "vote", "k": 3}),
    ("V4", "BallotCastVote by AV: 1,000 on option 0 of 4, exactly as Ballot.h's makeBallotCast builds it (prove_agg "
     "over the 4 values, 820 bytes, which the library's own verifier accepts)",
     ("tecBAD_PROOF", "tecBAD_PROOF", "Valid", f"unknown:{RANGE}", ""), {"op": "vote", "k": 4}),
    ("V8", "BallotCastVote by AV: 1,000 on option 0 of 8. prove_agg refuses 8 values (more than 4); the range proof is "
     "two 4-value proofs, each accepted by the library's own verifier (1,640 bytes)",
     ("tecBAD_PROOF", "tecBAD_PROOF", "Valid", f"unknown:{RANGE}", ""), {"op": "vote", "k": 8}),
]
BO_BY_ID = {r[0]: r for r in BO_ROWS}
# What the driver must report for each vote's range proof (else the drill stops before submitting it): made by
# prove_agg over all n values (1) or not (0); mpt_verify_aggregated_bulletproof over the n commitments, as xrpld calls
# it (0 accepts, -1 refuses); the library's own secp256k1_bulletproof_verify_agg (1 accepts).
BO_RANGE = {2: (1, 0, 1), 3: (0, -1, 1), 4: (1, -1, 1), 8: (0, -1, 1)}


def bo_table():
    """The engine doc ballots-2026-12-17.md §7: the expected answers, from BO_ROWS."""
    print("| Row | What | xrpld | engine | predicted |")
    print("|---|---|---|---|---|")
    for i, what, e, op in BO_ROWS:
        print(f"| {i} | {what} | {e[0]}{' → ' + e[1] if e[1] else ''} | `{e[2]}` | {e[3] or '—'} |")
    print(f"\n{len(BO_ROWS)} rows, after the fundings. The driver's range proof for each vote, before it is submitted "
          "(prove_agg over all n values; mpt_verify_aggregated_bulletproof over the n commitments, as xrpld calls it; "
          "the library's own verifier):")
    for k, (p, w, i) in BO_RANGE.items():
        print(f"- {k} options: prove_agg {'made it' if p else 'refused'}; xrpld's verifier call "
              f"{'accepts' if w == 0 else 'refuses'} ({w}); the library's own verifier {'accepts' if i else 'refuses'}")


def bo_submit(step, signed, signed_by, extra=None):
    i, what, e, op = BO_BY_ID[step]
    p, f, v, pred, k = e
    rec = submit(step, "ballot options", what, signed, signed_by, ["secp256k1"], p, f, v, known=k)
    got = rec["engine"].get("validated", {}).get("predicted")
    ok = lt_pred_ok(pred, got)
    rec.update(expected_predicted=pred, engine_predicted=got, predicted_as_expected=ok,
               match=bool(rec["match"] and ok), engine_close_time=VL_SEEN.get("close_time"),
               blob_bytes=len(signed["tx_blob"]) // 2, **(extra or {}))
    print(f"        {step:5} predicted {json.dumps(got)[:70]} {'ok' if ok else 'NOT AS EXPECTED'}", flush=True)
    md.save()
    return rec


def drill_ballot_options(a):
    drv = BallotDriver(a.driver)
    try:
        _drill_ballot_options(a, drv)
    finally:
        drv.close()


def _drill_ballot_options(a, drv):
    for k in ("SI", "AV"):
        am_key(k, "secp256k1")
    made = {k: {"address": v["address"]} for k, v in ACCOUNTS.items()}
    md.fund(made, ["SI", "AV"])
    need(all(t["final"] == "tesSUCCESS" for t in TXS), "every funding applied")
    addr = {k: v["address"] for k, v in ACCOUNTS.items()}
    b = md.base
    notes = OUT["notes"]["ballot_options"] = {
        "accounts": {k: {"address": addr[k], "key_type": "secp256k1"} for k in ("SI", "AV")},
        "secrets": "every family seed in this process's memory; the tally key and each option's randomness in the "
                   "ballot driver's memory only; never in a file or a record",
        "ballot_driver_sha256": md.sha256(open(a.driver, "rb").read()), "issuances": {}, "ballots": {}, "votes": {}}

    def entry(**query):
        rr = rpc("ledger_entry", ledger_index="validated", **query)
        need("node" in rr, f"ledger_entry {query}")
        return rr["node"]

    def go(step, who, ttype, extra=None, **fields):
        VL_SEEN["close_time"] = vl_close_time()
        return bo_submit(step, am_sign(who, b(addr[who], ttype, **fields), step), am_by(who), extra)

    tally = drv.ask("K")
    notes["tally_public_key"] = tally
    iss, ballot, close = {}, {}, {}
    for step, _, e, op in BO_ROWS:
        o, k = op["op"], op["k"]
        if o == "issuance":
            seq1 = md.seq_of(addr["SI"])
            go(step, "SI", "MPTokenIssuanceCreate", Flags=0x22)
            iss[k] = f"{seq1:08X}" + account_id(addr["SI"]).hex().upper()
            notes["issuances"][str(k)] = iss[k]
        elif o == "authorize":
            go(step, "AV", "MPTokenAuthorize", MPTokenIssuanceID=iss[k])
        elif o == "fund":
            go(step, "SI", "Payment", Destination=addr["AV"], Amount={"mpt_issuance_id": iss[k], "value": "1000"})
        elif o == "create":
            seq = md.seq_of(addr["SI"])
            ballot[k] = vl_ballot_id(addr["SI"], seq)
            opened = vl_close_time()
            close[k] = opened + BL_WINDOW
            go(step, "SI", "BallotCreate", seq=seq, Fee=BL_FEE, MPTokenIssuanceID=iss[k],
               Digest=hashlib.sha256(f"ballot options drill: {k} options".encode()).hexdigest().upper(), OptionCount=k,
               TallyPublicKey=tally, OpenTime=opened, CloseTime=close[k], ZKProof=drv.ask(f"S {ballot[k]}"))
            bl = entry(index=ballot[k])
            need(int(bl.get("OptionCount", 0)) == k and len(bl.get("EncryptedTally", [])) == k,
                 f"{step}: the ballot holds {k} options and {k} tally ciphertexts")
            notes["ballots"][str(k)] = {"id": ballot[k], "open_time": opened, "close_time": close[k],
                                        "option_count": bl.get("OptionCount"), "tally_len": len(bl["EncryptedTally"])}
        elif o == "vote":
            need(vl_close_time() + 60 < close[k], f"{step}: well inside the voting window")
            seq = md.seq_of(addr["AV"])
            held = int(entry(mptoken={"mpt_issuance_id": iss[k], "account": addr["AV"]}).get("MPTAmount", "0"))
            need(held == 1000, f"{step}: AV holds 1,000 of the issuance: {held}")
            cast = json.loads(drv.ask(f"X {k} 0 {held} {vl_cast_ctx(addr['AV'], ballot[k], seq)}"))
            rg = cast["range"]
            want = BO_RANGE[k]
            need((rg["prove_agg_m_n"], rg["mpt_verify_aggregated_bulletproof_m_n"],
                  rg["secp256k1_bulletproof_verify_agg"]) == want,
                 f"{step}: the range proof's checks are as §7 expects {want}: {rg}")
            votes = [{"BallotOption": {"EncryptedVote": x, "AmountCommitment": y, "ZKProof": z}}
                     for x, y, z in zip(cast["cts"], cast["pcs"], cast["links"])]
            rec = go(step, "AV", "BallotCastVote", seq=seq, Fee=BL_FEE, BallotID=ballot[k], EncryptedVotes=votes,
                     ZKProof=cast["proof"], BlindingFactor=cast["blinding"],
                     extra={"range_proof": dict(rg, made_by="the test-only ballot-proof-driver.c, X command")})
            m = entry(mptoken={"mpt_issuance_id": iss[k], "account": addr["AV"]})
            notes["votes"][str(k)] = {"result": rec["final"], "range": rg, "cast_bytes": rec["blob_bytes"],
                                      "VoteLockedAmount": m.get("VoteLockedAmount"),
                                      "ballot_vote_count": entry(index=ballot[k]).get("VoteCount")}


# ---- the run --------------------------------------------------------------------------------------------------------
# ---- GAP C: passkey signing by OUR SDK (2026-12-17) -----------------------------------------------------------------
# The engine doc docs/post-quantum/passkey-signing-2026-12-17.md §4: every P-256 signature made by our SDK (pq_referee
# built with pq,passkey: `sign-as … p256`, `passkey-sign`, `passkey-challenge` + `passkey-assemble`, `multisign`,
# `batch-signers`, `channel-claim`), on pk-on's network (Passkey and BatchV1_1 at genesis), through xrpld 5f17c29 and
# the engine's mempool check (pq_mempool_check from the L10b build, --signing-authority on). Two rows (F3, P3) use an
# outside authenticator: this driver, holding PA's key derived from its seed with python3 `cryptography`, signs the
# SDK's challenge with a high S. Before the first row the driver derives every P-256 key from its seed itself (xrpld's
# construction: the first SHA-512Half(seed ‖ n) that is a secp256k1 secret, used as the P-256 scalar) and compares.
PS_NAME = {"ps-on": "passkey-sdk"}
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
PS_OK = ("tesSUCCESS", "tesSUCCESS", "Valid", True)
PS_BAD = ("invalidTransaction", None, "Invalid", False)
PS_ROWS = [
    ("F1", "forgery of P1: its S made high (n − S) by the driver", PS_BAD),
    ("P1", "PA pays SB 5 XRP: plain P-256 `TxnSignature`, SDK `sign-as … p256`", PS_OK),
    ("F2", "forgery of P2: one byte of the `PasskeySignature`'s `Signature` flipped", PS_BAD),
    ("P2", "PA pays SB 5 XRP: passkey form, SDK `passkey-sign` (the SDK as authenticator)", PS_OK),
    ("F3", "P3's outside assertion, its high S as the authenticator gave it, put in by the driver", PS_BAD),
    ("P3", "PA pays SB 1 XRP: an outside authenticator signed the SDK's `passkey-challenge` with a high S; SDK "
     "`passkey-assemble` made it low", PS_OK),
    ("M1", "SignerListSet on SA: PA (P-256) and SB, quorum 2 (SDK `sign-as`, secp256k1)", PS_OK),
    ("M2", "SA pays SB 2 XRP, multi-signed by PA (P-256) and SB, SDK `multisign`", PS_OK),
    ("B1", "Batch by SB (all or nothing): SB pays PA 1 XRP, PA pays SB 1 XRP; PA's BatchSigner P-256, SDK "
     "`batch-signers`", PS_OK),
    ("C1", "PaymentChannelCreate SA → SB, 10 XRP, channel key PA's P-256 key", PS_OK),
    ("C3", "claim of C2 with the claim signature's S made high by the driver",
     ("temBAD_SIGNATURE", None, "Invalid:temBAD_SIGNATURE", False)),
    ("C2", "PaymentChannelClaim by SB of 1 XRP on C1's channel, the claim signed by PA's key, SDK `channel-claim … "
     "p256`", PS_OK),
    ("R1", "SetRegularKey: SA sets PR (a P-256 key with no account)", PS_OK),
    ("R2", "SA pays SB 1 XRP signed by PR, plain form (SA's regular key)", PS_OK),
    ("R3", "SA pays SB 1 XRP signed by PR, passkey form", PS_OK),
    ("R4", "SB pays SA 1 XRP signed by PR, passkey form (nothing to SB)",
     ("tefBAD_AUTH", None, "Invalid:tefBAD_AUTH", True)),
    ("L1", "PasskeyListSet on SB (secp256k1): Q's key", PS_OK),
    ("L2", "SB pays SA 1 XRP signed by Q, passkey form (SB's list holds Q)", PS_OK),
    ("L3", "SB pays SA 1 XRP signed by Q, plain form (a listed key, any form)", PS_OK),
    ("L4", "SA pays SB 1 XRP signed by Q, passkey form (SA has no list)",
     ("tefBAD_AUTH", None, "Invalid:tefBAD_AUTH", True)),
    ("D1", "SetRegularKey: PA sets SB's account, signed by PA's master key, passkey form", PS_OK),
    ("D2", "AccountSet asfDisableMaster on PA, signed by PA's master key, plain form", PS_OK),
    ("D3", "PA pays SB 1 XRP signed by PA's master key, passkey form (disabled)",
     ("tefMASTER_DISABLED", None, "Invalid:tefMASTER_DISABLED", True)),
    ("D4", "PA pays SB 1 XRP signed by SB's secp256k1 key (PA's regular key)", PS_OK),
]
PS_BY_ID = {r[0]: r for r in PS_ROWS}


def ps_table():
    """The engine doc passkey-signing-2026-12-17.md §4: the expected verdicts, from PS_ROWS."""
    print("| Row | What | xrpld | engine | SDK verify |")
    print("|---|---|---|---|---|")
    for i, what, e in PS_ROWS:
        print(f"| {i} | {what} | {e[0]}{' → ' + e[1] if e[1] else ''} | `{e[2]}` | {str(e[3]).lower()} |")


def p256_key_of_seed(seed_b58):
    """xrpld's generateKeyPair(KeyType::P256, seed), done here: the 16 seed bytes, the first SHA-512Half(seed ‖ n)
    (n = 0..127, 4 bytes big-endian) that is a secp256k1 secret, used as the P-256 scalar; None if it is not one."""
    hashes, ec, utils = pk_crypto()
    raw = md.b58decode(seed_b58)
    if len(raw) != 21 or raw[0] != 0x21:
        return None
    seed = raw[1:17]
    for n in range(128):
        k = int.from_bytes(sha512half(seed + n.to_bytes(4, "big")), "big")
        if 0 < k < SECP256K1_N:
            break
    else:
        return None
    if k >= P256_N:
        return None
    return ec.derive_private_key(k, ec.SECP256R1())


def make_p256(label):
    """A P-256 key from a fresh family seed (the SDK's), its public key checked against this driver's own derivation."""
    s = tool("uov-keygen")["seed"]
    k = tool("keys-as", s, "p256")
    mine = p256_key_of_seed(s)
    n = mine.public_key().public_numbers() if mine else None
    pk = ("F6" + n.x.to_bytes(32, "big").hex() + n.y.to_bytes(32, "big").hex()).upper() if n else None
    same = pk is not None and k.get("public_key", "").upper() == pk
    need(same and k.get("key_type") in ("p256", None), f"{label}: the SDK's P-256 key = this driver's derivation "
         "from the same seed (xrpld's construction)")
    SEED[label], KIND[label] = s, "p256"
    PK_KEYS[label] = mine
    PK_PUB[label] = pk
    OUT.setdefault("notes", {}).setdefault("key_check", {})[label] = {"public_key": pk, "sdk_equal": same}
    return md.keep(label, k, "p256")


def der_high_s(der_hex):
    """The same signature with S high (n − S): the forgery xrpld refuses (it requires S low)."""
    hashes, ec, utils = pk_crypto()
    r, s = utils.decode_dss_signature(bytes.fromhex(der_hex))
    need(s <= P256_N // 2, "the SDK's P-256 signature has a low S")
    return utils.encode_dss_signature(r, P256_N - s).hex().upper()


def ps_sdk_verify(step, signed):
    """The SDK's own `verify` of the blob (decode, verify_transaction)."""
    rc, v = tool_raw("verify", signed["tx_blob"])
    return v.get("verify") if isinstance(v, dict) else None


def ps_submit(step, signed, signed_by, algorithms, sdk_verify=None, **kw):
    """Submit a GAP C row; its SDK verify (the blob's, or `sdk_verify` given) joins the comparison."""
    what, e = PS_BY_ID[step][1], PS_BY_ID[step][2]
    group = {"P": "P-256 payment", "F": "forgery", "M": "multi-sign", "B": "batch", "C": "channel",
             "R": "regular key", "L": "PasskeyList", "D": "disabled master"}[step[0]]
    got = ps_sdk_verify(step, signed) if sdk_verify is None else sdk_verify
    rec = submit(step, group, what, signed, signed_by, algorithms, e[0], e[1], e[2], **kw)
    ok = got is e[3]
    rec.update(sdk_verify=got, expected_sdk_verify=e[3], sdk_verify_as_expected=ok, match=bool(rec["match"] and ok))
    print(f"        {step:5} SDK verify {got} {'ok' if ok else 'NOT AS EXPECTED'}", flush=True)
    md.save()
    return rec


def drill_passkey_sdk(a):
    """GAP C: PS_ROWS, every P-256 signature made by our SDK."""
    b = md.base
    made = make([("SA", "secp256k1"), ("SB", "secp256k1")])
    made["PA"] = make_p256("PA")
    pr, q = make_p256("PR"), make_p256("Q")          # no account of their own
    md.fund(made, ["SA", "SB", "PA"])
    addr = {k: v["address"] for k, v in ACCOUNTS.items()}
    import hashlib
    cred = {k: hashlib.sha256(bytes.fromhex(PK_PUB[k])).digest()[:16].hex().upper() for k in ("PA", "PR", "Q")}
    OUT["notes"]["passkeys"] = {
        k: {"public_key": PK_PUB[k], "passkey_id (the SDK's default: SHA-256 of the key, first 16 bytes)": cred[k],
            "address": addr.get(k) or {"PR": pr, "Q": q}[k]["address"]} for k in ("PA", "PR", "Q")}
    OUT["notes"]["authenticator"] = {
        "sdk": "pq_referee passkey-sign: rp id wallet.example, origin https://wallet.example, flags 05 (UP|UV), "
               "counter 1",
        "outside (F3, P3)": "this driver: python3 cryptography (OpenSSL), PA's key derived from its seed, S made "
                            "high on purpose; the same rp id, origin and flags"}
    sdk = "our SDK `{}` (P-256)"
    alg = ["P-256"]

    def pay(src, dst, xrp, **f):
        return b(addr[src], "Payment", Destination=addr[dst], Amount=str(xrp * XRP), **f)

    def ps_sign(label, tx):
        s = tool("passkey-sign", SEED[label], json.dumps(tx))
        need(s.get("verify") is True and "PasskeySignature" in s["tx_json"] and "TxnSignature" not in s["tx_json"],
             f"the SDK's passkey-sign by {label}: a PasskeySignature, no TxnSignature, and the SDK verifies it")
        pks = s["tx_json"]["PasskeySignature"]
        cdj = json.loads(bytes.fromhex(pks["ClientDataJSON"]))
        need(cdj.get("challenge") == b64url(stx_data(s["tx_json"])) and cdj.get("type") == "webauthn.get"
             and p256_verifies(PK_PUB[label], bytes.fromhex(pks["AuthenticatorData"])
                               + hashlib.sha256(bytes.fromhex(pks["ClientDataJSON"])).digest(),
                               bytes.fromhex(pks["Signature"])),
             f"{label}'s passkey signature checks here (challenge = base64url of the whole signing data; OpenSSL)")
        return s

    def plain(label, tx):
        s = tool("sign-as", SEED[label], "p256", json.dumps(tx))
        need(p256_verifies(PK_PUB[label], stx_data(s["tx_json"]), bytes.fromhex(s["tx_json"]["TxnSignature"])),
             f"{label}'s plain P-256 signature verifies here (OpenSSL)")
        return s

    # P and F: the master key, plain then passkey, then an outside authenticator
    p1 = plain("PA", pay("PA", "SB", 5))
    f1 = signed_of(dict(p1["tx_json"], TxnSignature=der_high_s(p1["tx_json"]["TxnSignature"])))
    ps_submit("F1", f1, sdk.format("sign-as … p256") + ", then S made high by this driver", alg)
    ps_submit("P1", p1, sdk.format("sign-as … p256"), alg)
    p2 = ps_sign("PA", pay("PA", "SB", 5))
    pks = dict(p2["tx_json"]["PasskeySignature"])
    sig = bytearray.fromhex(pks["Signature"])
    sig[10] ^= 1
    f2 = signed_of(dict(p2["tx_json"], PasskeySignature=dict(pks, Signature=sig.hex().upper())))
    ps_submit("F2", f2, sdk.format("passkey-sign") + ", then one byte flipped by this driver", alg)
    ps_submit("P2", p2, sdk.format("passkey-sign"), alg)
    ch = tool("passkey-challenge", PK_PUB["PA"], json.dumps(pay("PA", "SB", 1)))
    need(bytes.fromhex(ch["signing_data"]) == stx_data(ch["tx_json"]) and ch["challenge"] == b64url(stx_data(
        ch["tx_json"])), "passkey-challenge: the signing data and challenge are this driver's (STX\\0 ‖ fields)")
    cdj = client_data(ch["challenge"])
    ad, high = assertion("PA", cdj, high_s=True)
    r_, s_ = pk_crypto()[2].decode_dss_signature(high)
    need(s_ > P256_N // 2, "the outside authenticator's signature has a high S")
    f3 = signed_of(dict(ch["tx_json"], PasskeySignature={
        "PasskeyID": cred["PA"], "AuthenticatorData": ad.hex().upper(), "ClientDataJSON": cdj.hex().upper(),
        "Signature": high.hex().upper()}))
    p3 = tool("passkey-assemble", json.dumps(ch["tx_json"]), cred["PA"], ad.hex(), cdj.hex(), high.hex())
    low = bytes.fromhex(p3["tx_json"]["PasskeySignature"]["Signature"])
    r2, s2 = pk_crypto()[2].decode_dss_signature(low)
    need(p3.get("s_was_high") is True and r2 == r_ and s2 == P256_N - s_ and p3.get("verify") is True,
         "passkey-assemble: s_was_high, the same r, S made n − S, and the SDK verifies it")
    outside = "an outside authenticator (this driver, OpenSSL, S high) over the SDK's `passkey-challenge`"
    ps_submit("F3", f3, outside + "; put in unchanged by this driver", alg)
    ps_submit("P3", p3, outside + "; our SDK `passkey-assemble` made S low", alg)

    # M. a P-256 multi-signer
    s = tool("sign-as", SEED["SA"], "secp256k1", json.dumps(b(addr["SA"], "SignerListSet", SignerQuorum=2,
             SignerEntries=[{"SignerEntry": {"Account": addr[x], "SignerWeight": 1}} for x in ("PA", "SB")])))
    ps_submit("M1", s, "secp256k1, our SDK `sign-as`", ["secp256k1"])
    ms = tool("multisign", json.dumps(b(addr["SA"], "Payment", n_sig=3, Destination=addr["SB"],
                                        Amount=str(2 * XRP))),
              f"{SEED['PA']}:p256:key", f"{SEED['SB']}:secp256k1:key")
    pa_sig = next(e["Signer"] for e in ms["tx_json"]["Signers"] if e["Signer"]["Account"] == addr["PA"])
    need(pa_sig["SigningPubKey"].upper() == PK_PUB["PA"] and p256_verifies(
        PK_PUB["PA"], smt_data(ms["tx_json"], addr["PA"]), bytes.fromhex(pa_sig["TxnSignature"])),
         "M2: PA's Signer (SDK) verifies here over SMT\\0 ‖ fields ‖ PA's account (OpenSSL)")
    ps_submit("M2", ms, "our SDK `multisign`: PA P-256, SB secp256k1", ["P-256", "secp256k1"])

    # B. a P-256 BatchSigner
    seq_sb, seq_pa = md.seq_of(addr["SB"]), md.seq_of(addr["PA"])
    bt = b(addr["SB"], "Batch", seq=seq_sb, Flags=TF_ALL_OR_NOTHING, Fee=str(100),
           RawTransactions=[inner(addr, "SB", seq_sb + 1, "PA", 1), inner(addr, "PA", seq_pa, "SB", 1)])
    chk = tool("batch-signers", json.dumps(bt), f"{SEED['PA']}:p256:{addr['PA']}:key")
    bs = chk["tx_json"]["BatchSigners"]
    need(len(bs) == 1 and p256_verifies(PK_PUB["PA"], batch_data(bt, addr["PA"]),
                                        bytes.fromhex(bs[0]["BatchSigner"]["TxnSignature"])),
         "B1: PA's BatchSigner (SDK) verifies here over BCH\\0 ‖ batch ‖ PA's account (OpenSSL)")
    outer = tool("sign-as", SEED["SB"], "secp256k1", json.dumps(bt))["tx_json"]
    b1 = signed_of(dict(outer, BatchSigners=bs))
    b1["inner_transactions"] = [{"tx_blob": enc(r["RawTransaction"]).hex().upper(),
                                 "hash": md.txid(enc(r["RawTransaction"]).hex())} for r in bt["RawTransactions"]]
    r = ps_submit("B1", b1, "secp256k1 outer and P-256 BatchSigner, our SDK (`sign-as`, `batch-signers`)",
                  ["secp256k1", "P-256"])
    if r["final"] == "tesSUCCESS":
        md.inner_rows(r, b1, ["SB pays PA 1 XRP", "PA pays SB 1 XRP"])

    # C. a P-256 channel key, the claim signed by the SDK
    c1 = ps_submit("C1", tool("sign-as", SEED["SA"], "secp256k1", json.dumps(b(
        addr["SA"], "PaymentChannelCreate", Destination=addr["SB"], Amount=str(10 * XRP), SettleDelay=3600,
        PublicKey=PK_PUB["PA"]))), "secp256k1, our SDK `sign-as`", ["secp256k1", "P-256"])
    need(c1["final"] == "tesSUCCESS", "C1 made the channel")
    chan = channel_of(c1)
    cl = tool("channel-claim", SEED["PA"], "p256", chan, str(XRP))
    need(cl["public_key"].upper() == PK_PUB["PA"] and p256_verifies(
        PK_PUB["PA"], b"CLM\0" + bytes.fromhex(chan) + XRP.to_bytes(8, "big"), bytes.fromhex(cl["signature"])),
         "C2: the SDK's claim signature verifies here over CLM\\0 ‖ channel ‖ drops (OpenSSL)")
    for step, sig in (("C3", der_high_s(cl["signature"])), ("C2", cl["signature"].upper())):
        rc, v = tool_raw("claim-verify", chan, str(XRP), sig, PK_PUB["PA"])
        s = tool("sign-as", SEED["SB"], "secp256k1", json.dumps(b(
            addr["SB"], "PaymentChannelClaim", Channel=chan, Balance=str(XRP), Amount=str(XRP), Signature=sig,
            PublicKey=PK_PUB["PA"])))
        rec = ps_submit(step, s, "secp256k1 (our SDK `sign-as`); the claim signature P-256, our SDK `channel-claim`"
                        + (", then S made high by this driver" if step == "C3" else ""), ["secp256k1", "P-256"],
                        sdk_verify=v.get("verify") if isinstance(v, dict) else None)
        rec["sdk_verify_of"] = "claim-verify of the claim signature"
        rec["sdk_verify_of_the_transaction"] = ps_sdk_verify(step, s)
        md.save()

    # R. a P-256 regular key
    s = tool("sign-as", SEED["SA"], "secp256k1", json.dumps(b(addr["SA"], "SetRegularKey",
                                                               RegularKey=pr["address"])))
    ps_submit("R1", s, "secp256k1, our SDK `sign-as`", ["secp256k1"])
    ps_submit("R2", plain("PR", pay("SA", "SB", 1)), sdk.format("sign-as … p256") + " (PR)", alg)
    ps_submit("R3", ps_sign("PR", pay("SA", "SB", 1)), sdk.format("passkey-sign") + " (PR)", alg)
    ps_submit("R4", ps_sign("PR", pay("SB", "SA", 1)), sdk.format("passkey-sign") + " (PR)", alg)

    # L. a PasskeyList
    s = tool("sign-as", SEED["SB"], "secp256k1", json.dumps(b(addr["SB"], "PasskeyListSet", Passkeys=[
        {"Passkey": {"PasskeyID": cred["Q"], "PublicKey": PK_PUB["Q"]}}])))
    ps_submit("L1", s, "secp256k1, our SDK `sign-as`", ["secp256k1", "P-256"])
    ps_submit("L2", ps_sign("Q", pay("SB", "SA", 1)), sdk.format("passkey-sign") + " (Q)", alg)
    ps_submit("L3", plain("Q", pay("SB", "SA", 1)), sdk.format("sign-as … p256") + " (Q)", alg)
    ps_submit("L4", ps_sign("Q", pay("SA", "SB", 1)), sdk.format("passkey-sign") + " (Q)", alg)

    # D. PA's master key disabled
    ps_submit("D1", ps_sign("PA", b(addr["PA"], "SetRegularKey", RegularKey=addr["SB"])),
              sdk.format("passkey-sign") + " (PA)", alg)
    ps_submit("D2", plain("PA", b(addr["PA"], "AccountSet", SetFlag=4)), sdk.format("sign-as … p256") + " (PA)", alg)
    ps_submit("D3", ps_sign("PA", pay("PA", "SB", 1)), sdk.format("passkey-sign") + " (PA)", alg)
    ps_submit("D4", tool("sign-as", SEED["SB"], "secp256k1", json.dumps(pay("PA", "SB", 1))),
              "secp256k1 (SB's key, PA's regular key), our SDK `sign-as`", ["secp256k1"])


def smoke_passkey_sdk(a):
    """Offline: the key check and every SDK command the GAP C rows use, against this driver's own checks."""
    REF[0] = a.ref
    import hashlib
    import tempfile
    KEYDIR[0] = tempfile.mkdtemp(prefix="ps-smoke-")
    make([("SA", "secp256k1"), ("SB", "secp256k1")])
    make_p256("PA")
    ad = {k: v["address"] for k, v in ACCOUNTS.items()}
    tx = lambda src, ttype="Payment", n=1, **f: dict({"TransactionType": ttype, "Account": ad[src], "Sequence": 5,  # noqa
                                                      "Fee": str(20 * n), "Flags": 0, "NetworkID": NETWORK_ID,
                                                      "LastLedgerSequence": 99}, **f)
    s = tool("sign-as", SEED["PA"], "p256", json.dumps(tx("PA", Destination=ad["SB"], Amount="1")))
    need(p256_verifies(PK_PUB["PA"], stx_data(s["tx_json"]), bytes.fromhex(s["tx_json"]["TxnSignature"])),
         "smoke: sign-as p256")
    rc, v = tool_raw("verify", s["tx_blob"])
    need(v.get("verify") is True, "smoke: the SDK verifies its plain P-256 signature")
    f = signed_of(dict(s["tx_json"], TxnSignature=der_high_s(s["tx_json"]["TxnSignature"])))
    rc, v = tool_raw("verify", f["tx_blob"])
    need(v.get("verify") is False, "smoke: the SDK refuses S high")
    g = tool("passkey-sign", SEED["PA"], json.dumps(tx("PA", Destination=ad["SB"], Amount="2")))
    pks = g["tx_json"]["PasskeySignature"]
    need(g.get("verify") is True and p256_verifies(PK_PUB["PA"], bytes.fromhex(pks["AuthenticatorData"]) + hashlib.sha256(
        bytes.fromhex(pks["ClientDataJSON"])).digest(), bytes.fromhex(pks["Signature"])), "smoke: passkey-sign")
    ch = tool("passkey-challenge", PK_PUB["PA"], json.dumps(tx("PA", Destination=ad["SB"], Amount="3")))
    need(bytes.fromhex(ch["signing_data"]) == stx_data(ch["tx_json"]), "smoke: passkey-challenge")
    cdj = client_data(ch["challenge"])
    adata, high = assertion("PA", cdj, high_s=True)
    p3 = tool("passkey-assemble", json.dumps(ch["tx_json"]), "AB" * 16, adata.hex(), cdj.hex(), high.hex())
    need(p3.get("s_was_high") is True and p3.get("verify") is True, "smoke: passkey-assemble")
    ms = tool("multisign", json.dumps(tx("SA", n=3, Destination=ad["SB"], Amount="1")), f"{SEED['PA']}:p256:key",
              f"{SEED['SB']}:secp256k1:key")
    e = next(x["Signer"] for x in ms["tx_json"]["Signers"] if x["Signer"]["Account"] == ad["PA"])
    need(p256_verifies(PK_PUB["PA"], smt_data(ms["tx_json"], ad["PA"]), bytes.fromhex(e["TxnSignature"])),
         "smoke: multisign p256")
    bt = tx("SB", "Batch", Fee="100", Flags=TF_ALL_OR_NOTHING,
            RawTransactions=[inner(ad, "SB", 6, "PA", 1), inner(ad, "PA", 1, "SB", 1)])
    bs = tool("batch-signers", json.dumps(bt), f"{SEED['PA']}:p256:{ad['PA']}:key")["tx_json"]["BatchSigners"]
    need(p256_verifies(PK_PUB["PA"], batch_data(bt, ad["PA"]), bytes.fromhex(bs[0]["BatchSigner"]["TxnSignature"])),
         "smoke: batch-signers p256")
    chan = "AB" * 32
    cl = tool("channel-claim", SEED["PA"], "p256", chan, str(XRP))
    need(p256_verifies(PK_PUB["PA"], b"CLM\0" + bytes.fromhex(chan) + XRP.to_bytes(8, "big"),
                       bytes.fromhex(cl["signature"])), "smoke: channel-claim p256")
    rc, v = tool_raw("claim-verify", chan, str(XRP), der_high_s(cl["signature"]), PK_PUB["PA"])
    need(v.get("verify") is False, "smoke: claim-verify refuses S high")
    print("smoke-passkey-sdk: all ok")


def run(a):
    REF[0] = a.ref
    KEYDIR[0] = a.keys
    os.makedirs(a.out, exist_ok=True)
    os.makedirs(a.keys, mode=0o700, exist_ok=True)
    os.chmod(a.keys, 0o700)
    env = dict(os.environ, XRPL_PQ_PROFILE="alphanet")
    for v in list(env):
        if v.startswith("XRPL_FEATURE_"):
            env.pop(v)
    errlog = open(os.path.join(a.out, "engine-checker.stderr.log"), "w")
    CHECKER[0] = subprocess.Popen([a.check, "--rpc", md.RPC, "--network-id", str(NETWORK_ID), "--profile", "alphanet",
                                   *(["--signing-authority", "on"] if a.mode in SA_NETS or a.mode in OL_NETS
                                     or a.mode in AM_NAME or a.mode in PS_NAME or a.mode in VL_NAME
                                     or a.mode in BL_NAME or a.mode in BO_NAME else []),
                                   *(["--in-flight", "overlay" if a.mode in ("ol-b", "am", "am-lether", "vl", "bl",
                                                                             "bl-off", "bo") else "on"]
                                     if a.mode in OL_NETS or a.mode in AM_NAME or a.mode in VL_NAME or a.mode in BL_NAME
                                     or a.mode in BO_NAME else [])],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errlog, text=True, env=env)
    if a.mode == "ol-b":
        ol_use_b()
    if a.mode in OL_NETS or a.mode == "bl":
        # L9: the same build without the in-flight record, for each row's "without the record" column.
        errlog2 = open(os.path.join(a.out, "engine-checker-off.stderr.log"), "w")
        CHECKER_OFF[0] = subprocess.Popen([a.check, "--rpc", md.RPC, "--network-id", str(NETWORK_ID), "--profile",
                                           "alphanet", "--signing-authority", "on", "--in-flight", "off"],
                                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errlog2, text=True,
                                          env=env)
    si = rpc("server_info")["info"]
    vl_ = rpc("server_state")["state"].get("validated_ledger", {})
    allf = rpc("feature").get("features", {})
    feats = {v.get("name"): bool(v.get("enabled")) for v in allf.values()
             if v.get("name") in THREE + OTHERS + KT_GATES + tuple(LT_NETS["lt-on"])}
    # The SDK's numbers against this server's own definitions (as the AlphaNet drills check them).
    sd = rpc("server_definitions")
    path = os.path.join(a.out, "server_definitions.json")
    json.dump(sd, open(path, "w"))
    dd = tool("uov-defs", "@" + path)
    lt = a.mode in LT_NETS
    lp = a.mode in LP_NETS
    lo = a.mode in LO_NETS
    lc = a.mode in LC_NETS
    sa = a.mode in SA_NETS
    ol = a.mode in OL_NETS
    am = a.mode in AM_NAME
    ps = a.mode in PS_NAME
    vl = a.mode in VL_NAME
    bl = a.mode in BL_NAME
    bo = a.mode in BO_NAME
    nets = {"Passkey": True, "BatchV1_1": True} if ps else \
        {"(AlphaNet's enabled amendments less the two obsolete in 5f17c29, and less ConfidentialVoting)": True} \
        if a.mode == "bl-off" else \
        {"(AlphaNet's enabled amendments less the two obsolete in 5f17c29)": True} if am or vl or bl or bo else OL_NETS[a.mode] if ol else SA_NETS[a.mode] if sa else LC_NETS[a.mode] if lc else LO_NETS[a.mode] if lo else LP_NETS[a.mode] if lp else LT_NETS.get(a.mode)
    name = BO_NAME[a.mode] if bo else BL_NAME[a.mode] if bl else VL_NAME[a.mode] if vl else PS_NAME[a.mode] if ps else AM_NAME[a.mode] if am else OL_NAME[a.mode] if ol else SA_NAME[a.mode] if sa else LC_NAME[a.mode] if lc else LO_NAME[a.mode] if lo else LP_NAME[a.mode] if lp else LT_NAME[a.mode] if lt else f"{a.name}" if a.mode == "on" else f"{a.name}-off" if a.mode == "off" else \
        f"{a.name}-{a.mode[3:]}"
    kt = a.mode.startswith("kt-")
    pk = a.mode.startswith("pk-")
    OUT.update(path=os.path.join(a.out, f"drill-transactions-{a.date}-{name}.json"), head={
        "what": ("GAP C, passkey signing by our SDK: every P-256 signature made by OUR SDK (pq_referee built with "
                 "pq,passkey: sign-as p256, passkey-sign, passkey-challenge with passkey-assemble, multisign, "
                 "batch-signers, channel-claim) as a master key (plain and passkey), a multi-signer, a BatchSigner, a "
                 "channel key, a regular key, a PasskeyList key and a disabled master; an outside authenticator's high "
                 "S made low by the SDK; forgeries; through XRPLF's xrpld 5f17c29 (AlphaNet's build, built here) and "
                 "our engine's mempool check (pq_mempool_check from the L10b build, --signing-authority on), verdict "
                 "by verdict, with the SDK's own verify of each; each P-256 key checked against this driver's own "
                 "derivation from its seed; every seed in the drill's memory; the expected answers are the engine doc "
                 "docs/post-quantum/passkey-signing-2026-12-17.md §4, committed before the run" if ps else
                 "the L9 drill: the open ledger, back to back. Pairs of dependent transactions (SetRegularKey then "
                 "one signed by the new key; the master key disabled, then master-signed; enabled again, then "
                 "master-signed; SignerListSet then multi-signed; two confidential Sends in a row; MergeInbox then a "
                 "Send; CredentialAccept then a Send with it), the second made and submitted before the first is in a "
                 "validated ledger, through XRPLF's xrpld 5f17c29 (AlphaNet's build, built here) and our engine's "
                 "mempool check (pq_mempool_check built from the L9 code, --signing-authority on --in-flight on: the "
                 "validated ledger plus what the engine judged that no validated ledger holds yet), with the same "
                 "check without the in-flight record and against xrpld's open ledger beside it; proofs by OUR SDK's "
                 "prover (pq_referee lattice-*); every seed in the drill's memory; the expected answers are the engine "
                 "doc docs/post-quantum/open-ledger-2026-12-15.md §6, written before the run" if ol else
                 "the L8 drill: who may sign (xrpld 5f17c29's checkSingleSign and checkMultiSign): a secp256k1 and an "
                 "ML-DSA-65 regular key, a disabled master key, a random key, multi-signing at, below and outside the "
                 "SignerList's quorum, and confidential MPT transactions (ConfidentialTransferLattice) signed by a "
                 "regular key, proofs by OUR SDK's prover (pq_referee lattice-*), through XRPLF's xrpld 5f17c29 "
                 "(AlphaNet's build, built here) and our engine's mempool check (pq_mempool_check built from the L8 "
                 "code, --signing-authority on), verdict by verdict; every seed in the drill's memory; the expected "
                 "answers are the engine doc docs/post-quantum/signing-authority-2026-12-15.md §4, committed before "
                 "the run" if sa else
                 "the Lether L7 drill: a confidential Send's CredentialIDs (ConfidentialTransferLattice) as xrpld judges "
                 "them (credentials::valid, checkDepositPreauth by account or by the credentials' sorted (Issuer, "
                 "CredentialType), the proof, doApply's expired-credential cleanup), every proof made by OUR SDK's "
                 "prover through pq_referee lattice-*, through XRPLF's xrpld 5f17c29 (AlphaNet's build, built here) and "
                 "our engine's mempool check (pq_mempool_check built from the L7 code), verdict by verdict; lattice "
                 "secrets only in the drill's memory and on the referee's standard input; the expected answers are the "
                 "engine doc docs/post-quantum/lether-l4-2026-12-15.md §9, committed before the run" if lc else
                 "the Lether L6 drill: L4's confidential MPT transactions (ConfidentialTransferLattice) with every "
                 "lattice proof made by OUR SDK's prover (halcyon-xrpl-lattice prove, Rust) through pq_referee's "
                 "lattice-* commands, which read the ledger entries, build the statement and context as xrpld does, "
                 "prove, fill the fee and sign; L4's forgeries of them; and edge rows (amounts 0, 1, 2^32 - 1, the "
                 "whole balance, a large mirror), through XRPLF's xrpld 5f17c29 (AlphaNet's build, built here) and our "
                 "engine's mempool check (pq_mempool_check at L4, unchanged), verdict by verdict; lattice secrets only "
                 "in the drill's memory and on the referee's standard input; the expected answers are the engine doc "
                 "docs/post-quantum/lether-l4-2026-12-15.md §7, committed before the run" if lo else
                 "the Lether L4 drill: confidential MPT transactions (ConfidentialTransferLattice) with GENUINE lattice "
                 "proofs made by XRPLF's C prover (XRPLF/lether e873392) through a test-only driver, and forgeries of "
                 "them (flipped bytes, wrong contexts, stale versions, swapped parts, another account's proof), with the "
                 "rows L2 could not reach (DepositAuth with and without preauthorization or credentials, the "
                 "ConfidentialAdds counter to 23 and past it, the confidential supply limit, tecDUPLICATE, insufficient "
                 "funds), through XRPLF's xrpld 5f17c29 (AlphaNet's build, built here) and through our engine's mempool "
                 "check (pq_mempool_check, which now verifies the proofs, with its predicted result and verify time), "
                 "verdict by verdict; no secret leaves the driver; the expected answers are the engine doc "
                 "docs/post-quantum/lether-l4-2026-12-15.md §5, committed before the run" if lp else
                 "the Lether L2 drill: the confidential MPT transactions (ConfidentialTransferLattice) that fail or "
                 "apply before any proof is verified (the template, the gates, each type's preflight with the lattice "
                 "encodings, the fee floor, and preclaim up to the issuer key), through XRPLF's xrpld 5f17c29 "
                 "(AlphaNet's build, built here) and through our engine's mempool check (pq_mempool_check, with its "
                 "predicted result), verdict by verdict; junk proofs, no secret; the expected answers are the engine "
                 "doc docs/post-quantum/lether-l2-2026-12-14.md §7, committed before the run" if lt else
                 "the Passkey drill: P-256 keys and passkey (WebAuthn) signatures in every place xrpld checks one "
                 "(a single signature, plain or passkey; forgeries; PasskeyListSet and what a list grants; a multi-"
                 "signer; a BatchSigner; a channel claim), through XRPLF's xrpld 5f17c29 (AlphaNet's build, built "
                 "here) and through our engine's mempool check (pq_mempool_check), verdict by verdict; this driver is "
                 "the authenticator (software P-256 keys); the expected answers are the engine doc "
                 "docs/post-quantum/passkey-2026-12-14.md §8, committed before the run" if pk else
                 "the key-type drill (open question Q4): every key type as a channel's PublicKey (create, claim) and as an "
                 "AccountSet MessageKey, through XRPLF's xrpld 5f17c29 (AlphaNet's build, built here) and through our "
                 "engine's mempool check (pq_mempool_check), verdict by verdict; the expected answers are the engine "
                 "doc's §10.5, committed before the run" if kt else
                 "the three-algorithm drill: ML-DSA-65, SLH-DSA-SHA2-128s and SHRINCS transactions through XRPLF's "
                 "xrpld 5f17c29 (AlphaNet's build, built here) and through our engine's mempool check "
                 "(pq_mempool_check), verdict by verdict; the expected answers are the engine doc's §9.1, committed "
                 "before the run"),
        "mode": name, "network_id": NETWORK_ID, "numbering": "AlphaNet",
        "label": (f"private network of xrpld 5f17c29, classic validators, "
                  f"{', '.join(k + (' on' if v else ' off') for k, v in nets.items())} "
                  f"(off: vetoed, or ConfidentialMPTKeyRotation Supported::No): xrpld vs the engine's mempool"
                  if lt or lp or lo or lc or sa or ol or am or vl or bl or bo else
                  "private network of xrpld 5f17c29, classic validators, Passkey and BatchV1_1 on at genesis (pk-on's "
                  "network): xrpld vs the engine's mempool (--signing-authority on), every P-256 signature by our SDK"
                  if ps else
                  "private network of xrpld 5f17c29, the three amendments on: xrpld vs the engine's mempool"
                  if a.mode == "on" else
                  "private network of xrpld 5f17c29, the three amendments off: xrpld vs the engine's mempool"
                  if a.mode == "off" else
                  f"private network of xrpld 5f17c29, classic validators, Passkey "
                  f"{'on' if a.mode == 'pk-on' else 'off (vetoed)'}, BatchV1_1 on: xrpld vs the engine's mempool"
                  if pk else
                  f"private network of xrpld 5f17c29, classic validators, key-type amendments on: "
                  f"{', '.join(KT_NETS[a.mode]) or 'none'}: xrpld vs the engine's mempool"),
        "when": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "mapping": [{"xrpld": x, "engine": y} for x, y in md.MAPPING],
        "fees": {k: vl_.get(k) for k in ("base_fee", "reserve_base", "reserve_inc")},
        "server_definitions": {"hash": sd.get("hash"), **{k: dd.get(k) for k in (
            "sdk_reads_it", "sdk_hash", "sdk_profile", "whole_hash_equal", "post_quantum_equal")}},
        "pq_referee_sha256": md.sha256(open(a.ref, "rb").read()),
        "pq_mempool_check_sha256": md.sha256(open(a.check, "rb").read())})
    OUT["notes"] = {"server_info_start": {"n1": {"build_version": si.get("build_version"),
                                                 "server_state": si.get("server_state"),
                                                 "validated_ledger": vl_.get("seq")}},
                    "features": feats}
    print(f"== three-algorithm drill ({a.mode}): {si.get('build_version')}, validated {vl_.get('seq')}, features "
          f"{feats}; server_definitions {str(sd.get('hash'))[:8]}…, the SDK's {str(dd.get('sdk_hash'))[:8]}…, "
          f"post-quantum numbers equal {dd.get('post_quantum_equal')}", flush=True)
    # Built here from 5f17c29, the tree of AlphaNet's compose head a867de5e6, without AlphaNet's version stamp: the
    # tree's own cmake/XrplVersion.cmake names it 0.0.0-dev+5f17c29 (AlphaNet's reports 3.5.0-alphanet.3+5f17c29).
    need(str(si.get("build_version", "")).endswith("+5f17c29"), "xrpld built from 5f17c29")
    need(dd.get("sdk_reads_it") and dd.get("post_quantum_equal"), "the SDK's post-quantum numbers are this server's")
    if vl:
        enabled = sorted(v.get("name") for v in allf.values() if v.get("enabled"))
        OUT["notes"]["features_enabled"] = enabled
        need(len(enabled) == 78 and not set(enabled) & set(AM_ALPHANET_NOT_HERE) and "ConfidentialVoting" in enabled,
             f"78 amendments enabled (AlphaNet's 80 less the two obsolete in 5f17c29), ConfidentialVoting among them: "
             f"{len(enabled)}")
        need(a.driver and os.path.exists(a.driver), "the test-only ballot proof driver (--driver)")
        OUT["head"]["what"] = (
            "GAP E, ConfidentialVoting's vote lock: a token-mode ballot created and voted on (the ballot's proofs by a "
            "test-only driver on the mpt-crypto library of xrpld's build), then ConfidentialMPTConvert by the voter "
            "while its balance is locked (over, at and past the spendable part), by a holder who did not vote, and by "
            "the voter after the ballot closed; every signature and lattice proof by OUR SDK; through XRPLF's xrpld "
            "5f17c29 (AlphaNet's build, built here) with AlphaNet's 78 amendments and our engine's mempool check (built "
            "from the GAP E code, --signing-authority on --in-flight overlay), verdict by verdict and prediction by "
            "prediction; the expected answers are the engine doc docs/post-quantum/vote-lock-2026-12-17.md §5, "
            "committed before the run")
        drill_vote_lock(a)
    elif bl:
        enabled = sorted(v.get("name") for v in allf.values() if v.get("enabled"))
        OUT["notes"]["features_enabled"] = enabled
        off = a.mode == "bl-off"
        want = 77 if off else 78
        need(len(enabled) == want and not set(enabled) & set(AM_ALPHANET_NOT_HERE)
             and ("ConfidentialVoting" in enabled) != off,
             f"{want} amendments enabled (AlphaNet's 80 less the two obsolete in 5f17c29"
             f"{', less ConfidentialVoting' if off else ''}): {len(enabled)}")
        need(a.driver and os.path.exists(a.driver), "the test-only ballot proof driver (--driver)")
        OUT["head"]["what"] = (
            "ConfidentialVoting's four ballot types in the engine: BallotCreate, BallotCastVote, BallotFinalize and "
            "BallotDelete through XRPLF's xrpld 5f17c29 (AlphaNet's build, built here) and our engine's mempool check "
            "(built from the ballots code: each type's checks before its first proof, BallotDelete whole; "
            "--signing-authority on --in-flight overlay, and for the vote in flight a second checker with the record "
            "off), verdict by verdict and prediction by prediction: preflight forgeries, the ledger reads before the "
            "first proof, a ConfidentialMPTConvert by the voter while its vote is in flight, a ballot finalized with "
            "decryption proofs and deleted"
            + (", with ConfidentialVoting off (vetoed): each type refused" if off else "")
            + "; the ballot's proofs by a test-only driver on the mpt-crypto library of xrpld's build; every signature "
            "and lattice proof by OUR SDK; the expected answers are the engine doc docs/post-quantum/ballots-2026-12-17.md "
            "§5, committed before the run")
        drill_ballots(a, off)
    elif bo:
        enabled = sorted(v.get("name") for v in allf.values() if v.get("enabled"))
        OUT["notes"]["features_enabled"] = enabled
        need(len(enabled) == 78 and not set(enabled) & set(AM_ALPHANET_NOT_HERE) and "ConfidentialVoting" in enabled,
             f"78 amendments enabled (AlphaNet's 80 less the two obsolete in 5f17c29): {len(enabled)}")
        need(a.driver and os.path.exists(a.driver), "the test-only ballot proof driver (--driver)")
        OUT["head"]["what"] = (
            "ballots of 3, 4 and 8 options: can they be voted on in xrpld 5f17c29? A ballot of 2 (the control), 3, 4 and "
            "8 options, each on its own issuance, and a vote of 1,000 on each, built as xrpld's test helper builds a "
            "cast (src/test/jtx/Ballot.h makeBallotCast; where mpt-crypto's prover refuses the option count, the nearest "
            "proof it makes), the range proof's checks by mpt-crypto recorded; through XRPLF's xrpld 5f17c29 (AlphaNet's "
            "build, built here) with AlphaNet's 78 amendments and our engine's mempool check (from the ballots code), "
            "verdict by verdict and prediction by prediction; every signature by OUR SDK; the expected answers are the "
            "engine doc docs/post-quantum/ballots-2026-12-17.md §7, committed before the run")
        drill_ballot_options(a)
    elif am:
        enabled = sorted(v.get("name") for v in allf.values() if v.get("enabled"))
        OUT["notes"]["features_enabled"] = enabled
        need(len(enabled) == 78 and not set(enabled) & set(AM_ALPHANET_NOT_HERE),
             f"78 amendments enabled (AlphaNet's 80 less the two obsolete in 5f17c29): {len(enabled)}")
        OUT["notes"]["alphanet_enabled_not_here"] = list(AM_ALPHANET_NOT_HERE)
        OUT["head"]["what"] = (
            "the L11 drill: XRPLF's 'Every place a key signs' matrix (their migration page, 16 Dec 2026) mirrored: for "
            "secp256k1, Ed25519, ML-DSA-44, Falcon-512, SHRINCS, UOV, ML-DSA-65 and SLH-DSA-SHA2-128s, a new account's "
            "master key, a regular key on a secp256k1 account, two multi-signers at quorum 2, and a payment channel key "
            "(claim paid, channel closed); then Lether (convert, send, convert back) from a Falcon-512 and an ML-DSA-44 "
            "account. Every signature and proof by OUR SDK (pq_referee with every key type and the lattice prover), "
            "through XRPLF's xrpld 5f17c29 (AlphaNet's build, built here) with AlphaNet's enabled amendments less the "
            "two obsolete in 5f17c29 (78 of 80), and our engine's mempool check (L10's build, --signing-authority on --in-flight "
            "overlay); the expected answers are the engine doc docs/post-quantum/account-matrix-2026-12-16.md §3, "
            "committed before the run")
        if a.mode == "am-lether":
            OUT["head"]["what"] = (
                "the L11 Lether drill (its second record): the Lether rows of the account matrix alone, from a "
                "Falcon-512 account and an ML-DSA-44 account, with each Send's destination under DepositAuth and its "
                "sender preauthorized (now the drill's default; the first record's table forgot it). Every signature "
                "and proof by OUR SDK, through XRPLF's xrpld 5f17c29 with AlphaNet's 78 amendments and our engine's "
                "mempool check (L10's build); the expected answers are the engine doc account-matrix-2026-12-16.md "
                "§5, committed before the run")
            drill_account_matrix_lether(a)
        else:
            drill_account_matrix(a)
    elif ol:
        need({n: bool(feats.get(n)) for n in nets} == nets, f"the amendments as {a.mode} sets them: {nets}")
        drill_open_ledger(a)
    elif sa:
        need({n: bool(feats.get(n)) for n in nets} == nets, f"the amendments as {a.mode} sets them: {nets}")
        need(a.pq_ref and os.path.exists(a.pq_ref), "the ML-DSA-65 referee (--pq-ref)")
        PQ_REF[0] = a.pq_ref
        drill_signing_authority(a)
    elif lc:
        need({n: bool(feats.get(n)) for n in nets} == nets, f"the amendments as {a.mode} sets them: {nets}")
        drill_lattice_credentials(a)
    elif lo:
        need({n: bool(feats.get(n)) for n in nets} == nets, f"the amendments as {a.mode} sets them: {nets}")
        drill_lattice_ours(a)
    elif lp:
        need({n: bool(feats.get(n)) for n in nets} == nets, f"the amendments as {a.mode} sets them: {nets}")
        need(a.driver and os.path.exists(a.driver), "the test-only proof driver (--driver)")
        drill_lattice_proofs(a)
    elif lt:
        need({n: bool(feats.get(n)) for n in LT_NETS[a.mode]} == LT_NETS[a.mode],
             f"the amendments as {a.mode} sets them: {LT_NETS[a.mode]}")
        drill_lattice(a)
    elif ps:
        need(bool(feats.get("Passkey")) and feats.get("BatchV1_1"), "Passkey and BatchV1_1 on")
        drill_passkey_sdk(a)
    elif pk:
        need(bool(feats.get("Passkey")) == (a.mode == "pk-on") and feats.get("BatchV1_1"),
             f"Passkey {'on' if a.mode == 'pk-on' else 'off'}, BatchV1_1 on")
        drill_passkey(a)
    elif kt:
        want = {n: n in KT_NETS[a.mode] for n in KT_GATES}
        need({n: bool(feats.get(n)) for n in KT_GATES} == want, f"the key-type amendments as {a.mode} sets them: {want}")
        drill_keytypes(a)
    elif a.mode == "on":
        need(all(feats.get(n) for n in THREE + OTHERS), "the three and Quantum, QuantumUOV, QuantumFalcon, "
             "OnChainManifests, BatchV1_1 enabled")
        drill_on(a)
    else:
        need(not any(feats.get(n) for n in THREE) and all(feats.get(n) for n in OTHERS),
             "the three off; Quantum, QuantumUOV, QuantumFalcon, OnChainManifests, BatchV1_1 on")
        drill_off(a)
    md.settle()
    CHECKER[0].stdin.close()
    CHECKER[0].wait(timeout=30)
    if CHECKER_OFF[0]:
        CHECKER_OFF[0].stdin.close()
        CHECKER_OFF[0].wait(timeout=30)
    md.ledgers(a, a.date, name)
    OUT["notes"]["leaf_files"] = {k: tool("shrincs-leaves-show", v).get("next") for k, v in LEAVES.items()}
    md.summary()
    n_ok = sum(1 for t in TXS if t["match"])
    print(f"RESULT {a.mode}: {n_ok}/{len(TXS)} as the table expects; mismatches "
          f"{[t['id'] for t in TXS if not t['match']]}", flush=True)
    return n_ok == len(TXS)


def smoke(a):
    """Every pq_referee command and argument shape the drill uses, offline, on the exact build."""
    REF[0] = a.ref
    import tempfile
    KEYDIR[0] = tempfile.mkdtemp(prefix="three-smoke-")
    made = make([("MA", "ml-dsa-65"), ("SA", "sphincs"), ("HA", "shrincs"), ("LB", "shrincs"), ("CB", "secp256k1"),
                 ("MB", "ml-dsa-65")])
    leaves("LB")
    ad = {k: v["address"] for k, v in made.items()}
    tx = lambda src, ttype="Payment", n=1, **f: dict({"TransactionType": ttype, "Account": ad[src], "Sequence": 5,  # noqa: E731
                                                      "Fee": str(20 * n), "Flags": 0, "NetworkID": NETWORK_ID,
                                                      "LastLedgerSequence": 99}, **f)
    pay = lambda src: tx(src, Destination=ad["CB"], Amount="1000000")  # noqa: E731
    g = {k: sign(k, pay(k), f"smoke {k}", 0 if k == "LB" else None) for k in ("MA", "SA", "HA", "LB")}
    sign("CB", pay("CB"), "smoke CB")
    for k in ("MA", "SA", "HA"):
        t = g[k]["tx_json"]
        sig, key = t["TxnSignature"].upper(), t["SigningPubKey"].upper()
        for blob, what in ((md.flip(g[k]["tx_blob"].upper(), sig, 100), "flip"),
                           (re_encode(t, TxnSignature=sig[:-2]), "cut"),
                           (re_encode(t, TxnSignature=sig + "00"), "one byte added"),
                           (re_encode(t, SigningPubKey=("F7" if key[:2] == "F5" else "F5") + key[2:]), "header swap"),
                           (re_encode(t, Amount="1000001"), "amount")):
            forged(g[k], blob, f"smoke {k} {what}")
        need(re_encode(t) == g[k]["tx_blob"].upper(), f"smoke {k}: encode gives the SDK's blob back")
    forged(g["LB"], forge_index(g["LB"]), "smoke LB leaf index")
    s = tool("shrincs-multisign", json.dumps(tx("MB", n=4, Destination=ad["CB"], Amount="1")), f"{SEED['MA']}:ml-dsa-65",
             f"{SEED['SA']}:sphincs", f"{SEED['LB']}:shrincs", "--leaves", LEAVES["LB"])
    need(s["verify"] is True and sorted(len(e["Signer"]["SigningPubKey"]) // 2 for e in s["tx_json"]["Signers"])
         == [33, 49, 1952], "smoke: shrincs-multisign with ML-DSA-65, SLH-DSA and stateful SHRINCS signers")
    s = tool("mldsa65-multisign", json.dumps(tx("SA", n=3, Destination=ad["CB"], Amount="1")),
             f"{SEED['MA']}:ml-dsa-65", f"{SEED['CB']}:secp256k1")
    need(sorted(len(e["Signer"]["SigningPubKey"]) // 2 for e in s["tx_json"]["Signers"]) == [33, 1952],
         "smoke: mldsa65-multisign with a secp256k1 signer")
    for cmd, outer, signer in (("slhdsa-batch", "MA", "SA"), ("shrincs-batch", "LB", "MB"), ("shrincs-batch", "SA", "HA"),
                               ("shrincs-batch", "CB", "HA")):
        bt = tx(outer, "Batch", 5, Flags=TF_ALL_OR_NOTHING,
                RawTransactions=[inner(ad, outer, 6, "CB" if outer != "CB" else "MA", 1),
                                 inner(ad, signer, 5, "CB", 1)])
        extra = ["--leaves", LEAVES[outer]] if outer in LEAVES else []
        s = tool(cmd, SEED[outer], KIND[outer], json.dumps(bt), f"{SEED[signer]}:{KIND[signer]}:{ad[signer]}", *extra)
        need(s["batch_signers_verify"] is True and len(s["inner_transactions"]) == 2,
             f"smoke: {cmd}, outer {KIND[outer]}{' (stateful)' if extra else ''}, BatchSigner {KIND[signer]}")
    chan = "5DB01B7FFED6B67E6B0414DED11E051D2EE2B7619CE0EAA6286D67A3A4D5BDB3"
    for cmd, k in (("slhdsa-claim", "SA"), ("mldsa65-claim", "MA")):
        need(tool(cmd, SEED[k], chan, "2000000")["verify"] is True, f"smoke: {cmd}")
    cl = tool("shrincs-claim", SEED["LB"], chan, "2000000", "--leaves", LEAVES["LB"])
    need(cl["verify"] is True and cl["signature_len"] < 5777, f"smoke: shrincs-claim --leaves ({cl['signature_len']} B)")
    sign("CB", tx("CB", "PaymentChannelCreate", Destination=ad["MA"], Amount="1", SettleDelay=60,
                  PublicKey=made["MA"]["public_key"]), "smoke: a channel create with a 1,952-byte key")
    sign("CB", tx("CB", "AccountSet", MessageKey=made["HA"]["public_key"]), "smoke: MessageKey SHRINCS")
    rows = manifest_rows([("Q1", "shrincs", None), ("Q2", "sphincs", None)])
    for step, kind, _, man in rows:
        e = tool("uov-envelope", man["manifest"], str(10 * (100 + 10 * man["manifest_len"])))
        need(e["tx_blob"].startswith("1200FD"), f"smoke: uov-envelope of the {kind} manifest")
    need(tool("shrincs-leaves-show", LEAVES["LB"]).get("next", 0) >= 4, "smoke: the leaf file counted the leaves used")
    print("SMOKE OK: every SDK command the drill uses ran and checked out", flush=True)


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    sm = sp.add_parser("smoke")
    sm.add_argument("--ref", required=True)
    sk = sp.add_parser("smoke-keytypes")
    sk.add_argument("--ref", required=True)
    spk = sp.add_parser("smoke-passkey")
    spk.add_argument("--ref", required=True)
    sp.add_parser("pk-table")
    sp.add_parser("ps-table")
    sps = sp.add_parser("smoke-passkey-sdk")
    sps.add_argument("--ref", required=True)
    sl = sp.add_parser("smoke-lattice")
    sl.add_argument("--ref", required=True)
    sp.add_parser("lt-table")
    slp = sp.add_parser("smoke-lattice-proofs")
    slp.add_argument("--ref", required=True)
    slp.add_argument("--driver", required=True)
    slp.add_argument("--oracle", default=None)
    sp.add_parser("lp-table")
    slo = sp.add_parser("smoke-lattice-ours")
    slo.add_argument("--ref", required=True)
    sp.add_parser("lo-table")
    sp.add_parser("lc-table")
    sp.add_parser("sa-table")
    sp.add_parser("ol-table")
    sp.add_parser("am-table")
    sp.add_parser("am-table-lether")
    sam = sp.add_parser("smoke-account-matrix")
    sam.add_argument("--ref", required=True)
    sp.add_parser("ol-table-b")
    sp.add_parser("vl-table")
    sp.add_parser("bl-table")
    sp.add_parser("bo-table")
    sbl = sp.add_parser("smoke-ballots")
    sbl.add_argument("--ref", required=True)
    sbl.add_argument("--driver", required=True)
    svl = sp.add_parser("smoke-vote-lock")
    svl.add_argument("--ref", required=True)
    svl.add_argument("--driver", required=True)
    r = sp.add_parser("run")
    r.add_argument("--mode", choices=("on", "off", "kt-off", "kt-on", "kt-mix", "pk-on", "pk-off", "lt-on", "lt-off",
                                      "ct-off", "lp-on", "lp-off", "lp-ctoff", "lo-on", "lo-off", "lo-ctoff", "lc-on",
                                      "sa-on", "ol-on", "ol-b", "am", "am-lether", "ps-on", "vl", "bl", "bl-off", "bo"),
                   required=True)
    r.add_argument("--driver", default=None)
    r.add_argument("--pq-ref", default=None)
    r.add_argument("--ref", required=True)
    r.add_argument("--check", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--keys", required=True)
    r.add_argument("--date", default=time.strftime("%Y-%m-%d"))
    r.add_argument("--name", default="three")
    a = ap.parse_args()
    if a.cmd == "smoke":
        return smoke(a)
    if a.cmd == "smoke-keytypes":
        return smoke_keytypes(a)
    if a.cmd == "smoke-passkey":
        return smoke_passkey(a)
    if a.cmd == "pk-table":
        return pk_table()
    if a.cmd == "ps-table":
        return ps_table()
    if a.cmd == "smoke-passkey-sdk":
        return smoke_passkey_sdk(a)
    if a.cmd == "smoke-lattice":
        return smoke_lattice(a)
    if a.cmd == "lt-table":
        return lt_table()
    if a.cmd == "smoke-lattice-proofs":
        return smoke_lattice_proofs(a)
    if a.cmd == "lp-table":
        return lp_table()
    if a.cmd == "smoke-lattice-ours":
        return smoke_lattice_ours(a)
    if a.cmd == "lo-table":
        return lo_table()
    if a.cmd == "lc-table":
        return lc_table()
    if a.cmd == "sa-table":
        return sa_table()
    if a.cmd == "ol-table":
        return ol_table()
    if a.cmd == "am-table":
        return am_table()
    if a.cmd == "am-table-lether":
        am_use_lether()
        return am_table()
    if a.cmd == "smoke-account-matrix":
        return smoke_account_matrix(a)
    if a.cmd == "vl-table":
        return vl_table()
    if a.cmd == "smoke-vote-lock":
        return smoke_vote_lock(a)
    if a.cmd == "bl-table":
        return bl_table()
    if a.cmd == "bo-table":
        return bo_table()
    if a.cmd == "smoke-ballots":
        return smoke_ballots(a)
    if a.cmd == "ol-table-b":
        ol_use_b()
        return ol_table()
    ok = False
    try:
        ok = run(a)
    finally:
        if CHECKER[0] and CHECKER[0].poll() is None:
            CHECKER[0].kill()
        if CHECKER_OFF[0] and CHECKER_OFF[0].poll() is None:
            CHECKER_OFF[0].kill()
        md.save()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
