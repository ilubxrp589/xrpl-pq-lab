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
Seeds stay in this process's memory; leaf files (a SHRINCS key's used-leaf counter, no seed) stay in --keys. No record
holds a seed or a secret key.
"""
import argparse
import json
import os
import subprocess
import sys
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


# ---- the run --------------------------------------------------------------------------------------------------------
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
    CHECKER[0] = subprocess.Popen([a.check, "--rpc", md.RPC, "--network-id", str(NETWORK_ID), "--profile", "alphanet"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errlog, text=True, env=env)
    si = rpc("server_info")["info"]
    vl_ = rpc("server_state")["state"].get("validated_ledger", {})
    allf = rpc("feature").get("features", {})
    feats = {v.get("name"): bool(v.get("enabled")) for v in allf.values() if v.get("name") in THREE + OTHERS + KT_GATES}
    # The SDK's numbers against this server's own definitions (as the AlphaNet drills check them).
    sd = rpc("server_definitions")
    path = os.path.join(a.out, "server_definitions.json")
    json.dump(sd, open(path, "w"))
    dd = tool("uov-defs", "@" + path)
    name = f"{a.name}" if a.mode == "on" else f"{a.name}-off" if a.mode == "off" else f"{a.name}-{a.mode[3:]}"
    kt = a.mode.startswith("kt-")
    OUT.update(path=os.path.join(a.out, f"drill-transactions-{a.date}-{name}.json"), head={
        "what": ("the key-type drill (open question Q4): every key type as a channel's PublicKey (create, claim) and as an "
                 "AccountSet MessageKey, through XRPLF's xrpld 5f17c29 (AlphaNet's build, built here) and through our "
                 "engine's mempool check (pq_mempool_check), verdict by verdict; the expected answers are the engine "
                 "doc's §10.5, committed before the run" if kt else
                 "the three-algorithm drill: ML-DSA-65, SLH-DSA-SHA2-128s and SHRINCS transactions through XRPLF's "
                 "xrpld 5f17c29 (AlphaNet's build, built here) and through our engine's mempool check "
                 "(pq_mempool_check), verdict by verdict; the expected answers are the engine doc's §9.1, committed "
                 "before the run"),
        "mode": name, "network_id": NETWORK_ID, "numbering": "AlphaNet",
        "label": ("private network of xrpld 5f17c29, the three amendments on: xrpld vs the engine's mempool"
                  if a.mode == "on" else
                  "private network of xrpld 5f17c29, the three amendments off: xrpld vs the engine's mempool"
                  if a.mode == "off" else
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
    if kt:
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
    r = sp.add_parser("run")
    r.add_argument("--mode", choices=("on", "off", "kt-off", "kt-on", "kt-mix"), required=True)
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
    ok = False
    try:
        ok = run(a)
    finally:
        if CHECKER[0] and CHECKER[0].poll() is None:
            CHECKER[0].kill()
        md.save()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
