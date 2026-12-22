#!/usr/bin/env python3
"""The SHRINCS stateful-signature drill on XRPLF's public AlphaNet (2026-12-14).

A SHRINCS key signs two ways. Stateless: always 5,777 bytes, safe to repeat. Stateful: one use-once leaf of the key's
tree per signature, 548 bytes at the first leaf, growing to 1,031 at the 32nd and last of an account key's leaves;
a leaf used twice lets anyone who sees both signatures forge more. Our Rust SDK (the `pq_referee` example of the
`pq/shrincs` branch, built with --features falcon,mldsa65,slhdsa,shrincs,shrincs-leaf-file) now signs statefully
with a leaf file: the next counter value is on disk (written, flushed, renamed into place) before the leaf signs; the
file is locked by one signer at a time; a missing or damaged file is refused, never started again; every signature is
verified before it leaves the SDK; once the 32 leaves are spent it signs statelessly. AlphaNet's public JSON-RPC
server judges every transaction. The byte rules are in the SDK's docs/post-quantum/shrincs-stateful-2026-12-14.md.

    python3 -I alphanet_drill_shrincs_stateful.py --sdk <pq_referee> --smoke          # offline: every command once
    python3 -I alphanet_drill_shrincs_stateful.py --sdk <pq_referee> --out <record.json> --secrets <file>
    python3 -I alphanet_drill_shrincs_stateful.py --sdk <pq_referee> --out <record.json> --delete <that file>   # Z*

Before anything is submitted it checks AlphaNet's build, definitions and amendments as the SHRINCS drill of
2026-12-13 does, and that the SDK verifies every SHRINCS signature of AlphaNet's live validator list.

Accounts: LA, LB (SHRINCS, each with a leaf file), MA (ML-DSA-65); key without an account: K1 (SHRINCS, with a leaf
file), MA's regular key.
  S00-S31  LA pays MA 1 XRP 31 times, statefully: one leaf each, counters 0 to 31 except 5; 548 bytes growing to
           1,031
  (local)  before S06: a signing process is killed right after counter 5 is on disk and before it signs (the SDK's
           --crash-after-reserve): leaf 5 is lost, never used; the next signature takes leaf 6
  (local)  a second signer while the file is locked (this driver holds the lock): refused, no leaf taken; a leaf file
           that does not exist: refused; a copy of the file with its count changed: refused
  F1       LA's 33rd signature, all 32 leaves spent: stateless, 5,777 bytes
  R1-R2    MA takes K1 as its regular key (ML-DSA-65); MA pays with K1, statefully (K1's leaf 0)
  M1-M2    a SignerList of LA and LB on MA; a payment multi-signed by LB (stateful) and LA (stateless: spent)
  B1-B2    a Batch signed statefully by LB with an ML-DSA-65 BatchSigner; a Batch signed by MA (ML-DSA-65) with LB as a
           stateful BatchSigner
  C1-C4    a payment channel with LB's key: created (stateful), a forged claim (refused), a stateful claim signature,
           closed by the destination
  X1-X4    forgeries of a stateful signature, each refused at submit: a byte flipped, cut by one byte, its leaf index
           changed, the amount raised by one drop under the same signature
  X5       the genuine payment X1-X4 were made from
  SCAN     the SDK reads each key's signatures back from AlphaNet's account_tx: every counter once (no leaf twice),
           the same counters the drill used, leaf 5 absent
  Z*       optional (--delete): AccountDelete of all three accounts once 256 ledgers have passed (LA statelessly, its
           leaves spent; LB statefully; MA by K1, statefully)

The record keeps, for each transaction: the intent, who signed with which key and which leaf, the hash, the blob, the
results, the validated ledger, the explorer URL and xrpld's `tx` answer. It keeps no seed and no secret key. Seeds go
only to --secrets (mode 600, outside any repository); the leaf files hold only a public key and a count.
"""
import argparse, fcntl, hashlib, json, os, shlex, shutil, subprocess, sys, tempfile, time, urllib.error, urllib.request

RPC = "https://alphanet.rpc.xrplf.org"
FAUCET = "https://alphanet.faucet.xrplf.org/accounts"
EXPLORER = "https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/"
NETWORK_ID = 24100
DEFS_HASH = "3E5A4A09365B9F7D3E2DC5186A946FF891F9E2566F2B308C769229EA1D8D8E2B"   # the SDK's bundled AlphaNet set
BUILD = "3.5.0-alphanet.3+3d9b1ab"
# The AlphaNet builds this drill accepts: build -> (its server_definitions hash, the FIELDS it has beyond the SDK's
# bundled set). Anything else stops the drill before the faucet. 2026-12-13: AlphaNet runs 5f17c29 (adds the lattice
# ConfidentialTransferLattice, QuantumMLDSA65 and QuantumSphincs work); its only definitions change against the bundled
# set is the field ConfidentialAdds (UInt8 245), which no transaction of this drill carries.
KNOWN_BUILDS = {BUILD: (DEFS_HASH, []),
                "3.5.0-alphanet.3+5f17c29": ("42FEACC3E793389C5C866D7F34DB4B4BF6486468591DFA4AC634C9F43E64AEA7",
                                             ["ConfidentialAdds"]),
                # 2026-12-21: AlphaNet runs c755b98, whose answer the SDK now bundles (only additions
                # to 5f17c29's: PaymentChannelRotate, QuantumRecover, ConfidentialMPTMigrate, two
                # PayChannel fields, tefKEY_RETIRED).
                "3.5.0-alphanet.3+c755b98": ("2E6A6538037E37F408722A0553C1A120C6E38DFBB927886E1B99A0D1C1824065",
                                             [])}
PQ_AMENDMENT_NAMES = ("Quantum", "QuantumUOV", "QuantumFalcon", "QuantumShrincs", "QuantumMLDSA65", "QuantumSphincs",
                      "OnChainManifests", "ConfidentialTransferLattice")
AMENDMENTS = {"Quantum": "8BDE7A46A94C208C968B694659D99F89D5552A1F89F1879B7315AF2ADB3F390B",
              "QuantumUOV": "B397C96A6B1C48824278F0D850D0A8C28CFDCFB0C6CB1225E29B2853674D542C",
              "QuantumFalcon": "8D0892BD662880DCB4ADA5A4B5D42C8CB6773E9C2A88FBBE63CBAC55B8CDA72D",
              "OnChainManifests": "68348F3451254D4AB206603B962241ADCFC1B22E945B59B5474F5DFBE3A5DE7C",
              "BatchV1_1": "9F287AED3CDB50A7BD1ACEC24296A30C9B5230CCD136219317AC790E3B884377"}
XRP = 1_000_000
UOV_FORM_LEN = 46_593
TF_INNER_BATCH_TXN, TF_ALL_OR_NOTHING = 0x40000000, 0x00010000
FEE = 20            # drops per signature-unit: twice AlphaNet's base fee of 10, so a little load does not stop a step
PAUSE = 4           # seconds between submissions

TXS = []            # the record's transactions, in submission order
ACCOUNTS = {}       # label -> public parts
SECRETS = {}        # label -> seed (only to --secrets)
SDK = [None]


def post(url, body, timeout=60):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json",
                                                                              "User-Agent": "xrpl-pq-lab drill"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def rpc(method, **params):
    for attempt in range(4):
        try:
            return post(RPC, {"method": method, "params": [params]})["result"]
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            if attempt == 3:
                raise
            print(f"  (rpc {method}: {e}; retrying)", flush=True)
            time.sleep(5)


BIG_ARG = 100_000
ARGDIR = []


def tool(*args):
    argv = []
    for a in args:
        if len(a) > BIG_ARG:
            if not ARGDIR:
                ARGDIR.append(tempfile.mkdtemp(prefix="drill-args-"))
            path = os.path.join(ARGDIR[0], f"arg-{len(os.listdir(ARGDIR[0]))}.txt")
            with open(path, "w") as fh:
                fh.write(a)
            argv.append("@" + path)
        else:
            argv.append(a)
    p = subprocess.run([*shlex.split(SDK[0]), *argv], capture_output=True, text=True, timeout=300)
    out = json.loads(p.stdout) if p.stdout.strip() else {"error": p.stderr}
    if p.returncode != 0:
        raise SystemExit(f"STOP: pq_referee {args[0]} failed: {str(out)[:400]}")
    return out


def need(cond, what):
    print(("  ok    " if cond else "  FAIL  ") + what, flush=True)
    if not cond:
        save()
        raise SystemExit(f"STOP: {what}")


def validated_seq():
    return int(rpc("server_state")["state"]["validated_ledger"]["seq"])


def account(addr):
    r = rpc("account_info", account=addr, ledger_index="validated")
    return r.get("account_data")


def seq_of(addr):
    return int(account(addr)["Sequence"])


def base(src, ttype, n_sig=1, **fields):
    """A transaction from `src`: its Sequence, a fee of FEE per signature-unit, NetworkID, LastLedgerSequence."""
    tx = {"TransactionType": ttype, "Account": src, "Sequence": seq_of(src), "Fee": str(FEE * n_sig), "Flags": 0,
          "NetworkID": NETWORK_ID, "LastLedgerSequence": validated_seq() + 20}
    tx.update(fields)
    return tx


def wait_validated(h, last_ledger=None, secs=150):
    """xrpld's `tx` answer once the transaction is in a validated ledger, or None once it cannot be any more."""
    t0 = time.time()
    while time.time() - t0 < secs:
        r = rpc("tx", transaction=h, binary=False)
        if r.get("validated"):
            return r
        if last_ledger is not None and validated_seq() > last_ledger:
            r = rpc("tx", transaction=h, binary=False)
            return r if r.get("validated") else None
        time.sleep(3)
    return None


def submit(step, group, intent, signed, signed_by, expect_prelim, expect_final, blob=None, note="", tx_json=None):
    """Submit a blob, wait for its fate, record it. `expect_final` None: it must never reach a ledger."""
    blob = (blob or signed["tx_blob"]).upper()
    h = (signed.get("hash") or "").upper()
    tj = tx_json or signed.get("tx_json") or {}
    r = rpc("submit", tx_blob=blob)
    prelim = r.get("engine_result") or r.get("error") or ""
    detail = r.get("engine_result_message") or r.get("error_exception") or r.get("error_message") or ""
    if r.get("tx_json", {}).get("hash"):
        need(r["tx_json"]["hash"].upper() == h, f"{step}: AlphaNet's ID of the submitted blob = the SDK's ({h[:16]}…)")
    rec = {"id": step, "group": group, "intent": intent, "tx_type": tj.get("TransactionType", ""),
           "signed_by": signed_by, "hash": h, "blob": blob, "prelim": prelim, "prelim_detail": detail,
           "submit_answer": {k: r.get(k) for k in ("engine_result", "engine_result_code", "engine_result_message",
                                                   "error", "error_exception", "error_message", "applied",
                                                   "broadcast", "kept", "queued", "accepted") if k in r},
           "expected_prelim": expect_prelim, "expected_final": expect_final or "never in a validated ledger",
           "explorer": EXPLORER + h if h else "", "note": note}
    ok_prelim = prelim in (expect_prelim if isinstance(expect_prelim, list) else [expect_prelim])
    if expect_final is None:
        # refused: never in a ledger. Checked after LastLedgerSequence (or a few ledgers) has passed.
        rec.update(final="not in a validated ledger", validated=False, ledger_index=None)
        rec["match"] = ok_prelim and prelim != "tesSUCCESS"
        print(f"  {'ok  ' if rec['match'] else 'FAIL'}  {step}: {prelim} {detail} (refused as expected: {rec['match']})",
              flush=True)
    else:
        last = tj.get("LastLedgerSequence")
        t = wait_validated(h, last) if prelim.startswith(("tes", "tec", "ter")) else None
        if t:
            rec.update(final=t["meta"]["TransactionResult"], validated=True, ledger_index=int(t["ledger_index"]),
                       tx=t)
            led = rpc("ledger", ledger_index=t["ledger_index"], transactions=False, expand=False)["ledger"]
            rec["ledger_header"] = led
            rb = rpc("tx", transaction=h, binary=True)
            rec["ledger_blob_equal"] = str(rb.get("tx_blob") or rb.get("tx") or "").upper() == blob
        else:
            rec.update(final="not in a validated ledger", validated=False, ledger_index=None)
        rec["match"] = ok_prelim and rec["final"] == expect_final and rec.get("ledger_blob_equal", True)
        print(f"  {'ok  ' if rec['match'] else 'FAIL'}  {step}: {prelim} → {rec['final']} "
              f"(ledger {rec['ledger_index']}) {h}", flush=True)
    TXS.append(rec)
    save()
    time.sleep(PAUSE)
    return rec


def faucet(label, addr):
    try:
        f = post(FAUCET, {"destination": addr}, timeout=90)
    except urllib.error.HTTPError as e:
        raise SystemExit(f"STOP: faucet for {label}: HTTP {e.code} {e.read()[:300]!r}")
    ACCOUNTS[label]["faucet"] = f
    print(f"  faucet → {label} {addr}: {json.dumps(f)[:200]}", flush=True)
    time.sleep(PAUSE)


HEX_TABLE = {}


def compact(v, at=4096):
    if isinstance(v, dict):
        return {k: compact(x, at) for k, x in v.items()}
    if isinstance(v, list):
        return [compact(x, at) for x in v]
    if isinstance(v, str) and len(v) >= at and len(v) % 2 == 0 and all(c in "0123456789ABCDEFabcdef" for c in v):
        v = v.upper()
        h = hashlib.sha256(bytes.fromhex(v)).hexdigest().upper()
        HEX_TABLE[h] = v
        return f"hex-blob:sha256:{h}"
    return v


OUT = {}


def save():
    if not OUT.get("path"):
        return
    rec = dict(OUT["head"], finished=time.strftime("%Y-%m-%dT%H:%M:%S%z"), accounts=ACCOUNTS,
               transactions=compact(TXS), notes=OUT.get("notes", {}))
    rec["hex_blobs"] = dict(sorted(HEX_TABLE.items()))
    with open(OUT["path"] + ".tmp", "w") as fh:
        json.dump(rec, fh, indent=1)
    os.replace(OUT["path"] + ".tmp", OUT["path"])
    if OUT.get("secrets"):
        fd = os.open(OUT["secrets"], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump({"seeds": SECRETS, "accounts": {k: v["address"] for k, v in ACCOUNTS.items()}}, fh)


def flip_byte(blob, field_hex, at):
    i = blob.find(field_hex)
    need(i >= 0, "the field to forge is in the blob")
    pos = i + 2 * at
    return blob[:pos] + f"{int(blob[pos:pos + 2], 16) ^ 1:02X}" + blob[pos + 2:]


SIGN = {"shrincs": "shrincs-sign", "ml-dsa-65": "mldsa65-sign", "sphincs": "slhdsa-sign", "falcon": "falcon-sign"}
KEYGEN = {"shrincs": "shrincs-keygen", "ml-dsa-65": "mldsa65-keygen", "sphincs": "slhdsa-keygen",
          "falcon": "falcon-keygen"}
SIG_LEN = {"shrincs": 5777, "ml-dsa-65": 3309, "sphincs": 7856, "falcon": 666}
KEY_LEN = {"shrincs": 49, "ml-dsa-65": 1952, "sphincs": 33, "falcon": 897}
NAME = {"shrincs": "SHRINCS", "ml-dsa-65": "ML-DSA-65", "sphincs": "SLH-DSA", "falcon": "Falcon-512"}
TF_CLOSE = 0x00020000
VL_URL = "https://alphanet.vl.xrplf.org/vl.json"
SIGN_SECONDS = {}


def signed(kind, seed, tx, step, key_pub=None):
    """Sign `tx` with `kind`'s key from `seed`; the SDK must verify its own signature, under AlphaNet's numbers."""
    t0 = time.monotonic()
    s = tool(SIGN[kind], seed, json.dumps(tx))
    SIGN_SECONDS[step] = round(time.monotonic() - t0, 2)
    ok = s["verify"] is True and s["signature_len"] == SIG_LEN[kind] and s["numbering"] == "alphanet"
    if key_pub:
        ok = ok and s["signing_pub_key"].upper() == key_pub.upper()
    need(ok, f"{step}: the SDK verifies its {SIG_LEN[kind]:,}-byte {NAME[kind]} signature (AlphaNet's numbers)")
    return s


def inner_results(rec, s):
    rec["inner_transactions"] = [{"hash": i["hash"].upper()} for i in s["inner_transactions"]]
    for i in rec["inner_transactions"]:
        t = rpc("tx", transaction=i["hash"], binary=False)
        i.update(validated=t.get("validated"), final=(t.get("meta") or {}).get("TransactionResult"),
                 ledger_index=t.get("ledger_index"), explorer=EXPLORER + i["hash"], tx=t)
    save()


def channel_of(rec):
    return next(n["CreatedNode"]["LedgerIndex"] for n in rec["tx"]["meta"]["AffectedNodes"]
                if n.get("CreatedNode", {}).get("LedgerEntryType") == "PayChannel")


def check_vl():
    """The SDK verifies every SHRINCS signature of AlphaNet's live validator list (read-only GET)."""
    req = urllib.request.Request(VL_URL, headers={"User-Agent": "xrpl-pq-lab drill"})
    body = urllib.request.urlopen(req, timeout=60).read()
    tmp = tempfile.mkdtemp(prefix="drill-vl-")
    path = os.path.join(tmp, "vl.json")
    with open(path, "wb") as fh:
        fh.write(body)
    v = tool("shrincs-vl", path)
    v["fetched"] = {"url": VL_URL, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "bytes": len(body),
                    "sha256": hashlib.sha256(body).hexdigest()}
    v["summary"] = (f"{v.get('valid')} of {v.get('signatures')} signatures valid: {v.get('stateless')} stateless, "
                    f"{v.get('stateful')} stateful; list sequence {v.get('sequence')}")
    return v




# ---- stateful SHRINCS: leaf files, the expected sizes, the counters each key used
BUDGET = 32                 # an account key (structure 00 1F): 32 leaves
LEAVES = {}                 # label -> leaf file path
USED = {}                   # label -> [{step, counter, signature_len, path}]
LOCAL = []                  # checks made on this machine only (no transaction)


def sf_len(c):
    """A stateful signature's bytes at counter c of an account key: 1 + R 16 + the index + WOTS+C 514 + 16 per level."""
    d = c + 1 if c < 31 else 31
    return 1 + 16 + (d + 7) // 8 + 514 + 16 * d


def tool_raw(*args):
    p = subprocess.run([*shlex.split(SDK[0]), *args], capture_output=True, text=True, timeout=300)
    return p.returncode, p.stdout, p.stderr


def refused_answer(rc, out):
    """The referee refused: a non-zero exit and no signed transaction (an error answer, if any, is JSON on stdout)."""
    try:
        doc = json.loads(out) if out.strip() else {}
    except ValueError:
        doc = {}
    return rc != 0 and "tx_blob" not in doc and "signature" not in doc


def show(label):
    return tool("shrincs-leaves-show", LEAVES[label])


def local(step, what, ok, **detail):
    # The SDK's refusals quote the leaf file's path: keep the machine's directories out of the record.
    for k, v in detail.items():
        if isinstance(v, str) and LEAVES:
            for d in {os.path.dirname(x) for x in LEAVES.values()}:
                v = v.replace(d, "<leaf dir>")
            detail[k] = v
    LOCAL.append({"id": step, "what": what, "ok": bool(ok), **detail})
    OUT.setdefault("notes", {})["local_checks"] = LOCAL
    need(ok, f"{step}: {what}")


def took(label, step, s, want_counter=None, want_path=None):
    """The leaf (or none) this signature took, checked against the expected counter and size; recorded per key."""
    lv = s.get("leaves") or {}
    used = lv.get("used") or []
    for u in used:
        USED.setdefault(label, []).append({"step": step, **u})
    if want_path is None:
        return lv
    ok = len(used) == 1 and used[0].get("path") == want_path
    if ok and want_path == "stateful":
        c = used[0].get("counter")
        ok = (want_counter is None or c == want_counter) and used[0].get("signature_len") == sf_len(c)
    elif ok:
        ok = used[0].get("signature_len") == 5777
    need(ok, f"{step}: {label}'s signature is {want_path}"
         + (f" at counter {used[0].get('counter')}, {used[0].get('signature_len'):,} bytes" if ok and used else
            f" ({used})"))
    return lv


def signed_sf(label, seed, tx, step, want_counter=None, want_path="stateful", key_pub=None):
    """Sign `tx` with the SHRINCS key `label`'s leaf file counts for; the SDK verifies its own signature."""
    t0 = time.monotonic()
    s = tool("shrincs-sign", "--leaves", LEAVES[label], seed, json.dumps(tx))
    SIGN_SECONDS[step] = round(time.monotonic() - t0, 2)
    ok = s["verify"] is True and s["numbering"] == "alphanet"
    if key_pub:
        ok = ok and s["signing_pub_key"].upper() == key_pub.upper()
    need(ok, f"{step}: the SDK verifies its SHRINCS signature (AlphaNet's numbers)")
    took(label, step, s, want_counter, want_path)
    return s


def scan_pages(addr):
    """Every page of an account's account_tx (binary), oldest to newest."""
    pages, marker = [], None
    while True:
        p = {"account": addr, "ledger_index_min": -1, "ledger_index_max": -1, "binary": True, "limit": 200,
             "forward": True}
        if marker:
            p["marker"] = marker
        r = rpc("account_tx", **p)
        pages.append({"result": r})
        marker = r.get("marker")
        if not marker:
            return pages


def scan(label, pub, addrs, want):
    """shrincs-scan over the account_tx of `addrs`: no counter twice, and exactly the counters `want`."""
    pages = [pg for a in addrs for pg in scan_pages(a)]
    tmp = tempfile.mkdtemp(prefix="drill-scan-")
    path = os.path.join(tmp, "pages.json")
    with open(path, "w") as fh:
        json.dump(pages, fh)
    r = tool("shrincs-scan", pub, "@" + path)
    got = sorted(r.get("counters_used") or [])
    res = {"key": label, "accounts_read": addrs, "pages": len(pages), "counters_used": got,
           "duplicates": r.get("duplicates"), "highest": r.get("highest"), "next_safe": r.get("next_safe"),
           "stateless": r.get("stateless"), "stateful": r.get("stateful"), "expected_counters": sorted(want),
           "signatures": r.get("signatures") or r.get("rows")}
    OUT.setdefault("notes", {}).setdefault("scan", {})[label] = res
    need(r.get("duplicates") == [] and got == sorted(want),
         f"SCAN {label}: AlphaNet's history shows counters {compact_range(got)}, each once (duplicates "
         f"{r.get('duplicates')}), the same as the drill used")
    return res


def compact_range(xs):
    xs, out, i = sorted(xs), [], 0
    while i < len(xs):
        j = i
        while j + 1 < len(xs) and xs[j + 1] == xs[j] + 1:
            j += 1
        out.append(f"{xs[i]}" if i == j else f"{xs[i]}-{xs[j]}")
        i = j + 1
    return ", ".join(out) or "none"


def hold_lock(label):
    """Take the leaf file's lock the way the SDK does (flock on <file>.lock), from this process."""
    fh = open(LEAVES[label] + ".lock", "a+")
    fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return fh


def local_refusals(label, seed, tx, step):
    """On this machine: a locked file, a missing file and a damaged copy are each refused, and take no leaf."""
    before = show(label)["next"]
    fh = hold_lock(label)
    rc, out, err = tool_raw("shrincs-sign", "--leaves", LEAVES[label], seed, json.dumps(tx))
    fcntl.flock(fh, fcntl.LOCK_UN)
    fh.close()
    after = show(label)["next"]
    local(f"{step}a", "a second signer while another holds the leaf file is refused, and no leaf is taken",
          refused_answer(rc, out) and after == before, exit=rc, said=(out.strip() or err.strip())[-300:],
          next_before=before,
          next_after=after)
    missing = os.path.join(os.path.dirname(LEAVES[label]), "no-such-leaf-file")
    rc, out, err = tool_raw("shrincs-sign", "--leaves", missing, seed, json.dumps(tx))
    local(f"{step}b", "a leaf file that does not exist is refused (never started again from 0)",
          refused_answer(rc, out) and not os.path.exists(missing), exit=rc, said=(out.strip() or err.strip())[-300:])
    copy = os.path.join(os.path.dirname(LEAVES[label]), "damaged-copy")
    shutil.copyfile(LEAVES[label], copy)
    text = open(copy).read()
    lines = text.splitlines(keepends=True)
    k = next(i for i, l in enumerate(lines) if l.startswith("next "))
    n = int(lines[k].split()[1])
    lines[k] = f"next {max(n - 3, 0)}\n"                  # an older count, edited by hand: the checksum no longer fits
    open(copy, "w").write("".join(lines))
    rc, out, err = tool_raw("shrincs-sign", "--leaves", copy, seed, json.dumps(tx))
    local(f"{step}c", "a copy of the leaf file with its count set back (its checksum no longer matches) is refused",
          refused_answer(rc, out), exit=rc, said=(out.strip() or err.strip())[-300:], count_written=max(n - 3, 0),
          count_was=n)
    os.remove(copy)
    if os.path.exists(copy + ".lock"):
        os.remove(copy + ".lock")
    local(f"{step}d", "the real leaf file is unchanged by all three", show(label)["next"] == before)


def crash(label, seed, tx, step):
    """A signing process killed right after its counter value is on disk: that leaf is lost, never used."""
    before = show(label)["next"]
    rc, out, err = tool_raw("shrincs-sign", "--leaves", LEAVES[label], "--crash-after-reserve", seed, json.dumps(tx))
    after = show(label)
    local(step, f"a signer that dies after counter {before} is on disk and before it signs: exit 9, no signature, "
          f"the file's next is {before + 1}, so leaf {before} is never used",
          rc == 9 and not out.strip() and after["next"] == before + 1 and not after.get("held_by_a_signer"),
          exit=rc, lost_counter=before, next_after=after["next"])
    return before


def smoke():
    """Offline: every SDK command and argument shape the drill uses, once, with fresh keys and fresh leaf files;
    nothing is submitted. Also: two leaf files for one key (a restored backup) give a leaf twice, which the scan
    catches; that pair is never submitted anywhere."""
    d = tempfile.mkdtemp(prefix="drill-leaves-smoke-")
    kinds = {"LA": "shrincs", "LB": "shrincs", "MA": "ml-dsa-65", "K1": "shrincs"}
    k = {lab: tool(KEYGEN[kind]) for lab, kind in kinds.items()}
    a = {x: v["address"] for x, v in k.items()}
    for lab in ("LA", "LB", "K1"):
        LEAVES[lab] = os.path.join(d, f"{lab}.leaves")
        i = tool("shrincs-leaves-init", k[lab]["seed"], LEAVES[lab])
        need(i["next"] == 0 and i["budget"] == BUDGET and i["public_key"].upper() == k[lab]["public_key"].upper(),
             f"smoke: {lab}'s leaf file starts at 0 of {BUDGET}")
    rc, _, _ = tool_raw("shrincs-leaves-init", k["LA"]["seed"], LEAVES["LA"])
    need(rc != 0, "smoke: shrincs-leaves-init refuses a file that exists")

    def tx(src, ttype, n_sig=1, **f):
        t = {"TransactionType": ttype, "Account": a[src], "Sequence": 1000, "Fee": str(FEE * n_sig), "Flags": 0,
             "NetworkID": NETWORK_ID, "LastLedgerSequence": 2000}
        t.update(f)
        return t
    blobs = []
    pay = lambda n: tx("LA", "Payment", Destination=a["MA"], Amount=str(XRP + n))
    for c in range(5):
        blobs.append(signed_sf("LA", k["LA"]["seed"], pay(c), f"smoke S{c:02}", c)["tx_blob"])
    lost = crash("LA", k["LA"]["seed"], pay(5), "smoke crash")
    need(lost == 5, "smoke: the crash lost counter 5")
    local_refusals("LA", k["LA"]["seed"], pay(6), "smoke lock")
    for c in range(6, BUDGET):
        blobs.append(signed_sf("LA", k["LA"]["seed"], pay(c), f"smoke S{c:02}", c)["tx_blob"])
    blobs.append(signed_sf("LA", k["LA"]["seed"], pay(99), "smoke F1", want_path="stateless")["tx_blob"])
    sizes = {u["counter"]: u["signature_len"] for u in USED["LA"] if u.get("path") == "stateful"}
    need(sizes[0] == 548 and sizes[31] == 1031 and 5 not in sizes, f"smoke: sizes 548 (leaf 0) to 1,031 (leaf 31), "
         f"no leaf 5")
    s = signed_sf("K1", k["K1"]["seed"], tx("MA", "Payment", Destination=a["LA"], Amount="1"), "smoke R2", 0,
                  key_pub=k["K1"]["public_key"])
    blobs.append(s["tx_blob"])
    s = tool("shrincs-multisign", json.dumps(tx("MA", "Payment", 3, Destination=a["LB"], Amount="1")),
             f"{k['LB']['seed']}:shrincs", f"{k['LA']['seed']}:shrincs", "--leaves", LEAVES["LB"])
    took("LB", "smoke M2", s, 0, "stateful")
    m2_blob = s["tx_blob"]
    lens = sorted(len(e["Signer"]["TxnSignature"]) // 2 for e in s["tx_json"]["Signers"])
    need(s["verify"] is True and lens == [548, 5777], f"smoke M2: a stateful (548) and a stateless (5,777) "
         f"SHRINCS Signer verify ({lens})")
    inn = lambda src, seq: {"RawTransaction": {"TransactionType": "Payment", "Account": a[src], "Destination": a["MA"]
                                               if src != "MA" else a["LB"], "Amount": "1", "Sequence": seq, "Fee": "0",
                                               "SigningPubKey": "", "Flags": TF_INNER_BATCH_TXN,
                                               "NetworkID": NETWORK_ID}}
    s = tool("shrincs-batch", k["LB"]["seed"], "shrincs", json.dumps(tx("LB", "Batch", 4, Flags=TF_ALL_OR_NOTHING,
             RawTransactions=[inn("LB", 1001), inn("MA", 1000)])), f"{k['MA']['seed']}:ml-dsa-65:{a['MA']}",
             "--leaves", LEAVES["LB"])
    took("LB", "smoke B1", s, 1, "stateful")
    need(s["verify"] is True and s["batch_signers_verify"] is True, "smoke B1: LB's stateful outer signature and the "
         "ML-DSA-65 BatchSigner verify")
    s = tool("shrincs-batch", k["MA"]["seed"], "ml-dsa-65", json.dumps(tx("MA", "Batch", 4, Flags=TF_ALL_OR_NOTHING,
             RawTransactions=[inn("MA", 1001), inn("LB", 1000)])), f"{k['LB']['seed']}:shrincs:{a['LB']}",
             "--leaves", LEAVES["LB"])
    took("LB", "smoke B2", s, 2, "stateful")
    need(s["verify"] is True and s["batch_signers_verify"] is True, "smoke B2: LB as a stateful BatchSigner verifies")
    chan = "5DB01B7FFED6B67E6B0414DED11E051D2EE2B7619CE0EAA6286D67A3A4D5BDB3"
    cl = tool("shrincs-claim", k["LB"]["seed"], chan, str(2 * XRP), "--leaves", LEAVES["LB"])
    took("LB", "smoke C3", cl, 3, "stateful")
    need(cl["verify"] is True and cl["signature_len"] == sf_len(3), "smoke: a stateful claim signature verifies")
    g = signed_sf("LB", k["LB"]["seed"], tx("LB", "Payment", Destination=a["MA"], Amount=str(XRP)), "smoke G", 4)
    for kd in ("flip", "truncate"):
        fg = tool("shrincs-forge", g["tx_blob"], kd)
        need(fg["sdk_verify"] is not True and fg["hash"] != g["hash"], f"smoke: shrincs-forge {kd} of a stateful "
             f"signature is refused by the SDK")
    x3, x4 = forge_index(g), forge_amount(g)
    for name, blob in (("index", x3), ("amount", x4)):
        rc, out, err = tool_raw("shrincs-verify", blob)
        v = json.loads(out) if out.strip() else {}
        need(v.get("verify") is not True and tx_id(blob) != g["hash"].upper(), f"smoke: the {name} forgery is refused "
             f"by the SDK (exit {rc}, verify {v.get('verify')})")
    blobs.append(g["tx_blob"])
    # the scan, over the signed blobs (as a list of transactions)
    entries = [{"tx_blob": b} for b in blobs]
    r = tool("shrincs-scan", k["LA"]["public_key"], json.dumps(entries))
    want = [c for c in range(BUDGET) if c != 5]
    need(r["duplicates"] == [] and sorted(r["counters_used"]) == want, f"smoke SCAN: LA's counters "
         f"{compact_range(r['counters_used'])}, none twice")
    # a restored backup: a valid second file for LB at 0. The SDK cannot see it; the ledger scan does.
    twin = os.path.join(d, "LB-restored.leaves")
    tool("shrincs-leaves-init", k["LB"]["seed"], twin, "0")
    LEAVES["LB2"] = twin
    t2 = signed_sf("LB2", k["LB"]["seed"], tx("LB", "Payment", Destination=a["MA"], Amount=str(7 * XRP)), "smoke twin", 0)
    r = tool("shrincs-scan", k["LB"]["public_key"], json.dumps([{"tx_blob": b} for b in (m2_blob, g["tx_blob"],
                                                                                          t2["tx_blob"])]))
    print("  smoke twin scan:", json.dumps({x: r.get(x) for x in ("counters_used", "duplicates", "next_safe")}))
    need(0 in (r.get("duplicates") or []) or any((dd == 0 or (isinstance(dd, dict) and dd.get("counter") == 0))
                                                for dd in (r.get("duplicates") or [])),
         "smoke: two leaf files for one key (a restored backup) give leaf 0 twice, and the scan names it")
    v = check_vl()
    need(v.get("all_valid") is True, f"smoke: the SDK verifies AlphaNet's live validator list ({v.get('summary')})")
    shutil.rmtree(d)
    print("SMOKE OK: every SDK command the drill uses ran and checked out; sign times (s):", SIGN_SECONDS, flush=True)


def tx_id(blob):
    """A signed transaction's ID: SHA-512Half of "TXN\\0" and the blob."""
    return hashlib.sha512(b"TXN\x00" + bytes.fromhex(blob)).digest()[:32].hex().upper()


def forge_index(g):
    """The genuine blob with the stateful signature's leaf index changed (its last index byte, low bit)."""
    sig = g["tx_json"]["TxnSignature"].upper()
    height = int(sig[:2], 16)
    depth = 255 - height
    at = 17 + (min(depth, 64) + 7) // 8 - 1
    return flip_byte(g["tx_blob"].upper(), sig, at)


def forge_amount(g):
    """The genuine blob with its Amount raised by one drop and the same signature."""
    blob = g["tx_blob"].upper()
    amt = int(g["tx_json"]["Amount"])
    old = "61" + f"{0x4000000000000000 | amt:016X}"
    new = "61" + f"{0x4000000000000000 | (amt + 1):016X}"
    need(blob.count(old) == 1, "the Amount field is in the blob once")
    return blob.replace(old, new)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sdk", required=True)
    ap.add_argument("--out")
    ap.add_argument("--secrets", help="where the throwaway seeds go (mode 600; never into a repository)")
    ap.add_argument("--delete", help="only run the AccountDelete step, with the seeds in this --secrets file")
    ap.add_argument("--smoke", action="store_true", help="offline: run every SDK command once; submit nothing")
    ap.add_argument("--leaf-dir", help="where the leaf files go (default: a new directory beside --secrets)")
    a = ap.parse_args()
    SDK[0] = a.sdk
    if a.smoke:
        return smoke()
    need(bool(a.out), "--out is given")
    if a.delete:
        return delete_accounts(a)
    need(bool(a.secrets), "--secrets is given")

    # ---- 0. AlphaNet is still the network the SDK's profile describes
    si = rpc("server_info")["info"]
    need(si.get("network_id") == NETWORK_ID, f"AlphaNet: network_id {si.get('network_id')}")
    build = si.get("build_version")
    need(build in KNOWN_BUILDS, f"AlphaNet runs a build this drill knows: {build} in {sorted(KNOWN_BUILDS)}")
    want_hash, extra_fields = KNOWN_BUILDS[build]
    sd = rpc("server_definitions")
    tmp = tempfile.mkdtemp(prefix="drill-defs-")
    with open(os.path.join(tmp, "server_definitions.json"), "w") as fh:
        json.dump(sd, fh)
    dd = tool("uov-defs", "@" + os.path.join(tmp, "server_definitions.json"))
    secs = dd.get("sections") or {}
    only_server = sorted(f["name"] for f in secs.get("FIELDS", {}).get("only_server", []))
    rest_equal = all(not v.get("differ") and not v.get("only_alphanet") and (k == "FIELDS" or not v.get("only_server"))
                     for k, v in secs.items())
    need(sd.get("hash") == want_hash and dd["sdk_reads_it"] and dd["sdk_hash"] == want_hash
         and dd["sdk_profile"] == "AlphaNet" and dd["post_quantum_equal"]
         and (dd["whole_hash_equal"] if not extra_fields else (only_server == sorted(extra_fields) and rest_equal)),
         f"server_definitions hash {str(sd.get('hash'))[:8]}…: the SDK recomputes it ({want_hash[:8]}…), profile "
         f"AlphaNet, the post-quantum numbers equal, the only difference from its bundled set {extra_fields or 'none'}")
    allf = rpc("feature").get("features", {})
    feats = {v.get("name"): {"id": k, "enabled": v.get("enabled")} for k, v in allf.items()
             if v.get("name") in PQ_AMENDMENT_NAMES + ("BatchV1_1",)}
    need(all((feats.get(n) or {}).get("enabled") is True for n in ("QuantumShrincs", "QuantumMLDSA65", "BatchV1_1")),
         "QuantumShrincs, QuantumMLDSA65 and BatchV1_1 enabled on AlphaNet")
    vl = check_vl()
    need(vl.get("all_valid") is True, f"the SDK verifies every SHRINCS signature of AlphaNet's live validator list "
         f"({vl.get('summary')})")
    st = rpc("server_state")["state"]
    vlg = st["validated_ledger"]
    sha = hashlib.sha256(open(shlex.split(a.sdk)[-1], "rb").read()).hexdigest()
    leaf_dir = a.leaf_dir or tempfile.mkdtemp(prefix="drill-leaves-", dir=os.path.dirname(os.path.abspath(a.secrets)))
    os.makedirs(leaf_dir, mode=0o700, exist_ok=True)
    OUT.update(path=a.out, secrets=a.secrets, head={
        "what": "transactions signed by our Rust SDK on XRPLF's public AlphaNet with SHRINCS keys signing statefully "
                "(one use-once leaf per signature, counted in a leaf file) and, once the leaves are spent, "
                "statelessly; beside ML-DSA-65 keys; each with its intent, the leaf it used, results, validated "
                "ledger and explorer URL; the SDK's reading of the keys' history back from AlphaNet; no seed or "
                "secret key is kept",
        "when": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "network": "XRPLF AlphaNet", "network_id": NETWORK_ID,
        "numbering": "AlphaNet", "rpc": RPC, "faucet": FAUCET, "explorer": EXPLORER,
        "server": build, "server_definitions_hash": sd.get("hash"),
        "sdk_reads_definitions": {k: dd[k] for k in ("sdk_hash", "sdk_profile", "whole_hash_equal", "post_quantum_equal")},
        "definitions_beyond_sdk_set": extra_fields,
        "amendments": {n: v["enabled"] for n, v in feats.items()}, "pq_amendments_on_alphanet": feats,
        "validator_list_check": vl,
        "base_fee": vlg.get("base_fee"), "reserve_base": vlg.get("reserve_base"), "reserve_inc": vlg.get("reserve_inc"),
        "validated_ledger_at_start": vlg.get("seq"), "load_factor_at_start": st.get("load_factor"),
        "pq_referee_sha256": sha, "leaf_budget_per_account_key": BUDGET,
        "stateful_sizes": {str(c): sf_len(c) for c in range(BUDGET)},
        "fee_policy": f"{FEE} drops per signature-unit (AlphaNet's base fee is {vlg.get('base_fee')}); every "
                      f"transaction carries LastLedgerSequence = the validated ledger + 20"})

    # ---- keys and leaf files (made here, by the SDK) and the faucet
    kinds = {"LA": "shrincs", "LB": "shrincs", "MA": "ml-dsa-65"}
    made = {lab: tool(KEYGEN[kind]) for lab, kind in kinds.items()}
    made["K1"] = tool(KEYGEN["shrincs"])
    K = {}
    for label, kind in kinds.items():
        k = made[label]
        ACCOUNTS[label] = {"address": k["address"], "key_type": kind,
                           **{f: k[f] for f in ("public_key", "public_key_len", "public_key_hash") if f in k}}
        SECRETS[label] = k["seed"]
        K[label] = k
    K["K1"] = made["K1"]
    SECRETS["K1"] = made["K1"]["seed"]
    SECRETS["_leaf_dir"] = leaf_dir
    inits = {}
    for lab in ("LA", "LB", "K1"):
        LEAVES[lab] = os.path.join(leaf_dir, f"{lab}.leaves")
        i = tool("shrincs-leaves-init", SECRETS[lab], LEAVES[lab])
        need(i["next"] == 0 and i["budget"] == BUDGET and i["public_key"].upper() == K[lab]["public_key"].upper(),
             f"{lab}: a new leaf file, counter 0 of {BUDGET}")
        inits[lab] = {x: i[x] for x in ("next", "budget", "remaining")}
    OUT["notes"] = {"keys_without_accounts": {
        "K1": {"key_type": "shrincs", "address": K["K1"]["address"], "public_key": K["K1"]["public_key"]}},
        "leaf_files_at_start": inits, "sign_seconds": SIGN_SECONDS, "leaves_used": USED}
    print("accounts:", {k: v["address"] for k, v in ACCOUNTS.items()}, flush=True)
    save()
    for label in kinds:
        faucet(label, ACCOUNTS[label]["address"])
    for label in kinds:
        for _ in range(40):
            d = account(ACCOUNTS[label]["address"])
            if d:
                ACCOUNTS[label]["funded"] = {"Balance": d["Balance"], "Sequence": d["Sequence"],
                                             "PreviousTxnID": d.get("PreviousTxnID"),
                                             "PreviousTxnLgrSeq": d.get("PreviousTxnLgrSeq")}
                break
            time.sleep(3)
        need(account(ACCOUNTS[label]["address"]) is not None, f"{label} funded by the faucet")
        ft = rpc("tx", transaction=ACCOUNTS[label]["funded"]["PreviousTxnID"], binary=False)
        ACCOUNTS[label]["funded"].update(by=ft.get("Account"), result=(ft.get("meta") or {}).get("TransactionResult"),
                                         amount=ft.get("Amount") or ft.get("DeliverMax"), ledger_index=ft.get("ledger_index"))
    save()
    addr = {k: v["address"] for k, v in ACCOUNTS.items()}
    seed = {k: SECRETS[k] for k in SECRETS}

    # ---- S. LA's 32 leaves: 31 stateful payments (leaf 5 lost to a crash), then F1 stateless
    for c in range(BUDGET):
        if c == 5:
            crash("LA", seed["LA"], base(addr["LA"], "Payment", Destination=addr["MA"], Amount=str(XRP)),
                  "crash before S06")
            local_refusals("LA", seed["LA"], base(addr["LA"], "Payment", Destination=addr["MA"], Amount=str(XRP)),
                           "refusals")
            continue
        s = signed_sf("LA", seed["LA"], base(addr["LA"], "Payment", Destination=addr["MA"], Amount=str(XRP)),
                      f"S{c:02}", c)
        submit(f"S{c:02}", "stateful", f"SHRINCS Payment (1 XRP) signed statefully with leaf {c} of 32: a "
               f"{sf_len(c):,}-byte signature", s, f"our SDK `shrincs-sign --leaves` (leaf {c})",
               "tesSUCCESS", "tesSUCCESS", note=f"leaf counter {c}; signature {sf_len(c)} bytes")
    lv = show("LA")
    local("LA spent", "LA's leaf file: all 32 counters taken (31 signed, 1 lost to the crash)",
          lv["next"] == BUDGET, next=lv["next"])
    s = signed_sf("LA", seed["LA"], base(addr["LA"], "Payment", Destination=addr["MA"], Amount=str(XRP)), "F1",
                  want_path="stateless")
    submit("F1", "stateful", "SHRINCS Payment (1 XRP), LA's leaves all spent: the SDK signs statelessly, 5,777 bytes",
           s, "our SDK `shrincs-sign --leaves` (spent: stateless)", "tesSUCCESS", "tesSUCCESS")

    # ---- R. MA (ML-DSA-65) with K1 as a regular key, signing statefully
    s = signed("ml-dsa-65", seed["MA"], base(addr["MA"], "SetRegularKey", RegularKey=K["K1"]["address"]), "R1")
    r1 = submit("R1", "regular key", "SetRegularKey (ML-DSA-65-signed) to a SHRINCS key's account (K1, no account of "
                "its own)", s, "our SDK `mldsa65-sign`", "tesSUCCESS", "tesSUCCESS")
    if r1["final"] == "tesSUCCESS":
        s = signed_sf("K1", seed["K1"], base(addr["MA"], "Payment", Destination=addr["LB"], Amount=str(2 * XRP)), "R2",
                      0, key_pub=K["K1"]["public_key"])
        submit("R2", "regular key", "Payment (2 XRP) from the ML-DSA-65 account, signed statefully by its SHRINCS "
               "regular key (K1's leaf 0, 548 bytes)", s, "our SDK `shrincs-sign --leaves` (regular key, leaf 0)",
               "tesSUCCESS", "tesSUCCESS")

    # ---- M. multi-sign: LB stateful + LA stateless (spent) on MA
    s = signed("ml-dsa-65", seed["MA"], base(addr["MA"], "SignerListSet", SignerQuorum=2, SignerEntries=[
        {"SignerEntry": {"Account": addr[x], "SignerWeight": 1}} for x in ("LA", "LB")]), "M1")
    m1 = submit("M1", "multi-sign", "SignerListSet (ML-DSA-65-signed): two SHRINCS signers, LA and LB, quorum 2", s,
                "our SDK `mldsa65-sign`", "tesSUCCESS", "tesSUCCESS")
    if m1["final"] == "tesSUCCESS":
        tx = base(addr["MA"], "Payment", n_sig=3, Destination=addr["LB"], Amount=str(3 * XRP))
        s = tool("shrincs-multisign", json.dumps(tx), f"{seed['LB']}:shrincs", f"{seed['LA']}:shrincs",
                 "--leaves", LEAVES["LB"])
        took("LB", "M2", s, 0, "stateful")
        lens = sorted(len(e["Signer"]["TxnSignature"]) // 2 for e in s["tx_json"]["Signers"])
        need(s["verify"] is True and lens == [548, 5777], f"M2: LB's stateful (548 B) and LA's stateless (5,777 B) "
             f"Signers verify ({lens})")
        submit("M2", "multi-sign", "Payment (3 XRP) multi-signed by two SHRINCS keys: LB statefully (leaf 0, 548 "
               "bytes), LA statelessly (its leaves spent)", s, "our SDK `shrincs-multisign --leaves`",
               "tesSUCCESS", "tesSUCCESS")

    # ---- B. Batch: LB stateful outer; LB as a stateful BatchSigner
    def inner(src, seq, dst, amt):
        return {"RawTransaction": {"TransactionType": "Payment", "Account": addr[src], "Destination": addr[dst],
                                   "Amount": str(amt * XRP), "Sequence": seq, "Fee": "0", "SigningPubKey": "",
                                   "Flags": TF_INNER_BATCH_TXN, "NetworkID": NETWORK_ID}}
    sq_l, sq_m = seq_of(addr["LB"]), seq_of(addr["MA"])
    bt = base(addr["LB"], "Batch", n_sig=5, Flags=TF_ALL_OR_NOTHING, Sequence=sq_l,
              RawTransactions=[inner("LB", sq_l + 1, "MA", 1), inner("MA", sq_m, "LB", 1)])
    s = tool("shrincs-batch", seed["LB"], "shrincs", json.dumps(bt), f"{seed['MA']}:ml-dsa-65:{addr['MA']}",
             "--leaves", LEAVES["LB"])
    took("LB", "B1", s, 1, "stateful")
    need(s["verify"] is True and s["batch_signers_verify"] is True, "B1: LB's stateful outer signature and the "
         "ML-DSA-65 BatchSigner verify")
    b1 = submit("B1", "Batch", "Batch (all or nothing) signed statefully by LB (leaf 1), with an ML-DSA-65 "
                "BatchSigner; 2 inner payments", s, "our SDK `shrincs-batch --leaves`", "tesSUCCESS", "tesSUCCESS")
    inner_results(b1, s)
    sq_m, sq_l = seq_of(addr["MA"]), seq_of(addr["LB"])
    bt = base(addr["MA"], "Batch", n_sig=5, Flags=TF_ALL_OR_NOTHING, Sequence=sq_m,
              RawTransactions=[inner("MA", sq_m + 1, "LB", 1), inner("LB", sq_l, "MA", 1)])
    s = tool("shrincs-batch", seed["MA"], "ml-dsa-65", json.dumps(bt), f"{seed['LB']}:shrincs:{addr['LB']}",
             "--leaves", LEAVES["LB"])
    took("LB", "B2", s, 2, "stateful")
    need(s["verify"] is True and s["batch_signers_verify"] is True, "B2: the ML-DSA-65 outer signature and LB's "
         "stateful BatchSigner verify")
    b2 = submit("B2", "Batch", "Batch (all or nothing) signed by ML-DSA-65, with LB as a stateful BatchSigner "
                "(leaf 2); 2 inner payments", s, "our SDK `shrincs-batch --leaves`", "tesSUCCESS", "tesSUCCESS")
    inner_results(b2, s)

    # ---- C. a payment channel with LB's key: created and claimed with stateful signatures
    s = signed_sf("LB", seed["LB"], base(addr["LB"], "PaymentChannelCreate", Destination=addr["MA"],
                  Amount=str(10 * XRP), SettleDelay=3600, PublicKey=K["LB"]["public_key"]), "C1", 3)
    c1 = submit("C1", "channel", "PaymentChannelCreate (10 XRP), signed statefully (leaf 3), LB's 49-byte SHRINCS key "
                "as the channel key", s, "our SDK `shrincs-sign --leaves` (leaf 3)", "tesSUCCESS", "tesSUCCESS")
    if c1["final"] == "tesSUCCESS":
        chan = channel_of(c1)
        OUT["notes"]["channel_shrincs"] = chan
        cl = tool("shrincs-claim", seed["LB"], chan, str(2 * XRP), "--leaves", LEAVES["LB"])
        took("LB", "C3 claim", cl, 4, "stateful")
        need(cl["verify"] is True and cl["signature_len"] == sf_len(4), f"the SDK's stateful claim signature "
             f"({sf_len(4)} bytes, leaf 4) verifies")
        at = cl["signature_len"] // 2
        bad = cl["signature"][:2 * at] + f"{int(cl['signature'][2 * at:2 * at + 2], 16) ^ 1:02X}" + cl["signature"][2 * at + 2:]
        claim = lambda sig: base(addr["MA"], "PaymentChannelClaim", Channel=chan, Balance=str(2 * XRP),
                                 Amount=str(2 * XRP), Signature=sig, PublicKey=K["LB"]["public_key"])
        s = signed("ml-dsa-65", seed["MA"], claim(bad), "C2")
        submit("C2", "forgery", "forgery: PaymentChannelClaim whose stateful SHRINCS claim signature has one byte "
               "flipped", s, "our SDK `mldsa65-sign` (claim signature from `shrincs-claim --leaves`, one byte "
               "flipped)", ["temBAD_SIGNATURE", "invalidTransaction"], None,
               note=f"the claim signature's byte {at} XOR 0x01")
        s = signed("ml-dsa-65", seed["MA"], claim(cl["signature"]), "C3")
        submit("C3", "channel", f"PaymentChannelClaim (2 XRP) with our SDK's {sf_len(4):,}-byte stateful SHRINCS claim "
               "signature (LB's leaf 4), submitted by the ML-DSA-65 destination", s, "our SDK `mldsa65-sign` (claim "
               "signature from `shrincs-claim --leaves`)", "tesSUCCESS", "tesSUCCESS")
        s = signed("ml-dsa-65", seed["MA"], base(addr["MA"], "PaymentChannelClaim", Channel=chan, Flags=TF_CLOSE), "C4")
        c4 = submit("C4", "channel", "PaymentChannelClaim with tfClose by the destination: the channel closed, its "
                    "remaining XRP back to LB", s, "our SDK `mldsa65-sign`", "tesSUCCESS", "tesSUCCESS")
        if c4["final"] == "tesSUCCESS":
            c4["channel_after"] = rpc("ledger_entry", payment_channel=chan, ledger_index="validated").get("error")

    # ---- X. forgeries of a stateful signature, refused at submit; then the genuine one
    g = signed_sf("LB", seed["LB"], base(addr["LB"], "Payment", Destination=addr["MA"], Amount=str(XRP)), "X5", 5)
    for step, kd, what in (("X1", "flip", "one signature byte flipped"), ("X2", "truncate", None)):
        fg = tool("shrincs-forge", g["tx_blob"], kd)
        need(fg["sdk_verify"] is not True, f"{step}: the SDK refuses the {kd} forgery ({fg['sdk_verify']})")
        what = what or f"signature cut to {fg['signature_len']:,} bytes"
        submit(step, "forgery", f"forgery: a stateful SHRINCS Payment, {what}", fg, f"our SDK `shrincs-sign "
               f"--leaves`, then `shrincs-forge {kd}`", "invalidTransaction", None, note=f"shrincs-forge {kd}")
    for step, blob, what in (("X3", forge_index(g), "its leaf index changed (the signature claims another leaf)"),
                             ("X4", forge_amount(g), "the amount raised by one drop under the same signature")):
        rc, out, err = tool_raw("shrincs-verify", blob)
        v = json.loads(out) if out.strip() else {}
        need(v.get("verify") is not True, f"{step}: the SDK refuses it (exit {rc}, verify {v.get('verify')})")
        submit(step, "forgery", f"forgery: a stateful SHRINCS Payment, {what}", {"hash": tx_id(blob),
               "tx_json": g["tx_json"]}, "our SDK `shrincs-sign --leaves`, then edited by this driver",
               "invalidTransaction", None, blob=blob, note=what)
    submit("X5", "stateful", f"the genuine stateful SHRINCS Payment (1 XRP, LB's leaf 5, {sf_len(5)} bytes) X1-X4 "
           "were made from", g, "our SDK `shrincs-sign --leaves` (leaf 5)", "tesSUCCESS", "tesSUCCESS")

    # ---- the refused ones never reached a ledger
    wait_to = validated_seq() + 25
    print(f"  waiting for ledger {wait_to} (every forged transaction's LastLedgerSequence passed)", flush=True)
    while validated_seq() <= wait_to:
        time.sleep(5)
    absent = []
    for t in TXS:
        if t["validated"] is False and t["hash"]:
            r = rpc("tx", transaction=t["hash"], binary=False)
            t["tx_status"] = r.get("error") or ("validated" if r.get("validated") else "not validated")
            absent.append({"id": t["id"], "hash": t["hash"], "tx": t["tx_status"]})
            t["match"] = t["match"] and not r.get("validated")
    OUT["notes"]["refused_never_validated"] = {"checked_at_ledger": validated_seq(), "transactions": absent}

    # ---- SCAN: the SDK reads each key's signatures back from AlphaNet
    applied = {t["id"] for t in TXS if t.get("validated")}
    want = {lab: sorted({u["counter"] for u in USED.get(lab, []) if u.get("path") == "stateful"
                         and u["step"].split()[0] in applied}) for lab in ("LA", "LB", "K1")}
    scan("LA", K["LA"]["public_key"], [addr["LA"], addr["MA"]], want["LA"])
    scan("LB", K["LB"]["public_key"], [addr["LB"], addr["MA"]], want["LB"])
    scan("K1", K["K1"]["public_key"], [addr["MA"]], want["K1"])
    files = {lab: show(lab) for lab in ("LA", "LB", "K1")}
    OUT["notes"]["leaf_files_after"] = {lab: {x: f.get(x) for x in ("next", "remaining_if_account_key")}
                                        for lab, f in files.items()}
    for lab in ("LA", "LB", "K1"):
        ns = OUT["notes"]["scan"][lab]["next_safe"]
        local(f"SCAN {lab} file", f"{lab}'s leaf file is at or past what the ledger shows ({files[lab]['next']} ≥ "
              f"{ns})", ns is None or files[lab]["next"] >= ns)
    for label in ACCOUNTS:
        d = account(ACCOUNTS[label]["address"])
        ACCOUNTS[label]["at_end"] = {"Balance": d["Balance"], "Sequence": d["Sequence"], "OwnerCount": d.get("OwnerCount")}
    save()
    n_ok = sum(1 for t in TXS if t["match"])
    print(f"\n{len(TXS)} submissions, {n_ok} as expected; {len(LOCAL)} local checks, "
          f"{sum(1 for x in LOCAL if x['ok'])} ok; record {a.out}")
    for t in TXS:
        print(f"  {t['id']:3} {t['prelim']:20} {t['final']:28} {t['ledger_index'] or '':>8} {t['explorer'] or t['hash']}")
    sys.exit(0 if n_ok == len(TXS) else 1)


def delete_accounts(a):
    """AccountDelete of all three accounts: LA statelessly (spent), LB statefully, MA by K1 statefully."""
    rec = json.load(open(a.out))
    sec = json.load(open(a.delete))
    OUT.update(path=a.out, head={k: v for k, v in rec.items() if k not in ("accounts", "transactions", "notes",
                                                                         "hex_blobs", "finished")},
               notes=rec.get("notes", {}))
    ACCOUNTS.update(rec["accounts"])
    HEX_TABLE.update(rec.get("hex_blobs", {}))
    USED.update(OUT["notes"].get("leaves_used", {}))
    OUT["notes"]["leaves_used"] = USED
    LOCAL.extend(OUT["notes"].get("local_checks", []))
    leaf_dir = sec["seeds"]["_leaf_dir"]
    for lab in ("LA", "LB", "K1"):
        LEAVES[lab] = os.path.join(leaf_dir, f"{lab}.leaves")

    def inflate(v):
        if isinstance(v, dict):
            return {k: inflate(x) for k, x in v.items()}
        if isinstance(v, list):
            return [inflate(x) for x in v]
        if isinstance(v, str) and v.startswith("hex-blob:sha256:"):
            return HEX_TABLE[v[16:]]
        return v
    TXS.extend(inflate(rec["transactions"]))
    for label, key, path in (("LA", "LA", "stateless"), ("LB", "LB", "stateful"), ("MA", "K1", "stateful")):
        acc = ACCOUNTS[label]
        dest = acc["funded"].get("by")
        need(dest, f"{label}: the faucet's sending account is known")
        d = account(acc["address"])
        if d is None:
            continue
        vseq = validated_seq()
        if vseq <= int(d["Sequence"]) + 256:
            print(f"  {label}: not yet deletable (ledger {vseq}, Sequence {d['Sequence']} + 256)")
            continue
        tx = base(acc["address"], "AccountDelete", Destination=dest)
        tx["Fee"] = str(int(rec.get("reserve_inc") or 200000))
        s = signed_sf(key, sec["seeds"][key], tx, f"Z{label}", want_path=path)
        c = (s.get("leaves") or {}).get("used", [{}])[0].get("counter")
        how = {"LA": "LA's own key, statelessly: its 32 leaves are spent",
               "LB": f"LB's own key, statefully (leaf {c})",
               "MA": f"its SHRINCS regular key K1, statefully (leaf {c})"}[label]
        submit(f"Z{label}", "AccountDelete", f"AccountDelete signed by {how}: the account's XRP back to the faucet's "
               f"account", s, "our SDK `shrincs-sign --leaves`" + (" (regular key)" if key != label else ""),
               "tesSUCCESS", "tesSUCCESS")
    OUT["notes"].setdefault("sign_seconds", {}).update(SIGN_SECONDS)
    OUT["notes"]["leaf_files_after_delete"] = {lab: {x: show(lab).get(x) for x in ("next", "remaining_if_account_key")}
                                               for lab in ("LA", "LB", "K1")}
    save()


if __name__ == "__main__":
    main()
