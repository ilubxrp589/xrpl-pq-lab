#!/usr/bin/env python3
"""keymoves_drill.py: the drill of the engine's c755b98 port (the engine's docs/post-quantum/key-moves-2026-12-21.md
§5: QuantumSunset, PaymentChannelRotate, QuantumRecover, ConfidentialMPTMigrate; and the P-256 rows of the SDK
catch-up report's §7), on private networks of OUR merge of XRPLF's public branches (alphanet a867de5e66 +
xrplf/paychan-key-move 502f5027a2 + xrplf/quantum-sunset 49dc7caf65 + xrplf/confidential-balance-move fb83da2288),
NOT AlphaNet's own build. Two servers of that merge, the same code, differing only in the guests' image IDs: one with
XRPLF's (S, X1, X2), one with ours (O; lab only).

    keymoves_drill.py --net S|X1|X2|O --dir <drill dir> --servers <xrpld builds and provers> --r0home <RISC0_HOME>

(The run of 2026-12-22 had the lab machine's two directories built in; this copy takes them as arguments, nothing
else changed. <drill dir>/bin holds pq_referee, the two checkers and the mpt-crypto driver; <drill dir>/vectors
XRPLF's three seed-proof files.)

S   §5.1 QuantumSunset over every key type, §5.2 PaymentChannelRotate (network 24199)
X1  §5.3 on XRPLF's published secp256k1 seed proof (network 0, where XRPLF's proofs are bound)
X2  §5.3 on XRPLF's published Ed25519 seed proof and Ed25519 secret proof (network 0)
O   §5.3 with our own proofs, the §7 P-256 rows, §5.4 ConfidentialMPTMigrate staged (network 24199)

Each --net is one private network of three validators, every socket on 127.0.0.1 (a watcher checks every 30 s and
stops the network at once if any socket is elsewhere). The validator seeds are made here and written only into the
0600 configuration files, which are shredded when the network stops. Every account seed is made here (or is one of
XRPLF's public jtx passphrase seeds), held in memory, and given to the SDK on its command line or standard input, or
to xrpld's admin `sign` on 127.0.0.1 (network 0, where the SDK cannot sign: under AlphaNet's numbering it binds the
network ID into the transaction, and a network at or below 1024 refuses a NetworkID). The provers read a seed file
(0600) that is shredded right after. No seed is written to a record.

Every row: the engine's verdict and prediction first (pq_mempool_check against the validated ledger), then xrpld's
answer, then the validated result, both compared with the expected table (copied here from §5, written before any
run; this script never changes it).
"""
import argparse, fcntl, hashlib, json, os, secrets, signal, subprocess, sys, threading, time, urllib.request

B58 = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
GENESIS = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
RIPPLE_EPOCH = 946684800
RETIRED = "Key type retired by QuantumSunset."
LSF_DISABLE_MASTER = 0x00100000
HERE = os.path.dirname(os.path.abspath(__file__))
AM = open(os.path.join(HERE, "keymoves-am.txt")).read().split()  # AlphaNet's enabled amendments (12-16), 78
# Supported by this server and not in AM: always vetoed at genesis; the staged ones are voted in later.
NOT_AM = ["AccountLeasing", "ConfidentialMPTMigration", "FirewallLimits", "PaymentChannelRotate", "QuantumSunset"]
LT_KEY, LT_CT, LT_PART, RECEIPT = 8_800, 10_208, 352, 223_290
OUR_IDS = ("4f69bda4676547eb5be2fe5d399fc78b4636eed5452b36c626e4496198816d52",
           "e59c8e54cbbd0641a0d0927504ad2287462f588396fb77208ef501b57afa4d45")


def b58(b):
    n, s = int.from_bytes(b, "big"), ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    return B58[0] * (len(b) - len(b.lstrip(b"\0"))) + s


def unb58(s, size=25):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    return n.to_bytes(size, "big")


def family_seed(entropy):
    p = b"\x21" + entropy
    return b58(p + hashlib.sha256(hashlib.sha256(p).digest()).digest()[:4])


def new_seed():
    return family_seed(secrets.token_bytes(16))


def jtx_seed(name):
    """XRPLF's jtx Account(name): the family seed is the first 16 bytes of SHA-512Half(name)."""
    return family_seed(hashlib.sha512(name.encode()).digest()[:16])


GENESIS_SEED = jtx_seed("masterpassphrase")  # every new network's genesis account (public)


def ed25519_secret(seed):
    """An Ed25519 account's secret from its family seed: SHA-512Half of the 16 bytes."""
    return hashlib.sha512(unb58(seed, 21)[1:17]).digest()[:32].hex()


SECP_P = 2 ** 256 - 2 ** 32 - 977
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
          0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def ec_add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0] and (p[1] + q[1]) % SECP_P == 0:
        return None
    if p == q:
        lam = 3 * p[0] * p[0] * pow(2 * p[1], -1, SECP_P)
    else:
        lam = (q[1] - p[1]) * pow(q[0] - p[0], -1, SECP_P)
    x = (lam * lam - p[0] - q[0]) % SECP_P
    return x, (lam * (p[0] - x) - p[1]) % SECP_P


def ec_mul(k, p):
    r = None
    while k:
        if k & 1:
            r = ec_add(r, p)
        p, k = ec_add(p, p), k >> 1
    return r


def node_public(seed):
    """A [validation_seed]'s validator key: xrpld's secp256k1 ROOT key of the seed (generateSecretKey), not the
    account key; checked against a running node's pubkey_validator before the drill."""
    ent = unb58(seed, 21)[1:17]
    i = 0
    while True:
        sk = int.from_bytes(hashlib.sha512(ent + i.to_bytes(4, "big")).digest()[:32], "big")
        if 0 < sk < SECP_N:
            break
        i += 1
    x, y = ec_mul(sk, SECP_G)
    p = b"\x1c" + bytes([2 + (y & 1)]) + x.to_bytes(32, "big")
    return b58(p + hashlib.sha256(hashlib.sha256(p).digest()).digest()[:4])


def account_id(addr):
    return unb58(addr)[1:21]


def amendment_id(name):
    return hashlib.sha512(name.encode()).hexdigest()[:64].upper()


def now_ripple():
    return int(time.time()) - RIPPLE_EPOCH


def mem_free_gb():
    for line in open("/proc/meminfo"):
        if line.startswith("MemAvailable:"):
            return int(line.split()[1]) / 1048576
    return 0


def disk_free_gb(path):
    st = os.statvfs(path)
    return st.f_bavail * st.f_frsize / 2 ** 30


class Fail(Exception):
    pass


def need(ok, what):
    if not ok:
        raise Fail(what)


# ---- the network ------------------------------------------------------------------------------------------------------

class Net:
    more_config = ()   # further lines of each node's configuration (later drills)

    def __init__(self, name, server, nid, base, amends, veto, run, log):
        self.name, self.server, self.nid, self.base = name, server, nid, base
        self.amends, self.veto, self.run, self.log = amends, veto, run, log
        self.procs = {}

    def rpc_port(self, i):
        return self.base + 10 + i

    def rpc(self, method, node=1, timeout=60, **params):
        body = json.dumps({"method": method, "params": [params]}).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{self.rpc_port(node)}", body,
                                     {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())["result"]

    def start(self, ref):
        os.makedirs(self.run, exist_ok=True)
        seeds = [new_seed() for _ in range(3)]
        pubs = [node_public(s) for s in seeds]
        for i in (1, 2, 3):
            d = os.path.join(self.run, f"n{i}")
            os.makedirs(os.path.join(d, "db"), exist_ok=True)
            others = [f"127.0.0.1 {self.base + m}" for m in (1, 2, 3) if m != i]
            cfg = "\n".join([
                "[server]", "port_peer", "port_rpc", "",
                "[port_peer]", f"port = {self.base + i}", "ip = 127.0.0.1", "protocol = peer", "",
                "[port_rpc]", f"port = {self.rpc_port(i)}", "ip = 127.0.0.1", "admin = 127.0.0.1", "protocol = http",
                "",
                "[network_id]", str(self.nid), "", "[peer_private]", "1", "",
                "[ips]", *others, "", "[ips_fixed]", *others, "",
                "[sntp_servers]", "127.0.0.1", "",
                "[node_size]", "tiny", "", "[node_db]", "type=NuDB", f"path={d}/db/nudb", "",
                "[database_path]", f"{d}/db", "", "[debug_logfile]", f"{d}/debug.log", "",
                "[amendment_majority_time]", "15 minutes", "",
                "[validation_seed]", seeds[i - 1], "", "[validators]", *pubs, "",
                "[features]", *self.amends, "",
                "[amendments]", *[f"{amendment_id(a)} {a}" for a in self.amends], "",
                "[veto_amendments]", *[f"{amendment_id(a)} {a}" for a in self.veto], "",
                "[rpc_startup]", '{ "command": "log_level", "severity": "warning" }', "",
                "[ssl_verify]", "0", "", *self.more_config])
            path = os.path.join(d, "xrpld.cfg")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(cfg)
        seeds.clear()
        for i in (1, 2, 3):
            d = os.path.join(self.run, f"n{i}")
            out = open(os.path.join(d, "stdout.log"), "a")
            self.procs[i] = subprocess.Popen(["nice", "-n", "5", self.server, "--conf", os.path.join(d, "xrpld.cfg"),
                                              "--quorum", "2", "--start"], stdout=out, stderr=out,
                                             stdin=subprocess.DEVNULL, start_new_session=True)
        self.log(f"   xrpld PIDs: {[p.pid for p in self.procs.values()]}")

    def pids(self):
        return [p.pid for p in self.procs.values() if p.poll() is None]

    def sockets(self):
        out = subprocess.run(["ss", "-tunapH"], capture_output=True, text=True).stdout.splitlines()
        return [line for line in out if any(f"pid={p}," in line for p in self.pids())]

    @staticmethod
    def nonlocal_lines(lines):
        """A line whose peer is neither loopback nor a wildcard, or a listening socket not on 127.0.0.1."""
        bad = []
        ok_peer = ("127.0.0.1:", "0.0.0.0:", "*:", "[::]:", "[::ffff:127.0.0.1]:", "[::1]:")
        for line in lines:
            cols = line.split()
            if len(cols) < 6:
                continue
            state, local, peer = cols[1], cols[4], cols[5]
            if not peer.startswith(ok_peer):
                bad.append(line)
            elif state == "LISTEN" and not local.startswith("127.0.0.1:"):
                bad.append(line)
        return bad

    def info(self, node=1):
        try:
            return self.rpc("server_info", node=node, timeout=10)["info"]
        except Exception:
            return {}

    def validated(self, node=1):
        return (self.info(node).get("validated_ledger") or {}).get("seq", 0)

    def validated_close_time(self):
        try:
            return int(self.rpc("ledger", ledger_index="validated")["ledger"]["close_time"])
        except Exception:
            return 0

    def wait_formed(self, secs=400):
        t0 = time.time()
        while time.time() - t0 < secs:
            states = [(self.info(i).get("server_state"), self.validated(i)) for i in (1, 2, 3)]
            if all(s == "proposing" and v >= 3 for s, v in states):
                self.log(f"   formed in {int(time.time() - t0)} s: {states}")
                return True
            for i, p in self.procs.items():
                need(p.poll() is None, f"n{i} exited ({p.returncode})")
            time.sleep(2)
        return False

    def stop(self):
        for p in self.procs.values():
            if p.poll() is None:
                p.terminate()
        t0 = time.time()
        while time.time() - t0 < 20 and any(p.poll() is None for p in self.procs.values()):
            time.sleep(1)
        for p in self.procs.values():
            if p.poll() is None:
                p.kill()
        for i in (1, 2, 3):
            path = os.path.join(self.run, f"n{i}", "xrpld.cfg")
            if os.path.exists(path):
                subprocess.run(["shred", "-u", path])

    def account(self, addr, ledger="current"):
        return self.rpc("account_info", account=addr, ledger_index=ledger).get("account_data")

    def seq(self, addr):
        return self.account(addr)["Sequence"]

    def fees(self):
        v = self.rpc("server_state")["state"]["validated_ledger"]
        return int(v["base_fee"]), int(v["reserve_inc"])

    def current(self):
        return self.rpc("ledger_current")["ledger_current_index"]

    def amendment(self, name):
        r = self.rpc("feature", feature=amendment_id(name))
        v = r.get(amendment_id(name)) or next((x for x in r.values() if isinstance(x, dict)), {})
        return {"enabled": bool(v.get("enabled")), "majority": v.get("majority") or r.get("majority"),
                "vetoed": v.get("vetoed")}

    def vote(self, names):
        for i in (1, 2, 3):
            for n in names:
                self.rpc("feature", node=i, feature=amendment_id(n), vetoed=False)

    def tx(self, h):
        try:
            return self.rpc("tx", transaction=h)
        except Exception:
            return {}

    def wait_tx(self, h, lls, secs=240):
        t0 = time.time()
        while time.time() - t0 < secs:
            t = self.tx(h)
            if t.get("validated"):
                return t
            if lls and self.validated() > int(lls):
                return None
            time.sleep(1)
        return None


# ---- the SDK, the engine, the driver ------------------------------------------------------------------------------

class Ref:
    def __init__(self, path, nid):
        self.path, self.nid = path, nid

    def raw(self, args, stdin=None):
        p = subprocess.run([self.path, *args], capture_output=True, text=True, input=stdin, timeout=900)
        cmd = args[4] if args[0].startswith("-") else args[0]
        try:
            v = json.loads(p.stdout)
        except Exception:
            raise Fail(f"SDK {cmd}: no JSON ({p.stderr.strip()[-300:]})")
        if isinstance(v, dict) and "error" in v:
            raise Fail(f"SDK {cmd}: {str(v['error'])[:300]}")
        return v

    def __call__(self, args, stdin=None):
        return self.raw(["--profile", "alphanet", "--network-id", str(self.nid), *args], stdin)


class Checker:
    def __init__(self, path, rpc_port, nid, errlog, extra=()):
        env = {k: v for k, v in os.environ.items() if not k.startswith("XRPL_FEATURE_")}
        self.args = list(extra)
        self.p = subprocess.Popen([path, "--rpc", f"http://127.0.0.1:{rpc_port}", "--network-id", str(nid),
                                   "--profile", "alphanet", *extra], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=errlog, text=True, env=env)
        self.lock = threading.Lock()

    def check(self, blob, label="x"):
        with self.lock:
            self.p.stdin.write(json.dumps({"id": label, "blob": blob, "ledgers": ["validated"]}) + "\n")
            self.p.stdin.flush()
            line = self.p.stdout.readline()
        v = json.loads(line)
        c = (v.get("checks") or [{}])[0]
        pred = c.get("predicted") or {}
        return {"verdict": c.get("verdict"), "reason": c.get("reason"), "error": c.get("error") or v.get("error"),
                "predicted": pred.get("code") or (("Unknown: " + pred["unknown"]) if "unknown" in pred else None),
                "ledger_index": c.get("ledger_index"), "parent_close_time": c.get("parent_close_time"),
                "in_flight": c.get("in_flight"), "in_flight_note": c.get("in_flight_note"),
                "in_flight_noted": v.get("in_flight_noted"), "authority_note": c.get("authority_note"),
                "receipt_image_ids": c.get("receipt_image_ids"), "verify_us": c.get("verify_us"),
                "checker_options": " ".join("<our IDs>" if a.startswith("4f69") else a for a in self.args)}

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(timeout=10)
        except Exception:
            self.p.kill()


class Driver:
    """The lab's mpt-crypto driver (ballot-proof-driver, built with the P, E and C commands)."""

    def __init__(self, path):
        self.p = subprocess.Popen([path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def __call__(self, line):
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()
        out = self.p.stdout.readline().strip()
        need(out and not out.startswith("ERR"), f"driver: {out or 'no answer'}")
        return out

    def close(self):
        try:
            self.p.stdin.write("Q\n")
            self.p.stdin.flush()
            self.p.wait(timeout=10)
        except Exception:
            self.p.kill()


class Acct:
    def __init__(self, ref, kt, seed=None, label=""):
        self.kt, self.seed, self.label = kt, seed or new_seed(), label
        if kt == "uov":
            k = ref(["uov-derive", self.seed])
            self.reference = k["reference"]
        else:
            k = ref(["keys-as", self.seed, kt])
        self.address, self.public_key = k["address"], k["public_key"]

    @classmethod
    def genesis(cls):
        g = cls.__new__(cls)
        g.kt, g.seed, g.address, g.public_key, g.label = "secp256k1", GENESIS_SEED, GENESIS, None, "genesis"
        return g


# ---- the drill --------------------------------------------------------------------------------------------------------

class Drill:
    def __init__(self, a):
        self.a = a
        self.out = os.path.join(a.dir, "out", a.net)
        os.makedirs(self.out, exist_ok=True)
        self.console = open(os.path.join(self.out, "console.log"), "a")
        self.rows, self.notes, self.accounts = [], {}, {}
        self.stop_traffic = threading.Event()
        self.abort = None
        self.lockfile = open(os.path.join(a.dir, "heavy.lock"), "a")

    def log(self, s):
        line = f"{time.strftime('%H:%M:%S')} [{self.a.net}] {s}"
        print(line, flush=True)
        self.console.write(line + "\n")
        self.console.flush()

    def save(self):
        rec = {"net": self.a.net, "what": self.what, "server": self.server_label, "network_id": self.nid,
               "image_ids": self.image_ids, "accounts": self.accounts, "notes": self.notes, "rows": self.rows}
        tmp = os.path.join(self.out, "rows.json.tmp")
        with open(tmp, "w") as f:
            json.dump(rec, f, indent=1)
        os.replace(tmp, os.path.join(self.out, "rows.json"))

    def name(self, acct, label):
        acct.label = label
        self.accounts[label] = {"address": acct.address, "key_type": acct.kt}
        return acct

    # -- the heavy lock: a proof, or a row whose timing matters (one at a time on the machine)

    def heavy(self):
        d = self

        class L:
            def __enter__(self):
                fcntl.flock(d.lockfile, fcntl.LOCK_EX)

            def __exit__(self, *e):
                fcntl.flock(d.lockfile, fcntl.LOCK_UN)
        return L()

    # -- the watcher: sockets, memory, disk, every 30 s

    def watcher(self):
        def loop():
            while not self.stop_traffic.is_set():
                try:
                    bad = Net.nonlocal_lines(self.net.sockets())
                    if bad:
                        self.abort = "a socket outside 127.0.0.1"
                        self.notes["nonlocal_sockets"] = bad
                        self.log("   A SOCKET OUTSIDE 127.0.0.1: stopping this network now")
                        self.net.stop()
                        return
                    if disk_free_gb(self.a.dir) < 25.5:
                        self.abort = "less than 25.5 GB free on the drill's disk"
                    if mem_free_gb() < 8:
                        self.abort = "less than 8 GB of memory available"
                except Exception as e:
                    self.log(f"   watcher: {e}")
                time.sleep(30)
        threading.Thread(target=loop, daemon=True).start()

    def check_abort(self):
        need(self.abort is None, f"stopped by the watcher: {self.abort}")

    # -- signing and submitting

    def fill(self, tx, who, fee=None, ticket=None, lls=20):
        t = dict(tx)
        t.setdefault("Account", who.address)
        if ticket is not None:
            t["Sequence"], t["TicketSequence"] = 0, ticket
        else:
            t.setdefault("Sequence", self.net.seq(t["Account"]))
        t.setdefault("Fee", str(fee if fee is not None else self.base_fee))
        t.setdefault("Flags", 0)
        t.setdefault("LastLedgerSequence", self.net.current() + lls)
        if self.nid > 1024:
            t["NetworkID"] = self.nid
        return t

    def sign(self, tx, who, rpc=False):
        """The SDK (network above 1024), or xrpld's admin sign on 127.0.0.1 (network 0; and a transaction too large
        for a command-line argument, 128 KB)."""
        if self.nid > 1024 and not rpc:
            if who.kt == "uov":
                return self.ref(["uov-sign", who.seed, json.dumps(tx)])
            return self.ref(["sign-as", who.seed, who.kt, json.dumps(tx)])
        r = self.net.rpc("sign", tx_json=tx, seed=who.seed, key_type=who.kt, offline=True)
        need("tx_blob" in r, f"xrpld sign: {r.get('error_exception') or r.get('error_message') or r.get('error')}")
        if who.public_key:
            need(r["tx_json"]["SigningPubKey"].upper() == who.public_key.upper(),
                 f"xrpld sign: the key of {who.label} is the SDK's")
        return {"tx_json": r["tx_json"], "tx_blob": r["tx_blob"], "hash": r["tx_json"]["hash"]}

    def go(self, rid, intent, signed, want_x, want_e, want_p=None, wait=True, checker=None, also=(), after=None,
           signer=""):
        """One row. want_x: xrpld's result ("Retired" = the ingress refusal; "as applied" = recorded only); want_e:
        "Valid", "Invalid: <reason prefix>" or "Held: <reason prefix>"; want_p: a prefix of the prediction (None: the
        table states none)."""
        self.check_abort()
        if callable(signed):
            try:
                signed = signed()
            except Fail as e:
                row = {"id": rid, "intent": intent, "signed_by": signer, "not_signed": str(e),
                       "expected": {"xrpld": want_x, "engine": want_e, "prediction": want_p}, "engine": {},
                       "xrpld": {"submit": "(not submitted)", "detail": "", "final": None, "ledger_index": None},
                       "xrpld_as_expected": False, "engine_as_expected": False, "match": False}
                self.rows.append(row)
                self.save()
                self.log(f"DIFF {rid:9} NOT SIGNED: {str(e)[:120]}")
                return row
        blob = signed["tx_blob"].upper()
        tj = signed.get("tx_json") or {}
        h = (signed.get("hash") or tj.get("hash") or "").upper()
        pre = {name: c.check(blob, rid) for name, c in also}
        eng = (checker or self.checker).check(blob, rid)
        r = self.net.rpc("submit", tx_blob=blob)
        prelim = r.get("engine_result") or r.get("error") or ""
        detail = r.get("engine_result_message") or r.get("error_exception") or r.get("error_message") or ""
        answer = {k: r.get(k) for k in ("engine_result", "engine_result_message", "error", "error_exception",
                                        "applied", "broadcast", "kept", "queued", "accepted") if k in r}
        row = {"id": rid, "intent": intent, "tx_type": tj.get("TransactionType"), "hash": h, "signed_by": signer,
               "blob_bytes": len(blob) // 2, "blob_sha256": hashlib.sha256(bytes.fromhex(blob)).hexdigest(),
               "fee": tj.get("Fee"), "sequence": tj.get("Sequence"), "ticket": tj.get("TicketSequence"),
               "last_ledger_sequence": tj.get("LastLedgerSequence"),
               "expected": {"xrpld": want_x, "engine": want_e, "prediction": want_p},
               "engine": eng, "engine_before": pre,
               "xrpld": {"submit": prelim, "detail": detail, "answer": answer, "final": None, "ledger_index": None}}
        row["blob"] = blob
        self.rows.append(row)
        if wait:
            self.settle(row, after)
        else:
            self.judge(row)
        return row

    def settle(self, row, after=None):
        x = row["xrpld"]
        if x["submit"].startswith(("tes", "tec", "ter")):
            t = self.net.wait_tx(row["hash"], row.get("last_ledger_sequence"))
            if t:
                x["final"], x["ledger_index"] = t["meta"]["TransactionResult"], t["ledger_index"]
                rb = self.net.rpc("tx", transaction=row["hash"], binary=True)
                raw = str(rb.get("tx_blob") or rb.get("tx") or "")
                x["ledger_blob_equal"] = hashlib.sha256(bytes.fromhex(raw)).hexdigest() == row["blob_sha256"]
            else:
                x["final"] = "not in a validated ledger"
        if after:
            row["ledger_check"] = after()
        self.judge(row)

    def judge(self, row):
        want_x, want_e, want_p = row["expected"]["xrpld"], row["expected"]["engine"], row["expected"]["prediction"]
        x, eng = row["xrpld"], row["engine"]
        got_x = x["final"] or (x["detail"] if x["submit"] == "invalidTransaction" else x["submit"])
        if want_x == "Retired":
            x_ok = x["submit"] == "invalidTransaction" and RETIRED in x["detail"]
        elif want_x == "as applied":
            x_ok = True
        else:
            x_ok = got_x == want_x
        v, why = eng.get("verdict") or "", eng.get("reason") or ""
        kind, _, prefix = want_e.partition(": ")
        e_ok = v == kind and (not prefix or why.startswith(prefix) or prefix in why)
        p_ok = want_p is None or str(eng.get("predicted")).startswith(want_p)
        row.update(xrpld_result=got_x, xrpld_as_expected=x_ok, engine_as_expected=e_ok and p_ok,
                   match=x_ok and e_ok and p_ok)
        if row.get("ledger_check_expected") is not None:
            lc_ok = all((row.get("ledger_check") or {}).get(k) == v2 for k, v2 in row["ledger_check_expected"].items())
            row["ledger_check_as_expected"] = lc_ok
            row["match"] = row["match"] and lc_ok
        self.save()
        self.log(f"{'ok  ' if row['match'] else 'DIFF'} {row['id']:9} xrpld {str(got_x)[:44]:44} engine {v} "
                 f"{why[:36]!r} pred {str(eng.get('predicted'))[:56]}")

    def setup(self, intent, signed, wait=True):
        """A setup transaction: it must apply."""
        self.check_abort()
        blob = signed["tx_blob"].upper()
        tj = signed.get("tx_json") or {}
        h = (signed.get("hash") or tj.get("hash") or "").upper()
        r = self.net.rpc("submit", tx_blob=blob)
        prelim = r.get("engine_result") or r.get("error")
        need(prelim in ("tesSUCCESS", "terQUEUED"),
             f"setup {intent}: {prelim} {r.get('engine_result_message') or r.get('error_exception') or ''}")
        self.notes.setdefault("setup", []).append({"intent": intent, "hash": h, "tx_type": tj.get("TransactionType")})
        if wait:
            t = self.net.wait_tx(h, tj.get("LastLedgerSequence"))
            need(t and t["meta"]["TransactionResult"] == "tesSUCCESS",
                 f"setup {intent}: {t and t['meta']['TransactionResult']}")
            return t
        return None

    def fund(self, accts, drops=100_000_000_000):
        g = Acct.genesis()
        seq = self.net.seq(GENESIS)
        last = None
        for a in accts:
            tx = self.fill({"TransactionType": "Payment", "Destination": a.address, "Amount": str(drops),
                            "Sequence": seq}, g, lls=40)
            seq += 1
            last = self.sign(tx, g)
            self.setup(f"fund {a.label} ({a.kt})", last, wait=False)
        self.net.wait_tx(last["hash"].upper(), None)
        for a in accts:
            need(self.net.account(a.address, "validated") is not None, f"funded {a.label}")

    def tickets(self, who, n):
        s0 = self.net.seq(who.address)
        self.setup(f"TicketCreate {who.label} ({n})", self.sign(self.fill({"TransactionType": "TicketCreate",
                                                                           "TicketCount": n}, who), who))
        return list(range(s0 + 1, s0 + 1 + n))

    # -- ledger pace: no-op AccountSets from a post-quantum account, so that ledgers close every few seconds

    def traffic(self, who):
        self.pace = {"account": who.label, "address": who.address, "first_sequence": self.net.seq(who.address)}

        def loop():
            seq = None
            while not self.stop_traffic.is_set():
                try:
                    if seq is None:
                        seq = self.net.seq(who.address)
                    s = self.sign(self.fill({"TransactionType": "AccountSet", "Sequence": seq}, who, lls=40), who)
                    r = self.net.rpc("submit", tx_blob=s["tx_blob"])
                    seq = seq + 1 if (r.get("engine_result") or "").startswith(("tes", "terQUEUED")) else None
                except Exception:
                    seq = None
                    time.sleep(2)
                time.sleep(1.5)
        threading.Thread(target=loop, daemon=True).start()

    def wait_enabled(self, names, secs=7200):
        t0, last = time.time(), None
        while time.time() - t0 < secs:
            self.check_abort()
            st = {n: self.net.amendment(n) for n in names}
            line = ", ".join(f"{n}: {'on' if v['enabled'] else ('majority' if v['majority'] else 'voting')}"
                             for n, v in st.items())
            if line != last:
                self.log(f"   amendments at validated {self.net.validated()}: {line}")
                last = line
            if all(v["enabled"] for v in st.values()):
                self.notes.setdefault("enabled_at", {}).update({n: self.net.validated() for n in names})
                return True
            time.sleep(20)
        return False

    def wait_close_time(self, t, what):
        """Until a validated ledger closed after `t` (Ripple epoch seconds), then one more."""
        t0 = time.time()
        while self.net.validated_close_time() <= t:
            self.check_abort()
            need(time.time() - t0 < 900, f"no validated ledger after {what}")
            time.sleep(3)
        v = self.net.validated()
        while self.net.validated() <= v:
            time.sleep(1)

    def prove(self, args, out, what):
        """One proof at a time on the machine (the heavy lock), all cores, niced; stopped if memory runs short."""
        with self.heavy():
            while mem_free_gb() < 16:
                self.log(f"   {what}: waiting for 16 GB of memory ({mem_free_gb():.1f} free)")
                time.sleep(30)
            need(disk_free_gb(self.a.dir) >= 26, "disk below 26 GB before a proof")
            env = dict(os.environ, RISC0_HOME=self.a.r0home)
            env["PATH"] = self.a.r0path + ":" + env["PATH"]
            env.pop("RISC0_DEV_MODE", None)
            t0, low = time.time(), 99.0
            log = open(os.path.join(self.out, "prover.log"), "a")
            p = subprocess.Popen(["nice", "-n", "10", *args], stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                                 env=env)
            self.log(f"   {what}: prover PID {p.pid}")
            while p.poll() is None:
                low = min(low, mem_free_gb())
                if low < 8:
                    p.kill()
                    p.wait()
                    raise Fail(f"{what}: stopped, memory under 8 GB")
                if time.time() - t0 > 5400:
                    p.kill()
                    p.wait()
                    raise Fail(f"{what}: over 90 minutes")
                time.sleep(2)
            secs = time.time() - t0
            need(p.returncode == 0 and os.path.exists(out), f"{what}: the prover exited {p.returncode}")
            self.notes.setdefault("proofs", {})[what] = {"seconds": round(secs), "bytes": os.path.getsize(out),
                                                          "lowest_memory_available_gb": round(low, 1)}
            self.log(f"   {what}: {round(secs)} s, {os.path.getsize(out):,} bytes")
            return secs

    def work_file(self, prefix, text=None):
        work = os.path.join(self.out, "work")
        os.makedirs(work, mode=0o700, exist_ok=True)
        p = os.path.join(work, f"{prefix}-{secrets.token_hex(4)}")
        if text is not None:
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(text)
        return p

    def entry(self, **q):
        r = self.net.rpc("ledger_entry", ledger_index="validated", **q)
        return r.get("node") or {}

    def root(self, addr):
        a = self.net.account(addr, "validated") or {}
        return {"RegularKey": a.get("RegularKey"), "master_disabled": bool(a.get("Flags", 0) & LSF_DISABLE_MASTER)}


# ---- S: §5.1 and §5.2 -------------------------------------------------------------------------------------------------

def run_S(d):
    ref, net = d.ref, d.net
    kts = ["secp256k1", "ed25519", "dilithium", "falcon", "ml-dsa-65", "sphincs", "shrincs", "p256"]
    A = {kt: d.name(Acct(ref, kt), f"A-{kt}") for kt in kts}
    U = d.name(Acct(ref, "uov"), "U (UOV)")
    W = d.name(Acct(ref, "p256"), "W (P-256, WebAuthn)")
    MQ, BQ, CQ, DQ, T = (d.name(Acct(ref, "dilithium"), n) for n in ("MQ", "BQ", "CQ", "DQ", "T"))
    A2, B2 = d.name(Acct(ref, "dilithium"), "A2 (channel source)"), d.name(Acct(ref, "ml-dsa-65"), "B2 (destination)")
    K1, K2, K3 = (d.name(Acct(ref, kt), n) for kt, n in (("secp256k1", "K1"), ("ed25519", "K2"), ("secp256k1", "K3")))
    Kc = d.name(Acct(ref, "secp256k1"), "Kc (claim key)")
    d.fund([*A.values(), U, W, MQ, BQ, CQ, DQ, T, A2, B2])
    d.traffic(T)
    s = ref(["uov-pqkeyset-a", U.seed, json.dumps(d.fill({"TransactionType": "PQKeySet"}, U,
                                                         fee=d.base_fee + 50_000))])
    d.setup("UOV PQKeySet", s)
    d.setup("SignerListSet MQ", d.sign(d.fill({"TransactionType": "SignerListSet", "SignerQuorum": 1, "SignerEntries": [
        {"SignerEntry": {"Account": A["secp256k1"].address, "SignerWeight": 1}},
        {"SignerEntry": {"Account": A["p256"].address, "SignerWeight": 1}}]}, MQ), MQ))

    def channel(src, dst, key, **extra):
        s = d.sign(d.fill(dict({"TransactionType": "PaymentChannelCreate", "Amount": "100000000",
                                "Destination": dst.address, "SettleDelay": 60, "PublicKey": key.public_key}, **extra),
                          src), src)
        t = d.setup(f"PaymentChannelCreate {src.label} to {dst.label}", s)
        return next(n["CreatedNode"]["LedgerIndex"] for n in t["meta"]["AffectedNodes"]
                    if n.get("CreatedNode", {}).get("LedgerEntryType") == "PayChannel")

    chan_c = channel(CQ, DQ, Kc)
    chan = channel(A2, B2, K1)
    d.notes.update(claim_channel=chan_c, rotate_channel=chan)

    def pay(who, half, rid, want_x, want_e):
        tx = d.fill({"TransactionType": "Payment", "Destination": T.address, "Amount": "1000000"}, who)
        s = ref(["passkey-sign", who.seed, json.dumps(tx)]) if who is W else d.sign(tx, who)
        d.go(rid, f"{half}: a Payment signed by {who.label}", s, want_x, want_e,
             signer=f"{who.kt}{' (WebAuthn PasskeySignature)' if who is W else ''}, our SDK")

    def multi(by, half, rid, want_x, want_e):
        tx = d.fill({"TransactionType": "Payment", "Destination": T.address, "Amount": "1000000"}, MQ,
                    fee=d.base_fee * 2)
        s = ref(["multisign", json.dumps(tx), f"{by.seed}:{by.kt}:key"])
        d.go(rid, f"{half}: MQ (ML-DSA-44) multi-signed by its {by.kt} signer", s, want_x, want_e,
             signer=f"{by.kt} multi-signer, our SDK")

    def batch(by, half, rid, want_x, want_e):
        bseq = net.seq(BQ.address)
        inner = lambda acct, seq: {"RawTransaction": {"TransactionType": "Payment", "Account": acct,  # noqa
                                   "Destination": T.address, "Amount": "1000000", "Fee": "0", "Sequence": seq,
                                   "Flags": 0x40000000, "SigningPubKey": "", "NetworkID": d.nid}}
        b = d.fill({"TransactionType": "Batch", "Flags": 0x00010000, "Sequence": bseq,
                    "RawTransactions": [inner(BQ.address, bseq + 1), inner(by.address, net.seq(by.address))]},
                   BQ, fee=d.base_fee * 10)
        bs = ref(["batch-signers", json.dumps(b), f"{by.seed}:{by.kt}:{by.address}:key"])["tx_json"]
        d.go(rid, f"{half}: a Batch (BQ, ML-DSA-44) with a {by.kt} BatchSigner", d.sign(bs, BQ), want_x, want_e,
             signer=f"ML-DSA-44 outer, {by.kt} BatchSigner, our SDK")

    # §5.2's first row, then §5.1 before the sunset
    s = ref(["rotate-sign", "dilithium", json.dumps(d.fill({"Channel": chan, "PublicKey": K2.public_key}, A2))],
            stdin=A2.seed)
    d.go("5.2-1", "PaymentChannelRotate before its amendment", s, "temDISABLED", "Invalid: temDISABLED",
         signer="ML-DSA-44, our SDK rotate-sign")
    for kt in kts:
        pay(A[kt], "before QuantumSunset", f"5.1-b-{kt}", "tesSUCCESS", "Valid")
    pay(U, "before QuantumSunset", "5.1-b-uov", "tesSUCCESS", "Valid")
    pay(W, "before QuantumSunset", "5.1-b-webauthn", "tesSUCCESS", "Valid")
    multi(A["secp256k1"], "before QuantumSunset", "5.1-b-ms-secp", "tesSUCCESS", "Valid")
    multi(A["p256"], "before QuantumSunset", "5.1-b-ms-p256", "tesSUCCESS", "Valid")
    batch(A["secp256k1"], "before QuantumSunset", "5.1-b-bt-secp", "tesSUCCESS", "Valid")
    batch(A["p256"], "before QuantumSunset", "5.1-b-bt-p256", "tesSUCCESS", "Valid")
    net.vote(["QuantumSunset", "PaymentChannelRotate"])
    d.log("   voted: QuantumSunset, PaymentChannelRotate")
    need(d.wait_enabled(["QuantumSunset", "PaymentChannelRotate"]), "the vote did not enable them")

    # §5.1 after the sunset
    for kt in kts:
        retired = kt in ("secp256k1", "ed25519")
        pay(A[kt], "after QuantumSunset", f"5.1-a-{kt}", "Retired" if retired else "tesSUCCESS",
            ("Invalid: " + RETIRED) if retired else "Valid")
    pay(U, "after QuantumSunset", "5.1-a-uov", "tesSUCCESS", "Valid")
    pay(W, "after QuantumSunset", "5.1-a-webauthn", "tesSUCCESS", "Valid")
    multi(A["secp256k1"], "after QuantumSunset", "5.1-a-ms-secp", "Retired", "Invalid: " + RETIRED)
    multi(A["p256"], "after QuantumSunset", "5.1-a-ms-p256", "tesSUCCESS", "Valid")
    batch(A["secp256k1"], "after QuantumSunset", "5.1-a-bt-secp", "Retired", "Invalid: " + RETIRED)
    batch(A["p256"], "after QuantumSunset", "5.1-a-bt-p256", "tesSUCCESS", "Valid")
    sig = ref(["channel-claim", Kc.seed, "secp256k1", chan_c, "1000000"])
    s = d.sign(d.fill({"TransactionType": "PaymentChannelClaim", "Channel": chan_c, "Balance": "1000000",
                       "Amount": "1000000", "PublicKey": Kc.public_key, "Signature": sig["signature"]}, DQ), DQ)
    d.go("5.1-a-claim", "after QuantumSunset: a claim signed by a secp256k1 channel key, sent by its ML-DSA-44 "
         "destination", s, "tesSUCCESS", "Valid", signer="ML-DSA-44 (the claim's Signature: secp256k1)")

    # §5.2
    def rot(rid, intent, who, ch, key, want_x, want_e, want_p=None, after=None):
        s = ref(["rotate-sign", who.kt, json.dumps(d.fill({"Channel": ch, "PublicKey": key}, who))], stdin=who.seed)
        return d.go(rid, intent, s, want_x, want_e, want_p, after=after, signer=f"{who.kt}, our SDK rotate-sign")

    def claim(rid, intent, key, drops, want_x, want_p):
        sg = ref(["channel-claim", key.seed, key.kt, chan, str(drops)])
        s = d.sign(d.fill({"TransactionType": "PaymentChannelClaim", "Channel": chan, "Balance": str(drops),
                           "Amount": str(drops), "PublicKey": key.public_key, "Signature": sg["signature"]}, B2), B2)
        return d.go(rid, intent, s, want_x, "Valid", want_p, signer=f"ML-DSA-65 (the claim's Signature: {key.kt})")

    def chan_state():
        n = d.entry(index=chan)
        return {k: n.get(k) for k in ("PublicKey", "PreviousPublicKey", "PreviousKeyExpiration", "SettleDelay",
                                      "Balance")}

    zero = "00" * 32
    s = d.sign(d.fill({"TransactionType": "PaymentChannelRotate", "Channel": zero, "PublicKey": K2.public_key}, A2),
               A2)
    d.go("5.2-2a", "Rotate with a zero Channel", s, "temMALFORMED", "Invalid: temMALFORMED", signer="ML-DSA-44")
    s = d.sign(d.fill({"TransactionType": "PaymentChannelRotate", "Channel": chan, "PublicKey": U.reference}, A2), A2)
    d.go("5.2-2b", "Rotate to a UOV reference key", s, "temMALFORMED", "Invalid: temMALFORMED", signer="ML-DSA-44")
    rot("5.2-3", "Rotate by the destination", B2, chan, K2.public_key, "tecNO_PERMISSION", "Valid", "tecNO_PERMISSION")
    rot("5.2-4", "Rotate to the channel's own key", A2, chan, K1.public_key, "tecDUPLICATE", "Valid", "tecDUPLICATE")
    with d.heavy():  # timing matters from here: no proof on the machine meanwhile
        r = rot("5.2-5", "Rotate to a new key K2", A2, chan, K2.public_key, "tesSUCCESS", "Valid", "tesSUCCESS",
                after=chan_state)
        st = r["ledger_check"]
        led = net.rpc("ledger", ledger_index=r["xrpld"]["ledger_index"])["ledger"]
        exp = st.get("PreviousKeyExpiration")
        d.notes["rotation"] = {"ledger": r["xrpld"]["ledger_index"], "parent_close_time": led.get("parent_close_time"),
                               "PreviousKeyExpiration": exp,
                               "parent_close_time_plus_settle_delay": int(led.get("parent_close_time") or 0) + 60}
        r["ledger_check_expected"] = {"PreviousPublicKey": K1.public_key, "PublicKey": K2.public_key,
                                      "PreviousKeyExpiration": int(led.get("parent_close_time") or 0) + 60}
        d.judge(r)
        need(exp, "no PreviousKeyExpiration")
        rot("5.2-6", "A second rotate before PreviousKeyExpiration", A2, chan, K3.public_key, "tecTOO_SOON", "Valid",
            "tecTOO_SOON")
        claim("5.2-7", "A claim signed by the old key K1, well before PreviousKeyExpiration", K1, 1_000_000,
              "tesSUCCESS", "Unknown: the claim's key is its previous key")
        claim("5.2-8", "A claim signed by K2", K2, 2_000_000, "tesSUCCESS", "Unknown: the claim's key is the channel's")
        d.notes["claims_before_expiration_last_close_time"] = net.validated_close_time()
        d.wait_close_time(exp + 30, "PreviousKeyExpiration + 30 s")
        claim("5.2-9", "A claim signed by K1, well after PreviousKeyExpiration", K1, 3_000_000, "tecNO_PERMISSION",
              "tecNO_PERMISSION")
        r = rot("5.2-10", "A second rotate after PreviousKeyExpiration", A2, chan, K3.public_key, "tesSUCCESS", "Valid",
                "tesSUCCESS", after=chan_state)
        r["ledger_check_expected"] = {"PreviousPublicKey": K2.public_key, "PublicKey": K3.public_key}
        d.judge(r)
        cancel = now_ripple() + 40
        chan2 = channel(A2, B2, K1, CancelAfter=cancel)
        d.notes["expiring_channel"] = {"channel": chan2, "CancelAfter": cancel}
        d.wait_close_time(cancel + 10, "CancelAfter + 10 s")
        r = rot("5.2-11", "Rotate of an expired channel (CancelAfter passed): closed", A2, chan2, K2.public_key,
                "tesSUCCESS", "Valid", "tesSUCCESS", after=lambda: {"channel_present": bool(d.entry(index=chan2))})
        r["ledger_check_expected"] = {"channel_present": False}
        d.judge(r)


# ---- X1, X2: §5.3 on XRPLF's own proofs (network 0) --------------------------------------------------------------------

def run_X(d, which):
    ref, net = d.ref, d.net
    nova = d.name(Acct(ref, "dilithium", seed=jtx_seed("nova")), "nova")
    nova65 = d.name(Acct(ref, "ml-dsa-65", seed=jtx_seed("nova65")), "nova65")
    bob = d.name(Acct(ref, "secp256k1", seed=jtx_seed("bob")), "bob")
    ed_master = d.name(Acct(ref, "ed25519", seed=GENESIS_SEED), "edMaster")
    T = d.name(Acct(ref, "dilithium"), "T")
    g = Acct.genesis()
    d.accounts["genesis"] = {"address": GENESIS, "key_type": "secp256k1"}
    need((nova.address, nova65.address, bob.address, ed_master.address) == (
        "rhyKhUprSx9a4hNyaEkqnH6Si6Bz8rBt67", "rshhxAoaNhfqzBupwXQZZ4AQ5FCcp9W1hx", "rPMh7Pi9ct699iZUTWaytJUoHcJ7cgyziK",
        "rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpf"), "XRPLF's test accounts")
    first = [nova, nova65] if which == "X2" else [nova]
    d.fund(first)
    seqs = {a.label: net.seq(a.address) for a in first}
    d.notes["sequences_at_creation"] = seqs
    need(all(s < 10 for s in seqs.values()), f"created before ledger 10: {seqs}")
    d.fund([bob, ed_master, T])
    d.traffic(T)
    for a in first:
        t = d.tickets(a, 14 - net.seq(a.address))
        need(10 in t and 14 in t, f"{a.label}'s tickets 10 to 14 ({t})")
    if which == "X2":
        d.setup("bob's RegularKey = edMaster (rGWrZy), signed by bob (secp256k1)",
                d.sign(d.fill({"TransactionType": "SetRegularKey", "RegularKey": ed_master.address}, bob), bob))
    P = {n: open(os.path.join(d.a.vectors, f"seed-proof-{n}.bin"), "rb").read().hex().upper()
         for n in ("secp256k1", "ed25519", "ed25519-secret")}
    d.notes["proof_sha256"] = {n: hashlib.sha256(bytes.fromhex(v)).hexdigest() for n, v in P.items()}

    def rec(acct, owner, proof, ticket=10, fee=None):
        tx = d.fill({"TransactionType": "QuantumRecover", "Owner": owner, "ZKProof": proof}, acct,
                    fee=d.reserve_inc if fee is None else fee, ticket=ticket)
        return d.sign(tx, acct)

    def root_of(addr):
        return lambda: d.root(addr)

    sg = "ML-DSA-44 (nova), xrpld sign"
    if which == "X1":
        pre = d.sign(d.fill({"TransactionType": "QuantumRecover", "Owner": bob.address, "ZKProof": "AB" * 100}, g,
                            fee=d.reserve_inc, lls=100_000), g)
        d.go("5.3-1", "a QuantumRecover before QuantumSunset (nova, Owner genesis, the secp256k1 seed proof, "
             "ticket 10)", rec(nova, GENESIS, P["secp256k1"]), "temDISABLED", "Invalid: temDISABLED", signer=sg)
    net.vote(["QuantumSunset"])
    d.log("   voted: QuantumSunset")
    need(d.wait_enabled(["QuantumSunset"]), "the vote did not enable QuantumSunset")
    if which == "X1":
        d.go("5.3-7", "a QuantumRecover signed by a secp256k1 key (genesis; signed before the sunset)", pre,
             "Retired", "Invalid: " + RETIRED, signer="secp256k1 (genesis), xrpld sign before the sunset")
        d.go("5.3-8", "Owner = Account", rec(nova, nova.address, P["secp256k1"]), "temMALFORMED",
             "Invalid: temMALFORMED", signer=sg)
        d.go("5.3-9", "a proof of 245,664 bytes", rec(nova, GENESIS, "AB" * 245_664), "temMALFORMED",
             "Invalid: temMALFORMED", signer=sg)
        d.go("5.3-6", "the fee one base fee", rec(nova, GENESIS, P["secp256k1"], fee=d.base_fee), "telINSUF_FEE_P",
             "Held: telINSUF_FEE_P", signer=sg)
        d.go("5.3-12", "bob before its RegularKey (the Ed25519 seed proof, Owner bob, ticket 10)",
             rec(nova, bob.address, P["ed25519"]), "tefBAD_AUTH", "Valid", "tefBAD_AUTH", signer=sg)
        d.go("5.3-10", "Owner missing (a new account never funded), ticket 11",
             rec(nova, Acct(ref, "secp256k1").address, P["secp256k1"], ticket=11), "tecNO_TARGET", "Valid",
             "tecNO_TARGET", signer=sg)
        d.go("5.3-11", "a junk proof (1,000 bytes), ticket 12", rec(nova, GENESIS, "AB" * 1000, ticket=12),
             "tecBAD_PROOF", "Valid", "tecBAD_PROOF", signer=sg)
        d.go("5.3-5", "the secp256k1 seed proof with another ticket (13)", rec(nova, GENESIS, P["secp256k1"], ticket=13),
             "tecBAD_PROOF", "Valid", "tecBAD_PROOF", signer=sg)
        good = rec(nova, GENESIS, P["secp256k1"])
        gps = d.sign(d.fill({"TransactionType": "Payment", "Account": GENESIS, "Destination": T.address,
                             "Amount": "1000000"}, nova), nova)
        with d.heavy():
            r2 = d.go("5.3-2", "nova, Owner genesis, XRPLF's secp256k1 seed proof, ticket 10", good, "tesSUCCESS",
                      "Valid", "tesSUCCESS", wait=False, also=[("overlay", d.overlay)], signer=sg)
            r14 = d.go("5.3-14", "the first recover in flight, then a genesis payment signed by nova (overlay on); "
                       "both submitted before either is validated", gps, "tesSUCCESS", "Valid", checker=d.overlay,
                       wait=False, signer="ML-DSA-44 (nova, for genesis), xrpld sign")
        r2["ledger_check_expected"] = {"RegularKey": nova.address, "master_disabled": True}
        d.settle(r2, root_of(GENESIS))
        d.settle(r14)
        d.go("5.3-13", "genesis again after the first recover (master now disabled), ticket 14",
             rec(nova, GENESIS, P["secp256k1"], ticket=14), "tefMASTER_DISABLED", "Valid", "tefMASTER_DISABLED",
             signer=sg)
    else:
        r = d.go("5.3-3", "nova, Owner bob (RegularKey edMaster), XRPLF's Ed25519 seed proof, ticket 10",
                 rec(nova, bob.address, P["ed25519"]), "tesSUCCESS", "Valid", "tesSUCCESS", wait=False, signer=sg)
        r["ledger_check_expected"] = {"RegularKey": nova.address, "master_disabled": False}
        d.settle(r, root_of(bob.address))
        r = d.go("5.3-4", "nova65, Owner edMaster, XRPLF's Ed25519 secret proof, ticket 10",
                 rec(nova65, ed_master.address, P["ed25519-secret"]), "tesSUCCESS", "Valid", "tesSUCCESS", wait=False,
                 signer="ML-DSA-65 (nova65), xrpld sign")
        r["ledger_check_expected"] = {"RegularKey": nova65.address, "master_disabled": True}
        d.settle(r, root_of(ed_master.address))


# ---- O: §5.3 with our proofs, §7's P-256 rows, §5.4 --------------------------------------------------------------------

def run_O(d):
    ref, net = d.ref, d.net
    nm = lambda kt, label: d.name(Acct(ref, kt), label)  # noqa
    A1, A65, AP = nm("dilithium", "A1 (nova's part)"), nm("ml-dsa-65", "A65 (nova65's part)"), nm("p256", "AP (P-256)")
    OS = nm("secp256k1", "OS (genesis's part; a PasskeyList of Q)")
    OB, OB2 = nm("secp256k1", "OB (bob's part: RegularKey OE)"), nm("secp256k1", "OB2 (no RegularKey)")
    OE = nm("ed25519", "OE (edMaster's part)")
    OP = nm("secp256k1", "OP (recovered by the P-256 account)")
    OQ, OK = nm("p256", "OQ (a P-256 master)"), nm("secp256k1", "OK (OQ's RegularKey, never funded)")
    Q = nm("p256", "Q (a passkey in OS's PasskeyList, never funded)")
    I, H, H2, H3, T = (nm("dilithium", n) for n in ("I (issuer)", "H (holder)", "H2", "H3", "T"))
    d.fund([A1, A65, AP, OS, OB, OB2, OE, OP, OQ, I, H, H2, H3, T])
    d.traffic(T)
    sg = lambda a: f"{a.kt}, our SDK"  # noqa

    # before the vote: the classical keys' last transactions, and the EC phase
    d.setup("OB's RegularKey = OE", d.sign(d.fill({"TransactionType": "SetRegularKey", "RegularKey": OE.address}, OB),
                                           OB))
    q_id = hashlib.sha256(bytes.fromhex(Q.public_key)).hexdigest()[:32].upper()
    d.setup("OS's PasskeyList = [Q]", d.sign(d.fill({"TransactionType": "PasskeyListSet", "Passkeys": [
        {"Passkey": {"PasskeyID": q_id, "PublicKey": Q.public_key}}]}, OS), OS))
    d.setup("OQ's RegularKey = OK (signed by OQ's P-256 key)",
            d.sign(d.fill({"TransactionType": "SetRegularKey", "RegularKey": OK.address}, OQ), OQ))
    ta, tu, tp = d.tickets(A1, 10), d.tickets(A65, 2), d.tickets(AP, 2)
    iseq = net.seq(I.address)
    d.setup("issuance #1", d.sign(d.fill({"TransactionType": "MPTokenIssuanceCreate", "Flags": 0xE2}, I), I))
    iss = f"{iseq:08X}" + account_id(I.address).hex().upper()
    iseq2 = net.seq(I.address)
    d.setup("issuance #2", d.sign(d.fill({"TransactionType": "MPTokenIssuanceCreate", "Flags": 0xE2}, I), I))
    iss2 = f"{iseq2:08X}" + account_id(I.address).hex().upper()
    d.notes["issuances"] = {"#1": iss, "#2": iss2}
    drv = Driver(d.a.driver)
    ipub = drv(f"P {secrets.randbelow(2 ** 250) + 1:064x}")
    drv.close()
    for n_iss in (iss, iss2):
        d.setup("an EC issuer key", d.sign(d.fill({"TransactionType": "MPTokenIssuanceSet", "MPTokenIssuanceID": n_iss,
                                                   "IssuerEncryptionKey": ipub}, I), I))
    for who, n_iss, amount in ((H, iss, 1000), (H2, iss2, 2 ** 31), (H3, iss2, 2 ** 31)):
        d.setup(f"authorize {who.label}", d.sign(d.fill({"TransactionType": "MPTokenAuthorize",
                                                         "MPTokenIssuanceID": n_iss}, who), who))
        d.setup(f"pay {who.label}", d.sign(d.fill({"TransactionType": "Payment", "Destination": who.address, "Amount": {
            "mpt_issuance_id": n_iss, "value": str(amount)}}, I), I))

    def ec_convert(who, n_iss, amount, x):
        dv = Driver(d.a.driver)
        try:
            hpub = dv(f"P {x:064x}")
            seq = net.seq(who.address)
            proof = dv(f"S {dv(f'C {account_id(who.address).hex()} {n_iss} {seq}')}")
            r = secrets.randbelow(2 ** 250) + 1
            hct, ict = dv(f"E {amount} {hpub} {r:064x}"), dv(f"E {amount} {ipub} {r:064x}")
        finally:
            dv.close()
        tx = d.fill({"TransactionType": "ConfidentialMPTConvert", "MPTokenIssuanceID": n_iss, "MPTAmount": str(amount),
                     "HolderEncryptionKey": hpub, "HolderEncryptedAmount": hct, "IssuerEncryptedAmount": ict,
                     "BlindingFactor": f"{r:064X}", "ZKProof": proof, "Sequence": seq}, who, fee=d.base_fee * 10)
        d.setup(f"EC Convert {who.label} {amount}", d.sign(tx, who))

    x_h = secrets.randbelow(2 ** 250) + 1
    ec_convert(H, iss, 300, x_h)
    ec_convert(H2, iss2, 2 ** 31, secrets.randbelow(2 ** 250) + 1)
    ec_convert(H3, iss2, 2 ** 31, secrets.randbelow(2 ** 250) + 1)
    m0 = d.entry(mptoken={"mpt_issuance_id": iss, "account": H.address})
    d.notes["holder_after_ec_convert"] = {k: (f"{len(m0[k]) // 2} bytes" if isinstance(m0.get(k), str)
                                              and len(m0[k]) > 48 else m0.get(k)) for k in sorted(m0)}
    d.notes["issuance_2_outstanding"] = d.entry(mpt_issuance=iss2).get("ConfidentialOutstandingAmount")
    th = d.tickets(H, 8)

    junk_migrate = lambda ticket: d.fill({"TransactionType": "ConfidentialMPTMigrate", "MPTokenIssuanceID": iss,  # noqa
                                          "HolderEncryptionKey": "11" * LT_KEY, "HolderEncryptedAmount": "11" * LT_CT,
                                          "IssuerEncryptedAmount": "11" * LT_PART,
                                          "ZKProof": "00" * RECEIPT + "AB" * 2000}, H, fee=d.base_fee * 35,
                                         ticket=ticket)

    def recover(acct, owner, proof_hex, ticket, fee=None):
        tx = d.fill({"Owner": owner.address}, acct, fee=d.reserve_inc if fee is None else fee, ticket=ticket)
        p = d.work_file("proof")
        open(p, "wb").write(bytes.fromhex(proof_hex))
        try:
            return ref(["recover-sign", acct.kt, json.dumps(tx), "--proof", p], stdin=acct.seed)
        finally:
            os.remove(p)

    d.go("5.3-o1", "a QuantumRecover before QuantumSunset", recover(A1, OS, "AB" * 1000, ta[0]), "temDISABLED",
         "Invalid: temDISABLED", signer=sg(A1))
    d.go("5.4-1", "a migrate before ConfidentialMPTMigration", d.sign(junk_migrate(th[5]), H, rpc=True), "temDISABLED",
         "Invalid: temDISABLED", signer=f"{H.kt}, xrpld sign")
    staged = ["QuantumSunset", "ConfidentialTransferLattice", "ConfidentialMPTMigration"]
    net.vote(staged)
    d.log("   voted: " + ", ".join(staged))

    # our recover proofs, while the vote runs: each bound to its account's ticket, on network 24199
    proofs = {}

    def make_proof(name, secret_text, kt, owner, acct, ticket):
        out = d.work_file(name)
        sf = d.work_file("seed", secret_text + "\n")
        try:
            d.prove([d.a.recover_prove, "--seed-file", sf, "--key-type", kt, "--owner", owner.address, "--account",
                     acct.address, "--sequence", str(ticket), "--network-id", str(d.nid), "--out", out], out,
                    f"recover proof {name}")
        finally:
            subprocess.run(["shred", "-u", sf])
        proofs[name] = open(out, "rb").read().hex().upper()
        subprocess.run(["shred", "-u", out])
        d.notes["proofs"][f"recover proof {name}"].update(owner=owner.label, account=acct.label, ticket=ticket,
                                                          witness=kt if len(secret_text) != 64 else "ed25519-secret")

    make_proof("secp", OS.seed, "secp256k1", OS, A1, ta[0])
    make_proof("ed25519", OE.seed, "ed25519", OB, A1, ta[1])
    make_proof("ed25519-ob2", OE.seed, "ed25519", OB2, A1, ta[6])
    make_proof("ed25519-secret", ed25519_secret(OE.seed), "ed25519", OE, A65, tu[0])
    make_proof("p256-account", OP.seed, "secp256k1", OP, AP, tp[0])
    make_proof("p256-owner", OK.seed, "secp256k1", OQ, A1, ta[7])
    need(d.wait_enabled(staged), "the vote did not enable them")

    # §5.3, ours
    root_of = lambda a: (lambda: d.root(a.address))  # noqa
    tx = d.fill({"TransactionType": "QuantumRecover", "Owner": OB.address, "ZKProof": "AB" * 1000}, OB2,
                fee=d.reserve_inc)
    d.go("5.3-o7", "a QuantumRecover signed by a secp256k1 key (OB2, Owner OB)", ref(["sign-as", OB2.seed, "secp256k1",
         json.dumps(tx)]), "Retired", "Invalid: " + RETIRED, signer="secp256k1, our SDK")
    raw = lambda owner, proof, ticket, fee=None: d.sign(d.fill({  # noqa
        "TransactionType": "QuantumRecover", "Owner": owner.address, "ZKProof": proof}, A1,
        fee=d.reserve_inc if fee is None else fee, ticket=ticket), A1, rpc=True)
    by_rpc = "ML-DSA-44, xrpld sign (our SDK refuses to sign it: its own preflight check)"
    d.go("5.3-o8", "Owner = Account", lambda: raw(A1, proofs["secp"], ta[0]), "temMALFORMED", "Invalid: temMALFORMED",
         signer=by_rpc)
    d.go("5.3-o9", "a proof of 245,664 bytes", lambda: raw(OS, "AB" * 245_664, ta[0]), "temMALFORMED",
         "Invalid: temMALFORMED", signer=by_rpc)
    d.go("5.3-o6", "the fee one base fee", lambda: raw(OS, proofs["secp"], ta[0], fee=d.base_fee), "telINSUF_FEE_P",
         "Held: telINSUF_FEE_P", signer="ML-DSA-44, xrpld sign")
    d.go("5.3-o12", "OB2 (bob's part before its RegularKey: none): our Ed25519 seed proof of OE, Owner OB2",
         lambda: recover(A1, OB2, proofs["ed25519-ob2"], ta[6]), "tefBAD_AUTH", "Valid", "tefBAD_AUTH", signer=sg(A1))
    d.go("5.3-o10", "Owner missing", lambda: recover(A1, Acct(ref, "secp256k1"), proofs["secp"], ta[2]), "tecNO_TARGET",
         "Valid", "tecNO_TARGET", signer=sg(A1))
    d.go("5.3-o11", "a junk proof (1,000 bytes)", lambda: recover(A1, OS, "AB" * 1000, ta[3]), "tecBAD_PROOF", "Valid",
         "tecBAD_PROOF", signer=sg(A1))
    d.go("5.3-o5", "our secp256k1 seed proof with another ticket", lambda: recover(A1, OS, proofs["secp"], ta[4]),
         "tecBAD_PROOF", "Valid", "tecBAD_PROOF", signer=sg(A1))
    good = recover(A1, OS, proofs["secp"], ta[0])
    op = ref(["sign-as", A1.seed, "dilithium", json.dumps(d.fill({"TransactionType": "Payment", "Account": OS.address,
                                                                  "Destination": T.address, "Amount": "1000000"}, A1))])
    with d.heavy():
        r2 = d.go("5.3-o2", "A1, Owner OS, our secp256k1 seed proof", good, "tesSUCCESS", "Valid", "tesSUCCESS",
                  wait=False, also=[("overlay", d.overlay)], signer=sg(A1))
        r14 = d.go("5.3-o14", "the first recover in flight, then OS's payment signed by A1 (overlay on); both "
                   "submitted before either is validated", op, "tesSUCCESS", "Valid", checker=d.overlay, wait=False,
                   signer="ML-DSA-44 (A1, for OS), our SDK")
    r2["ledger_check_expected"] = {"RegularKey": A1.address, "master_disabled": True}
    d.settle(r2, root_of(OS))
    d.settle(r14)
    d.go("5.3-o13", "OS again after the first recover (master now disabled)", lambda: recover(A1, OS, proofs["secp"], ta[5]),
         "tefMASTER_DISABLED", "Valid", "tefMASTER_DISABLED", signer=sg(A1))
    r = d.go("5.3-o3", "A1, Owner OB (RegularKey OE), our Ed25519 seed proof", lambda: recover(A1, OB, proofs["ed25519"], ta[1]),
             "tesSUCCESS", "Valid", "tesSUCCESS", wait=False, signer=sg(A1))
    r["ledger_check_expected"] = {"RegularKey": A1.address, "master_disabled": False}
    d.settle(r, root_of(OB))
    r = d.go("5.3-o4", "A65, Owner OE, our Ed25519 secret proof", lambda: recover(A65, OE, proofs["ed25519-secret"], tu[0]),
             "tesSUCCESS", "Valid", "tesSUCCESS", wait=False, signer=sg(A65))
    r["ledger_check_expected"] = {"RegularKey": A65.address, "master_disabled": True}
    d.settle(r, root_of(OE))

    # §7, P-256 (the SDK catch-up report's reading, to be confirmed or refuted here)
    pay = lambda frm, signer_acct: d.fill({"TransactionType": "Payment", "Account": frm.address,  # noqa
                                          "Destination": T.address, "Amount": "1000000"}, signer_acct)
    d.go("7-a1", "AP's own payment, P-256 plain DER, after QuantumSunset", lambda: ref(["sign-as", AP.seed, "p256",
         json.dumps(pay(AP, AP))]), "tesSUCCESS", "Valid", signer="P-256, our SDK")
    d.go("7-a2", "AP's own payment, P-256 WebAuthn, after QuantumSunset", lambda: ref(["passkey-sign", AP.seed,
         json.dumps(pay(AP, AP))]), "tesSUCCESS", "Valid", signer="P-256 PasskeySignature, our SDK")
    r = d.go("7-b", "the P-256 account AP recovers OP (secp256k1 seed proof): the authority goes to a P-256 key",
             lambda: recover(AP, OP, proofs["p256-account"], tp[0]), "tesSUCCESS", "Valid", "tesSUCCESS", wait=False,
             signer="P-256, our SDK")
    r["ledger_check_expected"] = {"RegularKey": AP.address, "master_disabled": True}
    d.settle(r, root_of(OP))
    d.go("7-c", "OP's payment signed by its new RegularKey AP (P-256), after QuantumSunset",
         lambda: ref(["sign-as", AP.seed, "p256", json.dumps(pay(OP, AP))]), "tesSUCCESS", "Valid", signer="P-256 (AP for OP)")
    d.go("7-d", "OS's payment signed by Q's passkey (OS's PasskeyList), after OS's recovery and QuantumSunset",
         lambda: ref(["passkey-sign", Q.seed, json.dumps(pay(OS, Q))]), "tesSUCCESS", "Valid",
         signer="P-256 PasskeySignature (Q for OS)")
    r = d.go("7-e", "A1 recovers OQ, a P-256 master account, through its seed-derived RegularKey OK (secp256k1)",
             lambda: recover(A1, OQ, proofs["p256-owner"], ta[7]), "tesSUCCESS", "Valid", "tesSUCCESS", wait=False,
             signer=sg(A1))
    r["ledger_check_expected"] = {"RegularKey": A1.address, "master_disabled": False}
    d.settle(r, root_of(OQ))
    d.go("7-f", "OQ's payment signed by its P-256 master key after its recovery", lambda: ref(["sign-as", OQ.seed, "p256",
         json.dumps(pay(OQ, OQ))]), "tesSUCCESS", "Valid", signer="P-256 (OQ's master)")

    # §5.4 after the vote
    mpt = lambda: d.entry(mptoken={"mpt_issuance_id": iss, "account": H.address})  # noqa
    issuance = lambda n=iss: d.entry(mpt_issuance=n)  # noqa
    d.go("5.4-5", "the holder's migrate before the issuer's key move", lambda: d.sign(junk_migrate(th[0]), H, rpc=True),
         "tecNO_PERMISSION", "Valid", "tecNO_PERMISSION", signer=f"{H.kt}, xrpld sign")
    lat_secret = secrets.token_hex(32)

    def key_move(n_iss, secret):
        tx = d.fill({"TransactionType": "MPTokenIssuanceSet", "MPTokenIssuanceID": n_iss}, I, fee=d.base_fee * 35)
        return ref(["lattice-issuer-key", I.seed, I.kt, json.dumps(tx)], stdin=secret)

    r = d.go("5.4-2", "the issuer's MPTokenIssuanceSet: a lattice key and its register proof, EC balance outstanding",
             lambda: key_move(iss, lat_secret), "tesSUCCESS", "Valid", "tesSUCCESS", signer=sg(I),
             after=lambda: {"issuer_key_bytes": len(issuance().get("IssuerEncryptionKey", "")) // 2,
                            "ConfidentialOutstandingAmount": issuance().get("ConfidentialOutstandingAmount")})
    r["ledger_check_expected"] = {"issuer_key_bytes": LT_KEY}
    d.judge(r)
    d.go("5.4-3", "the same with more than 2^32 - 1 outstanding (issuance #2: 2^32)", lambda: key_move(iss2, lat_secret),
         "tecLIMIT_EXCEEDED", "Valid", "tecLIMIT_EXCEEDED", signer=sg(I))
    d.go("5.4-4", "a second key set on #1 (a lattice key is never replaced)", lambda: key_move(iss, secrets.token_hex(32)),
         "tecNO_PERMISSION", "Valid", "tecNO_PERMISSION", signer=sg(I))

    # the witnesses (one per ticket: the register proof and the binding name it) and the receipts
    hold_lat = secrets.token_hex(32)

    def witness(ticket):
        out = d.work_file("input")
        tx = d.fill({"TransactionType": "ConfidentialMPTMigrate", "MPTokenIssuanceID": iss}, H, fee=d.base_fee * 35,
                    ticket=ticket)
        w = ref(["migrate-witness", json.dumps(tx), json.dumps(mpt()), json.dumps(issuance()), "--out", out],
                stdin=json.dumps({"lattice_secret": hold_lat, "ec_secret": f"{x_h:064x}", "spending": 0,
                                  "inbox": 300}))
        need(os.path.getsize(out) == 31_925, f"the program's input is 31,925 bytes ({os.path.getsize(out)})")
        return w, out

    def receipt(input_path, name):
        out = d.work_file(name)
        d.prove([d.a.migrate_prove, input_path, out], out, f"migrate receipt {name}")
        data = open(out, "rb").read()
        subprocess.run(["shred", "-u", out])
        d.notes["proofs"][f"migrate receipt {name}"]["is_223290_bytes"] = len(data) == RECEIPT
        return data.hex().upper()

    wa, ina = witness(th[2])
    wb, inb = witness(th[1])
    wc, inc = witness(th[3])
    d.notes["witness_public_input_sha256"] = {"a": wa["public_input_sha256"], "b": wb["public_input_sha256"],
                                              "c": wc["public_input_sha256"]}
    rc = receipt(inc, "c")
    need(len(rc) // 2 == RECEIPT, f"the receipt is 223,290 bytes ({len(rc) // 2})")
    rb = receipt(inb, "b") if d.notes["proofs"]["migrate receipt c"]["seconds"] < 1500 else None
    for p in (ina, inb, inc):
        subprocess.run(["shred", "-u", p])

    def migrate_signed(w, receipt_hex, reg_hex, fee=None):
        tx = dict(w["tx_json"], LastLedgerSequence=net.current() + 20)
        if fee:
            tx["Fee"] = str(fee)
        tx.pop("ZKProof", None)
        p = d.work_file("receipt")
        open(p, "wb").write(bytes.fromhex(receipt_hex))
        try:
            return ref(["migrate-sign", H.kt, json.dumps(tx), "--receipt", p, "--register-proof", reg_hex,
                        "--mptoken", json.dumps(mpt()), "--issuance", json.dumps(issuance())], stdin=H.seed)
        finally:
            os.remove(p)

    flip = lambda h, at: h[:2 * at] + f"{int(h[2 * at:2 * at + 2], 16) ^ 1:02X}" + h[2 * at + 2:]  # noqa
    d.go("5.4-8", "a migrate with a flipped register-proof byte (with the receipt made for transaction c)",
         lambda: migrate_signed(wa, rc, flip(wa["register_proof"], 40)), "tecBAD_PROOF", "Valid",
         "tecBAD_PROOF: the register proof", signer=sg(H))
    if rb:
        s9, how = (lambda: migrate_signed(wb, flip(rb, 1000), wb["register_proof"])), "its own receipt, one byte flipped"
    else:
        s9, how = (lambda: migrate_signed(wb, flip(rc, 1000), wb["register_proof"])), "the receipt of c, one byte flipped"
    d.notes["5.4-9_receipt"] = how
    d.go("5.4-9", f"a migrate with a flipped receipt byte ({how})", s9, "tecBAD_PROOF", "Valid",
         "tecBAD_PROOF: the receipt", signer=sg(H))
    tx = dict(wc["tx_json"], ZKProof=rc, LastLedgerSequence=net.current() + 20)
    d.go("5.4-10", "a migrate with the receipt alone", lambda: d.sign(tx, H, rpc=True), "temMALFORMED",
         "Invalid: temMALFORMED", signer=f"{H.kt}, xrpld sign (too large for the SDK's command line)")
    d.go("5.4-11", "a migrate with 34 base fees", lambda: migrate_signed(wc, rc, wc["register_proof"], fee=d.base_fee * 34),
         "telINSUF_FEE_P", "Held: telINSUF_FEE_P", signer=sg(H))
    good = migrate_signed(wc, rc, wc["register_proof"])
    d.notes["5.4-6_sdk_check"] = good.get("check")
    send = d.fill({"TransactionType": "ConfidentialMPTSend", "MPTokenIssuanceID": iss, "Destination": T.address,
                   "SenderEncryptedAmount": "11" * LT_CT, "DestinationEncryptedAmount": "11" * LT_PART,
                   "IssuerEncryptedAmount": "11" * LT_PART, "ZKProof": "AB" * 2000}, H, fee=d.base_fee * 35,
                  ticket=th[6])
    send_s = ref(["sign-as", H.seed, H.kt, json.dumps(send)])
    with d.heavy():
        r6 = d.go("5.4-6", "the holder's migrate, 35 base fees, our receipt", good, "tesSUCCESS", "Valid", "tesSUCCESS",
                  wait=False, also=[("in-flight", d.inflight)], signer=sg(H))
        r12 = d.go("5.4-12", "a confidential Send by the holder while its migrate is in flight (a junk proof; to an "
                   "account with no MPToken)", send_s, "as applied", "Valid", "Unknown: in flight", wait=False,
                   checker=d.inflight, signer=sg(H))

    def after_migrate():
        m = mpt()
        lens = {k: len(m[k]) // 2 for k in ("HolderEncryptionKey", "ConfidentialBalanceSpending",
                                            "ConfidentialBalanceInbox", "IssuerEncryptedBalance") if k in m}
        return dict(lens, ConfidentialBalanceVersion=m.get("ConfidentialBalanceVersion"),
                    ConfidentialAdds=m.get("ConfidentialAdds"), MPTAmount=m.get("MPTAmount"))
    r6["ledger_check_expected"] = {"HolderEncryptionKey": LT_KEY}
    d.settle(r6, after_migrate)
    d.settle(r12)
    d.go("5.4-7", "the same again (the EC balance moved)", lambda: d.sign(junk_migrate(th[4]), H, rpc=True), "tecNO_PERMISSION",
         "Valid", "tecNO_PERMISSION", signer=f"{H.kt}, xrpld sign")

    # the migrated balance, decrypted: the SDK's ConvertBack prover proves 300 and refuses 301
    def convert_back(amount):
        tx = d.fill({"TransactionType": "ConfidentialMPTConvertBack", "MPTokenIssuanceID": iss,
                     "MPTAmount": str(amount)}, H, fee=d.base_fee * 35)
        return ref(["lattice-convert-back", H.seed, H.kt, json.dumps(tx), json.dumps(mpt())], stdin=hold_lat)
    try:
        convert_back(301)
        d.notes["decrypt_301"] = "PROVED: unexpected"
    except Fail as e:
        d.notes["decrypt_301"] = f"refused by the prover: {str(e)[-160:]}"
    r = d.go("5.4-13", "the migrated balance converted back whole (300): the lattice balance decrypts to 300",
             lambda: convert_back(300), "tesSUCCESS", "Valid", "tesSUCCESS", signer=sg(H),
             after=lambda: {"MPTAmount": mpt().get("MPTAmount")})
    r["ledger_check_expected"] = {"MPTAmount": "1000"}
    d.judge(r)


NETS = {
    # name: (server, network ID, base port, amendments at genesis, vetoed)
    "S": ("xrpld-compose-1221", 24199, 16000, AM, NOT_AM),
    "X1": ("xrpld-compose-1221", 0, 16100, AM, NOT_AM),
    "X2": ("xrpld-compose-1221", 0, 16200, AM, NOT_AM),
    "O": ("xrpld-compose-1221-ourids", 24199, 16300, [a for a in AM if a != "ConfidentialTransferLattice"],
          NOT_AM + ["ConfidentialTransferLattice"]),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--net", required=True, choices=sorted(NETS))
    ap.add_argument("--dir", required=True)
    ap.add_argument("--servers", required=True, help="the directory of the two xrpld builds and the two provers")
    ap.add_argument("--r0home", required=True, help="RISC0_HOME (its extensions hold r0vm)")
    a = ap.parse_args()
    a.bin = os.path.join(a.dir, "bin")
    srv = a.servers
    a.driver = os.path.join(a.bin, "ballot-proof-driver-km")
    a.recover_prove, a.migrate_prove = os.path.join(srv, "recover-prove"), os.path.join(srv, "migrate-prove")
    a.r0home = a.r0home
    a.r0path = os.path.join(a.r0home, "extensions/v3.2.0-cargo-risczero-x86_64-unknown-linux-gnu")
    a.vectors = os.path.join(a.dir, "vectors")
    d = Drill(a)
    server, nid, base, amends, veto = NETS[a.net]
    d.nid = nid
    ours = server.endswith("-ourids")
    d.server_label = (f"{server}: OUR merge of XRPLF's public branches (alphanet a867de5e66 + xrplf/paychan-key-move "
                      f"502f5027a2 + xrplf/quantum-sunset 49dc7caf65 + xrplf/confidential-balance-move fb83da2288), "
                      f"not AlphaNet's build")
    d.image_ids = ("ours (lab only): recover 4f69bda4…6d52, migrate e59c8e54…4d45" if ours
                   else "XRPLF's: recover b5d987b4…a49d, migrate 6bad0894…cc6b")
    d.what = {"S": "§5.1 QuantumSunset over every key type, and §5.2 PaymentChannelRotate",
              "X1": "§5.3 on XRPLF's published secp256k1 seed proof (network 0)",
              "X2": "§5.3 on XRPLF's published Ed25519 seed and Ed25519 secret proofs (network 0)",
              "O": "§5.3 with our own proofs, the P-256 rows of the SDK report's §7, §5.4 ConfidentialMPTMigrate "
                   "staged"}[a.net]
    d.ref = Ref(os.path.join(a.bin, "pq_referee-7709245"), nid)
    net = Net(a.net, os.path.join(srv, server), nid, base, amends, veto, os.path.join(a.dir, "run", a.net), d.log)
    d.net = net
    d.notes["amendments"] = {"genesis_count": len(amends), "not_at_genesis": sorted(set(AM) - set(amends)),
                             "vetoed_at_genesis": veto}
    rc = 0

    def on_term(*_):
        raise Fail("SIGTERM")
    signal.signal(signal.SIGTERM, on_term)
    errpath = os.path.join(d.out, "checker.stderr.log")
    errlog = open(errpath, "w")
    checkers = []
    try:
        d.log(f"== net {a.net}: {d.what}; network {nid}; image IDs {d.image_ids}")
        net.start(d.ref)
        d.watcher()
        need(net.wait_formed(), "the network did not form")
        d.notes["sockets_at_start"] = net.sockets()
        check_bin = os.path.join(a.bin, "pq_mempool_check_km_lab" if ours else "pq_mempool_check_km")
        lab = ["--lab-image-ids", ",".join(OUR_IDS)] if ours else []
        d.checker = Checker(check_bin, net.rpc_port(1), nid, errlog, lab)
        d.overlay = Checker(check_bin, net.rpc_port(1), nid, errlog, lab + ["--in-flight", "overlay",
                                                                            "--signing-authority", "on"])
        d.inflight = Checker(check_bin, net.rpc_port(1), nid, errlog, lab + ["--in-flight", "on"])
        checkers = [d.checker, d.overlay, d.inflight]
        d.base_fee, d.reserve_inc = net.fees()
        si = net.info()
        d.notes.update(fees={"base_fee": d.base_fee, "reserve_inc": d.reserve_inc},
                       build_version=si.get("build_version"), checker=os.path.basename(check_bin),
                       server_definitions_hash=net.rpc("server_definitions").get("hash"))
        {"S": run_S, "O": run_O}.get(a.net, lambda dd: run_X(dd, a.net))(d)
        d.check_abort()
    except Fail as e:
        d.log(f"STOP: {e}")
        d.notes["stopped"] = str(e)
        rc = 3
    except Exception as e:
        d.log(f"ERROR: {type(e).__name__}: {e}")
        d.notes["error"] = f"{type(e).__name__}: {e}"
        rc = 4
    finally:
        d.stop_traffic.set()
        if getattr(d, "pace", None):
            try:
                time.sleep(2)
                last = (net.account(d.pace["address"], "validated") or {}).get("Sequence")
                d.notes["pace"] = dict(d.pace, last_sequence_validated=last,
                                       accountsets_applied=(last - d.pace["first_sequence"]) if last else None,
                                       what="no-op AccountSets from this account, one every 1.5 s or so, so that "
                                            "ledgers close every few seconds while the amendment votes run; "
                                            "counted here, not logged one by one")
            except Exception as e:
                d.notes["pace"] = dict(d.pace, error=str(e))
        lines = net.sockets()
        d.notes["sockets_at_end"] = lines
        d.notes["sockets_outside_127_at_end"] = Net.nonlocal_lines(lines)
        for c in checkers:
            c.close()
        net.stop()
        work = os.path.join(d.out, "work")
        if os.path.isdir(work):
            for f in os.listdir(work):
                subprocess.run(["shred", "-u", os.path.join(work, f)])
        try:
            heads = [json.loads(x) for x in open(errpath) if x.startswith("{")]
            d.notes["checker_headers"] = [h for h in heads if h.get("tool") == "pq_mempool_check"]
        except Exception as e:
            d.notes["checker_headers"] = f"unread: {e}"
        d.save()
        n_ok = sum(1 for r in d.rows if r.get("match"))
        d.log(f"== net {a.net} done: {n_ok} of {len(d.rows)} rows as expected; exit {rc}")
    sys.exit(rc)


if __name__ == "__main__":
    main()
