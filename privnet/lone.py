#!/usr/bin/env python3
"""lone.py: one xrpld alone (--standalone, 127.0.0.1 only) that closes a ledger when it is told to, with AlphaNet's amendments on, and
its ledgers written out for an engine to apply them again (`export_chain.py`'s form). OUR merge of XRPLF's public branches, NOT
AlphaNet's build. Accounts are throwaway ones of a run.

    lone.drill(xrpld, folder with keymoves-am.txt, out.json.gz, port, run, more_amendments=())
"""
import itertools
import gzip
import hashlib
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request

PORT, OUT = 29980, None
GENESIS = "snoPBrXtMeMyMHUVTgbuqAfg1SUTb"
B58 = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
SHA = lambda b: hashlib.sha512(b).digest()[:32]  # noqa: E731
LAYOUT = {}

def rpc(method, **params):
    body = json.dumps({"method": method, "params": [params]}).encode()
    r = urllib.request.Request(f"http://127.0.0.1:{PORT}", body, {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r, timeout=60))["result"]


def account_id(address):
    n = 0
    for c in address:
        n = n * 58 + B58.index(c)
    return n.to_bytes(25, "big")[1:21]


class Account:
    def __init__(self, name, kind="ed25519"):
        self.seed = GENESIS if name == "genesis" else rpc("wallet_propose", passphrase=f"code drill {name}", key_type=kind)["master_seed"]
        self.kind = "secp256k1" if name == "genesis" else kind
        w = rpc("wallet_propose", seed=self.seed, key_type=self.kind)
        self.address, self.key, self.id = w["account_id"], bytes.fromhex(w["public_key_hex"]), account_id(w["account_id"])


SENT = {}


MIX = random.Random(int(os.environ.get("MIX") or 0))
TICKETS, SPONSOR, HELPER, MAY = {}, [], [], {}
# What a drill looks up by its hash, or cannot be in a batch, or has to be the one it is.
AS_IT_IS = ("Batch", "TicketCreate", "SponsorshipSet", "AccountDelete", "LoanSet", "SetFee", "WithdrawPreauth", "FirewallDelete", "SetRegularKey", "DelegateSet")


def wrapped(kind, who, fee, f):
    """MIX=<seed>: any drill's transaction another way: with a ticket, its fee paid by a sponsor, in a batch beside one that does nothing, or
    signed by a delegate, who may do up to ten things for the account.
    None when it goes as it is."""
    if kind in AS_IT_IS or kind.endswith("Create") or f.keys() & {"Sponsor", "TicketSequence", "Delegate", "CounterpartySignature"} or who.address == "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh":
        return None
    k, seq = MIX.random(), lambda: rpc("account_info", account=who.address, ledger_index="current").get("account_data", {}).get("Sequence", 0)
    if k < 0.12:
        if not TICKETS.get(who.address):
            n = seq()
            if send("TicketCreate", who, None, TicketCount=5).get("hash") and SENT["TicketCreate"][-1] == "tesSUCCESS":
                TICKETS[who.address] = list(range(n + 1, n + 6))
                close()
        if TICKETS.get(who.address):
            return kind, fee, dict(f, Sequence=0, TicketSequence=TICKETS[who.address].pop(MIX.randrange(len(TICKETS[who.address]))))
    elif k < 0.24:
        if not SPONSOR:
            SPONSOR.append(Account("sponsor of all"))
            send("Payment", Account("genesis"), None, Destination=SPONSOR[0].address, Amount="900000000")
            close()
        if SPONSOR[0].address not in (who.address, f.get("Destination")):
            if who.address not in SPONSOR:
                SPONSOR.append(who.address)
                send("SponsorshipSet", SPONSOR[0], None, Sponsee=who.address, FeeAmountDelta="9000000", RemainingOwnerCountDelta=3)
                close()
            return kind, fee, dict(f, Sponsor=SPONSOR[0].address, SponsorFlags=1)
    elif k < 0.36:
        n = seq()
        inner = dict({"TransactionType": kind, "Account": who.address}, **f)
        some = [inner, {"TransactionType": "AccountSet", "Account": who.address}]
        if MIX.random() < 0.3:
            some.reverse()
        raw = [{"RawTransaction": dict(t, Fee="0", SigningPubKey="", Sequence=n + 1 + i, NetworkID=24199, Flags=t.get("Flags", 0) | 0x40000000)} for i, t in enumerate(some)]
        return "Batch", max(int(fee), 5000) * 4, {"RawTransactions": raw, "Flags": MIX.choice((0x10000, 0x20000, 0x40000, 0x80000))}
    elif k < 0.48:
        if not HELPER:
            HELPER.append(Account("helper of all"))
            send("Payment", Account("genesis"), None, Destination=HELPER[0].address, Amount="900000000")
            close()
        may = MAY.setdefault(who.address, [])
        if kind not in may and len(may) < 10:
            if send("DelegateSet", who, None, Authorize=HELPER[0].address, Permissions=[{"Permission": {"PermissionValue": x}} for x in may + [kind]]).get("hash") and SENT["DelegateSet"][-1] == "tesSUCCESS":
                may.append(kind)
            close()
        if (kind in may or MIX.random() < 0.05) and HELPER[0].address not in (who.address, f.get("Destination")):
            return kind, fee, dict(f, Delegate=HELPER[0].address)


def send(kind, who, want="tesSUCCESS", **f):
    fee = f.pop("Fee", 5000)
    if os.environ.get("MIX") and want is None:
        other = wrapped(kind, who, fee, f)
        if other:
            kind, fee, f = other
    tx = dict({"TransactionType": kind, "Account": who.address, "Fee": str(fee)}, **f)
    by = HELPER[0] if HELPER and f.get("Delegate") == HELPER[0].address else who
    r = rpc("submit", tx_json=tx, seed=by.seed, key_type=by.kind, offline=False)
    got = r.get("engine_result") or r.get("error_message") or r.get("error")
    SENT.setdefault(kind, []).append(got)
    if want and got != want:
        sys.exit(f"{kind}: {got}, not {want}: {json.dumps(tx)[:300]} {r.get('engine_result_message')}")
    return r.get("tx_json", {})


def close(n=1):
    for _ in range(n):
        rpc("ledger_accept")
        CLOSED[0] += 1
        if CLOSED[0] % 60 == 0:
            gather()    # a server alone does not find its old ledgers again for ever


def clock():
    """The last closed ledger's time."""
    return int(rpc("ledger", ledger_index="closed")["ledger"]["close_time"])


def wait_until(t):
    """The server's clock goes on until the last ledger's time is past t."""
    if clock() <= t:
        AHEAD[0] += t - clock() + 12
        with open(AHEAD[1], "r+b") as f:
            f.write(struct.pack("<q", AHEAD[0]))
    while clock() <= t:
        close()


# The server's clock: the real one and a number of seconds that this script moves on.
CLOCK = """#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <time.h>
int clock_gettime(clockid_t id, struct timespec *t) {
    static int (*real)(clockid_t, struct timespec *);
    static volatile long long *ahead;
    if (!real) real = dlsym(RTLD_NEXT, "clock_gettime");
    if (!ahead) { int f = open(getenv("LONE_AHEAD"), O_RDONLY); ahead = mmap(0, 8, PROT_READ, MAP_SHARED, f, 0); }
    int r = real(id, t);
    if (id == CLOCK_REALTIME && ahead != MAP_FAILED) t->tv_sec += *ahead;
    return r;
}
"""
CLOSED, AHEAD, CHAIN = [0], [0, None], []
MORE, SERVER = [], {}    # more lines for the server's configuration; the server's process and how it is started


def result(h):
    return rpc("tx", transaction=h)["meta"]


def made(h, kind):
    return next(n["CreatedNode"] for n in result(h)["AffectedNodes"] if n.get("CreatedNode", {}).get("LedgerEntryType") == kind)


def drill(xrpld, folder, out, port, run, more_amendments=()):
    global PORT, OUT
    PORT, OUT = int(port), out
    without = os.environ.get("WITHOUT", "").split(",")
    amends = [a for a in open(os.path.join(folder, "keymoves-am.txt")).read().split() + list(more_amendments) if a not in without]
    ident = lambda a: SHA(a.encode()).hex().upper()  # noqa: E731
    work = tempfile.mkdtemp(prefix="lone-", dir=os.path.dirname(os.path.abspath(OUT)))
    cfg = "\n".join(["[server]", "port_rpc", "", "[port_rpc]", f"port = {PORT}", "ip = 127.0.0.1", "admin = 127.0.0.1", "protocol = http", "", "[network_id]", "24199", "",
                     "[node_size]", "tiny", "", "[ledger_history]", "full", "", "[node_db]", "type=NuDB", f"path={work}/db/nudb", "", "[database_path]", f"{work}/db", "",
                     "[debug_logfile]", f"{work}/debug.log", "", "[signing_support]", "true", "", "[amendments]", *[f"{ident(a)} {a}" for a in amends], "", "[ssl_verify]", "0", "",
                     "[rpc_startup]", '{"command": "log_level", "partition": "LedgerConsensus", "severity": "debug"}',
                     *[f'{{"command": "log_level", "partition": "{part}", "severity": "trace"}}' for part in filter(None, os.environ.get("TRACE", "").split(","))], ""])
    AHEAD[1], SERVER["log"] = f"{work}/ahead", f"{work}/debug.log"
    open(AHEAD[1], "wb").write(struct.pack("<q", 0))
    open(f"{work}/clock.c", "w").write(CLOCK)
    subprocess.run(["cc", "-shared", "-fPIC", "-O1", "-o", f"{work}/clock.so", f"{work}/clock.c", "-ldl"], check=True)
    log = open(f"{work}/out.log", "w")

    def start(how):
        open(f"{work}/xrpld.cfg", "w").write("\n".join([cfg, *MORE, ""]))
        p = SERVER["p"] = subprocess.Popen(["nice", "-n", "10", xrpld, "--conf", f"{work}/xrpld.cfg", "--standalone", *how], stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                                           env=dict(os.environ, LD_PRELOAD=f"{work}/clock.so", LONE_AHEAD=AHEAD[1]))
        for _ in range(60):
            try:
                return rpc("server_info")
            except OSError:
                time.sleep(0.5)
                if p.poll() is not None:
                    sys.exit("xrpld ended: " + open(log.name).read()[-800:])

    SERVER["start"] = start
    try:
        start(["--start"])
        run()
        export()
    finally:
        SERVER["p"].terminate()
        SERVER["p"].wait(30)
        log.close()
        if not os.environ.get("KEEP"):
            shutil.rmtree(work, ignore_errors=True)


def restart(*more):
    """The same server again, with these lines in its configuration, from its last ledger on. A server alone keeps no index of its ledgers on
    disk, so it reads that ledger from a file, and what is recorded begins there."""
    last = rpc("ledger", ledger_index="closed", full=True)["ledger"]
    MORE[:] = more
    SERVER["p"].terminate()
    SERVER["p"].wait(60)
    file = AHEAD[1] + ".ledger.json"
    json.dump(last, open(file, "w"))
    SERVER["start"](["--ledgerfile", file])
    CHAIN.clear(), STATE.clear(), COUNT.clear()
    SERVER["first"] = int(last["ledger_index"])


def entry(index):
    return rpc("ledger_entry", index=index, ledger_index="validated").get("node")


def vl(b):
    n = len(b)
    if n <= 192:
        return bytes([n]) + b
    if n <= 12480:
        n -= 193
        return bytes([193 + (n >> 8), n & 255]) + b
    n -= 12481
    return bytes([241 + (n >> 16), n >> 8 & 255, n & 255]) + b


def txid(t):
    return SHA(b"TXN\0" + bytes.fromhex(t["blob"]))


def flags_at(b):
    """Where a transaction's Flags are, or would be, and whether it has them: behind its fields of two bytes and its network."""
    i = 0
    while b[i] >> 4 == 1:
        i += 3 if b[i] & 15 else 4
    if b[i] == 0x21:
        i += 5
    return i, b[i] == 0x22


def tree(items):
    """The root of a ledger's transaction tree: (id, transaction) with its metadata."""
    def node(some, depth):
        if not some:
            return b"\0" * 32
        if len(some) == 1 and depth:
            k, t = some[0]
            return SHA(b"SND\0" + vl(bytes.fromhex(t["blob"])) + vl(bytes.fromhex(t["meta"])) + k)
        at = lambda k: k[depth // 2] >> 4 if depth % 2 == 0 else k[depth // 2] & 15  # noqa: E731
        return SHA(b"MIN\0" + b"".join(node([i for i in some if at(i[0]) == n], depth + 1) for n in range(16)))
    return node(items, 0).hex().upper()


def entries(n):
    state, marker = {}, None
    while True:
        r = rpc("ledger_data", ledger_index=n, binary=True, limit=2048, **({"marker": marker} if marker else {}))
        state.update({o["index"]: o["data"] for o in r["state"]})
        marker = r.get("marker")
        if not marker:
            return state


KEEP = ("ledger_hash", "parent_hash", "account_hash", "transaction_hash", "total_coins", "close_time", "parent_close_time", "close_time_resolution", "close_flags")
STATE, COUNT = {}, {}


def gather():
    """The ledgers closed since the last time, with what changed in each."""
    last = int(rpc("ledger", ledger_index="closed")["ledger"]["ledger_index"])
    for n in range(CHAIN[-1]["seq"] + 1 if CHAIN else SERVER.get("first", 2), last + 1):
        head = rpc("ledger", ledger_index=n)["ledger"]
        r = rpc("ledger", ledger_index=n, transactions=True, expand=True, binary=True)
        txs = [{"blob": t.get("tx_blob"), "meta": t.get("meta_blob") or t.get("meta")} for t in r["ledger"].get("transactions") or []]
        if tree([(txid(t), t) for t in txs]) != head["transaction_hash"]:
            # A contract's may be filed under the id it had before the flag of an inner transaction was added.
            # The server names each by what it is now. If a call handed it over in bytes, they are in the call; else the ids that make the tree are found by trying.
            ways, calls = [], [t["blob"].upper() for t in txs if t["blob"].startswith("12006C")]
            for t in txs:
                b = bytes.fromhex(t["blob"])
                i, has = flags_at(b)
                flags = int.from_bytes(b[i + 1:i + 5], "big") if has else 0
                before = [b]
                if flags & 0x40000000:
                    before += [b[:i + 1] + (flags & ~0x40000000).to_bytes(4, "big") + b[i + 5:]] + ([b[:i] + b[i + 5:]] if flags == 0x40000000 else [])
                handed = [x for x in before if any(x.hex().upper() in c for c in calls)] if len(before) > 1 else []
                ways.append([SHA(b"TXN\0" + x) for x in handed[:1] or before])
            right = next((w for w in itertools.product(*ways) if tree(list(zip(w, txs))) == head["transaction_hash"]), None)
            same = right is not None
            for t, i in zip(txs, right or ()):
                if i != txid(t):
                    t["hash"] = i.hex().upper()
            print(f"  ledger {n}: its transactions' hashes do not make its transaction tree; with the id a contract's transaction had before its flag: {same}")
            assert same
        now = entries(n)
        if not CHAIN:
            STATE.update(first=now)
        was = STATE.get("now", now)
        STATE["now"] = now
        CHAIN.append(dict({k: head[k] for k in KEEP}, seq=n, txs=txs, changed={k: now.get(k) for k in was.keys() | now.keys() if was.get(k) != now.get(k)}))
        for t in rpc("ledger", ledger_index=n, transactions=True, expand=True)["ledger"]["transactions"]:
            k = (t.get("tx_json", t)["TransactionType"], (t.get("metaData") or t.get("meta"))["TransactionResult"])
            COUNT[k] = COUNT.get(k, 0) + 1


def sets():
    """The hash of the set each ledger was built from, as the server's log names it: it salts the order of the transactions, and may hold some
    that came to nothing and are in no ledger."""
    of, now = {}, None
    for line in open(SERVER["log"], errors="replace"):
        if "Building canonical tx set: " in line:
            now = line.split("tx set: ")[1].strip()
        elif "Built ledger #" in line and now:
            of[int(line.split("Built ledger #")[1].split(":")[0])], now = now, None
    return of


def export():
    """The ledgers from the first one, as `export_chain.py` writes them."""
    gather()
    of = sets()
    for row in CHAIN:
        if row["txs"] and row["seq"] in of:
            row["set"] = of[row["seq"]]
    with gzip.open(OUT, "wt") as f:
        json.dump({"version": rpc("server_info")["info"]["build_version"], "network_id": 24199, "state": list(STATE["first"].items()), "ledgers": CHAIN}, f)
    if LAYOUT:
        json.dump(LAYOUT, open(OUT.replace(".json.gz", ".map.json"), "w"))
    print(f"{OUT}: ledgers 2 to {CHAIN[-1]['seq']}, {sum(len(c['txs']) for c in CHAIN)} transactions, {os.path.getsize(OUT) // 1024} kB")
    print("\n".join(f"  {k[0]:<24}{k[1]:<28}{v}" for k, v in sorted(COUNT.items())))
