#!/usr/bin/env python3
"""GAP D (2026-12-17): the performance runs, our version of XRPLF's "Performance investigations"
(the engine doc docs/post-quantum/performance-2026-12-17.md, §3 the plan, §4 the results).

    perf_drill.py run --algo base|mldsa44|uov|falcon|shrincs --secs 1800 --ref <pq_referee with bulk-sign>
                      --check <pq_mempool_check_l10> --listen <pq_peer_listen_gb> --out <dir> --work <dir>
                      --pids 1:<pid>,2:<pid>,3:<pid>,4:<pid> [--manifests <hex file>] [--validators <key type>]
    perf_drill.py compare --out <dir> <record.json>...

`run` is started by perf.sh once its four xrpld nodes (n1-n3 validators, n4 the submission server) have formed:
  1. accounts: --accounts family seeds made here (in this process's memory only), their addresses by the referee's
     keys-as, each funded from genesis with 1,000 XRP; for UOV, each account's PQKeySet (uov-pqkeyset-a);
  2. signing: every load transaction signed before the load by our SDK (pq_referee bulk-sign, the seeds on its
     standard input); the blobs go to --work, never to a record;
  3. the load: --rate transactions a second for --secs, each a `submit` of a signed blob to n4, paced by the clock;
     every blob, once submitted, goes to the engine's checker (one process, fed in order);
  4. the samplers: n4's validated ledger every 100 ms, each node's CPU and memory every second, each validator's
     server_state every 5 s, this machine's free memory and disk every second (the load stops early under 3 GiB);
  5. the listener (the engine's peer code) on n4 for the whole load, recording every proposal's size;
  6. after the load: 120 s more for the last transactions to validate, the checker drained, then every ledger of the
     window read from n4 (which of ours it holds, and their results) and its hash from all four nodes (forks).
The record holds no seed and no secret: addresses, hashes, timings and counts.
"""
import argparse
import bisect
import collections
import hashlib
import http.client
import json
import os
import queue
import random
import secrets
import statistics
import subprocess
import sys
import threading
import time

NETWORK_ID = 24199
NUMBERING = ["--profile", "alphanet", "--network-id", str(NETWORK_ID)]
GENESIS_SEED = "snoPBrXtMeMyMHUVTgbuqAfg1SUTb"      # the public "masterpassphrase" seed of every rippled test network
GENESIS = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
XRP = 1_000_000
B58 = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
KEY_TYPE = {"base": "secp256k1", "mldsa44": "dilithium", "uov": "uov", "falcon": "falcon", "shrincs": "shrincs"}
NAME = {"base": "secp256k1 (baseline)", "mldsa44": "ML-DSA-44", "uov": "UOV", "falcon": "Falcon-512",
        "shrincs": "SHRINCS"}
PORT = {1: 15921, 2: 15922, 3: 15923, 4: 15924}
LOAD_FEE = "1000"                 # drops: fixed, so the queue's fee escalation does not choose (the doc's §3)
FUND_FEE = str(XRP)               # 1 XRP a funding payment, so a wave of 200 clears the open ledger's escalation
PQKEYSET_FEE = "46603"            # the fee every UOV PQKeySet of the drills paid (46,593-byte key)
FUND_WAVE, PQ_WAVE = 200, 100
MEM_STOP_GIB = 3.0
DISK_STOP_GB = 27.0               # the guard's floor is 25 GB of the fuller of / and the pool
DRAIN_SECS = 120
STALL_SECS = 30.0
CLK = os.sysconf("SC_CLK_TCK")


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


# ---- RPC ----------------------------------------------------------------------------------------------------------
_local = threading.local()
RECONNECTS = [0]


def post(node, method, params=None, timeout=60):
    """One JSON-RPC call to node n<node>, on this thread's own kept-alive connection."""
    conns = getattr(_local, "conns", None)
    if conns is None:
        conns = _local.conns = {}
    body = json.dumps({"method": method, "params": [params or {}]})
    for attempt in (0, 1):
        c = conns.get(node)
        if c is None:
            c = conns[node] = http.client.HTTPConnection("127.0.0.1", PORT[node], timeout=timeout)
        try:
            c.request("POST", "/", body, {"Content-Type": "application/json"})
            r = c.getresponse()
            data = r.read()
            if r.getheader("Connection", "").lower() == "close":
                c.close()
                conns.pop(node, None)
            return json.loads(data)["result"]
        except (OSError, http.client.HTTPException, ValueError):
            c.close()
            conns.pop(node, None)
            RECONNECTS[0] += 1
            if attempt:
                raise
    raise RuntimeError("unreachable")


def validated_seq(node=4):
    v = post(node, "server_info")["info"].get("validated_ledger") or {}
    return int(v.get("seq", 0))


def account_seq(addr, node=4):
    r = post(node, "account_info", {"account": addr, "ledger_index": "validated"})
    return int(r["account_data"]["Sequence"]) if "account_data" in r else None


# ---- keys (in this process's memory only) ---------------------------------------------------------------------------
def b58check(version, payload):
    data = version + payload
    data += hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]
    n, s = int.from_bytes(data, "big"), ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    return B58[0] * (len(data) - len(data.lstrip(b"\0"))) + s


def new_seed():
    return b58check(b"\x21", secrets.token_bytes(16))


def tool(ref, *args):
    p = subprocess.run([ref, *NUMBERING, *args], capture_output=True, text=True, timeout=600)
    if p.returncode != 0:
        raise SystemExit(f"STOP: pq_referee {args[0]} failed (exit {p.returncode}): {p.stdout[-300:]}")
    return json.loads(p.stdout)


def bulk_sign(ref, key_type, lines, out_path, threads):
    """pq_referee bulk-sign: `lines` ({"seed", "tx"[, "op"]}) on its standard input, the blob lines to out_path. The
    last line it writes is its summary."""
    data = "".join(json.dumps(l, separators=(",", ":")) + "\n" for l in lines).encode()
    t = time.monotonic()
    with open(out_path, "wb") as fh:
        p = subprocess.run([ref, *NUMBERING, "bulk-sign", key_type, "--threads", str(threads)], input=data,
                           stdout=fh, stderr=subprocess.PIPE, timeout=6 * 3600)
    del data
    secs = time.monotonic() - t
    with open(out_path, "rb") as fh:
        fh.seek(max(0, os.path.getsize(out_path) - 4096))
        last = fh.read().decode(errors="replace").strip().splitlines()[-1]
    summary = json.loads(last)
    if p.returncode != 0 or "error" in summary or summary.get("signed") != len(lines):
        raise SystemExit(f"STOP: bulk-sign {key_type}: exit {p.returncode}, {last[:300]}")
    summary["wall_secs"] = round(secs, 1)
    return summary


def read_blobs(path):
    """The blob lines bulk-sign wrote (the summary line left out)."""
    with open(path) as fh:
        for line in fh:
            v = json.loads(line)
            if "tx_blob" in v:
                yield v


def wait_until(what, cond, secs, every=2.0):
    end = time.monotonic() + secs
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(every)
    log(f"  TIMEOUT waiting for {what}")
    return cond()


# ---- the run ------------------------------------------------------------------------------------------------------
def pct(xs, q):
    if not xs:
        return None
    s = sorted(xs)
    return s[min(len(s) - 1, max(0, int(round(q / 100 * len(s) + 0.5)) - 1))]


def slope_per_hour(ts, ys):
    """Least-squares slope of ys (GiB) over ts (seconds), in GiB an hour."""
    if len(ts) < 3:
        return None
    mt, my = statistics.fmean(ts), statistics.fmean(ys)
    den = sum((t - mt) ** 2 for t in ts)
    return None if den == 0 else sum((t - mt) * (y - my) for t, y in zip(ts, ys)) / den * 3600


def proc_stat(pid):
    try:
        with open(f"/proc/{pid}/stat") as fh:
            f = fh.read().rsplit(")", 1)[1].split()
        ticks = int(f[11]) + int(f[12])            # utime, stime (fields 14, 15)
        rss = hwm = 0
        with open(f"/proc/{pid}/status") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1])
                elif line.startswith("VmHWM:"):
                    hwm = int(line.split()[1])
        return ticks, rss, hwm
    except (OSError, IndexError, ValueError):
        return None


def mem_available_gib():
    with open("/proc/meminfo") as fh:
        for line in fh:
            if line.startswith("MemAvailable:"):
                return int(line.split()[1]) / 1048576
    return 0.0


def disk_free_gb(paths):
    out = []
    for p in paths:
        s = os.statvfs(p)
        out.append(s.f_bavail * s.f_frsize / 1e9)
    return min(out)


def run(a):
    algo, kt = a.algo, KEY_TYPE[a.algo]
    pids = {int(k): int(v) for k, v in (x.split(":") for x in a.pids.split(","))}
    os.makedirs(a.out, exist_ok=True)
    os.makedirs(a.work, exist_ok=True)
    rec = {"run": f"perf-{algo}", "date": a.date, "algo": algo, "name": NAME[algo], "account_key_type": kt,
           "validator_key_type": a.validators, "rate_tx_s": a.rate, "secs_planned": a.secs,
           "accounts": a.accounts, "load_fee_drops": int(LOAD_FEE), "network_id": NETWORK_ID,
           "topology": "3 validators (quorum 2) and n4, a non-validating peer and the submission server; localhost",
           "notes": [], "safety": []}
    rng = random.Random(20261217)

    # 1. accounts ---------------------------------------------------------------------------------------------------
    log(f"== 1. {a.accounts} accounts ({kt}): seeds made here, addresses by keys-as")
    seeds = [new_seed() for _ in range(a.accounts)]
    t = time.monotonic()
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(a.threads) as ex:
        addrs = list(ex.map(lambda s: tool(a.ref, "keys-as", s, kt)["address"], seeds))
    rec["keys_as_secs"] = round(time.monotonic() - t, 1)
    if len(set(addrs)) != len(addrs):
        raise SystemExit("STOP: two accounts share an address")
    log(f"   {len(addrs)} addresses in {rec['keys_as_secs']} s")

    gseq = account_seq(GENESIS)
    fund = [{"seed": GENESIS_SEED, "tx": {"TransactionType": "Payment", "Account": GENESIS, "Destination": d,
                                          "Amount": str(1000 * XRP), "Fee": FUND_FEE, "Sequence": gseq + i,
                                          "Flags": 0, "NetworkID": NETWORK_ID}} for i, d in enumerate(addrs)]
    fpath = os.path.join(a.work, "fund.jsonl")
    rec["funding_sign"] = bulk_sign(a.ref, "secp256k1", fund, fpath, a.threads)
    blobs = [b["tx_blob"] for b in read_blobs(fpath)]
    t = time.monotonic()
    results = collections.Counter()
    for w in range(0, len(blobs), FUND_WAVE):
        for b in blobs[w:w + FUND_WAVE]:
            results[post(4, "submit", {"tx_blob": b}).get("engine_result")] += 1
        target = gseq + min(w + FUND_WAVE, len(blobs))
        if not wait_until(f"funding wave {w // FUND_WAVE + 1}", lambda: (account_seq(GENESIS) or 0) >= target, 180):
            raise SystemExit(f"STOP: funding stalled ({dict(results)})")
    rec["funding"] = {"payments": len(blobs), "xrp_each": 1000, "submit_results": dict(results),
                      "secs": round(time.monotonic() - t, 1)}
    log(f"   funded in {rec['funding']['secs']} s: {dict(results)}")
    start = {}
    with ThreadPoolExecutor(8) as ex:
        for addr, s in zip(addrs, ex.map(account_seq, addrs)):
            start[addr] = s
    if any(v is None for v in start.values()):
        raise SystemExit("STOP: an account is not in the validated ledger after funding")

    if algo == "uov":
        log("== 1b. every account's PQKeySet (uov-pqkeyset-a)")
        sets = [{"seed": s, "op": "uov-pqkeyset-a",
                 "tx": {"TransactionType": "PQKeySet", "Account": d, "Fee": PQKEYSET_FEE, "Sequence": start[d],
                        "Flags": 0, "NetworkID": NETWORK_ID}} for s, d in zip(seeds, addrs)]
        ppath = os.path.join(a.work, "pqkeyset.jsonl")
        rec["pqkeyset_sign"] = bulk_sign(a.ref, "uov", sets, ppath, a.threads)
        pblobs = [b["tx_blob"] for b in read_blobs(ppath)]
        t = time.monotonic()
        results = collections.Counter()
        for w in range(0, len(pblobs), PQ_WAVE):
            for b in pblobs[w:w + PQ_WAVE]:
                results[post(4, "submit", {"tx_blob": b}).get("engine_result")] += 1
            part = addrs[w:w + PQ_WAVE]
            if not wait_until(f"PQKeySet wave {w // PQ_WAVE + 1}",
                              lambda: all((account_seq(d) or 0) > start[d] for d in part), 300, every=4):
                raise SystemExit(f"STOP: PQKeySets stalled ({dict(results)})")
        rec["pqkeysets"] = {"n": len(pblobs), "fee_drops": int(PQKEYSET_FEE), "submit_results": dict(results),
                            "bytes_each": len(pblobs[0]) // 2, "secs": round(time.monotonic() - t, 1)}
        log(f"   {len(pblobs)} PQKeySets in {rec['pqkeysets']['secs']} s: {dict(results)}")
        del pblobs
        for d in addrs:
            start[d] += 1

    # 2. signing ----------------------------------------------------------------------------------------------------
    n_tx = int(round(a.rate * a.secs))
    log(f"== 2. {n_tx:,} payments signed by our SDK (bulk-sign {kt}, {a.threads} threads)")
    nxt = dict(start)
    lines = []
    for i in range(n_tx):
        k = i % a.accounts
        dst = rng.randrange(a.accounts - 1)
        dst += dst >= k
        src = addrs[k]
        lines.append({"seed": seeds[k], "tx": {"TransactionType": "Payment", "Account": src, "Destination": addrs[dst],
                                               "Amount": str(XRP), "Fee": LOAD_FEE, "Sequence": nxt[src],
                                               "Flags": 0, "NetworkID": NETWORK_ID}})
        nxt[src] += 1
    lpath = os.path.join(a.work, "load.jsonl")
    rec["load_sign"] = bulk_sign(a.ref, kt, lines, lpath, a.threads)
    del lines, seeds
    sizes = []
    hashes = []
    for b in read_blobs(lpath):
        sizes.append(len(b["tx_blob"]) // 2)
        hashes.append(b["hash"])
    rec["tx_bytes"] = {"min": min(sizes), "max": max(sizes), "mean": round(statistics.fmean(sizes), 1)}
    log(f"   signed in {rec['load_sign']['wall_secs']} s; {rec['tx_bytes']}")
    del sizes

    # 3-5. the load, the checker, the samplers, the listener ----------------------------------------------------------
    STOP = threading.Event()
    LOAD_DONE = threading.Event()
    stop_reason = []
    mono0 = time.monotonic()

    def now():
        return time.monotonic() - mono0

    arrive, lhash = {}, {}                 # validated seq -> first seen (s), hash (n4)
    jumps = []

    def watch():
        last = 0
        while not STOP.is_set():
            try:
                r = post(4, "ledger", {"ledger_index": "validated"}, timeout=10)
                s, h = int(r.get("ledger_index") or r["ledger"]["ledger_index"]), r.get("ledger_hash")
                t = now()
                if s > last:
                    if last and s > last + 1:
                        jumps.append({"from": last, "to": s, "t": round(t, 2)})
                    for x in range(last + 1 if last else s, s + 1):
                        arrive.setdefault(x, t)
                    lhash[s] = h
                    last = s
            except Exception as e:                       # noqa: BLE001 (a sampler keeps going)
                jumps.append({"error": str(e)[:120], "t": round(now(), 2)})
            time.sleep(0.1)

    procs = {f"n{n}": p for n, p in pids.items()}
    series = []                                          # one sample a second
    tick_prev = {}

    def sample():
        roots = [a.work, "/"]
        while not STOP.is_set():
            t = now()
            row = {"t": round(t, 2)}
            for name, pid in procs.items():
                st = proc_stat(pid)
                if st is None:
                    row[name] = None
                    continue
                ticks, rss, hwm = st
                prev = tick_prev.get(name)
                cores = None if prev is None else (ticks - prev[1]) / CLK / max(1e-6, t - prev[0])
                tick_prev[name] = (t, ticks)
                row[name] = {"cores": None if cores is None else round(cores, 3), "rss_kib": rss, "hwm_kib": hwm}
            m = mem_available_gib()
            d = disk_free_gb(roots)
            row["mem_available_gib"], row["disk_free_gb"] = round(m, 2), round(d, 1)
            row["fed"], row["answered"] = fed_n[0], answered_n[0]
            row["submitted"] = sent_n[0]
            series.append(row)
            if not LOAD_DONE.is_set() and not stop_reason:
                if m < MEM_STOP_GIB:
                    stop_reason.append(f"memory available {m:.2f} GiB < {MEM_STOP_GIB} at {t:.0f} s")
                elif d < DISK_STOP_GB:
                    stop_reason.append(f"disk free {d:.1f} GB < {DISK_STOP_GB} at {t:.0f} s")
                if stop_reason:
                    log("   SAFETY STOP:", stop_reason[0])
            time.sleep(max(0.0, 1.0 - (now() - t)))

    states = []

    def states_watch():
        while not STOP.is_set():
            t = now()
            row = {"t": round(t, 1)}
            for n in (1, 2, 3, 4):
                try:
                    i = post(n, "server_info", timeout=10)["info"]
                    row[f"n{n}"] = {"state": i.get("server_state"), "peers": i.get("peers"),
                                    "load_factor": i.get("load_factor"),
                                    "validated": (i.get("validated_ledger") or {}).get("seq")}
                except Exception as e:                   # noqa: BLE001
                    row[f"n{n}"] = {"error": str(e)[:80]}
            states.append(row)
            STOP.wait(5)

    # the checker
    # --in-flight: overlay in the plan (perf.sh's IN_FLIGHT says which; the doc's §4 says which each run used).
    rec["checker_options"] = ["--signing-authority", "on", "--in-flight", a.in_flight]
    chk = subprocess.Popen([a.check, "--rpc", f"http://127.0.0.1:{PORT[4]}", "--network-id", str(NETWORK_ID),
                            "--profile", "alphanet", *rec["checker_options"]],
                           stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=open(os.path.join(a.work,
                           "checker.stderr"), "w"), text=True, bufsize=1)
    procs["checker"] = chk.pid
    cq = queue.Queue()
    fed_t, ans_t, q_t = {}, {}, {}
    fed_n, answered_n, sent_n = [0], [0], [0]
    verdicts, reasons = collections.Counter(), collections.Counter()
    verify_us = []
    in_flight_max = [0]
    invalid_examples = []

    def feeder():
        while True:
            item = cq.get()
            if item is None:
                break
            i, blob = item
            chk.stdin.write(json.dumps({"id": i, "blob": blob, "ledgers": ["validated"]}) + "\n")
            chk.stdin.flush()
            fed_t[i] = now()
            fed_n[0] += 1
        chk.stdin.close()

    def reader():
        for line in chk.stdout:
            t = now()
            try:
                v = json.loads(line)
            except ValueError:
                continue
            i = v.get("id")
            c = (v.get("checks") or [{}])[0]
            verdict = c.get("verdict") or ("error" if "error" in v or "error" in c else "none")
            verdicts[verdict] += 1
            if verdict != "Valid":
                reasons[f"{verdict}: {str(c.get('reason') or c.get('error') or v.get('error'))[:90]}"] += 1
            if verdict == "Invalid" and len(invalid_examples) < 5:
                invalid_examples.append({"i": i, "hash": c.get("hash"), "reason": str(c.get("reason"))[:200]})
            if isinstance(c.get("verify_us"), (int, float)):
                verify_us.append(c["verify_us"])
            inf = c.get("in_flight")
            if isinstance(inf, int):
                in_flight_max[0] = max(in_flight_max[0], inf)
            elif isinstance(inf, dict) and isinstance(inf.get("n"), int):
                in_flight_max[0] = max(in_flight_max[0], inf["n"])
            ans_t[i] = t
            answered_n[0] += 1

    # the listener
    lis_out = os.path.join(a.out, f"listen-{algo}.json")
    stop_file = os.path.join(a.work, "STOP-listen")
    if os.path.exists(stop_file):
        os.remove(stop_file)
    lalgo = {"base": "ml-dsa", "mldsa44": "ml-dsa", "uov": "uov", "falcon": "falcon", "shrincs": "shrincs"}[algo]
    if a.validators == "secp256k1":
        lalgo = "ml-dsa"
    largs = [a.listen, "--peer", "127.0.0.1:15914", "--network-id", str(NETWORK_ID), "--algo", lalgo,
             "--profile", "alphanet", "--on-chain-manifests", "on", "--crawl", "private", "--keep", "20",
             "--want-keys", "0" if a.validators == "secp256k1" else "3",
             "--secs", str(int(a.secs + DRAIN_SECS + 300)), "--stop-file", stop_file, "--out", lis_out]
    if a.manifests:
        largs += ["--manifests", a.manifests]
    lis = subprocess.Popen(largs, stdout=open(os.path.join(a.work, "listen.log"), "w"), stderr=subprocess.STDOUT)
    procs["listener"] = lis.pid
    log(f"== 3. listener PID {lis.pid} ({lalgo}), checker PID {chk.pid}; the samplers")
    threads = [threading.Thread(target=f, daemon=True) for f in (watch, sample, states_watch, feeder, reader)]
    for th in threads:
        th.start()
    time.sleep(15)

    # the load
    sub_t, rtt, res = [None] * n_tx, [None] * n_tx, [None] * n_tx
    late = []
    lock = threading.Lock()

    def send(i, blob):
        t = time.monotonic()
        try:
            r = post(4, "submit", {"tx_blob": blob}, timeout=60)
            er = r.get("engine_result") or r.get("error") or "?"
        except Exception as e:                           # noqa: BLE001
            er = f"error: {str(e)[:60]}"
        t2 = time.monotonic()
        sub_t[i], rtt[i], res[i] = t - mono0, t2 - t, sys.intern(er)
        q_t[i] = now()                                   # handed to the checker: its latency starts here
        with lock:
            sent_n[0] += 1
        cq.put((i, blob))

    log(f"== 4. the load: {n_tx:,} payments at {a.rate} a second ({a.secs} s) to n4")
    load_start = now()
    from concurrent.futures import ThreadPoolExecutor as TPE
    blobs_iter = read_blobs(lpath)
    sent = 0
    with TPE(16) as pool:
        for i in range(n_tx):
            if stop_reason:
                break
            target = load_start + i / a.rate
            d = target - now()
            if d > 0:
                time.sleep(d)
            late.append(max(0.0, now() - target))
            b = next(blobs_iter)
            pool.submit(send, i, b["tx_blob"])
            sent += 1
            if i and i % 8940 == 0:
                log(f"   {i:,} sent, {answered_n[0]:,} checked, validated {max(arrive) if arrive else 0}, "
                    f"free {series[-1]['mem_available_gib'] if series else '?'} GiB")
    load_end = now()
    LOAD_DONE.set()
    rec["load"] = {"started_s": round(load_start, 2), "ended_s": round(load_end, 2), "sent": sent,
                   "stopped_early": stop_reason[0] if stop_reason else None,
                   "dispatch_late_p95_ms": round(pct(late, 95) * 1000, 2), "dispatch_late_max_ms": round(max(late) * 1000, 2)}
    if stop_reason:
        rec["safety"].append(stop_reason[0])
    log(f"   load done in {load_end - load_start:.0f} s, {sent:,} sent; {DRAIN_SECS} s for the last to validate")
    time.sleep(DRAIN_SECS)
    cq.put(None)
    drained = wait_until("the checker to answer every transaction", lambda: answered_n[0] >= sent, 1800, every=1)
    last_answer = max(ans_t.values()) if ans_t else None
    with open(stop_file, "w") as fh:
        fh.write("stop\n")
    try:
        lrc = lis.wait(timeout=120)
    except subprocess.TimeoutExpired:
        lis.terminate()
        lrc = lis.wait(timeout=30)
    try:
        chk.wait(timeout=60)
    except subprocess.TimeoutExpired:
        chk.terminate()
    STOP.set()
    for th in threads[:3]:
        th.join(timeout=15)

    # 6. collect ------------------------------------------------------------------------------------------------------
    log("== 5. collect: the window's ledgers from n4, their hashes from every node")
    end_of_drain = load_end + DRAIN_SECS
    seqs = sorted(s for s, t in arrive.items() if load_start - 10 <= t <= end_of_drain)
    idx = {h.upper(): i for i, h in enumerate(hashes)}
    tx_ledger, tx_result = {}, {}
    ledgers = []
    for s in seqs:
        r = post(4, "ledger", {"ledger_index": s, "transactions": True, "expand": True, "binary": True}, timeout=120)
        led = r.get("ledger") or {}
        txs = led.get("transactions") or []
        ours = 0
        for tx in txs:
            blob = tx.get("tx_blob") if isinstance(tx, dict) else None
            if not blob:
                continue
            h = hashlib.sha512(b"TXN\x00" + bytes.fromhex(blob)).digest()[:32].hex().upper()
            meta = tx.get("meta") or ""
            code = int(meta[-2:], 16) if len(meta) >= 6 and meta[-6:-2].upper() == "0310" else None
            i = idx.get(h)
            if i is not None:
                tx_ledger[i], tx_result[i] = s, code
                ours += 1
        ledgers.append({"seq": s, "t": round(arrive[s], 2), "ledger_hash": led.get("ledger_hash") or r.get("ledger_hash"),
                        "transactions": len(txs), "ours": ours})
    forks = []
    for s in seqs:
        hs = {}
        for n in (1, 2, 3, 4):
            try:
                hs[n] = post(n, "ledger", {"ledger_index": s}, timeout=30).get("ledger_hash")
            except Exception:                            # noqa: BLE001
                hs[n] = None
        got = {h for h in hs.values() if h}
        if len(got) > 1:
            forks.append({"seq": s, "hashes": hs})
        missing = [n for n, h in hs.items() if not h]
        if missing:
            rec["notes"].append(f"ledger {s} not read from {missing}")
    final_seq = {}
    with ThreadPoolExecutor(8) as ex:
        for addr, s in zip(addrs, ex.map(account_seq, addrs)):
            final_seq[addr] = s
    applied = sum((final_seq[d] or 0) - start[d] for d in addrs)

    # metrics -----------------------------------------------------------------------------------------------------------
    w0, w1 = load_start, load_end
    in_win = [s for s in seqs if w0 <= arrive[s] <= w1]
    times = [arrive[s] for s in in_win]
    gaps = [b - c for c, b in zip(times, times[1:])]
    validated_in_window = sum(1 for i, s in tx_ledger.items() if w0 <= arrive[s] <= w1)
    pub = [arrive[tx_ledger[i]] - sub_t[i] for i in tx_ledger if sub_t[i] is not None]
    rtts = [x for x in rtt if x is not None]
    val = {}
    for n in (1, 2, 3, 4):
        name = f"n{n}"
        rows = [r for r in series if w0 <= r["t"] <= w1 and r.get(name)]
        cores = [r[name]["cores"] for r in rows if r[name]["cores"] is not None]
        half = [r for r in rows if r["t"] >= (w0 + w1) / 2]
        hwm = max((r[name]["hwm_kib"] for r in series if r.get(name)), default=0)
        val[name] = {"cpu_cores_p95": None if not cores else round(pct(cores, 95), 3),
                     "cpu_cores_mean": None if not cores else round(statistics.fmean(cores), 3),
                     "peak_mem_gib": round(hwm / 1048576, 3),
                     "mem_slope_gib_h_second_half": None if len(half) < 3 else round(slope_per_hour(
                         [r["t"] for r in half], [r[name]["rss_kib"] / 1048576 for r in half]), 3)}
    not_proposing = []
    for r in states:
        if w0 <= r["t"] <= w1:
            for n in (1, 2, 3):
                st = (r.get(f"n{n}") or {}).get("state")
                if st != "proposing":
                    not_proposing.append({"t": r["t"], "node": f"n{n}", "state": st})
    stall = [g for g in gaps if g >= STALL_SECS]
    vals = ("n1", "n2", "n3")
    # From the moment a transaction's submit returned (it is then handed to the checker) to the checker's answer; the
    # backlog is every transaction submitted and not yet answered (the pipe's and this process's queue included).
    ans = [ans_t[i] - q_t[i] for i in ans_t if i in q_t]
    backlog = [r["submitted"] - r["answered"] for r in series if w0 <= r["t"] <= end_of_drain]
    m = {
        "stall_s": max(stall) if stall else None,
        "fork": forks or None,
        "quorum_lost": not_proposing or None,
        "max_validated_gap_s": round(max(gaps), 3) if gaps else None,
        "measured_tps_validated": round(validated_in_window / max(1e-9, w1 - w0), 3),
        "success_pct": round(100 * sum(1 for c in tx_result.values() if c == 0) / max(1, sent), 3),
        "validated_any_result_pct": round(100 * len(tx_ledger) / max(1, sent), 3),
        "validated_p95_s": round(pct(gaps, 95), 3) if gaps else None,
        "measured_publish_p95_s": round(pct(pub, 95), 3) if pub else None,
        "response_p95_ms": round(pct(rtts, 95) * 1000, 3) if rtts else None,
        "cpu_cores_p95": max(val[v]["cpu_cores_p95"] or 0 for v in vals),
        "mem_gb": max(val[v]["peak_mem_gib"] for v in vals),
        "mem_slope_gb_per_h": max((val[v]["mem_slope_gib_h_second_half"] for v in vals
                                   if val[v]["mem_slope_gib_h_second_half"] is not None), default=None),
    }
    rec["metrics"] = m
    rec["per_node"] = val
    rec["counts"] = {"submitted": sent, "submit_results": dict(collections.Counter(r for r in res if r)),
                     "validated": len(tx_ledger), "validated_tes": sum(1 for c in tx_result.values() if c == 0),
                     "validated_results": dict(collections.Counter(str(c) for c in tx_result.values())),
                     "applied_by_account_sequences": applied,
                     "validated_in_window": validated_in_window, "ledgers_in_window": len(in_win),
                     "ledgers_collected": len(seqs), "validated_seq_jumps": len([j for j in jumps if "to" in j]),
                     "watcher_errors": len([j for j in jumps if "error" in j]),
                     "rpc_reconnects": RECONNECTS[0]}
    rec["submit_to_validated_s"] = {"p50": round(pct(pub, 50), 3) if pub else None,
                                    "p95": m["measured_publish_p95_s"], "max": round(max(pub), 3) if pub else None}
    rec["response_ms"] = {"p50": round(pct(rtts, 50) * 1000, 3) if rtts else None, "p95": m["response_p95_ms"],
                          "max": round(max(rtts) * 1000, 3) if rtts else None}
    rec["engine_checker"] = {
        "fed": fed_n[0], "answered": answered_n[0], "all_answered": drained,
        "verdicts": dict(verdicts), "not_valid_reasons": dict(reasons.most_common(12)),
        "invalid_examples": invalid_examples,
        "checks_per_s_during_load": round(sum(1 for i, t in ans_t.items() if w0 <= t <= w1) / max(1e-9, w1 - w0), 2),
        "latency_ms": {"p50": round(pct(ans, 50) * 1000, 2) if ans else None,
                       "p95": round(pct(ans, 95) * 1000, 2) if ans else None,
                       "max": round(max(ans) * 1000, 2) if ans else None},
        "backlog_max": max(backlog) if backlog else None,
        "backlog_at_load_end": next((r["submitted"] - r["answered"] for r in series if r["t"] >= w1), None),
        "last_answer_after_load_end_s": None if last_answer is None else round(last_answer - w1, 2),
        "signature_verify_us": {"p50": pct(verify_us, 50), "p95": pct(verify_us, 95),
                                "max": max(verify_us) if verify_us else None},
        "in_flight_max": in_flight_max[0],
        "per_process": {k: (lambda rows: {"cpu_cores_p95": round(pct(rows, 95), 3) if rows else None,
                                          "peak_mem_gib": round(max((r[k]["hwm_kib"] for r in series if r.get(k)),
                                                                    default=0) / 1048576, 3)})
                        ([r[k]["cores"] for r in series if r.get(k) and r[k]["cores"] is not None])
                        for k in ("checker", "listener")},
    }
    ec = rec["engine_checker"]
    # The plan's test: every transaction checked within 60 s of the load's end (and none left unanswered).
    ec["kept_up"] = bool(drained and ec["last_answer_after_load_end_s"] is not None
                         and ec["last_answer_after_load_end_s"] <= 60)
    # Every transaction here is genuine. An Invalid naming a used sequence (tefPAST_SEQ) is a check made after the
    # transaction validated (a late check), not a signature judged bad; any other Invalid is a defect.
    late_seq = sum(n for r, n in reasons.items() if r.startswith("Invalid: tefPAST_SEQ"))
    ec["invalid_sequence_passed"] = late_seq
    ec["invalid_other"] = verdicts.get("Invalid", 0) - late_seq
    ec["no_genuine_invalid"] = ec["invalid_other"] == 0
    lis_rec = {}
    try:
        L = json.load(open(lis_out))
        lis_rec = {"exit": lrc, "message_sizes": L.get("message_sizes"), "counts": L.get("counts"),
                   "distinct_proposals": L.get("distinct_proposals"),
                   "distinct_validations": L.get("distinct_validations"),
                   "failed_checks": L.get("failed_checks"), "checks": L.get("checks"),
                   "ran_secs": L.get("ran_secs"), "connections": L.get("connections")}
    except (OSError, ValueError) as e:
        lis_rec = {"exit": lrc, "error": str(e)[:200]}
    rec["listener"] = lis_rec
    rec["machine"] = {"mem_available_gib_min": min((r["mem_available_gib"] for r in series), default=None),
                      "disk_free_gb_min": min((r["disk_free_gb"] for r in series), default=None)}
    rec["validated_seq_jumps"] = [j for j in jumps if "to" in j][:20]
    rec["states_not_proposing"] = not_proposing[:50]
    with open(os.path.join(a.out, f"perf-{algo}.json"), "w") as fh:
        json.dump(rec, fh, indent=1)
    # the series, every 10th second, and the ledgers
    keep = [r for k, r in enumerate(series) if k % 10 == 0]
    with open(os.path.join(a.out, f"perf-{algo}-series.json"), "w") as fh:
        json.dump({"run": f"perf-{algo}", "every_s": 10, "t0_load_s": round(load_start, 2), "rows": keep,
                   "states": states}, fh, separators=(",", ":"))
    with open(os.path.join(a.out, f"perf-{algo}-ledgers.json"), "w") as fh:
        json.dump({"run": f"perf-{algo}", "t0_load_s": round(load_start, 2), "ledgers": ledgers, "forks": forks},
                  fh, indent=0)
    log(json.dumps(m))
    log("engine checker:", json.dumps({k: ec[k] for k in ("verdicts", "checks_per_s_during_load", "latency_ms",
                                                          "backlog_max", "last_answer_after_load_end_s", "kept_up",
                                                          "no_genuine_invalid", "signature_verify_us")}))
    log("listener:", json.dumps({k: lis_rec.get(k) for k in ("exit", "message_sizes", "failed_checks")})[:1500])
    return 0


# ---- compare --------------------------------------------------------------------------------------------------------
# XRPLF's limits: run / baseline, from their investigation's export (perf-inv-0778c577cdb8.json).
LIMITS = [
    ("stall_s", "null", None), ("fork", "null", None), ("quorum_lost", "null", None),
    ("max_validated_gap_s", "le", 1.1), ("measured_tps_validated", "ge", 0.95), ("success_pct", "ge", 0.99),
    ("validated_p95_s", "le", 1.1), ("measured_publish_p95_s", "le", 1.1), ("response_p95_ms", "le", 1.2),
    ("cpu_cores_p95", "le", 1.1), ("mem_gb", "le", 1.1), ("mem_slope_gb_per_h", "le", 1.1),
]
NOT_COUNTED = {"mem_slope_gb_per_h"}


def compare(a):
    recs = [json.load(open(p)) for p in a.records]
    base = next((r for r in recs if r["algo"] == "base"), None)
    if base is None:
        raise SystemExit("no baseline record")
    out = {"limits_from": "XRPLF perf-inv-0778c577cdb8.json (ratio to the baseline)", "runs": []}
    for r in recs:
        rows, met, counted = [], 0, 0
        for k, kind, lim in LIMITS:
            v, b = r["metrics"].get(k), base["metrics"].get(k)
            if kind == "null":
                ok, ratio = v is None, None
            else:
                ratio = None if v is None or not b else v / b
                if b is not None and b < 0:
                    ok = v is not None and v <= b * lim if kind == "le" else v is not None and v >= b * lim
                else:
                    ok = ratio is not None and (ratio <= lim if kind == "le" else ratio >= lim)
            if k not in NOT_COUNTED:
                counted += 1
                met += bool(ok)
            rows.append({"check": k, "value": v if kind != "null" else (v is not None), "baseline": b if kind != "null"
                         else (b is not None), "ratio": None if ratio is None else round(ratio, 3), "limit": lim,
                         "within": bool(ok), "counted": k not in NOT_COUNTED})
        out["runs"].append({"algo": r["algo"], "name": r["name"], "within": met, "of": counted, "checks": rows,
                            "engine_kept_up": r["engine_checker"]["kept_up"],
                            "engine_no_genuine_invalid": r["engine_checker"]["no_genuine_invalid"],
                            "proposal_sizes": [s for s in (r["listener"].get("message_sizes") or [])
                                               if s.get("kind") in ("proposal", "validation")]})
        log(f"{r['name']:22} {met}/{counted} within; " + ", ".join(
            f"{x['check']}={x['ratio'] if x['ratio'] is not None else x['value']}{'' if x['within'] else ' OUT'}"
            for x in rows))
    with open(os.path.join(a.out, "perf-compare.json"), "w") as fh:
        json.dump(out, fh, indent=1)
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--algo", required=True, choices=sorted(KEY_TYPE))
    r.add_argument("--secs", type=float, default=1800)
    r.add_argument("--rate", type=float, default=44.7)
    r.add_argument("--accounts", type=int, default=1000)
    r.add_argument("--threads", type=int, default=8)
    r.add_argument("--ref", required=True)
    r.add_argument("--check", required=True)
    r.add_argument("--listen", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--work", required=True)
    r.add_argument("--pids", required=True)
    r.add_argument("--manifests", default="")
    r.add_argument("--validators", default="")
    r.add_argument("--in-flight", default="overlay", choices=["off", "on", "overlay"])
    r.add_argument("--date", default=time.strftime("%Y-%m-%d"))
    c = sub.add_parser("compare")
    c.add_argument("--out", required=True)
    c.add_argument("records", nargs="+")
    a = ap.parse_args()
    return run(a) if a.cmd == "run" else compare(a)


if __name__ == "__main__":
    sys.exit(main())
