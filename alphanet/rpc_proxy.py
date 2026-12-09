#!/usr/bin/env python3
"""One polite door to a public JSON-RPC server: every request of the soak goes through here.

    python3 -I rpc_proxy.py <upstream url> <port> <log.jsonl> [min seconds between upstream requests, default 2.0]

Listens on 127.0.0.1 only. Upstream requests are made one at a time, at least `min interval` apart (2.0 s: never more
than 0.5 a second, whatever the callers do), with a normal User-Agent, and retried slowly on a network error or an
overload answer. Answers that cannot change are kept and served again without asking:
- `ledger_entry` and `ledger` in a numbered ledger (a validated ledger's state never changes), `entryNotFound` too;
- `tx` once the answer says `validated: true`;
- the Amendments object in ledger N from a copy read in a later ledger B when that copy's `PreviousTxnLgrSeq` is at or
  below N: the object has not changed since then (`fixPreviousTxnID` threads it), so it is the object of ledger N.
Every request is logged (method, ledger, cached or not, upstream milliseconds, answer size); GET /stats gives totals.
"""
import json
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UPSTREAM, PORT, LOG = sys.argv[1], int(sys.argv[2]), sys.argv[3]
MIN_INTERVAL = float(sys.argv[4]) if len(sys.argv) > 4 else 2.0
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36"
AMENDMENTS = "7DB0788C020F02780A673DC74757F23823FA3014C1866E72CC4CD8B226CD6EF4"

upstream_lock = threading.Lock()
state_lock = threading.Lock()
last_upstream = [0.0]
cache = {}
amendment_copies = {}  # B -> (PreviousTxnLgrSeq, answer)
stats = {"requests": 0, "upstream": 0, "cached": 0, "served_amendments_from_later_ledger": 0, "errors": 0,
         "retries": 0, "by_method": {}, "started": time.time()}
log_f = open(LOG, "a", buffering=1)


def numbered(p):
    li = p.get("ledger_index")
    return isinstance(li, int) or (isinstance(li, str) and li.isdigit())


def cache_key(method, p):
    if method in ("ledger_entry", "ledger") and numbered(p):
        return json.dumps([method, p], sort_keys=True)
    if method == "tx":
        return json.dumps([method, p.get("transaction"), p.get("binary", False)], sort_keys=True)
    return None


def upstream(body):
    with upstream_lock:
        for attempt in range(4):
            wait = last_upstream[0] + MIN_INTERVAL - time.time()
            if wait > 0:
                time.sleep(wait)
            last_upstream[0] = time.time()
            t0 = time.time()
            try:
                req = urllib.request.Request(UPSTREAM, body, {"Content-Type": "application/json", "User-Agent": UA})
                raw = urllib.request.urlopen(req, timeout=40).read()
                ans = json.loads(raw)
                res = ans.get("result", {})
                if res.get("error") in ("slowDown", "tooBusy", "noNetwork", "noCurrent"):
                    raise RuntimeError(res.get("error"))
                return ans, len(raw), int((time.time() - t0) * 1000), attempt
            except (urllib.error.URLError, TimeoutError, RuntimeError, ValueError, OSError) as e:
                err = str(e)
                with state_lock:
                    stats["retries"] += 1
                time.sleep(10 * (attempt + 1))
        return {"result": {"error": "proxyUpstreamFailed", "error_message": err}}, 0, 0, 4


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, obj, code=200):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        with state_lock:
            s = dict(stats)
        s["uptime_s"] = int(time.time() - s["started"])
        s["upstream_per_s"] = round(s["upstream"] / max(1, s["uptime_s"]), 4)
        self.reply(s)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        try:
            req = json.loads(body)
            method = req.get("method")
            p = (req.get("params") or [{}])[0]
        except ValueError:
            return self.reply({"result": {"error": "badRequest"}}, 400)
        key = cache_key(method, p)
        rec = {"t": round(time.time(), 3), "method": method, "ledger_index": p.get("ledger_index"),
               "index": (p.get("index") or "")[:16] or None, "tx": (p.get("transaction") or "")[:16] or None}
        with state_lock:
            stats["requests"] += 1
            stats["by_method"][method] = stats["by_method"].get(method, 0) + 1
            hit = cache.get(key) if key else None
            if hit is None and method == "ledger_entry" and p.get("index") == AMENDMENTS and numbered(p) and not p.get("binary"):
                n = int(p["ledger_index"])
                for b, (prev, ans) in sorted(amendment_copies.items()):
                    if b >= n and prev is not None and prev <= n:
                        hit = json.loads(json.dumps(ans))
                        hit["result"]["ledger_index"] = n
                        hit["result"].pop("ledger_hash", None)
                        hit["result"]["proxy_served_from_ledger"] = b
                        stats["served_amendments_from_later_ledger"] += 1
                        rec["from_ledger"] = b
                        break
            if hit is not None:
                stats["cached"] += 1
        if hit is not None:
            rec["cached"] = True
            log_f.write(json.dumps(rec) + "\n")
            return self.reply(hit)
        ans, size, ms, retries = upstream(body)
        res = ans.get("result", {})
        rec.update({"cached": False, "ms": ms, "bytes": size, "retries": retries, "error": res.get("error")})
        with state_lock:
            stats["upstream"] += 1
            if res.get("error") and res.get("error") not in ("entryNotFound", "txnNotFound"):
                stats["errors"] += 1
            keep = key is not None and (
                (method in ("ledger_entry", "ledger") and (res.get("validated") is True or res.get("error") == "entryNotFound"))
                or (method == "tx" and res.get("validated") is True))
            if keep:
                cache[key] = ans
            if keep and method == "ledger_entry" and p.get("index") == AMENDMENTS and not p.get("binary") and "node" in res:
                amendment_copies[int(p["ledger_index"])] = (res["node"].get("PreviousTxnLgrSeq"), ans)
        log_f.write(json.dumps(rec) + "\n")
        self.reply(ans)


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), H)
    print(f"rpc proxy on 127.0.0.1:{PORT} → {UPSTREAM}, at least {MIN_INTERVAL} s between upstream requests", flush=True)
    srv.serve_forever()
