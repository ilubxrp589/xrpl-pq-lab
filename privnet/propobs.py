#!/usr/bin/env python3
"""Proposal-flow observer for a private network of xrpld nodes (2026-12-09).

Watches every node for SECS seconds and records, per node and per closed ledger, what consensus saw:
- server_info -> info.last_close.proposers and info.last_close.converge_time_s, with the closed ledger's sequence
  (ledger_closed) and the validated ledger's sequence, polled every second;
- the overlay's traffic counters from the admin `print` method, at the start and the end ("proposals",
  "proposals_untrusted", "proposals_duplicate", "validations", "unknown", "total": messages and bytes in);
- the lines each node's debug log gained during the window that say why a proposal was dropped:
  "onMessageRejected: propose, … oversized message" (xrpld 3.5.0's size check before parsing) and
  "Proposal: malformed", with the sizes the rejection lines report.

  python3 -I propobs.py --rpc 15921,15922,15923 --logdir <run dir holding n1/ n2/ n3/> --secs 120 \
      --label <name> --out <file.json> [PHASE]
The PHASE argument (run.sh's OBSERVE hook appends it) is added to the label. Python standard library only.
Read-only: it sends no transaction and changes nothing on the nodes.
"""
import argparse
import json
import os
import re
import statistics
import sys
import time
import urllib.request

TRAFFIC = ("proposals", "proposals_untrusted", "proposals_duplicate", "validations", "validations_untrusted",
           "unknown", "total")
REJECT = re.compile(r"onMessageRejected: (\w+), (\d+) of (\d+) wire bytes received, (\d+) uncompressed, ([a-z ]+)")


def rpc(port, method, params=None):
    body = json.dumps({"method": method, "params": [params or {}]}).encode()
    try:
        with urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}", body), timeout=5) as r:
            return json.load(r).get("result", {})
    except Exception as e:  # a node may be restarting; record the gap
        return {"error": f"rpc failed: {e}"}


def find_traffic(x):
    """The overlay's traffic list, wherever `print` puts it."""
    if isinstance(x, dict):
        t = x.get("traffic")
        if isinstance(t, list) and t and isinstance(t[0], dict) and "category" in t[0]:
            return t
        for v in x.values():
            r = find_traffic(v)
            if r is not None:
                return r
    elif isinstance(x, list):
        for v in x:
            r = find_traffic(v)
            if r is not None:
                return r
    return None


def traffic(port):
    t = find_traffic(rpc(port, "print"))
    if t is None:
        return None
    return {i["category"]: {"messages_in": int(i.get("messages_in", 0)), "bytes_in": int(i.get("bytes_in", 0))}
            for i in t if i.get("category") in TRAFFIC}


def sample(port):
    si = rpc(port, "server_info").get("info", {})
    lc = rpc(port, "ledger_closed")
    v = si.get("validated_ledger") or {}
    last = si.get("last_close") or {}
    return {
        "t": round(time.time(), 1),
        "state": si.get("server_state"),
        "peers": si.get("peers"),
        "validated_seq": v.get("seq", 0),
        "closed_seq": lc.get("ledger_index"),
        "proposers": last.get("proposers"),
        "converge_time_s": last.get("converge_time_s"),
        "validation_quorum": si.get("validation_quorum"),
    }


def log_size(path):
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def log_window(path, start):
    try:
        with open(path, "rb") as f:
            f.seek(start)
            return f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return []


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpc", default="15921,15922,15923")
    ap.add_argument("--logdir", required=True)
    ap.add_argument("--secs", type=int, default=120)
    ap.add_argument("--label", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("phase", nargs="?", default="")
    a = ap.parse_args()
    label = f"{a.label}-{a.phase}" if a.phase else a.label
    out = a.out.replace(".json", f"-{a.phase}.json") if a.phase else a.out
    ports = [int(p) for p in a.rpc.split(",")]
    names = [f"n{i + 1}" for i in range(len(ports))]
    logs = {n: os.path.join(a.logdir, n, "debug.log") for n in names}

    start_logs = {n: log_size(logs[n]) for n in names}
    t_start = time.time()
    traffic_start = {n: traffic(p) for n, p in zip(names, ports)}
    samples = {n: [] for n in names}
    while time.time() - t_start < a.secs:
        for n, p in zip(names, ports):
            samples[n].append(sample(p))
        time.sleep(1)
    traffic_end = {n: traffic(p) for n, p in zip(names, ports)}
    t_end = time.time()

    nodes = {}
    for n in names:
        s = [x for x in samples[n] if x.get("closed_seq")]
        # One row per closed ledger: the last_close the node reported while that ledger was its newest closed one.
        rows = {}
        for x in s:
            rows[x["closed_seq"]] = {k: x[k] for k in ("closed_seq", "proposers", "converge_time_s", "validated_seq", "t")}
        rows = [rows[k] for k in sorted(rows)]
        # The first row may describe a round that closed before the window; keep it but leave it out of the summary.
        body = rows[1:] if len(rows) > 1 else rows
        conv = [r["converge_time_s"] for r in body if isinstance(r["converge_time_s"], (int, float))]
        props = [r["proposers"] for r in body if r["proposers"] is not None]
        vseq = [x["validated_seq"] for x in s]
        vadv = (max(vseq) - min(vseq)) if vseq else 0
        delta = {}
        if traffic_start.get(n) and traffic_end.get(n):
            for c in TRAFFIC:
                b, e = traffic_start[n].get(c, {}), traffic_end[n].get(c, {})
                delta[c] = {k: e.get(k, 0) - b.get(k, 0) for k in ("messages_in", "bytes_in")}
        lines = log_window(logs[n], start_logs[n])
        rej = [l for l in lines if "onMessageRejected:" in l]
        sizes = {}
        for l in rej:
            m = REJECT.search(l)
            if m:
                key = f"{m.group(1)}: {m.group(3)} wire bytes, {m.group(4)} uncompressed, {m.group(5)}"
                sizes[key] = sizes.get(key, 0) + 1
        nodes[n] = {
            "closed_ledgers": rows,
            "summary": {
                "closed_ledgers_seen": len(body),
                "proposers": {str(k): props.count(k) for k in sorted(set(props))},
                "converge_time_s": {"min": min(conv), "median": statistics.median(conv), "max": max(conv)} if conv else None,
                "validated_advanced": vadv,
                "seconds_per_validated_ledger": round((t_end - t_start) / vadv, 1) if vadv else None,
                "state_end": s[-1]["state"] if s else None,
                "peers_end": s[-1]["peers"] if s else None,
                "validation_quorum": s[-1]["validation_quorum"] if s else None,
            },
            "traffic_in_delta": delta,
            "log": {
                "onMessageRejected_propose": sum(1 for l in rej if "onMessageRejected: propose," in l),
                "onMessageRejected_any": len(rej),
                "rejections_by_size": sizes,
                "proposal_malformed": sum(1 for l in lines if "Proposal: malformed" in l),
                "examples": [l[:400] for l in rej[:2]],
            },
        }

    rec = {"what": "proposal-flow observation (propobs.py)", "label": label,
           "window_utc": [time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t_start)),
                          time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t_end))],
           "secs": round(t_end - t_start, 1), "nodes": nodes,
           "traffic_start": traffic_start, "traffic_end": traffic_end}
    with open(out, "w") as f:
        json.dump(rec, f, indent=1)

    print(f"   observed {label} for {rec['secs']} s -> {out}")
    for n in names:
        s, d, lg = nodes[n]["summary"], nodes[n]["traffic_in_delta"], nodes[n]["log"]
        conv = s["converge_time_s"]
        print(f"   {n}: {s['closed_ledgers_seen']} closed ledgers; proposers {s['proposers']}; converge_time_s "
              + (f"min {conv['min']} median {conv['median']} max {conv['max']}" if conv else "-")
              + f"; validated +{s['validated_advanced']} ({s['seconds_per_validated_ledger']} s each); "
              + f"{s['state_end']}, {s['peers_end']} peers")
        if d:
            print(f"       traffic in: proposals {d['proposals']['messages_in']} msgs (untrusted {d['proposals_untrusted']['messages_in']}),"
                  f" validations {d['validations']['messages_in']} msgs (untrusted {d['validations_untrusted']['messages_in']}),"
                  f" unknown {d['unknown']['messages_in']} msgs / {d['unknown']['bytes_in']} bytes")
        print(f"       log: {lg['onMessageRejected_propose']} x 'onMessageRejected: propose, … oversized message'"
              f" ({lg['onMessageRejected_any']} rejections in all), {lg['proposal_malformed']} x 'Proposal: malformed'")
        for k, c in lg["rejections_by_size"].items():
            print(f"         {c} x {k}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
