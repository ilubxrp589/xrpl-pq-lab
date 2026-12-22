#!/usr/bin/env python3
"""The post-quantum peer link (`pqratchet`) with xrpld dialling US: our inbound side against XRPLF's outbound side.

    peerlink_drill.py --dir <new run dir> --peering <xrpld with alphanet-pq-peering> --plain <xrpld without it>
                      --accept <the engine's pq_ratchet_accept>

Two private networks of three validators, every socket on 127.0.0.1. Our tool listens; one node is told to dial it
(`connect`, admin RPC). Expected results, written before any run (2026-12-22):

P1  a peering node dials us, 720 s: it offers the ratchet and we take it; it starts a ratchet on its own clock (300 s,
    looked at every 60 s), so at least 2 finish; its `peers` shows our link with the same epoch; validations and
    proposals arrive; no tag fails; the link lasts the whole run.
P2  the same, but one byte of one record of ours is flipped after 20 s: xrpld closes the link.
P3  a node without the branch dials us, 60 s: no offer, an ordinary link, messages arrive.
P4  the peering nodes' links to one another: TLS group SecP384r1MLKEM1024 and the ratchet on.
"""
import argparse, json, os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from keymoves_drill import Net, need  # the network setup of the key-moves drill

ap = argparse.ArgumentParser()
for x in ("dir", "peering", "plain", "accept"):
    ap.add_argument("--" + x, required=True)
a = ap.parse_args()
os.makedirs(a.dir, mode=0o700)
NID, rows, nets = 24199, [], []


def log(m):
    print(time.strftime("%H:%M:%S"), m, flush=True)


def listen(name, port, secs, *more):
    out = open(os.path.join(a.dir, name + ".json"), "w")
    err = open(os.path.join(a.dir, name + ".err"), "w")
    return subprocess.Popen([a.accept, f"127.0.0.1:{port}", str(NID), str(secs), *more], stdout=out, stderr=err)


def result(name):
    return json.loads(open(os.path.join(a.dir, name + ".json")).read() or "{}")


def ours(net, node, port):
    return next((p for p in net.rpc("peers", node=node).get("peers", []) if p.get("address", "").endswith(f":{port}")), None)


def keep(p):
    return p and {k: p.get(k) for k in ("tls_group", "pq_ratchet", "protocol", "track", "uptime", "version", "status")}


def row(rid, what, expected, ok, got):
    rows.append({"id": rid, "what": what, "expected": expected, "as_expected": bool(ok), "got": got})
    log(f"{rid} {'ok' if ok else 'DIFF'} {json.dumps(got)[:600]}")


def start(name, server, base):
    n = Net(name, server, NID, base, ["Quantum"], [], os.path.join(a.dir, name), log)
    nets.append(n)
    n.start(None)
    need(n.wait_formed(), f"{name} did not form")
    return n


try:
    new = start("peering", a.peering, 17000)
    old = start("plain", a.plain, 17050)
    p1, p2, p3 = listen("P1", 17031, 720), listen("P2", 17032, 180, "break"), listen("P3", 17081, 60)
    time.sleep(1)
    for net, node, port in ((new, 1, 17031), (new, 2, 17032), (old, 1, 17081)):
        log(f"connect: {net.rpc('connect', node=node, ip='127.0.0.1', port=port)}")
    bad, seen, last = [], [], None
    while p1.poll() is None:
        time.sleep(5)
        try:
            last = ours(new, 1, 17031) or last
        except Exception as e:
            log(f"peers: {e}")
        state = (keep(last) or {}).get("pq_ratchet")
        if state and (not seen or state["epoch"] != seen[-1]["epoch"]):
            seen.append(state)
        for n in nets:
            bad += Net.nonlocal_lines(n.sockets())
        need(not bad, f"a socket outside 127.0.0.1: {bad[:2]}")
    p2.wait(200), p3.wait(200)
    r1, r2, r3 = result("P1"), result("P2"), result("P3")
    done = [s for s in r1.get("ratchet_steps", []) if isinstance(s[0], int)]
    finished = max([s[0] for s in done], default=0)
    read = r1.get("read", {})
    theirs = ((keep(last) or {}).get("pq_ratchet") or {})
    row("P1", "a peering node dials us, 720 s", "sealed; at least 2 ratchets, the same epoch in xrpld's peers; the link lasts",
        r1.get("sealed") is True and finished >= 2 and r1.get("ended") == "time up" and theirs.get("epoch") == finished
        and any("alidation" in k for k in read) and any("ropos" in k for k in read), {"us": r1, "xrpld": keep(last)})
    logs = os.path.join(a.dir, "peering", "n2", "debug.log")
    why = [l.strip()[-160:] for l in open(logs, errors="replace") if "atchet" in l] if os.path.exists(logs) else []
    row("P2", "one byte of one of our records flipped", "xrpld closes the link",
        r2.get("sealed") is True and r2.get("seconds", 999) < 170 and "time up" != r2.get("ended")
        and any("flipped" in str(s[0]) for s in r2.get("ratchet_steps", [])), {"us": r2, "xrpld_log": why[-3:]})
    row("P3", "a node without the branch dials us, 60 s", "an ordinary link that carries messages",
        r3.get("sealed") is False and r3.get("ended") == "time up" and sum(r3.get("read", {}).values()) > 10, {"us": r3})
    inner = [keep(p) for i in (1, 2, 3) for p in new.rpc("peers", node=i)["peers"] if ":170" in p["address"] and ":1703" not in p["address"]]
    row("P4", "the peering nodes' own links", "SecP384r1MLKEM1024 and the ratchet on",
        inner and all(p["tls_group"] == "SecP384r1MLKEM1024" and p["pq_ratchet"] for p in inner), inner)
    out = {"what": "the post-quantum peer link, xrpld dialling our inbound side", "date": time.strftime("%Y-%m-%d"),
           "network_id": NID, "servers": {n.name: n.info().get("build_version") for n in nets}, "rows": rows,
           "ratchet_as_xrpld_saw_it": seen}
    json.dump(out, open(os.path.join(a.dir, "peerlink.json"), "w"), indent=1)
    log(f"done: {sum(r['as_expected'] for r in rows)} of {len(rows)} as expected")
finally:
    for n in nets:
        n.stop()
