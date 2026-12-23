#!/usr/bin/env python3
"""queue_drill.py: do our engine's predictions hold when transactions wait in xrpld's queue? On a private network of OUR
merge of XRPLF's public branches, NOT AlphaNet's build.

    queue_drill.py --net Q --dir <drill dir> --servers <xrpld builds> --r0home <unused>

The drills before this one ran on quiet networks. Here at most 40 transactions fit a ledger at the base fee, and 60 other
accounts keep sending payments at the base fee, so the open ledger's fee rises and transactions wait (terQUEUED). Ten tokens
with lattice keys; each test is made on each token, ROUNDS times. Expected, written before the run:

  low    a Convert at its base fee: queued or applied at submit, tesSUCCESS in the end; the engine predicts tesSUCCESS
  high   a Convert at twice the open ledger's fee: applied at submit, tesSUCCESS; the engine predicts tesSUCCESS
  chain  a Convert and then a MergeInbox by the same account, both at the base fee: both tesSUCCESS in the end; the engine
         predicts tesSUCCESS for both, the second on top of the first
  over   the holder's Convert at the base fee, then the issuer's Clawback at twice the open ledger's fee, its proof made from
         the validated balance. When the Convert is queued the Clawback overtakes it and is tesSUCCESS. The engine assumes
         arrival order, so it predicts tecBAD_PROOF: a KNOWN LIMIT, counted here. The final results follow ledger order.
  short  a Convert one drop under its base fee: telINSUF_FEE_P, never in a ledger; the engine does not say Valid
"""
import argparse, hashlib, json, os, signal, sys, threading, time
from concurrent.futures import ThreadPoolExecutor

import clawback_drill as cb
import keymoves_drill as km
from keymoves_drill import AM, NOT_AM, Acct, Fail, Net, Ref, need
from overlay_drill import Codec, Engine

ROUNDS, SENDERS = 3, 60


class Queue(cb.Clawback):
    def judge_blob(self, signed, label):
        with self.elk:
            v = self.overlay.check(signed["tx_blob"].upper(), label, ["validated"]).get("validated") or {}
        return {k: v.get(k) for k in ("verdict", "reason", "predicted", "in_flight", "ledger_index")}

    def high(self, base):
        """Twice what the open ledger asks of a transaction whose base fee is `base`."""
        d = self.net.rpc("fee")["drops"]
        return max(base, 2 * int(d["open_ledger_fee"]) * base // int(d["base_fee"]) + 1)

    def signed(self, who, tx, fee, seq):
        return self.sign(self.fill(dict(tx, Sequence=seq), who, fee=fee, lls=60), who)

    def send1(self, what, signed):
        e = self.judge_blob(signed, what)
        t = self.put(what, signed)
        t["fee"], t["engine"] = signed["tx_json"]["Fee"], e
        return t

    def test(self, kind, tok):
        h, i, iss = tok["holder"], tok["issuer"], tok["iss"]
        self.ready(tok, h)
        seq = self.net.seq(h.address)
        conv = {"TransactionType": "ConfidentialMPTConvert", "MPTokenIssuanceID": iss, "MPTAmount": "1"}
        if kind == "low":
            txs = [self.send1("Convert", self.signed(h, conv, 100, seq))]
        elif kind == "short":
            txs = [self.send1("Convert", self.signed(h, conv, 99, seq))]
        elif kind == "high":
            txs = [self.send1("Convert", self.signed(h, conv, self.high(100), seq))]
        elif kind == "chain":
            merge = {"TransactionType": "ConfidentialMPTMergeInbox", "MPTokenIssuanceID": iss}
            txs = [self.send1("Convert", self.signed(h, conv, 100, seq)),
                   self.send1("MergeInbox", self.signed(h, merge, 100, seq + 1))]
        else:
            iseq = self.net.seq(i.address)
            c = self.claw(tok, h, "validated", Sequence=iseq)["tx_json"]
            claw = {k: c[k] for k in ("TransactionType", "MPTokenIssuanceID", "Holder", "MPTAmount", "ZKProof")}
            txs = [self.send1("Convert", self.signed(h, conv, 100, seq)),
                   self.send1("Clawback", self.signed(i, claw, self.high(350), iseq))]
        if kind != "short":
            self.follow(*txs)
        else:
            txs[0]["final"] = txs[0]["at"] = None
        self.record(kind, tok, txs, ok=self.good(kind, txs))

    @staticmethod
    def good(kind, txs):
        pred = lambda t, c: str(t["engine"]["predicted"]).startswith("code:" + c)  # noqa: E731
        in_time = lambda t: t["submit"] in ("tesSUCCESS", "terQUEUED")  # noqa: E731
        a = txs[0]
        if kind == "short":
            return a["submit"] == "telINSUF_FEE_P" and a["engine"]["verdict"] != "Valid"
        if kind == "high":
            return a["submit"] == a["final"] == "tesSUCCESS" and pred(a, "tesSUCCESS")
        if kind in ("low", "chain"):
            return all(in_time(t) and t["final"] == "tesSUCCESS" and pred(t, "tesSUCCESS") for t in txs)
        c = txs[1]
        first = a["at"] and c["at"] and a["at"] < c["at"]
        return a["final"] == "tesSUCCESS" and c["final"] == ("tecBAD_PROOF" if first else "tesSUCCESS") and pred(c, "tecBAD_PROOF")

    def load(self, ac):
        """Payments at the base fee from every sender, as fast as six workers sign and submit them."""
        self.traffic_seen, stop = {}, self.stop_load

        def work(mine):
            while not stop.is_set():
                for a in mine:
                    if stop.is_set():
                        return
                    try:
                        s = self.sign(self.fill({"TransactionType": "Payment", "Destination": km.GENESIS, "Amount": "1000000"},
                                                a, lls=8), a)
                        r = self.net.rpc("submit", node=2, tx_blob=s["tx_blob"]).get("engine_result")
                    except Exception as e:
                        r = type(e).__name__
                    with self.lk:
                        self.traffic_seen[r] = self.traffic_seen.get(r, 0) + 1
        for k in range(6):
            threading.Thread(target=work, args=(ac[k::6],), daemon=True).start()

        def watch():
            while not stop.wait(4):
                try:
                    f = self.net.rpc("fee")
                    self.notes.setdefault("fee_samples", []).append(
                        [int(f["ledger_current_index"]), int(f["current_queue_size"]), int(f["expected_ledger_size"]),
                         int(f["drops"]["open_ledger_fee"])])
                except Exception:
                    pass
        threading.Thread(target=watch, daemon=True).start()

    def run(self):
        self.elk, self.stop_load = threading.Lock(), threading.Event()
        with ThreadPoolExecutor(8) as ex:
            ac = list(ex.map(lambda _: Acct(self.ref, "secp256k1"), range(SENDERS)))
        for k in range(0, SENDERS, 10):
            self.fund(ac[k:k + 10], drops=1_000_000_000)
        toks = cb.tokens(self, False)
        self.log(f"   {len(toks)} tokens and {SENDERS} senders ready; the load starts")
        self.load(ac)
        try:
            time.sleep(20)
            for kind in ("low", "high", "chain", "over", "short"):
                self.each(toks, lambda t, n, k=kind: self.test(k, t), ROUNDS, kind)
        finally:
            self.stop_load.set()
            self.notes["traffic"] = self.traffic_seen

    def summary(self):
        s = {}
        for r in self.races:
            k = s.setdefault(r["kind"], {"n": 0, "as_expected": 0, "queued_at_submit": 0, "results": {}})
            k["n"] += 1
            k["as_expected"] += bool(r["ok"])
            k["queued_at_submit"] += r["txs"][0]["submit"] == "terQUEUED"
            key = "; ".join(f"{t['what']} {t['submit']}/{t['final']} (engine {t['engine']['verdict']} "
                            f"{str(t['engine']['predicted']).split(': ')[0][:40]})" for t in r["txs"])
            k["results"][key] = k["results"].get(key, 0) + 1
        self.notes["summary"] = s
        for k, v in s.items():
            self.log(f"== {k}: {json.dumps(v)}")
        f = self.notes.get("fee_samples") or [[0, 0, 0, 0]]
        self.log(f"== load: {json.dumps(self.notes.get('traffic'))}; queue up to {max(x[1] for x in f)}, open ledger fee up to "
                 f"{max(x[3] for x in f)} drops")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--net", required=True, choices=["Q"])
    for x in ("--dir", "--servers", "--r0home"):
        ap.add_argument(x, required=True)
    a = ap.parse_args()
    a.bin = os.path.join(a.dir, "bin")
    a.driver = os.path.join(a.bin, "ballot-proof-driver-km")
    d = Queue(a)
    d.nid, d.stop_pace, d.image_ids = 24199, threading.Event(), "XRPLF's"
    d.what = "predictions while transactions wait in the queue"
    d.server_label = "xrpld-compose-1221: OUR merge of XRPLF's public branches (the key-moves drill's), not AlphaNet's build"
    d.ref = Ref(os.path.join(a.bin, "pq_referee-7709245"), d.nid)
    amends, veto = [*AM, "ConfidentialMPTMigration"], [x for x in NOT_AM if x != "ConfidentialMPTMigration"]
    d.net = net = Net("Q", os.path.join(a.servers, "xrpld-compose-1221"), d.nid, 16700, amends, veto,
                      os.path.join(a.dir, "run", "Q"), d.log)
    net.more_config = ("[transaction_queue]", "minimum_txn_in_ledger_standalone = 40", "maximum_txn_in_ledger = 40", "")
    d.notes["transaction_queue"] = "maximum_txn_in_ledger = 40 (and minimum_txn_in_ledger_standalone, which may not exceed it); the rest the defaults"
    d.notes["expected"] = __doc__

    def on_term(*_):
        raise Fail("SIGTERM")
    signal.signal(signal.SIGTERM, on_term)
    errlog, engines, rc = open(os.path.join(d.out, "checker.stderr.log"), "w"), [], 0
    try:
        d.log(f"== net Q: {d.what}; {d.server_label}")
        net.start(d.ref)
        d.watcher()
        need(net.wait_formed(), "the network did not form")
        path = os.path.join(a.bin, "pq_mempool_check_ov")
        d.overlay = Engine(path, net.rpc_port(1), d.nid, errlog, "--signing-authority", "on", "--in-flight", "overlay")
        engines.append(d.overlay)
        defs = net.rpc("server_definitions")
        d.codec = Codec(defs)
        d.base_fee, d.reserve_inc = net.fees()
        d.notes.update(build_version=net.info().get("build_version"), server_definitions_hash=defs.get("hash"),
                       checker_sha256=hashlib.sha256(open(path, "rb").read()).hexdigest())
        d.run()
    except Fail as e:
        d.log(f"STOP: {e}")
        d.notes["stopped"], rc = str(e), 3
    except Exception as e:
        import traceback
        d.log(f"ERROR: {type(e).__name__}: {e}\n{traceback.format_exc()}")
        d.notes["error"], rc = f"{type(e).__name__}: {e}", 4
    finally:
        d.stop_traffic.set()
        d.notes["sockets_outside_127_at_end"] = Net.nonlocal_lines(net.sockets())
        for e in engines:
            e.close()
        net.stop()
        d.summary()
        d.save()
        d.log(f"== net Q done: {sum(bool(r['ok']) for r in d.races)} of {len(d.races)} tests as expected; exit {rc}")
    sys.exit(rc)


if __name__ == "__main__":
    main()
