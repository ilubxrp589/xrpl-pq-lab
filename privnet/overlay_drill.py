#!/usr/bin/env python3
"""overlay_drill.py: the drill of the engine's overlay of pending transactions (the engine's
docs/post-quantum/open-ledger-2026-12-15.md §10, planned in its §11), on private networks of OUR merge of XRPLF's public
branches (the key-moves drill's servers: alphanet a867de5e66 + the three branches of c755b98), NOT AlphaNet's build.

    overlay_drill.py --net R|M|X --dir <drill dir> --servers <xrpld builds and prover> --r0home <RISC0_HOME>

R   R1-R39: §6's 39 rows again (8 fundings, 17 setup rows, 7 pairs); N1-N5 and N8-N10. Server xrpld-compose-1221.
M   N6 and N7: an issuer's key move over its EC key, a holder's ConfidentialMPTMigrate (a genuine receipt of our build of
    the guest: the -ourids server and the checker's --lab-image-ids) and the holder's Send, each while the one before is
    pending. The receipt is made before the rows, once <drill dir>/prove-go exists.
X   Added after R's run (its rows and their expected results written before X's own run; R's table and record unchanged):
    N8 again with a payment that applies (R's N8a was refused: SA has DepositAuth and did not preauthorize SI, the
    table's error); N2 four times more, since in R's run the closed ledger took the Send before the withdrawal it was
    submitted after; and the types no row of R has: a refresh, ConvertBack and Clawback.

In each pair the first transaction is submitted without waiting, and the second made and submitted at once. Per row:
- `overlay`: pq_mempool_check --signing-authority on --in-flight overlay --overlay-entries on, against the validated ledger.
  This is the row's expected engine answer;
- `alone`: a second instance with --in-flight off, the same ledger;
- `open`: the first instance against xrpld's open ledger ("current"; the record not consulted).
The overlay's entries are compared field by field with xrpld's: before a row is submitted, and again right after it, with
ledger_entry "current" for the same key; and once both of a pair are validated, with their metadata (FinalFields,
NewFields). Fields the overlay says it does not write are left out: NOT_WRITTEN, ROOT_NOT_WRITTEN.

The expected results are ROWS below, written before any run; nothing here changes one. The network, the watcher, the
signing and the accounts are keymoves_drill.py's: 127.0.0.1 only, every seed in memory, none in a record.
"""
import argparse, json, os, secrets, signal, subprocess, sys, threading, time

import keymoves_drill as km
from keymoves_drill import AM, NOT_AM, OUR_IDS, Acct, Drill, Driver, Fail, Net, Ref, account_id, need

LETHER = "LETHER".encode().hex().upper()
XRP = "1000000"
NOT_WRITTEN = {"PreviousTxnID", "PreviousTxnLgrSeq", "OwnerNode", "IssuerNode", "SubjectNode"}
ROOT_NOT_WRITTEN = {"Sequence", "Balance", "OwnerCount", "TicketCount"}

OK = ("tesSUCCESS", "tesSUCCESS", "Valid", None, ())
OKP = ("tesSUCCESS", "tesSUCCESS", "Valid", "code:tesSUCCESS", ())


def second(code, *names):
    """A second row the overlay answers as xrpld's open ledger does, its note naming what it relied on."""
    return (code, code, "Valid", "code:" + code, names)


# id: (what, (xrpld at submit, xrpld final or None, engine verdict[:code], prediction or None, words of the note))
ROWS = {
    **{f"A{i}": (f"funding {i}", OK) for i in range(1, 9)},
    "S1": ("SI creates the issuance: CanLock, CanTransfer, CanClawback, CanHoldConfidentialBalance", OK),
    "S2": ("SA authorizes it", OK), "S3": ("SB authorizes it", OK), "S4": ("SD authorizes it", OK),
    "S5": ("SI pays SA 1,000", OK),
    "S6": ("SA sets asfDepositAuth", OK), "S7": ("SB sets asfDepositAuth", OK), "S8": ("SD sets asfDepositAuth", OK),
    "S9": ("SB preauthorizes SA", OK), "S10": ("SA preauthorizes SB", OK),
    "S11": ("SI issues SA a LETHER credential; not accepted yet", OK),
    "S12": ("SD preauthorizes the credential (SI, LETHER)", OK),
    "S13": ("IssuanceSet: SI's lattice key", OKP),
    "S14": ("Convert SA 500 with SA's key", OKP), "S15": ("Convert SB 0 with SB's key", OKP),
    "S16": ("Convert SD 0 with SD's key", OKP), "S17": ("MergeInbox SA, plain", OKP),
    "K1a": ("SetRegularKey: SK sets RK", OK),
    "K1b": ("Payment SK to SB signed by RK, at once", ("tecNO_PERMISSION", "tecNO_PERMISSION", "Valid", None,
                                                       ("SetRegularKey",))),
    "K2a": ("AccountSet SK asfDisableMaster", OK),
    "K2b": ("Payment SK to SB signed by SK's master key, at once", ("tefMASTER_DISABLED", None, "Held:tefMASTER_DISABLED",
                                                                    None, ("AccountSet",))),
    "K3a": ("AccountSet SK clears asfDisableMaster, signed by RK", OK),
    "K3b": ("Payment SK to SB signed by SK's master key, at once", ("tecNO_PERMISSION", "tecNO_PERMISSION", "Valid", None,
                                                                    ("AccountSet",))),
    "M1a": ("SignerListSet on SM: SC and SE, quorum 2", OK),
    "M1b": ("Payment SM to SB multi-signed by SC and SE, at once", ("tecNO_PERMISSION", "tecNO_PERMISSION", "Valid", None,
                                                                    ("SignerListSet",))),
    "L1a": ("Send SA to SB 10", OKP),
    "L1b": ("Send SA to SB 10, its proof made from the open ledger, at once", second("tesSUCCESS", "ConfidentialMPTSend")),
    "L2a": ("MergeInbox SB, plain", OKP),
    "L2b": ("Send SB to SA 5, its proof made from the open ledger, at once",
            second("tesSUCCESS", "ConfidentialMPTMergeInbox")),
    "L3a": ("CredentialAccept: SA accepts LETHER", OK),
    "L3b": ("Send SA to SD 10 with the credential, at once", second("tesSUCCESS", "CredentialAccept")),
    # §11
    "N4a": ("Send SA to SB 10", OKP),
    "N4": ("Send SA to SB 10, its proof made from the VALIDATED ledger (stale), at once",
           second("tecBAD_PROOF", "ConfidentialMPTSend")),
    "N10a": ("Send SA to SB 10, one proof byte flipped", ("tecBAD_PROOF", "tecBAD_PROOF", "Valid", "code:tecBAD_PROOF", ())),
    "N10": ("a good Send SA to SB 10, at once", ("tesSUCCESS", "tesSUCCESS", "Valid", "unknown:in flight: ConfidentialMPTSend",
                                                ("ConfidentialMPTSend",))),
    "N8a": ("SI pays SA 100 of the token", OK),
    "N8": ("Convert SA 10, at once", ("tesSUCCESS", "tesSUCCESS", "Valid", "unknown:in flight: Payment", ("Payment",))),
    "N2a": ("SB withdraws SA's preauthorization (Unauthorize)", OK),
    "N2": ("Send SA to SB 10, at once", second("tecNO_PERMISSION", "DepositPreauth")),
    "N3a": ("SD withdraws (SI, LETHER) (UnauthorizeCredentials)", OK),
    "N3": ("Send SA to SD 10 with the credential, at once", second("tecNO_PERMISSION", "DepositPreauth")),
    "N1a": ("SI deletes SA's credential (CredentialDelete)", OK),
    "N1": ("Send SA to SD 10 with the credential, at once", second("tecBAD_CREDENTIALS", "CredentialDelete")),
    "N5a": ("Convert SA 1: ConfidentialAdds from 22 to 23", OKP),
    "N5": ("Send SA to SB 10, at once", second("tecLIMIT_EXCEEDED", "ConfidentialMPTConvert")),
    "N9a": ("MergeInbox SB by a ticket", OKP),
    "N9": ("Send SB to SD 1, its proof made from the open ledger, at once",
           ("tesSUCCESS", "tesSUCCESS", "Valid", "unknown:in flight: ConfidentialMPTMergeInbox",
            ("ConfidentialMPTMergeInbox",))),
    # X: "a|b" is either of the two (the closed ledger's order between two accounts is not the open ledger's).
    "X8a": ("SI pays SC (no DepositAuth; it holds 50) 100 of the token", OK),
    "X8": ("Convert SC 120, more than it held before the payment, at once",
           ("tesSUCCESS", "tesSUCCESS|tecINSUFFICIENT_FUNDS", "Valid", "unknown:in flight: Payment", ("Payment",))),
    **{k: v for i in range(1, 5) for k, v in {
        f"X2{i}a": ("SB withdraws SA's preauthorization", OK),
        f"X2{i}": ("Send SA to SB 1, at once", ("tecNO_PERMISSION", "tecNO_PERMISSION|tesSUCCESS", "Valid",
                                               "code:tecNO_PERMISSION", ("DepositPreauth",)))}.items()},
    "XRa": ("MergeInbox SA with a refresh", OKP),
    "XR": ("Send SA to SB 10, its proof made from the open ledger, at once",
           second("tesSUCCESS", "ConfidentialMPTMergeInbox")),
    "XBa": ("ConvertBack SB 5", OKP),
    "XB": ("Send SB to SA 5, its proof made from the open ledger, at once",
           second("tesSUCCESS", "ConfidentialMPTConvertBack")),
    "XCa": ("Clawback: SI takes all SB has", OKP),
    "XC": ("Convert SB 1, at once", ("tesSUCCESS", "tesSUCCESS", "Valid", "code:tesSUCCESS", ("ConfidentialMPTClawback",))),
    "N6a": ("IssuanceSet: a lattice key over the issuer's EC key, 300 outstanding", OKP),
    "N6": ("H's ConfidentialMPTMigrate, a genuine receipt, at once", second("tesSUCCESS", "MPTokenIssuanceSet")),
    "N7a": ("Convert D 0 with D's lattice key, at once (N7's destination)", second("tesSUCCESS", "MPTokenIssuanceSet")),
    "N7": ("Send H to D 25 from the migrated balance, its proof made from the open ledger, at once",
           second("tesSUCCESS", "ConfidentialMPTMigrate")),
}
EXPECTED_ROWS = {"R": 39 + 16, "M": 4, "X": 16}


# ---- xrpld's binary objects, read by the server's own definitions ------------------------------------------------------

class Codec:
    def __init__(self, defs):
        types = defs["TYPES"]
        self.f = {(types[f["type"]], f["nth"]): (n, f["type"]) for n, f in defs["FIELDS"] if f["isSerialized"]}
        self.entries = {v: k for k, v in defs["LEDGER_ENTRY_TYPES"].items()}

    def __call__(self, hexed):
        self.b, self.i = bytes.fromhex(hexed), 0
        return self.obj(False)

    def take(self, n):
        r = self.b[self.i:self.i + n]
        need(len(r) == n, "a truncated object")
        self.i += n
        return r

    def vl(self):
        a = self.take(1)[0]
        if a <= 192:
            return self.take(a)
        if a <= 240:
            return self.take(193 + (a - 193) * 256 + self.take(1)[0])
        b = self.take(2)
        return self.take(12481 + (a - 241) * 65536 + b[0] * 256 + b[1])

    def header(self):
        x = self.take(1)[0]
        t, f = x >> 4, x & 15
        t = t or self.take(1)[0]
        return t, f or self.take(1)[0]

    def obj(self, inner):
        o = {}
        while self.i < len(self.b):
            h = self.header()
            if inner and h == (14, 1):
                return o
            n, ty = self.f[h]
            o[n] = self.value(n, ty)
        need(not inner, "an object without its end")
        return o

    def value(self, n, ty):
        fixed = {"UInt8": 1, "UInt16": 2, "UInt32": 4, "UInt64": 8, "UInt96": 12, "Number": 12, "Int32": 4, "Int64": 8,
                 "Hash128": 16, "Hash160": 20, "UInt160": 20, "Hash192": 24, "UInt192": 24, "Hash256": 32, "UInt384": 48,
                 "UInt512": 64, "Currency": 20}
        if ty in fixed:
            v = self.take(fixed[ty])
            if n == "LedgerEntryType":
                return self.entries.get(int.from_bytes(v, "big"))
            return int.from_bytes(v, "big") if ty.startswith("UInt") and fixed[ty] <= 8 else v.hex().upper()
        if ty == "Amount":
            b = self.take(8)
            return (b + self.take(40 if b[0] & 0x80 else 25 if b[0] & 0x20 else 0)).hex().upper()
        if ty in ("Blob", "AccountID", "Vector256"):
            return self.vl().hex().upper()
        if ty == "Issue":   # XRP is 20 zero bytes; an issued currency adds its issuer; an MPT its issuer, account one, a sequence
            b = self.take(20)
            if any(b):
                who = self.take(20)
                b += who + (self.take(4) if who == bytes(19) + b"\x01" else b"")
            return b.hex().upper()
        if ty == "DataType":   # the serialized type of a contract's parameter
            return self.take(2).hex().upper()
        if ty == "Data":       # that type, and a value of it
            t = self.take(2)
            of = {1: "UInt16", 2: "UInt32", 3: "UInt64", 5: "Hash256", 6: "Amount", 7: "Blob", 8: "AccountID", 9: "Number", 16: "UInt8",
                  17: "Hash160", 21: "Hash192", 24: "Issue", 26: "Currency"}[int.from_bytes(t, "big")]
            return [t.hex().upper(), self.value(n, of)]
        if ty == "STObject":
            return self.obj(True)
        if ty == "STArray":
            out = []
            while True:
                h = self.header()
                if h == (15, 1):
                    return out
                out.append({self.f[h][0]: self.obj(True)})
        raise Fail(f"a field of type {ty} ({n}) is not read here")


def left_out(kind):
    return NOT_WRITTEN | (ROOT_NOT_WRITTEN if kind == "AccountRoot" else set())


def differences(ours, theirs):
    """(fields compared, {field: [the overlay's, xrpld's]}) of two decoded entries; None: absent."""
    if ours is None or theirs is None:
        return 1, ({} if ours is theirs else {"(the entry)": ["absent" if ours is None else "present",
                                                              "absent" if theirs is None else "present"]})
    names = (set(ours) | set(theirs)) - left_out(theirs.get("LedgerEntryType"))
    return len(names), {n: [ours.get(n), theirs.get(n)] for n in sorted(names) if ours.get(n) != theirs.get(n)}


# ---- the engine ---------------------------------------------------------------------------------------------------------

class Engine:
    def __init__(self, path, port, nid, errlog, *extra):
        env = {k: v for k, v in os.environ.items() if not k.startswith("XRPL_")}
        self.p = subprocess.Popen([path, "--rpc", f"http://127.0.0.1:{port}", "--network-id", str(nid), "--profile",
                                   "alphanet", *extra], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errlog,
                                  text=True, env=env)

    def check(self, blob, label, ledgers):
        self.p.stdin.write(json.dumps({"id": label, "blob": blob, "ledgers": ledgers}) + "\n")
        self.p.stdin.flush()
        v = json.loads(self.p.stdout.readline())
        out = {}
        for c in v.get("checks", []):
            p = c.get("predicted") or {}
            out[c.get("ledger")] = {
                "verdict": c.get("verdict"), "reason": c.get("reason"), "error": c.get("error"),
                "predicted": f"code:{p['code']}" if "code" in p else f"unknown:{p['unknown']}" if "unknown" in p else None,
                "note": c.get("in_flight_note"), "in_flight": c.get("in_flight"), "ledger_index": c.get("ledger_index"),
                "verify_us": c.get("verify_us"), "overlay_entries": c.get("overlay_entries")}
        out["noted"] = v.get("in_flight_noted")
        return out

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(timeout=10)
        except Exception:
            self.p.kill()


class Overlay(Drill):
    # -- a row

    def current(self, key):
        r = self.net.rpc("ledger_entry", index=key, ledger_index="current", binary=True)
        if "node_binary" in r:
            return self.codec(r["node_binary"])
        need(r.get("error") == "entryNotFound", f"ledger_entry {key}: {r.get('error')}")
        return None

    def against_current(self, entries):
        """The overlay's entries against xrpld's open ledger, now. A key that differs is read once more: a ledger may
        have closed between two reads; both reads are kept when they still differ."""
        out = {"compared": 0, "fields": 0, "differ": {}, "unclear": {}}
        for e in entries or []:
            if e["unclear"]:
                out["unclear"][e["key"]] = e["unclear"]
                continue
            ours = self.codec(e["bytes"]) if e["bytes"] else None
            n, d = differences(ours, self.current(e["key"]))
            out["compared"] += 1
            out["fields"] += n
            if d:
                again = differences(ours, self.current(e["key"]))[1]
                out["differ"][e["key"]] = {"by": e["by"], "first_read": d, "second_read": again}
        return out

    def row(self, rid, signed, after=None):
        """Judge, submit, judge again (the overlay now holds it too). Waits for nothing. `after`: the row before it, when
        it is a pair's second."""
        self.check_abort()
        blob = signed["tx_blob"].upper()
        tj = signed.get("tx_json") or {}
        h = (signed.get("hash") or tj.get("hash") or "").upper()
        t0 = time.time()
        alone = self.alone.check(blob, rid, ["validated"])
        eng = self.overlay.check(blob, rid, ["validated", "current"])
        v = eng.get("validated") or {}
        before = self.against_current(v.pop("overlay_entries", None))
        r = self.net.rpc("submit", tx_blob=blob)
        t1 = time.time()
        probe = self.overlay.check(blob, rid + "-again", ["validated"]).get("validated") or {}
        entries = probe.pop("overlay_entries", None) or []
        want = ROWS[rid]
        rec = {"id": rid, "what": want[0], "tx_type": tj.get("TransactionType"), "hash": h, "blob": blob,
               "blob_bytes": len(blob) // 2, "sequence": tj.get("Sequence"), "ticket": tj.get("TicketSequence"),
               "expected": dict(zip(("submit", "final", "engine", "predicted", "note_names"), want[1])),
               "submitted_at": t1, "seconds_to_judge": round(t1 - t0, 3),
               "engine": {"overlay": v, "alone": alone.get("validated"), "open": eng.get("current"), "noted": eng["noted"]},
               "xrpld": {"submit": r.get("engine_result") or r.get("error"),
                         "detail": r.get("engine_result_message") or r.get("error_exception")},
               "entries_before_submit": before, "entries_after_submit": self.against_current(entries),
               "_entries": entries, "lls": tj.get("LastLedgerSequence"), "after": after and after["id"]}
        for c in ("overlay", "alone", "open"):
            (rec["engine"][c] or {}).pop("overlay_entries", None)
        self.rows.append(rec)
        return rec

    def settle(self, *recs):
        """Follow the rows to their final results, then compare what the overlay held with their metadata."""
        left = {}
        for rec in recs:
            x = rec["xrpld"]
            x["final"] = x["ledger_index"] = None
            if str(x["submit"]).startswith(("tes", "tec", "ter")):
                t = self.net.wait_tx(rec["hash"], rec["lls"])
                if t:
                    x["final"], x["ledger_index"] = t["meta"]["TransactionResult"], t["ledger_index"]
                    b = self.net.rpc("tx", transaction=rec["hash"], binary=True)
                    raw = b.get("meta_blob") or b.get("meta")
                    x["transaction_index"], x["meta"] = t["meta"]["TransactionIndex"], raw
                    for a in self.codec(raw)["AffectedNodes"]:
                        kind, n = next(iter(a.items()))
                        f = n.get("NewFields") if kind == "CreatedNode" else n.get("FinalFields")
                        order = (x["ledger_index"], t["meta"]["TransactionIndex"])
                        if order > left.get(n["LedgerIndex"], ((0, 0),))[0]:
                            left[n["LedgerIndex"]] = (order, kind, dict(f or {}, LedgerEntryType=n["LedgerEntryType"]))
            else:
                x["final"] = None
        # The overlay as it stood after the last of them, against the last metadata of each entry. Metadata leaves out a
        # created entry's fields at their defaults (Flags 0).
        entries = {e["key"]: e for rec in recs for e in rec["_entries"]}
        out = {"compared": 0, "fields": 0, "differ": {}, "not_held": [], "unclear": []}
        for key, (_, kind, fields) in left.items():
            if fields["LedgerEntryType"] in ("DirectoryNode", "AccountRoot", "Ticket", "SignerList"):
                continue
            e = entries.get(key)
            if not e or e["unclear"]:
                out["unclear" if e else "not_held"].append({"key": key, "type": fields["LedgerEntryType"]})
                continue
            ours = self.codec(e["bytes"]) if e["bytes"] else None
            if kind == "CreatedNode":
                fields.setdefault("Flags", 0)
            n, d = differences(ours, None if kind == "DeletedNode" else fields)
            out["compared"] += 1
            out["fields"] += n
            if d:
                out["differ"][key] = {"by": e["by"], "fields": d}
        recs[-1]["entries_against_metadata"] = out
        for rec in recs:
            rec.pop("_entries")
            first = next((r for r in self.rows if r["id"] == rec["after"]), None)
            if first:
                seen, at = rec["engine"]["overlay"].get("ledger_index"), first["xrpld"].get("ledger_index")
                rec["first_pending_at_check"] = bool(seen and at and seen < at)
                rec["seconds_after_first"] = round(rec["submitted_at"] - first["submitted_at"], 3)
            self.judge(rec)

    def judge(self, rec):
        w, x, e = rec["expected"], rec["xrpld"], rec["engine"]["overlay"]
        kind, _, code = w["engine"].partition(":")
        rec["ok"] = {
            "xrpld": x["submit"] == w["submit"] and (x["final"] == w["final"] or x["final"] in str(w["final"]).split("|")),
            "engine": e.get("verdict") == kind and str(e.get("reason") or "").startswith(code),
            "predicted": e.get("predicted") is None if w["predicted"] is None
            else str(e.get("predicted")).startswith(w["predicted"]),
            "note": all(n in str(e.get("note") or "") for n in w["note_names"]),
            "entries": not any((rec.get(k) or {}).get("differ") for k in (
                "entries_before_submit", "entries_after_submit", "entries_against_metadata")),
            "gap_met": rec.get("first_pending_at_check", True)}
        rec["match"] = all(rec["ok"].values())
        self.save()
        n = sum((rec.get(k) or {}).get("fields", 0) for k in ("entries_before_submit", "entries_after_submit",
                                                              "entries_against_metadata"))
        bad = [k for k, v in rec["ok"].items() if not v]
        self.log(f"{'ok  ' if rec['match'] else 'DIFF'} {rec['id']:5} xrpld {x['submit']}/{x['final']} | {e.get('verdict')} "
                 f"{str(e.get('reason') or '')[:22]} {str(e.get('predicted'))[:60]} | {n} fields {bad or ''}")

    def one(self, rid, signed):
        r = self.row(rid, signed)
        self.settle(r)
        return r

    def traffic(self, who):
        """No-op AccountSets, one every 1.5 s, so that ledgers close while the votes run and the receipt is made; stopped
        (stop_pace) before the rows, which would otherwise be validated sooner."""
        def loop():
            while not self.stop_traffic.is_set() and not self.stop_pace.is_set():
                try:
                    self.net.rpc("submit", tx_blob=self.sign(self.fill({"TransactionType": "AccountSet"}, who, lls=40), who)[
                        "tx_blob"])
                except Exception:
                    time.sleep(2)
                time.sleep(1.5)
        threading.Thread(target=loop, daemon=True).start()

    # -- transactions

    def tx(self, ttype, src, key=None, fee=None, **fields):
        key = key or src
        return self.sign(self.fill(dict({"TransactionType": ttype, "Account": src.address}, **fields), key, fee=fee), key)

    def lattice(self, cmd, who, ttype, secret=None, lead=(), entries=(), opts=(), ticket=None, **fields):
        t = self.fill(dict({"TransactionType": ttype}, **fields), who, ticket=ticket)
        t.pop("Fee")
        return self.ref([cmd, who.seed, who.kt, json.dumps(t), *lead, *[json.dumps(e) for e in entries], *opts],
                        stdin=secret)

    def node(self, ledger, **q):
        r = self.net.rpc("ledger_entry", ledger_index=ledger, **q)
        need("node" in r, f"ledger_entry {q} ({ledger}): {r.get('error')}")
        return r["node"]

    def send(self, iss, who, to, amount, ledger, secret, ids=None):
        m = lambda x: self.node(ledger, mptoken={"mpt_issuance_id": iss, "account": x.address})  # noqa: E731
        more = {"CredentialIDs": ids} if ids else {}
        return self.lattice("lattice-send", who, "ConfidentialMPTSend", secret, lead=(str(amount),),
                            entries=(m(who), m(to), self.node(ledger, mpt_issuance=iss)), MPTokenIssuanceID=iss,
                            Destination=to.address, **more)

    def pair(self, a, make_a, b, make_b):
        ra = self.row(a, make_a())
        rb = self.row(b, make_b(), after=ra)
        self.settle(ra, rb)

    def key(self):
        s = secrets.token_hex(32)
        k = self.ref(["lattice-keygen"], stdin=s)
        need(k.get("public_key_len") == km.LT_KEY, "a lattice key")
        return s, k["public_key"]


# ---- R ------------------------------------------------------------------------------------------------------------------

def run_R(d):
    A = {n: d.name(Acct(d.ref, "secp256k1"), n) for n in ("SA", "SB", "SD", "SI", "SK", "SM", "SC", "SE", "RK")}
    SA, SB, SD, SI, SK, SM, SC, SE, RK = A.values()
    g = Acct.genesis()
    seq = d.net.seq(km.GENESIS)
    funded = []
    for i, a in enumerate((SA, SB, SD, SI, SK, SM, SC, SE)):
        funded.append(d.row(f"A{i + 1}", d.sign(d.fill({"TransactionType": "Payment", "Destination": a.address,
                                                       "Amount": "1000000000", "Sequence": seq + i}, g), g)))
    d.settle(*funded)
    sI = d.net.seq(SI.address)
    d.one("S1", d.tx("MPTokenIssuanceCreate", SI, Flags=0xE2))
    iss = f"{sI:08X}" + account_id(SI.address).hex().upper()
    d.notes["issuance"] = iss
    for r, a in (("S2", SA), ("S3", SB), ("S4", SD)):
        d.one(r, d.tx("MPTokenAuthorize", a, MPTokenIssuanceID=iss))
    token = lambda n: {"mpt_issuance_id": iss, "value": str(n)}  # noqa: E731
    d.one("S5", d.tx("Payment", SI, Destination=SA.address, Amount=token(1000)))
    for r, a in (("S6", SA), ("S7", SB), ("S8", SD)):
        d.one(r, d.tx("AccountSet", a, SetFlag=9))
    pair = [{"Credential": {"Issuer": SI.address, "CredentialType": LETHER}}]
    d.one("S9", d.tx("DepositPreauth", SB, Authorize=SA.address))
    d.one("S10", d.tx("DepositPreauth", SA, Authorize=SB.address))
    d.one("S11", d.tx("CredentialCreate", SI, Subject=SA.address, CredentialType=LETHER))
    d.one("S12", d.tx("DepositPreauth", SD, AuthorizeCredentials=pair))
    K = {n: d.key()[0] for n in ("SI", "SA", "SB", "SD")}
    d.one("S13", d.lattice("lattice-issuer-key", SI, "MPTokenIssuanceSet", K["SI"], MPTokenIssuanceID=iss))
    convert = lambda a, n, secret=None: d.lattice("lattice-convert", a, "ConfidentialMPTConvert", secret,  # noqa: E731
                                                  opts=("--with-key",) if secret else (), MPTokenIssuanceID=iss,
                                                  MPTAmount=str(n))
    for r, a, n in (("S14", SA, 500), ("S15", SB, 0), ("S16", SD, 0)):
        d.one(r, convert(a, n, K[a.label]))
    merge = lambda a, ticket=None: d.lattice("lattice-merge", a, "ConfidentialMPTMergeInbox",  # noqa: E731
                                             MPTokenIssuanceID=iss, ticket=ticket)
    d.one("S17", merge(SA))
    need(all(r["xrpld"]["final"] == "tesSUCCESS" for r in d.rows), "every setup row applied")

    pay = {"Destination": SB.address, "Amount": XRP}
    d.pair("K1a", lambda: d.tx("SetRegularKey", SK, RegularKey=RK.address), "K1b", lambda: d.tx("Payment", SK, RK, **pay))
    d.pair("K2a", lambda: d.tx("AccountSet", SK, SetFlag=4), "K2b", lambda: d.tx("Payment", SK, **pay))
    d.pair("K3a", lambda: d.tx("AccountSet", SK, RK, ClearFlag=4), "K3b", lambda: d.tx("Payment", SK, **pay))
    d.pair("M1a", lambda: d.tx("SignerListSet", SM, SignerQuorum=2, SignerEntries=[
        {"SignerEntry": {"Account": x.address, "SignerWeight": 1}} for x in (SC, SE)]),
        "M1b", lambda: d.ref(["multisign", json.dumps(d.fill(dict({"TransactionType": "Payment"}, **pay), SM,
                                                             fee=d.base_fee * 3)),
                              f"{SC.seed}:secp256k1:key", f"{SE.seed}:secp256k1:key"]))
    send = lambda a, b, n, ledger, ids=None: d.send(iss, a, b, n, ledger, K[a.label], ids)  # noqa: E731
    d.pair("L1a", lambda: send(SA, SB, 10, "validated"), "L1b", lambda: send(SA, SB, 10, "current"))
    d.pair("L2a", lambda: merge(SB), "L2b", lambda: send(SB, SA, 5, "current"))
    cred = d.node("validated", credential={"subject": SA.address, "issuer": SI.address, "credential_type": LETHER})["index"]
    d.pair("L3a", lambda: d.tx("CredentialAccept", SA, Issuer=SI.address, CredentialType=LETHER),
           "L3b", lambda: send(SA, SD, 10, "current", [cred]))
    d.log(f"== R1-R39: {sum(r['match'] for r in d.rows)} of {len(d.rows)} rows as expected")

    # §11. A pending ticket is settled only by its LastLedgerSequence, so N9 comes last.
    stale = d.node("validated", mptoken={"mpt_issuance_id": iss, "account": SA.address}).get("ConfidentialBalanceVersion")
    d.notes["N4_validated_version"] = stale
    d.pair("N4a", lambda: send(SA, SB, 10, "validated"), "N4", lambda: send(SA, SB, 10, "validated"))

    def flipped():
        t = dict(send(SA, SB, 10, "validated")["tx_json"])
        p = t["ZKProof"]
        t["ZKProof"] = p[:200] + f"{int(p[200:202], 16) ^ 1:02X}" + p[202:]
        for f in ("TxnSignature", "SigningPubKey", "hash"):
            t.pop(f, None)
        return d.sign(t, SA)
    d.pair("N10a", flipped, "N10", lambda: send(SA, SB, 10, "current"))
    d.pair("N8a", lambda: d.tx("Payment", SI, Destination=SA.address, Amount=token(100)), "N8", lambda: convert(SA, 10))
    d.pair("N2a", lambda: d.tx("DepositPreauth", SB, Unauthorize=SA.address), "N2", lambda: send(SA, SB, 10, "current"))
    d.setup("SB preauthorizes SA again", d.tx("DepositPreauth", SB, Authorize=SA.address))
    d.pair("N3a", lambda: d.tx("DepositPreauth", SD, UnauthorizeCredentials=pair), "N3",
           lambda: send(SA, SD, 10, "current", [cred]))
    d.setup("SD preauthorizes (SI, LETHER) again", d.tx("DepositPreauth", SD, AuthorizeCredentials=pair))
    d.pair("N1a", lambda: d.tx("CredentialDelete", SI, Subject=SA.address, CredentialType=LETHER), "N1",
           lambda: send(SA, SD, 10, "current", [cred]))
    adds = lambda: d.node("validated", mptoken={"mpt_issuance_id": iss, "account": SA.address})["ConfidentialAdds"]  # noqa: E731
    d.notes["N5_adds_before"] = adds()
    while adds() < 22:
        d.setup("Convert SA 1 (one more add)", convert(SA, 1))
    need(adds() == 22, "SA's counter is 22")
    d.pair("N5a", lambda: convert(SA, 1), "N5", lambda: send(SA, SB, 10, "current"))
    d.setup("SD preauthorizes SB", d.tx("DepositPreauth", SD, Authorize=SB.address))
    ticket = d.tickets(SB, 1)[0]
    d.pair("N9a", lambda: merge(SB, ticket), "N9", lambda: send(SB, SD, 1, "current"))


# ---- X ------------------------------------------------------------------------------------------------------------------

def run_X(d):
    SA, SB, SC, SI = (d.name(Acct(d.ref, "secp256k1"), n) for n in ("SA", "SB", "SC", "SI"))
    d.fund([SA, SB, SC, SI], drops=1_000_000_000)
    s = d.net.seq(SI.address)
    d.setup("the issuance", d.tx("MPTokenIssuanceCreate", SI, Flags=0xE2))
    iss = f"{s:08X}" + account_id(SI.address).hex().upper()
    d.notes["issuance"] = iss
    token = lambda n: {"mpt_issuance_id": iss, "value": str(n)}  # noqa: E731
    K = {n: d.key()[0] for n in ("SI", "SA", "SB", "SC")}
    d.setup("SI's key", d.lattice("lattice-issuer-key", SI, "MPTokenIssuanceSet", K["SI"], MPTokenIssuanceID=iss))
    convert = lambda a, n, secret=None: d.lattice("lattice-convert", a, "ConfidentialMPTConvert", secret,  # noqa: E731
                                                  opts=("--with-key",) if secret else (), MPTokenIssuanceID=iss,
                                                  MPTAmount=str(n))
    for a, n in ((SA, 1000), (SC, 50)):
        d.setup(f"authorize {a.label}", d.tx("MPTokenAuthorize", a, MPTokenIssuanceID=iss))
        d.setup(f"pay {a.label} {n}", d.tx("Payment", SI, Destination=a.address, Amount=token(n)))
    d.setup("authorize SB", d.tx("MPTokenAuthorize", SB, MPTokenIssuanceID=iss))
    d.setup("Convert SA 500", convert(SA, 500, K["SA"]))
    d.setup("Convert SB 0", convert(SB, 0, K["SB"]))
    d.setup("Convert SC 0", convert(SC, 0, K["SC"]))
    for a, b in ((SA, SB), (SB, SA)):
        d.setup(f"{a.label} sets asfDepositAuth", d.tx("AccountSet", a, SetFlag=9))
        d.setup(f"{a.label} preauthorizes {b.label}", d.tx("DepositPreauth", a, Authorize=b.address))
    merge = lambda a: d.lattice("lattice-merge", a, "ConfidentialMPTMergeInbox", MPTokenIssuanceID=iss)  # noqa: E731
    send = lambda a, b, n, ledger: d.send(iss, a, b, n, ledger, K[a.label])  # noqa: E731
    token_of = lambda a, ledger="validated": d.node(ledger, mptoken={"mpt_issuance_id": iss, "account": a.address})  # noqa: E731
    d.setup("MergeInbox SA", merge(SA))
    d.setup("Send SA to SB 20", send(SA, SB, 20, "validated"))
    d.setup("MergeInbox SB", merge(SB))
    d.pair("X8a", lambda: d.tx("Payment", SI, Destination=SC.address, Amount=token(100)), "X8", lambda: convert(SC, 120))
    for i in range(1, 5):
        d.pair(f"X2{i}a", lambda: d.tx("DepositPreauth", SB, Unauthorize=SA.address), f"X2{i}",
               lambda: send(SA, SB, 1, "current"))
        d.setup("SB preauthorizes SA again", d.tx("DepositPreauth", SB, Authorize=SA.address))
    d.pair("XRa", lambda: d.lattice("lattice-refresh", SA, "ConfidentialMPTMergeInbox", K["SA"], entries=(
        token_of(SA), d.node("validated", mpt_issuance=iss)), MPTokenIssuanceID=iss),
        "XR", lambda: send(SA, SB, 10, "current"))
    d.pair("XBa", lambda: d.lattice("lattice-convert-back", SB, "ConfidentialMPTConvertBack", K["SB"], entries=(
        token_of(SB),), MPTokenIssuanceID=iss, MPTAmount="5"), "XB", lambda: send(SB, SA, 5, "current"))
    d.pair("XCa", lambda: d.lattice("lattice-clawback", SI, "ConfidentialMPTClawback", K["SI"], entries=(token_of(SB),),
                                    MPTokenIssuanceID=iss, Holder=SB.address), "XC", lambda: convert(SB, 1))


# ---- M ------------------------------------------------------------------------------------------------------------------

def run_M(d):
    I, H, D, T = (d.name(Acct(d.ref, "secp256k1"), n) for n in ("I (issuer)", "H (holder)", "D (destination)", "T (pace)"))
    net = d.net
    d.fund([I, H, D, T], drops=1_000_000_000)
    d.traffic(T)
    s = net.seq(I.address)
    d.setup("the issuance", d.tx("MPTokenIssuanceCreate", I, Flags=0xE2))
    iss = f"{s:08X}" + account_id(I.address).hex().upper()
    d.notes["issuance"] = iss
    drv = Driver(d.a.driver)
    try:
        ipub = drv(f"P {secrets.randbelow(2 ** 250) + 1:064x}")
        d.setup("an EC issuer key", d.tx("MPTokenIssuanceSet", I, MPTokenIssuanceID=iss, IssuerEncryptionKey=ipub))
        for a in (H, D):
            d.setup(f"authorize {a.label}", d.tx("MPTokenAuthorize", a, MPTokenIssuanceID=iss))
        d.setup("pay H 1,000", d.tx("Payment", I, Destination=H.address, Amount={"mpt_issuance_id": iss, "value": "1000"}))
        d.setup("D sets asfDepositAuth", d.tx("AccountSet", D, SetFlag=9))
        d.setup("D preauthorizes H", d.tx("DepositPreauth", D, Authorize=H.address))
        drv.close()  # it holds one key a process
        drv = Driver(d.a.driver)
        x_h = secrets.randbelow(2 ** 250) + 1
        hpub, seq = drv(f"P {x_h:064x}"), net.seq(H.address)
        proof = drv(f"S {drv(f'C {account_id(H.address).hex()} {iss} {seq}')}")
        r = secrets.randbelow(2 ** 250) + 1
        hct, ict = drv(f"E 300 {hpub} {r:064x}"), drv(f"E 300 {ipub} {r:064x}")
    finally:
        drv.close()
    d.setup("EC Convert H 300", d.tx("ConfidentialMPTConvert", H, fee=d.base_fee * 10, MPTokenIssuanceID=iss,
                                     MPTAmount="300", HolderEncryptionKey=hpub, HolderEncryptedAmount=hct,
                                     IssuerEncryptedAmount=ict, BlindingFactor=f"{r:064X}", ZKProof=proof, Sequence=seq))
    staged = ["ConfidentialTransferLattice", "ConfidentialMPTMigration"]
    net.vote(staged)
    d.log("   voted: " + ", ".join(staged))
    need(d.wait_enabled(staged), "the vote did not enable them")

    # The receipt, made before the key move is submitted: the issuance as the key move will leave it (its key alone
    # enters the binding), H's MPToken as it is, H's next sequence. H sends nothing until the row.
    isecret, ikey = d.key()
    hsecret, _ = d.key()
    dsecret, _ = d.key()
    token = lambda a, ledger="validated": d.node(ledger, mptoken={"mpt_issuance_id": iss, "account": a.address})  # noqa: E731
    before = token(H)
    after_move = dict(d.node("validated", mpt_issuance=iss), IssuerEncryptionKey=ikey)
    inp, out = d.work_file("input"), d.work_file("receipt")
    w = d.ref(["migrate-witness", json.dumps(d.fill({"TransactionType": "ConfidentialMPTMigrate", "MPTokenIssuanceID": iss},
                                                    H, fee=d.base_fee * 35)), json.dumps(before), json.dumps(after_move),
               "--out", inp], stdin=json.dumps({"lattice_secret": hsecret, "ec_secret": f"{x_h:064x}", "spending": 0,
                                                "inbox": 300}))
    need(os.path.getsize(inp) == 31_925, "the program's input is 31,925 bytes")
    go = os.path.join(d.a.dir, "prove-go")
    d.log("   the witness is made; waiting for prove-go")
    while not os.path.exists(go):
        d.check_abort()
        time.sleep(10)
    prove(d, [d.a.migrate_prove, inp, out], out)
    subprocess.run(["shred", "-u", inp])
    need(os.path.getsize(out) == km.RECEIPT, "the receipt is 223,290 bytes")
    d.stop_pace.set()
    need(token(H) == before and net.seq(H.address) == w["tx_json"]["Sequence"], "H is as the receipt was made for")

    # Each signed beforehand where it can be, so that the four are submitted within one or two ledgers. The SDK's own
    # check of the migrate reads the issuance as the key move leaves it.
    key_move = d.lattice("lattice-issuer-key", I, "MPTokenIssuanceSet", isecret, MPTokenIssuanceID=iss)
    t = dict(w["tx_json"], LastLedgerSequence=net.current() + 20)
    t.pop("ZKProof", None)
    migrate = d.ref(["migrate-sign", H.kt, json.dumps(t), "--receipt", out, "--register-proof", w["register_proof"],
                     "--mptoken", json.dumps(before), "--issuance", json.dumps(after_move)], stdin=H.seed)
    d.notes["migrate_sdk_check"] = migrate.get("check")
    convert = d.lattice("lattice-convert", D, "ConfidentialMPTConvert", dsecret, opts=("--with-key",),
                        MPTokenIssuanceID=iss, MPTAmount="0")
    ra = d.row("N6a", key_move)
    rm = d.row("N6", migrate, after=ra)
    rc = d.row("N7a", convert, after=ra)
    rs = d.row("N7", d.send(iss, H, D, 25, "current", hsecret), after=rm)
    d.settle(ra, rm, rc, rs)
    subprocess.run(["shred", "-u", out])


def prove(d, args, out):
    """keymoves_drill's prove, its 90-minute cap raised to 5 hours."""
    with d.heavy():
        need(km.disk_free_gb(d.a.dir) >= 26 and km.mem_free_gb() >= 16, "26 GB of disk and 16 GB of memory before a proof")
        env = dict(os.environ, RISC0_HOME=d.a.r0home, PATH=d.a.r0path + ":" + os.environ["PATH"])
        env.pop("RISC0_DEV_MODE", None)
        with open(os.path.join(d.out, "prover.log"), "a") as log:
            p = subprocess.Popen(["nice", "-n", "10", *args], stdout=log, stderr=log, stdin=subprocess.DEVNULL, env=env)
        d.log(f"   the migrate receipt: prover PID {p.pid}")
        t0, low = time.time(), 99.0
        try:
            while p.poll() is None:
                low = min(low, km.mem_free_gb())
                need(low >= 8, "the prover: memory under 8 GB")
                need(time.time() - t0 < 5 * 3600, "the prover: over 5 hours")
                d.check_abort()
                time.sleep(2)
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
        need(p.returncode == 0 and os.path.exists(out), f"the prover exited {p.returncode}")
        d.notes["proof"] = {"seconds": round(time.time() - t0), "bytes": os.path.getsize(out),
                            "lowest_memory_available_gb": round(low, 1)}
        d.log(f"   the migrate receipt: {d.notes['proof']}")


NETS = {
    "R": ("xrpld-compose-1221", 16400, [*AM, "ConfidentialMPTMigration"],
          [a for a in NOT_AM if a != "ConfidentialMPTMigration"], "pq_mempool_check_ov", []),
    "X": ("xrpld-compose-1221", 16450, [*AM, "ConfidentialMPTMigration"],
          [a for a in NOT_AM if a != "ConfidentialMPTMigration"], "pq_mempool_check_ov", []),
    "M": ("xrpld-compose-1221-ourids", 16300, [a for a in AM if a != "ConfidentialTransferLattice"],
          [*NOT_AM, "ConfidentialTransferLattice"], "pq_mempool_check_ov_lab", ["--lab-image-ids", ",".join(OUR_IDS)]),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--net", required=True, choices=sorted(NETS))
    for x in ("--dir", "--servers", "--r0home"):
        ap.add_argument(x, required=True)
    a = ap.parse_args()
    a.bin = os.path.join(a.dir, "bin")
    a.driver = os.path.join(a.bin, "ballot-proof-driver-km")
    a.migrate_prove = os.path.join(a.servers, "migrate-prove")
    a.r0path = os.path.join(a.r0home, "extensions/v3.2.0-cargo-risczero-x86_64-unknown-linux-gnu")
    server, base, amends, veto, check, lab = NETS[a.net]
    d = Overlay(a)
    d.nid = 24199
    d.stop_pace = threading.Event()
    d.server_label = f"{server}: OUR merge of XRPLF's public branches (the key-moves drill's), not AlphaNet's build"
    d.image_ids = "ours (lab only)" if lab else "XRPLF's"
    d.what = {"R": "R1-R39 (§6's rows) and N1-N5, N8-N10 of open-ledger-2026-12-15.md §11",
              "X": "N8 and N2 again, and the refresh, ConvertBack and Clawback pairs",
              "M": "N6 and N7 of open-ledger-2026-12-15.md §11"}[a.net]
    d.ref = Ref(os.path.join(a.bin, "pq_referee-7709245"), d.nid)
    d.net = net = Net(a.net, os.path.join(a.servers, server), d.nid, base, amends, veto, os.path.join(a.dir, "run", a.net),
                      d.log)
    d.notes["expected"] = {k: v for k, v in ROWS.items()}
    d.notes["amendments"] = {"at_genesis": sorted(amends), "vetoed_at_genesis": veto}

    def on_term(*_):
        raise Fail("SIGTERM")
    signal.signal(signal.SIGTERM, on_term)
    errlog = open(os.path.join(d.out, "checker.stderr.log"), "w")
    engines, rc = [], 0
    try:
        d.log(f"== net {a.net}: {d.what}; {d.server_label}")
        net.start(d.ref)
        d.watcher()
        need(net.wait_formed(), "the network did not form")
        d.notes["sockets_at_start"] = net.sockets()
        path = os.path.join(a.bin, check)
        d.overlay = Engine(path, net.rpc_port(1), d.nid, errlog, *lab, "--signing-authority", "on", "--in-flight", "overlay",
                           "--overlay-entries", "on")
        engines.append(d.overlay)
        d.alone = Engine(path, net.rpc_port(1), d.nid, errlog, *lab, "--signing-authority", "on", "--in-flight", "off")
        engines.append(d.alone)
        defs = net.rpc("server_definitions")
        d.codec = Codec(defs)
        d.base_fee, d.reserve_inc = net.fees()
        need(d.base_fee == 10, "the base fee is 10 drops")
        d.notes.update(build_version=net.info().get("build_version"), server_definitions_hash=defs.get("hash"),
                       checker_sha256=km.hashlib.sha256(open(path, "rb").read()).hexdigest(),
                       fees={"base_fee": d.base_fee, "reserve_inc": d.reserve_inc})
        {"R": run_R, "M": run_M, "X": run_X}[a.net](d)
        d.check_abort()
        need(len(d.rows) == EXPECTED_ROWS[a.net], f"{len(d.rows)} rows of {EXPECTED_ROWS[a.net]}")
    except Fail as e:
        d.log(f"STOP: {e}")
        d.notes["stopped"], rc = str(e), 3
    except Exception as e:
        import traceback
        d.log(f"ERROR: {type(e).__name__}: {e}\n{traceback.format_exc()}")
        d.notes["error"], rc = f"{type(e).__name__}: {e}", 4
    finally:
        d.stop_traffic.set()
        lines = net.sockets()
        d.notes["sockets_at_end"], d.notes["sockets_outside_127_at_end"] = lines, Net.nonlocal_lines(lines)
        for e in engines:
            e.close()
        net.stop()
        work = os.path.join(d.out, "work")
        for f in os.listdir(work) if os.path.isdir(work) else []:
            subprocess.run(["shred", "-u", os.path.join(work, f)])
        for r in d.rows:
            r.pop("_entries", None)
        d.save()
        d.log(f"== net {a.net} done: {sum(1 for r in d.rows if r.get('match'))} of {len(d.rows)} rows as expected; exit {rc}")
    sys.exit(rc)


if __name__ == "__main__":
    main()
