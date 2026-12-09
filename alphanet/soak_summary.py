#!/usr/bin/env python3
"""The soak's numbers, from its raw files: what the write-up reports.

    python3 -I soak_summary.py <soak out dir> [<replay dir>] [<rippled names json>] > summary.json

Reads the listener's record and streams (capture.json, events.jsonl), the checks (ledgers.jsonl, checkpoints.jsonl,
findings.jsonl), the transactions (classified.jsonl, outcomes.jsonl) and the proxy's request log, and prints one JSON
document. Other people's transactions are summarised by type and outcome; no account appears. A transaction hash is
kept only where it is the evidence of a finding (the engine and AlphaNet disagree, or a class has a single member).
"""
import collections
import json
import os
import sys

OUT = sys.argv[1]
REPLAY = sys.argv[2] if len(sys.argv) > 2 and sys.argv[2] != "-" else None
NAMES = json.load(open(sys.argv[3])) if len(sys.argv) > 3 else None
PQ_TYPES = {"PQKeySet", "SetManifest"}
# The post-quantum fields the engine reads itself (mempool::pq_tx), at the top of a PQKeySet / SetManifest or inside a
# Batch: not "unknown to the engine", though its codec does not know them.
PQ_FIELDS = {"/PQPublicKey", "/PQPublicKeyType", "/PQPublicKeyData", "/PQKeySignature", "/Manifest"}


def jl(path):
    if not os.path.exists(path):
        return []
    out = []
    for line in open(path):
        try:
            out.append(json.loads(line))
        except ValueError:
            pass
    return out


def last_by(rows, key):
    d = {}
    for r in rows:
        d[r[key]] = r
    return d


def category(c):
    """judged, or why not."""
    if c.get("batch_inner"):
        return "not judged: a Batch inner transaction (never travels alone)"
    if not c.get("engine_type_known"):
        return "not judged: a type the engine's codec does not know"
    unknown = [f for f in c.get("engine_unknown_fields") or [] if "/" + f.rsplit("/", 1)[-1] not in PQ_FIELDS]
    if unknown:
        return "not judged: a known type with fields the engine's codec does not know"
    return "judged"


def on_mainnet_release(c):
    """Whether what the engine does not know is in rippled 3.5.0-rc1 (mainnet's release line)."""
    if NAMES is None:
        return None
    if not c.get("engine_type_known"):
        return c["type"] in NAMES["transactions"]
    unknown = [f.rsplit("/", 1)[-1] for f in c.get("engine_unknown_fields") or [] if "/" + f.rsplit("/", 1)[-1] not in PQ_FIELDS]
    return all(f in NAMES["fields"] for f in unknown) if unknown else None


def compare(verdict, outcome):
    if outcome is None:
        return "outcome not looked up"
    o = outcome.get("outcome")
    if o == "unknown":
        return "outcome unknown"
    if verdict is None:
        return "no engine verdict"
    table = {("Valid", "applied"): "agree", ("Invalid", "never"): "agree", ("Held", "never"): "agree",
             ("Valid", "never"): "engine Valid, never validated", ("Held", "applied"): "engine Held, applied",
             ("Invalid", "applied"): "engine Invalid, applied"}
    return table.get((verdict, o), f"{verdict} / {o}")


def tx_summary(classified, outcomes):
    rows = list(last_by(classified, "hash").values())
    outs = last_by(outcomes, "hash")
    s = {"transactions": len(rows), "by_category": collections.Counter(), "by_type": collections.Counter(),
         "by_signing_algo": collections.Counter(), "verdicts": collections.Counter(), "comparison": collections.Counter(),
         "judged_table": collections.Counter(), "not_judged_table": collections.Counter(), "pq": collections.Counter(),
         "findings": [], "tiers": collections.Counter(), "looked_up": 0, "unknown_on_mainnet_release": collections.Counter()}
    groups = collections.defaultdict(list)
    for c in rows:
        cat = category(c)
        v = (c.get("engine") or {}).get("verdict")
        reason = (c.get("engine") or {}).get("reason") or ""
        o = outs.get(c["hash"])
        cmp = compare(v, o)
        s["by_category"][cat] += 1
        s["by_type"][c["type"]] += 1
        s["by_signing_algo"][c.get("sig_algo")] += 1
        s["verdicts"][f"{v}: {reason[:70]}" if reason else str(v)] += 1
        s["tiers"][c.get("tier")] += 1
        s["looked_up"] += o is not None
        res = (o or {}).get("result") if (o or {}).get("outcome") == "applied" else (o or {}).get("outcome")
        key = (c["type"], c.get("sig_algo"), str(v), reason[:80], str(res))
        if cat == "judged":
            s["comparison"][cmp] += 1
            s["judged_table"][json.dumps(key)] += 1
        else:
            s["not_judged_table"][json.dumps((cat,) + key)] += 1
            mr = on_mainnet_release(c)
            if mr is not None:
                what = c["type"] if not c.get("engine_type_known") else ",".join(sorted(f.rsplit("/", 1)[-1] for f in c.get("engine_unknown_fields") or [] if "/" + f.rsplit("/", 1)[-1] not in PQ_FIELDS))
                s["unknown_on_mainnet_release"][json.dumps([cat.split(": ", 1)[1], what, mr])] += 1
        if c.get("pq_signed") or c.get("engine_pq_type"):
            algos = sorted({a for _, a in c.get("signing_keys") or []})
            s["pq"][json.dumps([c["type"], algos, str(v), cat == "judged" and cmp or cat])] += 1
        groups[(cat, cmp, key)].append(c["hash"])
    for (cat, cmp, key), hs in groups.items():
        disagree = cat == "judged" and cmp not in ("agree", "outcome not looked up")
        engine_invalid_applied = key[2] == "Invalid" and key[4] not in ("never", "None", "unknown")
        if disagree or engine_invalid_applied:
            s["findings"].append({"category": cat, "comparison": cmp, "type": key[0], "signing": key[1], "verdict": key[2],
                                  "reason": key[3], "alphanet": key[4], "n": len(hs), "example_hashes": hs[:3]})
    for k in ("by_category", "by_type", "by_signing_algo", "verdicts", "comparison", "tiers"):
        s[k] = dict(s[k].most_common())
    s["judged_table"] = [json.loads(k) + [n] for k, n in s["judged_table"].most_common()]
    s["not_judged_table"] = [json.loads(k) + [n] for k, n in s["not_judged_table"].most_common()]
    s["pq"] = [json.loads(k) + [n] for k, n in s["pq"].most_common()]
    s["unknown_on_mainnet_release"] = [json.loads(k) + [n] for k, n in s["unknown_on_mainnet_release"].most_common()]
    return s


def listener_summary():
    cap = json.load(open(os.path.join(OUT, "capture.json"))) if os.path.exists(os.path.join(OUT, "capture.json")) else {}
    evs = jl(os.path.join(OUT, "events.jsonl"))
    kinds = collections.Counter(e.get("k") for e in evs)
    qs = sorted((e["s"], e["t"]) for e in evs if e.get("k") == "q")
    gaps = [(b[0], (b[1] - a[1]) / 1000) for a, b in zip(qs, qs[1:])]
    # Each trusted validator's full validations per ledger, over the ledgers that reached quorum.
    full = collections.defaultdict(set)
    late = collections.Counter()
    qtime = {s: t for s, t in qs}
    for e in evs:
        if e.get("k") == "v" and e.get("full") and e.get("o") == "Valid":
            full[e["w"]].add(e["s"])
            if e["s"] in qtime and e["t"] - qtime[e["s"]] > 10_000:
                late[e["w"]] += 1
    reached = {s for s, _ in qs}
    lo, hi = (min(reached), max(reached)) if reached else (0, -1)
    inner = set(range(lo + 1, hi))
    trusted = [w for w in full if w.endswith("…") and w.startswith("09")]
    missed = {w: len(inner - full[w]) for w in sorted(trusted)}
    return {
        "ran_secs": cap.get("ran_secs"), "connections": cap.get("connections"), "distinct_proposals": cap.get("distinct_proposals"),
        "distinct_validations": cap.get("distinct_validations"), "by_validator": cap.get("by_validator"), "untrusted": cap.get("untrusted"),
        "tally": {k: v for k, v in (cap.get("tally") or {}).items() if k != "validated"}, "second_hashes": cap.get("second_hashes"),
        "lists_applied": cap.get("lists_applied"), "list_messages": cap.get("list_messages"),
        "manifest_messages": cap.get("manifest_messages"),
        "manifests_by_kind": collections.Counter(f"{m.get('master_algo')}/{m.get('signing_algo')} seq {m.get('sequence')} {'listed' if m.get('listed') else 'unlisted'} {m.get('verdict')}" for m in cap.get("manifests_received") or []),
        "other_messages": cap.get("other_messages"), "transactions": cap.get("transactions"), "checks": cap.get("checks"),
        "forgeries": {k: v for k, v in (cap.get("forgeries") or {}).items() if v}, "failed_checks": cap.get("failed_checks"),
        "events": dict(kinds), "event_log": [e for e in evs if e.get("k") not in ("q", "v")],
        "quorum": {"ledgers": len(qs), "first": lo, "last": hi, "missing_between": len(inner - reached),
                   "gap_max_s": max((g for _, g in gaps), default=None), "gaps_over_10s": [(s, g) for s, g in gaps if g > 10],
                   "gaps_over_30s": len([g for _, g in gaps if g > 30])},
        "per_validator_missed_full_validations": missed, "per_validator_validations_over_10s_after_quorum": dict(late),
    }


def ledger_summary():
    rows = list(last_by(jl(os.path.join(OUT, "ledgers.jsonl")), "ledger_index").values())
    spot = [r for r in rows if "spot" in r]
    return {"compared": len(rows), "agree": sum(r["agree"] for r in rows),
            "differ": sum(1 for r in rows if r["rpc"] is not None and not r["agree"]),
            "no_answer": sum(1 for r in rows if r["rpc"] is None),
            "first": min((r["ledger_index"] for r in rows), default=None), "last": max((r["ledger_index"] for r in rows), default=None),
            "spot_checks": len(spot), "spot_agree": sum(r["spot"]["agree"] for r in spot),
            "disagreements": [r for r in rows if not r["agree"]]}


def checkpoint_summary():
    cps = jl(os.path.join(OUT, "checkpoints.jsonl"))
    builds = collections.Counter((c.get("server") or {}).get("build") for c in cps)
    deploys = collections.Counter((c.get("status") or {}).get("last_deploy") for c in cps)
    states = collections.Counter(json.dumps((c.get("status") or {}).get("nodes"), sort_keys=True) for c in cps)
    return {"passes": len(cps), "builds": dict(builds), "last_deploy": dict(deploys), "node_states": dict(states),
            "amendments_enabled": sorted({(c.get("amendments") or {}).get("enabled") for c in cps} - {None}),
            "peers": sorted({(c.get("server") or {}).get("peers") for c in cps} - {None}),
            "status_errors": [c.get("status_error") for c in cps if c.get("status_error")],
            "findings": jl(os.path.join(OUT, "findings.jsonl"))}


def proxy_summary(path, t0=None, t1=None):
    reqs = jl(path)
    up = [r for r in reqs if not r.get("cached")]
    if not up:
        return {}
    a, b = t0 or up[0]["t"], t1 or up[-1]["t"]
    per_min = collections.Counter(int(r["t"] // 60) for r in up)
    return {"requests": len(reqs), "upstream": len(up), "cached": len(reqs) - len(up), "span_s": round(b - a),
            "upstream_per_s": round(len(up) / max(1, b - a), 4), "max_upstream_in_a_minute": max(per_min.values()),
            "by_method": dict(collections.Counter(r["method"] for r in up)),
            "errors": dict(collections.Counter(r.get("error") for r in up if r.get("error")))}


summary = {
    "listener": listener_summary(),
    "ledgers": ledger_summary(),
    "checkpoints": checkpoint_summary(),
    "rpc": proxy_summary(os.path.join(OUT, "rpc-requests.jsonl")),
    "live_transactions": tx_summary(jl(os.path.join(OUT, "classified.jsonl")), jl(os.path.join(OUT, "outcomes.jsonl"))),
}
if REPLAY:
    raw = jl(os.path.join(REPLAY, "ledgers-raw.jsonl"))
    summary["replay"] = tx_summary(jl(os.path.join(REPLAY, "classified.jsonl")), jl(os.path.join(REPLAY, "outcomes.jsonl")))
    summary["replay"]["ledgers_read"] = len(raw)
    summary["replay"]["ledgers_with_transactions"] = sum(1 for r in raw if r.get("transactions"))
    summary["replay"]["ledger_errors"] = [r for r in raw if r.get("error")]
print(json.dumps(summary, indent=1, default=list))
