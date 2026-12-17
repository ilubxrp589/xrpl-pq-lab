# Performance runs at the mainnet rate, 2026-12-17

**Result: we ran one 30-minute load per key type at XRPLF's rate: 44.7 payments a second, 80,460 a run, on xrpld
5f17c29 (AlphaNet's code). Every payment of every run validated, with no stall, fork or lost quorum. Against our own
secp256k1 baseline, with XRPLF's limits, ML-DSA-44 met 8 of 11 checks, UOV 8 of 11, Falcon-512 9 of 11 and SHRINCS
7 of 11. Our SDK signed every payment, and our engine kept up: it checked all of them as they arrived and judged no
genuine signature invalid.**

This is our version of XRPLF's "Performance investigations" (the quantum-migration page and its QA load runs). The
plan, XRPLF's limits and the hardware difference were written and committed in the engine before the first run
(`docs/post-quantum/performance-2026-12-17.md` §1-3). The results are in §4.

**The hardware is not XRPLF's.** One machine (6 cores, 15 GiB) ran all four nodes, the load, the engine's checker
and its listener. XRPLF's validators each used about 2 cores and 15 GiB. So no absolute number here compares with
theirs. Only each run's ratio to our own baseline means anything, on the same machine.

## The setup

- **The network:** three validators (quorum 2) and n4, a non-validating peer and the submission server. All on
  localhost, with AlphaNet's 78 enabled amendments in every run.
- **The validators' keys:** each run's validators had that run's key type, in tokens from XRPLF's validator-keys tool.
  The baseline's were secp256k1.
- **The load:**
  - 1,000 accounts of the run's key type, 1 XRP payments, a fixed fee of 1,000 drops;
  - every payment signed beforehand by our SDK's new `pq_referee bulk-sign`, the seeds only on its standard input;
  - UOV accounts each published their key first, with a `PQKeySet` (46,807 bytes).
- **XRPLF's setup:** seven validators, Mainnet's transaction mix, 9,942 accounts, Mainnet's amendments.

## The ratios to our baseline, beside XRPLF's

"Out" marks a ratio outside XRPLF's limit.

| Check (limit) | ML-DSA-44 | XRPLF | UOV | XRPLF | Falcon-512 | XRPLF | SHRINCS |
|---|---|---|---|---|---|---|---|
| Longest gap between validated ledgers (≤ 1.1) | 0.98 | 0.98 | 0.96 | 1.46 out | 1.00 | 1.16 out | 1.02 |
| Validated transactions a second (≥ 0.95) | 1.00 | 0.96 | 1.00 | 0.93 out | 1.00 | 0.98 | 1.00 |
| Submitted that validated (≥ 0.99) | 1.00 | 0.99 | 1.00 | 0.99 | 1.00 | 1.00 | 1.00 |
| Time between validated ledgers, p95 (≤ 1.1) | 1.02 | 1.03 | 1.00 | 1.04 | 1.00 | 1.02 | 1.03 |
| Submit to validated close, p95 (≤ 1.1) | 1.02 | 1.35 out | 1.03 | 1.50 out | 1.04 | 1.08 | 1.13 out |
| Submit response, p95 (≤ 1.2) | 1.87 out | 1.74 out | 1.45 out | 1.13 | 1.35 out | 2.58 out | 2.44 out |
| Busiest validator CPU, p95 (≤ 1.1) | 1.32 out | 1.04 | 1.59 out | 1.02 | 1.41 out | 1.03 | 2.36 out |
| Peak memory (≤ 1.1) | 1.29 out | 1.12 out | 1.24 out | 1.08 | 1.01 | 1.07 | 1.74 out |
| **Within the limits (with stall, fork, quorum)** | **8 of 11** | 8 of 11 | **8 of 11** | 8 of 11 | **9 of 11** | 9 of 11 | **7 of 11** |

XRPLF has no SHRINCS result yet.

**Where we agree with XRPLF:**
- The submit response time is out for ML-DSA-44 and Falcon-512 (xrpld checks a signature on submit).
- Peak memory is out for ML-DSA-44.

**Where we differ:**
- **Ledger timing.** XRPLF's UOV and Falcon runs had longer ledger gaps, and ours did not. Three validators on one
  machine agree quickly.
- **CPU and memory.** Our validators used only 0.2 to 0.5 cores and 1 to 2 GiB, so the same extra work makes a much
  larger ratio.

## Did our engine keep up?

**Yes.** The engine's checker was fed every payment as its submit returned. In every run it:
- answered for all 80,460, the last within 2.1 s of the load's end;
- kept a bounded backlog;
- called no genuine signature invalid.

Its only `Invalid` verdicts (2 to 265 a run) were `tefPAST_SEQ`: payments that had already validated by the time it
checked them. Its latency was 1 to 2 s, so it was near its limit. Most of each check is reading n4's state over
JSON-RPC, which the engine does not do in production.

The engine's listener checked every proposal and validation the validators signed (about 4,000 a run) and found every
one valid.

**First, a finding from the shakedown:** the checker and listener binaries of our earlier drills (L10b, GAP B) were
debug builds. At this rate they managed 16 checks a second. The runs used release builds of the engine as pushed
(c695721d).

## The 1,024-byte check

| Key type | Proposal | Validation |
|---|---|---|
| secp256k1 | 183 B | 235 B |
| ML-DSA-44 | 3,814 B | 3,866 B |
| UOV (by reference) | 249 B | 300 B |
| Falcon-512 | 1,645 B | 1,697 B |
| SHRINCS (stateless) | 5,907 B | 5,959 B |

Every ML-DSA-44, Falcon-512 and SHRINCS proposal was over 1,024 bytes. xrpld 5f17c29 has no such bound.

## Limits, said plainly

- **One run per key type, so no spread.** XRPLF wants three per row.
- **Two of XRPLF's rows are not here:** Ed25519 with ML-KEM, and confidential transfers.
- **The machine's memory was the limit.** The SHRINCS run's four nodes reached 7.5 GiB, and free memory came within
  0.12 GiB of our 3 GiB stop near the load's end. A longer SHRINCS run would not fit on this machine.
- **The key types' setups differed.** SHRINCS signing took 28 minutes before its load (about 0.2 s a signature), so
  its network was older when the load began. UOV's memory peaked during its 1,000 `PQKeySet`s, before the load.

## The data

All records hold no seed or secret.
- `perf-2026-12-17-<run>.json`, for each of `base`, `mldsa44`, `uov`, `falcon` and `shrincs`: every measurement,
  the engine's checker and listener, and the build machine's memory.
- `perf-2026-12-17-<run>-series.json`: CPU, memory, backlog and node state, every 10 s.
- `perf-2026-12-17-<run>-ledgers.json`: every validated ledger of the window, with our transactions in it and its
  hash. All four nodes agreed on every hash.
- `perf-2026-12-17-compare.json`: the ratios and limits.
- `perf-2026-12-17-shakedown-{1,2,3}.json`: the three 3-minute shakedowns (debug checker, debug with in-flight off,
  release).
- The scripts: [`perf.sh`](perf.sh), [`perf_drill.py`](perf_drill.py) and [`perf-chain.sh`](perf-chain.sh).
