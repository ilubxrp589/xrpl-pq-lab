# Findings

Behaviour of XRPLF's post-quantum `xrpld` branches that looks to us like a potential bug, each confirmed live on a private network of our own before it is listed here. Each page gives what we observed, how to reproduce it, the code it seems to come from, and a possible direction for a fix. We may be missing context on any of them; each page ends by asking whether the behaviour is expected.

These are notes from an independent test lab, not reports filed with XRPLF. A finding that we could not reproduce is not listed, or is marked as not reproduced.

| Date | Finding | Branch @commit | Status |
|---|---|---|---|
| 2026-12-09 | [ML-DSA-44 proposals appear to be dropped by the 1 KiB proposal bound that came in with rippled 3.5.0](2026-12-09-mldsa44-proposals-over-1kib.md): every node sees 0 proposers and rounds of 15 s | XRPLF/rippled `xrplf/quantum` @`ab285170bf` | reproduced; control at `683bd971f0` |
| 2026-12-09 | [On a network with `QuantumFalcon` alone, peers' Falcon validator manifests appear to be refused by a 358-byte bound](2026-12-09-falcon-manifests-quantumfalcon-only.md): validators on tokens are never trusted, no ledger validates | XRPLF/rippled `xrplf/alphanet-uov-falcon` @`8b755aec22` | reproduced; three controls |
| 2026-12-14 | [With `QuantumShrincs` alone, peers' SHRINCS validator manifests appear to be refused by a 358-byte bound](2026-12-14-shrincs-manifests-quantumshrincs-only.md): the same code path as the Falcon note; validators on tokens never form a network | XRPLF/xrpld `5f17c293ab` (the code AlphaNet runs) | reproduced; two controls |

Full lab write-up of the runs behind these pages: [`../privnet/xrplf-bugs-2026-12-09.md`](../privnet/xrplf-bugs-2026-12-09.md) (9 December) and [`../privnet/mempool-drill-2026-12-14.md`](../privnet/mempool-drill-2026-12-14.md) (14 December).
