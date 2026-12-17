# Findings

Behaviour of XRPLF's post-quantum `xrpld` branches and libraries that looks to us like a potential bug, each confirmed by running XRPLF's code ourselves before it is listed here (on a private network of our own, or, for prover code, by tracing it directly). Each page gives what we observed, how to reproduce it, the code it seems to come from, and a possible direction for a fix. We may be missing context on any of them; each page ends by asking whether the behaviour is expected.

These are notes from an independent test lab, not reports filed with XRPLF. A finding that we could not reproduce is not listed, or is marked as not reproduced.

| Date | Finding | Branch @commit | Status |
|---|---|---|---|
| 2026-12-09 | [ML-DSA-44 proposals appear to be dropped by the 1 KiB proposal bound that came in with rippled 3.5.0](2026-12-09-mldsa44-proposals-over-1kib.md): every node sees 0 proposers and rounds of 15 s | XRPLF/rippled `xrplf/quantum` @`ab285170bf` | reproduced; control at `683bd971f0` |
| 2026-12-09 | [On a network with `QuantumFalcon` alone, peers' Falcon validator manifests appear to be refused by a 358-byte bound](2026-12-09-falcon-manifests-quantumfalcon-only.md): validators on tokens are never trusted, no ledger validates | XRPLF/rippled `xrplf/alphanet-uov-falcon` @`8b755aec22` | reproduced; three controls |
| 2026-12-14 | [With `QuantumShrincs` alone, peers' SHRINCS validator manifests appear to be refused by a 358-byte bound](2026-12-14-shrincs-manifests-quantumshrincs-only.md): the same code path as the Falcon note; validators on tokens never form a network | XRPLF/xrpld `5f17c293ab` (the code AlphaNet runs) | reproduced; two controls |
| 2026-12-15 | [In XRPLF/lether's prover, the bimodal signs stop being random after two rounds, and z3–z5 appear to be rejected against zero](2026-12-15-lether-prover-signs-and-rejection.md): the prover's proofs may reveal more about hidden values than the scheme intends; verification is not affected | XRPLF/lether `c2-xrpld` @`e8733926` | signs reproduced by tracing; the rest read in the code |
| 2026-12-15 | [In XRPLF/lether's proof checks, the two repetitions of the bit and range checks use the same random coefficients](2026-12-15-lether-verifier-repeated-coefficients.md): whether it weakens anything is our question; honest proofs are not affected | XRPLF/lether `c2-xrpld` @`e8733926` (same loop in LaZer `main`) | confirmed by running XRPLF's verifier (100 proofs); the impact is unknown |
| 2026-12-17 | [A ConfidentialVoting ballot of 3 to 8 options can be created, but no vote on it appears to be accepted](2026-12-17-ballot-votes-over-two-options.md): mpt-crypto's range-proof verifier takes 1 or 2 values, a vote has one per option | XRPLF/xrpld `5f17c293ab` (the code AlphaNet runs), mpt-crypto `1.0.2` | reproduced live; 2-option control applies |

Full lab write-up of the runs behind these pages: [`../privnet/xrplf-bugs-2026-12-09.md`](../privnet/xrplf-bugs-2026-12-09.md) (9 December) and [`../privnet/mempool-drill-2026-12-14.md`](../privnet/mempool-drill-2026-12-14.md) (14 December).
