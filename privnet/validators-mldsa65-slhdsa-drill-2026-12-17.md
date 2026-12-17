# Validators on ML-DSA-65 and SLH-DSA, 2026-12-17

**Result: xrpld 5f17c29 (AlphaNet's code) cannot run an ML-DSA-65 validator, by design. Three SLH-DSA validators
formed a network and validated ledgers for 10 minutes, and our engine found every one of their 1,066 proposals and
validations valid. 24 of 25 checks as expected; the 25th was our drill's slip.**

XRPLF's table ran validators on its four algorithms (ML-DSA-44, UOV, Falcon-512, SHRINCS), and so have we. AlphaNet
also accepts ML-DSA-65 and SLH-DSA-SHA2-128s keys for accounts. This drill asks whether a validator can use them.

## ML-DSA-65: not a validator key

- xrpld's `validation_create` refuses the key type (`badKeyType`).
- Three validators configured with `[validator_key_type] ml-dsa-65` each stopped at start-up. xrpld accepts
  secp256k1, ML-DSA-44, Falcon-512, SHRINCS and SLH-DSA there (`ValidatorKeys.cpp`), though its error message names
  only the first two.
- By reading xrpld's code: a manifest cannot name an ML-DSA-65 key, and a proposal signed with one would be refused.
  Our engine already treats ML-DSA-65 proposals and validations as invalid.

## SLH-DSA: works with AlphaNet's amendments

- **Keys:** XRPLF's validator-keys tool cannot make SLH-DSA keys yet, so each validator token was built as that tool
  would build it: our SDK signed the manifest, xrpld's own `validation_create` made the signing key. Our SDK and xrpld
  derived the same key for all six keys (three master, three signing). No seed reached any log.
- **Manifests:** 15,794 bytes each; every node accepted all three. This size needs `QuantumUOV`, which AlphaNet has on:
  with `QuantumSphincs` alone the bound is 358 bytes.
- **The network:** formed in 40 seconds and validated ledgers 4 to 181 in 600 seconds on all three nodes, about one
  every 3 seconds (at most 4.0 s). The same hash everywhere, and no error in any log.
- **Message sizes:** a proposal is 7,970 bytes, a validation 8,022, the message carrying all three manifests 47,400.
  AlphaNet's code has no 1 KiB bound on proposals. XRPLF's `xrplf/quantum` branch did take one in with 3.5.0; our
  potential bug [#1](../findings/2026-12-09-mldsa44-proposals-over-1kib.md) is about that bound and ML-DSA-44
  proposals (3,814 bytes). An SLH-DSA proposal would be over it too.
- **Our engine:** all 535 proposals and 531 validations valid. A flipped byte and a signature one byte short were
  refused. The same messages with `QuantumSphincs` off were refused as unsupported.

**Our slip:** the drill asked all three nodes for ledgers 2 and 3, but their validated history starts at ledger 4,
so "the same ledgers on all three" scored 178 of 180. Ledgers 4 to 181 match everywhere. The record is kept as it ran.

**What this does not show:** one 10-minute run, three validators on one machine, no transaction load. It says
nothing about performance.

The expected results were written and saved in the engine before the run. Engine code changed only in its listener
(`pq_peer_listen --algo sphincs`, red then green).

## The data

- [`drill-validators-2026-12-17-mldsa65-slhdsa.json`](drill-validators-2026-12-17-mldsa65-slhdsa.json): every check, the sizes, the ledgers. No seed or secret.
- [`validator_drill.py`](validator_drill.py) and [`three.sh`](three.sh), mode `vk`.
