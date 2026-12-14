# ML-DSA-65, SLH-DSA and SHRINCS: xrpld 5f17c29 and our engine's mempool, verdict by verdict (2026-12-14)

The third mempool drill ([`mempool-drill-2026-12-08.md`](mempool-drill-2026-12-08.md),
[`mempool-drill-2026-12-09.md`](mempool-drill-2026-12-09.md)), now for the three algorithms
AlphaNet added on 13 December: **ML-DSA-65** (`QuantumMLDSA65`), **SLH-DSA-SHA2-128s** (`QuantumSphincs`) and
**SHRINCS** (`QuantumShrincs`). Our validator engine learnt them on its test branch (`pq/algorithms`, the mapping
`docs/post-quantum/three-algorithms-2026-12-14.md`); this run checks it against XRPLF's `xrpld` at the code AlphaNet
runs, on private networks, transaction by transaction. Every expected result was written and committed before the
first submission (engine commit `c58f2db8`, §9.1 of the mapping).

## Results at a glance

| | Result |
|---|---|
| Transactions | **86 rows**: 63 with the three amendments on (57 submissions and the 6 inner transactions of three `Batch`es), 23 with them off. **All 86 as expected** for xrpld |
| Compared with the engine | **80** (the inner transactions never travel alone) |
| **Agree** | **80 of 80**, every one as the table expected |
| Documented differences | **0** |
| **Mismatches** | **0** |
| Each algorithm, three on | applied in every role: single signature, regular key, multi-signature, `Batch` (outer and `BatchSigner`), channel create and claim; SHRINCS stateless (5,777-byte signatures) and stateful (548 bytes and up, from a leaf file); SetManifest with a SHRINCS and an SLH-DSA master |
| Forgeries | **17 of 17 refused by both** (a flipped byte, a cut, an added byte, the SHRINCS key header F7 changed to F5, a changed SHRINCS leaf index, an amount raised under a valid signature), plus a forged multi-signer, `BatchSigner` and claim; an ML-DSA-65 manifest refused by both |
| Three off | each gate refused in every role, with the engine's gate reason; a channel key of the three `temMALFORMED` on both sides, a MessageKey `telBAD_PUBLIC_KEY` ↔ `Held`, SetManifest `temMALFORMED` on both sides |
| The validators' own messages | three SHRINCS validators (XRPLF's validator-keys tool), 1,133 proposals and validations in 600 s, **all `Valid`** in the engine's listener |
| **Q3, an open question** | **answered: with `QuantumShrincs` alone, xrpld refuses a peer's SHRINCS validator manifest for its size, and the validators never form a network**; with `Quantum` or `QuantumUOV` too, they form (below) |
| Isolation | every socket of every node, before and after each run, on 127.0.0.1; every node stopped by its own PID; no `xrpld` left running |

By algorithm (a row counts for each algorithm that signs any part of it; the 80 compared rows):

| Algorithm | Three on: rows | applied | refused | Three off: rows (all refused) | Agree |
|---|---|---|---|---|---|
| SHRINCS | 22 | 12 | 10 | 4 | 26 |
| ML-DSA-65 | 20 | 12 | 8 | 3 | 23 |
| SLH-DSA-SHA2-128s | 19 | 11 | 8 | 3 | 22 |
| Falcon-512 (SetManifest signing keys) | 4 | 2 | 2 | 3 | 7 |
| secp256k1 | 8 | 8 | 0 | 15 (8 applied: funding and two classic controls) | 23 |

## Setup

| | |
|---|---|
| Server | XRPLF `xrpld` at `5f17c293ab`, built from source (the repository was renamed from XRPLF/rippled to XRPLF/xrpld on 14 December; old links redirect); its tree (`a91d9378c370`) is the tree of AlphaNet's compose head `a867de5e6`, the code AlphaNet runs as `3.5.0-alphanet.3+5f17c29`. Without AlphaNet's version stamp it reports `0.0.0-dev+5f17c29`. sha256 `e68e3674bf9c3797e46ccba65e2cbcb6848e3638fb2b025c2bbc0904acf7e555`. `OnChainManifests` marked supported, as AlphaNet's build does |
| Validator keys | made the way AlphaNet's are: XRPLF's validator-keys, `xrplf/alphanet-shrincs-validator-keys` @`3bcfc371` (sha256 `c2f197ec…6c712305`): `create_keys --key-type shrincs` and `create_token`, a SHRINCS master that signs statefully (548-byte signature) and a SHRINCS signing key that signs statelessly (5,777 bytes); manifests of 6,439 bytes; `[validator_key_type] shrincs` |
| Engine | `pq/algorithms` with `063a97da` (below), the example `pq_mempool_check`, debug build, feature `pq`, profile AlphaNet, sha256 `e3ddc0119732cfe9…`; the listener `pq_peer_listen` `f1df2cda2e80e395…` |
| SDK | `pq_referee` from `pq/shrincs` @`e8df739`, features `falcon,mldsa65,slhdsa,shrincs,shrincs-leaf-file`, sha256 `05b76edc8c3deddf…`, every command with `--profile alphanet --network-id 24199` |
| Networks | three validators on 127.0.0.1 (peer 15911-15913, admin JSON-RPC 15921-15923, admin WebSocket 15931-15933), `[peer_private] 1`, network 24199, `--quorum 2 --start`, the amendments in `[features]` and `[amendments]`. **On** (net 1): Quantum, QuantumUOV, QuantumFalcon, QuantumMLDSA65, QuantumSphincs, QuantumShrincs, OnChainManifests, BatchV1_1; the SHRINCS validators. **Off** (net 2): the same without the three; three secp256k1 validators. **Q3** (nets 3a-3c): the SHRINCS validators with QuantumShrincs alone, + Quantum, + QuantumUOV |
| When | net 1 18:32-18:44 UTC; net 2 18:44-18:46; nets 3a-3c 18:46-19:04 |
| Fees | base 10 drops, reserve 1 XRP + 0.2 XRP per object |
| Keys | all throwaway, made during the run; seeds, tokens and leaf files stayed on the build machine (mode 700); no record holds one |

**Method**, as on 8 and 9 December: every transaction signed by our SDK; **checked by the engine's mempool** against the
newest validated ledger **before** it went to xrpld; then `submit` to n1 and followed until it was in a validated ledger
or could not be. One mapping row was added before the run: `submit {manifest}` refused by the RPC itself
(`invalidParams`, "The manifest does not parse or verify, or it has no canonical Fee.") ↔ `Invalid`.

**One engine change before the run.** Writing the expected results from xrpld's `SetManifest::preflight`
(`SetManifest.cpp:244-260`) showed two checks the engine did not make on a SetManifest envelope: the manifest within
the peer bound and every key of a type the rules enable (else `temMALFORMED`). Added in `063a97da` with a test that
fails without it; rows Q5 and Q6 expected the engine with it, and agreed.

## The mapping, written before the run

| xrpld's answer | The engine verdict that agrees |
|---|---|
| applied (`tesSUCCESS`, `tec`) or queued (`terQUEUED`) | `Valid` |
| `invalidTransaction` at ingress: a bad signature, an amendment gate, the local checks | `Invalid` |
| `tem…` (preflight) or `tef…` | `Invalid`, with the same code when the engine names one |
| `ter…` or `tel…` | `Held`, with the same code |
| `submit {manifest}` refused by the RPC itself (`invalidParams`) | `Invalid`, on the envelope the driver built |

## The transactions: the three on (net 1)

Accounts: **MA, MB** ML-DSA-65; **SA, SB** SLH-DSA; **HA** SHRINCS (stateless); **LB** SHRINCS with a leaf file
(stateful); keys without an account: **K1** SLH-DSA, **K2** ML-DSA-65, **K3** SHRINCS (leaf file); **QH, QS** the
SetManifest masters. The leaf files signed 6 transactions for LB and 1 for K3.

| Row | What | Signed by | xrpld: submit → final | Engine | |
|---|---|---|---|---|---|
| A1 | fund MA (ml-dsa-65) with 1000 XRP | secp256k1 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| A2 | fund MB (ml-dsa-65) with 1000 XRP | secp256k1 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| A3 | fund SA (sphincs) with 1000 XRP | secp256k1 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| A4 | fund SB (sphincs) with 1000 XRP | secp256k1 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| A5 | fund HA (shrincs) with 1000 XRP | secp256k1 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| A6 | fund LB (shrincs) with 1000 XRP | secp256k1 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| A7 | fund QH (shrincs (a manifest's master)) with 1000 XRP | secp256k1 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| A8 | fund QS (sphincs (a manifest's master)) with 1000 XRP | secp256k1 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| P1 | Payment MA → SA (10 XRP), ML-DSA-65, our SDK `mldsa65-sign` | ML-DSA-65 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| P2 | Payment SA → HA (10 XRP), SLH-DSA, our SDK `slhdsa-sign` | SLH-DSA | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| P3 | Payment HA → MB (10 XRP), SHRINCS (stateless), our SDK `shrincs-sign` | SHRINCS | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| P4 | Payment LB → MA (10 XRP), SHRINCS (stateful, `--leaves`), our SDK `shrincs-sign` | SHRINCS | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| R1 | SetRegularKey: MA (ML-DSA-65) sets K1 (SLH-DSA, no account of its own) | ML-DSA-65 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| R2 | Payment from MA (1 XRP) signed by its regular key K1, SLH-DSA, our SDK `slhdsa-sign` | SLH-DSA | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| R3 | SetRegularKey: SA (SLH-DSA) sets K3 (SHRINCS, no account of its own) | SLH-DSA | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| R4 | Payment from SA (1 XRP) signed by its regular key K3, SHRINCS (stateful, `--leaves`), our SDK `shrincs-sign` | SHRINCS | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| R5 | SetRegularKey: HA (SHRINCS) sets K2 (ML-DSA-65, no account of its own) | SHRINCS | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| R6 | Payment from HA (1 XRP) signed by its regular key K2, ML-DSA-65, our SDK `mldsa65-sign` | ML-DSA-65 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| M1 | SignerListSet on MB: MA (ML-DSA-65), SB (SLH-DSA), LB (SHRINCS), quorum 3 | ML-DSA-65 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| M3 | forgery: M2 with SB's Signer signature one byte flipped (sent before M2) | ML-DSA-65, SLH-DSA, SHRINCS | `invalidTransaction` → never validated | Invalid | agree |
| M2 | Payment from MB (4 XRP) multi-signed by MA (ML-DSA-65), SB (SLH-DSA) and LB (SHRINCS, stateful) | ML-DSA-65, SLH-DSA, SHRINCS | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| B1 | Batch (all or nothing), outer ML-DSA-65 (MA), BatchSigner SLH-DSA (SA); 2 inner payments | ML-DSA-65, SLH-DSA | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| B1.1 | inner: MA pays 1 XRP |  | `(inside B1)` → tesSUCCESS | (inside its Batch) | n/a |
| B1.2 | inner: SA pays 1 XRP |  | `(inside B1)` → tesSUCCESS | (inside its Batch) | n/a |
| B2 | Batch (all or nothing), outer SHRINCS (LB, stateful), BatchSigner ML-DSA-65 (MB); 2 inner payments | SHRINCS, ML-DSA-65 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| B2.1 | inner: LB pays 1 XRP |  | `(inside B2)` → tesSUCCESS | (inside its Batch) | n/a |
| B2.2 | inner: MB pays 1 XRP |  | `(inside B2)` → tesSUCCESS | (inside its Batch) | n/a |
| B4 | forgery: B3 with its BatchSigner signature one byte flipped (sent before B3) | SLH-DSA, SHRINCS | `invalidTransaction` → never validated | Invalid | agree |
| B3 | Batch (all or nothing), outer SLH-DSA (SB), BatchSigner SHRINCS (HA); 2 inner payments | SLH-DSA, SHRINCS | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| B3.1 | inner: SB pays 1 XRP |  | `(inside B3)` → tesSUCCESS | (inside its Batch) | n/a |
| B3.2 | inner: HA pays 1 XRP |  | `(inside B3)` → tesSUCCESS | (inside its Batch) | n/a |
| C1 | PaymentChannelCreate SA → MA (10 XRP), the 33-byte SLH-DSA key as the channel key | SLH-DSA | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| C2 | forgery: MA claims C1 with the SLH-DSA claim signature one byte flipped | ML-DSA-65, SLH-DSA | `temBAD_SIGNATURE` → never validated | Invalid `temBAD_SIGNATURE` | agree |
| C3 | MA claims 2 XRP of C1 with our SDK's 7,856-byte SLH-DSA claim signature | ML-DSA-65, SLH-DSA | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| C4 | PaymentChannelCreate MB → SB (10 XRP), the 1,952-byte ML-DSA-65 key as the channel key | ML-DSA-65 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| C5 | SB claims 2 XRP with our SDK's 3,309-byte ML-DSA-65 claim signature | SLH-DSA, ML-DSA-65 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| C6 | PaymentChannelCreate LB → MA (10 XRP), the 49-byte SHRINCS key as the channel key | SHRINCS | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| C7 | MA claims 2 XRP with our SDK's 612-byte SHRINCS claim signature (stateful) | ML-DSA-65, SHRINCS | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| X1 | forgery of G1 (ML-DSA-65): one signature byte flipped | ML-DSA-65 | `invalidTransaction` → never validated | Invalid | agree |
| X2 | forgery of G1 (ML-DSA-65): signature cut to 3,308 bytes | ML-DSA-65 | `invalidTransaction` → never validated | Invalid | agree |
| X3 | forgery of G1 (ML-DSA-65): one byte added (3,310 bytes) | ML-DSA-65 | `invalidTransaction` → never validated | Invalid | agree |
| X4 | forgery of G1 (ML-DSA-65): the amount raised by one drop under the same signature | ML-DSA-65 | `invalidTransaction` → never validated | Invalid | agree |
| X5 | forgery of G2 (SLH-DSA): one signature byte flipped | SLH-DSA | `invalidTransaction` → never validated | Invalid | agree |
| X6 | forgery of G2 (SLH-DSA): signature cut to 7,855 bytes | SLH-DSA | `invalidTransaction` → never validated | Invalid | agree |
| X7 | forgery of G2 (SLH-DSA): one byte added (7,857 bytes) | SLH-DSA | `invalidTransaction` → never validated | Invalid | agree |
| X8 | forgery of G2 (SLH-DSA): the key's header F5 changed to F7 | SLH-DSA | `invalidTransaction` → never validated | Invalid | agree |
| X9 | forgery of G2 (SLH-DSA): the amount raised by one drop under the same signature | SLH-DSA | `invalidTransaction` → never validated | Invalid | agree |
| X10 | forgery of G3 (SHRINCS): one signature byte flipped | SHRINCS | `invalidTransaction` → never validated | Invalid | agree |
| X11 | forgery of G3 (SHRINCS): signature cut to 5,776 bytes | SHRINCS | `invalidTransaction` → never validated | Invalid | agree |
| X12 | forgery of G3 (SHRINCS): one byte added (5,778 bytes) | SHRINCS | `invalidTransaction` → never validated | Invalid | agree |
| X13 | forgery of G3 (SHRINCS): the key's header F7 changed to F5 | SHRINCS | `invalidTransaction` → never validated | Invalid | agree |
| X14 | forgery of G3 (SHRINCS): the amount raised by one drop under the same signature | SHRINCS | `invalidTransaction` → never validated | Invalid | agree |
| X15 | forgery of G4 (SHRINCS, stateful): one signature byte flipped | SHRINCS | `invalidTransaction` → never validated | Invalid | agree |
| X16 | forgery of G4 (SHRINCS, stateful): its leaf index changed (the signature claims another leaf) | SHRINCS | `invalidTransaction` → never validated | Invalid | agree |
| X17 | forgery of G4 (SHRINCS, stateful): the amount raised by one drop under the same signature | SHRINCS | `invalidTransaction` → never validated | Invalid | agree |
| G1 | the genuine payment MB → MA (1 XRP) the forgeries were made from, ML-DSA-65, our SDK `mldsa65-sign` | ML-DSA-65 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| G2 | the genuine payment SB → MA (1 XRP) the forgeries were made from, SLH-DSA, our SDK `slhdsa-sign` | SLH-DSA | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| G3 | the genuine payment HA → SA (1 XRP) the forgeries were made from, SHRINCS (stateless), our SDK `shrincs-sign` | SHRINCS | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| G4 | the genuine payment LB → SB (1 XRP) the forgeries were made from, SHRINCS (stateful, `--leaves`), our SDK `shrincs-sign` | SHRINCS | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| Q1 | submit {manifest}: a SHRINCS master + Falcon-512 signing key (7,406 bytes) at the canonical fee (741,600 drops); the engine checks our SDK's identical envelope | SHRINCS, Falcon-512 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| Q2 | submit {manifest}: a SLH-DSA master + Falcon-512 signing key (9,469 bytes) at the canonical fee (947,900 drops); the engine checks our SDK's identical envelope | SLH-DSA, Falcon-512 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| Q3 | submit {manifest}: an ML-DSA-65 master (1,952 bytes) + Falcon-512 signing key (9,310 bytes), the SDK's manifest with its master key replaced (the SDK will not make one); the engine checks the envelope built here | ML-DSA-65, Falcon-512 | `invalidParams` → never validated | Invalid | agree |
| Q4 | the same envelope, submitted as a blob | ML-DSA-65, Falcon-512 | `invalidTransaction` → never validated | Invalid | agree |

## The transactions: the three off (net 2)

| Row | What | Signed by | xrpld: submit → final | Engine | |
|---|---|---|---|---|---|
| A1 | fund MA (ml-dsa-65) with 1000 XRP | secp256k1 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| A2 | fund SA (sphincs) with 1000 XRP | secp256k1 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| A3 | fund HA (shrincs) with 1000 XRP | secp256k1 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| A4 | fund LB (shrincs) with 1000 XRP | secp256k1 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| A5 | fund CA (secp256k1) with 1000 XRP | secp256k1 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| A6 | fund CB (secp256k1) with 1000 XRP | secp256k1 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| N1 | Payment MA → CA (1 XRP), ML-DSA-65, our SDK `mldsa65-sign`, with QuantumMLDSA65 off | ML-DSA-65 | `invalidTransaction` → never validated | Invalid | agree |
| N2 | Payment SA → CA (1 XRP), SLH-DSA, our SDK `slhdsa-sign`, with QuantumSphincs off | SLH-DSA | `invalidTransaction` → never validated | Invalid | agree |
| N3 | Payment HA → CA (1 XRP), SHRINCS (stateless), our SDK `shrincs-sign`, with QuantumShrincs off | SHRINCS | `invalidTransaction` → never validated | Invalid | agree |
| N4 | Payment LB → CA (1 XRP), SHRINCS (stateful, `--leaves`), our SDK `shrincs-sign`, with QuantumShrincs off | SHRINCS | `invalidTransaction` → never validated | Invalid | agree |
| N5 | SetRegularKey: CA (secp256k1) sets K1 (an SLH-DSA key's account ID) | secp256k1 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| N6 | Payment from CA signed by its SLH-DSA regular key K1 | SLH-DSA | `invalidTransaction` → never validated | Invalid | agree |
| N7 | SignerListSet on CA: MA (an ML-DSA-65 key's account) and CB, quorum 2 | secp256k1 | `tesSUCCESS` → tesSUCCESS | Valid | agree |
| N8 | Payment from CA multi-signed by MA (ML-DSA-65) and CB (secp256k1) | ML-DSA-65, secp256k1 | `invalidTransaction` → never validated | Invalid | agree |
| N9 | Batch, outer CB (secp256k1), BatchSigner HA (SHRINCS) | secp256k1, SHRINCS | `invalidTransaction` → never validated | Invalid | agree |
| N10 | PaymentChannelCreate by CB with a SLH-DSA channel key (33 bytes) | secp256k1 | `temMALFORMED` → never validated | Invalid `temMALFORMED` | agree |
| N11 | PaymentChannelCreate by CB with a SHRINCS channel key (49 bytes) | secp256k1 | `temMALFORMED` → never validated | Invalid `temMALFORMED` | agree |
| N12 | PaymentChannelCreate by CB with a ML-DSA-65 channel key (1,952 bytes) | secp256k1 | `temMALFORMED` → never validated | Invalid `temMALFORMED` | agree |
| N13 | AccountSet by CB with MessageKey a SHRINCS key | secp256k1 | `telBAD_PUBLIC_KEY` → never validated | Held `telBAD_PUBLIC_KEY` | agree |
| N14 | AccountSet by CB with MessageKey a SLH-DSA key | secp256k1 | `telBAD_PUBLIC_KEY` → never validated | Held `telBAD_PUBLIC_KEY` | agree |
| Q5 | submit {manifest}: a SHRINCS master + Falcon-512 signing key (7,406 bytes) at the canonical fee (741,600 drops); the engine checks our SDK's identical envelope | SHRINCS, Falcon-512 | `temMALFORMED` → never validated | Invalid `temMALFORMED` | agree |
| Q6 | submit {manifest}: a SLH-DSA master + Falcon-512 signing key (9,469 bytes) at the canonical fee (947,900 drops); the engine checks our SDK's identical envelope | SLH-DSA, Falcon-512 | `temMALFORMED` → never validated | Invalid `temMALFORMED` | agree |
| Q7 | submit {manifest}: an ML-DSA-65 master (1,952 bytes) + Falcon-512 signing key (9,310 bytes), the SDK's manifest with its master key replaced (the SDK will not make one); the engine checks the envelope built here | ML-DSA-65, Falcon-512 | `invalidParams` → never validated | Invalid | agree |

## The validators' own messages

The engine's listener joined n1 of net 1 for 600 s beside the drill (listen-only, the engine's own handshake), with
the three validators' manifests: 569 proposals and 564 validations from the three SHRINCS signing keys, **1,133
`Valid`, 0 `Invalid`**, full validations for ledgers 5-192 from each validator. A proposal and a validation with one
signature byte flipped, and a proposal one byte short: `Invalid`. The same messages with `QuantumShrincs` off:
`Unsupported`. Record: [`listen-2026-12-14-three-on.json`](listen-2026-12-14-three-on.json).

On AlphaNet itself the same listener counted 6,650 proposals and validations from AlphaNet's six SHRINCS validators in
30 minutes, all `Valid`, quorum on all 553 ledgers and every ledger hash equal to AlphaNet's RPC (the mapping, §8).

## Q3: a SHRINCS validator's manifest from a peer

The question (open since the mapping was written): `maxManifestBytes`, the bound on a manifest from a peer, reads only
`QuantumUOV` and `Quantum`. Does a network with `QuantumShrincs` alone refuse its validators' manifests?

| Net | Amendments | Peer bound | Formed? | Validated ledger | Signing keys each node knew | Each node's log |
|---|---|---|---|---|---|---|
| 3a | QuantumShrincs | 358 | **no, not in 240 s** | **0** | **its own only** | `Malformed manifest #1: <the peer's 6,439-byte manifest>`, per peer manifest |
| 3b | + Quantum | 7,616 | yes, in 38 s | 13 when stopped | 3 | `Manifest: AcceptedNew` ×3 |
| 3c | + QuantumUOV | 96,000 | yes, in 40 s | 13 when stopped | 3 | `Manifest: AcceptedNew` ×3 |

**Yes.** In 3a every node trusted all three masters but learnt no signing key but its own, so it counted only its own
validations, and stayed `proposing` alone (`last_close.proposers` 0) with no handshake failure and no error line. It
is the code path of our Falcon note of 9 December ([`../findings/2026-12-09-falcon-manifests-quantumfalcon-only.md`](../findings/2026-12-09-falcon-manifests-quantumfalcon-only.md)):
`OverlayImpl.cpp:711` parses a peer's manifest within `maxManifestBytes(rules)` (`Manifest.cpp:293-298`: 96,000 with
`QuantumUOV`, 7,616 with `Quantum`, else 358), though xrpld has `kMaxShrincsManifestBytes = 11802` (`Manifest.h:302`) and
uses it for validator lists. AlphaNet enables `QuantumUOV`, so it is not affected. The engine's listener with 3a's rules
refused the one manifest n1 sent it, unread, as n1 refused its peers'. Evidence:
[`q3-2026-12-14-three.json`](q3-2026-12-14-three.json) (each node's `server_info`, `validators` and every log line that
names a manifest, counted).

## Failures and lessons

- **The validator-keys tool prints a note after the token** (with its own `[validator_key_type]` example). Our script
  copied it into the configuration and xrpld refused to start ("it names more than one key type"). It now copies the
  base64 lines only.
- **`[amendments]` is not enough for the first ledger.** With the amendments voted into genesis but no `[features]`,
  a node's rules before its first validated ledger are `Rules(config().features)` (`LedgerMaster.cpp:1606-1616`), so
  the SHRINCS validators refused each other's manifests (358 bytes) and never validated a ledger, even with
  `QuantumUOV` voted. With both sections, as in our Falcon run of 9 December, the network formed in 39 s. Both fixes
  came before any transaction was sent.
- **A redaction check by shape** (any base64-looking line of 60+ characters) flagged the 74-character SHRINCS
  validator public keys; it now checks for the token and seed lines themselves.

## The data

- [`drill-transactions-2026-12-14-three.json`](drill-transactions-2026-12-14-three.json),
  [`drill-ledgers-2026-12-14-three.json`](drill-ledgers-2026-12-14-three.json): net 1, every row with its blob, ID,
  xrpld's answers, the engine's verdict and reason, the expected results, and the validated ledgers.
- [`drill-transactions-2026-12-14-three-off.json`](drill-transactions-2026-12-14-three-off.json),
  [`drill-ledgers-2026-12-14-three-off.json`](drill-ledgers-2026-12-14-three-off.json): net 2.
- [`listen-2026-12-14-three-on.json`](listen-2026-12-14-three-on.json): the listener's counts and checks on net 1.
- [`q3-2026-12-14-three.json`](q3-2026-12-14-three.json): nets 3a-3c.

## The scripts

| File | What it is |
|---|---|
| [`three.sh`](three.sh) | the networks (`on`, `off`, `q3a`, `q3b`, `q3c`): configuration, start, sockets before and after, the listener, the redaction check, stop by PID |
| [`three_drill.py`](three_drill.py) | the driver: keys from our SDK, every row signed, the engine's verdict, then xrpld's, compared with the expected results |

## What's left

- Q3 is written up as a potential bug on our findings page: [`../findings/2026-12-14-shrincs-manifests-quantumshrincs-only.md`](../findings/2026-12-14-shrincs-manifests-quantumshrincs-only.md).
- SLH-DSA validators: by reading only, not run. With `QuantumSphincs` alone the bound is 358 bytes; with `Quantum` too it is 7,616, still under one SLH-DSA signature (7,856 bytes), so a manifest carrying one would need `QuantumUOV`.
