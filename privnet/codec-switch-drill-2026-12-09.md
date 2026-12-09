# Our engine's post-quantum branch on the SDK's own codec, drilled: xrpld and the engine's mempool, live (2026-12-09)

**What this is.** Our validator engine's post-quantum test branch (`pq/algorithms`) moved from an old fork of our
SDK's codec onto the SDK's own (`halcyon-xrpl-core` 0.9.1 of the SDK's `pq/algorithms`, pinned by commit), and now reads
every transaction with the numbering of the network it is on, one per post-quantum profile (the engine's log:
`docs/post-quantum/codec-switch-2026-12-09.md`). The soak-findings drill of the morning
([`soak-findings-drill-2026-12-09.md`](soak-findings-drill-2026-12-09.md)) left two documented differences, both
fields the old codec did not know (`IssuerEncryptionKey`, `VaultCreate`'s `VaultKind` and dates). This run repeats that
drill with the switched engine, on the same kind of network, and adds a few rows on the other profile: our own
transactions, each judged by the engine's mempool before it went to xrpld, verdict against verdict. Nothing was sent to
AlphaNet or any public network.

## Results at a glance

| | Result |
|---|---|
| Transactions | **40 rows**: 38 submissions and the 2 inner transactions of a `Batch`. **All 40 as expected** (xrpld's result and the engine's verdict, written in the driver before the run) |
| Compared with the engine | **38** (the inner transactions never travel alone) |
| **Agree** | **38 of 38** |
| Documented differences | **0** (the morning's run: 2) |
| **Mismatches** | **0** |
| Phase 1, AlphaNet's code | three validators of `xrplf/alphanet-uov-falcon` @`8b755aec22` (AUF), network 24199: the soak-findings rows (27) and two more; **27 of 27 compared agree**. The engine read with AUF's own numbering (its `server_definitions`, hash `9A4F67BD…6C17`, read from the node at start) |
| Findings 2 and 3 | **now agree**: `MPTokenIssuanceSet` with `IssuerEncryptionKey` (F1) and the closed-ended `VaultCreate` (V1) applied by xrpld and **`Valid`**; their forgeries (F2, V3) refused by both for the signature (the morning's engine refused the field first) |
| A field of AlphaNet's other branches | a `Payment` carrying `VoteLockedAmount` (UInt64 253, AlphaNet's composed build has it, AUF does not), and its forgery: refused by AUF as an unknown field, and by the engine as **`Unknown field (type 3, field 253)`** (X1, X2) |
| Phase 2, the Quantum profile | one standalone xrpld of `xrplf/quantum` @`683bd971f0`, network 24199, ledgers closed by `ledger_accept`: secp256k1 controls, ML-DSA-44 rows (a `MaximumAmount`, its forgery, a `PQKeySet` 96 at 1,324 drops, a payment by F1 reference), findings 2 and 3 on this profile, and an AlphaNet-numbered `PQKeySet` (242), which neither can read here; **11 of 11 agree** |
| Isolation | every socket of every node, before and after each phase, on 127.0.0.1; the shared build lock held for the whole session (the engine's build, the smoke check, both phases); every `xrpld` stopped by its PID; nothing left running |

By algorithm (a row counts for each algorithm that signs any part of it; the 38 compared rows):

| Algorithm | Rows | Applied | Refused at submit | `tel`, never applied | Engine `Valid` / `Invalid` / `Held` | Agree |
|---|---|---|---|---|---|---|
| secp256k1 | 28 | 17 | 10 | 1 | 17 / 10 / 1 | 28 |
| UOV (`F1` reference, `PQKeySignature`) | 11 | 4 | 6 | 1 | 4 / 6 / 1 | 11 |
| ML-DSA-44 (raw key and `F1` reference) | 5 | 4 | 1 | 0 | 4 / 1 / 0 | 5 |
| Falcon-512 | 1 | 1 | 0 | 0 | 1 / 0 / 0 | 1 |

## Setup

| | |
|---|---|
| Servers | phase 1: XRPLF `xrpld` of AUF, `xrpld version 0.0.0-dev+8b755ae`, sha256 `e9f62ece…` (the binary of 8 December); phase 2: XRPLF `xrpld` of `xrplf/quantum` @`683bd971f0`, `0.0.0-dev+683bd97`, sha256 `bab56ce0…`. Neither rebuilt |
| Engine | `pq/algorithms` with the switch (its code at `fa8859dd`), the example `pq_mempool_check`, debug build, feature `pq`, sha256 `6dd23b33d948d2f3…`; run with `--profile alphanet` (phase 1) or `--profile quantum` (phase 2), `--network-id 24199` and **`--definitions server`**: the mempool reads with the node's own `server_definitions`, checked against its hash (AUF: `9A4F67BD…6C17`, 362 fields; `xrplf/quantum` 683bd97: `E5323B1E…1A71`, 362 fields). The checker's first stderr line names the numbering it used; both are in the records (`notes.engine_checker_header`) |
| The Batch builder | the engine's `examples/pq_batch_pq_key_set.rs` from the same build (sha256 `13b3df9b…`); before each `Batch` was sent, the SDK decoded it, wrote back the same bytes and ID, and verified its outer signature |
| SDK | `pq_referee` of 8 December (`pq/algorithms` @`f5244e2`, `--features pq,falcon`, sha256 `f52570b1…`), the same binary as the morning's run: `--profile alphanet --network-id 24199` in phase 1, `--profile develop --network-id 24199` in phase 2 (and AlphaNet's numbering for the X and QX1 rows) |
| Network, phase 1 | the soak-findings drill's network ([`codec-switch.sh`](codec-switch.sh), from [`soak-findings.sh`](soak-findings.sh)): three validators on 127.0.0.1 (peer 15911-15913, admin JSON-RPC 15921-15923, admin WebSocket 15931-15933), `[peer_private] 1`, network 24199, `--quorum 2`, UOV validator tokens from the SDK's `uov-validator-token`; in genesis Quantum, QuantumUOV, QuantumFalcon, OnChainManifests, BatchV1_1, MPTokensV1, SingleAssetVault, LendingProtocol, LendingProtocolV1_1 and ConfidentialTransfer |
| Node, phase 2 | one standalone `xrpld` (`-a --start`: no peer port, no overlay), admin JSON-RPC on 127.0.0.1:15921, network 24199; in genesis Quantum, MPTokensV1, SingleAssetVault, LendingProtocol, LendingProtocolV1_1 and ConfidentialTransfer; the driver closed a ledger every second (`ledger_accept`) |
| When | 2026-12-09, phase 1 16:27-16:30 UTC (ledgers 5-19; the network formed at ledger 4), phase 2 16:31 UTC (ledgers 6-13) |
| Fees | base 10 drops, reserve 1 XRP + 0.2 XRP per object; 20 drops per transaction except the `PQKeySet` and `Batch` fees |
| Keys | all throwaway, made during the run; seeds and tokens stayed on the build machine (mode 700); no record holds one |

**Method**, as in the mempool drills: every transaction built with `Sequence` from the open ledger and `NetworkID` 24199
(`LastLedgerSequence` 15 ahead; 60 for the `Batch`es); **checked by the engine's mempool** (`pq_mempool_check`: the
newest validated ledger, and xrpld's open ledger for the record) **before** it went to xrpld; then `submit` and `tx`
until it was in a validated ledger or could not be. The mapping is the mempool drill's (version 2,
[`mempool-drill-2026-12-09.md`](mempool-drill-2026-12-09.md)); **no documented class was expected** this time.

**The driver** ([`codec_switch_drill.py`](codec_switch_drill.py)) reuses the mempool drill's plumbing and the
soak-findings drill's helpers; its phase 1 is the soak-findings drill's rows with the switched engine's expectations.
Every row's expected xrpld result and engine verdict (with the start of its reason) is in the driver, written before the
run; each record carries the driver's sha256 (`driver_sha256`, `5BCAAC8E62ACC4E8…`).

## The transactions

Engine verdicts on the newest validated ledger at the moment of submission ("Open ledger": the same check on xrpld's
open ledger). IDs shortened; every full ID, blob, submit answer, metadata and both engine answers (with the state they
read) are in `drill-transactions-2026-12-09-codec-switch-auf.json` and `…-quantum.json`. "Morning" is the soak-findings
drill's verdict for the same row (`d7286d7e`, the old codec).

### Phase 1: AlphaNet's code (AUF), three validators

| # | Intent | Signed by | ID | xrpld at submit | xrpld final | Ledger | Engine | Open ledger | Comparison |
|---|---|---|---|---|---|---|---|---|---|
| A1-A4 | fund S (secp256k1), FA (Falcon-512), DA (ML-DSA-44), UA (UOV), 1000 XRP each | secp256k1 (genesis) | `2632E3E8…`, `4AE2A561…`, `4559451A…`, `CC37899B…` | tesSUCCESS | tesSUCCESS | 5-6 | Valid | Valid | agree |
| P1 | `PQKeySet` (242) proof (a): UA publishes its UOV key, 46,603 drops | UOV, its own F1 reference | `73A1EEED1409C468` | tesSUCCESS | tesSUCCESS | 7 | Valid | Valid | agree |
| M1 | `MPTokenIssuanceCreate`, `MaximumAmount` 1,000,000 | secp256k1 | `121DC74EF73B7861` | tesSUCCESS | tesSUCCESS | 8 | Valid | Valid | agree |
| M2 | the same, 1,000,000,000,000,000 | secp256k1 | `AA78AB1FC5B3907C` | tesSUCCESS | tesSUCCESS | 9 | Valid | Valid | agree |
| M3 | the same, 16 digits | Falcon-512 | `17B59721B1A1EAB2` | tesSUCCESS | tesSUCCESS | 10 | Valid | Valid | agree |
| M4 | the same, 1,000,000 | ML-DSA-44 raw | `47787971B5B512B9` | tesSUCCESS | tesSUCCESS | 11 | Valid | Valid | agree |
| M5 | the same, 1,234,567 | UOV F1 (master key) | `5E365A7B0445541B` | tesSUCCESS | tesSUCCESS | 12 | Valid | Valid | agree |
| M6 | forgery: an `MPTokenIssuanceCreate`, one signature byte flipped | secp256k1, forged | `ECC28AE90CD9EA67` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| F0 | `MPTokenIssuanceCreate` that can hold confidential balances (flag 0x80) | secp256k1 | `5C312476D4D22FD2` | tesSUCCESS | tesSUCCESS | 13 | Valid | Valid | agree |
| F2 | forgery: F1 with one signature byte flipped. Morning: the engine refused the field first | secp256k1, forged | `D56AACD90051A4A7` | invalidTransaction | never in a ledger | — | **Invalid: signature verification failed** | Invalid | agree |
| F1 | `MPTokenIssuanceSet` setting `IssuerEncryptionKey` on F0's issuance. Morning: documented (Unknown field, 7, 35) | secp256k1 | `1B13E774E677781B` | tesSUCCESS | tesSUCCESS | 14 | **Valid** | Valid | **agree** |
| V2 | `VaultCreate` (XRP, open-ended): the control | secp256k1 | `8D076189DDB1AE4F` | tesSUCCESS | tesSUCCESS | 15 | Valid | Valid | agree |
| V3 | forgery: V1 with one signature byte flipped. Morning: the field first | secp256k1, forged | `AAEE08D308F51FC2` | invalidTransaction | never in a ledger | — | **Invalid: signature verification failed** | Invalid | agree |
| V1 | `VaultCreate` (XRP), closed-ended: `VaultKind` 1, `SubscriptionDate`, `RedemptionDate`. Morning: documented (Unknown field, 2, 75) | secp256k1 | `D4AFD743C84B16E1` | tesSUCCESS | tesSUCCESS | 16 | **Valid** | Valid | **agree** |
| X1 | `Payment` carrying `VoteLockedAmount` (UInt64 253), a field of AlphaNet's composed build that AUF does not have | secp256k1 | `8E4695162C5DF5D5` | invalidTransaction | never in a ledger | — | Invalid: invalidTransaction: Unknown field (type 3, field 253) | Invalid | agree |
| X2 | forgery: X1 with one signature byte flipped | secp256k1, forged | `5595415502517017` | invalidTransaction | never in a ledger | — | Invalid: invalidTransaction: Unknown field (type 3, field 253) | Invalid | agree |
| B2 | `Batch` (`PQKeySet` + `SetRegularKey`) at 46,632 drops, one under the floor | secp256k1; inner `PQKeySignature` (UOV) | `4FD935BCBAB610AA` | telINSUF_FEE_P | never in a ledger | — | Held: telINSUF_FEE_P | Held | agree |
| B3 | `Batch` whose inner `PQKeySet` carries no `PQKeySignature` | secp256k1 | `09E66214EEA7E8B9` | temINVALID_INNER_BATCH | never in a ledger | — | Invalid: temINVALID_INNER_BATCH | Invalid | agree |
| B4 | the inner `PQKeySignature` made by another UOV key | secp256k1; inner (another key) | `C51F019BE1430153` | temINVALID_INNER_BATCH | never in a ledger | — | Invalid: temINVALID_INNER_BATCH | Invalid | agree |
| B5 | forgery: the inner `PQKeySignature` with one byte flipped, the outer signed over it | secp256k1; inner forged | `DE7D82CAF433FE9A` | temINVALID_INNER_BATCH | never in a ledger | — | Invalid: temINVALID_INNER_BATCH | Invalid | agree |
| B6 | the inner `PQKeySignature` cut to 134 bytes | secp256k1; inner 134 bytes | `E379D079514516D5` | temINVALID_INNER_BATCH | never in a ledger | — | Invalid: temINVALID_INNER_BATCH | Invalid | agree |
| B7 | forgery: B1 with one byte of its outer signature flipped | secp256k1, forged | `824C2AAD19D1FB66` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| B1 | `Batch` by S: a `PQKeySet` publishing UOV key K with its 135-byte `PQKeySignature`, and a `SetRegularKey`; 46,633 drops | secp256k1; inner `PQKeySignature` (UOV) | `B19AA5BD37272096` | tesSUCCESS | tesSUCCESS | 18 | Valid | Valid | agree |
| B1.1, B1.2 | inner: S publishes K (`PQKeySet` 242); S's regular key becomes K's account | none (the Batch's signers) | `D8E46A63…`, `9429F216…` | (inside B1) | tesSUCCESS | 18 | — | — | n/a (inner) |
| B8 | Payment from S signed by K's F1 reference as S's regular key | UOV F1 (regular key) | `49AC439EA29B6570` | tesSUCCESS | tesSUCCESS | 19 | Valid | Valid | agree |

### Phase 2: `xrplf/quantum`, standalone

| # | Intent | Signed by | ID | xrpld at submit | xrpld final | Ledger | Engine | Open ledger | Comparison |
|---|---|---|---|---|---|---|---|---|---|
| A1, A2 | fund SQ (secp256k1), DQ (ML-DSA-44), 1000 XRP each | secp256k1 (genesis) | `E3CA6450…`, `9FD9F088…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| QC1 | Payment SQ to DQ: the secp256k1 control | secp256k1 | `FCF4E876B35211E0` | tesSUCCESS | tesSUCCESS | 7 | Valid | Valid | agree |
| QM1 | `MPTokenIssuanceCreate`, `MaximumAmount` 1,000,000 | ML-DSA-44 raw | `4F3E999BBDFC38FB` | tesSUCCESS | tesSUCCESS | 8 | Valid | Valid | agree |
| QM2 | forgery: an ML-DSA-44-signed issuance (10^15), signature byte 100 flipped | ML-DSA-44, forged | `25AE38798DD1F7F5` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| QP1 | `PQKeySet` (96) proof (a): DQ publishes its ML-DSA-44 key, 1,324 drops | ML-DSA-44, its own F1 reference | `75079DCC7507EB92` | tesSUCCESS | tesSUCCESS | 9 | Valid | Valid | agree |
| QR1 | Payment DQ to SQ signed by DQ's F1 reference | ML-DSA-44 F1 reference | `5338B34FF50C69C0` | tesSUCCESS | tesSUCCESS | 10 | Valid | Valid | agree |
| QF0 | `MPTokenIssuanceCreate` that can hold confidential balances | secp256k1 | `B618FD99A3310F91` | tesSUCCESS | tesSUCCESS | 11 | Valid | Valid | agree |
| QF1 | `MPTokenIssuanceSet` setting `IssuerEncryptionKey` | secp256k1 | `1DF255FF73113FA6` | tesSUCCESS | tesSUCCESS | 12 | Valid | Valid | agree |
| QV1 | `VaultCreate`, closed-ended (`VaultKind`, the two dates) | secp256k1 | `6A410942D9FC453A` | tesSUCCESS | tesSUCCESS | 13 | Valid | Valid | agree |
| QX1 | an AlphaNet-numbered `PQKeySet` (242; its key form in VL 246) sent to `xrplf/quantum` | UOV, its own F1 reference (AlphaNet's numbering) | `1F843B7854BDA7F4` | invalidTransaction | never in a ledger | — | Invalid: invalidTransaction: Unknown field (type 7, field 246) | Invalid | agree |

## What each group showed

**Findings 2 and 3 (F, V, QF, QV).** The morning's two documented differences are gone. The engine now reads
`IssuerEncryptionKey` (Blob 35) and `VaultCreate`'s `VaultKind` (UInt8), `SubscriptionDate` and `RedemptionDate`
(UInt32 75, 76) with the network's numbering, as xrpld does: `Valid` where xrpld applies them, under both profiles. The
forgeries (F2, V3) now show the same order as xrpld: the fields are read, and the signature is refused. In the morning
the engine refused the field first: both refused, for different reasons.

**The numbering is the build's (X1, X2, QX1).** AlphaNet runs a composed build: AUF and 24 other feature branches, 241
fields more than AUF alone. A private network of AUF does not know those fields: the `Payment` carrying
`VoteLockedAmount` was refused by AUF's xrpld as an unknown field, and by the engine, reading with AUF's own
`server_definitions`, for the same field (type 3, field 253), forged or not. (With the bundled AlphaNet numbering, the
engine's choice on AlphaNet itself, it would read that field; the engine's test `pq_numbering` shows both.) Under the
Quantum profile the AlphaNet-numbered `PQKeySet` is unreadable for both: its key form sits in VL 246, which
`xrplf/quantum`'s numbering does not have (its `PQPublicKey` is VL 52).

**Finding 1 and finding 4 (M, B), and the ML-DSA-44 rows.** Unchanged results, now with the SDK's codec: every
`MaximumAmount` row `Valid` with every key type, the `Batch` with an inner UOV `PQKeySet` `Valid` at its 46,633-drop
floor and every wrong inner proof `temINVALID_INNER_BATCH` from both. On `xrplf/quantum` an ML-DSA-44 `PQKeySet` (96)
priced at 1,324 drops (10 + ⌊10 × 1,314 / 10⌋) applied and its key signed a payment by reference, both `Valid`.

## Failures and lessons

- **None in the run.** The smoke check of every command the driver adds (and the morning driver's) passed before the
  network started; phase 1 and phase 2 each ran once, all rows as written.
- **The card renderer did not know rippled 3.5.0's newest fields.** The first screenshots of F1 and QF1 showed
  `IssuerEncryptionKey` as `Field7_35` (and the vault and offer cards a few more by number): the lab's
  `tx-log/render_cards.py` decodes with its own field table, which predated them. It now names them (the same numbers in
  xrpld 683bd97, AUF 8b755ae and rippled 3.5.0), and `VoteLockedAmount` under AlphaNet's numbering, base 10 as that
  build writes it; the 17 affected cards (this run's, the soak-findings drill's and the mainline codec drill's) were
  shot again. Two cards still show a field by number on purpose: the mainline drill's VL 99 (no rippled field) and QX1's
  VL 246 (no field in `xrplf/quantum`'s numbering).
- **The engine's amendment guard spoke** again on each checker's stderr (ConfidentialTransfer and the post-quantum
  amendments "enabled on mainnet, not built by the engine"): the guard's words for a ledger enabling amendments the
  engine does not implement. It changed no verdict.
- **Lock time**: one session, 5 minutes from the engine's (cached) build to the last `xrpld` stopped.

## The data

| File | What | No secrets because |
|---|---|---|
| `drill-transactions-2026-12-09-codec-switch-auf.json`, `…-quantum.json` | every row: intent, signer, algorithms, ID, blob, xrpld's submit answer and final result, ledger, metadata, the engine's answer on both ledgers (reasons, amendments read, every state read), the expected results, the comparison; the mapping; the `Amendments` object; the node's `server_definitions` hash and size, the checker's numbering; the binaries' and the driver's sha256; accounts (public parts) | public keys, signatures and blobs only |
| `drill-ledgers-2026-12-09-codec-switch-auf.json`, `…-quantum.json` | the validated ledgers that hold them (binary, API v2) | — |
| `logs/2026-12-09-codec-switch.log` | the console, the build machine's home path replaced by `~` | — |
| [`codec-switch.sh`](codec-switch.sh), [`codec_switch_drill.py`](codec_switch_drill.py) | the network script (both phases) and the driver (with every expected result) | the genesis seed is the public `masterpassphrase` seed |
| `../tx-log/` | 40 rows (runs `drill-2026-12-09-codec-switch-auf` and `-quantum`) and 40 screenshots | — |

Raw output (node logs, the redacted config, the standalone node's config, the engine checker's stderr, sockets, the
session's logs) is in `research/evidence/codec-switch-drill-2026-12-09/` (git-ignored).

**How to reproduce.** With the engine's `pq_mempool_check` and `pq_batch_pq_key_set` built from `pq/algorithms`
(`cargo build -p xrpl-node --features pq --example pq_mempool_check --example pq_batch_pq_key_set`) at
`bin/pq_mempool_check_codec` and `bin/pq_batch_pq_key_set_codec`: `python3 -I codec_switch_drill.py smoke --ref
bin/pq_referee_mempool --batch bin/pq_batch_pq_key_set_codec`, then, under the shared lock, `DATE=2026-12-09 bash
codec-switch.sh`.

## What's left

- The engine reads with the bundled AlphaNet numbering when nothing else is said; on a private network of one of
  AlphaNet's branches, give it the node's `server_definitions` (`XRPL_DEFINITIONS`, or the checker's `--definitions
  server`), as this run did.
- Not drilled here: the ledger engine on AlphaNet's numbering (the engine applies mainnet's ledgers only), a `Batch`
  holding a `SetManifest`.
