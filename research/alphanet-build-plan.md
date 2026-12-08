# Which xrpld to use as the referee for XRPLF's post-quantum algorithms on AlphaNet (2026-12-08)

**Status:** read-only research. Nothing was built, run or submitted. The only network calls were GitHub reads, AlphaNet's public status feed and validator list, and four read-only JSON-RPC calls to AlphaNet's public endpoint (`server_info`, `feature`, `server_definitions`; no `submit`).

## Short answer
- **What AlphaNet runs.** Build `3.5.0-alphanet.3+3d9b1ab`, deployed 2026-12-07 06:44Z. That is the composed `alphanet` tree 3d9b1ab: develop b001f58c7a plus 25 feature branches. Its only post-quantum branch is **`xrplf/alphanet-uov-falcon` @8b755aec22 (AUF)**.
- **One branch has all three algorithms with AlphaNet's numbers: AUF.** It carries:
  - ML-DSA-44 as on `xrplf/quantum` @d3b91dc310 (12-04);
  - UOV and on-chain manifests as on `xrplf/alphanet-quantum-uov` @69ab2cd898 (12-05), with the "alphanet registry" numbers;
  - Falcon-512 from the same sources as `xrplf/falcon`.
  
  Every core post-quantum file in the running tree is byte-identical to AUF's (section 2).
- **Recommendation.**
  - **Primary referee: AUF @8b755aec22**, built with AlphaNet's one build step that the source does not show: `sed 's/Supported::No,/Supported::Yes,/'` on `features.macro`.
  - **Exact twin, only when needed:** `alphanet` @f55c277147 (tree 3d9b1ab). It needs Rust.
  - **Develop-track builds**, only to follow where XRPLF is heading and never mixed with AlphaNet numbers: `xrplf/quantum` @683bd971f0 (already built), `xrplf/uov` @666fc1d9d2 and `xrplf/falcon` @f8b9b53bea.
- **The main conflict.** There are two numberings. AlphaNet's is: key-publish transaction 242, entry 0x0214, `terNO_PQ_KEY` −1, `SetManifest` 253. Develop's is 96 / 0x0092 / −80 / 97. On develop, the same numbers mean different things: `xrplf/quantum` publishes ML-DSA-44 keys under `Quantum`, while `xrplf/uov` publishes UOV keys under `QuantumUOV`, renamed `PublicKeySet`. Our SDK needs a numbering profile per network.

## Pins
Branch heads were read with `gh api repos/XRPLF/<repo>/branches/<ref>` at 2026-12-08 15:13:13Z. The shallow clones made right after had the same HEADs. Evidence clones are in `research/evidence/pq-2026-12-08/` (git-ignored).

| Label | Repo / branch | Commit | Committed (UTC) | Role |
|---|---|---|---|---|
| ALPHA | rippled `alphanet` | f55c27714709f8dcb9ac1ec6e32ed552c563a469 | 2026-12-07 05:47 | empty compose commit (0 files) over 3d9b1abff87e04b5383200596623c216cc0aeaf3, **the running tree** |
| AUF | rippled `xrplf/alphanet-uov-falcon` | 8b755aec22774413c135765352ec1cda39f0f0d8 | 2026-12-07 01:33 | the post-quantum branch composed into ALPHA |
| AUFS | rippled `xrplf/alphanet-uov-falcon-sphincs` | 0ad69305447583bbc67018c14c7f883683b11fc6 | 2026-12-08 03:45 | AUF + SLH-DSA-SHA2-128s (not deployed) |
| AN8 | rippled `xrplf/alphanet-quantum-uov` | 1d9ba0e7d4075d6ce1f34b5ac54272f93ea1e6ae | 2026-12-06 21:47 | rebuilt UOV + ML-DSA-44 line (not deployed) |
| Q | rippled `xrplf/quantum` | 683bd971f065dd5781a2090e8bd04bc4d09b654b | 2026-12-07 03:38 | ML-DSA-44, develop numbers (our current build) |
| U8 | rippled `xrplf/uov` | 666fc1d9d2243b81a61c3e318868176ac434c03e | 2026-12-07 02:31 | UOV, develop numbers |
| FAL | rippled `xrplf/falcon` | f8b9b53beae6c22483748b8dc71ef06ff606b29d | 2026-12-06 23:00 | Falcon-512, develop numbers |
| OM8 | rippled `xrplf/onchain-manifests` | 523bc379b777732a7c99f05b45c7a900d5619037 | 2026-12-07 06:38 | on-chain manifests (U8 and Q share its first 9 commits) |
| VA | rippled `xrplf/validator-algorithms` | 1d7b5fb2ca66cba255a6052ec3a8efadf95194d5 | 2026-12-07 14:03 | key algorithm table |
| UK | rippled `xrplf/uov-validator-keys` | 51bb9fa386d0570e8a3cf0fd9828d3b918810f42 | 2026-12-04 21:58 | UOV validator-keys tool (unchanged) |
| FVK | rippled `xrplf/falcon-validator-keys` | 40e12d62a0b996ff235c59ae5ba8c47ba65865a8 | 2026-12-06 23:36 | Falcon validator-keys tool (FAL + 99) |
| — | rippled `xrplf/sphincs` / `xrplf/sphincs-validator-keys` | dc2798f699 / b7771a7879 | 2026-12-08 / 12-07 | noted, not read |
| — | rippled `develop` | ef115dd6c8 | 2026-12-07 18:01 | — |
| JSA | xrpl.js `alphanet` | 5f3403b5bbd03749910668ee37fd79afa9c87988 | 2026-11-06 00:05 | no post-quantum definitions |
| JSAN | xrpl.js `xrplf/alphanet-quantum-uov` | cfd6d692ab1cce647f61cbe1881a2c9388ee53ae | 2026-12-04 01:11 | UOV with AlphaNet numbers |
| JS | xrpl.js `xrplf/uov` | 5feb115f75581da9bee5e3e83dc55878908e08d2 | 2026-12-03 19:40 | UOV, the 12-05 develop names |
| JSQ / JSF | xrpl.js `xrplf/quantum` / `xrplf/falcon` | 15368c0b5f / 3522e88f02 | 2026-12-03 / 12-06 | ML-DSA-44 / Falcon |

Live AlphaNet, read 2026-12-08:
- **Status feed** (`generated_at` 15:13:25Z): generation 3; `network_id` 24100; `definitions_hash` 3E5A4A09365B9F7D3E2DC5186A946FF891F9E2566F2B308C769229EA1D8D8E2B; `last_deploy` sha 3d9b1abff8, image tag `alphanet-3d9b1abf`, 2026-12-07 06:44:25Z, `genesis: false`. All six validators `proposing`, build `3.5.0-alphanet.3+3d9b1ab`; `ledger_check` 943516 = 49405A3A1022EA36C7DD0597EE62BAB369C415BA8D3015A21EFD3C27A595DDFE, agreement true.
- **JSON-RPC** (15:13Z): `server_info` gave the same build, `complete_ledgers` 930003-943529, `validation_quorum` 5, not amendment-blocked. `feature` listed 140 amendments; `server_definitions` returned the same hash.

## 1. What AlphaNet runs
- **Composition.** The commit message of ALPHA's head carries a `Multibranch-Builder-Manifest`: base `XRPLF/rippled@b001f58c7a` (develop, 2026-11-04), `composed_sha` 3d9b1ab, `"options":{"force_supported":"ON","renumber":"OFF","ai_budget_usd":"25"}`. It merges 25 branches; 5 were "merged" and 20 "ai-resolved". **AUF @8b755aec22 is one of them, ai-resolved.** The status feed lists the same 25 branch SHAs.
- **Post-quantum amendments: all enabled and supported.** The `feature` IDs equal SHA-512-half of the names (recomputed):

  | Amendment | ID |
  |---|---|
  | `Quantum` | 8BDE7A46A94C208C968B694659D99F89D5552A1F89F1879B7315AF2ADB3F390B |
  | `QuantumUOV` | B397C96A6B1C48824278F0D850D0A8C28CFDCFB0C6CB1225E29B2853674D542C |
  | `QuantumFalcon` | 8D0892BD662880DCB4ADA5A4B5D42C8CB6773E9C2A88FBBE63CBAC55B8CDA72D |
  | `OnChainManifests` | 68348F3451254D4AB206603B962241ADCFC1B22E945B59B5474F5DFBE3A5DE7C |
  | `Passkey` (P-256) | 598013629C46133F88BB501AD45F3ECB47DCD4617134D98AD85EC17775E8DBDF |

  Not present at all: `WitnessSeparation` (83902CE3…BE28, only on Q) and `QuantumSphincs` (6204441C29CB39B9D3CE30B1BCFAE31AC4DE9E37D968C5045F92CD3007648223, only on AUFS).
- **Why `OnChainManifests` is "supported".** The source still says `Supported::No` (`features.macro:173@ALPHA`, `:20@AUF`). The `force_supported` option runs `sed -i 's/Supported::No,/Supported::Yes,/g' include/xrpl/protocol/detail/features.macro` before the build (`.github/workflows/reusable-build-test-config.yml:146-158@ALPHA`, from `dangell7/supported-cicd`). This closes K1 of `rippled-onchain-manifests-spec.md`.
- **Keys in use.**
  - The status feed's `validator_keys`: all six validators are `falcon` master + `falcon` signing.
  - The published list (`vl.json`, expires 2027-01-06): the publisher key is a 897-byte Falcon key (`09…`) with a 3,144-byte manifest. The six listed validators are Falcon keys (`09…`) with 3,168-byte manifests carried in the list. The Falcon bound is 3,278 B (`Manifest.h:278@AUF`).
  - So on AlphaNet today, **UOV is used only by accounts** (`PQKeySet`, `F1` signatures) and by any `Manifest` entries left from the 12-05 UOV run. ML-DSA-44 is used only by raw-key accounts. I did not list ledger objects: `ledger_data` was outside the allowed calls.
- **xrpl.js on AlphaNet.** The status feed's xrpl.js build is 82124d8cda (2026-11-05), composed with xrpl.js `xrplf/quantum` @ac94989324 (2026-10-31). JSA has no `PQKeySet`, `SetManifest`, `PQPublicKey` or `Manifest` definitions. **xrpl.js `alphanet` is not a usable cross-check for UOV, Falcon or on-chain manifests.** JSAN has AlphaNet's UOV numbers (`rippled-uov-spec.md` I).

## 2. Lineage, and whether one branch has all three
```
xrplf/quantum @d3b91dc310 (12-04, ML-DSA-44 raw keys) ─┐
12 on-chain manifest commits (12-04) ──────────────────┤
UOV series up to 576f030537 (12-04) ───────────────────┴─► AN @69ab2cd898 (12-05, renumbered to the alphanet registry, [manifest_gossip])
                                                              └─► AUF @8b755aec22 (12-07, + Falcon ×4)
                                                                    ├─► ALPHA 3d9b1ab / f55c277 (12-07, + 24 branches on develop b001f58c + 17 fixes)  ◄ AlphaNet
                                                                    └─► AUFS @0ad6930544 (12-08, + SLH-DSA ×4; not deployed)
AN8 @1d9ba0e7d4 (12-06): quantum@603812cea2 + newer UOV rules + key table. Not on the AlphaNet line; not deployed.
Develop track (develop numbers): Q @683bd971f0, U8 @666fc1d9d2, FAL @f8b9b53bea, OM8 @523bc379b7, VA @1d7b5fb2ca.
```
(`gh api compare` for every pair; ALPHA's commit list shows the merge dd2b5e9209 of AUF @8b755aec22, the 17th of 25.)

**Per algorithm, what runs on AlphaNet:**
- **ML-DSA-44 = `xrplf/quantum` @d3b91dc310.**
  - Raw 1312-byte keys and 2420-byte signatures. No `F0 02` key form, no `F1`/`F2` reference for ML-DSA-44, no ML-DSA-44 `PQKeySet`, no `WitnessSeparation`.
  - AUF's `PQPublicKey.h` knows only `UovIp = 0x01` (`PQPublicKey.h:79-80@AUF`); `dilithium.cmake` has the same pin as Q (XRPLF/dilithium 3032292cfd; the file differs only in a comment).
  - This is the commit our referee proofs ran against on 12-05 (`referee/run-output-d3b91dc-2026-12-05-0001.log`). Inference: those results carry over to AlphaNet. I did not re-read every ML-DSA-44 line in AUF's merged files.
- **UOV = `xrplf/alphanet-quantum-uov` @69ab2cd898**, the "AN" column of `rippled-uov-spec.md`. The Falcon commits add only a Falcon argument beside the UOV ones (`rippled-uov-spec.md`, "Changes since 2026-12-05").
- **Falcon-512 = FAL's cryptography.** These files are byte-identical in FAL, AUF and ALPHA (`cmp`): `liboqs.cmake`, `falcon_shims/{fips202.c,fips202.h,randombytes.h}`, `detail/falcon.h`, `detail/falcon_keys.c`. The rules are adapted to AUF's pre-table code.
  - Key: 897 B with header `09`. Signature: the padded form, always 666 B. KeyType 5. Gate: `QuantumFalcon`.
  - Seeded keygen: SHAKE256("XRPL Falcon-512 key" ‖ 16-byte seed), first 48 bytes, then PQClean's keygen (`SecretKey.cpp:663-715@AUF`; `SecretKey.cpp:351-382@FAL`; `falcon.h`).
  - Allowed as a node identity (`Handshake.cpp:299-300@AUF`; FAL's row has `NodeIdentity`).
- **On-chain manifests = the 12-05 rules with AlphaNet numbers**: the AN column of `rippled-onchain-manifests-spec.md`. `SetManifest.cpp`, `Manifest.cpp`, `ManifestLookup.cpp` and `OnChainManifests.cpp` are identical in AN, AUF and ALPHA.

**Is the composed tree the same as AUF for post-quantum code?**
- **Method.** I listed every non-test source file in AUF that mentions a post-quantum term (90 files) and compared each with ALPHA. 62 are identical.
- **Identical:** every file that defines post-quantum bytes or rules:
  - protocol: `PQPublicKey.{h,cpp}`, `pqov.h`, `pqov.cmake`, `dilithium.cmake`, `liboqs.cmake` and the Falcon files, `Sign`, `STValidation`, `AccountID`, `Feature`;
  - ledger and transactions: `PQKeySet`, `PQKeyLedger`, `SetManifest`, `Manifest`, `ManifestLookup`, `OnChainManifests`, the two invariants, `apply.cpp`;
  - consensus and peers: `RCLConsensus`, `RCLCxPeerPos`, `RCLValidations`, `PeerImp`, `OverlayImpl`, `Handshake`;
  - node and RPC: `ValidatorKeys`, `NodeIdentity`, `LedgerMaster`, `AmendmentTable`, `Wallet`, `WalletPropose`, `ValidationCreate`, `Submit`, the `manifest` RPC.
- **The 28 that differ** add other features around the post-quantum checks:
  - P-256 / `Passkey` keys (65 B, prefix `F6`, `KeyType::P256 = 2`) in `PublicKey.cpp`, `SecretKey.cpp`, `STTx.cpp`, the `Transactor.cpp` preflight, `ValidatorList`, the NegativeUNL and `Change.cpp`;
  - firewall, options, perpetual futures and other features;
  - a refactor that moves `AccountDelete`'s deleters to `DeleteUtils.cpp`. The `ltPQ_PUBLIC_KEY` deleter and the `sfManifestID` guard survive (`DeleteUtils.cpp:204-212, 271-272@ALPHA`; `AccountDelete.cpp:100-102@ALPHA`).
- **Numbering in ALPHA.** No transaction type, entry type, field code or keylet namespace is used twice (script over the macros and `Indexes.cpp`).
- **Fix commits on top that name quantum code:**
  - 6aef0a7012, fc286e0259, 6e97c41d7c, 2f7d6481f0 (P-256 with quantum);
  - 1d2d3aea91 (restore `AccountDelete` deleters);
  - 69d7015a1a (Falcon merge resolution);
  - 3d9b1abff8 (smart contracts refuse a Falcon key in `check_sig` until `QuantumFalcon`).
  
  None changes a post-quantum byte or rule for transactions, validations, proposals or manifests (file lists read). Only 3d9b1ab changes post-quantum behaviour, and only inside WASM contracts.

**Conclusion: yes.** AUF implements ML-DSA-44, UOV, Falcon and on-chain manifests together, with exactly the wire numbers AlphaNet serves. `alphanet` is AUF plus unrelated features. No develop-numbered branch combines the algorithms: Q has no UOV or Falcon, U8 has no ML-DSA-44 or Falcon, FAL has no ML-DSA-44 or UOV.

## 3. Numbers per branch, and every conflict
"AlphaNet" = the live `server_definitions` and `feature` output. The AUF, ALPHA, AN8 and AUFS macros give the same values (grep). TER values are counted from the enums by script (the script reproduces the known Q values −80 / −81).

| Item | **AlphaNet (live) = AUF = ALPHA** (AN8, AUFS same) | Q @683bd971f0 (ML-DSA-44) | U8 @666fc1d9d2 (UOV) | FAL @f8b9b53bea (Falcon) |
|---|---|---|---|---|
| Post-quantum amendments (source `Supported`) | `Quantum` Yes, `QuantumUOV` Yes, `QuantumFalcon` Yes, `OnChainManifests` No (built Yes) | `WitnessSeparation` Yes, `OnChainManifests` **Yes**, `Quantum` Yes | `QuantumUOV` Yes, `OnChainManifests` No | `QuantumFalcon` Yes |
| Amendment IDs | SHA-512-half of the name, identical in every branch (section 1) | same | same | same |
| Key-publish tx | `PQKeySet` **242** (`12 00 F2`), UOV keys only, gate `QuantumUOV` | `PQKeySet` **96**, ML-DSA-44 keys only, gate `Quantum` | `PublicKeySet` **96**, UOV keys only, gate `QuantumUOV` | — |
| `SetManifest` tx | **253** | 97 | 97 | — |
| Published-key entry | `PQPublicKey` **0x0214** (532), namespace `'8'` (0x38) | `PQPublicKey` **0x0092**, `'k'` | `PublishedKey` **0x0092**, `'k'` | — |
| `Manifest` entry | **0x021A** (538), namespace `'&'` (0x26) | 0x004D, `'M'` | 0x004D, `'M'` | — |
| Key type field | `PQPublicKeyType` UINT8 **247** (`00 10 F7`) | `PQPublicKeyType` UINT8 23 | `PublicKeyType` UINT8 23 | — |
| Key id field | `PQKeyID` UINT160 **254** (`00 11 FE`) | `PQKeyID` 5 | `KeyID` 5 | — |
| Key data field (entry) | `PQPublicKeyData` VL **245** (in metadata) | `PQPublicKeyData` VL 51, never in metadata | `PublicKeyData` VL 51, never in metadata | — |
| Key form field (tx) | `PQPublicKey` VL **246** | `PQPublicKey` VL 52 | `KeyForm` VL 52 | — |
| Possession signature | `PQKeySignature` VL **247**, not signing | `PQKeySignature` VL 53 | `KeySignature` VL 53 | — |
| Manifest fields | `Manifest` OBJECT **240**, `ManifestID` UINT256 **239** | 40 / 43 | 40 / 43, plus `MasterKeyForm` VL 54, `SigningKeyForm` VL 55 | — |
| Unresolved reference | `terNO_PQ_KEY` **−1** | `terNO_PQ_KEY` **−80** | `terNO_PUBLISHED_KEY` **−80** | — |
| `terINSUF_RESERVE` | absent | −81 | −81 | — |
| Manifest results (tel / tef ×3) | **−301 / −103 / −104 / −105** | −382 / −171 / −170 / −169 | same as Q | — |
| Key-form type byte (after `F0`) | UOV `01` only | ML-DSA-44 `02` (`01` reserved for UOV) | UOV `01` | none |
| Inline public keys | secp256k1 `02`/`03` (33), Ed25519 `ED` (33), ML-DSA-44 raw 1312 (no header), Falcon `09` (897), P-256 `F6` (65; ALPHA only) | secp256k1, Ed25519, ML-DSA-44 1312 | secp256k1, Ed25519 | secp256k1, Ed25519, Falcon 897 |
| Signature sizes | ML-DSA-44 2420, UOV 135, Falcon 666 (padded) | 2420 | 135 | 666 |
| `F0` key form | UOV: `F0 01`‖46,591 = 46,593 B, only in `PQKeySet` and manifests | ML-DSA-44: `F0 02`‖1312 = 1314 B, only in `PQKeySet` | UOV, as AlphaNet | — |
| `F1` (21 B) as `SigningPubKey` | UOV only, under `QuantumUOV` | ML-DSA-44, under `Quantum` (optional) | UOV only | — |
| `F2` (33 B) | UOV validators and publishers **always** (UOV has no inline form); also a validator identity in lists, `[validators]`, NegativeUNL | ML-DSA-44 validators **optionally**, in proposals and validations only, once `OnChainManifests` is on and their manifest entry matches; never an identity | UOV, as AlphaNet | — |
| Key id | RIPEMD-160(SHA-256(`F0 01`‖cpk)) | RIPEMD-160(SHA-256(raw 1312)) = the key's account ID | as AlphaNet | — |
| Key hash (`F2`) | SHA-512-half(key form) | SHA-512-half(`F0 02`‖key) | as AlphaNet | — |
| Key-publish fee | base + **1 drop per byte** of the form | base + ⌊base × len / 10⌋ | base + ⌊base × len / 10⌋ | — |
| `F1` lookup for peer transactions | last validated ledger | open ledger (unresolved ones not relayed) | last validated ledger | — |
| `Manifest` entry layout | full key forms in `PublicKey`/`SigningPubKey`; `Version` kept; no owner directory, no reserve; envelope `Sequence` 0 | full 1312-byte keys; `OwnerNode`; one reserve per copy; envelope = account `Sequence` | `F2` in `PublicKey`/`SigningPubKey` + forms in 54/55; `OwnerNode`; reserve; account `Sequence` | — |
| Largest manifest | 358 / 3,278 (Falcon) / 7,616 (Quantum) / 96,000 (QuantumUOV) | 7,616 | 96,000 | 3,278 |
| Key algorithm table | none (per-site checks) | secp256k1, Ed25519, ML-DSA-44 | secp256k1, Ed25519, UOV (`F2` row, no `Account` role) | secp256k1, Ed25519, Falcon |
| Internal `KeyType` (not on the wire) | 0, 1, **2 = P256**, 3 = Dilithium, 4 = UOV, 5 = Falcon (AUFS: 6 = Sphincs) | 0, 1, 3 | 0, 1, 4 | 0, 1, 5 |
| Validator key config | `[validator_key_type]` secp256k1 / dilithium / falcon; `[validator_ephemeral_key_type] uov` with a token | `[validator_key_type]` | **no `[validator_ephemeral_key_type]`**: the token's manifest decides | `[validator_key_type]` secp256k1 / falcon |
| `WitnessSeparation` (changes tx-tree leaves) | absent | present (DefaultNo) | absent | absent |

Citations, at the commits above:
- AlphaNet line: `features.macro:18-21@AUF`; `transactions.macro:1090, 1106@AUF`; `ledger_entries.macro:633, 661@AUF`; `sfields.macro:33, 174, 226, 340-342, 424@AUF`; `TER.h:55, 189-191, 241@AUF`; `Indexes.cpp:119-120@AUF`; `PQKeySet.cpp:51-60@AUF`; `Manifest.h:221, 249, 278, 302@AUF`; `PublicKey.h:92, 102, 107@AUF`; `KeyType.h:9-14@ALPHA`.
- Q: `rippled-dilithium-spec.md` and `referee/catchup-2026-12-07-review.md` answers 3-5.
- U8: `rippled-uov-spec.md`, "Changes since 2026-12-05".
- FAL: `key_algorithms.macro@FAL` (Falcon row: 897, `(0x09)`, 666, 666, all five roles, `&featureQuantumFalcon`); `Manifest.h:244@FAL` (`static_assert(… == 3278)`); `ValidatorKeys.cpp:37@FAL`.

**Conflicts, one by one:**
1. **Two numberings for the same items.** AlphaNet's registry numbers (242 / 253 / 0x0214 / 0x021A / `'8'` / `'&'` / nth 239, 240, 245-247, 254 / −1 / −301, −103..−105) against develop's (96 / 97 / 0x0092 / 0x004D / `'k'` / `'M'` / nth 40, 43, 5, 23, 51-53 / −80 / −382, −171..−169). A transaction encoded for one network does not decode on the other.
2. **Same develop numbers, two meanings.** tx 96, entry 0x0092, namespace `'k'`, nth 23 / 5 / 51-53 and result −80 are `PQKeySet` (ML-DSA-44, `Quantum`) in Q and `PublicKeySet` (UOV, `QuantumUOV`) in U8, with different field names in JSON. If both merge as they stand, they collide.
3. **The key id rule differs between Q and the UOV branches** (raw key vs key form). A shared `F1` scheme would need one rule.
4. **Key-publish fee:** AlphaNet's base + 1 drop/byte vs develop's base × len / 10. Same value at a 10-drop base for a UOV key (46,603 drops), different at any other base.
5. **`terNO_PQ_KEY`:** −1 (AlphaNet), −80 (Q), −81 (12-05 U and xrpl.js JS). U8 calls it `terNO_PUBLISHED_KEY` (−80). `terINSUF_RESERVE` (−81) exists only on develop.
6. **`Manifest` entry and `SetManifest` envelope:** AlphaNet has the 12-05 layout (sequence 0, no reserve, `Version`, full forms). Q has full keys, account sequence and a reserve. U8 has `F2` plus fields 54/55. Different ledger bytes and different fees in reserve.
7. **`F2` semantics:** an identity (UOV) vs an optional shorthand (ML-DSA-44 in Q).
8. **`OnChainManifests` support:** `Supported::No` in the AlphaNet line and in U8, so a build without the `sed` is amendment-blocked on AlphaNet. Q has `Supported::Yes`.
9. **Peer `F1` resolution:** last validated (AlphaNet, U8) vs open ledger (Q). No bytes change; it changes which transactions a node relays.
10. **UOV peer gating:** AlphaNet keeps the 12-05 AN rules (refuse `F2` before `QuantumUOV`, `Kept` lists, the older manifest bounds). U8 and AN8 use the newer rules (`rippled-uov-spec.md` G). This matters only before activation, which is past on AlphaNet.
11. **Internal `KeyType` 2 = P256** exists only in ALPHA. It is internal, but a local referee config or RPC `key_type` table built from Q's values would not expect it.
12. **xrpl.js:** JSA has no post-quantum definitions. JS (`xrplf/uov`) has neither AlphaNet's numbers nor U8's names. Only JSAN matches AlphaNet for UOV, and it has no `SetManifest`.

## 4. Recommendation: which builds the referee should use
**A. Primary referee, "AlphaNet-equivalent": AUF @8b755aec22774413c135765352ec1cda39f0f0d8.**
- **Why AUF and not ALPHA:**
  - the same post-quantum code as the running tree (section 2) and the same wire numbers as AlphaNet;
  - no Rust toolchain (`option(rust … OFF)`, `cmake/XrplSettings.cmake:38@AUF`);
  - the same conan package pins as our Q build (`conanfile.py` identical to Q's), so the conan cache already holds every package;
  - a newer develop base than ALPHA (3f571b94, against b001f58c).
- **Build step to add**, after checkout and before configure, as AlphaNet's pipeline does:
  ```
  sed -i 's/Supported::No,/Supported::Yes,/g' include/xrpl/protocol/detail/features.macro
  ```
  Without it, `OnChainManifests` cannot be enabled without blocking the node.
- **Standalone config:** enable `Quantum`, `QuantumUOV`, `QuantumFalcon` and `OnChainManifests` (all DefaultNo) in the same `[amendments]` style as `referee/xrpld-features.cfg`, with the IDs in section 1. Network ID 24100 is optional. Above 1024 it puts `NetworkID` into every transaction and into the `SetManifest` envelope, which our SDK must handle for AlphaNet anyway.
- **What it checks against AlphaNet behaviour:**
  - **ML-DSA-44:** our current SDK path (raw 1312-byte keys) unchanged: referee checks 0, a-e, and the private-network runs. Expected to match our 12-05 d3b91dc results (inference).
  - **UOV:** `wallet_propose`/`sign` with `key_type uov`; `PQKeySet` (242) with both proofs and the fee; `F1`-signed Payment as master, regular key and multi-signer; delete by `PQKeyID`; `terNO_PQ_KEY` (−1); `submit {"manifest": …}` for a UOV signing key; and the private network with `[validator_ephemeral_key_type] uov` tokens from UK (`rippled-uov-spec.md` F, G, H).
  - **Falcon:** key derivation (`wallet_propose`/`validation_create` `key_type falcon`), 666-byte signatures, `[validator_key_type] falcon` validators, Falcon node identities, and Falcon list publishing as on AlphaNet. Falcon signing draws a random nonce (`falcon_shims/randombytes.h`), so as with ML-DSA-44 only keys and verification can be compared byte for byte (inference from the shim; not run).
  - **SDK profile:** `alphanet` numbers, taken from AlphaNet's `server_definitions` (`definitions_hash` 3E5A4A09…). The AUF build's own `server_definitions` will have a different hash, since it lacks the other 24 branches' fields, but the same post-quantum entries. The referee should compare the post-quantum subset, not the whole hash.

**B. Exact twin, optional: `alphanet` @f55c27714709f8dcb9ac1ec6e32ed552c563a469** (tree = 3d9b1abff8), with the same `sed`.
- Use it only for a final sign-off, or if A and AlphaNet ever disagree.
- Its `server_definitions` should equal AlphaNet's hash: a one-line identity check (inference: the hash covers the definitions only).
- Costs are in section 6.

**C. Develop track, separate profiles, never mixed with A:**
- **Q @683bd971f0** (already built: `bab56ce0…8af8`): ML-DSA-44 key forms, `PQKeySet` 96, `F1`/`F2`, `WitnessSeparation`.
- **U8 @666fc1d9d2:** `PublicKeySet` / `PublishedKey`, `terNO_PUBLISHED_KEY` −80, `Manifest` fields 54/55, token without `[validator_ephemeral_key_type]`.
- **FAL @f8b9b53bea:** Falcon with the key table.

Build U8 and FAL only when the SDK is ready to test the develop profile. They tell us where mainnet might go, not what AlphaNet runs.

**D. Live AlphaNet** stays the final witness (read-only: `server_definitions`, `feature`, ledger reads). Any live submission is a separate decision, outside this research.

**Per-algorithm checks:**

| SDK feature | Primary (A) | Twin (B) | Develop track (C) |
|---|---|---|---|
| ML-DSA-44 raw keys | yes | yes | Q (same bytes) |
| ML-DSA-44 key form / `F1` / `F2` / `PQKeySet` | n/a (not on AlphaNet) | n/a | Q |
| `WitnessSeparation` | n/a | n/a | Q |
| UOV keys, `F1` signing, `PQKeySet` 242 | yes | yes | U8 as `PublicKeySet` 96 |
| UOV validators (`F2`, manifests, lists) | yes | yes | U8 |
| `SetManifest` / `Manifest` entry | yes (AlphaNet layout) | yes | Q / U8 (develop layout) |
| Falcon accounts, validators, node identity | yes | yes | FAL |
| P-256 / Passkey | no | yes | n/a |

## 5. What `alphanet` adds on top, and what could get in the way
- **The other 24 branches:**
  - `dangell7/supported-cicd` (the `force_supported` CI) and `dangell7/datagram` (a UDP node-stats exporter: `DatagramMonitor`, config only, no peer protocol);
  - `xrplf/beneficiary`, `xrplf/p256`, `xrplf/vault-accrual`, `xrplf/mpt-structured-data`, `xrplf/token-issuance`, `xrplf/offer-qualifiers`, `xrplf/repo-market`;
  - `xrplf/firewall`, `xrplf/firewall-limits`, `xrplf/confidential-voting`, `xrplf/coupon-payments`, `xrplf/token-paychan`, `xrplf/subscriptions`, `xrplf/amm-curves`;
  - `xrplf/perpetual-futures`, `xrplf/account-leasing`, `xrplf/smart-contracts`, `xrplf/structured-credit`, `xrplf/loan-collateral-shared-line`, `xrplf/token-escrow-v1-1`, `xrplf/managed-vault`, `xrplf/options`.
  
  AlphaNet enables 76 amendments (status feed list), most of them from these branches.
- **Where they touch post-quantum code:**
  - **P-256 / Passkey** (enabled). These change the same functions that classify keys: `publicKeyType` (new 65-byte `F6` row), `PublicKey` storage (keys over 33 bytes now on the heap, `size_` 16-bit), preflight signing-key checks (`preflightCheckPasskey`), the counterparty checks in firewall transactors, and the NegativeUNL and list sites. The post-quantum outcomes are unchanged (fix commits 6aef0a7012, fc286e0259, 6e97c41d7c, 2f7d6481f0). But a bug in this shared code would show up only on ALPHA, not AUF.
  - **Smart contracts** (`SmartContract`, `SmartEscrow` enabled): a WASM `check_sig` host function refuses Falcon keys until `QuantumFalcon` (3d9b1ab). There is no UOV or ML-DSA-44 handling in that path (not read further).
  - **Firewall** (enabled): signing-key checks take the rules (2f7d6481f0). An account with a firewall can refuse transactions, so referee accounts should not set one.
  - **`Sponsor`** (enabled): `PQKeySet`'s reserve can be sponsored (as in Q). Not exercised by our checks.
- **Base drift.** develop b001f58c (2026-11-04) is older than AUF's develop base. For example, `XChainBridge` is still present and enabled on AlphaNet, while newer develop removed it. Standard transactions (Payment, AccountSet, SetRegularKey, SignerListSet) keep their field codes.
- **"ai-resolved" merges.** 20 of the 25 merges, AUF's among them, were resolved automatically. I checked that the post-quantum files came through unchanged (section 2). I did not review the other features' resolutions.
- **The next deploy.** AUFS (SLH-DSA-SHA2-128s, `QuantumSphincs`) is the obvious candidate: a 33-byte key with header `F5`, 7,856-byte signatures, KeyType 6, the same liboqs pin. Its last commit, 0ad6930544, changes `RCLCxPeerPos` to keep only signatures over 72 bytes on the heap. AUFS is still built on AUF, so it keeps the 12-05 UOV peer rules, not AN8's. Watch `last_deploy.sha` and `generation` in the status feed: a new genesis (`genesis: true`) would reset AlphaNet.

## 6. Build dependencies and changes to our recipe
Our recipe at 683bd97: xPack GCC 15.2.0-1, conan 2, one compile job, and a watchdog that stops below 3 GB free memory or 30 GB free disk, on a 15 GB RAM machine. That build's lowest free memory was 5.96 GB.

**For A (AUF):**
- **conan:** `conanfile.py` is identical to Q's, so there are no new packages: boost 1.91.0, grpc 1.81.1, openssl 3.6.3, protobuf 6.33.5, secp256k1 0.7.1, corrosion 0.6.1 and the rest.
- **FetchContent at configure time** (needs network, or pre-populated `FETCHCONTENT_SOURCE_DIR_<NAME>`):

  | Library | Repository | Pin | Notes |
  |---|---|---|---|
  | ML-DSA-44 | `XRPLF/dilithium` | 3032292cfd4d94e0df9bd49a0098669ca9166aa1 | unchanged; ref code, `DILITHIUM_MODE=2` |
  | UOV | `pqov/pqov` | fac2ec1fe6d8ea508eab4b98eb5341e1eed930a4 | **new to our builds**; ~350 KB repository |
  | Falcon-512 | `open-quantum-safe/liboqs` | 5a1a854b0dc9f2141bdc771c555ee60c37950183 = tag 0.16.0 | **new**; ~240 MB repository |

  - Neither new `FetchContent_Declare` sets `GIT_SHALLOW`, so configure clones the full history. Budget about 0.3 GB more disk in the build tree.
  - liboqs: only the "clean" `pqclean_falcon-padded-512_clean` sources are compiled (integer-emulated floating point, "the same bytes on every CPU", `liboqs.cmake`). Its CMake project is not added (`SOURCE_SUBDIR none`).
  - **liboqs 0.16.0's own UOV is round 2 and is not used**; pqov provides UOV.
- **pqov build:** `ref` always; on x86-64 also an `avx2` object set compiled with `-mavx2 -maes`, chosen at run time. The host CPU needs no AVX2 to build. All variants give the same bytes (`rippled-uov-spec.md` A, M). OpenSSL supplies SHAKE256 and randomness to pqov and SHAKE256 to the Falcon shim.
- **Memory and time:** the additions are a few dozen C files. Inference: no material change in peak memory. One job stays sufficient. Build time roughly as at 683bd97.
- **Compiler:** pqov and PQClean Falcon are plain C; nothing in the cmake files requires more than xrpld already does. Inference: xPack GCC 15 is fine.
- **The `sed` step** (section 4).
- **Version string.** `BuildInfo.cpp` takes `XRPLD_VERSION` from the build. Our builds report `0.0.0-dev+<sha>`; AlphaNet's pipeline stamps `3.5.0-alphanet.3+3d9b1ab`. Use the SHA, not the version, to identify a build.

**For B (ALPHA), in addition:**
- **The Rust crates are mandatory.** `add_subdirectory(crates)` is unconditional in ALPHA (`CMakeLists.txt`). AUF has `if(rust)`.
  - The workspace (`crates/Cargo.toml`) builds `xrpl-wasm-vm`, `-ffi`, `-host-functions`, `-host-functions-macros` and `-wasm-testkit`: `wasmi` 2.0.0, `wasmparser` 0.228 and `cxx` 1.0.199, 80 packages in `Cargo.lock`.
  - It needs `rustup` with the **1.97.1** toolchain pinned by `rust-toolchain.toml` (rustup downloads it), crates.io access at build time, and corrosion from conan.
  - The release profile is `lto = true`, `codegen-units = 1`, `debug = true`. Inference: peak memory during the Rust LTO link is likely 2-4 GB, within the watchdog.
- **More C++:** ALPHA is 1,679 commits ahead of b001f58c, so expect a longer build than AUF.
- **Same conan pins as AUF**; its `conanfile.py` differs only in exporting `crates/*` and `rust-toolchain.toml`.

**For C:** U8 and FAL fetch pqov or liboqs as above. Q is unchanged.

## 7. Open questions
1. **Which AlphaNet build comes next, and when.** AUFS (SLH-DSA) exists; AN8's newer UOV rules are not on the AlphaNet line. Only the status feed's `last_deploy` will tell.
2. **Does `server_definitions` of an ALPHA build reproduce AlphaNet's `definitions_hash` exactly?** Expected (inference); untested until B is built.
3. **ML-DSA-44 in AUF vs d3b91dc.** I expect identical behaviour, but I did not diff every ML-DSA-44 line through AUF's UOV and Falcon merges. Running referee checks 0, a-e on A will settle it.
4. **What remains on AlphaNet's ledger from the 12-05 UOV run** (`Manifest` copies, `PQPublicKey` entries). `ledger_data` was outside the allowed calls. A `ledger_entry` on known keys would answer it if wanted.
5. **Whether XRPLF will bring the alphanet line to develop numbers,** or keep the registry. The compose option `renumber: OFF` suggests the branch numbers are what ship.
6. **Q vs U8 collision on develop** (conflict 2): which name and key-id rule wins if both PRs (#8815, #8825, both open) move toward merge.
7. **Falcon signature reproducibility.** Falcon signing draws a nonce from the shim's `randombytes`. I did not check whether xrpld offers a deterministic path for tests.
