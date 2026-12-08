# XRPLF UOV (OV-Ip) on XRPL: byte-level spec (research 2026-12-04, updated 2026-12-05 and 2026-12-08)

**2026-12-08 refs** (branch heads read with `gh api repos/<repo>/branches/<ref>` at 2026-12-08 15:13:13Z; shallow clones made right after, HEADs verified equal): **U8** = XRPLF/rippled `xrplf/uov` @666fc1d9d2243b81a61c3e318868176ac434c03e (2026-12-07 02:31Z; **rebuilt again**: develop merge base d91e7475bc + 14 commits; draft PR #8825 **reopened**) · **AN8** = `xrplf/alphanet-quantum-uov` @1d9ba0e7d4075d6ce1f34b5ac54272f93ea1e6ae (2026-12-06 21:47Z; rebuilt on `xrplf/quantum`@603812cea2) · **AUF** = `xrplf/alphanet-uov-falcon` @8b755aec22774413c135765352ec1cda39f0f0d8 (2026-12-07 01:33Z) = the 12-05 **AN** pin 69ab2cd898 + 4 Falcon commits · **AUFS** = `xrplf/alphanet-uov-falcon-sphincs` @0ad69305447583bbc67018c14c7f883683b11fc6 (AUF + 4 SLH-DSA commits, 2026-12-08 03:45Z) · **ALPHA** = `alphanet` @f55c27714709f8dcb9ac1ec6e32ed552c563a469, an empty compose commit over 3d9b1abff87e04b5383200596623c216cc0aeaf3 (the tree AlphaNet runs, build `3.5.0-alphanet.3+3d9b1ab`) · **Q** = `xrplf/quantum` @683bd971f0 (unchanged since `referee/catchup-2026-12-07-review.md`) · **UK** = `xrplf/uov-validator-keys` @51bb9fa386 (unchanged) · **JS** = xrpl.js `xrplf/uov` @5feb115f75 and **JSAN** = xrpl.js `xrplf/alphanet-quantum-uov` @cfd6d692ab (both unchanged) · xrpl.js `alphanet` @5f3403b5bb (2026-11-06; no post-quantum code). Evidence clones: `research/evidence/pq-2026-12-08/{U,AN,AUF,AUFS,ALPHA,FAL}` (git-ignored). Citations marked `@U8`, `@AN8`, `@AUF`, `@ALPHA` are against these commits. **Unmarked citations and `@U`/`@AN` below are still against the 12-05 pins**, which stay in `research/evidence/uov-src/`. Since AUF = AN + Falcon and AlphaNet runs AUF's UOV code byte for byte (see the next section), **every "AN" statement below describes what AlphaNet runs today**.

Refs (each head read live with `gh api repos/<repo>/branches/<ref>` at 2026-12-05 17:53:54Z, re-read unchanged at 18:07:02Z, then checked out detached): **U** = XRPLF/rippled `xrplf/uov` @1166ef1520 (**force-pushed** since the old pin, see the next section; now develop@3f571b94db + `xrplf/onchain-manifests`@cc887d12fc (14 commits) + 43 UOV commits; draft PR #8825 **closed unmerged** 2026-12-04 21:56Z; **no Dilithium code**) · **UK** = `xrplf/uov-validator-keys` @51bb9fa386 (576f030537 + 51 commits; PR #8826 closed unmerged) · **AN** = `xrplf/alphanet-quantum-uov` @69ab2cd898 (rebuilt: 576f030537 + merge of `xrplf/quantum`@d3b91dc310 + 5 AN commits, **renumbered**, see section H) · **JS** = XRPLF/xrpl.js `xrplf/uov` @5feb115f75 (unchanged; draft PR #3641 still open) · **JSAN** = xrpl.js `xrplf/alphanet-quantum-uov` @cfd6d692ab (JS + 13 commits: Dilithium and AN's UOV numbers; read 17:57:43Z) · **PQOV** = pqov/pqov @fac2ec1fe6 (the commit rippled pins; pqov `main` is now 7409e038d2, see A). Old pins (2026-12-04): U 7e8166c5b1, UK 925e2ce6fe, AN 09586011b2. 576f030537 is the U head of 2026-12-04 21:58Z; its non-test tree equals U's 818c7e4 (`git diff 576f030 818c7e4`, empty). All HEADs verified after checkout. Evidence clones: `research/evidence/uov-src/{U,UK,AN,JS,JSAN,PQOV}`. Line numbers are against these commits. Unless marked AN, every number below is U's.

## Changes since 2026-12-05 (12-05 pins → 12-08 heads) — new 2026-12-08
**In one paragraph.** AlphaNet now runs the 12-05 AN UOV code unchanged, inside a composed build that also carries Falcon (section C, H; `research/alphanet-build-plan.md`). XRPLF's develop-track UOV branch was rebuilt a third time. It keeps every byte of the cryptography (forms, sizes, key id, key hash, seed, signed messages, pqov pin), but it **renames the transaction, the ledger entry, five fields and the result code**, adds two fields to the `Manifest` entry, moves the `PQKeySet` fee to Q's formula, joins the key-algorithm table, and drops `[validator_ephemeral_key_type]`. Its wire numbers are still the develop ones (96 / 0x0092 / `'k'`), not AlphaNet's (242 / 0x0214 / `'8'`).

### What each ref became
| Ref | Commits / group | What changed | Bytes or rules? |
|---|---|---|---|
| U8 | rebuilt: develop @d91e7475bc + 2 key-table commits (1b3ca2023f, 0f34dcbcf7, from `xrplf/validator-algorithms`) + 9 on-chain manifest commits shared with Q (05eb5cb1b6 … 676bf98da9) + **2 UOV commits** + 1 test (`gh api compare develop...xrplf/uov`: 14 ahead) | The 43 UOV commits of the 12-05 pin are squashed into 64b1b2c5c5 (Richard Holland's port of Xahau #892, his authorship) and b63df323d1 "Adapt the UOV port to develop, with UOV keys under QuantumUOV". 666fc1d9d2 adds tests. | See the rows below. |
| U8 | 64b1b2c5c5, b63df323d1 | **Renames** (same numbers): `PQKeySet` → **`PublicKeySet`** (`ttPUBLIC_KEY_SET`); `PQPublicKey` entry → **`PublishedKey`** (`ltPUBLISHED_KEY`, RPC `published_key`); fields `PQPublicKeyType` → `PublicKeyType`, `PQKeyID` → `KeyID`, `PQPublicKeyData` → `PublicKeyData`, `PQPublicKey` → **`KeyForm`**, `PQKeySignature` → `KeySignature`; `terNO_PQ_KEY` → **`terNO_PUBLISHED_KEY`** (`transactions.macro:1090-1096@U8`; `ledger_entries.macro:673-680@U8`; `sfields.macro:33, 174, 340-342@U8`; `TER.h:243@U8`). Code moved from `PQPublicKey.{h,cpp}` (namespace `pq`) to `UOVKey.{h,cpp}` and `detail/UOVAlgorithm.cpp` (namespace `uov`); `pq::KeyType` → `uov::ParameterSet`. | **JSON names and one TER value** change; field IDs and type codes do not. |
| U8 | TER | `terINSUF_RESERVE` (from the on-chain manifest base) is inserted before it, so **`terNO_PUBLISHED_KEY` = −80** (12-05 U: `terNO_PQ_KEY` = −81). Same value and position as Q's `terNO_PQ_KEY` (computed by counting the enum; `TER.h:241-243@U8`). | **Wire value.** |
| U8 | Manifest entry | The entry's `PublicKey` / `SigningPubKey` now hold the **33-byte `F2` reference** of a UOV key; the 46,593-byte key forms move to two new fields **`MasterKeyForm` (VL 54, `70 36`)** and **`SigningKeyForm` (VL 55, `70 37`)**, both `kSmdNever` (never in metadata) (`ledger_entries.macro:643-661@U8`; `SetManifest.cpp:443-516@U8`). From the shared base: `OwnerNode`, one owner reserve per copy, no `Version` (as Q, `catchup-2026-12-07-review.md` answer 4). | **Ledger bytes** (F4). |
| U8 | SetManifest | From the shared base (as Q): the envelope carries the account's current `Sequence`, not consumed (1b640862c5); each copy is in the owner directory and holds an owner reserve (`terINSUF_RESERVE`); `AccountDelete` deletes the copies unless the manifest is a revocation (8f4dc339d4); a ledger copy beats an older gossip manifest (`applyGossip`, `Manifest.cpp:705@U8`). UOV-specific rules unchanged: any key form needs QuantumUOV (`SetManifest.cpp:225-226@U8`); envelope before QuantumUOV is SigBad, not cached (`:136-160`); `Account` = `calcAccountID(F2 ref)` for a UOV master (`:119-131, 175`). | **Envelope and state bytes.** |
| U8 | PublicKeySet fee | **base + ⌊base × len(`KeyForm`) / 10⌋** (`PublicKeySet.cpp:36, 48-60@U8`), Q's formula. 12-05 U and AN/AUF: base + 1 drop per byte. Equal at a 10-drop base (10 + 46,593 drops); they differ at any other base. | **Fee.** |
| U8 | key table | Joins `xrplf/validator-algorithms`: `KEY_ALGORITHM(UOV, 4, "uov", 33, (0xF2), 135, 135, ValidatorMaster \| ValidatorSigning \| PublisherKey, &featureQuantumUOV)` (`key_algorithms.macro:54-63@U8`). The row is the **33-byte `F2` reference**, with **no `Account` role**: the 21-byte `F1` stays outside the table, through `isSigningKey` / `signingKeyAccountID` (`PublicKey.h:300-324@U8`). | Rules only. |
| U8 | validator config | **`[validator_ephemeral_key_type]` is gone.** A token's secret is read as a 32-byte UOV seed when the token's manifest has a UOV signing key form (`ValidatorKeys.cpp:76-87@U8`). | Config. |
| U8 | unchanged | Forms and sizes (`UOVKey.h:22-24, 58@U8`); key id = RIPEMD-160(SHA-256(key form)) (`UOVKey.cpp:315-330@U8`); key hash (`:334-337`); seed = SHA-512-half(family-seed entropy) (`:564-566`); validations and proposals sign the 32-byte signing hash (`STValidation.cpp:133-141@U8`; `RCLCxPeerPos.cpp:43-52@U8`; `ValidatorKeys.cpp:44-52@U8`); `KeySignature` over `SMT\0`‖fields‖`Account` (`PublicKeySet.cpp:117-127@U8`); pqov pin fac2ec1 (`pqov.cmake` differs only in a comment). The 3 vectors are unchanged (26 of 26 hex strings; `src/tests/libxrpl/helpers/UOVVectors.h@U8`), plus one new wallet vector (L). The 12-05 U's last fixes are kept: signing waits for QuantumUOV in the validated ledger (`RCLConsensus.cpp:1002-1017@U8`), peer transactions resolve `F1` against the **last validated** ledger (`PeerImp.cpp:3184-3189@U8`; Q uses the open ledger), `uovMastersTrusted`, `readManifestsBelowQuorum` (`LedgerMaster.cpp:968, 1032@U8`), no `Kept` lists, `ManifestLookup`. | No. |
| U8 | amendments | `QuantumUOV` (Supported::Yes) and `OnChainManifests` (**Supported::No**) (`features.macro:18-19@U8`). Q has `OnChainManifests` **Supported::Yes** (`features.macro:19@Q`). | No bytes. |
| U8 | PR | #8825 is **open again** (draft, head = 666fc1d9d2, updated 2026-12-07). Its body still says `PQKeySet` / `PQPublicKey`, which the code renamed. #8815 (Quantum), #8835 (on-chain manifests) and #8838 (key table) are open too. | n/a |
| AN8 | rebuilt: Q@603812cea2 (before Q's own `PQKeySet` and references) + the 12 on-chain manifest commits of 12-05 + the whole 12-05 U series **including** cdaef29, a5f71f4, 2f76e67, d8d4628, 36ff085, 1166ef1 (as 1166ef1520 … a4c756a4e2) + the key-table merge + renumbering + `[manifest_gossip]` + 1d9ba0e7d4 | AN8 caught up with U's peer rules (section G). 1d9ba0e7d4 checks post-quantum signatures from cluster peers and skips UOV list manifests. Same AN numbers (`definitions` checked: 242 / 0x0214 / `'8'` / 245-247, 254 / −1). **Not deployed.** | Rules only. |
| AUF | AN @69ab2cd898 + 4 Falcon commits (19688fa3ce, 5198c942c7, 5e8690e7f4, 8b755aec22) | The Falcon commits only add a `falcon` argument beside `quantum` and `uov` (`manifestKeysEnabled`, `validatorMasterKeyEnabled`, `maxListedValidatorManifestBytes`) and a Falcon manifest bound of 3,278 B (`Manifest.h:278@AUF`). No UOV rule, byte or number changed (`diff -r` of the two trees, UOV lines only). | No. AUF's UOV = AN's UOV. |
| ALPHA | b001f58c7a (develop, 2026-11-04) + 25 branch merges (AUF is the 17th, dd2b5e9209) + 17 fix commits | All core UOV files are **byte-identical** to AUF: `PQPublicKey.{h,cpp}`, `pqov.h`, `pqov.cmake`, `PQKeySet.{h,cpp}`, `PQKeyLedger`, `SetManifest`, `Manifest`, `ManifestLookup`, `PeerImp`, `OverlayImpl`, `RCLConsensus`, `RCLCxPeerPos`, `STValidation`, `Sign`, `AccountID`, `apply`, `Handshake`, `ValidatorKeys`, `WalletPropose`, `ValidationCreate`, `Submit`, `LedgerMaster`, `AmendmentTable` (`cmp`). The PQ-touching files that differ add P-256 / Passkey, firewall and other features, or move `AccountDelete`'s deleters to `DeleteUtils.cpp` (the `ltPQ_PUBLIC_KEY` deleter and the `sfManifestID` guard are kept, `DeleteUtils.cpp:204-212, 271-272@ALPHA`; `AccountDelete.cpp:100-102@ALPHA`). | No UOV change. |
| UK | unchanged @51bb9fa386 | Now 99 ahead / 22 behind U8 (`gh api compare`). Its tool still tells operators to set `[validator_ephemeral_key_type] uov`, which U8 no longer reads; its token format (`{"validation_secret_key": hex32, "manifest": …}`) is what U8 reads. | No. |
| JS, JSAN | unchanged | JS now lags U8: old names (`PQKeySet`, `PQPublicKey`, …) and `terNO_PQ_KEY` = −81. JSAN's UOV numbers equal AlphaNet's live `server_definitions` (H). | JS: names and one TER value. |

### Did XRPLF unify UOV with the Dilithium branch's key-algorithm table? — new 2026-12-08
**Partly: the table yes, the key forms no.**
- **The table.** U8 has `key_algorithms.macro` with a UOV row (above). AN8 has both a Dilithium row and the UOV row (`key_algorithms.macro@AN8`: secp256k1 0, Ed25519 1, Dilithium 3 (1312 B, no header, sig 2420), UOV 4 (33 B, `F2`, sig 135)). AUF and ALPHA, which AlphaNet runs, predate the table: they use the older per-site checks.
- **The type byte.** Consistent across branches: UOV = `0x01` (`uov::ParameterSet::UovIp`, `UOVKey.h:58@U8`; `pq::KeyType::UovIp`, `PQPublicKey.h:80@AUF`), ML-DSA-44 = `0x02` (`ParameterSet::MlDsa44`, `PQPublicKey.h:52@Q`), and Q reserves `0x01` for UOV. No branch reuses a value.
- **Not unified:**
  - No branch carries both key-form schemes. U8 has no ML-DSA-44 code; Q has no UOV; AN8/AUF/ALPHA have UOV key forms but ML-DSA-44 only as raw 1312-byte keys (their Quantum code is from Q@603812cea2 or @d3b91dc310, before Q's `F0 02`).
  - **Key id differs**: UOV hashes the key form `F0 01`‖key (`UOVKey.cpp:315-330@U8`); Q hashes the raw 1312 bytes (`PQPublicKey.cpp:67-75@Q`), so an ML-DSA-44 key id is the account ID of the raw key and a UOV key id is not.
  - **Same numbers, different meanings**: tx 96, entry 0x0092, namespace `'k'`, field nths 23 / 5 / 51-53 and result −80 are `PublicKeySet` / `PublishedKey` / `terNO_PUBLISHED_KEY` under QuantumUOV in U8, and `PQKeySet` / `PQPublicKey` / `terNO_PQ_KEY` under Quantum in Q. The two cannot both merge as they stand.
  - `F2` is a validator identity (lists, `[validators]`, NegativeUNL) for UOV, but not for ML-DSA-44 in Q, where it is an optional shorthand in proposals and validations only.
  - The `Manifest` entry differs: U8 stores `F2` + key form in fields 54/55; Q stores the full 1312-byte key in `PublicKey`.

## Changes since 2026-12-04 (old pins → new heads)
U and UK were rebuilt (force-pushed). U's old 28 commits are all "behind" in `gh api compare 7e8166c5b1...1166ef1520` (65 ahead, 28 behind, same merge base 7057cff334). So I compared by content (`git diff 7e8166c5b1 1166ef1520 -- <paths>`) and by `git range-diff 7057cff334..7e8166c5b1 cc887d12fc..c021a03`.

| Ref | Commits / group | What changed | Bytes or rules? |
|---|---|---|---|
| U | develop, 8 (0ffdb04..3f571b9) | Secret origin in json::Value, build, CI, tests. | No. |
| U | `xrplf/onchain-manifests` base, 14 (7f4a4ed..cc887d1; closed PR #8835) | Adds OnChainManifests (**Supported::No**), `SetManifest` (tx 97), `ltMANIFEST` (0x004D), keylet 'M', `sfManifest`, `sfManifestID`, a `networkID` argument to `checkValidity`. | New tx, entry and fields, none of them UOV's. See `rippled-onchain-manifests-spec.md`. |
| U | the old 28 UOV commits, rebased (70d30b4..c021a03) | range-diff: 21 identical, 7 differ only to fit the base (networkID argument, SetManifest guards, feature order, includes). These files are byte-identical to the old pin: `pqov.cmake`, `PQPublicKey.{h,cpp}`, `pqov.h`, `KeyType.h`, `PublicKey.{h,cpp}`, `AccountID.cpp`, `SecretKey.cpp`, `STTx.{h,cpp}`, `Sign.cpp`, `PQKeySet.cpp`, `PQPublicKeyInvariant.cpp`, `STValidation.cpp`, `RCLCxPeerPos.{h,cpp}`, `Handshake.cpp`, `ValidatorKeys.cpp`, `WalletPropose.cpp`, `ValidationCreate.cpp`, `PQKeyLedger.cpp`, `Ledger.cpp`, `Change.cpp`. | No. Forms, sizes, hashes, signing payloads, PQKeySet fee and reserve, and U numbering are unchanged. |
| U | 15a2db9 | A `SetManifest` may carry UOV key forms, under QuantumUOV (F4). | **Rules and a new place for UOV bytes** (ledger). |
| U | ee209ac, e9071da | A validator's `F2` reference can now resolve from the last validated ledger, in a job (F4). | **Rule** (resolution). |
| U | cdaef29 | A UOV validator key signs only while QuantumUOV is in the **last validated** ledger (was: the previous ledger). UOV manifests and `F2` squelches are sent only then. | **Rule** (gating, sending). |
| U | a5f71f4 | A peer that relays an `F1`-signed tx before QuantumUOV is charged `kFeeUselessData` (was `kFeeInvalidSignature`); the tx is not marked BAD. | Peer charge only. |
| U | 2f76e67 | Receive gates removed: `F2` validations, proposals, squelches and UOV manifests are accepted from peers in every amendment state. Manifests from peers ≤ 96,000 B and TMManifests ≤ 32 MiB in every state. Trust of an `F2` master: QuantumUOV validated **or no ledger validated yet**. | **Rules** (gating, bounds). |
| U | d8d4628 | Lists are parsed without rules. The `Kept` disposition is gone: a UOV publisher's list applies when received. | **Rule** (lists). |
| U | 36ff085 | A stored manifest is applied from a ledger only if its master key is the key it is stored under. | Rule (safety). |
| U | 1166ef1 | Below quorum, with the last validated ledger ≥ 1 min old or absent, trusted manifests are read from an acquired, unvalidated ledger. | **Rule** (bootstrap). |
| U | 3ec34c4, 9192f10, a466d13, b5e3bda, 818c7e4, 4776d84 | Tests, levelization, comments. 818c7e4 drops a private repository name from the vector comment. | No. |
| UK | rebuilt on 576f030537 (+51) | `src/tools` is byte-identical to the old pin (`git diff 925e2ce6fe 51bb9fa -- src/tools`, empty). Its `makeManifest*` helpers are identical except one include. It lacks U's last 7 commits (4776d84..1166ef1). | No. |
| AN | develop 8 + on-chain base 12 (7f4a4ed..089c679) | As in U, then renumbered by 95ac353. | See H. |
| AN | 36 UOV commits (88b450d..576f030) | U's series up to 576f030537: includes 15a2db9/ee209ac/e9071da's equivalents (3f1762b, 99bc450, ac524eb), **not** cdaef29, a5f71f4, 2f76e67, d8d4628, 36ff085, 1166ef1. | As U rows above; AN keeps the **older gating** (section G). |
| AN | 28 Dilithium commits from `xrplf/quantum` (3 merges), merged by 2fd761d | Dilithium fixes. One touches UOV: 924c554d0c filters wallet-DB manifests by `enabledPublicKeyType(key, rules)`, which refuses UOV (section C). | No UOV bytes. One UOV side effect (C). |
| AN | d6daf07, 88cffc2 | QuantumUOV test suite; clang-tidy style. | No. |
| AN | 0ee76b2 | Renumber UOV: the same numbers as the old AN pin; only lines moved. | Same bytes as the old AN. |
| AN | 95ac353 | Renumber OnChainManifests: tx 253, entry 0x021A, keylet '&', `sfManifestID` 239, `sfManifest` 240, tel/tef codes pinned. | **Wire numbers** (AN only; H). |
| AN | 69ab2cd | `[manifest_gossip] 0` drops every received TMManifests (no apply, no relay). | Local config rule; no bytes. |
| JS | none | Unchanged. | No. |
| JSAN | 13 over JS (5feb115..cfd6d69) | Dilithium; UOV codes taken from AN (5f37f9e2fc). | AN numbering for UOV (I). |
| PQOV | rippled pin unchanged | pqov `main` +3 commits (constant-time hardening). | No change to what rippled builds. |

## A. Which UOV: OV-Ip, pkc variant, pqov round 3, randomized signing
- `cmake/deps/pqov.cmake:11-17@U`: FetchContent `pqov/pqov` @fac2ec1fe6d8ea508eab4b98eb5341e1eed930a4, sources only. The comment calls it "the pqov round 3 code whose OV-Ip pkc sizes and known-answer digest the UOV specification uses" (`:5-6`). **No patches.** The only change is a `.clang-tidy` file written into the fetched tree (`:22`). UK and AN pin the same commit (`pqov.cmake:14@UK`, `@AN`).
- pqov `main` moved to 7409e038d2 (2026-12-02). The 3 commits hide GF bit masks from the optimizer, add a volatile value barrier in `gf16.h`, and add `src/gf16.c` (`gh api repos/pqov/pqov/compare/fac2ec1…7409e03`). rippled does not use them. Inference, not checked: they are side-channel hardening and should not change outputs. I ran no KATs (no builds).
- Defines `_OV256_119_45 _OV_PKC` = "PARAM=3 VARIANT=2" (`pqov.cmake:26-28@U`). So it is **OV-Ip, GF(256), n=119, m=45, pkc** (compressed public key, uncompressed secret key). Not classic, not pkc+skc. Builds `ref` always, plus `avx2` (x86-64: `_BLAS_AVX2_ _MUL_WITH_MULTAB_`, `:121-147`) or `neon` (AArch64, `:73-117`). `PQPublicKey.cpp:75-118@U` picks one at first use with `__builtin_cpu_supports`. `_4ROUND_AES_` is not defined (`src/params.h:13@PQOV` commented out), so the PRNG is full AES-128-CTR.
- Hash = SHAKE256 and randomness = OpenSSL. `src/config.h:50-56@PQOV` defaults to `_UTILS_OPENSSL_`. `utils/utils_hash.c:15-26@PQOV` uses `EVP_shake256`. `utils/utils_randombytes.c:25-31@PQOV` uses `RAND_bytes`. rippled supplies no `randombytes()` of its own (none in U's sources).
- **Sizes confirmed** (`PQPublicKey.cpp:51-53@U`; `detail/pqov.h:9-11@U`; formulas `src/params.h:84-128@PQOV`):
  - compressed public key (cpk) = 16-byte pk_seed + P3 (45 × 1035) = **46,591 bytes**.
  - expanded public key = **321,300**. Expanded secret key = **278,087**. Stored secret = the **32-byte seed** (`kSeedBytes`, `PQPublicKey.h:96@U`).
  - signature = 119-byte w + 16-byte salt = **135 bytes** (`kSignatureBytes`, `PQPublicKey.h:101@U`). It is pqov's raw `ov_sign` output, not `crypto_sign` (no message appended).
  - So "46,591-byte key, 135-byte signature" is **correct**. On the wire the key travels as a 46,593-byte "key form" (section B).
- **Randomized signing.** `ov_sign_core` draws a 16-byte salt from `randombytes` (`src/ov.c:100-101@PQOV`). Target = SHAKE256(M‖salt), 45 bytes (`:115-119`). Vinegar = SHAKE256(M‖salt‖sk_seed‖ctr), 74 bytes, with ctr = 0..255 and at most 256 tries (`:121-131, 24`). Signature = w ‖ salt (`:185-186`). With the salt fixed, the signature is deterministic. JS proves this: `signWithSalt` reproduces pqov's signatures byte for byte (`ripple-keypairs/test/uov.test.ts:61-68@JS`).
- Verify: `expand_pk(cpk)`, then `ov_verify` recomputes SHAKE256(M‖salt) (`src/ov.c:200-227@PQOV`). rippled requires `sig.size()==135` before calling it (`PQPublicKey.cpp:525, 562@U`).
- Keygen from a 32-byte sk_seed: SHAKE256(sk_seed) → 16-byte pk_seed ‖ O (74×45 bytes). P1 and P2 = AES-128-CTR(key=pk_seed, nonce 0). cpk = pk_seed ‖ P3 (`src/ov_keypair.c:170-195@PQOV`).
- Message passed to UOV: whatever the call site gives (raw bytes or a 32-byte digest, section E). There is no context string and no extra hashing by rippled.
- **12-08:** the pin is still fac2ec1 in U8, AN8, AUF, AUFS and ALPHA (`pqov.cmake:13-14`; U8's file differs only in a comment naming `UOVAlgorithm.cpp`). U8 moved the run-time choice to `detail/UOVAlgorithm.cpp:36-44@U8`: the AVX2 variant only when the CPU reports both AVX2 and AES. Every variant gives the same bytes: pqov's `SHA256SUMS` has one Ip-pkc digest (`cf1de4ef…f592`) shared by all implementations, and xrpld's own test `portable_matches_simd` compares them (`UOVKey.cpp:799@U8` test; `UOV.cpp:566@AUF`). Rust consequences in section M.
- **12-08, Xahau:** the UOV author's own branch (Xahau/xahaud #892) now fetches pqov **7409e03** (pqov `main`) through a Conan recipe (1a79bedddd, 2026-12-08), not fac2ec1. The 3 commits between them are side-channel hardening (A above); inference, not checked: same outputs.

## B. Key forms, KeyType and recognition
- Three byte forms (`PQPublicKey.h:39-57, 62-91@U`):
  | Form | Bytes | Layout |
  |---|---|---|
  | key form ("inline") | 46,593 | `F0` ‖ type `01` ‖ 46,591-byte cpk |
  | account reference | 21 | `F1` ‖ key id (20) |
  | validator reference | 33 | `F2` ‖ key hash (32) |
- Type byte `pq::KeyType::UovIp = 0x01` is the only value. "Values are never reused: a parameter change is a new type" (`PQPublicKey.h:74-81@U`).
- key id = **RIPEMD-160(SHA-256(key form))**, all 46,593 bytes including `F0 01` (`PQPublicKey.cpp:414-421@U`). key hash = **SHA-512-half(key form)** (`:423-427`).
- `xrpl::KeyType::UOV = 4`, string `"uov"` (`KeyType.h:11, 23-24, 38-39@U`). In AN, Dilithium = 3 and UOV = 4 coexist (`KeyType.h@AN`). This value is internal and never on the wire.
- `publicKeyType()` (`PublicKey.cpp:217-238@U`): 33 bytes with `02/03` → secp256k1; `ED` → Ed25519; **`F2` → UOV**. 21 bytes with `F1` → UOV. Anything else → none. **The 46,593-byte key form is not a `PublicKey`** (`UOV.cpp:449-466@U` test). Only `pq::inlineKeyType()` reads it: `F0`, a known type byte, and exactly 2+46,591 bytes (`PQPublicKey.cpp:373-382@U`).
- `PublicKey` stores 33 bytes plus a length, so it holds a 21- or 33-byte reference, never the key (`PublicKey.h@U`; `PublicKey.cpp:200-213@U`).
- `enabledPublicKeyType()` returns none for UOV, so classical-only call sites refuse references (`PublicKey.cpp:240-247@U`). `validatorMasterKeyEnabled(slice, uov)` = classical key, or an `F2` reference while `uov` is true (`:249-252`). Since 2f76e67 most peer-receive callers pass `true` (section G).
- **No Base58 form.** `parseBase58<PublicKey>` refuses UOV forms (`PublicKey.cpp:57-66@U`). Validator keys are written as 66 hex digits by `toNodePublicText`/`parseNodePublicText` (`:37-55`). There are no new token types and no new base58 prefixes.
- `calcAccountID(PublicKey)` of an `F1` reference returns the **key id it carries** (not a hash of the 21 bytes) (`AccountID.cpp:154-155@U`). So a UOV account address = base58 r-address of the key id. An `F2` reference is hashed like any key: RIPEMD-160(SHA-256(33 bytes)) (`AccountID.cpp:149-159@U`). On-chain manifests use that account (F4).
- `calcNodeID` is unchanged. A UOV validator's NodeID = RIPEMD-160(SHA-256(33-byte `F2` reference)) (`PublicKey.cpp:329-336@U`; vectors `UOV.cpp:334-349@U`).
- **12-08:** all of B holds at U8, AUF and ALPHA (forms, prefixes, key id, key hash, `KeyType::UOV = 4`, no Base58). U8 names: `uov::ParameterSet::UovIp`, `uov::calcKeyID`, `uov::calcKeyHash` (`UOVKey.h:57-58@U8`; `UOVKey.cpp:315-337@U8`). Internal `KeyType` values on the AlphaNet line: secp256k1 0, Ed25519 1, **P256 2 (ALPHA only, from `xrplf/p256`)**, Dilithium 3, UOV 4, **Falcon 5** (`KeyType.h:9-14@ALPHA`); AUFS adds Sphincs 6. None is on the wire. Public-key first bytes on AlphaNet: `02`/`03`, `ED`, `F1` (21 B) and `F2` (33 B) for UOV, `09` (897 B) for Falcon, `F6` (65 B) for P-256, and none for a raw 1312-byte ML-DSA-44 key (`publicKeyType`, `PublicKey.cpp:270-296@ALPHA`). No collision with `F0`.

## C. Amendment and interaction with Dilithium
- `XRPL_FEATURE(QuantumUOV, Supported::Yes, VoteBehavior::DefaultNo)` (`features.macro:18@U`). `pq::isEnabled(rules)` gates everything (`PQPublicKey.cpp:322-326@U`). Amendment ID = sha512Half("QuantumUOV") = `B397C96A6B1C48824278F0D850D0A8C28CFDCFB0C6CB1225E29B2853674D542C`. I computed this by the standard naming rule; it is not stated in the code.
- U now also carries `XRPL_FEATURE(OnChainManifests, Supported::No, VoteBehavior::DefaultNo)` from its base (`features.macro:19@U`). UOV does not need it, except for on-chain manifests (F4).
- **U has no `Quantum` amendment and no Dilithium.** The closed PR #8825 body says it was "rebuilt on `develop` with no ML-DSA-44 code" because "mainnet would move from secp256k1 to UOV".
- **AN has all three**: `QuantumUOV` (`features.macro:18@AN`), `OnChainManifests` (`:19@AN`, **Supported::No**) and `Quantum` (`:20@AN`). In AN:
  - Dilithium keys need `Quantum`; UOV forms need `QuantumUOV` (`enabledPublicKeyType(slice, rules)`, `validatorMasterKeyEnabled(slice, quantum, uov)`, `PublicKey.cpp:275-305@AN`).
  - A manifest may pair a classical or Dilithium master with a UOV signing key. A UOV master needs a UOV signing key (`manifestKeysEnabled`, `Manifest.cpp:212-229@AN`).
  - Manifest bounds: 358 B classical, 7,616 B with Quantum, 96,000 B with QuantumUOV (`maxManifestBytes`, `Manifest.cpp:270-275@AN`; constants `Manifest.h:221, 249, 278@AN`).
  - The test `testReplay` (`QuantumUOV_test.cpp:481-589@AN`), "the jtx form of alphanet keeping its chain", keeps the Dilithium **master** and moves only the **signing key** to UOV with manifest sequence 2. The validator stays trusted.
  - **Wallet-DB side effect (AN only).** `getManifests` now applies a stored manifest only if `enabledPublicKeyType(key, rules)` accepts both keys (`Wallet.cpp:82-89@AN`, from `xrplf/quantum` 924c554d0c). That function refuses UOV under every rule set (`PublicKey.cpp:275-281@AN`). So a UOV manifest saved in the wallet DB is not reloaded on restart (`Application.cpp:1329-1342@AN`). U has no such filter. Inference: an unintended effect of the merge. After a restart an AN node learns a UOV validator's manifest only from peers, its own token or the ledger.
  - Node identity (handshake) is never UOV: secp256k1 in U, or secp256k1/Dilithium in AN (`Handshake.cpp:295-299@AN`; U's `Handshake.cpp` is unchanged and still requires secp256k1).
- **12-08, what AlphaNet runs.** AUF and ALPHA declare four amendments: `QuantumFalcon`, `QuantumUOV`, `OnChainManifests` (**Supported::No** in the source) and `Quantum` (`features.macro:18-21@AUF`; `:171-174@ALPHA`). AlphaNet's `feature` RPC (read 2026-12-08 15:13Z) shows all four **enabled and supported**, with these IDs (each equal to SHA-512-half of the name, recomputed): `Quantum` 8BDE7A46…390B, `QuantumUOV` B397C96A…542C, `QuantumFalcon` 8D0892BD662880DCB4ADA5A4B5D42C8CB6773E9C2A88FBBE63CBAC55B8CDA72D, `OnChainManifests` 68348F34…DE7C. **"Supported" is explained by the build, not the code:** the compose manifest of ALPHA's head says `"options":{"force_supported":"ON","renumber":"OFF"}`, and that build step runs `sed -i 's/Supported::No,/Supported::Yes,/g'` on `features.macro` (`.github/workflows/reusable-build-test-config.yml:146-158@ALPHA`). This answers J's last bullet and K1 of `rippled-onchain-manifests-spec.md`.
- **12-08, the AN wallet-DB side effect still applies on AlphaNet**: AUF keeps the filter (`Wallet.cpp:84-85@AUF`) and `enabledPublicKeyType` still refuses UOV (only Falcon lines were added). It does not matter there today: AlphaNet's validators and publisher are Falcon, not UOV (`research/alphanet-build-plan.md` section 1).
- **12-08:** U8 is unchanged on this point: no `Quantum`, no ML-DSA-44 (`features.macro:18-19@U8`).

## D. Seed → keypair
- **Account / wallet_propose / sign:** family seed (16-byte entropy, normal `s…` token, version 0x21, `Seed.cpp` unchanged) → `sk_seed = sha512Half(entropy16)`, i.e. the first 32 bytes of SHA-512 (`seedFromFamilySeed`, `PQPublicKey.cpp:609-613@U`). Then pqov `generate_keypair_pkc(cpk, sk, sk_seed)` → key form `F0 01‖cpk` (`:615-625`).
- `generateKeyPair(KeyType::UOV, seed)` returns (**21-byte account reference**, 32-byte sk_seed as `SecretKey`) (`SecretKey.cpp:366-376@U`). There is no generator and no account index.
- `wallet_propose key_type=uov` returns `public_key` = `public_key_hex` = hex of the `F1` reference, `account_id` = r-address of the key id, and `key_form` = hex of the 46,593 bytes (`WalletPropose.cpp@U`; `API-CHANGELOG.md:38@U`).
- **Validator (validation_create key_type=uov):** same derivation. It returns `validation_public_key` = hex `F2` reference, `validation_private_key` = **hex of the 32-byte sk_seed**, and `key_form` (`ValidationCreate.cpp@U`). There is no base58 NodePrivate for UOV.
- **validator-keys tool (UK) does not use a family seed.** A new UOV secret is **32 random bytes** (`newSecretKey` → `randomSecretKey()`, `SigningKeys.cpp:50-58@UK`). Its comment: "a seed would give only 128 bits".
- JS: same as rippled. `deriveKeypair(entropy)` = `deriveUovKeypair(Sha512.half(entropy))` (`signing-schemes/uov/index.ts:108-110@JS`). A UOV seed is encoded as a secp256k1-style family seed, so `deriveKeypair` **requires `algorithm:'uov'`** (`ripple-keypairs/src/index.ts:85-90, 103-106@JS`).

## E. What is signed on each surface (all raw bytes to `ov_sign`; no context string)
| Surface | Message given to UOV | Key used / named by | Citation @U |
|---|---|---|---|
| Tx single-sign | raw `STX\0` (or role prefix `CPT\0`/`SPN\0` after fixCleanup3_4_0) ‖ fields without signing fields | SigningPubKey = `F1` ref → ledger key form | `STTx.cpp:621-631, 448-495`; `Sign.cpp:54-73` |
| Multisign (incl. Counterparty/Sponsor Signers) | raw `SMT\0`(or role) ‖ fields ‖ signer AccountID | Signer.SigningPubKey = `F1` ref | `STTx.cpp:670-725, 772-793` |
| Batch signers | raw `serializeBatch(...)` ‖ BatchSigner.Account (single) / ‖ signer AccountID (multi) | `F1` ref | `STTx.cpp:640-655, 735-757` |
| **PQKeySignature** | raw `SMT\0` ‖ tx fields without signing fields (excludes TxnSignature, Signers, PQKeySignature) ‖ tx `Account` | the key form in `PQPublicKey` | `PQKeySet.cpp:112-128@U`; `Sign.cpp:133-147` |
| Manifest (both sigs) | raw `MAN\0` ‖ fields without signing fields | key forms carried **in the manifest** | `Manifest.cpp:269-299@U` |
| On-chain manifest (`SetManifest`) | no new signature: the envelope has no account signature; the manifest inside keeps its two `MAN\0` signatures | key forms in `sfManifest` | `SetManifest.h:113-122@U`; F4 |
| Validator-list blob | raw base64-decoded blob | publisher manifest's signing key form | `ValidatorList.cpp:63-75, 1305-1313@U` |
| **Validation** | **32-byte signing hash** (`getSigningHash()`) as M | SigningPubKey = `F2` ref → manifest cache or ledger (F4) | `STValidation.cpp:131-139@U`; `RCLConsensus.cpp:822@U` |
| **Proposal** | **32-byte `proposal.signingHash()`** as M | nodepubkey = `F2` ref → manifest cache or ledger (F4) | `RCLCxPeerPos.cpp:42-52@U`; `RCLConsensus.cpp:249@U` |
| Handshake | **not UOV** (node identity stays classical) | n/a | `Handshake.cpp:295@U` |
| PayChan claim / MessageKey | **refused** for UOV | n/a | `PaymentChannelCreate/Claim.cpp`, `AccountSet.cpp:145@U`; `ChannelAuthorize.cpp`, `ChannelVerify.cpp@U` |
| Domain attestation (UK) | `attestationData()` raw via `signAs` | master key | `Commands.cpp:377-378@UK`; `SigningKeys.cpp:135-146@UK` |

- **Transactions, validations and proposals never carry the key.** Transactions use the 21-byte `F1`. Validations and proposals use the 33-byte `F2`. **Only manifests carry full key forms** (master and/or signing), and since 15a2db9 they can sit **on the ledger** inside `SetManifest` / `ltMANIFEST` (F4). Only `PQKeySet.PQPublicKey` carries an account key form.
- The UOV key form is **not accepted as a SigningPubKey** (`signingKeyAccountID` returns none for it; `preflightCheckSigningKey` → `temBAD_SIGNATURE`; `Transactor.cpp:126-135@U`; test "The UOV key form is not a SigningPubKey", `UOVKey_test.cpp:1459@U`).
- Batch **inner** transactions' signatures are not checked (existing rule); `checkPQKeyReferences` is skipped for them (`Transactor.cpp:1128-1133@U`).
- Proposals: `signature_` buffer raised from 72 to 135 bytes (`RCLCxPeerPos.h@U`). The pre-check requires an `F2` key + exactly 135 bytes, or secp256k1 + 64..72 bytes (`PeerImp.cpp:118-127, 1926@U`). **Changed (2f76e67):** U no longer asks for QuantumUOV here. AN still does (`PeerImp.cpp:119-125@AN`).

## F. The key reference scheme
### F1. Account keys (ledger-resident)
- **New ledger entry** `ltPQ_PUBLIC_KEY = 0x0092`, name `PQPublicKey`, RPC `pq_public_key`. Fields: `PQPublicKeyType` (UInt8, =1), `PQPublicKeyData` (VL, the 46,591-byte cpk, **without** `F0 01`), `Owner`, `OwnerNode`, `PreviousTxnID`, `PreviousTxnLgrSeq` (`ledger_entries.macro:653-668@U`, entry at `:661`).
- **Keylet** = `sha512Half(uint16 'k' = 0x006B ‖ keyID[20])` (`Indexes.cpp:120, 606-609, 133-136@U`). The keyID is RIPEMD-160(SHA-256(`F0 01`‖cpk)).
- **New tx** `ttPQ_KEY_SET = 96`, `PQKeySet`, gated on `featureQuantumUOV`. Fields: `PQPublicKey` (opt), `PQKeyID` (opt), `PQKeySignature` (opt, **not signed**) (`transactions.macro:1085-1096@U`). Not delegable (`protocol_autogen/transactions/PQKeySet.h@U` header comment).
  - Publish: exactly one of `PQPublicKey` / `PQKeyID` (`PQKeySet.cpp:65-70@U`). `PQPublicKey` must be a key form (`:83-88`). Proof of possession: either a 135-byte `PQKeySignature` by that key (`:90-98, 112-128`, else `tefBAD_SIGNATURE`), **or** the tx's own `SigningPubKey` is the `F1` reference of that key (`:100-107`, else `temMALFORMED`). In the second case the publishing tx resolves its own reference from its `PQPublicKey` field (`STTx.cpp:281-296@U`).
  - Already published → `tecDUPLICATE` (`:133-141`).
  - Delete: `PQKeyID` only, `Owner` must be the tx Account (`tecNO_ENTRY` / `tecNO_PERMISSION`, `:143-156`). `AccountDelete` also removes the account's entries (`AccountDelete.cpp@U`).
  - **Fee** = base fee + **1 drop per byte of `PQPublicKey`** (46,593 drops) (`PQKeySet.cpp:50-60@U`; test `UOVKey_test.cpp:531-532@U`). **Reserve** = one owner reserve; OwnerCount +1 (`PQKeySet.cpp:174-202@U`).
  - The publisher (`Owner`) need not be the account that signs with the key. Anyone holding the secret can publish it, and the Owner can delete it later (tests `UOVKey_test.cpp:536-548, 1055-1090@U`).
  - Relay: a publishing PQKeySet is relayed only once applied or queued locally, and at most one per account per open ledger (`NetworkOPs.cpp:1747-1768, 2026-2046@U`).
- Invariant `ValidPQPublicKey`: QuantumUOV is on, the type is known, the data is exactly 46,591 bytes, the entry sits at the keylet of its own key id, and the Owner exists (`PQPublicKeyInvariant.cpp:30-68@U`).
- **How a tx names the key:** `SigningPubKey` (tx, `Signers[]`, `CounterpartySignature`, `SponsorSignature`, `BatchSigners[]`) = `F1‖keyID`. The signer's AccountID = keyID (`signingKeyAccountID`, `PQPublicKey.cpp:402-412@U`). So the account whose address is the keyID uses it as a master key. Any account can use it as `RegularKey = keyID` or in a `SignerList` entry `Account = keyID` (tests `UOVKey_test.cpp:536-548, 917@U`).
- **Resolution, in two stages:**
  1. `checkValidity(router, tx, rules, networkID, pqKeyLedger)` (`apply.cpp:111-230@U`; the `networkID` argument comes from the on-chain manifest base). Before QuantumUOV, any `F1` → `SigBad`, never cached as BAD (`:165-167`; `sigBadIsFinal`, `:232-239`). The screening ledger is **the open ledger** for `submit`/`sign` and local processing (`Submit.cpp:175-180@U`; `NetworkOPs.cpp:1596-1601@U`; `TransactionSign.cpp:746-751@U`), and the **last validated ledger** for peer txs and `submitTransaction` (`PeerImp.cpp:3193-3198@U`; `NetworkOPs.cpp:1452-1457@U`). An unresolved reference is **deferred** (no verdict). A good verdict is cached only if every reference resolved. A bad verdict is cached (`apply.cpp:174-204`).
  2. Preclaim `checkPQKeyReferences` against **the view the tx applies to**. A missing entry → **`terNO_PQ_KEY`** (retry class). A failing signature → `tefBAD_SIGNATURE` (`Transactor.cpp:987-1022@U`). The tx can apply later, once the key is published (test `UOVKey_test.cpp:1055-1090@U`).
- **Peer charge (changed, a5f71f4):** a peer that relays an `F1`-signed tx while this server's validated ledger lacks QuantumUOV is charged `kFeeUselessData`, and the tx is not marked BAD (`PeerImp.cpp:3218-3226@U`). AN still charges `kFeeInvalidSignature` (`PeerImp.cpp:3287-3297@AN`). No bytes change.
- **Untrusted lookup:** the resolved key form must hash to the referenced key id, else "PQ key reference does not match key." (`STTx.cpp:484-487@U`). A wrong reference therefore resolves to nothing (`terNO_PQ_KEY`) or fails verification.
- Caches: a 64-entry LRU of expanded account keys (≈20.6 MB). A key enters only after a good verify (`PQPublicKey.cpp:55-57, 558-585@U`). Caching does not change any bytes.
- `terNO_PQ_KEY` = **-81** in U (append after `terTICKET_RESERVED` = -82; `TER.h:220-241@U`; JS `definitions.json:7186@JS`).
- `ledger_entry {"pq_public_key": <r-address | 40 hex | 42-hex F1 ref>}` (`LedgerEntry.cpp@U`; `API-CHANGELOG.md:32@U`).
- **12-08, AlphaNet (AUF = AN):** everything in F1 holds as written for AN, with AN's numbers (H): `PQKeySet` 242, entry 0x0214, namespace `'8'`, fee = base + 1 drop per byte of `PQPublicKey` (`PQKeySet.cpp:51-60@AUF`), `terNO_PQ_KEY` = −1 (`TER.h:241@AUF`). `PQPublicKeyData` has no `kSmdNever` there (`sfields.macro:340@AUF`), so a publishing `PQKeySet`'s metadata carries the 46,591-byte key in `NewFields` (inference from the flag; U8 and Q mark it `kSmdNever`). Only UOV key forms (type `01`) can be published there: AUF has no ML-DSA-44 key form (`PQPublicKey.h:79-80@AUF`), so an ML-DSA-44 account on AlphaNet signs with its raw 1312-byte key only.
- **12-08, U8 (develop track):** the same rules under new names (`PublicKeySet.cpp:48-200@U8`): exactly one of `KeyForm` / `KeyID`; `KeySignature` only with `KeyForm` and exactly 135 bytes; without it the transaction's `SigningPubKey` must be the `F1` of the published key; for a Batch inner `PublicKeySet` the `KeySignature` is verified in `preflightSigValidated` (`:117-133`); `tecDUPLICATE` / `tecNO_ENTRY` / `tecNO_PERMISSION`; one owner reserve; owner directory; sponsorable (`addSponsorToLedgerEntry`). **Fee changed** to base + ⌊base × len / 10⌋ (`:36, 48-60`). Missing entry → `terNO_PUBLISHED_KEY` (−80) (`Transactor.cpp:1006@U8`). RPC `ledger_entry {"published_key": …}` (`API-CHANGELOG.md@U8`, "Additions in 3.6.0").

### F2. Validator and publisher keys (manifest-resident)
- A manifest's `sfPublicKey` / `sfSigningPubKey` may hold a **46,593-byte key form**. It is parsed to `PublicKey` = `F2‖sha512Half(form)`, and the form is kept in `masterKeyForm` / `signingKeyForm` (`Manifest.cpp:67-85, 131-199@U`; `Manifest.h:110-123@U`).
- Size limits: `kMaxClassicalManifestBytes = 358` (`Manifest.h:229@U`); `kMaxManifestBytes = 96,000` (largest real one, UOV master + UOV signing = 93,608) (`Manifest.h:231-252@U`).
  - **Changed (2f76e67):** a manifest from a peer is now held to 96,000 **with and without** QuantumUOV (`OverlayImpl.cpp:703@U`; `Manifest.h:248-251@U`). TMManifests are received up to **32 MiB in every state** (`ProtocolMessage.h:379-385@U`; `Message.h:40@U`) and split into messages of ≤ 32 MiB (`OverlayImpl.cpp:106-122@U`).
  - `maxManifestBytes(rules)` (358 without QuantumUOV, 96,000 with; `Manifest.cpp:229-233@U`) now bounds only `SetManifest` (`SetManifest.cpp:245@U`).
  - AN keeps the old rule: peer manifests bounded by `maxManifestBytes(validated rules)` (`OverlayImpl.cpp:711-714@AN`), and develop's TMManifests bound until QuantumUOV (`PeerImp.cpp:236-245@AN`).
- A peer resolves a validation's or proposal's `F2` reference through `PeerImp::validatorKeyForm` (`PeerImp.cpp:2039-2056@U`; used at `:1950` and `:2541`):
  1. **cache:** `ManifestCache::getSigningKeyForm`: signing key → master key → current manifest's `signingKeyForm` (`Manifest.cpp:421-435@U`);
  2. **ledger (new, ee209ac/e9071da):** on a miss, `ManifestLookup` schedules a read of the trusted validators' `ltMANIFEST` copies in the last validated ledger. The message that missed is dropped. Details in F4.
- `F2` references appear as validator identities in `[validators]`, `[validator_list_keys]` (66 hex), list blobs `validation_public_key`, NegativeUNL, `UNLModify`, `TMSquelch`, and now the `ltMANIFEST` keylets (`ValidatorList.cpp:200, 1179, 1728@U`; `Ledger.cpp:710-747@U`; `Change.cpp:325@U`; `PeerImp.cpp:2959@U`; `SetManifest.cpp:386-391, 425-428@U`).
- **Why 21 vs 33:** the code gives no rationale. It only shows that 33 = `PublicKey::kSize` ("Size of a secp256k1 or Ed25519 public key, and of a uov validator reference", `PublicKey.h@U`) and 21 = 1 + `AccountID::kBytes` (`PQPublicKey.h:86@U`). (Inference, not code: `F1` makes the signer's AccountID equal the key id, and `F2` fits every 33-byte validator-key slot, now including the manifest keylet.)

### F3. New SFields (U numbering; field-ID bytes computed by the standard rule)
| Field | Type (code) | nth | Field ID bytes | Signing |
|---|---|---|---|---|
| PQPublicKeyType | UINT8 (16) | 23 | `00 10 17` | yes |
| PQKeyID | UINT160 (17) | 5 | `05 11` | yes |
| PQPublicKeyData | VL (7) | 51 | `70 33` | yes |
| PQPublicKey | VL (7) | 52 | `70 34` | yes |
| PQKeySignature | VL (7) | 53 | `70 35` | **no** (`kNotSigning`) |
(`sfields.macro:33, 174, 340-342@U`.) VL length prefixes: 46,593 → `F1 85 40`; 46,591 → `F1 85 3E`; 135 → `87`; 21 → `15`; 33 → `21`.

**12-08, U8 names** (`sfields.macro:33, 174, 340-344@U8`); field IDs as above unless new:

| U8 field | 12-05 U name | Type (code) | nth | Field ID bytes | Signing / metadata |
|---|---|---|---|---|---|
| PublicKeyType | PQPublicKeyType | UINT8 (16) | 23 | `00 10 17` | yes |
| KeyID | PQKeyID | UINT160 (17) | 5 | `05 11` | yes |
| PublicKeyData | PQPublicKeyData | VL (7) | 51 | `70 33` | yes; **never in metadata** (`kSmdNever`, new in U8) |
| KeyForm | PQPublicKey | VL (7) | 52 | `70 34` | yes |
| KeySignature | PQKeySignature | VL (7) | 53 | `70 35` | **no** |
| **MasterKeyForm** (new) | — | VL (7) | 54 | `70 36` | yes; never in metadata |
| **SigningKeyForm** (new) | — | VL (7) | 55 | `70 37` | yes; never in metadata |

AlphaNet's live names and numbers are AN's (H), not these.

### F4. UOV in on-chain manifests (U and AN)
Only how UOV uses them. Envelope, fee rule, replay, deletion, `publishNewerManifests` and the lookup's full rule list are in `rippled-onchain-manifests-spec.md` (C2-C7, D, E1-E6).
- **Which keys go on the ledger.** A `SetManifest`'s `sfManifest` object may hold a UOV key form as `sfPublicKey` (UOV master), as `sfSigningPubKey` (UOV signing key), or both, with 135-byte UOV signatures. Rules (`SetManifest.cpp@U`, byte-identical in AN):
  - Any key form without QuantumUOV → `temDISABLED` (`:236-241`). Checked before parsing.
  - Parsed within `maxManifestBytes(rules)` = 96,000 under QuantumUOV (`:245`).
  - A UOV master needs a UOV signing key (`validatorKeysEnabled`, `:255-259`; `Manifest.cpp:208-221@U`).
  - Before QuantumUOV such an envelope is `SigBad`, but it is not cached as BAD and its relaying peer is not charged, since it can verify later (`isSetManifestBeforeActivation`, `SetManifest.cpp:135-158@U`; `apply.cpp:137-138@U`; `PeerImp.cpp:3206-3216@U`).
- **How a UOV key is named on the ledger.** By its 33-byte `F2` reference, as `deserializeManifest` names it (`manifestMasterKey`, `SetManifest.cpp:103-118@U`).
  - The envelope's `Account` for a UOV master = `calcAccountID(F2 ref)` = RIPEMD-160(SHA-256(33 bytes)) (`SetManifest.cpp:171@U`; `AccountID.cpp:149-159@U`). That is the same 20 bytes as the validator's NodeID (section B; inference from the two formulas). That account must exist and pays the fee (`SetManifest.cpp:283-286@U`).
  - Keylets: `keylet::manifest(pk)` = sha512Half(uint16 ns ‖ 33-byte pk) (`Indexes.cpp:600-603@U`), once for the master and once for the signing key (`SetManifest.cpp:386-391, 425-428@U`). For a UOV key, pk is the `F2` reference. ns = `'M'` (0x004D) in U, `'&'` (0x0026) in AN (`Indexes.cpp:119@U`, `@AN`).
  - Both copies hold the **full key forms** and both signatures, so a reader can rebuild and verify the manifest (`ledger_entries.macro:633-650@U`; `manifestFromLedgerEntry`, `Manifest.cpp:496-517@U`, which parses at 96,000).
- **Sizes** (computed from the field table at `Manifest.h:231-252@U`; the on-chain spec's C4 table agrees):
  | Manifest | Bytes (no Version, no Domain) | Fee at a 10-drop reference |
  |---|---|---|
  | secp256k1 master + UOV signing | 46,847-46,849 (master signature 70-72 B) | 4,685,700-4,685,900 drops |
  | Ed25519 master + UOV signing | 46,841 | 4,685,100 drops |
  | UOV master + UOV signing | 93,474 (93,608 with Version and a 128-byte Domain) | 9,348,400 drops |
  - Fee = reference fee × (100 + 10 × manifest bytes) (`canonicalSetManifestFee`, `SetManifest.cpp:184-212@U`). No reserve.
  - Each `ltMANIFEST` copy adds about 102 bytes (LedgerEntryType, Flags, Account, ManifestID, PreviousTxnID, PreviousTxnLgrSeq; computed). A current manifest is stored twice. So one secp256k1-master/UOV-signing validator uses about 94 KB of ledger state, and 6 of them about 563 KB (computed).
- **Does a validator's 33-byte reference resolve through a ledger-resident manifest? Yes, in U and in AN, but only for trusted validators and never on the message that missed.**
  - Path: `PeerImp::validatorKeyForm` (`PeerImp.cpp:2039-2056@U`; `:2086-2103@AN`) tries the cache, then `ManifestLookup::keyFromLedger` (`ManifestLookup.cpp:34-96`, byte-identical in U and AN; on-chain spec E5, which says "AN only", but U has the same file).
  - Conditions: the last validated ledger enables **both OnChainManifests and QuantumUOV** (`ManifestLookup.cpp:51-53`). A job (at most one per validated ledger) reads `keylet::manifest(masterKey)` of **trusted masters only**, never the `F2` signing keylet (`:125-136`). It refuses a copy whose stored master is not the keylet's key; for a UOV master, sha512Half(key form) must equal the `F2` reference (`:166-173`). It then applies the manifest Uncapped, which verifies both 135-byte signatures (`:182-191`). The message that missed is dropped uncharged; a later one verifies.
  - Each round also applies the trusted masters' copies from the previous ledger (`NetworkOPs.cpp:2433-2445@U`; `:2434-2445@AN`; on-chain spec E2). U only (36ff085): a copy is applied only if its master is the key asked for (`Manifest.cpp:538@U`).
  - **U only (1166ef1), cold start:** when a ledger has too few trusted validations and the last validated ledger is ≥ 1 min old or absent, a job applies the trusted manifests from that acquired, unvalidated ledger (`LedgerMaster.cpp:969-989, 1024@U`). The code says why: a server with no manifest for a validator cannot count its `F2` validations, so it validates nothing (`LedgerMaster.h:825-840@U`). AN lacks this. There a node with no cached UOV manifest reads the ledger only at round start, from its own previous ledger (previous bullet), or through the lookup once a ledger is validated (on-chain spec E5, "Bootstrap gap"). Inference: an AN node whose previous ledger predates the SetManifest, and whose peers' gossip is off, can stall until one of those paths catches up.
  - Not reached for UOV: the open-ledger read at the **signing** keylet in `handleNewValidation` (`RCLValidations.cpp:176-181@U`; on-chain spec E4). PeerImp drops an `F2` validation with no known key form before that point (inference from code order).
  - On AN, lists carry no UOV validator manifests (`Manifest.h:280-294@AN`). With `[manifest_gossip] 0` (`OverlayImpl.cpp:687-693@AN`; `cfg/xrpld-example.cfg:919-928@AN`) and AN's wallet-DB filter (C), another validator's UOV manifest reaches a node only from the ledger. Inference: the switch exists to prove the ledger path.
- `ledger_entry {"manifest_entry": {"public_key": "<66-hex F2 ref>"}}` finds a UOV validator's copy: the hex path accepts any key `publicKeyType` knows, `F2` included (`LedgerEntry.cpp:636-642@U`).
- `publishNewerManifests` (`NetworkOPs.cpp:1482-1543@U`; on-chain spec E3) now logs keys with `toNodePublicText`, so an `F2` prints as hex (15a2db9).
- **12-08, AlphaNet (AUF = AN):** F4 holds as written for AN: entry 0x021A, namespace `'&'`, the copies hold the **full key forms** in `PublicKey` / `SigningPubKey`, envelope `Sequence` 0, no reserve and no owner directory (the 12-05 on-chain manifest rules; `SetManifest.cpp`, `Manifest.cpp` and `ManifestLookup.cpp` are byte-identical in AN, AUF and ALPHA).
- **12-08, U8 changes the entry bytes.** A copy now holds the **33-byte `F2`** in `PublicKey` / `SigningPubKey` and the key forms in **`MasterKeyForm` / `SigningKeyForm`** (VL 54 / 55, never in metadata) (`ledger_entries.macro:643-661@U8`; `SetManifest.cpp:443-516@U8`; `API-CHANGELOG.md@U8`: "The `Manifest` entry of a manifest with a UOV key holds the 33-byte validator reference …"). With the shared base it also has `OwnerNode` and no `Version`, holds one owner reserve per copy, and the envelope carries the account `Sequence`. Each UOV key now costs 36 bytes more per copy: the 35-byte `F2` field (`71`/`73`, VL `21`, 33 B) plus one more field-ID byte for `70 36`/`70 37` (computed). The keylets are unchanged: `keylet::manifest(F2 ref)` with namespace `'M'`.

## G. Validator side (U, UK; AN where marked)
- Config: `[validator_ephemeral_key_type] uov` with a `[validator_token]`. A `[validation_seed]` cannot be UOV (`ValidatorKeys.cpp:62-83@U`). The token's `validation_secret_key` must be **32 bytes = the UOV sk_seed** (`:96-104`). The pubkey is derived as the `F2` reference and must equal the manifest's signing key, and the pair must pass `manifestKeysEnabled(m, true)` (`:106-117`). The secret is expanded once to 278,087 bytes (`:121-135`).
- Master key can be secp256k1, Ed25519 or UOV. A UOV master signs only a UOV signing key (`Manifest.cpp:208-221@U`). NodeID = calcNodeID(master `PublicKey`), i.e. of the `F2` reference for a UOV master.
- **When a node signs with a UOV key (changed, cdaef29).** U: only while QuantumUOV is in the **last validated ledger**, or, before any ledger is validated, in the configured features (`RCLConsensus.cpp:972-990@U`; `LedgerMaster.cpp:159, 317, 1649-1652@U`). AN: in the previous ledger's rules (`RCLConsensus.cpp:971-996@AN`).
- **What a peer needs to check a UOV validation (U):**
  - No amendment check on receive any more (2f76e67). `F2` validations, proposals, squelches and UOV manifests are accepted in every state (`PeerImp.cpp:118-127, 2557-2565, 2959-2963@U`; `OverlayImpl.cpp:703-710@U`).
  - The validator's **current manifest** with the signing key form, from the cache or the ledger (F4). Otherwise the message is dropped, **no charge, not relayed** (`PeerImp.cpp:1946-1956, 2557-2565@U`).
  - Then pqov verify over the 32-byte signing hash.
  - Cluster peers get no shortcut for UOV (`PeerImp.cpp:1391-1394, 3283@U`).
  - A UOV master key signs only for a UOV signing key; other pairs are skipped (`OverlayImpl.cpp:706-710@U`). An invalid UOV manifest is charged `kFeeInvalidSignature` (`:737-740`).
  - **Sending is gated instead:** UOV manifests are relayed and offered to peers only while QuantumUOV is in the last validated ledger (`OverlayImpl.cpp:756-758, 1286-1313@U`). A `TMSquelch` naming an `F2` is sent only then (`OverlayImpl.cpp:1575-1578@U`).
  - **Trust:** an `F2` master named by a list or `[validators]` is trusted only while `uovMastersTrusted()`: QuantumUOV is in the last validated ledger, **or no ledger is validated yet** (`LedgerMaster.h:224-233@U`; `ValidatorList.cpp:1931-1936@U`; `NetworkOPs.cpp:2453-2456@U`). The code comment: with no validated ledger "every listed master counts, so the quorum is the quorum of the whole list".
- **12-08:** U8 keeps every rule above (signing gate `RCLConsensus.cpp:1002-1017@U8`; `uovMastersTrusted`; below-quorum read `LedgerMaster.cpp:968-1032@U8`). One config change: **`[validator_ephemeral_key_type]` is gone**; the token's manifest decides (`ValidatorKeys.cpp:76-87@U8`). AN8 has caught up with these rules too, but **AlphaNet runs AUF, which keeps the older AN rules in the next bullet**.
- **AN keeps the older peer rules** (576f030537): an `F2` validation before QuantumUOV is dropped and charged `kFeeInvalidData` (`PeerImp.cpp:2612-2620@AN`); an `F2` proposal needs QuantumUOV (`PeerImp.cpp:119-125@AN`); manifests are bounded and filtered by the validated rules (`OverlayImpl.cpp:711-714@AN`) and relayed without a QuantumUOV check (`:764`); list trust follows QuantumUOV in the validated ledger only (`NetworkOPs.cpp:2456@AN`). UK's server code is the same as AN's here.
- Lists:
  - A publisher manifest can be UOV (≤ 96,000 B). The list carries **no UOV validator manifests** (`kMaxListedValidatorManifestBytes = 358`, `Manifest.h:254-259@U`; `ValidatorList.cpp:1014-1015@U`), so peers or the ledger must supply them.
  - **Changed (d8d4628):** lists are parsed without rules, and a UOV publisher's list is applied when received (`ValidatorList.cpp:1053-1069@U`). The `Kept` disposition is gone. Whether its `F2` validators are trusted is decided each round (above). AN still keeps such a list until QuantumUOV (`ListDisposition::Kept`, `ValidatorList.cpp:154, 1184, 1363@AN`).
  - The peer port serves a UOV publisher's list at `/vl/<66-hex ref>` (`API-CHANGELOG.md:36@U`).
- **UK tool output** (`src/tools` byte-identical to the old pin, so these lines hold):
  - Key file JSON: `key_type:"uov"`, `public_key` = hex **key form** (46,593 B), `reference` = hex `F2` ref, `secret_key` = hex 32-byte seed, `token_sequence`, `revoked`, optional `manifest` (hex), `domain`, and pending fields (`SigningKeys.cpp:383-427, 238-300@UK`).
  - Token = base64 of JSON `{"validation_secret_key": hex32, "manifest": base64}` (`SigningKeys.cpp:180-186@UK`).
  - A UOV signing key is printed as `# uov signing key reference: F2…`, with a reminder to set `[validator_ephemeral_key_type] uov` (`Commands.cpp:59-79@UK`).
  - Commands: `create_keys --key-type uov`; `create_token`/`start_token`/`finish_token --token-key-type uov` (default `uov` under a UOV master); `sign_list`/`verify_list` (`Commands.cpp:383-445, 820-990@UK`).
  - An external master or signing key cannot be UOV (`Commands.cpp:416-418@UK`; `SigningKeys.cpp:519-521@UK`).
  - UK changes no protocol bytes against U. It adds only `makeManifest*` helpers that sign `MAN\0`‖fields as before (`Manifest.cpp:382-468@UK`). It has no `SetManifest` command: putting a manifest on the ledger goes through `submit` with `manifest` (`API-CHANGELOG.md:31@U`).

## H. AlphaNet branch (AN) renumbering: the wire numbers differ from U and JS
UOV numbers are set by 0ee76b2 "Renumber UOV into the alphanet registry table". They equal the old AN pin's; only the line numbers moved. 95ac353 then renumbers the on-chain manifest items, which UOV validators use on AN (F4).
| Item | U / JS | **AN** | Citation @AN |
|---|---|---|---|
| ttPQ_KEY_SET | 96 | **242** | `transactions.macro:1090` |
| ltPQ_PUBLIC_KEY | 0x0092 | **0x0214** | `ledger_entries.macro:661` |
| PQPublicKey keylet namespace | `'k'` (0x006B) | **`'8'` (0x0038)** | `Indexes.cpp:120` |
| sfPQPublicKeyType UINT8 | 23 (`00 10 17`) | **247** (`00 10 F7`) | `sfields.macro:33` |
| sfPQKeyID UINT160 | 5 (`05 11`) | **254** (`00 11 FE`) | `sfields.macro:174` |
| sfPQPublicKeyData VL | 51 (`70 33`) | **245** (`70 F5`) | `sfields.macro:340` |
| sfPQPublicKey VL | 52 (`70 34`) | **246** (`70 F6`) | `sfields.macro:341` |
| sfPQKeySignature VL | 53 (`70 35`) | **247** (`70 F7`) | `sfields.macro:342` |
| terNO_PQ_KEY | -81 | **-1** | `TER.h:241` |
| ttMANIFEST_SET (U only; JS has none) | 97 | **253** | `transactions.macro:1106` |
| ltMANIFEST | 0x004D | **0x021A** | `ledger_entries.macro:633` |
| Manifest keylet namespace | `'M'` (0x004D) | **`'&'` (0x0026)** | `Indexes.cpp:119` |
| sfManifestID UINT256 | 43 (`50 2B`) | **239** (`50 EF`) | `sfields.macro:226` |
| sfManifest OBJECT | 40 (`E0 28`) | **240** (`E0 F0`) | `sfields.macro:424` |
| telMANIFEST_FEE_MISMATCH / tefPAST_MANIFEST_SEQ / tefREVOKED_MANIFEST / tefMANIFEST_KEY_IN_USE | appended (implicit) | **-301 / -103 / -104 / -105** | `TER.h:55, 189-191` |

**12-08: confirmed on the live network.** AlphaNet's `server_definitions` (read 2026-12-08 15:13Z; `definitions_hash` `3E5A4A09365B9F7D3E2DC5186A946FF891F9E2566F2B308C769229EA1D8D8E2B`, as the status feed reports) gives exactly AN's numbers: `PQKeySet` 242, `SetManifest` 253, `PQPublicKey` 532 (0x0214), `Manifest` 538 (0x021A), `PQPublicKeyType` UInt8 247, `PQKeyID` Hash160 254, `ManifestID` Hash256 239, `PQPublicKeyData` / `PQPublicKey` / `PQKeySignature` Blob 245 / 246 / 247 (247 not signing), `Manifest` STObject 240, `terNO_PQ_KEY` −1, `telMANIFEST_FEE_MISMATCH` −301, `tefPAST_MANIFEST_SEQ` −103, `tefREVOKED_MANIFEST` −104, `tefMANIFEST_KEY_IN_USE` −105. There is no `terINSUF_RESERVE` and no `WitnessSeparation`. AUF, AN8, AUFS and ALPHA carry the same numbers (macro grep), and ALPHA has no duplicate entry type, transaction type, field code or keylet namespace (script check). This answers K2 of `rippled-onchain-manifests-spec.md`. The full cross-branch table is in `research/alphanet-build-plan.md` section 3.

Key forms, prefixes `F0/F1/F2`, sizes, hashes, the signed bytes and the amendment names are the same in AN and U. In the files that define UOV bytes, AN differs from U only where Dilithium joins a rule (`PQPublicKey.cpp:405@AN`, `STTx.cpp@AN`, `PublicKey.cpp@AN`). AN's peer rules differ as described in G. Its `SetManifest.cpp`, `ManifestLookup.cpp`, `PQKeySet.cpp`, `Sign.cpp`, `AccountID.cpp`, `RCLCxPeerPos.cpp` and `pqov.cmake` are byte-identical to U's (`git diff 1166ef1520 69ab2cd898`). AN also turns the 1 MiB peer socket buffers back on (from the Dilithium branch) (`PeerImp.cpp:208, 217-233@AN`).

## I. xrpl.js vs rippled
Same as U:
- the forms, key id, key hash and validator reference;
- seed → sk_seed;
- STX/SMT signing data;
- account reference → AccountID;
- NodeID of an `F2` reference;
- `PQKeySignature` not signing;
- tx 96 / ledger 146 (0x0092) / nth 51, 52, 53, 23, 5 / `terNO_PQ_KEY` -81 (`definitions.json:2302-2330, 3412, 3462, 5255, 7186, 7251@JS`).

The same three seed vectors are in both repos (`ripple-keypairs/test/fixtures/uov.json@JS` = `src/tests/libxrpl/protocol/UOV.cpp:63-105@U`).

Differences:
1. **JS numbering matches U, not AN.** JS would mis-encode PQKeySet / PQPublicKey / `terNO_PQ_KEY` on AlphaNet. **JSAN** carries AN's UOV numbers: 245/246/247 (VL), 247 (UInt8), 254 (Hash160), entry 532 (0x0214), `terNO_PQ_KEY` -1, PQKeySet 242 (`definitions.json:2302-2330, 3412, 3462, 5255, 7186, 7251@JSAN`; taken from AN's `server_definitions` by 5f37f9e2fc). Neither JS nor JSAN defines `SetManifest`, `Manifest`, `sfManifest` or `sfManifestID`, so neither can encode an on-chain manifest.
2. **Own TypeScript UOV**, a port of pqov fac2ec1 portable code (`signing-schemes/uov/ov.ts:9-12@JS`), not the C library. It checks byte-exact against 3 vectors (keys and signatures with fixed salts). Salt = `randomBytes(16)` (`uov/index.ts:114@JS`).
3. JS private key = **`F0 01` ‖ 32-byte seed (34 bytes)** (`uov/index.ts:21-22, 53-54@JS`). rippled's SecretKey is the bare 32-byte seed. This is local only and not on the wire.
4. JS `verify` needs the key form and has no ledger or manifest lookup (`uov/index.ts:117-126@JS`). `Wallet.verifyTransaction` uses `wallet.keyForm` (`Wallet/index.ts@JS`).
5. **No helper builds `PQKeySignature`** (no occurrence outside the model). Only self-signed publish is supported out of the box.
6. Autofill adds `keyBytes × load_factor` drops to the base fee (`sugar/autofill.ts:417-423@JS`). xrpld adds the bytes to the base fee, and the normal load scaling applies to the total (`PQKeySet.cpp:50-60@U`). These are not checked to be equal under load.
7. JS has no validator manifest, list or validation support for UOV beyond `uovValidatorReference` and `deriveNodeAddress` (`ripple-keypairs/src/index.ts:164-198@JS`). `ripple-address-codec` is unchanged (consistent: UOV has no base58).

**12-08:** JS and JSAN have not moved. Their `definitions.json` (read with `gh api`):
- **JSAN @cfd6d692ab matches AlphaNet** for UOV: `PQKeySet` 242, `PQPublicKey` 532, nth 245-247 / 247 / 254, `terNO_PQ_KEY` −1. It still has no `SetManifest`, `Manifest`, `sfManifest` or `sfManifestID`.
- **JS @5feb115f75 matches neither** AlphaNet nor U8 any more: it has U8's numbers but the old names (`PQKeySet`, `PQPublicKey`, …) and `terNO_PQ_KEY` = −81, where U8 has −80.
- xrpl.js **`alphanet` @5f3403b5bb** (2026-11-06; the status feed's xrpl.js build is 82124d8cda, 2026-11-05, composed with xrpl.js `xrplf/quantum`@ac94989324 of 2026-10-31) has **no post-quantum definitions at all**. It cannot be a cross-check for UOV or Falcon on AlphaNet.
- xrpl.js `xrplf/falcon` @3522e88f02 and `xrplf/sphincs` @422442b001 exist; Falcon adds no definitions (its keys are inline).

## J. Spec drift and design docs
- PR #8825 body: "Spec: `xls-quantum-uov.md` and its FV companion `xls-fv-quantum-uov.md` (drafts, not yet published)". JS cites "XLS quantum-uov 3.3 / 3.4" (`uov/index.ts:11, 105@JS`). **No UOV XLS is published.** A read-only search of XRPLF/XRPL-Standards discussions and PRs for "UOV" found nothing (2026-12-04). Discussion #295 is the Dilithium one. So I could not diff against an XLS.
- PR state (`gh pr list`, 2026-12-05 ~17:50Z): rippled #8825 (`xrplf/uov`), #8826 (`xrplf/uov-validator-keys`) and #8835 (`xrplf/onchain-manifests`) were **closed unmerged** at 2026-12-04 21:55-21:56Z. The branches kept moving; no replacement PR was found. xrpl.js #3641 (`xrplf/uov`) is still an open draft. **12-08:** #8825 (draft, head = U8), #8815 (Quantum), #8835 (on-chain manifests) and #8838 (key table) are **open again**; #8826 and #8816 stay closed (`gh pr list --state all`, 2026-12-08).
- Origin: Xahau/xahaud PR #892 "Post Quantum Signing" (Richard Holland, open). From its PR body only (I did not read the xahaud code), it differs from U in these ways:
  - amendment `PQSignatures`;
  - the **inline key form allowed as SigningPubKey**;
  - ledger object `ltPUBLIC_KEY` with a `ReferenceCount`;
  - no validator keys;
  - Hooks `util_verify`.
  U keeps the forms and the pqov build but drops inline signing and adds PQKeySet, the `F2` validator references and manifests. U's on-chain manifest base is itself a port of Xahau #779 and #862 (commit titles 7f4a4ed, 8e7b385).
- **12-08, Xahau #892 changed direction ("LR"; context only).** PR #892 (RichardAH, open, head 2a258b6f7b, updated 2026-12-08 08:51Z) now describes **classical + UOV co-signatures behind `PQSignatures`, with no UOV-only mode** (commits 82d00d4ba3 "LR concept init", b1eccf6160 "LR part 2", 2026-12-08; PR body read with `gh pr view`). From the PR body:
  - **L** = classical signature only; **LR** = classical signature ‖ 135-byte UOV signature in the same `TxnSignature`. "There is no R-only signature. The classical key stays the identity."
  - Binding: the first LR signature appends `type ‖ 46,591-byte key` (46,592 B, **no `F0` prefix**) to the 33-byte classical `SigningPubKey` (46,625 B). After that, L-only signatures from that classical key are refused everywhere.
  - The UOV key signs `"PQS\0"` ‖ D ‖ the classical signature, where D is what the classical key signs. XRPLF signs D directly (`STX\0`/`SMT\0`/`MAN\0`…) with no extra prefix.
  - Ledger object `ltPUBLIC_KEY` (0x004B) keyed by the **classical key's AccountID**, field `PQPublicKey` VL 94, no owner directory, no reserve; removal by `AccountSet` `SetFlag 18`; fee 1 drop per key byte, scaled by load.
  - Validator keys, manifests, validations, proposals and lists stay classical ("a second amendment").
  - pqov pinned at 7409e03 via a Conan recipe (A).
  - **XRPLF shows no sign of following it.** No branch I read (U8, AN8, AUF, AUFS, ALPHA, FAL, Q) has `PQS`, a split of `SigningPubKey`/`TxnSignature`, `asfRemovePQKey`, `PQSignatures` or an `ltPUBLIC_KEY` (grep of non-test sources), and no XRPLF branch name suggests it (`gh api …/branches`). XRPLF keeps UOV-only accounts (`F1`) and UOV-only validators (`F2`). U8's first commit is still credited as "port of Xahau/xahaud#892", which now names his earlier, UOV-only design (his commits 1d08aa2e, 47564db6).
- pages.xrpl.foundation/quantum-migration (read via WebFetch summary on 2026-12-04, so lower confidence):
  - It agrees on 46,591 / 135 / 321,300.
  - It states "node identities stay secp256k1".
  - It says AlphaNet keys are 21 of 21 Dilithium and UOV has "not run yet".
  - It lists #8825 at head `5576160269` "stacked on ML-DSA-44". **That was already stale** on 2026-12-04, and #8825 is now closed. It does not mention the 21/33-byte references or any ledger object.
- XRPLF's 2026-12-05 announcement (summarized in the task brief; I did not read the announcement itself): the UNL publisher and 6 validators moved **secp256k1 → UOV** one at a time with no chain reset; QuantumUOV and OnChainManifests were enabled; 6 SetManifest txs put the UOV manifests on the ledger; a UOV account published with PQKeySet and paid 1 XRP signed by its 21-byte reference (tesSUCCESS); key 46,591 B, signature 135 B. Against the code:
  - Sizes, the `F1` payment and PQKeySet: consistent (A, F1).
  - "One at a time, no chain reset": consistent with a classical master moving only its signing key to UOV (allowed, `Manifest.cpp:208-221@U`; AN's `testReplay` does exactly that). The NodeID and list entry then stay the same. Inference: the announcement does not say whether masters changed.
  - "secp256k1 → UOV" differs from the earlier page's "AlphaNet keys are 21 of 21 Dilithium". Not a code question.
  - **OnChainManifests is `Supported::No` at both heads** (`features.macro:19@U`, `@AN`). A node built from them does not vote for it (`AmendmentTable.cpp:793@AN` votes only for supported amendments), and when it is enabled the node logs "Unsupported amendment … activated" and becomes **amendment-blocked** (`AmendmentTable.cpp:742-745@AN`; `LedgerMaster.cpp:326-330@AN`). So the AlphaNet binary cannot be the AN head as pushed, or the amendment was enabled by a path not in this code. See K.

## K. TODO / draft items that could change bytes
- **12-08: there are now three UOV numberings in XRPLF's own code**, plus JS's stale fourth:
  1. **AlphaNet** (AN, AUF, AN8, AUFS, ALPHA, JSAN; live): `PQKeySet` 242 / 0x0214 / `'8'` / nth 247, 254, 245-247 / `terNO_PQ_KEY` −1; manifests 253 / 0x021A / `'&'` / 239, 240.
  2. **U8 (develop track)**: `PublicKeySet` 96 / `PublishedKey` 0x0092 / `'k'` / nth 23, 5, 51-55 / `terNO_PUBLISHED_KEY` −80 / `terINSUF_RESERVE` −81; manifests 97 / 0x004D / `'M'` / 43, 40.
  3. **Q (ML-DSA-44)** uses U8's numbers with Q's names (`PQKeySet`, `terNO_PQ_KEY` −80) for a different key type.
  4. JS: U8's numbers, the 12-05 names, `terNO_PQ_KEY` −81.
  Our codec needs a switch per network, not per algorithm.
- **12-08:** OnChainManifests is still `Supported::No` in U8, AN8, AUF and ALPHA's source; Q flipped it to `Supported::Yes`. AlphaNet's build flips every `Supported::No` (C).
- **12-08:** AUF keeps the 12-05 AN peer rules (G). The next AlphaNet build will carry U8/AN8's rules only if XRPLF re-bases the alphanet line on AN8; AUFS (the likely next deploy, it adds SLH-DSA) is still on AUF.
- No `TODO`/`FIXME` was added in the UOV code: neither the old scan nor a scan of the added lines in `c021a03..1166ef1520` and `576f030..69ab2cd898` found one. But all three rippled PRs are **closed, not merged**, and the branches were force-pushed twice in 24 hours.
- **The numbering is not final.** U/JS use 96 / 0x0092 / 'k' / nth 23, 5, 51-53 / -81. AN/JSAN use 242 / 0x0214 / '8' / nth 245-247, 254 / -1. On-chain manifests: U 97 / 0x004D / 'M' / 43, 40; AN 253 / 0x021A / '&' / 239, 240. One of the two will change.
- **OnChainManifests is `Supported::No`** in U and AN (J). It must become `Supported::Yes` before any network can enable it without blocking its nodes. That flip changes no bytes.
- **U and AN disagree on peer rules** (G): receive gates, manifest bounds, list keeping, the signing gate, the ledger-bootstrap read and the wallet-DB filter. AN has not taken U's last 6 fixes. Expect AN to be rebuilt again.
- The 3 test vectors' comment now says only "Written from pqov fac2ec1's own portable build" (`UOV.cpp:48-49@U`); 818c7e4 removed the name of the generator. Nothing in U or JS compares against pqov's own NIST KAT digest (`SHA256SUMS@PQOV`: `Ip-pkc` = `cf1de4ef…f592`), even though the cmake comment mentions it.
- `PQPublicKey.h:74-81@U` reserves new type bytes for other parameter sets. Only `0x01` exists.
- pqov `main` has moved past the pinned fac2ec1 (A). A pin bump would change no bytes if the hardening is output-neutral (inference).

## L. Reusable vectors
1. `src/tests/libxrpl/protocol/UOV.cpp:63-105@U` = `ripple-keypairs/test/fixtures/uov.json@JS`. Each gives sk_seed → SHA-256(key form), key id, `F1` ref, key hash, `F2` ref, message, fixed salt, 135-byte signature. Vector 0: seed `000102…1F` → keyID `6CC356BC0F87F99450C66C29043BC4EC314B4CDD`, `F2F10881923F92FF762D348289F532EEA5EA4E74CA885EFE128E40040BDC100DA7`, salt `A0A1…AF`, message = ASCII "xrpld uov test vector message 0.".
2. NodeIDs of the three `F2` refs: `27E1E8F1…35D7`, `C3891596…5C7C`, `F933D879…66D1A3` (`UOV.cpp:334-349@U`). By B and F4 these are also the `SetManifest` accounts of those keys as UOV masters (inference from the formulas).
3. Codec round-trip of a PQKeySet and a PQPublicKey entry (`ripple-binary-codec/test/pq-key-set.test.ts@JS`, U numbering). JSAN has the same test with AN numbering (tx type 242 encodes as `1200F2`, `pq-key-set.test.ts@JSAN`).
4. **New 12-08, a wallet vector** (`src/tests/libxrpl/helpers/UOVVectors.h:64-85@U8`, "from pqov fac2ec1"): family seed `snMwVWs2hZzfDUF3p2tHZ3EgmyhFs` (entropy `BE6A670A19B209E112146D0A7ED2AAD7`) → sk_seed `77AAED2698D56D6676323629160F4EEF21CFD9EE3D0745CC78FA291461F98278` → key id `B828679F57F8DD6C7B3AC9672C7BACF3985CD473`, `F1` = `F1B828679F57F8DD6C7B3AC9672C7BACF3985CD473`, `F2` = `F24F4AB92DC0CFD20EFA6E75655861C6CAF9F7DFAF444ACC7E18308A112AE1D4F4`. It tests the whole family-seed path in one vector. Its `accountReferenceBase58` (`paq2bd…`) is used only to show that `channel_verify` refuses a Base58 reference (`PayChan_test.cpp:2294-2312@U8`). <!-- push-guard: allow (XRPLF's own public UOV test vector) -->
5. **New 12-08, the full NIST KAT.** pqov's 100-entry Ip-pkc KAT (`SHA256SUMS:5@PQOV`, `cf1de4ef…f592 3 2 KAT/Ip-pkc`) covers seeded key generation, the full 278,087-byte secret key and signing. Neither U8 nor JS checks against it; our Rust code should (M).

## M. Rust options for OV-Ip-pkc (research 2026-12-08)
Goal: our SDK and engine must give pqov fac2ec1's bytes exactly, for keygen from a 32-byte seed, the 46,591-byte cpk, pk expansion, signing with a caller-given salt, and verify. They must also run on machines without AVX2. Method: a local clone of pqov at fac2ec1, XRPLF's `pqov.cmake`, crates.io and GitHub metadata, liboqs tags. Nothing was built or run.

**1. Licence (read).** pqov's `LICENSE` is "Public Domain (CC0) or Apache 2.0", and every `src/*` and `utils/utils_*` file carries `SPDX-License-Identifier: CC0 OR Apache-2.0`. Exceptions:
- `utils/aes128_4r_ffs.*` (fixsliced AES) names Alexandre Adomnicai; its upstream (`aadomn/aes`) is MIT, but pqov's copy has no notice.
- `utils/x86aesni/x86aesni.c` cites Intel's AES-NI white paper and has no licence.
- `utils/neon_aesinst/*` has no header.

So vendoring the C under Apache-2.0 is compatible with an MIT/Apache-2.0 crate. Add the MIT notice if the fixsliced AES is vendored, and avoid the AES-NI and NEON AES files. OpenSSL 3 is Apache-2.0.

**2. AVX2 vs ref vs NEON give the same bytes (read; CI logs).**
- `SHA256SUMS` has one digest per parameter set and variant, with no column for the implementation. `check-vector.sh` matches `"$hash $PARAM $VARIANT"`.
- On fac2ec1, pqov's CI passed the Ip-pkc KAT for ref, amd64, ssse3 and avx2 (Ubuntu) and for ref and neon (macOS).
- The `.rsp` holds the public key, the whole 278,087-byte secret key and the signed message, so the secret-key layout is shared too.
- `config.h` holds the options that "do not affect testvectors" (vector code, AES backend); `params.h` holds those that do.
- XRPLF says the same (`UOVAlgorithm.cpp:20@U8`: "Every implementation computes the same functions") and tests it (`portable_matches_simd`).
- **A ref-only build interoperates byte for byte with an xrpld that picked AVX2.**
- One gap: xrpld's Linux AArch64 build uses bitsliced NEON AES, which pqov's CI covers only on macOS (inference: same outputs, since AES is AES).

**3. Existing Rust crates** (crates.io metadata re-read 2026-12-08):

| Crate | Version (date) | Licence | UOV version | Seeded keygen / caller salt | Matches fac2ec1? |
|---|---|---|---|---|---|
| `quadric-uov` | 0.2.0 (2026-12-07; created 2026-12-01) | Apache-2.0 | round 3 (v3.0), Ip/III/V × classic/pkc/pkc-skc | yes / yes (`keygen_from_seed`, `sign_with_salt`) | **Its `Ip_pkc.kat`: 100 of 100 entries equal pqov's round-3 `.rsp` (digest `cf1de4ef`)**, compared as data, tests not run. But it is one week old, has one author and 6 releases in 7 days, uses `unsafe` SIMD (102 blocks), has `constant-time` off by default, is unaudited, and needs Rust 1.95. |
| `purecrypto` | 0.10.8 (2026-12-06) | MIT | round 3, all 12 | yes / yes | Ip-pkc KAT counts 0 and 1 equal. It is a large toolkit (~10 MB). |
| `cryptography-rs` | 0.9.0 (2026-12-03) | BSD-2-Clause | round 3, safe Rust | yes / yes | not checked |
| `oqs-native-uov` | 0.16.0 | MIT AND (CC0 OR Apache-2.0) | **round 2** (Ip = 112,44) | — | **no** |
| `uov-rs` | 0.1.1 | MIT OR Apache-2.0 | round 2 | — | no |
| `oqs` / `oqs-sys` | 0.11.0 (liboqs 0.13.0) | — | round 2 (pqov 7e0832b) | no seeded keygen, no caller salt | no |

- **liboqs 0.16.0 is round 2** (pqov 33fa527: 43,576 / 237,896 / 128 bytes). That is the liboqs tag XRPLF pins for Falcon, so **do not take UOV from it**. Round 3 at fac2ec1 is only in liboqs 0.17.0-rc1 (2026-12-01).
- RustCrypto has no UOV; PQClean and pqcrypto have none.

**4. FFI to the exact C (the `cc` crate).**
- **Sources (ref)**, the same set `pqov.cmake:28-70@U` builds: `src/{blas_matrix,ov,ov_keypair,ov_keypair_computation,ov_publicmap,parallel_matrix_op}.c`, `src/ref/blas_matrix_ref.c`, `utils/{utils_hash,utils_prng,utils_randombytes,aes128_4r_ffs}.c`.
- **Defines and includes:** `-D_OV256_119_45 -D_OV_PKC`; include `src`, `utils` and `src/ref`.
- **AVX2 (optional):** add `src/avx2/{blas_matrix_avx2,gf256_tabs}.c`, `src/ssse3/gf16_tabs.c` and `utils/x86aesni/x86aesni.c` with `-mavx2 -maes -D_BLAS_AVX2_ -D_MUL_WITH_MULTAB_`. Select it at run time on AVX2 **and** AES, as xrpld does.
- **Without OpenSSL:** `config.h:50-56@PQOV` defaults to `_UTILS_OPENSSL_` unless `_UTILS_OQS_` (how liboqs builds pqov), SUPERCOP or PQM4 is set. With `_UTILS_OQS_` and small `oqs/*.h` shims, SHAKE256, AES-128-CTR and `randombytes` can come from Rust (RustCrypto `sha3`, `aes`, `ctr`).
- **Fixed salt:** `ov_sign` calls `randombytes` exactly once, for the 16-byte salt (`src/ov.c:100-101@PQOV`). Keygen and verify never call it, so a thread-local hook can feed a caller's salt.
- **Symbols:** core symbols carry `pqov_uov_Ip_pkc_<impl>_`. The AES helpers do not, and the OQS shim names would clash if liboqs were linked into the same binary.

**5. A port.**
- **Size:** the algorithm is about 500 lines (xrpl.js's `ov.ts` is 515, on noble's AES-CTR and SHAKE256). pqov's ref GF(256) code is about 1,200-1,500 lines of C (estimate).
- **Traps:**
  - GF(256) uses polynomial 0x11b.
  - Each matrix entry holds 45 bytes, one per equation. P1 is upper triangular, packed by rows.
  - SHAKE256(sk_seed) gives pk_seed (16 B) then O (3,330 B).
  - AES-128-CTR (zero nonce, 32-bit big-endian counter, full rounds) gives P1 then P2 as one stream.
  - The target is SHAKE256(M‖salt) (45 B). The vinegar is SHAKE256(M‖salt‖sk_seed‖ctr) (74 B), with a one-byte ctr from 0 and at most 256 tries; a singular system means retry.
  - The signature is w ‖ salt.
  - Signing must use no secret-indexed tables, and the masks must not be turned into branches.

**Recommendation.** Write a **small safe-Rust port** in our own crate, on RustCrypto `sha3`, `aes` and `ctr`, following xrpl.js's `ov.ts`. Test it in CI against:
1. all 100 pqov round-3 Ip-pkc KAT entries (`cf1de4ef…f592`);
2. xrpld's 3 vectors and the new wallet vector (L);
3. pqov fac2ec1 **ref** compiled with `cc` as a test-only oracle, with random seeds and salts.

Why:
- It is exact integer arithmetic, so it is byte-identical by construction, and the KAT covers keygen, the full secret key and signing.
- It has no AVX2 path to diverge, and the `aes` crate uses AES-NI or ARMv8 AES at run time when present.
- It ships with no C, no OpenSSL and no `unsafe`, under our licence.

Fallbacks:
- **Fastest route:** ship the ref-only FFI build. It is the code xrpld itself runs on CPUs without AVX2.
- **`quadric-uov`:** do not depend on it in a validator until it has been reviewed and pinned (`=0.2.0`). Its KAT agreement makes it a useful second oracle in tests.

This section's facts come from a research pass over the sources named above. The crate metadata, the pqov `LICENSE`, the `SHA256SUMS` line and the `portable_matches_simd` test were re-checked for this file. The `quadric-uov` KAT comparison and the CI results were not re-checked here.

## Impact on us
**12-08 note:** the bullets below were written for the 12-05 pins. For AlphaNet use AN's numbers, rules and fee (H, F1, G). For U8 use the renamed codec items and the new fee in "Changes since 2026-12-05". The Rust library choice is in M.

**Rust SDK needs:**
- A UOV OV-Ip **pkc** signer/verifier that is byte-compatible with pqov fac2ec1: SHAKE256, AES-128-CTR (full rounds), 16-byte salt, 256 vinegar tries. Keygen must be from a 32-byte seed. Use the vectors above, with fixed salts, as KATs. **12-08:** recommended route and tests in M.
- KeyType `uov`. sk_seed = sha512Half(family-seed entropy). Family seed stays 0x21 `s…`. Key type is passed separately.
- Key forms: key form `F0 01‖cpk`, account ref `F1‖RIPEMD160(SHA256(keyform))`, validator ref `F2‖sha512Half(keyform)`. AccountID of `F1` = its 20 bytes; AccountID of `F2` = RIPEMD160(SHA256(33 bytes)).
- Codec:
  - `PQKeySet` tx and `PQPublicKey` ledger entry, with **switchable numbering** (U vs AN table in section H).
  - Fields PQPublicKeyType, PQKeyID, PQPublicKeyData, PQPublicKey, PQKeySignature (**non-signing**).
  - `terNO_PQ_KEY`.
  - 3-byte VL lengths (`F1 85 40`).
  - **New, only if we read or publish validator manifests on the ledger:** `SetManifest` / `ltMANIFEST` / `sfManifest` / `sfManifestID` and the manifest tel/tef codes, in both numberings (H). Their key fields can hold 46,593-byte UOV forms. Details in `rippled-onchain-manifests-spec.md`.
- Builders:
  - publish (self-signed with `F1`, or with `PQKeySignature` over SMT data + Account);
  - delete;
  - fee = base + 46,593 drops, plus one owner reserve.
  - **New, optional:** a `SetManifest` builder for a UOV manifest. Account = RIPEMD160(SHA256(`F2`)) for a UOV master; the exact canonical Fee (F4); the account must exist and hold that fee.
- Signing: single, multi, batch and role signatures with `SigningPubKey = F1 ref`, signing raw STX/SMT data. No base58 for UOV keys (hex only).
- Treat `terNO_PQ_KEY` as retryable.
- Reading: `ledger_entry manifest_entry` takes a 66-hex `F2` reference.

**Our validator engine needs, to verify UOV traffic:**
- Gating: QuantumUOV in the validated ledger for **trust** and for what we **send**, and the apply view's rules for transactions. On receive, follow U: accept `F2` validations, proposals and squelches in every state. Keep the AN rule (refuse and charge before QuantumUOV) behind a switch, as with the numbering, because AN is what AlphaNet runs (**confirmed 12-08**: AlphaNet = AUF = AN + Falcon; QuantumUOV is enabled there, so the pre-activation rules matter only for a fresh network).
- Manifests: parse ≤96,000-byte manifests with key forms (U: always; AN: only under QuantumUOV). Map each to `F2` refs. Verify both sigs over `MAN\0`‖fields with the forms. Keep **signing-key-ref → current manifest key form**. Handle TMManifests up to and split at 32 MiB.
- **New: resolve `F2` from the ledger.** When OnChainManifests and QuantumUOV are in the last validated ledger and a reference misses the cache: read `ltMANIFEST` at keylet(ns, master) for each trusted master; rebuild the manifest; check that the stored master is the keylet's key (for a UOV master, sha512Half(form) == `F2`); verify both signatures; then cache. Do this off the message path, at most once per validated ledger, and drop (no penalty) the message that missed. Also apply the trusted masters' copies each round from the previous ledger. For a cold start below quorum, read them from an acquired ledger (U's 1166ef1). Do **not** depend on manifest gossip: AlphaNet may run `[manifest_gossip] 0`.
- Validations and proposals:
  - `SigningPubKey`/nodepubkey = 33-byte `F2`. The signature is exactly 135 bytes over the **32-byte signing hash**.
  - If no manifest is known yet (cache or ledger), drop without penalty and do not relay.
  - NodeID = RIPEMD160(SHA256(`F2` ref)) for a UOV master.
- Transactions:
  - For each `F1` reference (tx, Signers, Counterparty/Sponsor, BatchSigners), read `PQPublicKey` at keylet sha512Half(ns‖keyID) **from the view the tx applies to**.
  - Rebuild `F0‖type‖data`. Check RIPEMD160(SHA256(form)) == keyID. Verify.
  - Missing entry → `terNO_PQ_KEY`. Bad signature → `tefBAD_SIGNATURE`.
  - A publishing PQKeySet resolves its own key from its `PQPublicKey` field.
  - Model PQKeySet apply (owner dir, OwnerCount, fee, `tecDUPLICATE`) and the `ValidPQPublicKey` invariant.
  - **New:** model `SetManifest` with UOV forms (`temDISABLED` before QuantumUOV; 96,000 bound; UOV master needs UOV signing; keylets by `F2`). See the on-chain manifests spec for the rest.
- Lists: UOV publisher (`F2` in config) signs the raw blob. Listed validators are `F2` hex. A UOV validator's manifest is not in the list, so it comes from peers or the ledger. U applies a UOV publisher's list at once; AN keeps it until QuantumUOV.
- Performance: verify from a cold key needs an expansion to 321,300 bytes (about 3.2 ms portable per the XRPLF page). Cache expanded keys as rippled does (64 account keys + retained trusted validator keys). A ledger read of trusted manifests costs one 46,593-byte form and one expansion per UOV key. This does not affect bytes.
