# XRPLF UOV (OV-Ip) on XRPL: byte-level spec (research 2026-12-04, updated 2026-12-05)

Refs (each head read live with `gh api repos/<repo>/branches/<ref>` at 2026-12-05 17:53:54Z, re-read unchanged at 18:07:02Z, then checked out detached): **U** = XRPLF/rippled `xrplf/uov` @1166ef1520 (**force-pushed** since the old pin, see the next section; now develop@3f571b94db + `xrplf/onchain-manifests`@cc887d12fc (14 commits) + 43 UOV commits; draft PR #8825 **closed unmerged** 2026-12-04 21:56Z; **no Dilithium code**) · **UK** = `xrplf/uov-validator-keys` @51bb9fa386 (576f030537 + 51 commits; PR #8826 closed unmerged) · **AN** = `xrplf/alphanet-quantum-uov` @69ab2cd898 (rebuilt: 576f030537 + merge of `xrplf/quantum`@d3b91dc310 + 5 AN commits, **renumbered**, see section H) · **JS** = XRPLF/xrpl.js `xrplf/uov` @5feb115f75 (unchanged; draft PR #3641 still open) · **JSAN** = xrpl.js `xrplf/alphanet-quantum-uov` @cfd6d692ab (JS + 13 commits: Dilithium and AN's UOV numbers; read 17:57:43Z) · **PQOV** = pqov/pqov @fac2ec1fe6 (the commit rippled pins; pqov `main` is now 7409e038d2, see A). Old pins (2026-12-04): U 7e8166c5b1, UK 925e2ce6fe, AN 09586011b2. 576f030537 is the U head of 2026-12-04 21:58Z; its non-test tree equals U's 818c7e4 (`git diff 576f030 818c7e4`, empty). All HEADs verified after checkout. Evidence clones: `research/evidence/uov-src/{U,UK,AN,JS,JSAN,PQOV}`. Line numbers are against these commits. Unless marked AN, every number below is U's.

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

## J. Spec drift and design docs
- PR #8825 body: "Spec: `xls-quantum-uov.md` and its FV companion `xls-fv-quantum-uov.md` (drafts, not yet published)". JS cites "XLS quantum-uov 3.3 / 3.4" (`uov/index.ts:11, 105@JS`). **No UOV XLS is published.** A read-only search of XRPLF/XRPL-Standards discussions and PRs for "UOV" found nothing (2026-12-04). Discussion #295 is the Dilithium one. So I could not diff against an XLS.
- PR state (`gh pr list`, 2026-12-05 ~17:50Z): rippled #8825 (`xrplf/uov`), #8826 (`xrplf/uov-validator-keys`) and #8835 (`xrplf/onchain-manifests`) were **closed unmerged** at 2026-12-04 21:55-21:56Z. The branches kept moving; no replacement PR was found. xrpl.js #3641 (`xrplf/uov`) is still an open draft.
- Origin: Xahau/xahaud PR #892 "Post Quantum Signing" (Richard Holland, open). From its PR body only (I did not read the xahaud code), it differs from U in these ways:
  - amendment `PQSignatures`;
  - the **inline key form allowed as SigningPubKey**;
  - ledger object `ltPUBLIC_KEY` with a `ReferenceCount`;
  - no validator keys;
  - Hooks `util_verify`.
  U keeps the forms and the pqov build but drops inline signing and adds PQKeySet, the `F2` validator references and manifests. U's on-chain manifest base is itself a port of Xahau #779 and #862 (commit titles 7f4a4ed, 8e7b385).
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

## Impact on us
**Rust SDK needs:**
- A UOV OV-Ip **pkc** signer/verifier that is byte-compatible with pqov fac2ec1: SHAKE256, AES-128-CTR (full rounds), 16-byte salt, 256 vinegar tries. Keygen must be from a 32-byte seed. Use the vectors above, with fixed salts, as KATs.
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
- Gating: QuantumUOV in the validated ledger for **trust** and for what we **send**, and the apply view's rules for transactions. On receive, follow U: accept `F2` validations, proposals and squelches in every state. Keep the AN rule (refuse and charge before QuantumUOV) behind a switch, as with the numbering, because AN may be what AlphaNet runs.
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
