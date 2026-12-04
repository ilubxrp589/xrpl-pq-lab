# XRPLF UOV (OV-Ip) on XRPL: byte-level spec (research 2026-12-04)

Refs: **U** = XRPLF/rippled `xrplf/uov` @7e8166c5b1 (develop + 28 commits; draft PR #8825; **no Dilithium code**) · **UK** = `xrplf/uov-validator-keys` @925e2ce6fe (U + 59 commits, adds the validator-keys tool; draft PR #8826) · **AN** = `xrplf/alphanet-quantum-uov` @09586011b2 (Dilithium branch Q + U merged, then **renumbered**, see section H) · **JS** = XRPLF/xrpl.js `xrplf/uov` @5feb115f75 (main + 10 commits; draft PR #3641) · **PQOV** = pqov/pqov @fac2ec1fe6 (2026-09-07, "Update liboqs META files for round 3"). All HEADs verified after checkout. Evidence clones: `research/evidence/uov-src/{U,UK,AN,JS,PQOV}`. Line numbers are against these commits. Unless marked AN, every number below is U's.

## A. Which UOV: OV-Ip, pkc variant, pqov round 3, randomized signing
- `cmake/deps/pqov.cmake:11-17@U`: FetchContent `pqov/pqov` @fac2ec1fe6d8ea508eab4b98eb5341e1eed930a4, sources only. The comment calls it "the pqov round 3 code whose OV-Ip pkc sizes and known-answer digest the UOV specification uses" (`:5-6`). **No patches.** The only change is a `.clang-tidy` file written into the fetched tree (`:22`).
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
- `publicKeyType()` (`PublicKey.cpp:217-238@U`): 33 bytes with `02/03` → secp256k1; `ED` → Ed25519; **`F2` → UOV**. 21 bytes with `F1` → UOV. Anything else → none. **The 46,593-byte key form is not a `PublicKey`** (`UOV.cpp:316-333@U` test). Only `pq::inlineKeyType()` reads it: `F0`, a known type byte, and exactly 2+46,591 bytes (`PQPublicKey.cpp:373-382@U`).
- `PublicKey` stores 33 bytes plus a length, so it holds a 21- or 33-byte reference, never the key (`PublicKey.h@U` diff; `PublicKey.cpp:200-213@U`).
- `enabledPublicKeyType()` returns none for UOV, so classical-only call sites refuse references (`PublicKey.cpp:240-247@U`). `validatorMasterKeyEnabled(slice, uov)` = classical key, or an `F2` reference while QuantumUOV is on (`:249-252`).
- **No Base58 form.** `parseBase58<PublicKey>` refuses UOV forms (`PublicKey.cpp:57-66@U`). Validator keys are written as 66 hex digits by `toNodePublicText`/`parseNodePublicText` (`:37-55`). There are no new token types and no new base58 prefixes.
- `calcAccountID(PublicKey)` of an `F1` reference returns the **key id it carries** (not a hash of the 21 bytes) (`AccountID.cpp:154-155@U`). So a UOV account address = base58 r-address of the key id.
- `calcNodeID` is unchanged. A UOV validator's NodeID = RIPEMD-160(SHA-256(33-byte `F2` reference)) (`PublicKey.cpp:329-336@U`; vectors `UOV.cpp:201-216@U`).

## C. Amendment and interaction with Dilithium
- `XRPL_FEATURE(QuantumUOV, Supported::Yes, VoteBehavior::DefaultNo)` (`features.macro:18@U`). `pq::isEnabled(rules)` gates everything (`PQPublicKey.cpp:322-326@U`). Amendment ID = sha512Half("QuantumUOV") = `B397C96A6B1C48824278F0D850D0A8C28CFDCFB0C6CB1225E29B2853674D542C`. I computed this by the standard naming rule; it is not stated in the code.
- **U has no `Quantum` amendment and no Dilithium.** The PR #8825 body says it was "rebuilt on `develop` with no ML-DSA-44 code" because "mainnet would move from secp256k1 to UOV".
- **AN has both**, independent: `QuantumUOV` (`features.macro:18@AN`) and `Quantum` (`:19@AN`), both Supported/DefaultNo. In AN:
  - Dilithium keys need `Quantum`; UOV forms need `QuantumUOV` (`enabledPublicKeyType(slice, rules)`, `validatorMasterKeyEnabled(slice, quantum, uov)`, `PublicKey.cpp:293@AN`).
  - A manifest may pair a classical or Dilithium master with a UOV signing key. A UOV master needs a UOV signing key (`manifestKeysEnabled`, `Manifest.cpp:208@AN`).
  - Manifest bounds: 358 B classical, 7,616 B with Quantum, 96,000 B with QuantumUOV (`maxManifestBytes`; `Manifest.h:244@AN`).
  - The test `QuantumUOV_test.cpp:481-483@AN` moves a Dilithium chain to UOV keys "the jtx form of alphanet keeping its chain".
  - Node identity (handshake) is never UOV: secp256k1 in U, or secp256k1/Dilithium in AN (`Handshake.cpp:295-299@AN`; U's `Handshake.cpp` is unchanged and still requires secp256k1).

## D. Seed → keypair
- **Account / wallet_propose / sign:** family seed (16-byte entropy, normal `s…` token, version 0x21, `Seed.cpp` unchanged) → `sk_seed = sha512Half(entropy16)`, i.e. the first 32 bytes of SHA-512 (`seedFromFamilySeed`, `PQPublicKey.cpp:609-613@U`). Then pqov `generate_keypair_pkc(cpk, sk, sk_seed)` → key form `F0 01‖cpk` (`:615-625`).
- `generateKeyPair(KeyType::UOV, seed)` returns (**21-byte account reference**, 32-byte sk_seed as `SecretKey`) (`SecretKey.cpp:366-376@U`). There is no generator and no account index.
- `wallet_propose key_type=uov` returns `public_key` = `public_key_hex` = hex of the `F1` reference, `account_id` = r-address of the key id, and `key_form` = hex of the 46,593 bytes (`WalletPropose.cpp@U` diff; `API-CHANGELOG.md@U`).
- **Validator (validation_create key_type=uov):** same derivation. It returns `validation_public_key` = hex `F2` reference, `validation_private_key` = **hex of the 32-byte sk_seed**, and `key_form` (`ValidationCreate.cpp@U` diff). There is no base58 NodePrivate for UOV.
- **validator-keys tool (UK) does not use a family seed.** A new UOV secret is **32 random bytes** (`newSecretKey` → `randomSecretKey()`, `SigningKeys.cpp:50-58@UK`). Its comment: "a seed would give only 128 bits".
- JS: same as rippled. `deriveKeypair(entropy)` = `deriveUovKeypair(Sha512.half(entropy))` (`signing-schemes/uov/index.ts:108-110@JS`). A UOV seed is encoded as a secp256k1-style family seed, so `deriveKeypair` **requires `algorithm:'uov'`** (`ripple-keypairs/src/index.ts:85-90, 103-106@JS`).

## E. What is signed on each surface (all raw bytes to `ov_sign`; no context string)
| Surface | Message given to UOV | Key used / named by | Citation @U |
|---|---|---|---|
| Tx single-sign | raw `STX\0` (or role prefix `CPT\0`/`SPN\0` after fixCleanup3_4_0) ‖ fields without signing fields | SigningPubKey = `F1` ref → ledger key form | `STTx.cpp:621-631, 448-495`; `Sign.cpp:54-73` |
| Multisign (incl. Counterparty/Sponsor Signers) | raw `SMT\0`(or role) ‖ fields ‖ signer AccountID | Signer.SigningPubKey = `F1` ref | `STTx.cpp:670-725, 772-793` |
| Batch signers | raw `serializeBatch(...)` ‖ BatchSigner.Account (single) / ‖ signer AccountID (multi) | `F1` ref | `STTx.cpp:640-655, 735-757` |
| **PQKeySignature** | raw `SMT\0` ‖ tx fields without signing fields (excludes TxnSignature, Signers, PQKeySignature) ‖ tx `Account` | the key form in `PQPublicKey` | `PQKeySet.cpp:112-128@U`; `Sign.cpp:133-147` |
| Manifest (both sigs) | raw `MAN\0` ‖ fields without signing fields | key forms carried **in the manifest** | `Manifest.cpp:296-326@U` |
| Validator-list blob | raw base64-decoded blob | publisher manifest's signing key form | `ValidatorList.cpp:64-76, 1455-1460@U` |
| **Validation** | **32-byte signing hash** (`getSigningHash()`) as M | SigningPubKey = `F2` ref → manifest cache | `STValidation.cpp:131-139@U`; `RCLConsensus.cpp:822@U` |
| **Proposal** | **32-byte `proposal.signingHash()`** as M | nodepubkey = `F2` ref → manifest cache | `RCLCxPeerPos.cpp:42-52@U`; `RCLConsensus.cpp:249@U` |
| Handshake | **not UOV** (node identity stays classical) | n/a | `Handshake.cpp:295@U` |
| PayChan claim / MessageKey | **refused** for UOV | n/a | `PaymentChannelCreate/Claim.cpp`, `AccountSet.cpp:145@U`; `ChannelAuthorize.cpp`, `ChannelVerify.cpp@U` |
| Domain attestation (UK) | `attestationData()` raw via `signAs` | master key | `Commands.cpp:377-378@UK`; `SigningKeys.cpp:135-146@UK` |

- **Transactions, validations and proposals never carry the key.** Transactions use the 21-byte `F1`. Validations and proposals use the 33-byte `F2`. **Only manifests carry full key forms** (master and/or signing). Only `PQKeySet.PQPublicKey` carries an account key form.
- The UOV key form is **not accepted as a SigningPubKey** (`signingKeyAccountID` returns none for it; `preflightCheckSigningKey` → `temBAD_SIGNATURE`; `Transactor.cpp:125-134@U`; test "The UOV key form is not a SigningPubKey", `UOVKey_test.cpp:1408@U`).
- Batch **inner** transactions' signatures are not checked (existing rule); `checkPQKeyReferences` is skipped for them (`Transactor.cpp:1102-1107@U`).
- Proposals: `signature_` buffer raised from 72 to 135 bytes (`RCLCxPeerPos.h@U` diff). The pre-check requires a `F2` key + exactly 135 bytes + QuantumUOV, or secp256k1 + 64..72 bytes (`PeerImp.cpp:115-124@U`).

## F. The key reference scheme
### F1. Account keys (ledger-resident)
- **New ledger entry** `ltPQ_PUBLIC_KEY = 0x0092`, name `PQPublicKey`, RPC `pq_public_key`. Fields: `PQPublicKeyType` (UInt8, =1), `PQPublicKeyData` (VL, the 46,591-byte cpk, **without** `F0 01`), `Owner`, `OwnerNode`, `PreviousTxnID`, `PreviousTxnLgrSeq` (`ledger_entries.macro:632-646@U`).
- **Keylet** = `sha512Half(uint16 'k' = 0x006B ‖ keyID[20])` (`Indexes.cpp:118, 597-601, 131-134@U`). The keyID is RIPEMD-160(SHA-256(`F0 01`‖cpk)).
- **New tx** `ttPQ_KEY_SET = 96`, `PQKeySet`, gated on `featureQuantumUOV`. Fields: `PQPublicKey` (opt), `PQKeyID` (opt), `PQKeySignature` (opt, **not signed**) (`transactions.macro:1085-1096@U`). Not delegable (`protocol_autogen/transactions/PQKeySet.h@U` header comment).
  - Publish: exactly one of `PQPublicKey` / `PQKeyID` (`PQKeySet.cpp:65-70@U`). `PQPublicKey` must be a key form (`:83-88`). Proof of possession: either a 135-byte `PQKeySignature` by that key (`:90-98, 112-128`, else `tefBAD_SIGNATURE`), **or** the tx's own `SigningPubKey` is the `F1` reference of that key (`:100-107`, else `temMALFORMED`). In the second case the publishing tx resolves its own reference from its `PQPublicKey` field (`STTx.cpp:281-296@U`).
  - Already published → `tecDUPLICATE` (`:133-141`).
  - Delete: `PQKeyID` only, `Owner` must be the tx Account (`tecNO_ENTRY` / `tecNO_PERMISSION`, `:143-156`). `AccountDelete` also removes the account's entries (`AccountDelete.cpp@U` diff).
  - **Fee** = base fee + **1 drop per byte of `PQPublicKey`** (46,593 drops) (`PQKeySet.cpp:50-60@U`; test `UOVKey_test.cpp:519-520@U`). **Reserve** = one owner reserve; OwnerCount +1 (`PQKeySet.cpp:174-202@U`).
  - The publisher (`Owner`) need not be the account that signs with the key. Anyone holding the secret can publish it, and the Owner can delete it later (tests `UOVKey_test.cpp:524-536, 1043-1078@U`).
  - Relay: a publishing PQKeySet is relayed only once applied or queued locally, and at most one per account per open ledger (`NetworkOPs.cpp:1646-1667, 1925-1945@U`).
- Invariant `ValidPQPublicKey`: QuantumUOV is on, the type is known, the data is exactly 46,591 bytes, the entry sits at the keylet of its own key id, and the Owner exists (`PQPublicKeyInvariant.cpp:30-68@U`).
- **How a tx names the key:** `SigningPubKey` (tx, `Signers[]`, `CounterpartySignature`, `SponsorSignature`, `BatchSigners[]`) = `F1‖keyID`. The signer's AccountID = keyID (`signingKeyAccountID`, `PQPublicKey.cpp:402-412@U`). So the account whose address is the keyID uses it as a master key. Any account can use it as `RegularKey = keyID` or in a `SignerList` entry `Account = keyID` (tests `UOVKey_test.cpp:524-536, 905@U`).
- **Resolution, in two stages:**
  1. `checkValidity(router, tx, rules, pqKeyLedger)` (`apply.cpp:69-150@U`). Before QuantumUOV, any `F1` → `SigBad`, never cached as BAD (`:113-115`; `sigBadIsFinal`, `:178-185`). The screening ledger is **the open ledger** for `submit`/`sign` and local processing (`Submit.cpp:106-110@U`; `NetworkOPs.cpp:1505@U`; `TransactionSign.cpp:746@U`), and the **last validated ledger** for peer txs and `submitTransaction` (`PeerImp.cpp:3188-3192@U`; `NetworkOPs.cpp:1436-1439@U`). An unresolved reference is **deferred** (no verdict). A good verdict is cached only if every reference resolved. A bad verdict is cached (`apply.cpp:121-149`).
  2. Preclaim `checkPQKeyReferences` against **the view the tx applies to**. A missing entry → **`terNO_PQ_KEY`** (retry class). A failing signature → `tefBAD_SIGNATURE` (`Transactor.cpp:966-1000@U`). The tx can apply later, once the key is published (test `UOVKey_test.cpp:1043-1078@U`).
- **Untrusted lookup:** the resolved key form must hash to the referenced key id, else "PQ key reference does not match key." (`STTx.cpp:484-487@U`). A wrong reference therefore resolves to nothing (`terNO_PQ_KEY`) or fails verification.
- Caches: a 64-entry LRU of expanded account keys (≈20.6 MB). A key enters only after a good verify (`PQPublicKey.cpp:55-57, 558-585@U`). Caching does not change any bytes.
- `terNO_PQ_KEY` = **-81** in U (append after `terTICKET_RESERVED` = -82; `TER.h:216-237@U`; JS `definitions.json:7186@JS`).
- `ledger_entry {"pq_public_key": <r-address | 40 hex | 42-hex F1 ref>}` (`LedgerEntry.cpp@U` diff).

### F2. Validator and publisher keys (manifest-resident, no ledger object)
- A manifest's `sfPublicKey` / `sfSigningPubKey` may hold a **46,593-byte key form**. It is parsed to `PublicKey` = `F2‖sha512Half(form)`, and the form is kept in `masterKeyForm` / `signingKeyForm` (`Manifest.cpp:63-81, 127-195@U`; `Manifest.h:106-119@U`).
- Size limits: `kMaxClassicalManifestBytes = 358`; `kMaxManifestBytes = 96,000` (largest real one, UOV master + UOV signing = 93,608) (`Manifest.h:216, 224-246@U`). A peer's manifest is held to 96,000 only while QuantumUOV is on in the **validated** ledger (`maxManifestBytes`, `Manifest.cpp:256-260@U`). TMManifests is split into messages of ≤ **32 MiB** (`Message.h:40@U`; `OverlayImpl.cpp:106-122@U`).
- A peer resolves a validation's or proposal's `F2` reference through **`ManifestCache::getSigningKeyForm`**: signing key → master key → current manifest's `signingKeyForm` (`Manifest.cpp:448-462@U`; `PeerImp.cpp:1957-1968, 2543-2545@U`). **No ledger lookup.**
- `F2` references appear as validator identities in `[validators]`, `[validator_list_keys]` (66 hex), list blobs `validation_public_key`, NegativeUNL, `UNLModify`, and `TMSquelch` (`ValidatorList.cpp:203, 1237, 1876@U`; `Ledger.cpp:710-747@U`; `Change.cpp:325@U`; `PeerImp.cpp:2972@U`).
- **Why 21 vs 33:** the code gives no rationale. It only shows that 33 = `PublicKey::kSize` ("Size of a secp256k1 or Ed25519 public key, and of a uov validator reference", `PublicKey.h@U`) and 21 = 1 + `AccountID::kBytes` (`PQPublicKey.h:86@U`). (Inference, not code: `F1` makes the signer's AccountID equal the key id, and `F2` fits every 33-byte validator-key slot.)

### F3. New SFields (U numbering; field-ID bytes computed by the standard rule)
| Field | Type (code) | nth | Field ID bytes | Signing |
|---|---|---|---|---|
| PQPublicKeyType | UINT8 (16) | 23 | `00 10 17` | yes |
| PQKeyID | UINT160 (17) | 5 | `05 11` | yes |
| PQPublicKeyData | VL (7) | 51 | `70 33` | yes |
| PQPublicKey | VL (7) | 52 | `70 34` | yes |
| PQKeySignature | VL (7) | 53 | `70 35` | **no** (`kNotSigning`) |
(`sfields.macro:33, 174, 339-341@U`.) VL length prefixes: 46,593 → `F1 85 40`; 46,591 → `F1 85 3E`; 135 → `87`; 21 → `15`; 33 → `21`.

## G. Validator side (U, UK)
- Config: `[validator_ephemeral_key_type] uov` with a `[validator_token]`. A `[validation_seed]` cannot be UOV (`ValidatorKeys.cpp:62-83@U`). The token's `validation_secret_key` must be **32 bytes = the UOV sk_seed** (`:96-104`). The pubkey is derived as the `F2` reference and must equal the manifest's signing key, and the pair must pass `manifestKeysEnabled(m, true)` (`:106-117`). The secret is expanded once to 278,087 bytes (`:121-135`).
- Master key can be secp256k1, Ed25519 or UOV. A UOV master signs only a UOV signing key (`Manifest.cpp:204-217@U`). NodeID = calcNodeID(master `PublicKey`), i.e. of the `F2` reference for a UOV master.
- Before QuantumUOV (in the previous ledger's rules) the node does not validate or propose with a UOV key (`RCLConsensus.cpp:976-993@U`).
- **What a peer needs to check a UOV validation:**
  - QuantumUOV enabled in its validated ledger. Otherwise the validation is dropped and charged `kFeeInvalidData` (`PeerImp.cpp:2560-2568@U`).
  - The validator's **current manifest** (with the signing key form) already in its ManifestCache. Otherwise the validation is dropped, **no charge, not relayed** (`:2570-2577`). Proposals behave the same (`:1957-1968`).
  - Then pqov verify over the 32-byte signing hash.
  - Cluster peers get no shortcut for UOV (`PeerImp.cpp:1404-1406, 3256@U`).
  - Manifests whose keys the rules refuse are skipped (`OverlayImpl.cpp:704-709@U`). An invalid UOV manifest is charged `kFeeInvalidSignature` (`:736-739`).
- Lists:
  - A publisher manifest can be UOV (≤ 96,000 B). The list carries **no UOV validator manifests** (`kMaxListedValidatorManifestBytes = 358`, `Manifest.h:253@U`; `ValidatorList.cpp:1041-1042@U`), so peers must relay those manifests.
  - A list from a UOV publisher received before QuantumUOV is kept (`ListDisposition::Kept`) and applied on enablement (`ValidatorList.cpp:1081-1128, 1276-1364@U`).
  - The peer port serves a UOV publisher's list at `/vl/<66-hex ref>` (`API-CHANGELOG.md@U`).
- **UK tool output:**
  - Key file JSON: `key_type:"uov"`, `public_key` = hex **key form** (46,593 B), `reference` = hex `F2` ref, `secret_key` = hex 32-byte seed, `token_sequence`, `revoked`, optional `manifest` (hex), `domain`, and pending fields (`SigningKeys.cpp:383-427, 238-300@UK`).
  - Token = base64 of JSON `{"validation_secret_key": hex32, "manifest": base64}` (`SigningKeys.cpp:180-186@UK`).
  - A UOV signing key is printed as `# uov signing key reference: F2…`, with a reminder to set `[validator_ephemeral_key_type] uov` (`Commands.cpp:59-79@UK`).
  - Commands: `create_keys --key-type uov`; `create_token`/`start_token`/`finish_token --token-key-type uov` (default `uov` under a UOV master); `sign_list`/`verify_list` (`Commands.cpp:383-445, 820-990@UK`).
  - An external master or signing key cannot be UOV (`Commands.cpp:416-418@UK`; `SigningKeys.cpp:519-521@UK`).
  - UK changes no protocol bytes against U. It adds only `makeManifest*` helpers that sign `MAN\0`‖fields as before (`Manifest.cpp:378-464@UK`).

## H. AlphaNet branch (AN) renumbering: the wire numbers differ from U and JS
The last commit `09586011b2` "Renumber UOV into the alphanet registry table" changes (`gh api commits/0958601…`):
| Item | U / JS | **AN** | Citation @AN |
|---|---|---|---|
| ttPQ_KEY_SET | 96 | **242** | `transactions.macro:1090` |
| ltPQ_PUBLIC_KEY | 0x0092 | **0x0214** | `ledger_entries.macro:640` |
| keylet namespace | `'k'` (0x006B) | **`'8'` (0x0038)** | `Indexes.cpp:118` |
| sfPQPublicKeyType UINT8 | 23 (`00 10 17`) | **247** (`00 10 F7`) | `sfields.macro:33` |
| sfPQKeyID UINT160 | 5 (`05 11`) | **254** (`00 11 FE`) | `sfields.macro:174` |
| sfPQPublicKeyData VL | 51 (`70 33`) | **245** (`70 F5`) | `sfields.macro:339` |
| sfPQPublicKey VL | 52 (`70 34`) | **246** (`70 F6`) | `sfields.macro:340` |
| sfPQKeySignature VL | 53 (`70 35`) | **247** (`70 F7`) | `sfields.macro:341` |
| terNO_PQ_KEY | -81 | **-1** | `TER.h:237` |
Key forms, prefixes `F0/F1/F2`, sizes, hashes, the signed bytes and the amendment name are the same in AN and U. AN also turns the 1 MiB peer socket buffers back on (from the Dilithium branch) (`PeerImp.cpp:205-217@AN`).

## I. xrpl.js vs rippled
Same as U:
- the forms, key id, key hash and validator reference;
- seed → sk_seed;
- STX/SMT signing data;
- account reference → AccountID;
- NodeID of an `F2` reference;
- `PQKeySignature` not signing;
- tx 96 / ledger 146 (0x0092) / nth 51, 52, 53, 23, 5 / `terNO_PQ_KEY` -81 (`definitions.json:2302-2330, 3412, 3462, 5255, 7186, 7251@JS`).

The same three seed vectors are in both repos (`ripple-keypairs/test/fixtures/uov.json@JS` = `src/tests/libxrpl/protocol/UOV.cpp:54-96@U`).

Differences:
1. **Numbering matches U, not AN.** JS would mis-encode PQKeySet / PQPublicKey / `terNO_PQ_KEY` on AlphaNet if it runs AN.
2. **Own TypeScript UOV**, a port of pqov fac2ec1 portable code (`signing-schemes/uov/ov.ts:9-12@JS`), not the C library. It checks byte-exact against 3 vectors (keys and signatures with fixed salts). Salt = `randomBytes(16)` (`uov/index.ts:114@JS`).
3. JS private key = **`F0 01` ‖ 32-byte seed (34 bytes)** (`uov/index.ts:21-22, 53-54@JS`). rippled's SecretKey is the bare 32-byte seed. This is local only and not on the wire.
4. JS `verify` needs the key form and has no ledger or manifest lookup (`uov/index.ts:117-126@JS`). `Wallet.verifyTransaction` uses `wallet.keyForm` (`Wallet/index.ts@JS`).
5. **No helper builds `PQKeySignature`** (no occurrence outside the model). Only self-signed publish is supported out of the box.
6. Autofill adds `keyBytes × load_factor` drops to the base fee (`sugar/autofill.ts:417-423@JS`). xrpld adds the bytes to the base fee, and the normal load scaling applies to the total (`PQKeySet.cpp:50-60@U`). These are not checked to be equal under load.
7. JS has no validator manifest, list or validation support for UOV beyond `uovValidatorReference` and `deriveNodeAddress` (`ripple-keypairs/src/index.ts:164-198@JS`). `ripple-address-codec` is unchanged (consistent: UOV has no base58).

## J. Spec drift and design docs
- PR #8825 body: "Spec: `xls-quantum-uov.md` and its FV companion `xls-fv-quantum-uov.md` (drafts, not yet published)". JS cites "XLS quantum-uov 3.3 / 3.4" (`uov/index.ts:11, 105@JS`). **No UOV XLS is published.** A read-only search of XRPLF/XRPL-Standards discussions and PRs for "UOV" found nothing. Discussion #295 is the Dilithium one. So I could not diff against an XLS.
- Origin: Xahau/xahaud PR #892 "Post Quantum Signing" (Richard Holland, open). From its PR body only (I did not read the xahaud code), it differs from U in these ways:
  - amendment `PQSignatures`;
  - the **inline key form allowed as SigningPubKey**;
  - ledger object `ltPUBLIC_KEY` with a `ReferenceCount`;
  - no validator keys;
  - Hooks `util_verify`.
  U keeps the forms and the pqov build but drops inline signing and adds PQKeySet, the `F2` validator references and manifests.
- pages.xrpl.foundation/quantum-migration (read via WebFetch summary, so lower confidence):
  - It agrees on 46,591 / 135 / 321,300.
  - It states "node identities stay secp256k1".
  - It says AlphaNet keys are 21 of 21 Dilithium and UOV has "not run yet".
  - It lists #8825 at head `5576160269` "stacked on ML-DSA-44". **That is stale:** #8825 now points to `7e8166c5b1` on develop. It does not mention the 21/33-byte references or any ledger object.

## K. TODO / draft items that could change bytes
- No `TODO`/`FIXME` was added in the UOV code (scan of every U-changed file found only pre-existing ones). But all three PRs are **draft**, and the branch heads are dated 2026-12-03/04.
- **The numbering is not final.** U/JS use 96 / 0x0092 / 'k' / nth 23, 5, 51-53 / -81. AN uses 242 / 0x0214 / '8' / nth 245-247, 254 / -1. One of the two will change.
- The 3 test vectors were generated by `sandbox-dangell7 quantum-signatures/harness/gen_uov_vectors` from pqov's portable build (`UOV.cpp:39-41@U`). Nothing in U or JS compares against pqov's own NIST KAT digest (`SHA256SUMS@PQOV`: `Ip-pkc` = `cf1de4ef…f592`), even though the cmake comment mentions it.
- `PQPublicKey.h:74-81@U` reserves new type bytes for other parameter sets. Only `0x01` exists.

## L. Reusable vectors
1. `src/tests/libxrpl/protocol/UOV.cpp:54-96@U` = `ripple-keypairs/test/fixtures/uov.json@JS`. Each gives sk_seed → SHA-256(key form), key id, `F1` ref, key hash, `F2` ref, message, fixed salt, 135-byte signature. Vector 0: seed `000102…1F` → keyID `6CC356BC0F87F99450C66C29043BC4EC314B4CDD`, `F2F10881923F92FF762D348289F532EEA5EA4E74CA885EFE128E40040BDC100DA7`, salt `A0A1…AF`, message = ASCII "xrpld uov test vector message 0.".
2. NodeIDs of the three `F2` refs: `27E1E8F1…35D7`, `C3891596…5C7C`, `F933D879…66D1A3` (`UOV.cpp:201-216@U`).
3. Codec round-trip of a PQKeySet and a PQPublicKey entry (`ripple-binary-codec/test/pq-key-set.test.ts@JS`). Only the U numbering is covered.

## Impact on us
**Rust SDK needs:**
- A UOV OV-Ip **pkc** signer/verifier that is byte-compatible with pqov fac2ec1: SHAKE256, AES-128-CTR (full rounds), 16-byte salt, 256 vinegar tries. Keygen must be from a 32-byte seed. Use the vectors above, with fixed salts, as KATs.
- KeyType `uov`. sk_seed = sha512Half(family-seed entropy). Family seed stays 0x21 `s…`. Key type is passed separately.
- Key forms: key form `F0 01‖cpk`, account ref `F1‖RIPEMD160(SHA256(keyform))`, validator ref `F2‖sha512Half(keyform)`. AccountID of `F1` = its 20 bytes.
- Codec:
  - `PQKeySet` tx and `PQPublicKey` ledger entry, with **switchable numbering** (U vs AN table in section H).
  - Fields PQPublicKeyType, PQKeyID, PQPublicKeyData, PQPublicKey, PQKeySignature (**non-signing**).
  - `terNO_PQ_KEY`.
  - 3-byte VL lengths (`F1 85 40`).
- Builders:
  - publish (self-signed with `F1`, or with `PQKeySignature` over SMT data + Account);
  - delete;
  - fee = base + 46,593 drops, plus one owner reserve.
- Signing: single, multi, batch and role signatures with `SigningPubKey = F1 ref`, signing raw STX/SMT data. No base58 for UOV keys (hex only).
- Treat `terNO_PQ_KEY` as retryable.

**Our validator engine needs, to verify UOV traffic:**
- Gating: QuantumUOV in the validated ledger for peer traffic, and the apply view's rules for transactions.
- Manifests: parse ≤96,000-byte manifests with key forms. Map each to `F2` refs. Verify both sigs over `MAN\0`‖fields with the forms. Keep **signing-key-ref → current manifest key form** (that is how validations and proposals resolve; no ledger lookup). Handle TMManifests split at 32 MiB.
- Validations and proposals:
  - `SigningPubKey`/nodepubkey = 33-byte `F2`. The signature is exactly 135 bytes over the **32-byte signing hash**.
  - If no manifest is known yet, drop without penalty and do not relay.
  - NodeID = RIPEMD160(SHA256(`F2` ref)) for a UOV master.
- Transactions:
  - For each `F1` reference (tx, Signers, Counterparty/Sponsor, BatchSigners), read `PQPublicKey` at keylet sha512Half(ns‖keyID) **from the view the tx applies to**.
  - Rebuild `F0‖type‖data`. Check RIPEMD160(SHA256(form)) == keyID. Verify.
  - Missing entry → `terNO_PQ_KEY`. Bad signature → `tefBAD_SIGNATURE`.
  - A publishing PQKeySet resolves its own key from its `PQPublicKey` field.
  - Model PQKeySet apply (owner dir, OwnerCount, fee, `tecDUPLICATE`) and the `ValidPQPublicKey` invariant.
- Lists: UOV publisher (`F2` in config) signs the raw blob. Listed validators are `F2` hex. A UOV validator's manifest is not in the list, so it comes from peers.
- Performance: verify from a cold key needs an expansion to 321,300 bytes (about 3.2 ms portable per the XRPLF page). Cache expanded keys as rippled does (64 account keys + retained trusted validator keys). This does not affect bytes.
