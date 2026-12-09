# XRPLF Falcon-512 ("falcon") on XRPL: byte-level spec (research 2026-12-08)

Refs (every branch head read with `gh api repos/<repo>/branches/<ref>` at 2026-12-08 15:13Z, then fetched at depth 1 into local clones under `research/evidence/falcon-src/`, which is git-ignored; HEADs verified after fetch):
- **F** = XRPLF/rippled `xrplf/falcon` @f8b9b53bea (committed 2026-12-06 23:00Z). It is develop@d91e7475bc + 3 Falcon commits (a258ce9 build, 4c76a0b keys, 407b748 erase) + a merge of `xrplf/validator-algorithms` (1b3ca20, 0f34dcb: the key algorithm table) + 81d08da, 6cb243e, f8b9b53. No PR is open for it (a `gh pr list` search for "falcon" finds none).
- **FVK** = `xrplf/falcon-validator-keys` @40e12d62a0. F + 99 commits: the validator-keys tool (#8223) merged in, plus f252d10 and 40e12d6. No protocol changes against F.
- **AUF** = `xrplf/alphanet-uov-falcon` @8b755aec22. It is the old AlphaNet branch `xrplf/alphanet-quantum-uov`@69ab2cd898 (the AN pin of `rippled-uov-spec.md`) + 4 Falcon commits ported onto it (19688fa, 5198c94, 5e8690e, 8b755ae). It has **no** key algorithm table.
- **AN** = `alphanet` @f55c277147. A compose commit whose tree equals its parent **3d9b1abff8**. 3d9b1abff8 is the build AlphaNet runs: `3.5.0-alphanet.3+3d9b1ab`, image `alphanet-3d9b1abf`, deployed 2026-12-07 06:44Z. `gh api compare 3d9b1ab...f55c277` shows 1 commit ahead and 0 files changed. It is composed from develop@b001f58c (2026-11-04) + 25 branches, one of them AUF@8b755ae, with options `force_supported: ON` and `renumber: OFF` (compose commit message). 3d9b1ab itself only adds a Falcon gate to the smart-contract `check_sig` host function.
- **JS** = XRPLF/xrpl.js `xrplf/falcon` @3522e88f8f. It is main@ae78d9ac49 + 4 commits (fde1ce3, 5c37fed, 4a12f7b, 3522e88). There is no Dilithium in it.
- **JSAN** = xrpl.js `alphanet` @5f3403b5bb, a compose of 2026-11-06 (composed_sha 82124d8c). **It has no Falcon at all.**
- **OQS** = open-quantum-safe/liboqs @5a1a854b0dc9f2141bdc771c555ee60c37950183 (tag 0.16.0). Rippled builds only `src/sig/falcon/pqclean_falcon-padded-512_clean/`. The last change to that directory is 7e5dbaf2e8 (2024-03-06, #1710 "Support Falcon PADDED format"). Its upstream is PQClean@1eacfdafc1, spec-version 20211101 (`docs/algorithms/sig/falcon.yml@OQS`).
- **NOBLE** = paulmillr/noble-post-quantum @a23736036d (tag 0.7.1), `src/falcon.ts`. This is the version JS locks (`package-lock.json`: 0.7.1).
- **FNDSA** = pornin/rust-fn-dsa v0.3.0 @daf14859b5 and v0.4.0 @dc1832bc75.
- **LIVE** = read-only calls on 2026-12-08 15:13-15:26Z:
  - the AlphaNet status feed (`https://alphanet.ws.xrplf.org/status/api/network`);
  - the public JSON-RPC (`server_info`, `ledger_entry`, `manifest`, `account_info`, `server_definitions`);
  - the validator list at `https://alphanet.vl.xrplf.org/vl.json`.

Line numbers are F's unless marked @AN, @AUF, @FVK, @JS or @OQS. Amendment IDs are SHA-512Half of the name. The method gives the known Quantum ID `8BDE7A46…390B`.

## A. Which Falcon: round-3 Falcon-512, padded signatures, PQClean "clean" code
- **Library.** `cmake/deps/liboqs.cmake:3-17` FetchContent liboqs @5a1a854b ("the liboqs 0.16.0 release tag"). Only sources are fetched (`SOURCE_SUBDIR none`), and only the **9 files of `pqclean_falcon-padded-512_clean`** are compiled: codec, common, fft, fpr, keygen, pqclean, rng, sign, vrfy (`:32-44`). No patches. A `.clang-tidy` is written into the fetched tree (`:21`). The AVX2 and AArch64 sets, which use native floats, are **not** built (`:27-31`).
- **Shims, from xrpld.**
  - `cmake/deps/falcon_shims/fips202.{h,c}` implements PQClean's incremental SHAKE256 API on OpenSSL `EVP_shake256` + `EVP_DigestSqueeze` (`fips202.c:19-54`). This is plain SHAKE256 and changes no output.
  - `randombytes.h:19-26` maps `randombytes` to `xrpl_falcon_randombytes`, which fills from `cryptoPrng()` (`SecretKey.cpp:53-59`).
  - liboqs's own `pqclean_shims` and `oqsconfig.h` are not used (`liboqs.cmake:45-52`).
- **Parameter set.** Falcon-512 (logn 9, n 512, q 12289), NIST level I. `api.h@OQS`: pk **897**, sk **1281**, sig **666**, ALGNAME "Falcon-padded-512".
- **Round-3 Falcon, not FN-DSA (draft FIPS 206).** No FIPS 206 draft exists in any branch, and there is no XLS for Falcon (a search of XRPLF/XRPL-Standards finds only #79 and #295; #295 is the ML-DSA XLS). The upstream PQClean code follows the round-3 spec v1.2 (`falcon.yml@OQS`: spec-version 20211101). Concretely:
  - **Message hashing:** `hm = HashToPoint(SHAKE256(nonce40 ‖ M))`. 16-bit words are read **big-endian** (`w = buf[0]<<8 | buf[1]`) and kept if `w < 61445`, then reduced mod 12289 (`common.c` hash_to_point@OQS; `pqclean.c:178-186, 266-274@OQS`).
  - No hashed public key and no domain-separation or context byte enter the hash; **no context string, no pre-hash**.
  - Signing, verifying and the restart loop all reuse the same nonce and the same `hm` (`pqclean.c:196-208@OQS`). Contrast FNDSA 0.4.0, which hashes `nonce ‖ mu`, where `mu = SHAKE256(hpk ‖ 0x00 ‖ len(ctx) ‖ ctx ‖ M)`, and reads words little-endian (`fn-dsa-comm/src/lib.rs:180-265`).
- **Signature format: padded, fixed 666 bytes** (`pqclean.c:28-33, 286-299@OQS`):

  | Bytes | Content |
  |---|---|
  | 1 | header `0x39` = 0x30 + logn |
  | 40 | nonce r (random) |
  | 625 | compressed s2 (`comp_encode`), then **zero bytes** to fill |

  Signing loops until the compressed s2 fits in 625 bytes (`pqclean.c:196-208@OQS`). xrpld `logicError`s if the length is not 666 (`FalconAlgorithm.cpp:41-48`). Live AlphaNet signatures end in 7-11 zero bytes (LIVE, parsed manifests).
- **666 is enforced exactly on every verify.** `verifyFalcon` returns false unless `sig.size() == 666` (`FalconAlgorithm.cpp:51-61`; the same at `PublicKey.cpp:354-364@AN`). PQClean's verify **also accepts** the unpadded compressed form of the same signature (any length with an exact decode, `pqclean.c:246-264@OQS`). xrpld refuses it because "a second encoding would let anyone change a transaction's ID" (`FalconAlgorithm.cpp:51-53`; test `Falcon.cpp:305-336`).
  - Padding bytes must be zero (`pqclean.c:254-260@OQS`).
  - `comp_decode` rejects "-0", |s| > 2047 and nonzero unused bits (`codec.c:438-465@OQS`).
  - `modq_decode` rejects a public-key coefficient ≥ 12289 and nonzero trailing bits (`codec.c:100-110@OQS`).
  - So a (nonce, s2) pair has one encoding.
- **Randomized (hedged) signing.**
  - `do_sign` draws the **40-byte nonce first**, hashes it, then draws a **48-byte sampler seed**, and seeds `SHAKE256(seed)` for the ChaCha20 sampler PRNG (`pqclean.c:173-194@OQS`).
  - Both come from `cryptoPrng`. So signatures, and therefore transaction IDs, are not reproducible (two signatures of one Payment: JS fixture `signedBlob` hash `F79EAEFC…` vs `xrpldSignedBlob` hash `FF3DE802…`).
  - With the 88 bytes of randomness injected, signing is deterministic.
- **Floating point.** The "clean" set emulates binary64 with integers (`fpr.h@OQS`), so keygen and signing give the same bytes on every CPU and rounding mode (`liboqs.cmake:27-31`). Test `rounding_mode_does_not_change_results` (`Falcon.cpp:338-358`) re-derives the seeded key under all four rounding modes. Verification uses no floating point. This answers XLS-295 §4.1 ("constant-time floating-point arithmetic (a deployment hazard for Falcon)").

## B. KeyType, key encodings, recognition, Base58
- `KeyType::Falcon = 5`, string `"falcon"`. In F, from the key table row `key_algorithms.macro:54-64` (`KeyType.h:8-20`). In AN, explicit: `Secp256k1=0, Ed25519=1, P256=2, Dilithium=3, UOV=4, Falcon=5` (`KeyType.h:8-15@AN`; P256 comes from the `xrplf/p256` branch). It is internal and never on the wire.
- **Public key = 897 raw PQClean bytes, no XRPL prefix.** Header `0x09` = 0x00 + logn, then `modq_encode(h)`: 512 × 14 bits = 896 bytes (`falcon.h:17-20`; `falcon_keys.c:42-46`; `PublicKey.h:54-56, 75`; the row's `(0x09)`, `key_algorithms.macro:59`; AN names it `kFalconPublicKeyHeader`, `Protocol.h:678@AN`).
- **Secret key = 1281 raw PQClean bytes.** Header `0x59` = 0x50 + logn, then `trim_i8_encode(f, 6 bits)` 384 B ‖ `trim_i8_encode(g, 6 bits)` 384 B ‖ `trim_i8_encode(F, 8 bits)` 512 B (`falcon_keys.c:13-41`; `SecretKey.h:29-30`). G is recomputed when needed (`complete_private`, `falcon_keys.c:133`).
- **Signature = 666 bytes** (section A). No DER.
- **Recognition is by size and header byte.**
  - F: `keyAlgorithmOf` matches 897 bytes with first byte `0x09` (`KeyAlgorithm.cpp:31-42`), so 897 bytes starting `0x0A` is not a key (`Falcon.cpp:240-246`).
  - AN: `publicKeyType` checks `size == 897 && slice[0] == 0x09` after the 33/21/1312/65-byte cases (`PublicKey.cpp:268-298@AN`).
  - F's `PublicKey` stores 33 bytes inline or 897 on the heap (`PublicKey.cpp:152-178`). AN's allows up to 1312 (`PublicKey.cpp:245-263@AN`).
- **`publicKey ↔ secret`.** `derivePublicKey(Falcon, sk)` → `xrpl_falcon_public_from_secret`, in four steps (`falcon_keys.c:92-152`):
  1. Decode the 1281 bytes completely (header `0x59`).
  2. `complete_private` must give a G with coefficients in [-127, 127].
  3. `compute_public` (h = g/f mod q) must succeed.
  4. Re-encode pk.

  Anything else throws `invalid_argument`, and `tryDerivePublicKey` returns none (`FalconAlgorithm.cpp:88-98`; `SecretKey.cpp:411-432`).
- **Base58 tokens.** These are the normal XRPL types, carrying the full keys. No new type byte. Prefixes and lengths below are computed for every possible payload with these headers:

  | Token | Type byte | Payload | Base58 length | Starts with |
  |---|---|---|---|---|
  | NodePublic | 0x1C (28) | 897 B (`09…`) | **always 1232** | **`hf`** |
  | AccountPublic | 0x23 (35) | 897 B | always 1232 | `ht` |
  | NodePrivate | 0x20 (32) | 1281 B (`59…`) | always 1756 | `L9` |
  | AccountSecret | 0x22 (34) | 1281 B | always 1756 | `ML` |
  | FamilySeed | 0x21 (33) | 16 B | 29 | `s` (unchanged) |

  - The rules are `tokens.cpp:305-337` (`maxTokenPayload` 897/1281, `maxTokenChars` 1232/1757; 1757 is the bound for any 1281-byte payload) and `decodeBase58Token`'s cap (`tokens.cpp:376-382`). The reference decoder caps input at 1757 characters (`:270-274`). b58_fast falls back to b58_ref only for the four key token types up to those bounds (`tokens.h:72-98`).
  - AN raises the caps to Dilithium's (1799/3503 characters, 4096 in `decodeBase58`; `tokens.cpp:274, 313-332@AN`). Falcon tokens decode in both.
  - The 6 AlphaNet validator keys in the status feed are 1232-character `hf…` NodePublic tokens. Each decodes to 897 bytes, header `09`, with a good checksum (LIVE).
- **AccountID / NodeID = RIPEMD-160(SHA-256(all 897 bytes))** (`calcNodeID`, `PublicKey.cpp:225-233`; `calcAccountID` unchanged). Checked: the JS vector key gives `rEhdoydvjTGJ5L3UQE2vn9Du2nQDNt1gtK`, the fixture's address.
- **No `F0`/`F1`/`F2` forms for Falcon, and no type byte.**
  - F has no `PQPublicKey`, `PQKeySet`, references or Dilithium code at all. A 21- or 33-byte `F1`/`F2` is no key there.
  - In AN the forms exist only for UOV: `pq::KeyType { UovIp = 0x01 }` is the only value (`PQPublicKey.h:79-80@AN`), and `isKeyReference` → `KeyType::UOV` (`PublicKey.cpp:279-285@AN`).
  - xrplf/quantum@683bd97 has `01` = UOV (reserved) and `02` = ML-DSA-44 (`catchup-2026-12-07-review.md`, answer 3). Falcon has none.
  - So **a Falcon key always travels in full, 897 bytes**, in every `SigningPubKey`, manifest, list, proposal, validation and handshake. Inference: if XRPLF adds Falcon references later, `03` is the next free type byte, but no code says so.

## C. Seed → keypair, byte by byte (the f8b9b53bea "48-byte SHAKE256 seed")
`generateSecretKey(KeyType::Falcon, seed)` (`SecretKey.cpp:349-396`; byte-identical in AN, `SecretKey.cpp:743-810@AN`) runs these steps:
1. `seed16` = the 16-byte family-seed entropy. It is an ordinary `s…` FamilySeed token (type 0x21, 29 characters); `Seed.cpp` is unchanged. Key type is passed separately (`key_type: "falcon"`).
2. `input` = ASCII `"XRPL Falcon-512 key"` (19 bytes: `58 52 50 4C 20 46 61 6C 63 6F 6E 2D 35 31 32 20 6B 65 79`) ‖ `seed16`. That is **35 bytes, no length prefix, no NUL** (`SecretKey.cpp:351-355, 380-382`).
3. `seed48` = SHAKE256(`input`), first **48** output bytes (`falcon_keys.c:67-72`).
4. Exactly PQClean's `crypto_sign_keypair` with `seed48` in place of its `randombytes(seed, 48)` (`falcon_keys.c:74-80` vs `pqclean.c:57-62@OQS`):
   - `rng = SHAKE256(seed48)` (init, inject 48, flip).
   - `PQCLEAN_FALCONPADDED512_CLEAN_keygen(&rng, f, g, F, NULL, h, 9, tmp)`. Its internal retries draw further from the same stream.
5. Encode sk and pk as in B (`falcon_keys.c:13-48`, the same steps as `pqclean.c:63-105@OQS`).

Checks I ran (Python `hashlib`, no build):
- For `seed16 = 00 01 … 0F`, step 3 gives `68DC67934BD02718BCEC8544A58FD3D36F39365C7BB5BBAD77067E5B4ED129F02227E83337617C3488F6131F42198D57`. That is the value in `Falcon.cpp:166-173`.
- The JS fixture's public key for the same seed hashes (SHA-512Half) to `0415C929CDCA57C24F0B33C35A9B21D51EB7F524C196ED2457DA2475C823A0DE`, which is `kSeededPublicKeyHash`. **So rippled F and xrpl.js JS agree byte for byte on this seed.**

Other facts:
- **Before f8b9b53 the derivation was different.** In 4c76a0b (2026-12-05) keygen drew directly from SHAKE256(`input`), with no 48-byte stage; the old pinned hash was `F194D09E…EDD31` (f8b9b53 diff). Any Falcon key derived from a seed before 2026-12-06 23:00Z (F) or 2026-12-07 01:33Z (AUF, 8b755ae) maps differently. AN@3d9b1ab has the fixed code: `falcon_keys.c`, `falcon.h`, the shims and `liboqs.cmake` have the same blob IDs in F, AUF and AN.
- `generateKeyPair(Falcon, seed)` = `generateSecretKey` + `derivePublicKey` (the `default` case, `SecretKey.cpp:434-449`). There is no secp256k1-style generator and no account index. `keypairForSignature` (sign, wallet_propose) and `validation_create`, `[validation_seed]` and `[node_seed]` all use this path (`RPCHelpers.cpp:408`; `ValidationCreate.cpp:46-65`; `ValidatorKeys.cpp:116-117`; `NodeIdentity.cpp:46-55`).
- **Seed entropy is at most 128 bits** (`SecretKey.h:185-197`).
- `randomSecretKey(Falcon)` / `randomKeyPair(Falcon)` call PQClean `crypto_sign_keypair` with 48 bytes from `cryptoPrng` (`SecretKey.cpp:334-347`).
- **The validator-keys tool (FVK) uses the seeded path.** It makes both kinds of key from a *random 16-byte seed*:
  - master keys: `generateKeyPair(keyType, randomSeed())` (`SigningKeys.cpp:84-85@FVK`);
  - token keys: `generateSecretKey(keyType, randomSeed())` (`:308-310@FVK`).

  It stores only the 1281-byte secret (NodePrivate base58, `:191-195@FVK`), never the seed.
- **Secret encodings.** `[validator_token]` JSON `validation_secret_key` = hex of 32 or **1281** bytes (`Manifest.cpp:295-308`). `validation_create` returns `validation_private_key` as NodePrivate base58 (`ValidationCreate.cpp:61`).

## D. What is signed (all through PQClean `crypto_sign_signature`, 666 bytes, no context string)
| Surface | Message M given to Falcon | Key / where it travels | Citation |
|---|---|---|---|
| Tx single-sign | **raw** `STX\0` ‖ fields without signing fields; after fixCleanup3_4_0 the role prefix `CPT\0`/`SPN\0` | `SigningPubKey` (897 B, VL `C3 C0`) | `STTx.cpp:170-176, 214-246, 432-467`; `Sign.cpp:53-73` |
| Multisign (tx, Counterparty, Sponsor) | **raw** `SMT\0` (or `CPM\0`/`SPM\0`) ‖ fields ‖ signer AccountID (20) | `Signers[].SigningPubKey` | `STTx.cpp:482-557, 584-604`; `Sign.h:127-131` |
| Batch signer, single | **raw** `BCH\0` ‖ outer Account (20) ‖ outer Seq u32 ‖ Flags u32 ‖ count u32 ‖ inner txids ‖ BatchSigner.Account (20) | `BatchSigners[].SigningPubKey` | `STTx.cpp:469-480`; `Batch.h:14-28` |
| Batch signer, multi | the same, then ‖ BatchSigner.Account ‖ signer AccountID | `BatchSigners[].Signers[]` | `STTx.cpp:559-582` |
| Manifest (master and ephemeral) | **raw** `MAN\0` ‖ fields without signing fields | the manifest's `PublicKey` / `SigningPubKey` | `Manifest.cpp:203-221`; `Sign.cpp:75-99` |
| Validator list blob | **raw** base64-decoded blob bytes; `signature` = hex of 666 B | the publisher manifest's signing key | `ValidatorList.cpp:1385-1388` |
| PayChan claim (`channel_authorize`/`verify`, PaymentChannelClaim) | **raw** `CLM\0` ‖ channel (32) ‖ drops u64 | `PublicKey` of the channel | `PayChan.h:11-16`; `PaymentChannelClaim.cpp:80-86` |
| **Validation** | the **32-byte** `sha512Half(VAL\0 ‖ fields without signing fields)` | `sfSigningPubKey` 897 B | `STValidation.cpp:72-75, 131-135`; `STValidation.h:238-249` |
| **Proposal** | the **32-byte** `sha512Half(PRP\0 ‖ proposeSeq u32 ‖ closeTime u32 ‖ prevLedger ‖ position)` | `nodepubkey` 897 B, `signature` 666 B | `ConsensusProposal.h:239-252`; `RCLConsensus.cpp:248-252`; `RCLCxPeerPos.cpp:38` |
| **Handshake** | the **32-byte** TLS `sharedValue` | `Public-Key:` 1232-char `hf…`; `Session-Signature:` base64 of 666 B (888 characters) | `Handshake.cpp:203-208, 288-324` |
| Smart-contract `check_sig` (AN only) | raw `message` the contract gives | `pubkey` argument | `HostFuncImpl.cpp:35-50@AN` |

- **Digest surfaces sign the 32 digest bytes *as the message*.** `signDigest`/`verifyDigest` call `signFalcon`/`verifyFalcon` on `Slice{digest, 32}`; Falcon then hashes `nonce ‖ digest` (`FalconAlgorithm.cpp:63-74`). `mustBeFullyCanonical` is ignored.
- Every verify site checks `sig.size() == 666` (A). The proposal pre-check takes min = max = 666 from the key row (`PeerImp.cpp:114-120`; AN: `== kFalconSignatureSize`, `PeerImp.cpp:118-135@AN`). `RCLCxPeerPos::signature_` is a `static_vector<…, 666>` (`RCLCxPeerPos.h:104`; AN sizes it 2420 for Dilithium).
- There are no new fields, transactions or ledger entries in F. Falcon only lengthens VL values: 897 → `C3 C0`, 666 → `C2 D9`. A Falcon-signed Payment is 1644 bytes; its signing data is 979 bytes (JS fixture).

## E. Rules and gating
### E1. Amendment
- `XRPL_FEATURE(QuantumFalcon, Supported::Yes, VoteBehavior::DefaultNo)` (`features.macro:18`; `:18@AUF`; `:171@AN`). ID = SHA-512Half("QuantumFalcon") = **`8D0892BD662880DCB4ADA5A4B5D42C8CB6773E9C2A88FBBE63CBAC55B8CDA72D`**.
  - Computed by the standard naming rule; the same rule gives Quantum = `8BDE7A46…390B` and QuantumUOV = `B397C96A…542C`.
  - Confirmed live: the ID is in AlphaNet's `Amendments` object (index `7DB0788C…6EF4`) at validated ledger 943732, along with Quantum, QuantumUOV and OnChainManifests (`68348F34…DE7C`). WitnessSeparation is not (LIVE).
- QuantumFalcon is independent of Quantum and QuantumUOV. AN's test `gate_functions_follow_quantum_falcon` checks that each gate needs QuantumFalcon, and that QuantumFalcon does not stand in for Quantum (`Falcon.cpp@AN`, after `:453`).

### E2. The key table row (F) and its roles
- `KEY_ALGORITHM(Falcon, 5, "falcon", 897, (0x09), 666, 666, Account | ValidatorMaster | ValidatorSigning | PublisherKey | NodeIdentity, &featureQuantumFalcon)` (`key_algorithms.macro:54-64`).
- **Falcon may play every role**, unlike Ed25519, which has no ValidatorSigning or NodeIdentity role (`:43-52`). A site calls `isKeyAllowed(key, roles, enabled)`, where `enabled` is `EnabledAlgorithms{rules}`, `compiled()` or `alwaysEnabled()` (`KeyAlgorithm.h:214-284, 350-366`).
- The FalconAlgorithm.cpp `static_assert`s tie the row to the library: 897 = PUBLICKEYBYTES, 666 = CRYPTO_BYTES = min = max (`FalconAlgorithm.cpp:25-32`).
- AN has no table. It writes the same decisions as if-chains: `enabledPublicKeyType`, and `validatorMasterKeyEnabled(…, falconEnabled)` / `(slice, rules)` (`PublicKey.cpp:300-350@AN`). The Falcon cases match F's row, with one exception: **a Falcon master may sign for a UOV signing key** in AN (`manifestKeysEnabled`, `Manifest.cpp:211-233@AN`).

### E3. Gates (F; AN differences in H)
| Surface | Before QuantumFalcon | Rules read |
|---|---|---|
| Tx signature (`checkValidity`) | `SigBad` "Invalid signature.", **no cached verdict** (`falconGatesSignature`, `apply.cpp:83-88, 153-187`); it walks the tx, Signers, Counterparty, Sponsor and BatchSigners (incl. their Signers) | the caller's (open ledger for submit; validated ledger for peers) |
| Preflight | `temBAD_SIGNATURE` (`Transactor.cpp:123-133`; LoanSet counterparty `LoanSet.cpp:105`) | tx rules |
| `checkSign` single / multi | `tefBAD_AUTH` / `tefBAD_SIGNATURE` (`Transactor.cpp:1019-1023, 1151-1155`) | view |
| `STTx::checkSign` | `publicKeyType(spk, rules)` refuses, "Invalid signature." (`STTx.cpp:445, 535`) | given |
| Peer relays such a tx | charged `kFeeInvalidSignature`, **not** marked BAD (`PeerImp.cpp:3132-3158`); `NetworkOPs.cpp:1502-1503` the same | validated |
| `sign`/`sign_for` RPC | still returns the signed tx; submit is refused until activation (`TransactionSign.cpp:746-751`) | open |
| PaymentChannelCreate/Claim `PublicKey` | `temMALFORMED` (`PaymentChannelCreate.cpp:66`; `PaymentChannelClaim.cpp:80`) | tx |
| AccountSet `MessageKey` | `telBAD_PUBLIC_KEY` (`AccountSet.cpp:145`) | tx |
| SetRegularKey free fee / AccountSet master check | not "signed with master" (`SetRegularKey.cpp:24`; `AccountSet.cpp:250`) | view |
| UNLModify validator | `tefFAILURE` (`Change.cpp:324`) | view |
| Proposal | dropped, `kFeeInvalidSignature` "invalid signature size for key type" (`PeerImp.cpp:1918-1924`) | **validated** |
| Validation | dropped, `kFeeInvalidData` "falcon validation" (`PeerImp.cpp:2512-2520`). Deserialization itself accepts Falcon (`STValidation.h:194`) | **validated** |
| Manifest gossip | skipped, no charge, "Falcon key before featureQuantumFalcon" (`OverlayImpl.cpp:672, 678-689`); parsed within the `compiled()` bound 3278 (`Manifest.cpp:66-72`) | validated |
| TMSquelch | always accepted (`compiled()`, `PeerImp.cpp:2915-2918`) | none |
| Handshake node key | "Unsupported public key type" (`Handshake.cpp:295-299`) | validated |
| Validator list | a Falcon publisher manifest → `Invalid` (`ValidatorList.cpp:1132-1138`); Falcon entries and manifests left out (`:65-81, 103, 118`) and re-parsed in the first round with QuantumFalcon (`:1928-1932`; flag from `NetworkOPs.cpp:2268`) | the `prevLedger` rules |
| Wallet-DB manifests at startup | applied only if the rules enable both keys (`Wallet.cpp:83-94`; rules = validated at setup, `Application.cpp:1332, 1341`) | validated |

- After activation, all of the above accept Falcon the same way as secp256k1.
- **No signing gate in F:** a Falcon validator signs proposals and validations from boot, and peers drop them until their validated ledger has QuantumFalcon. There is no Falcon reference in `RCLConsensus.cpp`. AN does gate signing (H).
- In F, a cluster peer's proposal skips the signature check whatever its key (`PeerImp.cpp:3204`). AN always checks a Falcon proposal.

### E4. Sizes, fees, reserves
- **Manifest bound** `maxManifestBytes(EnabledAlgorithms)` (`Manifest.h:194-244`) is **358** without Falcon and **3278** with every compiled algorithm (static asserts at `:243-244`). The 3278 breaks down as Version 4, Sequence 5, PublicKey 900, SigningPubKey 900, Signature 669, MasterSignature 670, Domain 130.
- TMManifests bound = (trusted + untrusted counts) × (3278 + 8) = **1,971,600 bytes** at the 300/300 defaults (computed; `Message.h:50-57`; `PeerImp.h:494-500`; `Manifest.h:259, 275`).
- Real manifest sizes (computed from the field table, and checked live):

  | Manifest | Bytes |
  |---|---|
  | Falcon master + Falcon signing, no Domain or Version | 3144 (the AlphaNet VL **publisher** manifest is exactly this, seq 1) |
  | the same with a 22-byte Domain | 3168 (each of the 6 AlphaNet **validator** manifests, seq 2) |
  | secp256k1 master + Falcon signing | 1682-1684 |
  | Ed25519 master + Falcon signing | 1676 |
- **Fees:** none Falcon-specific. Base fee only; no per-byte fee and no reserve, since there is no PQKeySet for Falcon. SetRegularKey stays free when signed by the Falcon master key with `lsfPasswordSpent` clear (`SetRegularKey.cpp:18-32`).
- Validator-list cache file: `SHA-256-hex(key)` for keys longer than 33 bytes, so an 897-byte publisher key would otherwise be a 1794-character name (`ValidatorList.cpp:360-376`).

## F. Validator side, config, RPC (F; FVK tool)
- `[validator_key_type]` must be `secp256k1` (the default when absent) or `falcon`. Ed25519, unknown or mixed values make the config invalid (`ValidatorKeys.cpp:23-47`).
  - A `[validator_token]` secret must then be 32 or 1281 bytes to match (`:82-90`). The derived key must equal the manifest's signing key (`:92-99`). NodeID = `calcNodeID(master)` (`:101-102`).
  - A `[validation_seed]` derives through C (`:116-120`).
- **The same setting picks the node identity type** (`NodeIdentity.cpp:46-63`). A stored identity of any NodeIdentity algorithm that derives correctly is kept (`Wallet.cpp:166-191`). A node upgraded with `[validator_key_type] falcon` therefore keeps an existing secp256k1 identity unless `--newnodeid` is used (inference from the code).
- RPC (`API-CHANGELOG.md:31-32`):
  - `validation_create` takes an optional `key_type` (`secp256k1`|`falcon`; `ed25519` → `badKeyType`) and returns `key_type` (`ValidationCreate.cpp:28-65`).
  - `wallet_propose`, `sign` and `channel_authorize` accept `key_type: "falcon"`. `wallet_propose` returns `public_key` (AccountPublic `ht…`), `public_key_hex` (1794 hex characters) and `account_id` (`WalletPropose.cpp:67-141`).
- FVK tool (40e12d6):
  - `create_keys --key-type falcon` makes a Falcon master key.
  - Under a Falcon master the token key defaults to Falcon; `--token-key-type falcon` works under any master (`Commands.cpp@FVK`, `defaultTokenKeyType`).
  - Its output reminds the operator to set `[validator_key_type] falcon`.
  - `sign_list` signs blobs with a Falcon token key.
  - Key file: `key_type: "falcon"`, `public_key` NodePublic `hf…`, `secret_key` NodePrivate (1756 characters).

## G. xrpl.js (JS)
- **Library:** `@noble/post-quantum` `falcon512padded` (lock 0.7.1, range `^0.7.1`) with `@noble/hashes` `shake256` (`ripple-keypairs/src/signing-schemes/falcon/index.ts:1-3`; `package.json:23-24`). It is a TypeScript port; noble's notes say it passes the NIST round-3 KATs and that, in general, "same seed will return different keys in different implementations" (`falcon.ts:44-75@NOBLE`).
- **Derivation:** `falcon512padded.keygen(shake256(utf8("XRPL Falcon-512 key") ‖ entropy16, {dkLen: 48}))` (`falcon/index.ts:20-39@JS`). noble's `keygen(seed48)` runs `NTRU(logn, seed)` on `shake256.create().update(seed)` (`falcon.ts:1305-1311, 2369-2384@NOBLE`), the same stream PQClean uses.
  - **Byte equality with rippled is shown for one seed** (00..0F): see C.
  - Keys: private = 1281 B hex (`59…`), public = 897 B hex (`09…`), recognised by header and length (`getAlgorithmFromKey.ts:14-47@JS`). rippled uses the same raw bytes. Unlike UOV in JS, there is no extra prefix.
- **Seeds:** `generateSeed({algorithm:'falcon'})` encodes a family seed `s…` like secp256k1 (`index.ts:76-81@JS`), so `deriveKeypair` **needs `algorithm:'falcon'`** (`HISTORY.md@JS`). `ECDSA.falcon` exists for `Wallet.generate` and `Wallet.fromSeed` (`ECDSA.ts:4@JS`). RFC1751 mnemonics give family seeds too (`wallet/falcon.test.ts:67-79@JS`). `secret-numbers` derives with the given algorithm (5c37fed).
- **Signing:** `ripple-keypairs.sign(messageHex, sk)` passes the **raw** signing data (`STX\0…`) to `falcon512padded.sign(msg, sk, {extraEntropy: randomBytes(48)})` (`index.ts:109-112@JS`; `falcon/index.ts:41-54@JS`).
  - noble seeds an AES-256-CTR DRBG with those 48 bytes. From it noble draws the **40-byte nonce, then the 48-byte sampler seed**, in PQClean's order (`falcon.ts:2340-2353, 2206-2242@NOBLE`). noble also takes `opts.random(len)` to inject raw bytes.
  - Signatures are randomized, as in rippled. The JS `verify` refuses any signature that is not 666 bytes (`falcon/index.ts:56-75@JS`).
- **Interop proven by tests:**
  - JS verifies a PQClean signature, and verifies an **xrpld-signed** Payment blob (hash `FF3DE802…BB00`) (`wallet/falcon.test.ts:24-45@JS`).
  - JS rebuilds the same signing data from JSON (`:37-45`).
  - No test has xrpld verify a noble signature.
- **Gaps in JS:**
  - `ripple-address-codec` fixes NodePublic and AccountPublic at 33 bytes (`xrp-codec.ts:226-244@JS`), so JS **cannot encode or decode the 1232-character `hf…`/`ht…` tokens**, nor 1281-byte NodePrivate tokens. `deriveNodeAddress` therefore fails on a Falcon node key.
  - There is no validator, manifest or list support.
  - JSAN (what AlphaNet's xrpl.js composes) has no Falcon. The live AlphaNet status lists xrpl.js branches with no `xrplf/falcon`.

## H. AlphaNet (AUF / AN) compared with xrplf/falcon (F)
**Unchanged between F, AUF and AN:**
- the bytes: liboqs pin, shims, `falcon.h`, `falcon_keys.c` (same git blob IDs), the seed domain and steps, the 897/1281/666 sizes and headers;
- the exact-666 rule, the signing payloads and hash prefixes (`HashPrefix.h`, `Sign.cpp`, `Batch.h` and `ConsensusProposal.h` have no Falcon diff);
- the amendment name and ID, and KeyType 5.

**Numbers.** Falcon adds **no** transaction type, field, ledger entry or TER code anywhere. The PQ numbers that do differ come from the other branches AN composes. AN equals AUF here, and both equal the AN numbering in `rippled-uov-spec.md` §H; `renumber: OFF` left them alone. Read in the AN tree and confirmed by live `server_definitions` (hash `3E5A4A09…8E2B`, equal to the status feed's `definitions_hash`):

| Item | F | xrplf/quantum@683bd97 | **AN (= AUF = live AlphaNet)** |
|---|---|---|---|
| KeyType values | Secp 0, Ed 1, **Falcon 5** | 0, 1, Dilithium 3 | 0, 1, **P256 2**, Dilithium 3, UOV 4, **Falcon 5** |
| PQKeySet (tx) | none | 96, needs Quantum (ML-DSA forms) | **242**, needs **QuantumUOV** (UOV forms only) (`transactions.macro:1719@AN`) |
| SetManifest (tx) | none | 97 | **253** (`:1734@AN`) |
| PQPublicKey (entry) / keylet ns | none | 0x0092 / 'k' | **0x0214 / '8'** (`ledger_entries.macro:1046`, `Indexes.cpp:138@AN`) |
| Manifest (entry) / keylet ns | none | 0x004D / 'M' | **0x021A / '&'** (`:1018`, `Indexes.cpp:137@AN`) |
| PQPublicKeyType / PQKeyID / PQPublicKeyData / PQPublicKey / PQKeySignature | none | 23 / 5 / 51 / 52 / 53 | **247 (UInt8) / 254 (Hash160) / 245 / 246 / 247 (VL, not signing)** (`sfields.macro:586-591@AN`) |
| ManifestID / Manifest field | none | 43 / 40 | **239 / 240** (`:588, 592@AN`) |
| terNO_PQ_KEY; tel/tef manifest codes | none | −80; −382, −171, −170, −169 | **−1; −301, −103, −104, −105** (`TER.h:55, 191-193, 243@AN`) |
| PQ amendments | QuantumFalcon | Quantum, WitnessSeparation, OnChainManifests | QuantumFalcon, QuantumUOV, OnChainManifests (**Supported::No in source**), Quantum, Passkey (`features.macro:157, 171-174@AN`) |

**How OnChainManifests (`Supported::No`) got enabled on AlphaNet.** AN's CI step "Force all amendments to Supported::Yes" seds every `Supported::No,` to `Supported::Yes,` before building when `force_supported` is set (`.github/workflows/reusable-build-test-config.yml:146-158@AN`). The compose manifest sets `force_supported: ON`. This answers the question left open in `rippled-uov-spec.md` §J/K.

**Rule differences for Falcon (AN vs F):**
1. **Signing gate.** An AN validator does not validate while its signing or master key fails `validatorMasterKeyEnabled(key, prevLedger rules)`, which for Falcon is QuantumFalcon (`RCLConsensus.cpp:979-997@AN`; the log text says "Dilithium … waits for Quantum"). F has no such gate (E3).
2. **Trust.** AN drops from trust a configured or listed Falcon master until QuantumFalcon (`ValidatorList.cpp:2291-2306@AN`). F trusts a `[validators]` Falcon key at once; only lists filter.
3. **Peer manifest bound.** AN parses peer manifests within `maxManifestBytes(validated rules)`: 96,000 with QuantumUOV, 7,616 with Quantum, else **358, whatever QuantumFalcon says** (`Manifest.cpp:276-282@AN`; `OverlayImpl.cpp:705-719@AN`). On a network with QuantumFalcon alone, a 3,144-byte Falcon manifest from a peer is refused before its keys are looked at. AlphaNet has QuantumUOV, so it is not hit there (inference). F always parses at 3,278. **Confirmed live on 2026-12-09** at AUF `8b755aec22`: three Falcon validators on tokens with QuantumFalcon alone never validated a ledger, each logging its peers' 3,144-byte manifests as malformed; with QuantumUOV or Quantum also on, or without manifests, the same network formed in about 40 s ([`../privnet/xrplf-bugs-2026-12-09.md`](../privnet/xrplf-bugs-2026-12-09.md)).
4. **List manifests.** AN uses `maxListedValidatorManifestBytes(quantum, falcon)` = 7,616 with Quantum, 3,278 (`kMaxFalconManifestBytes`) with QuantumFalcon alone, else 358 (`Manifest.h:278, 314-337@AN`). F parses with `compiled()` = 3,278.
5. **Manifest key pairs.** AN allows a Falcon master over a Falcon, classical, Dilithium (with Quantum) **or UOV** (with QuantumUOV) signing key (`Manifest.cpp:211-233@AN`). F has no UOV or Dilithium.
6. **SetManifest** (AN only) may carry Falcon keys once QuantumFalcon is on: `validatorKeysEnabled` (`SetManifest.cpp:245-259@AN`).
   - Account = RIPEMD-160(SHA-256(897-byte master)).
   - Keylet = SHA-512Half(`00 26` ‖ 897 bytes). Checked live: for vnode1 the server computes index `AA376191…1E8C`, the same as my computation.
   - Fee (computed): base × (100 + 10 × 3168) = 317,800 drops at a 10-drop base.
   - **AlphaNet has not used it:** that entry is `entryNotFound` and the master accounts do not exist (`actNotFound`) (LIVE). The validators' Falcon manifests reach nodes through the list (below) and gossip.
7. **Cluster proposals.** AN checks a Falcon proposal from a cluster peer (`PeerImp.cpp:3345-3352@AN`); F does not. AN also counts Falcon as post-quantum for cluster transactions (`pq::hasPostQuantumSignature`, `STTx.cpp:466-472@AN`).
8. **Validation gate label.** AN charges `kFeeInvalidData` with the reason "dilithium validation" for a Falcon key too (`PeerImp.cpp:2633-2637@AN`). The behaviour is the same as F's.
9. **Config error text.** AN accepts `[validator_key_type]` secp256k1, dilithium or falcon, but its error says "it must be secp256k1 or dilithium" (`ValidatorKeys.cpp:43-46@AN`). `[validator_ephemeral_key_type] uov` stays UOV-only.
10. **Smart contracts.** `check_sig` accepts a Falcon key only with QuantumFalcon (`HostFuncImpl.cpp:44-46@AN`, commit 3d9b1ab).
11. Not Falcon, but on the same surfaces: AN's PayChan authorization has a token-amount layout too, `CLM\0 ‖ channel ‖ STAmount` (`PayChan.h@AN`, from `xrplf/token-paychan`).

**What AlphaNet runs (LIVE, ledger ~943.5k-943.7k):**
- 6 validators, all `proposing`; `validator_keys` reports master **falcon** and signing **falcon** for vnode1-6.
- The VL (`vl.json`) has a Falcon publisher (897-byte `public_key` starting `09`), a 3,144-byte Falcon/Falcon publisher manifest, and a 666-byte blob `signature` (header `39`). It lists 6 validators, each a 897-byte Falcon master with a 3,168-byte Falcon/Falcon manifest (seq 2).
- The VL length prefixes are `C3 C0` (897) and `C2 D9` (666), as predicted.
- The public RPC node's own identity is secp256k1 (`n9…`). The validators' node identities are not visible (open question).

## I. Reusable test vectors
1. **NIST KAT, Falcon-padded-512 entry 0.** Full pk (897), sk (1281), message (33 B, `D81C4D…6AC8`) and the 666-byte signature (`Falcon.cpp:36-164`). It comes from liboqs 0.16.0 `kat_sig`, whose file SHA-256 is `91842d41…0395` (= `tests/KATs/sig/kats.json` "single" for Falcon-padded-512 @OQS). It is verify-only in rippled. Its keypair is reproducible from the NIST AES-DRBG KAT seed: seed48 = the first 48 DRBG bytes.
2. **Seeded keygen.** seed16 `000102…0F` → seed48 `68DC6793…8D57` → SHA-512Half(pk) `0415C929…A0DE` (`Falcon.cpp:166-190, 299-303`). There is only this one seeded vector, against Dilithium's 95.
3. **JS fixtures** `ripple-keypairs/test/fixtures/falcon.json` and `xrpl/test/fixtures/rippled/falconPayment.json`:
   - seed `sp6JdwovBCsiwnMhXuvZGZtPUoGVj` (entropy 00..0F) and the full 897-byte pk;
   - address `rEhdoydvjTGJ5L3UQE2vn9Du2nQDNt1gtK`;
   - Payment signing data (979 B, `53545800…`), a PQClean `signature` and `signedBlob` (hash `F79EAEFC…27E0`);
   - an **xrpld-signed** `xrpldSignedBlob` (1644 B, hash `FF3DE802…BB00`).

   The PQClean signature's nonce is `00 01 … 27`, which suggests the harness's `randombytes` returned a byte counter. The harness is not public (`Falcon.cpp:167-170` names "the owner's sandbox").
4. Behaviour tests worth porting as negative vectors: compressed form refused, nonzero padding refused, 667 bytes refused (`Falcon.cpp:305-336`); bad secret headers (`:360-389`); base58 bounds (`:417-451`); the amendment matrix (`FalconAmendment_test.cpp`, 14 test cases; `FalconPeerGate_test.cpp`, 7).
5. Live AlphaNet data: 6 NodePublic `hf…` keys, the VL (publisher manifest, blob, 666-byte signature) and the validator manifests. These are real Falcon signatures over `MAN\0` data and a list blob, usable as verify vectors (not verified here: no Falcon implementation was run).

## J. Rust implementation options (SDK and engine)
**The hard requirement is seeded keygen.** Falcon key generation is not pinned by the round-3 spec. Keys are "implementation-specific" (NOBLE notes, `falcon.ts:58-75`), so a seed reproduces XRPLF's key only if the library runs **PQClean's round-3 keygen on a 48-byte seed through SHAKE256**, bit for bit. Signing and verifying are easier: any correct round-3 padded implementation verifies XRPLF's signatures, and XRPLF verifies any correct signer's (with the exact-666 rule).

| Option | Version / licence / upkeep | Seeded keygen = XRPLF? | Sign/verify format | Verdict |
|---|---|---|---|---|
| **FFI to PQClean falcon-padded-512 clean @OQS via `cc`** + a port of `falcon_keys.c` | Falcon code MIT (Falcon Project, `LICENSE@OQS`); xrpld glue ISC; the directory has not changed since 2024-03-06 | **Yes, by construction**: same C, same emulated floats, same 48-byte step | identical (same `crypto_sign_signature`/`verify`); add the 666-exact check in Rust | **Recommended** |
| `fn-dsa` 0.4.0 (Pornin) | Unlicense; 2026-07-22, maintained | **No**: ntrugen keygen from a **32-byte** seed (`fn-dsa-kgen/src/lib.rs:194-232`); `keygen_from_seed` is private | **Incompatible**: hashes `nonce ‖ mu(hpk, ctx)` with LE words; sign-key 1345 B | No |
| `fn-dsa` 0.3.0 | Unlicense; superseded | No (same ntrugen) | Verify **compatible** with `HASH_ID_ORIGINAL_FALCON` + `DOMAIN_NONE`: header `0x39`, exactly 666, BE hash (`comm-0.3.0 lib.rs:81-94, 154-195`; `vrfy :246-253`); 1281-B sign key. In this mode it reuses the nonce on a restart, as PQClean does (0.3.0 README). Its signatures need not equal PQClean's byte for byte for the same randomness (not checked); both verify | A good **independent cross-check** in tests; don't ship a superseded version |
| `pqcrypto-falcon` 0.4.1 (`falconpadded512`) | MIT/Apache; **repository archived, "This project is unmaintained"** | No seed API (randombytes is `getrandom` in `pqcrypto-internals`) | compatible; AVX2 by default | No |
| `oqs` 0.11 / `oqs-sys` (liboqs-rust) | MIT/Apache; crates.io ships liboqs 0.13.0 (same Falcon code), main is at 0.16.0-rc1 | Only through the process-global `OQS_randombytes_custom_algorithm` hook (racy) | compatible (`FalconPadded512`); builds all of liboqs with CMake, and the AVX2/AArch64 native-float sets by default | No |
| `falcon-rust` 0.3.1 | MIT; a port of falcon.py | No (falcon.py keygen; "NIST KATs" and interop still to-do in its README) | unproven | No |

**Recommendation: the FFI crate.** Reasons:
1. It is the only option that reproduces seeded keys **exactly**, and only exact reproduction keeps an `s…` seed meaning the same account across xrpld, xrpl.js and us.
2. Signature encoding, padding, canonical decoding and the restart loop are then XRPLF's own.
3. The emulated-float clean set gives the same bytes on x86-64, aarch64 and any rounding mode, matching rippled's choice.
4. Licences are MIT + ISC, with attribution.
5. The surface is small: 9 C files (338 KB) and 3 headers, plus our glue.

How:
- Vendor the 13 files of `pqclean_falcon-padded-512_clean@OQS` with their LICENSE. Git blob SHAs at the pin:
  - `api.h` 47c13146, `codec.c` 2105122e, `common.c` 74e88e90, `fft.c` 011fbe11;
  - `fpr.c` 82ff1df4, `fpr.h` beab1ab6, `inner.h` 361f0626, `keygen.c` f556877c;
  - `pqclean.c` 7edf6a87, `rng.c` ccce5e88, `sign.c` 5e37a461, `vrfy.c` 5bcc2b52;
  - `LICENSE` 18592ab7.
- Compile with `cc`, `-w`, no AVX2.
- Supply `fips202.h`, an incremental SHAKE256 (export `shake256_inc_*` from Rust over the `sha3` crate, or compile a vetted `fips202.c`).
- Supply `randombytes.h`: a Rust callback, OS RNG by default, with a thread-local injected stream for deterministic test signatures (40 + 48 bytes, in that order).
- Port `falcon_keys.c` (152 lines) as C beside them.
- Expose `keypair_from_seed16(seed)` = domain + SHAKE256→48 + PQClean keygen, `public_from_secret`, `sign`, and `verify`, with the exact-666 check.
- Cross-check in CI:
  - KAT entry 0;
  - the seeded vector;
  - the JS fixtures;
  - live AlphaNet manifests and VL;
  - a generated set of ~100 seeds compared against noble (JS), as XRPLF did for Dilithium.
- The engine only verifies. It can use the same crate, with `fn-dsa` 0.3.0 verify as an optional second opinion in tests.

## K. Code comments that disagree with the code
1. `SecretKey.h:185-190` (F) and `SecretKey.h:215-216@AN` still say a Falcon key "is generated from a SHAKE256 stream that absorbs the ASCII domain … and the 16 seed bytes". Since f8b9b53 there are **two** SHAKE256 stages (domain ‖ seed → 48 bytes → SHAKE256 stream). `falcon.h:33-41` is correct.
2. AN `configuredValidatorKeyType`'s error text omits falcon (H9). AN's validation-drop and not-validating logs name Dilithium for Falcon keys (H1, H8).
3. AN `Manifest.h:274-276` says the 3,278 bound applies to lists with QuantumFalcon and not Quantum. It says nothing about peer manifests, whose bound (`maxManifestBytes(rules)`) ignores QuantumFalcon (H3).
4. XLS-295 §4.1 calls Falcon's floating point "a deployment hazard". The code answers it with the integer-emulated clean set and a rounding-mode test (A). There is no Falcon XLS to diff against.
5. FVK's guide and tool text say "xrpld loads only secp256k1 and falcon validator tokens". That is true for F. AN also loads Dilithium and UOV tokens.

## L. Open questions / not determined
1. **Byte equality of noble and PQClean keygen beyond one seed.** Only seed 00..0F is cross-checked. noble ports PQClean's round-3 bigint keygen heuristics (`falcon.ts:472-482@NOBLE`), but rare seeds hitting a retry or size-limit path are untested. The same applies to any non-PQClean Rust keygen. A multi-seed vector set does not exist in either repo.
2. **No test has xrpld verify a signature made by another implementation** (noble or fn-dsa). Only the reverse is tested (JS verifies xrpld's).
3. **The JS fixture's PQClean signature randomness.** The nonce is `00…27`. The sampler-seed bytes are unknown, so the signature cannot be regenerated, only verified.
4. Whether the AlphaNet **validators' node identities** are Falcon. That needs `[validator_key_type] falcon` plus a fresh node identity; the public RPC node is secp256k1.
5. When QuantumFalcon was enabled on AlphaNet, relative to the key switch, and whether masters were rotated in one step (the manifests are seq 2 under new Falcon masters). I did not search the ledger history.
6. Whether XRPLF will fix AN's peer-manifest bound for QuantumFalcon-only networks (H3), and whether Falcon will get a `F0`/`F1`/`F2` type byte (B). No code exists for either.
7. No PR exists for `xrplf/falcon` or JS `xrplf/falcon`. The branches may be force-pushed; re-pin before freezing.
   - A newer branch, `xrplf/alphanet-uov-falcon-sphincs` @0ad6930544 (2026-12-08 03:45Z), is AUF + 4 SLH-DSA-SHA2-128s commits (amendment `QuantumSphincs`, `KeyType::Sphincs = 6`), from the same liboqs pin. Its diff against AUF leaves the Falcon build target and `falcon_keys.c` alone, and adds no Falcon line to `SecretKey.cpp`. It changes one signature in `PublicKey.cpp`: `validatorMasterKeyEnabled` gains a parameter after `falconEnabled`.
   - So Falcon bytes would not change if AlphaNet composes it next (read from `gh api compare`; not built).
8. I ran no Falcon code (no builds). Every "identical" claim about bytes rests on reading code, on git blob IDs, and on the SHAKE256/hash checks above.

## Impact on us
**SDK:**
- KeyType `falcon` (897/1281/666; headers 09/59/39).
- Seed16 → domain → SHAKE256→48 → PQClean keygen (FFI, J).
- Family seed `s…` with the key type passed separately.
- Raw `STX`/`SMT`/role/`BCH`/`CLM` signing data.
- Exact-666 verify.
- Base58 tokens of 1232 and 1756 characters (`hf`/`ht`/`L9`/`ML`).
- AccountID = RIPEMD-160(SHA-256(897 B)).
- No codec or definitions change for Falcon itself. For AlphaNet the codec still needs AN numbering for UOV and on-chain manifest items (H), as in the UOV spec.

**Engine:**
- Verify Falcon proposals, validations and handshakes over the **32-byte digest as the message**.
- Accept Falcon manifests (≤ 3,278 B) and lists signed by a Falcon publisher.
- Gate on QuantumFalcon in the **validated** ledger, as F and AN do.
- Use AN's rules (H1-H3) when following AlphaNet.
- Node identity in the handshake may be a 1232-character `hf…` key with an 888-character base64 session signature.
