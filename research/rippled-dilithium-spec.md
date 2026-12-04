# XRPLF ML-DSA-44 ("dilithium") on XRPL: byte-level spec (research 2026-12-03)

Refs: **Q** = XRPLF/rippled `xrplf/quantum` @ee54310ad4 · **VK** = `xrplf/quantum-validator-keys` @cd3a13eb01 (Q + 64 commits, validator-keys tool only) · **JS** = XRPLF/xrpl.js `xrplf/quantum` @15368c0b5f · **UP** = pq-crystals/dilithium @444cdcc84e · **XLS** = XRPL-Standards discussion #295 (body last updated 2026-05-20; **stale, contradicts the code in many places, see section I**). rippled PR is #8815.

## A. Which implementation: final FIPS 204 ML-DSA-44, not round 3
- `cmake/deps/dilithium.cmake:13-18@Q`: FetchContent `Transia-RnD/dilithium` @3032292cfd = upstream UP plus one commit that only touches `ref/Makefile` (verified: the only file in that commit is `ref/Makefile`). It builds the **ref** C code (no AVX2), `DILITHIUM_MODE=2` (`:65`). `randombytes.c` is not compiled. rippled supplies `randombytes()` from `cryptoPrng()` (`SecretKey.cpp:89-93@Q`).
- UP is FIPS 204 final, not round 3: `ref/params.h` TRBYTES=64, CTILDEBYTES=32 (mode 2). `api.h` gives pk 1312 / sk **2560** / sig 2420 (round 3 had sk 2528, see `SecretKey.h:29-32@Q`). Keygen hashes `xi||K||L` (`sign.c:32-35@UP`). Sign and verify build `pre = 0x00 || ctxlen || ctx` (`sign.c:221-225, 389-392@UP`).
- **Pure ML-DSA, empty context**: every call passes `ctx=nullptr, ctxlen=0` (`SecretKey.cpp:350-358, 420-424@Q`; `PublicKey.cpp:264-271, 337-339@Q`). So M' = `0x00 0x00 || M`. No HashML-DSA.
- **Hedged (randomized) signing**: `ref/config.h:5@UP` defines `DILITHIUM_RANDOMIZED_SIGNING`, so rnd is 32 bytes from randombytes. Signature bytes are not reproducible. Only verify can be checked. xrpl.js also signs hedged (`extraEntropy: randomBytes(32)`, `ripple-keypairs/src/signing-schemes/dilithium/index.ts@JS`). A deterministic signer (rnd=0^32) would still verify.
- Seeded keygen is cross-checked against OpenSSL 3.6 `ML-DSA-44 hexseed:` (`SecretKey_test.cpp:404-421@Q`).

## B. KeyType and public-key serialization
- `enum KeyType { Secp256k1=0, Ed25519=1, Dilithium=3 }`, string `"dilithium"` (`KeyType.h:8-12@Q`; renumbered from 2 by commit 816e5b65bd). This value is internal only and never goes on the wire.
- Public key = **raw 1312-byte FIPS 204 pkEncode, no prefix byte** (`PublicKey.h:73@Q`). Secret key = raw 2560-byte skEncode (`SecretKey.h:32@Q`). Signature = raw **2420** bytes (`PublicKey.h:78@Q`), no DER.
- `publicKeyType()` checks **length only**: 33 bytes with first byte 0xED → Ed25519; 33 bytes with 0x02/0x03 → secp256k1; size == 1312 → Dilithium; anything else → none (`PublicKey.cpp:226-242@Q`). `enabledPublicKeyType(slice, rules)` returns none for Dilithium unless `featureQuantum` is enabled (`:245-251`). Equality compares length first (`PublicKey.h:158@Q`).
- In STObjects, `SigningPubKey`/`PublicKey`/`TxnSignature`/`Signature` keep standard VL encoding. 1312 → prefix `C5 5F`, 2420 → `C9 B3` (seen in the JS signedBlob: `73C55F…`, `74C9B3…`). There are no new SFields or types: `ripple-binary-codec/test/fixtures/rippled-quantum-delta.json@JS` is empty.

## C. Seed → keypair
- `xi = sha512Half(seed16)`, the **first 32 bytes** of SHA-512 over the 16-byte seed entropy. Then `ML-DSA.KeyGen_internal(xi)` (`SecretKey.cpp:555-565, 460-499@Q`). `generateKeyPair` uses this same path, with no secp256k1-style generator or account index (`:610-623`). The header notes this gives at most 128-bit seed entropy (`SecretKey.h` doc on generateSecretKey@Q).
- xrpl.js does the same: `mlDsa44.keygen(Sha512.half(entropy))` (`dilithium/index.ts@JS`).
- **Seed encoding: a normal family seed (`s…`, version 0x21). There is no new seed prefix.** rippled `Seed.cpp` is unchanged, and key type is always passed separately (`key_type`). In xrpl.js, `generateSeed`/`Wallet` encode dilithium as `'secp256k1'` (`ripple-keypairs/src/index.ts`, `xrpl/src/Wallet/index.ts@JS`), and `deriveKeypair` **requires** `algorithm:'dilithium'` (HISTORY.md@JS). Commit 15368c0b5f makes an RFC1751 mnemonic produce a family seed too.
- Secret-key tokens: NodePrivate (0x20) / AccountSecret (0x22) carrying the 2560 bytes, 3503 chars (`tokens.cpp:320-331@Q`).

## D. What is signed
| Surface | Message given to ML-DSA (ctx empty) | Citation @Q |
|---|---|---|
| Tx single-sign | raw `STX\0` + fields without signing fields (not hashed) | `STTx.cpp:445,465`; `PublicKey.cpp:335-339`; JS `signingData` starts `53545800` |
| Multisign / Batch | raw `SMT\0`… + signer AccountID; raw batch serialization | `STTx.cpp:535, 470-480, 557-580` |
| Manifest (both sigs) | raw `MAN\0` + fields without signing fields | `Sign.cpp:76-98`; `Manifest.cpp:212-215` |
| Validator-list blob | raw decoded blob bytes | `ValidatorList.cpp:1393` |
| PayChan claim | raw claim bytes via `sign`/`verify` | `PaymentChannelClaim.cpp` (gate), `ChannelAuthorize.cpp` |
| **Validation** | **32-byte `sha512Half` signing hash** as M | `STValidation.h:257`; `STValidation.cpp:130` |
| **Proposal** | **32-byte `proposal.signingHash()`** as M | `RCLConsensus.cpp:250`; `RCLCxPeerPos.cpp:38` |
| **Handshake** | **32-byte TLS `sharedValue`** as M | `Handshake.cpp:207, 323` |

So the digest paths (`signDigest`/`verifyDigest`) sign the 32 digest bytes directly with ML-DSA (`SecretKey.cpp:344-360`, `PublicKey.cpp:254-272`). `mustBeFullyCanonical` is ignored. The signature is always exactly 2420 bytes, because ref verify rejects any `siglen != 2420` (`sign.c:308@UP`). Proposals check this up front (`PeerImp.cpp:115-126@Q`, commit ca79efbdfa).

## E. Account ID and node keys
- AccountID / NodeID = RIPEMD160(SHA256(all 1312 bytes)) (`PublicKey.cpp:346-352@Q`). I checked this myself on the JS vector: `3BCE5348…A2` = the `8114` field in its blob.
- NodePublic (0x1C) / AccountPublic (0x23) tokens of 1312 bytes are **1799 chars and start with `p`, not `n`** (`Seed_test.cpp:207-…@Q`: `p9V3Cb…`, `pRCwJ1…`).
- `decodeBase58` cap raised from 64 to 4096 chars (`tokens.cpp:271@Q`). b58_fast falls back to b58_ref only when the input is too large **and** the type is NodePublic/AccountPublic (≤1312 B / 1799 ch) or NodePrivate/AccountSecret (≤2560 B / 3503 ch) (`tokens.cpp:304-345, 738-765@Q`).

## F. Manifests, config, peers
- Manifest fields are the same as before, only with longer VL values. `kMaxManifestBytes` goes from 358 to **7616** (`Manifest.h:173-193@Q`). Master and signing keys can be any mix of secp256k1, Ed25519 and Dilithium (tests mix them, `QuantumPeerGate_test.cpp:215-227@Q`).
- `[validator_token]` JSON `validation_secret_key` hex accepts 32 or 2560 bytes (`Manifest.cpp:290-301@Q`).
- `[validator_key_type]` takes `secp256k1` (the default when absent) or `dilithium`. **ed25519, empty or unknown makes the config invalid** (`ValidatorKeys.cpp:21-34@Q`). The token secret's size must match the type (`:70-77`). The same setting chooses the **node identity** type (`NodeIdentity.cpp:46-57@Q`; `Wallet.cpp:150-181@Q`).
- `validation_create` takes an optional `key_type` (default secp256k1; ed25519 → `badKeyType`) and returns `key_type` (`ValidationCreate.cpp@Q`). `keypairForSignature` (sign / wallet_propose) now accepts Dilithium (`RPCHelpers.cpp:408@Q`).
- Peer gate. There is no capability header or negotiation. The `Public-Key` header simply carries the 1799-char token, and `Session-Signature` is base64 of 2420 bytes (`Handshake.cpp:203-208@Q`). The receiver uses `enabledPublicKeyType(pk, getValidatedRules())`. Until the amendment is enabled, a Dilithium key is refused with `"Unsupported public key type"` (`:289-300`). Ed25519 node keys are never allowed. A pre-upgrade binary fails on the >64-char base58 input. **UNCONFIRMED** how the refusal reaches the remote peer (HTTP error vs a dropped connection).
- Before activation: dilithium **proposals** are dropped and charged `kFeeInvalidSignature` (`PeerImp.cpp:1938-1944`). **Validations** are dropped and charged `kFeeInvalidData` (`:2532-2537`). **Manifests** are skipped (`OverlayImpl.cpp:678-685`). **UNL lists**: a dilithium publisher manifest makes the list Invalid (`ValidatorList.cpp:1133`), and dilithium entries are left out, then re-parsed on activation (`:1254, 1946`). The list cache filename is SHA-256-hex only for keys longer than 33 bytes (`:362-371`). Peer sockets get 1 MiB send and receive buffers (`PeerImp.cpp:200-202`).

## G. Amendment
- `XRPL_FEATURE(Quantum, Supported::Yes, VoteBehavior::DefaultNo)` (`features.macro:18@Q`). Amendment ID = sha512Half("Quantum") = `8BDE7A46A94C208C968B694659D99F89D5552A1F89F1879B7315AF2ADB3F390B`. I computed this by the standard naming rule and did not read it from the code.
- It gates **everything**. Ledger paths: preflight → `temBAD_SIGNATURE` (`Transactor.cpp:127`); `checkSign` → `tefBAD_AUTH` (`:1019`); multisign → `tefBAD_SIGNATURE` (`:1151`); `STTx::checkSign` fails (`STTx.cpp:445,535`); PayChan create/claim → `temMALFORMED`; AccountSet MessageKey → `telBAD_PUBLIC_KEY`; SetRegularKey free-fee check; LoanSet counterparty; UNLModify → `tefFAILURE`. Overlay paths: section F. Tests are in `QuantumAmendment_test.cpp:64-336@Q`.
- Deserialization itself accepts Dilithium (`STValidation.h:191-204@Q`). The gating happens at the use sites, and the overlay uses **validated-ledger** rules.

## H. Reusable vectors
1. `src/test/protocol/Seed_test.cpp:198-~300, 405-~470@Q`: seed `generateSeed("masterpassphrase")` → full NodePublic, NodePrivate, AccountPublic and AccountSecret base58, and address **`rajLbcNJhGJGb8BsGMaaGBzRMvhgja9oZB`** (`:412`).
2. `src/test/protocol/SecretKey_test.cpp:404-421@Q` (KAT, same seed): sha512Half(pk)=`208BAD44129DF72B6F5E31368DE0B104F8F06E0A0EC6A2C62DFA34B003958511`, sha512Half(sk)=`C5BE235D5DCB0F589B75DACC1B0CDA965A3B03E25593CBE9381D41481DA43031`.
3. `SecretKey_test.cpp:1721+@Q` `kDilithiumTestVectors`: **95** entries of {16-byte seed, sha512Half(pk), sha512Half(sk), r-address}, generated with OpenSSL 3.6.
4. `packages/ripple-keypairs/test/fixtures/dilithium.json@JS` (copy at `packages/xrpl/test/fixtures/rippled/dilithiumPayment.json`), made by a standalone xrpld: seed `ssTzt9thjP4Ss396aTL5kXHN2dCVn` (entropy `3750DC60F4C45AFA7FC2A5E7031318E8`), full pk hex, address `raTNshnngo7m6cMvUGZtMPYqJysWfKY7LW`, `signingData`, an xrpld-made `signature` (verify-only), `signedBlob`, tx hash `17664D69…56EA`.
5. `packages/xrpl/test/wallet/dilithium.test.ts@JS`: RFC1751 `CAB BETH HANK BIRD MEND SIGN GILD ANY KERN HYDE CHAT STUB` → `snVB4iTWYqsWZaj1hkvAy1QzqNbAg`.
6. Neither repo has NIST ACVP vectors. A commenter recommends ML-DSA-keyGen/sigVer-FIPS204 from usnistgov/ACVP-Server.

## I. Unfinished items and rippled/xrpl.js/XLS differences
- The XLS text is out of date against the code. It says: KeyType=2 (code: 3); a `DILITHIUM_SEED` 0x22 prefix (code: family seed 0x21); proposal sig 64–2420 (code: exactly 2420); validator_key_type allows ed25519 (code: rejected); hash every publisher cache key (code: only keys >33 B); sign/wallet_propose reject dilithium (code: accepted); node addresses `n…` (code: `p…`); the conformance address `rExZWa…` (not in the current branches).
- xrpl.js@JS does **not** change `ripple-address-codec`, so it has no 1312-byte NodePublic/AccountPublic or 2560-byte private-key token support. **UNCONFIRMED** whether its generic codec copes. XLS §7.2 describes an older `dilithium` branch.
- The XLS's `tests/vectors/dilithium.json` is not in either branch's diff. No test has xrpld verify a signature made by a different implementation (discussion comment 2026-11-18).
- `PublicKey_test.cpp:471@Q`: `// testBase58(KeyType::Dilithium);` is commented out.
- xrpld-publisher Python derives xi from 48 bytes of SHA-512 (XLS §8.9). **UNCONFIRMED**: I did not check that repo.
- VK only adds the validator-keys tool (dilithium master and token keys, `--token-key-type dilithium`; `SigningKeys.cpp:53-75@VK`). It has no protocol changes against Q.

## Risks and ambiguities
1. Hedged signing means byte-exact tests are possible only for keys and verification, not for signatures or tx hashes.
2. The digest-vs-raw split matters: validations, proposals and the handshake sign 32 bytes; everything else signs raw prefixed bytes.
3. Our Rust ML-DSA crate must expose `KeyGen_internal(xi)` (seed input) with the FIPS 204 final K/L domain separator, and use pure mode with an empty context. A round-3 or HashML-DSA library will silently diverge.
4. The overlay gate uses validated-ledger rules. A node with no validated ledger yet (fresh boot) refuses Dilithium peers and validations.
5. The 1799/3503-char tokens are valid only for the four key token types. Any other type over 64 chars still fails.
6. Branches are moving (Q head is dated today). Re-pin the commits before freezing.
