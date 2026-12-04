# SDK test build: post-quantum keys (ML-DSA-44, "dilithium")

*3 December 2026 · branch [`pq/dilithium`](https://github.com/ilubxrp589/xrpl-sdk/tree/pq/dilithium) of the SDK (from main 8fa6542; public, not merged) · builds on a separate build machine in `~/pq-work` only*

**Goal.** The SDK can make, encode, sign and verify with XRPL post-quantum keys exactly as XRPLF's reference does (rippled `xrplf/quantum` @ee54310ad4, xrpl.js `xrplf/quantum` @15368c0b5f), proven four ways before anyone calls it done.

**Out of scope here:** the validator engine, any push or publish, the XLS comment.

## The byte rules we implement (from `research/rippled-dilithium-spec.md`)

- **Algorithm:** FIPS 204 final ML-DSA-44, pure mode, empty context.
  - Public key: raw 1312 bytes, no prefix byte; recognised by length.
  - Secret key: 2560 bytes.
  - Signature: exactly 2420 bytes.
- **Seed → keys:** `xi = first 32 bytes of SHA-512(16-byte seed entropy)`, then `ML-DSA.KeyGen_internal(xi)`.
  - The seed is an ordinary family seed (`s…`, 0x21); the key type is always given separately.
  - The same keys serve accounts and nodes; there is no account index.
- **What gets signed:**
  - Transactions, multisign, batch, manifests, validator lists and payment-channel claims sign the raw prefixed bytes (e.g. `STX\0` + fields).
  - Validations, proposals and the peer handshake sign the 32-byte digest as the message.
- **Randomness:** signing is hedged (32 random bytes), so signatures never repeat. Tests compare keys and verification, never signature bytes.
- **Addresses:**
  - AccountID = RIPEMD160(SHA256(all 1312 bytes)), giving a normal `r…` address.
  - Node and account public tokens are 1799 characters and start with `p`.
  - Secret tokens are 3503 characters.
  - The base58 decode limit goes to 4096 characters, for those four token types only.

## Libraries

- **`ml-dsa` 0.1.2 (RustCrypto):** in the SDK, behind a new opt-in feature `pq`. It is `no_std`, has `from_seed` (Algorithm 6) and context sign/verify, and its README says it has never been independently audited.
- **`fips204` 0.5.0:** a dev-dependency only. A second, independent implementation that runs NIST's ACVP vectors itself.

## Tasks

1. **Feature and key type.**
   - `pq` feature; `KeyType::Dilithium` (`"dilithium"`) behind it.
   - Every `match` on `KeyType` handles it; the default build is byte-identical to today.
   - Check: the existing suite passes with and without `pq`.
2. **Keys.**
   - Seed → `xi` → keypair; public key → AccountID → `r…` address.
   - `Wallet`/keypair API for dilithium, with secrets zeroised on drop.
   - Check: `masterpassphrase` → `rajLbcNJhGJGb8BsGMaaGBzRMvhgja9oZB`.
3. **Base58.**
   - 1312-byte and 2560-byte node/account tokens, the 4096-character cap for those four types only, and today's limits kept for everything else.
   - Check: Ripple's `p9V3Cb…` / `pRCwJ1…` strings, byte for byte.
4. **Signing and verifying.**
   - Transactions (single sign and multisign, raw prefixed bytes), and digest signing for validations and proposals.
   - Hedged by default; a deterministic variant for tests only.
   - Verify rejects any signature not exactly 2420 bytes.
5. **Transaction codec.** `SigningPubKey` and `TxnSignature` at 1312 and 2420 bytes round-trip (VL prefixes `C5 5F`, `C9 B3`).

## The four proofs (each one reported as a one-line pass/fail)

- **P1, NIST:**
  - Every NIST ACVP ML-DSA-44 keyGen and sigVer vector, pinned to a usnistgov/ACVP-Server commit, passes through the SDK.
  - Plus 10,000 random seeds give identical keys from `ml-dsa` and `fips204`.
- **P2, Ripple's answer keys:**
  - Ripple's 95 seed vectors (`SecretKey_test.cpp`), the `masterpassphrase` tokens and address (`Seed_test.cpp`), and the xrpl.js fixture (`dilithium.json`).
  - For that fixture: same address, same signing data, the xrpld-made signature verifies, and our own signature on it verifies and rebuilds a valid signed blob.
- **P3, forgeries fail:**
  - Flip each byte of a signature, key and message in turn: every flip is rejected.
  - Wrong lengths are rejected, and a signature under the wrong key type is rejected.
- **P4, the referee (on the build machine, `~/pq-work`):**
  - Build rippled `xrplf/quantum` and run it standalone and offline, with `Quantum` enabled locally.
  - Our SDK funds and pays from a dilithium account (expect `tesSUCCESS`), and verifies a transaction xrpld signed.
  - The same both ways with xrpl.js `xrplf/quantum`.

## Rules

- Lean build: one implementer per task, one final review.
- Heavy builds run on a separate build machine under memory limits, never on a machine serving anything live.
- No pushes from the test branch. Merging or publishing comes later, once every proof passes.
