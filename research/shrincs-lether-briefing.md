# SHRINCS and Lether: briefing for XRPLF's next post-quantum trials (research 2026-12-09)

**Status:** read-only preparation. Nothing was built or run, and no transaction was sent. XRPLF has published **no code** for either scheme yet: no rippled or xrpl.js branch names SHRINCS or Lether (branch listings below). Our lab builds an algorithm only after XRPLF drills it on AlphaNet, so this file prepares the ground: what each scheme is, byte for byte where the sources allow, and how it would fit our SDK, engine and referee.

**How to read it.** "Source:" marks what a pinned document or commit says, with a citation. "Inference:" marks our own reasoning, arithmetic from the sources, or a guess about what XRPLF will do. Sizes we computed are shown with the formula.

## Pins
Read on 2026-12-08/09 (UTC). Shallow clones and downloads are in `research/evidence/shrincs-lether/` (git-ignored).

| Label | What | Commit / version | Date (UTC) | Notes |
|---|---|---|---|---|
| **SB** | `SHRINCS/shrincs-bip`, `SHRINCS.md`, `docs/state.md`, `impl/shrincs.py`, `gen_test_vectors.py` | f6ec72bce4835a4b881a759c464c34c1aeb6d7a8 | 2026-12-07 20:47 | the commit XRPLF's page cites. `main` is bb0ed46019c936b6e8cecf79eb11321330a3daac (2026-12-09 00:44), SB + 1 commit that adds a blank line in `SHRINCS.md` and `impl/shrincs.py` (2 files, +2 lines, no rule change). Licence CC0-1.0 OR MIT (`SHRINCS.md:13, 3260-3262`). |
| **SA** | `SHRINCS/Security-Analysis` | 1507370cb408d53e527c4411de88079adf7f2972 | 2026-12-08 19:47 | main PDF `SHRINCS-Security-Analysis.pdf` "Draft November 18, 2026", 131 pages, SHA-256 `3ca0b863…4138`; author Mikhail Kudinov; CC-BY-4.0 |
| **LS** | `SHRINCS/libshrincs` | e33b4a62a686330f68b043e1c75ff70deeb8db71 | 2026-12-08 03:32 | MIT; WOTS+C only; transcribes SB's ancestor 86cfca6ddcf79da87cd9a6d0ddc388cf43176b95 (2026-10-18) |
| **CPP** | `BlockstreamResearch/shrincs-cpp` `feature/shrincs_bip` | c53afc9551ac1df419bf7a6d4e2f467d550378e7 | 2026-10-19 | CC0-1.0; C++; last "sync with bip" commit c01b53bbb7 (2026-08-28). `main` 7643d9530c568f8671b21b9502e51bd9722b2e8d (2026-05-01) is an older design (PORS+FP, UXMSS only) |
| **YRS** | `yuvadm/shrincs` (crate `shrincs` 0.1.2) | a0a931ee210c4ba58cc43cc4d3ab77474e10dcb8 | 2026-12-08 | MIT; Rust; verify only; pins SB |
| **XRS** | `XuJiandong/shrincs-rs` (crate `shrincs-rs` 1.1.0) | f597f7990635e626f0d550fd2ef45decfc6fb2c6 | 2026-09-29 | port of CPP `main`: the older design |
| **SPX** | XRPLF/rippled `xrplf/sphincs` | dc2798f6991504ca808c631730f22bf39c60d95c | 2026-12-08 03:45 | `xrplf/falcon`@f8b9b53bea + 7 SLH-DSA commits |
| **SPXVK** | rippled `xrplf/sphincs-validator-keys` | b7771a787912a6e3100a83b22f842ce6f9100723 | 2026-12-07 16:07 | validator-keys tool with SLH-DSA |
| **AUFS** | rippled `xrplf/alphanet-uov-falcon-sphincs` | 0ad69305447583bbc67018c14c7f883683b11fc6 | 2026-12-08 03:45 | AlphaNet line + 4 SLH-DSA commits; not deployed |
| **JSS** | XRPLF/xrpl.js `xrplf/sphincs` | 422442b0019b3fd9bc8bc72659152a2029bb8827 | 2026-12-07 16:07 | noble `slh_dsa_sha2_128s` |
| **OQS** | `open-quantum-safe/liboqs` (tag 0.16.0) | 5a1a854b0dc9f2141bdc771c555ee60c37950183 | — | the pin SPX fetches; `src/sig/slh_dsa/slh_dsa_c/` (slhdsa-c) |
| **RCSLH** | `RustCrypto/signatures` `slh-dsa/` (crate 0.2.0) | 477f69c970aeb5afea259511aec66e6d2197c93c | 2026-12-05 | — |
| **F205** | `integritychain/fips205` (crate 0.5.0) | 8eba1259c5e6bf9c7d7a3bcf2dcc9ddfe0acd190 | 2026-12-06 | — |
| **QM** | XRPLF's page `https://pages.xrpl.foundation/quantum-migration/` | fetched 2026-12-09 00:46, HTTP 200, 159,295 bytes | page says "Updated on 7 December 2026 at 18:43 UTC" | — |
| **FEED** | AlphaNet status feed `https://alphanet.ws.xrplf.org/status/api/network` | `generated_at` 2026-12-09 00:47:49 | — | generation 3; `last_deploy.sha` 3d9b1abff8 (2026-12-07 06:44:25), validated ledger 954,827, all 7 nodes `3.5.0-alphanet.3+3d9b1ab`; 76 amendments enabled; validators `falcon`/`falcon` |
| — | Branch listings, XRPLF/rippled and XRPLF/xrpl.js | 2026-12-09 00:47:43 | — | no branch name contains `shrincs` or `lether`. A `gh search code` for "shrincs" in the XRPLF org finds nothing. Side note: rippled `xrplf/quantum` has moved to ab285170bf (from 683bd971f0); not read here. |

For Lether and confidential MPTs:

| Label | What | Commit / version | Date (UTC) | Notes |
|---|---|---|---|---|
| **X96** | XRPLF/XRPL-Standards `XLS-0096-confidential-mpt/README.md` | 86a36dc502bbeb2fca53990ea6b68b022142314a | 2026-12-02 19:39 | the commit QM cites, and the file's current head; status **Final** (created 2026-01-15, requires XLS-33) |
| **X99** | XRPL-Standards XLS-99 "ElGamal Key Rotation for Confidential MPTs" | 8f483da79fadf184d2727c48a9f4bef6dbaa41a5 | 2026-12-02 | status Draft |
| **R35** | rippled tag `3.5.0` (tag object a01a9b159e) | fc46e966d221aea0b78d9d3088c5c0be4151b79f | 2026-12-03 15:26 | — |
| **DEV** | rippled `develop` | 2bf03b0b59075027858278533d9e3a0ee1e74526 | 2026-12-08 18:38 | — |
| **MPTC** | `XRPLF/mpt-crypto` tag 1.0.2 (what rippled locks) | 376691c5fca7898bd1161b0ac6646109d069ceb9 | 2026-07-16 | C on libsecp256k1 + OpenSSL; **no LICENSE file**. 1.0.5 = 3baaaac33dadec3e649846e487f452c5b6b2d825 (xrpl.js's WASM build) |
| CT | rippled `ripple/confidential-transfer` 030772f9d38910e794b516ba1b7a05d975eec070 (2026-06-26; PR #5860, merged into develop 2026-06-27); `ripple/confidential-key-rotation` e680d64d6652e57410442b3d441c2cb8b85557f6 (2026-08-14; PR #8028 closed, rotation landed via #8210 and #8266); `ripple/confidential-devnet` 17b44db893b05e07f1ec20fbcd8c9441fa0eca35 (2026-03-17, stale); `xrplf/confidential-voting` e5b250572853701c3213d79d2783a401fb6b356f (2026-10-28, composed into AlphaNet) | | | |
| CTJS | xrpl.js `confidential-mpts` b8df6345e82684241d1ad2ef4a73e9eaa2b38698 (PR #3364, merged 2026-08-20); `binary-codec-confidential-mpt` a249aa369994745ee075d6c5405b5bb5a22ce7e7 (PR #3441, merged); `xrplf/confidential-voting` b38266654a6550d5c407879883c1d0a276204004 | | | |
| **LE** | IACR ePrint 2026/076, abstract page | received 2026-01-17, **revised 2026-07-27**; read 2026-12-09 00:50 | — | "Published elsewhere. Major revision. ACM CCS 2026", DOI 10.1145/3830454.3832716, CC BY |
| **LE25** | the authors' June 2025 full version (`Lether_full_version.pdf`, recovered from the public history of the artifact repo) | SHA-256 `54aa2ace…0f96`, 21 pages | created 2025-06-06 | **The current PDF could not be fetched** (eprint.iacr.org and dl.acm.org both answered HTTP 403 to a scripted client). Numbers marked [2025] come from this older version; the current abstract repeats its 68 KB and 51 KB. |
| **LA** | `dingdangdangwhx/Lether-artifact` | 0c4adef731035e8192a808378044288758b66cbb | 2026-06-17 | MIT (inherited from LaZer, "Copyright (c) 2022-2024 IBM"); `LetherSub/Lether-artifact` (the paper's link) has the same history |
| **KEM** | rippled `xrplf/alphanet-pq-kem` | 54fc378e6252a3b10eebfe10128a735aafb98277 | 2026-12-08 07:35 | AUFS + 9 KEM commits; not composed into AlphaNet |
| **KEMJS** | xrpl.js `xrplf/alphanet-pq-kem` | ec0d7b6d4cd5b808974c0552119792ffea42a433 | 2026-12-08 07:27 | main@ae78d9ac49 + 36 commits |

Line numbers are SB's (`SHRINCS.md`) unless marked otherwise.

## Short answer
1. **SHRINCS = one 48-byte public key over two hash-based schemes.** A stateful FXMSS tree of WOTS+C one-time keys, and a stateless SLH-DSA (FIPS 205 algorithms, non-standard parameters). A signature from either verifies. Everything is SHA-256 truncated to 16 bytes; target NIST category 1 (`:16-21, 44-50, 70-75`).
2. **XRPLF's numbers are exact for SB.** Public key 48 bytes; stateful signature 548 to 4,619 bytes; stateless 5,777 bytes (`:82-86, 418-421, 439`). Recomputed from the formulas: stateful = 1 + 16 + ⌈min(depth, 64)/8⌉ + 2 + 512 + 16 × depth. XRPLF's "49 bytes in an XRP Ledger key field" (QM) implies a 1-byte prefix, as its SLH-DSA key has (`0xF5`); the byte for SHRINCS is not chosen in any code yet.
3. **What makes the stateful size vary is the depth of the leaf used**, 16 bytes per level of authentication path. The signer picks the tree at key generation: UXMSS (unbalanced, depth up to 255, 256 signatures, the q-th is 548, 564, 580 … bytes) or BXMSS (balanced, depth D, 2^D signatures, all 531 + ⌈D/8⌉ + 16D bytes: 660 at D = 8, 854 at D = 20). The verifier does not need to know the shape (`:2116-2235`).
4. **The counter.** The signer keeps one integer per key, the number of stateful signatures made. It selects the next leaf, must be stored durably *before* the signature leaves the signer, must never go down, must not be backed up and restored, exported, or shared by two signers, and when in doubt the signer must use the stateless path (`:2865-2890`; `docs/state.md`). **Reuse (two different messages at one counter value) lets anyone who sees both signatures forge** (`:296-303`). Exhausting the tree is harmless: signing falls back to stateless.
5. **Stateless budget 2^40 signatures per key** (SLH-DSA standard sets allow 2^64), which buys the 26% smaller signature (5,777 vs 7,856) (`:180-200`).
6. **Maturity: a draft.** The spec says "highly experimental", test vectors "still TODO" (6 keygen and 6 signature vectors exist), an optimized implementation "still TODO" (`README.md`; `:3234-3249`). The security proof (SA) is a 131-page draft dated 2026-11-18, not peer reviewed; it certifies 121.4 to 122.7 bits classically and reaches 1 at 2^58.0 to 2^59.2 quantum hash queries, resting on three conjectures (SA §1.2, §6.1).
7. **Implementations:** Python reference (normative, SB); a formally verified C of the WOTS+C part only (LS); a C++ of the full scheme from October, not matched to SB (CPP); a Rust verifier pinned to SB with derived vectors (YRS). No production code anywhere.
8. **XRPLF's SPHINCS+ work (SPX, AUFS, JSS) is a template, not a component.** Its key-table row, `0xF5`-prefixed raw key, SHAKE256 seed derivation to exactly SHRINCS's 48-byte `sk_seed ‖ sk_prf ‖ pk_seed`, slhdsa-c build and size-bound plumbing all transfer. But its SLH-DSA-SHA2-128s parameters differ from SHRINCS's stateless set, signatures are fixed-size, and there is no FXMSS, WOTS+C or state.
9. **On the ledger (inference):** a validator proposal or validation grows by about 5.7 KB (5,780-byte signature field vs ≤ 74 today); a SHRINCS validator manifest with a stateful master and a stateless signing key is **6,439 bytes** (Falcon/Falcon: 3,144); a Payment signed statefully carries a 551 to 4,622-byte signature field, statelessly 5,780. Stateless signing costs about 1.7 million SHA-256 compressions, slow enough (hundreds of ms without SHA extensions) to matter for validators that sign several times a ledger.
10. **The counter is the whole risk for us.** XRPL wallets today restore a seed anywhere, sign on many devices, and back up key files freely; validator key files are backed up by habit. None of that is safe for a stateful SHRINCS key. Our SDK must make stateless the default and the stateful path an explicit, journaled, single-writer store.
11. **XLS-96 today** (Final; `ConfidentialTransfer` is `Supported::Yes` in the 3.5.0 release and enabled on AlphaNet) hides MPT **amounts and balances, not who pays whom**, with EC-ElGamal on secp256k1: 66-byte ciphertexts, a 946-byte proof per Send (192-byte compact sigma + 754-byte aggregated Bulletproof), 1,276 bytes of cryptography per Send with an auditor (X96 §B.1). Its own text says it is not quantum-safe and points to lattices (X96 §A.13).
12. **Lether** (Wang, Esgin, Steinfeld, Yiu; ACM CCS 2026) is a lattice version of **Anonymous Zether**: account-based private payments from Module-LWE/SIS that hide amounts, balances **and** sender and recipient within a ring of 16 accounts. A typical transaction is **67.8 KB, of which the proof is 51.1 KB**, proving in 0.53 s and verifying in 0.34 s on an Intel i7-11850H PC [2025 Table 1]. Accounts must re-encrypt ("refresh") themselves after about 60 homomorphic updates.
13. **Replacing XLS-96's crypto with Lether is not a drop-in** (inference): about 53× more bytes per transfer, about 70-110× more state per holder (a 9.3 KB key, 11.4 KB per stored ciphertext), 16 accounts written per transfer instead of 2, no issuer or auditor view, 32-bit amounts, and a sender that XRPL's `Account` field already reveals. The only public code is a research artifact (C on a modified LaZer) that proves and verifies one transaction. XRPLF has no Lether code; QM lists it as "Under study".
14. **`xrplf/alphanet-pq-kem` is unrelated to Lether** in code and keys: ML-KEM-1024 keys published per account (`KEMKeySet`, tx 254, amendment `QuantumKEM`) for 4,096-byte encrypted memos the ledger never checks, plus ML-KEM on peer links. It is built on top of the SLH-DSA AlphaNet branch (AUFS), not on SHRINCS.

---

## 1. SHRINCS, precisely

### 1.1 Origin and status (Source)
- BIP-style draft "SHRINCS: A Compact Hash-Based Signature Scheme", Status: Draft, Type: Specification. Authors conduition, Ethan Heilman, Mikhail Kudinov, Oleksandr Kurbatov, Jonas Nick, remix7531 (`:1-14`). Written "for use in Bitcoin transaction authorization" (`:18`). The construction is sketched in the appendix of Kudinov and Nick, "Hash-based Signature Schemes for Bitcoin", IACR ePrint 2025/2203 (footnote `hbsb`, `:3268`).
- The repo README warns: "All code and cryptography specified in this repository are highly experimental and subject to change. Formal security proofs and optimized implementations are forthcoming" (`README.md@SB`).
- Activity: 108 commits between 86cfca6 (2026-10-18) and SB (2026-12-07), 39 files (`gh api compare`). SB itself is "prepare BIP submission package script" (PR #101): the authors are preparing a submission to the BIPs repository (`README.md` "BIP draft"). The companion Tapscript opcode (`leaf-version-0xC2`, CHECKSIGMUX) has moved to `pqc-workgroup/CHECKSIGMUX`; it is Bitcoin-only and irrelevant to XRPL.
- XRPLF's page (QM): "SHRINCS (Shrunken SPHINCS) is a hash-based signature that combines a stateless path with a compact stateful path … It is a draft specification for Bitcoin, and its security proof is a work in progress … No pull request in XRPLF/rippled adds SHRINCS. It is next on AlphaNet." Benchmark and formal verification: "Not started".

### 1.2 Construction (Source, `:42-87, 603-625, 2822-2852`)
```
     ADRS ─ tweakable hashes & PRFs (all SHA-256, truncated to 16 B)
        ├── WOTS+C (one-time) ──► FXMSS (stateful tree, signer-chosen shape) ──► sf_root
        └── WOTS-TW + FORS ─────► SLH-DSA hypertree (stateless, FIPS 205 algorithms) ──► sl_root
     public key  = pk_seed(16) ‖ sl_root(16) ‖ sf_root(16)                      = 48 B
     secret key  = sk_seed(16) ‖ sk_prf(16) ‖ pk_seed(16) ‖ sl_root(16) ‖ structure(2) ‖ sf_root(16) = 82 B
```
- **Stateful component, FXMSS** ("flexible XMSS"): a single Merkle tree whose leaves are WOTS+C public keys. A signature is one WOTS+C signature plus the authentication path from its leaf to `sf_root`. The verifier recomputes the root from the leaf position written in the signature and does not need the tree's shape (`:2116-2124`). Not multi-tree (no XMSS^MT), by choice (`:354-359`).
- **WOTS+C** (Kudinov, Hülsing, Ronen, Yogev, SPHINCS+C, ePrint 2022/778): 32 chains of 4 bits (w = 16). Instead of a checksum, the signer grinds a **16-bit grinding counter** until the 32 message digits sum to exactly 240; the counter is the first 2 bytes of the WOTS+C signature (`:1561-1625`). Do not confuse it with the state counter: the grinding counter is in every signature and is public. Grinding fails with probability below 2^-1450 (`:1625`).
- **Stateless component:** the FIPS 205 algorithms `slh_sign`/`slh_verify` (Algorithms 22 and 24) with a non-standard parameter set, byte-compatible with FIPS 205 otherwise (`:88-97, 2654-2820`). An SLH-DSA implementation that accepts custom parameters can serve with a thin wrapper (`:94`).
- **Tree shapes** (2-byte `structure` = shape ‖ depth, stored in the secret key; `:2126-2235`):
  - `0` UXMSS, left-leaning unbalanced: leaf q sits at depth q, so signatures grow 16 or 17 bytes each; depth + 1 signatures in all (256 at depth 255, the recommended depth).
  - `1` BXMSS, balanced of depth D ≤ 64: constant size, 2^D signatures.
  - 2-255 reserved; signing rejects them, verifying ignores shape. Depth 0 has no stateful leaf.
  - The structure bytes enter the WOTS+C secret derivation (`WotsCPrf` address word 1, `:784-792`), so one seed under two structures gives different one-time keys, and a **different `sf_root`, hence a different public key** (SA §2.2, p. 7: this prevents OTS reuse when a key is imported with wrong structure bytes).
- **Cross-binding** (`:3093-3110`; SA §3): the stateless path signs `sf_root ‖ M`; the stateful digest absorbs `0x00 ‖ len(ctx) ‖ ctx ‖ sl_root ‖ M`. This is "aimed at ruling out key-substitution attacks" (SA p. 25).
- **Context string** `ctx` (≤ 255 bytes), as in FIPS 205: a signature verifies only under the same `ctx` (`:2856-2863`).

### 1.3 The one parameter set and the exact sizes (Source, `:379-444`; arithmetic ours)
One fixed parameter set, on purpose (misuse resistance, verifier simplicity, privacy; `:202-214`).

| | Value |
|---|---|
| Stateful | `WOTS_C_CHAIN_BITS` 4, `WOTS_C_CHAIN_COUNT` 32, constant sum 240, `FXMSS_HEIGHT` 255, `BXMSS_MAX_DEPTH` 64, `FXMSS_INDEX_BITS` 64 |
| Stateless (FIPS 205 names) | n 16, lg_w 4, d 5, h′ 9, h 45, a 13, k 10, m 24; len = 35 (32 + 3) |
| SLH-DSA-SHA2-128s, for contrast | n 16, lg_w 4, d 7, h′ 9, h 63, a 12, k 14, m 30 |

**Signature layouts.**

| Path | Bytes | Layout |
|---|---|---|
| Stateless | **5,777** | `0xFF` (indicator = `FXMSS_HEIGHT` 255) ‖ R 16 ‖ FORS 2,240 (10 trees × (1 + 13) × 16) ‖ hypertree 3,520 (5 layers × (35 × 16 + 9 × 16)) |
| Stateful | **548 … 4,619** | `leaf_height` (1 byte, < 255; depth = 255 − height) ‖ R 16 ‖ `leaf_index` (⌈min(depth, 64)/8⌉ bytes, big-endian) ‖ grinding counter 2 ‖ 32 chain values × 16 ‖ auth path depth × 16 |

- Min 548 = 1 + 16 + 1 + 2 + 512 + 16 (depth 1). Max 4,619 = 1 + 16 + 8 + 2 + 512 + 4,080 (depth 255). The maximum stays below 5,777 so the two shapes are told apart by length as well as by the indicator (`:421`).
- **UXMSS-255** (computed): q-th signature (q ≥ 1) = 532 + 16q + ⌈min(q,64)/8⌉ − 1 → 548, 564, 580, 596, 612, 628, 644, 660, then 677 at q = 9 (the index grows to 2 bytes); 1,563 at q = 63, 4,619 for the last two (q = 255, 256 share depth 255). SA states the same rule: "532 + 16q bytes for q ≤ 8 (one more byte per further 8 levels, up to q = 64)" (SA p. 3).
- **BXMSS-D** (computed): D = 5 → 612; 8 → 660; 10 → 693; 12 → 725; 16 → 789; 20 → 854 (SA's figure); 32 → 1,047; 64 → 1,563.
- **Keys:** public 48, secret 82 (`:2840-2852, 2919`). Slicing `sf_root` off the public key gives the stateless component's SLH-DSA public key; slicing the last 18 bytes off the secret key gives its SLH-DSA secret key (`:2844, 2852`).
- XRPLF's figures on QM (48; 548-4,619; 5,777; "49 bytes in an XRP Ledger key field") match SB exactly.

### 1.4 Hash functions and security level (Source)
- **SHA-256 only**, every output truncated to 16 bytes except the 32-byte message digests (`:824-1187`). The tweakable hashes `F`, `H`, `T_sl`, `T_sf`, `T_k` are `SHA-256(pk_seed ‖ 0^48 ‖ ADRS(22) ‖ M)[:16]` (the FIPS 205 SHA2 category-1 form; padding `pk_seed` to 64 bytes lets implementations cache the midstate, which "doubles performance", `:1196-1197`). `PRF` puts `sk_seed` last in the same frame. `PRF_msg_sl` = HMAC-SHA-256(`sk_prf`, `opt_rand ‖ M`)[:16]; `PRF_msg_sf` keys HMAC with `sk_prf ‖ 0xFF×48` for domain separation (`:1050-1107`). `H_msg_sl` is the first MGF1-SHA-256 block (FIPS 205); `H_msg_sf` binds the leaf position (height 1 B ‖ index 8 B) into inner and outer hash (`:1110-1186`). `H_grind` hashes `pk_seed ‖ 0^48 ‖ ADRS[:10] ‖ digest ‖ 0^8 ‖ counter(2)` (`:967-993`).
- ADRS is 22 bytes (FIPS 205 ADRSc layout): stateless types 0-6, stateful types 16, 17, 18, 21, 22 (`:628-822`).
- **Target: NIST category 1, "128 bits of classical and 64 bits of quantum security"** (`:21`), chosen to match BIP-340's ~128-bit level (`:263-267`). 16-byte outputs give 2^64 generic collisions, which the scheme does not rely on (footnote `why128`).
- **Proven so far (SA, draft):** EU-CMA in the classical and quantum random-oracle models, reducing to tweakable-hash, digest and PRF properties; builds on the SPHINCS+ proof of Hülsing-Kudinov 2022 and the SPHINCS+C proof. Classical bounds certify **121.4 to 122.7 bits** (query-counting sense); quantum bounds reach 1 at **2^58.0 to 2^59.2** hash queries (SA §1.2, Table 5). The figures rest on three conjectures: an SM-DSPR bound (stateless path), a "collection oracle" conjecture (Conjecture 4.1), and that WOTS+C grinding always succeeds within 2^16 tries (Conjecture 3.1) (SA §1.2). SA also reports an accounting problem in the tight SPHINCS+ proof of [HK22], found with Jonas Nick, and repairs it with a restricted collection oracle (SA §1.2, §5.3).
- **What is not claimed:** strong unforgeability. The spec argues it is not needed for Bitcoin because "witness data is excluded from the transaction identifier" (`:240-261`). Inference: on XRPL a transaction's signature is part of its ID, so this argument does not carry over as written (open question Q4).

### 1.5 The state counter (Source, `:2865-2890, 2975-3024`; `docs/state.md@SB`; SA §3)
- **What it is.** One unsigned integer per key: the number of stateful signatures issued so far (64-bit in the reference). `shrincs_sf_leaf_select(structure, ctr)` maps it to a leaf: UXMSS ctr k < depth → (index 1, height 254 − k), ctr = depth → (index 0, height 255 − depth); BXMSS ctr → (index ctr, height 255 − D). Out of range, or `None` → stateless.
- **The rules (normative, `:2876-2888`):** the counter must never decrement; must not be backed up and restored, kept in unprotected storage, or exported to other software; no concurrent signing; the signer must persist the incremented counter **before** returning the signature; at the last usable counter it must persist "exhausted" before signing, then use `None`. If correct state is unavailable "for any reason, such as when restoring from a static backup", the implementation **MUST** refuse the stateful path.
- SA's algorithm persists `ctr + 1` "before any output is produced" and before the digest is computed; a failed grind still consumes the leaf (SA Algorithm 2, line 7, 13). A device that imports the seed (recovery, a backup signer) must start at ctr = ⊥, stateless-only (SA p. 25).
- **On reuse:** "Reusing a state counter value under the same key pair can enable anyone who observes the resulting signatures to produce forgeries" (`:298-299`; QM says the same). Why (standard Winternitz reasoning, inference): two WOTS+C signatures from one leaf reveal, per chain, the lower of the two chain positions; any message whose digits are all ≥ those positions, and that sums to 240 under some grinding counter, can be signed by hashing forward. The FXMSS path is the same for both, so the forgery verifies against `sf_root`, i.e. the account's public key. **How catastrophic: total for that key.** The forgery is under the long-term public key, so it authorizes anything that key can authorize (a Payment from the account, or a manifest for a validator master key) until the key is replaced. Nothing on the ledger can tell a forgery from a real signature.
- **What is not reuse:** signing the *same* (message, ctx) twice at one counter. The stateful path is deterministic (`R = PRF_msg_sf(sk_prf, pk_seed, leaf, M)`), and "producing exactly the same signature will not constitute a forgery" (`:1105`).
- **Limits per key:** stateful UXMSS-d: d + 1 (≤ 256); BXMSS-D: 2^D (D ≤ 64, practical up to ~20 because keygen and uncached signing cost 2^D WOTS+C key generations). Stateless: 2^40 at the target security level ("at a sustained rate of 1,000 signatures per second … approximately 35 years", `:180-200`). The total budget is the sum: exhausting the stateful leaves only removes the small-signature option.
- **State-management guide** (`docs/state.md@SB`): store-then-sign; robust storage (secure element, TPM, dedicated device; "must *not* store state only on standard filesystems, SQL databases, … cloud servers, … or on the blockchain itself", `:27-34`); offloading many counters to an untrusted host under a Merkle commitment kept on the device (`:49-147`); redundancy across media, taking the **highest authentic** counter, with an authenticated "exhausted" record overriding all (`:149-175`); fresh addresses as the simplest defence (`:177-186`).

### 1.6 Keys, seeds, signing randomness (Source)
- **Key generation** `shrincs_keygen(seed48, structure)` (`:2908-2954`): `seed48` from a CSRNG is split `sk_seed ‖ sk_prf ‖ pk_seed`; `sl_root` = root of the top XMSS layer of the hypertree; `sf_root` = FXMSS root for the structure. Invalid structure → error. Keygen cost is exponential in BXMSS depth, so a structure from an untrusted source must be validated (`:2924-2929`).
- **Deterministic or randomized signing:** stateful = deterministic, always (`opt_rand` ignored). Stateless = deterministic with `opt_rand = None` (`pk_seed` stands in, FIPS 205's deterministic variant) or hedged with 16 random bytes (`:1065-1067, 2725-2726, 3041-3042`).
- **No seed-phrase standard.** SB defines no mnemonic or derivation from a shorter seed. SA's "static seed backup" means re-deriving the key from the master seed into stateless-only mode (SA p. 3, 25).
- Inference for XRPL: XRPLF derives SLH-DSA keys as `SHAKE256("XRPL SLH-DSA-SHA2-128s key" ‖ 16-byte family seed)` → 48 bytes → `SK.seed ‖ SK.prf ‖ PK.seed` (`SecretKey.cpp:395, 441-460@SPX`; `sphincs/index.ts:21-35@JSS`). That is exactly SHRINCS's seed layout, so the same pattern with a SHRINCS domain string is the likely route. **But the 2-byte structure is a second input:** one family seed gives a different public key, and a different account, for every structure. Either XRPLF fixes one structure per key role, or the structure must travel with the seed.

### 1.7 Verification, exactly (Source, `:3128-3217`)
1. Key must be 48 bytes; signature non-empty.
2. Indicator `0xFF` → stateless: signature must be 1 + 5,776 bytes; verify SLH-DSA on `sf_root ‖ M` with `ctx` against `pk_seed ‖ sl_root`.
3. Indicator `h` < 255 → stateful: total length within 548..4,619; `leaf_index` read from ⌈min(255 − h, 64)/8⌉ bytes; reject if depth < 64 and `leaf_index ≥ 2^depth`; FXMSS part must be exactly 2 + 512 + 16 × depth bytes; recompute the WOTS+C key (reject if the grinding counter's digits do not sum to 240), climb the path, compare with `sf_root`.
4. Every other length is rejected. Inference: each signature has exactly one accepted length for its indicator, and the leaf index has a fixed width with a range check, so there is no second encoding of the same signature (the property xrpld enforces for Falcon's padding).

### 1.8 Cost (Source)
| Operation | SHA-256 compressions (`:106-176`) | CPP, Apple M5 Max with SHA2 instructions, 1 thread (`BENCHMARKS.md@CPP`) |
|---|---|---|
| Verify stateful | 255 - 509 | 6.5 µs (state 0) to 13.3 µs (state 255) |
| Verify stateless | 467 - 2,792 (the spread is signer-controlled, not size) | 45.3 µs |
| Sign stateless (avg) | 1,707,229 | 45.0 ms (3.6 ms on 18 threads) |
| Sign stateful UXMSS-255 / BXMSS-10 / BXMSS-20 (no cache) | 133,326 / 534,341 / 547,356,475 | 3.5 ms / 14.0 ms / — ; with the cache: 8-10 µs |
| Keygen UXMSS-255 / BXMSS-10 / BXMSS-20 | 425,982 / 826,878 / 547,649,022 | 11.2 ms / 21.7 ms / — |

- For comparison, SB benchmarks BIP-340 verification at the cost of 127 compressions (`:120-121`). XRPLF measured, on its own machine with liboqs's portable code, SLH-DSA-SHA2-128s at 512 ms to sign and 507 µs to verify (QM); SHRINCS stateless needs 23% fewer compressions to sign and 28% fewer to verify in the worst case than that set (`:184`). Inference: on XRPLF's machine and code style, a stateless SHRINCS signature would take roughly 0.4 s.
- CPP's caveat: its BENCHMARKS.md reports signature sizes 554, 4,618 and 5,776, which do not match SB's 548/4,619/5,777, while its code's constants do; the numbers may predate the current encoding (not checked).

### 1.9 Maturity and open issues (Source)
- Spec: Draft; comprehensive vectors TODO ("required to advance this proposal from Draft to Complete", `:3238`); optimized implementation TODO (`:3247-3249`); the Python reference is "naive, highly inefficient, and non-constant-time", performs **no state management**, and is "not to be used in production" (`:3236-3244`). Vectors at SB: 6 keygen (BXMSS 5, 8; UXMSS 5, 6, 8, 255) and 6 signatures (counters 0, 2, 22, 64, 254, and one stateless), all deterministic (`gen_test_vectors.py:27-34, 76-170@SB`); the CSV files are generated, and only their SHA-256 fingerprints are committed (`test_vectors/*.fp`).
- Security analysis: "research drafts … not yet been sufficiently peer reviewed or independently audited" (`README.md@SA`). Work in progress listed in SA §7: smaller reprogramming constants, removing the SM-DSPR conjecture, a tighter quantum ITSR bound, quantum reprogramming at distinct inputs. A note on reprogramming techniques was added on 2026-12-08 (SA head). SA analyses one structure per key fixed before key generation, and explicitly does not model one seed used under two structures (SA p. 7).
- The spec is moving fast (108 commits in 7 weeks, branches `stateful-ctx`, `cache-management`, `feature/bds-fix`, `fxmss-custom-shape-reqs` open at the time of reading). Inference: any byte-level detail above can change before XRPLF freezes a commit; XRPLF pinned SB on its page, so SB is the version to build against first.

### 1.10 Implementations (Source; licences from the repos)
| Implementation | Language / licence | Covers | Matches SB? | Notes |
|---|---|---|---|---|
| `impl/shrincs.py` (SB) | Python / CC0 or MIT | everything | **is SB** (normative) | slow, no state handling; generates the vectors |
| libshrincs (LS) | C + Rocq proofs / MIT | **WOTS+C only** (keygen, sign, pk-from-sig) and SHA-256 | transcribes 86cfca6 (WOTS+C part) | VST proof that the C computes the spec functions (Rocq 9.2, CompCert); SSProve proof of one-time security (known-message game) against six hash games; no FXMSS, SLH-DSA or SHRINCS API yet (branches `ssprove/fxmss-v2`, `ssprove/shrincs` in progress) |
| shrincs-cpp `feature/shrincs_bip` (CPP) | C++ / CC0 | everything: keygen with signing cache (full tree for UXMSS, BDS state for BXMSS), sign, verify | **not checked**: last synced 2026-08-28; its signing code has SB's indicator byte, variable-width index and bound messages | vendors Bitcoin Core's SHA-256 (SHA-NI, AVX2, SSE4, ARM SHA2); OpenMP optional; "not production-ready … has not undergone a formal security audit" |
| `shrincs` crate (YRS) | Rust 2024, `no_std`, no alloc / MIT | **verify only** (stateful and stateless) | **pins SB** | vectors copied from SB's generator, checked against SB's fingerprints, plus deep-leaf, depth-zero and interop rows (`tests/data/README.md@YRS`) |
| `shrincs-rs` (XRS) | Rust / CC0 (crate says MIT) | older design: PORS+FP, UXMSS, sets `SHRINCS_L/B/B32` | **no** | port of CPP `main` (May 2026) |
| `hashsigs-rs` (crate 0.2.x) | Rust / AGPL-3.0 | a different "SHRINCS"-named construction (Keccak or SHA-256 profiles, SPHINCS+C stateless path, 32-byte key commitment) | **no** | licence also unusable for our MIT SDK |

No implementation has published state-management code beyond CPP's in-memory cache.

### 1.11 Does XRPLF's SPHINCS+ work carry over? (Source + inference)
What XRPLF built for SLH-DSA-SHA2-128s on 12-07/08 (SPX; the same 4 commits on the AlphaNet line as AUFS; xrpl.js JSS), none of it deployed:
- Key row `KEY_ALGORITHM(Sphincs, 6, "sphincs", 33, (0xF5), 7856, 7856, Account | ValidatorMaster | ValidatorSigning | PublisherKey, &featureQuantumSphincs)`; **no `NodeIdentity`** because "a node signs a handshake for each peer connection, and a SLH-DSA signature takes about half a second" (`key_algorithms.macro:66-79@SPX`). Amendment `QuantumSphincs` (ID `6204441C…8223`).
- Key = `0xF5 ‖ PK.seed ‖ PK.root` (33 bytes, fits the inline 33-byte `PublicKey` buffer, `PublicKey.h@SPX`); secret = 64 bytes; seeded keygen through SHAKE256 with domain `"XRPL SLH-DSA-SHA2-128s key"` (`SecretKey.cpp:339-460@SPX`); hedged signing with 16 bytes from `cryptoPrng`, pure, empty context (`SphincsAlgorithm.cpp:45-81@SPX`).
- Library: slhdsa-c from the liboqs 0.16.0 fetch, SHA2 sets only (`cmake/deps/liboqs.cmake@SPX`).
- Plumbing: `RCLCxPeerPos` keeps signatures over 72 bytes on the heap (`small_vector<…, 72>`, `RCLCxPeerPos.h:106@SPX`); the manifest bound grows to 17,658 (`Manifest.h:245, 262@SPX`); the peer pre-check uses each row's min and max signature size (`PeerImp.cpp:118-119@SPX`).
- xrpl.js: prefix `F5`, same domain, noble `slh_dsa_sha2_128s`, hedged (`sphincs/index.ts:1-68@JSS`).

**Reusable for SHRINCS (inference):** the key-table row mechanism, whose `minSignatureSize`/`maxSignatureSize` columns can hold 548 and 5,777; a 1-byte prefix + raw key (giving the 49 bytes QM mentions); the SHAKE256 seed pattern, whose output is already SHRINCS's 48-byte seed; the heap-signature and manifest-bound changes; the "no NodeIdentity" reasoning (stateless signing is similarly slow, and a handshake per connection must never use the stateful path). slhdsa-c describes each parameter set as a `const slh_param_t` struct (`slh_param.h@OQS`; `slh_sha2.c:462-480@OQS` for 128s) whose function pointers are `static` in `slh_sha2.c`, so a SHRINCS stateless set (n 16, h 45, d 5, h′ 9, a 13, k 10, lg_w 4, m 24) is a small patch to that file. **Not reusable:** the parameters (128s ≠ SHRINCS stateless, so 128s code cannot verify a SHRINCS signature), the fixed-size signature checks, and everything stateful (FXMSS, WOTS+C, the counter). XRPLF moved from "SLH-DSA next" to "SHRINCS next" between AUFS (12-08 03:45Z) and the announcement; AUFS may be superseded or become the base of a SHRINCS AlphaNet branch.

---

## 2. What XRPLF's plan means on the ledger

### 2.1 The plan, and what is verified
- **As announced (pasted 2026-12-08):** validators sign without the counter; master and publisher keys keep it; a counter is never reused. AlphaNet only, not a mainnet plan or date.
- **Not on QM as fetched** (its "Updated on 7 December 2026 at 18:43 UTC" version): QM describes the counter and the stateless fallback but says nothing about which XRPL key uses which path. No code exists. Everything below about XRPL roles is inference from that one sentence plus how XRPL uses keys today (`rippled-falcon-spec.md` D).

### 2.2 Who signs what, how often (inference from XRPL's signing surfaces)
| Key (XRPL role) | Signs | Rate | Path under the plan | Budget check |
|---|---|---|---|---|
| Validator **signing** (ephemeral) key | every proposal and validation (32-byte digests), its own manifest's `Signature` | about 3-5 per ledger: ~65,000-125,000 a day | **stateless** (5,777 B) | UXMSS-255 would last 3-6 minutes and BXMSS-20 about 8-16 days; 2^40 stateless lasts millennia |
| Validator **master** key | each new manifest (token rotation, domain change), the revocation, domain attestations (`validator-keys` "domain attestation", `README.md@SPXVK`) | a few a year | **stateful** | UXMSS-255: 256 signatures, growing 16 B each; revocation always possible via stateless |
| Publisher **master** key | publisher manifests | rare | **stateful** | as above |
| Publisher **signing** key | every validator-list blob | each list update or renewal | **unclear**: "publisher keys keep it" may mean the master only, or both (Q2) | BXMSS for a constant size, or stateless |
| Node identity | each peer handshake | per connection | not SHRINCS, if XRPLF repeats the SLH-DSA decision | — |
| Account keys | transactions, multisign, `BatchSigner`, PayChan claims | user-dependent | not covered by the plan | UXMSS fits most wallets; stateless always available |

### 2.3 Sizes (computed; VL prefixes 1 byte ≤ 192, 2 bytes ≤ 12,480)
| Item | secp256k1 today | Falcon-512 (AlphaNet now) | **SHRINCS stateful** | **SHRINCS stateless** |
|---|---|---|---|---|
| Public key field (`SigningPubKey`, `PublicKey`) | 35 | 900 | 51 (assumes 49-byte key) | 51 |
| `TxnSignature` / `Signature` field | ≤ 74 | 669 | 551 (first UXMSS) … 4,622; BXMSS-20: 857 | 5,780 |
| `MasterSignature` field | ≤ 75 | 670 | 552 … 4,623 | 5,781 |
| Proposal / validation growth vs secp256k1 | — | about +1.46 KB | — | about **+5.72 KB** (16 B key + ≥ 5,706 B signature) |
| Validator manifest, no Version or Domain | — | 3,144 | master stateful 548 + signing stateless: **6,439** (6,463 with a 22-byte domain) | both stateless: 11,668 |
| Manifest bound (Version, Domain 128, both 5,777) | 358 | 3,278 | — | **11,802** |

- A validator list with N SHRINCS validators carries N manifests of ~6.4 KB each, before base64.
- An option for XRPLF (inference): the signing key signs its own manifest once, when the tool creates the token. That one signature could use the signing key's first stateful leaf (548 B) while the validator itself only ever signs statelessly; with a stateful master too, the manifest would be **1,210 bytes**. It needs the tool and the validator to agree that the validator never uses the stateful path of that key.
- On AlphaNet, `SetManifest` costs base × (100 + 10 × manifest bytes) (the formula that reproduces the lab's 315,400 drops for 3,144 bytes and 9,348,400 for 93,474): a 6,439-byte SHRINCS manifest would cost **644,900 drops** at a 10-drop base, 11,668 bytes 1,167,800 (computed).
- Per ledger on AlphaNet (6 validators × ~4 signed messages), stateless SHRINCS puts about 140 KB of keys and signatures on each peer link before squelching (24 × (5,780 + 51)), against about 38 KB with Falcon-512 (24 × (669 + 900)), whose 897-byte key travels in every message (computed, rough).

### 2.4 Fees, CPU and storage (inference)
- **Fees:** XRPL charges no per-byte fee for ordinary transactions; XRPLF added none for Falcon (`rippled-falcon-spec.md` E4), and SPX's diff touches no fee code. A stateless SHRINCS Payment (~5.9 KB) would cost the same base fee as a 200-byte one. Whether XRPLF adds a size-based fee is unknown (Q5).
- **Storage:** QM measured transaction storage per signature set but has no SHRINCS row ("not yet measured"). Interpolating its own measurements (about 0.009-0.011 GB a day per extra byte per transaction across ML-DSA-44, Falcon-512 and SLH-DSA-128s), every-transaction-stateless SHRINCS would add roughly 50-63 GB a day to a full-history server, and every-transaction-first-UXMSS-leaf about 4-5 GB (rough).
- **Validator CPU:** verifying stateless signatures is cheap (≤ 2,792 compressions; tens to hundreds of µs). **Signing** is the cost: about 1.7 million compressions per proposal or validation. With SHA extensions that is ~45 ms on one thread and ~3.6 ms on 18 (CPP); in portable single-threaded C it is a few hundred ms, several times per ledger. XRPLF accepted ~0.5 s for SLH-DSA validator signing keys (SPX row), but this deserves a measurement in the drill. Hypertree pruning (`:147, 370-374`) or caching the top XMSS layer (`:174`) trade budget or memory for speed.

### 2.5 Persisting the counter so it is never reused (Source rules from 1.5; the XRPL application is inference)
- **Order of operations.** Reserve, then sign: read ctr; check it is below the limit; write ctr + 1 (or "exhausted") durably (fsync the file and its directory, or an atomic rename); only then compute the signature. A crash after the write wastes a leaf (safe). A crash before the write produces nothing (safe). Never sign speculatively (fee estimation, "dry runs").
- **Same message retry.** Because the stateful path is deterministic, a journal entry `(ctr, SHA-512Half(ctx ‖ message))` written with the reservation lets a crashed signer re-create the *same* signature for the *same* message at that counter (`:1105`). Any other message must take a new counter.
- **Backups and restores.** Back up the seed (or the 82-byte secret key and the structure), never the counter. A restored key starts stateless-only (ctr = ⊥), as SA's `Restore` does. This collides with XRPL habit: the validator-keys key file holds `key_type`, `secret_key`, `token_sequence` and `revoked` in one JSON file (`SigningKeys.cpp:109-128@SPXVK`), and operators keep backups of it. A SHRINCS key file must keep the counter elsewhere (a TPM NV counter, a secure element, a separate non-backed-up store) or the tool must treat every key file it did not itself advance as restored.
- **Two machines with one key.** Not allowed on the stateful path (`:2879-2882`; SA p. 25). If two signers are unavoidable (publisher high availability), give each a disjoint counter range persisted on that machine (SB lets signers "restrict … the counter range they support", `:2874`); for BXMSS that is clean (e.g. halves of 2^20), for UXMSS the second range gets only the deep, large leaves. Better: one stateful signer, everyone else stateless. Validators are stateless under the plan, so a validator failover pair is no worse than today.
- **VM snapshots and disk images** roll the counter back silently. Rollback-resistant storage (a monotonic hardware counter) detects it; a plain file does not.
- **The clock.** The counter is not time-based and must not be derived from wall-clock time. Where time enters (failover leases), use counter-range fencing, not lease expiry alone, so a stepped or skewed clock cannot create two active signers.
- **The ledger as a tripwire, never the store.** Every stateful signature shows its leaf position (`leaf_height`, `leaf_index`) in clear. Before signing, a wallet can look up the highest position its key has used on the ledger (account transactions, manifests) and refuse the stateful path if its local counter is not above it. Signed-but-unsubmitted blobs are invisible, so this only catches rollbacks; it cannot replace the store (`docs/state.md:31`).
- **Reuse is detectable after the fact.** Two different signed messages at one (key, height, index) are public proof of reuse. An engine or monitor that indexes positions can raise an alarm and tell the owner to rotate (for a master key: revoke via the stateless path).

### 2.6 Compared with XRPL keys today
| | secp256k1 / Ed25519 today | SHRINCS stateless | SHRINCS stateful |
|---|---|---|---|
| State | none | none | one durable counter per key |
| Signing | deterministic (RFC 6979 / Ed25519) | deterministic or hedged | deterministic per (counter, message) |
| Re-signing the same tx | same blob, same tx ID | same if `opt_rand = None` | **new counter → different signature → different tx ID** |
| Restore from seed, several devices | safe | safe | **only one device, and never after a restore** |
| Key file backups | routine | safe | **the counter must not be in the backup** |
| Account from seed | seed → key | seed + structure → key | seed + structure → key |
| Server-side `sign` RPC (seed in the request) | fine | fine | impossible to do safely: xrpld keeps no per-seed counter (inference: XRPLF will have to make `sign`/`wallet_propose` stateless for SHRINCS; Q6) |

### 2.7 What this demands from wallets and our SDK (inference)
- **Stateless by default.** A `ShrincsKey` that implements our `SigningKey` trait signs statelessly. The trait's `sign_signing_data(&self, …)` has no state and is called freely (examples, tests, re-signs), so a stateful signer must be a separate type that owns a `CounterStore` and performs reserve → sign → release inside one call.
- **A `CounterStore` trait** with durable `reserve(key_id) -> Option<(ctr, leaf)>`, `mark_exhausted`, an optional journal for same-message retry, and a "restored" state that refuses stateful signing. Reference implementation: a file store with fsync and directory fsync; hooks for hardware counters. Tests: crash injection at every step, concurrent callers, rollback (copy the file back), exhaustion at UXMSS 256 and BXMSS 2^D.
- **Key material = seed + structure.** Tokens, JSON key files and the CLI must carry the structure bytes with the seed, or fix one structure per profile to match XRPLF.
- **Tx-ID handling.** Never re-sign to recompute a hash; keep the signed blob. Expect two blobs for one `Sequence` if a stateful re-sign happens; track by `Sequence`.
- **Pre-sign tripwire:** optional ledger lookup of the key's highest used leaf (2.5).
- **Validator-keys equivalents in our tools:** counter outside the key file; `create_token`, revocation and domain attestation each consume a master leaf; publishers likewise for manifests (and for list blobs if their signing key is stateful).

---

## 3. Lether, and the XLS-96 it would replace

### 3.1 XLS-96 confidential MPTs today (Source: X96 unless marked)
- **Status:** Final (updated 2026-11-30), authors from Ripple; implementation rippled PR #5860, merged into develop 2026-06-27. **`ConfidentialTransfer` is `Supported::Yes, DefaultNo` in the 3.5.0 release** (`features.macro:29@R35`; the same in DEV), which confirms QM. `ConfidentialMPTKeyRotation` (XLS-99, Draft) is `Supported::No` (`:23@R35`). AlphaNet enables both (FEED; the key-rotation one through the compose's `force_supported`), plus `ConfidentialVoting` from the composed `xrplf/confidential-voting`.
- **What is hidden:** amounts of `ConfidentialMPTSend` and `MergeInbox`, and holders' confidential balances. **What is public:** transaction type, `Account`, `Destination`, the issuance, ciphertexts and proofs, the amounts of Convert and ConvertBack (deliberately), the plaintext `OutstandingAmount` and `ConfidentialOutstandingAmount`, and whether a stored balance is the canonical encrypted zero (§4.3, §5.1). **Sender and recipient are not hidden.**
- **Encryption:** additively homomorphic EC-ElGamal on secp256k1; public key 33 bytes, ciphertext **66 bytes** (two compressed points). Each balance is kept under several keys: holder (spending), issuer (`IssuerEncryptedBalance`, supply checks and clawback) and optionally one auditor (`AuditorEncryptedBalance`) (§3.3.3, §A.12). Split balance: spending `CB_S` and inbox `CB_IN` (§3.3.2). Decryption of a balance needs a small discrete log (mpt-crypto 1.0.5 adds a baby-step giant-step helper, `src/bsgs_dlp.c`, the only new source between 1.0.2 and 1.0.5).
- **Ledger objects:** `MPTokenIssuance` gains `IssuerEncryptionKey` and `AuditorEncryptionKey` (33 B each), `ConfidentialOutstandingAmount` (UINT64) and a one-way flag `lsfMPTCanHoldConfidentialBalance` (0x80) incompatible with a non-zero `TransferFee` (§3.4.5). `MPToken` gains `HolderEncryptionKey` 33 B, `ConfidentialBalanceSpending` and `…Inbox` 66 B each, `ConfidentialBalanceVersion` UINT32, `IssuerEncryptedBalance` and `AuditorEncryptedBalance` 66 B each: 301 bytes of payload per holder with an auditor, 235 without (computed).
- **Proofs** (§3.3.4, Appendix B): Schnorr proof of key knowledge 64 B (Convert, on key registration); compact AND-composed sigma proofs with one Fiat-Shamir challenge, Send **192 B**, ConvertBack 128 B, Clawback 64 B; Bulletproofs, aggregated 2 × 64-bit **754 B** (Send), single 688 B (ConvertBack). Send `ZKProof` = **946 B** (§ field table, `README.md:445, 465`); ConvertBack 816 B. **Per Send: 4 × 66 + 2 × 33 + 946 = 1,276 B with an auditor, 1,210 B without** (`README.md:1119-1124`). Bulletproof verification dominates; no timings are given (§B.2). Every confidential transaction pays 10× the base fee (§4.5).
- **Transactions** (numbers from DEV's `transactions.macro`): `ConfidentialMPTConvert` 85, `…MergeInbox` 86, `…ConvertBack` 87, `…Send` 88, `…Clawback` 89; XLS-99's `ConfidentialMPTMirrorUpdate` 92 and `…HolderKeyUpdate` 93; `MPTokenIssuanceSet` flag `tfMPTSetCanHoldConfidentialBalance` 0x100.
- **Library:** `XRPLF/mpt-crypto` (`elgamal.c`, `bulletproof_aggregated.c`, `proof_compact_*.c`, `proof_pok_sk.c`, `commitments.c`), locked at 1.0.2 by conan (`conanfile.py:147@R35`); xrpl.js ships it as WASM (`@xrplf/mpt-crypto`, ISC) built from 1.0.5. The repo has no licence file.
- **On quantum** (`README.md:1096-1098`, §A.13): "Today's design relies on EC-ElGamal over secp256k1, which is not considered quantum-safe. The long-term plan includes migrating to post-quantum friendly schemes, such as those based on lattice cryptography. The specific migration path and timeline … remain an open area of research." Also §4.6, `:922`.
- `xrplf/confidential-voting` (`BallotCreate` 214 … `BallotDelete` 217, entries `Ballot`, `BallotVote`) reuses the same primitives: its range proof wraps mpt-crypto's aggregated Bulletproof and its vote linkage the 192-byte compact sigma proof (`verifyBallotRangeProof`, `verifyBallotVoteLinkage` in `ConfidentialTransfer.{h,cpp}` on that branch). Inference: a lattice migration would have to cover it too.

### 3.2 Lether (Source: LE, LE25, LA)
- **What it is.** "The first practical account-based private block-chain payment protocol based on post-quantum lattice assumptions, following the paradigm of Anonymous Zether (FC '19, IEEE S&P '21)" (LE abstract). Each account holds an encrypted balance; a transfer encrypts an amount vector to all N ring keys (−amount to the sender, +amount to the recipient, 0 to the decoys), and the ledger adds it homomorphically to **all N accounts**. Amounts, balances, sender and recipient are hidden within the ring; N = 16 "matching the setting used in Monero" [2025 Table 1]. Double spending is stopped by epoch-based linkable tags: one transaction per account per epoch [2025 §B].
- **Building blocks:**
  1. A verifiable, refreshable, additively homomorphic **multi-message multi-recipient PKE** (Ref-AH mmPKE) from Module-LWE: key `b = Aᵀs + e`; amounts in binary, decrypted by rounding (no discrete log). Verifiable encryption, verifiable decryption and verifiable **refresh**.
  2. An event-oriented **linkable tag** `⌊A_H · s mod q̂⌋_p̂` with `A_H = hash("Lether" ‖ epoch)` (Module-LWR), 0.16 KB.
  3. Zero-knowledge proofs with **LNP22** (Lyubashevsky-Nguyen-Plançon, Crypto 2022), implemented by modifying the **LaZer** library (CCS 2024) with batching (LE abstract).
  4. **Refresh:** an account tolerates t homomorphic additions (t ≈ 60-62 across versions), then "all subsequent transactions are paused until the user performs a verifiable refresh" [2025 §1.2]. Amortized, refresh costs 1.3% of a transaction's communication and 1.5% of its computation (LE abstract).
  5. **Register:** each account registers its key with a well-formedness proof, which removes the knowledge-of-secret-key assumption.
- **Assumptions:** Module-LWE, Module-SIS, Module-LWR, and MatrixHint-MLWE (from the earlier mmPKE work); the tag hash as a random oracle; Fiat-Shamir. 128-bit security targeted (root Hermite factor 1.0045); decryption failure < 2^-128. **No quantum-random-oracle (QROM) analysis appears in the 2025 text** (no occurrence of "QROM" or "quantum random oracle"), a gap for a post-quantum claim (inference; the 2026 revision may differ).
- **Parameters** [2025 §3.1]: ring dimension d = 64, q ≈ 2^46, N = 16, m = 30, n = 26; amounts up to **2^32 − 1** ("compose two 32-bit amounts for 64-bit"). LA's `params.h`: q = 70,368,744,177,829 (2^46 + 165), knowledge error ≤ 2^-127.
- **Sizes and times** [2025 Table 1, Intel i7-11850H, 100 runs, N = 16]:

  | Phase | Total | Proof | Prove | Verify |
  |---|---|---|---|---|
  | Register | 37.2 KB | 27.5 KB | 0.12 s | 0.08 s |
  | **Transaction** | **67.8 KB** | **51.1 KB** | **0.53 s** | **0.34 s** |
  | Refresh | 53.5 KB | 41.3 KB | 0.42 s | 0.32 s |

  The current abstract (LE, 2026-07-27): "about 68 KB, with the associated zero-knowledge proof accounting for about 51 KB … a fraction of a second on a standard PC"; QM quotes the same. LA's expected output is a proof of "516xx bytes".
- **Object sizes** (computed from the size formulas in LA's mmPKE script; inference): public key **9,568 B**; one stored account ciphertext **11,408 B**; the 16-recipient transaction ciphertext 16,928 B; public parameters ≈ 243 KiB. Proof 51.1 + ciphertext 16.5 + tag 0.16 ≈ 67.8 KB: the ring's public keys are referenced, not carried.
- **Comparisons** [2025]: post-quantum UTXO schemes MatRiCT/MatRiCT+ ≈ 50-110 KB per transaction at anonymity 1/11; its verifiable encryption 17 KB ciphertext + 28 KB proof vs 16 KB + 304 KB and 144 KB + 144 KB for earlier work (Table 2).
- **Stated limits** [2025]: funding and withdrawal deferred to Zether; transactions assumed to take effect immediately; management "by smart contracts or consensus algorithms … beyond the scope"; communication linear in N; refresh every t transactions. **No auditor, issuer view or regulatory feature.**

### 3.3 How Lether would replace XLS-96's EC-ElGamal (inference unless marked)
| XLS-96 object | Lether counterpart | Size change |
|---|---|---|
| `HolderEncryptionKey` 33 B + Schnorr PoK 64 B | registered key 9,568 B + registration proof ≈ 27.5 KB | ~290× key |
| `ConfidentialBalanceSpending`, `…Inbox` 66 B each | account ciphertext 11,408 B each | ~170× |
| Send: ciphertexts + commitments + `ZKProof` = 1,276 B | ciphertext 16.9 KB + proof 51.1 KB + tag 0.16 KB ≈ 68 KB | **≈ 53×** |
| 2 `MPToken`s written per Send | 16 ring accounts written per transfer | 8× writes |
| per-holder state 235-301 B | ≈ 21 KB (one balance) to ≈ 32 KB (split balance), before any issuer or auditor mirror | ≈ 70-110× |
| Bulletproof verify (ms range, not measured here) | 0.34 s per transfer on the paper's i7-11850H [2025] | about 3 transfers a second per verifying thread, if single-threaded (not stated) |

Gaps that a design (XRPLF's or anyone's) must close:
1. **Sender anonymity vs XRPL's transaction model.** `Account` signs and pays the fee, so the sender is public anyway. Either drop sender/recipient anonymity (use Lether's encryption, proofs and refresh with a ring of 2, keeping XLS-96's visibility) or add a relayer or fee mechanism.
2. **Issuer and auditor views, clawback, supply checks** do not exist in Lether. Extra mmPKE recipients (+368 B per extra ciphertext slot per transaction, plus proof growth) and stored mirrors under the issuer's and auditor's keys, each 11.4 KB, each needing its own refresh.
3. **64-bit amounts:** Lether caps one amount at 2^32 − 1; XLS-96 allows up to 2^63 − 1. Two limbs grow the proof.
4. **Refresh griefing:** every time an account is picked as a decoy, its evaluation counter rises; an attacker could push a target to t and freeze it until it pays for a 53.5 KB refresh. (Our inference from "transactions are paused"; the paper does not discuss it.)
5. **Convert / ConvertBack** (funding and withdrawal) are deferred to Zether in the paper; XLS-96 needs both.
6. **Public parameters** (≈ 243 KiB) fixed per network or derived from a seed.
7. **Fees and limits:** a 68 KB transaction at XLS-96's 10× base fee, with 0.34 s of verification per transfer, is a denial-of-service question for every validator.
8. The announcement says Lether "ships with the final algorithm" and is being tested; QM calls it "Under study"; there is no code, branch, amendment or XLS. How XRPLF maps Lether onto MPTs is unknown.

### 3.4 Implementations (Source + inference)
- **LA (the only public code):** C on a modified LaZer, Linux x86-64; needs GMP and MPFR, SageMath to regenerate parameters; vendors Intel HEXL (C++), `cpu_features` and a Falcon zip used by LaZer's other demos. It proves and verifies **only the transaction proof**, over a precomputed 3 MB witness header. No account state machine, refresh or registration demo, wallet API, constant-time claim or audit. Research-grade.
- **Rust:** no Lether crate. The only Rust LNP22 is `jali` 0.4.1 (MIT, created 2026-11-03); byte compatibility with LaZer's proof encoding is unknown and unlikely.

### 3.5 `xrplf/alphanet-pq-kem`, and how it relates to Lether (Source: KEM, KEMJS)
- **rippled** (KEM): AUF + the 4 SLH-DSA commits of AUFS + 9 KEM commits:
  - amendment **`QuantumKEM`** (`features.macro:18@KEM`, Supported::Yes, DefaultNo; beside `QuantumSphincs` and `QuantumFalcon`); ID by the naming rule `80C958BAB471C2C39A7D5DD77CE505D2994B8523097C5D0CBC9B8F1DD37FFAE1` (computed);
  - transaction **`KEMKeySet` = 254** (`transactions.macro:1103@KEM`) with optional `KEMPublicKey` (VL 244): sets, replaces or (absent) deletes a 1,568-byte ML-KEM-1024 encapsulation key, checked with OpenSSL; base fee, no proof of possession, one owner reserve;
  - ledger entry `KEMPublicKey` 0x021B, keylet namespace `'*'`, one per account; `AccountDelete` removes it; `ledger_entry` gains `kem_public_key`;
  - `Memos` may serialize to **4,096 B** under `QuantumKEM` (1,024 otherwise): room for 1,568 (KEM ciphertext) + 28 (GCM nonce and tag) + 2,048; **the ledger never checks the encryption**;
  - peer links: TLS groups `SecP384r1MLKEM1024:X25519MLKEM768:…`, and an optional AES-256-GCM record layer re-keyed by an **ML-KEM-768 ratchet** (new peer message `TMPQRatchet`, type 65);
  - library: OpenSSL (`EVP_PKEY` ML-KEM, HKDF, AES-GCM).
- **xrpl.js** (KEMJS): `deriveKEMKeyPair` (ML-KEM-1024 from HKDF-SHA256 of the 16-byte family-seed entropy, info `"xrpl.js ml-kem-1024 account v1"`), `kemKeySet`, `encryptMemo` (`MemoType` hex of `"ml-kem-1024/aes-256-gcm"`, `MemoData` = KEM ciphertext ‖ nonce ‖ AES-256-GCM ciphertext and tag), `decryptMemo`; noble post-quantum 0.7.1.
- **Relation to Lether: none in code, keys or rules.** Different primitives (FIPS 203 ML-KEM, n 256, q 3329, via OpenSSL and noble; vs Lether's MLWE mmPKE, d 64, q ≈ 2^46, with LNP22 proofs) and different jobs (a key directory and opaque memos the ledger ignores, plus link encryption; vs ≈ 51 KB proofs the ledger must verify and homomorphic state the ledger must update). Shared only by purpose (harvest-now-decrypt-later) and, inference, by structure: `KEMPublicKey` (one key entry per account, owner reserve, `ledger_entry`) is a precedent for a Lether key registry, though Lether needs a 9.3 KB key and a ≈ 27.5 KB registration proof. A KEM memo could carry an amount opening to a recipient or auditor, with nothing on the ledger enforcing it.
- Note for SHRINCS watching: this branch carries `QuantumSphincs`, not SHRINCS, so a deploy of it would put SLH-DSA-SHA2-128s on AlphaNet first.

---

## 4. Our plan (inference throughout)
The same order as ML-DSA-44, UOV and Falcon-512: a byte spec of XRPLF's code, the SDK, the engine, the referee, then drills. Nothing starts before XRPLF publishes code and drills on AlphaNet. Decisions marked **D** are worth making on paper now.

### 4.1 Decisions to make early
- **D1 Library.** A safe-Rust port of SB's Python (only SHA-256; ~1,000 lines), with `sha2::compress256` for the cached `pk_seed` midstate. Cross-checks: SB's vectors (regenerated from the pinned generator on a build machine, fingerprints compared), YRS (independent Rust verifier), CPP (C++ signer and verifier, tests only), then XRPLF's xrpld and xrpl.js. Details in 5.1.
- **D2 Pin discipline.** Freeze on the SB commit XRPLF's branch names (or the one its vectors match). The spec changes weekly; record the commit in the module and fail CI if the vector fingerprints change.
- **D3 Default path and API.** Stateless default; a separate stateful signer type over a `CounterStore` (2.7). No stateful signing in any example, test fixture or CLI without an explicit store path.
- **D4 Counter store.** File store with reserve-then-sign and fsync; journal for same-message retry; refuses to start stateful from a copied or restored file (store an install-unique ID and a monotonic generation; refuse if the generation went down or the ID changed). Optional hardware backends later.
- **D5 Structure profile.** Match XRPLF's choice per role; until known, UXMSS-255 for master and publisher keys (rare signatures), BXMSS-D only if XRPLF uses it for list signing.
- **D6 Engine verification.** Dispatch on the indicator byte; exact length per indicator; leaf-index range check; verify proposals and validations over the 32-byte digest as the message with XRPLF's `ctx` (unknown: empty or a constant, Q3). The engine never signs statefully.
- **D7 Reuse monitor.** Index (key, leaf position) → message hash from validated transactions, manifests and lists; alert on a second message at one position. Cheap, and unique to stateful schemes.

### 4.2 SHRINCS, step by step once XRPLF publishes
1. **Byte spec** (`research/rippled-shrincs-spec.md`, in the Falcon spec's format): library and pin; key prefix byte and size; secret encoding; seed derivation and fixed structure; `ctx`; stateless hedged or deterministic; which roles allow which path; how xrpld itself stores counters (if at all) for `[validation_seed]`, `sign`, `channel_authorize`, validator-keys and the publisher tool; amendment and gates; the manifest bound; peer pre-checks; any fee.
2. **SDK** (`crypto/shrincs.rs` beside `falcon.rs`/`uov.rs`, behind the `pq` feature): keygen from family seed, stateless and stateful sign, verify, tokens, `CounterStore`, AlphaNet numbering profile. Tests: SB vectors, YRS, CPP, flip-every-byte forgeries, every length boundary (547/548/4,619/4,620/5,776/5,777/5,778), wrong indicator, wrong `ctx`, crash-injection and rollback tests for the store.
3. **Engine:** SHRINCS row in the validator engine's key table; proposal, validation, manifest and list verification; heap-sized signature buffers; the reuse monitor (D7).
4. **Referee** (xrpld built from XRPLF's branch, offline): seeded keys equal on both sides; SDK stateful signatures at several depths accepted, xrpld's verified; stateless both ways; forgeries refused; a stateful master manifest plus stateless signing key written with `SetManifest` (fee exact to the drop); **a deliberate counter reuse on a throwaway key**, to show that xrpld accepts both signatures (it cannot know) and that our monitor flags it; exhaustion → stateless fallback.
5. **Drills:** private network with SHRINCS validators (stateless signing keys, stateful masters), token rotations (masters' signatures growing 16 B each), crash and restart of the master-key tool mid-signature, restore-from-backup (tool must refuse stateful), two-machine attempt (store must refuse); xrpl.js cross-check (stateful deterministic vectors both ways); listen-only on AlphaNet (verify every proposal and validation, measure size and verify time); AlphaNet transactions after the go (stateful and stateless payments, multisign, `Batch`), each photographed as before.

### 4.3 Lether, step by step once XRPLF publishes
Lether is a protocol, not a signature, and XRPLF's mapping onto MPTs is unknown, so the steps are coarser.
1. **Before any code (paper only):** a byte spec of XLS-96 as shipped in 3.5.0 (the baseline we would diff against: fields, 946-byte proof layout, gates, fees), since our engine and SDK do not yet handle confidential MPTs at all. Read the current Lether PDF (2026-07-27) by hand and update the [2025] numbers.
2. **Byte spec of XRPLF's Lether branch:** which parts of Lether it keeps (ring size N, anonymity or amounts only), parameters and public parameters, the encodings of keys, ciphertexts, tags and proofs, the transactions (register, send, refresh, convert, convert back, clawback?), the per-account evaluation counter and epoch rule in ledger objects, fees and size limits, the proving library and its pin.
3. **SDK:** prover and verifier through FFI to XRPLF's library (likely C, as LaZer is) or a WASM build, as xrpl.js does for mpt-crypto; key registration, refresh scheduling (an account near t must refresh before it can send or be picked), balance decryption.
4. **Engine:** verify each transaction's proof (budget ~0.3 s each, so a verification queue and per-peer limits); apply the homomorphic updates to all ring accounts; enforce the epoch tag rule. Measure throughput: this, not bytes, may be Lether's binding constraint.
5. **Referee and drills:** proofs from our SDK accepted by xrpld and the reverse; forgeries (bad range, wrong ring, reused tag in one epoch, refresh skipped) refused; a griefing drill (push a decoy to t); size and fee checks; throughput under load on a private network.

### 4.4 Risks, ranked
1. **Counter reuse in our own code or habits** (backups, test fixtures, copied store files, re-sign loops). Mitigation: D3, D4, tests, the monitor.
2. **Spec drift:** SB is a weekly-changing draft; XRPLF may pin a different commit; vectors are thin. Mitigation: D2, cross-implementation checks.
3. **Validator signing latency** at ~1.7M compressions per message (2.4). Measure in the drill.
4. **XRPL tx-ID semantics** with an EU-CMA-only proof (Q4) and with stateful re-signs changing IDs.
5. **Structure ambiguity:** one seed, many accounts (1.6).
6. **Lether verification cost** (~0.34 s per transfer) and size (~68 KB) on validators: a denial-of-service surface unless fees and limits change.
7. **Lether's missing pieces** for XRPL (issuer and auditor views, 64-bit amounts, convert/withdraw, sender visibility): XRPLF's version may differ a lot from the paper, so early work on the paper's protocol could be wasted. Keep Lether work at the paper stage until code appears.
8. **Licences:** mpt-crypto has none; LA is MIT through LaZer; check XRPLF's choice before any FFI.

---

## 5. Rust implementation survey

### 5.1 SHRINCS
| Option | What it gives | Fit |
|---|---|---|
| **Safe-Rust port of SB** (ours) | full keygen/sign/verify; we own state handling; `no_std` possible | **recommended**, like the UOV port. Hash-only, no floating point, no platform variance. Speed comes from midstate caching, SHA extensions in `sha2`, and parallel leaf generation for keygen. |
| `shrincs` crate 0.1.2 (YRS) | verify only, `no_std`, no alloc, MIT, pins SB, vectors | **use as the independent verifier** in SDK and engine tests (and possibly in the engine itself). Dependency: `sha2` 0.10. |
| FFI to CPP (`cc` with C++) | fast signer and verifier, signing cache, BDS | **tests only**, as a second signer; compatibility with SB unverified; C++ build in our crate is a cost |
| FFI to libshrincs | formally verified WOTS+C in C | later, when it covers FXMSS and SHRINCS; today only one building block |
| RustCrypto `slh-dsa` 0.2.0 for the stateless half | FIPS 205 code with context support | parameter traits are `pub(crate)`, and `ParameterSet` carries the comment "Intentionally un-usable type" (`slh-dsa/src/lib.rs:73-75@RCSLH`), so no set can be defined outside the crate. A SHRINCS set needs a fork (~20 lines: `Sha2L1<U16, U24>`, D 5, H 45, K 10, A 13, MD 17) |
| `fips205` 0.5.0 | FIPS 205 code | each set is a module of constants run through a crate-private macro (`src/lib.rs:134, 561-587@F205`); also a fork for a custom set |
| slhdsa-c (OQS) via `cc` | the C XRPLF already builds | stateless half only, with a patched `slh_sha2.c`; useful if XRPLF chooses it, to match bytes exactly |
| `shrincs-rs`, `hashsigs-rs` | other designs | **no** (1.10) |

Inference: since SHRINCS is SHA-256 only and the stateless half is FIPS 205 with other numbers, the port is small and its correctness is easy to cross-check three ways. That beats an FFI (Falcon needed one only because seeded keygen depends on PQClean's exact floating-point emulation).

### 5.2 Lether
| Option | Fit |
|---|---|
| Rust Lether crate | **none exists** |
| `jali` 0.4.1 (Rust LNP22, MIT, 2026-11) | a possible base for a verifier port, but its proof encoding is very unlikely to match LaZer's; would need the whole Lether layer on top |
| FFI to LA (C + modified LaZer, via `cc`) | feasible but heavy: GMP, MPFR, Intel HEXL (C++), x86-64 Linux; demo-shaped API; prove and verify of one transaction only |
| FFI to whatever XRPLF ships | **the realistic route** (as for Falcon): match XRPLF's bytes exactly, wrap in a safe Rust API, cross-check with xrpl.js's build |

Inference: a native Rust Lether is a multi-month project with no reference vectors; wait for XRPLF's library and FFI to it.

---

## 6. Open questions and what to watch for

### 6.1 Open questions
- **Q1** Which SB commit, prefix byte (QM implies 1 byte + 48), KeyType value (7 would follow Sphincs = 6) and amendment name XRPLF will use.
- **Q2** "Publisher keys keep it": the publisher master only, or also the list-signing key? With which structure (UXMSS or BXMSS)?
- **Q3** The `ctx` XRPLF passes (empty, as for SLH-DSA, or a constant such as a network tag), and whether proposals and validations sign the 32-byte digest as the message, as Falcon and SLH-DSA do.
- **Q4** Is EU-CMA enough on a ledger whose transaction IDs include the signature? Can a third party turn a valid SHRINCS signature into a different valid one for the same message? (No obvious way from 1.7, but SA does not claim strong unforgeability.)
- **Q5** Any size-based fee or size limit for 5.8 KB signatures?
- **Q6** How xrpld's own signing paths (`sign`, `sign_for`, `channel_authorize`, `wallet_propose`, `validation_create`, `[validation_seed]`) handle state: stateless only, or a server-side store?
- **Q7** How XRPLF's tools (validator-keys, the list publisher, the migration runner) persist counters, and what their drill does on restore.
- **Q8** Will NodeIdentity be excluded, as for SLH-DSA?
- **Q9** Validator signing latency on AlphaNet's machines, and whether XRPLF uses SHA extensions, threads or pruning.
- **Q10** How seeds map to keys (domain string; one fixed structure, or structure as a separate input).
- **Q11** The current Lether paper (2026-07-27): Table 1 values (the artifact suggests a ~51.6 KB proof and t = 60, against 51.1 KB and 61 in 2025), and whether it adds a QROM proof, funding and withdrawal, or an auditor.
- **Q12** Which Lether XRPLF means: full Anonymous-Zether anonymity (ring of 16) or confidentiality only? How it handles the public `Account`, issuer and auditor mirrors, clawback, 64-bit amounts and who refreshes mirrors.
- **Q13** Fees and size limits for ~68 KB transactions with ~0.3 s verification; whether confidential voting migrates too.
- **Q14** The announcement says XRPLF is testing Lether now and that it "ships with the final algorithm"; QM says "Under study", and no code is public. Tested where, and on which ledger objects?

### 6.2 Signals that XRPLF has started a drill
- **Branches** in XRPLF/rippled and XRPLF/xrpl.js named like the earlier ones: `xrplf/shrincs`, `xrplf/shrincs-validator-keys`, an AlphaNet line such as `xrplf/alphanet-uov-falcon-shrincs` (or a rebase of AUFS). Drill tools: PRs in `XRPLF/xrpld-publisher`, `XRPLF/xrpld-lab`, `XRPLF/xrplf-alphanet-network`, `XRPLF/xrplf-perfnet-network` mentioning SHRINCS (each earlier algorithm had one).
- **Amendment name**, by the `QuantumFalcon`/`QuantumSphincs` pattern: `QuantumShrincs`, ID `D95A1651167EC3C34C8B603B850C710B85EAA88FEF207D8405097064FE760B89` (SHA-512Half of the name; the same method gives `QuantumSphincs` = `6204441C…8223`, matching SPX).
- **Status feed** (FEED): a new `last_deploy.sha` and `date`; a SHRINCS branch in `integrations[].branches`; the amendment in `amendments.enabled`; `validator_keys` showing a new type for `signing` (and for `master`); the VL publisher key starting with the new prefix byte. A `genesis: true` deploy would reset AlphaNet.
- **QM** moving SHRINCS from "Next on AlphaNet" to "Live on AlphaNet", and its benchmark and storage rows filling in.
- **For Lether:** branches such as `xrplf/lether`, `xrplf/confidential-pq` or an `xrplf/alphanet-*` branch touching `ConfidentialTransfer.{h,cpp}` or mpt-crypto; a new dependency in `conanfile.py` or `cmake/deps` (LaZer, HEXL, GMP, a lattice mpt-crypto 2.x), or a WASM package with lattice code in xrpl.js; a new amendment (names unknown: by pattern perhaps `QuantumConfidential`, `ConfidentialTransferPQ` or `Lether`; `QuantumLether` would be `ADCBE02DB139C8DFE9B18C31AFC9784828AB8549E0819E6889CA970ED64D6A1F`); new or renumbered `ConfidentialMPT*` transactions with ~51 KB `ZKProof`, an evaluation counter, a refresh transaction or an epoch tag; an XLS successor to XLS-96; a change in FEED's `definitions_hash`.
- **For the KEM branch** (not Lether; by our inference the likeliest next deploy, since it is the newest AlphaNet-line branch): `xrplf/alphanet-pq-kem` in FEED's branches, `QuantumKEM` (and `QuantumSphincs`) among enabled amendments, `tls_group`/`pq_ratchet` in `peers`.
