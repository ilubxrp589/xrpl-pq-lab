# The mempool drill: every algorithm's transactions through xrpld and through our engine's mempool (2026-12-08)

**What this is.** The last drill of the post-quantum program. Our validator engine's mempool checks every incoming transaction (`mempool::validate_transaction`, test branch `pq/algorithms`, feature `pq`): ML-DSA-44 keys, UOV keys by their 21-byte `F1` reference, Falcon-512 keys, `PQKeySet` (242), the `SetManifest` (253) envelope and the three amendment gates. Until today those checks had been tested offline only, on transactions xrpld had applied in earlier runs; the UOV and Falcon ones never against a live network. This drill closes that gap:
- a private network of XRPLF `xrpld` built from the code AlphaNet runs (`xrplf/alphanet-uov-falcon` @`8b755aec22`), with every post-quantum amendment on, and a second short one with them off;
- 71 transactions of every algorithm, all signed by our SDK: payments, `PQKeySet` (both proofs), `F1` as master key, regular key and multi-signer, an unpublished `F1`, Falcon payments, a four-algorithm multi-signature, a `Batch` with mixed signers, a payment channel, `SetManifest`s, fee edges, and a forgery of every kind for each algorithm;
- **each one checked by the engine's mempool against the network's state at the moment it was submitted, then submitted to xrpld**, and the two verdicts compared by a mapping written before the run.

Everything ran on one build machine, on localhost, network ID 24199. Nothing touched a public network. Times are UTC.

## Results at a glance

| | Result |
|---|---|
| Transactions | **71 rows**: 60 on the network with the amendments on (57 submissions and the 3 inner transactions of a `Batch`), 11 with them off. **All 71 as expected** for xrpld (results written before the run) |
| Compared with the engine | **68** (the 3 inner transactions never travel alone, so the engine never sees one by itself) |
| **Agree** | **58 of 68 (85 %)** |
| Known differences | **10**, each predicted by the mapping: the mempool verifies no multi-signature (1) and no role signature (1); the engine has no open ledger (1); checks the mempool does not run: preflight (2), fee floor (3), account (1); its 10 XRP fee cap (1) |
| **Mismatches** | **0**. No engine fix was needed |
| xrpld's view of the engine's sibling, the SDK | every ID xrpld returned equal to the SDK's (47 submit answers carried one); the three `SetManifest` envelopes xrpld built from `submit {"manifest"}` equal, byte for byte, to the SDK's `uov-envelope` |
| The SDK's two tool fixes, live | the validators ran on tokens from the new `uov-validator-token`; a Falcon manifest's two `Manifest` entries sat at the `'&'` indexes `falcon-manifest` now reports |
| Isolation | every socket of every node, before and after each run, on 127.0.0.1; the shared build lock held for each whole run; no `xrpld` left running |

By algorithm (a row counts for each algorithm that signs any part of it; the 68 compared rows):

| Algorithm | Rows | Applied | Refused at submit | `ter`, never applied | Engine `Valid` / `Invalid` / `Held` | Agree | Known |
|---|---|---|---|---|---|---|---|
| ML-DSA-44 (raw 1,312-byte keys) | 11 | 5 | 6 | 0 | 8 / 3 / 0 | 8 | 3 |
| UOV (`F1` reference, `PQKeySignature`, manifest keys) | 27 | 11 | 14 | 2 | 15 / 8 / 4 | 21 | 6 |
| Falcon-512 (key, multi-signer, `BatchSigner`, claim, manifest keys) | 21 | 10 | 11 | 0 | 14 / 7 / 0 | 15 | 6 |
| secp256k1 | 20 | 17 | 3 | 0 | 19 / 1 / 0 | 18 | 2 |
| Ed25519 | 1 | 1 | 0 | 0 | 1 / 0 / 0 | 1 | 0 |

## Setup

| | |
|---|---|
| Server | XRPLF `xrpld`, `xrplf/alphanet-uov-falcon` @`8b755aec22` ("AUF"), `xrpld version 0.0.0-dev+8b755ae`, sha256 `e9f62ece04bfceb9bc8d740b58e0ec4b5e04a379e56a73b98f94a3e0e6cff05f` (the binary of the UOV and Falcon runs; not rebuilt) |
| SDK | `pq/algorithms` @`f5244e2` (`e44cbce` plus this drill's `pq_referee` changes, below). `pq_referee` release build, `--features pq,falcon`, sha256 `f52570b1ce254f876297b62c25bedbbd2eb253ce4ef77e4771889127cf254bcd`, built from the tree committed as `f5244e2`. Every command ran with `--profile alphanet --network-id 24199` |
| Engine | `pq/algorithms` @`2e1553b7` (`9e099efd` plus the new example `pq_mempool_check`, below; no engine code changed). Debug build, feature `pq`, sha256 `517d87d3f078477db80a835ab1007b52ebcd399c4ecbcecae1d244fdd036ed35`; the build copy compared with the committed tree before the run (only a doc differed). Run with `--profile alphanet` and `XRPL_PQ_PROFILE=alphanet` |
| Nodes | three validators: peer 15911–15913, admin JSON-RPC 15921–15923, admin WebSocket 15931–15933, all on **127.0.0.1**; `[peer_private] 1`; `[ips_fixed]` = the other two nodes; `[network_id] 24199`; `--quorum 2`; `--start` |
| Network "on" | `[amendments]` votes `Quantum`, `QuantumUOV`, `QuantumFalcon`, `OnChainManifests` and `BatchV1_1` into genesis, and `[features] Quantum, QuantumUOV, QuantumFalcon`. The validators: the UOV run's configuration ([`uov-2026-12-08.md`](uov-2026-12-08.md)), `[validator_token]` + `[validator_ephemeral_key_type] uov`; n1 a UOV master (listed by its 66-hex `F2`), n2 Ed25519, n3 secp256k1, each with a UOV signing key. Formed in 44 s, all three proposing and trusted |
| Network "off" | none of the four post-quantum amendments (genesis has only the build's default ones), no `[features]`; three secp256k1 validators on `[validation_seed]` (the Falcon run's keys). Formed in 41 s |
| Fees | base 10 drops, reserve 1 XRP + 0.2 XRP per object; 20 drops per signature-unit except where the fee was the point |
| Keys | all throwaway, made by the SDK during the run; seeds and tokens stayed on the build machine (mode 700), and no record holds one |

## Method

| Step | What |
|---|---|
| Tokens (on) | `mempool_drill.py keys`: two fresh family seeds per validator, then the SDK's new `uov-validator-token`. Each token checked the way `uov_keys.py` checked the hand-made ones of the UOV run: the manifest's two signatures; exactly `{"manifest", "validation_secret_key"}`, compact JSON; the secret derived independently here as SHA-512Half of the family seed's 16 bytes and equal to the token's; its SHA-256 equal to `uov-derive`'s; the signing key the seed's UOV key |
| Smoke | `mempool_drill.py smoke`: every SDK command the drill uses, offline, on the exact build (the AlphaNet drill's lesson), 19 checks, before the run |
| Per transaction | built with `Sequence` (from the open ledger), `Fee`, `LastLedgerSequence` (validated + 15), `NetworkID` 24199; signed by the SDK; **then the engine's check** of that blob (one JSON line to `pq_mempool_check`: the newest validated ledger, and xrpld's open ledger for the record); **then** `submit` to n1; then `tx` until it is in a validated ledger or cannot be. Its ID compared with xrpld's |
| `SetManifest` | the SDK builds the canonical envelope (`uov-envelope`), the engine checks it, then `submit {"manifest": hex}` lets xrpld build its own; the two blobs compared byte for byte (F5–F7). The one-drop-short envelope (F4) and the before-activation one (O6) are submitted as blobs |
| Refused rows | after the last step the driver waits until every refused row's `LastLedgerSequence` has passed, then looks each up with `tx`: none was ever in a ledger (`txnNotFound`, or "not validated" for one xrpld judged and kept) |
| Records | `drill-transactions-2026-12-08-mempool.json` and `…-mempool-off.json`: per row the intent, signer, algorithms, ID, blob, xrpld's submit answer, final result, ledger, metadata, **the engine's full answer for both ledgers (verdict, reason, the amendments it read, every state read)**, the expected results and the comparison; `drill-ledgers-…` the ledgers that hold them |

```sh
LOCK=<the shared lock file> bash ~/pq-work/privnet/with-lock.sh bash ~/pq-work/privnet/mempool.sh on    # 20:42–20:45
LOCK=<the shared lock file> bash ~/pq-work/privnet/with-lock.sh bash ~/pq-work/privnet/mempool.sh off   # 20:45–20:47
```

### How the engine reads the network's state

The mempool reads state through `pq::read_state` and amendments through `amendment_guard::enabled()`. Only `live_viewer` wired them, to the engine's RocksDB, which follows mainnet, so **the engine had no ready way to read a test network's state. The drill added one**, an example on the engine branch (`examples/pq_mempool_check.rs`, commit `2e1553b7`, no engine code changed):
- every key the mempool asks for is read with `ledger_entry {"index", "binary": true}` from the pinned ledger and handed over as the entry's binary bytes, as RocksDB hands them; `entryNotFound` is "not found";
- the ledger's `Amendments` object is given to `amendment_guard::observe`, as the native shadow gives it the object of each ledger it reads (the tool refuses to start if any `XRPL_FEATURE_*` variable is set, since each forces its amendment on);
- `pq::set_network_id(24199)` and the AlphaNet profile;
- then `validate_transaction` itself, the function `live_viewer` and the RPC `submit` call.

Its reads, as recorded: the UOV `F1` payments read the `PQPublicKey` entry (type `0x0214`) at the reference's keylet; the unpublished `F1` read nothing there; the `SetManifest` envelopes read `FeeSettings` (`0x0073`); nothing else read state.

## The mapping, written before the run

The engine's mempool answers `Valid`, `Invalid(reason)` or `Held(reason)`. It checks the transaction's own signature (every algorithm, references resolved in its state), a `PQKeySet`'s `PQKeySignature`, the `SetManifest` envelope (shape, fee, the manifest's signatures) and the amendment gates. It runs no preflight, no fee floor and no account or sequence check, and it verifies no multi-signature and no role signature, for any key type (engine `catchup-2-2026-12-08.md` §7, `uov-2026-12-08.md` §5). So:

| xrpld's answer | The engine verdict that agrees |
|---|---|
| `tesSUCCESS` or a `tec` at submit, applied | `Valid` |
| `terNO_PQ_KEY` (a reference no entry resolves) | `Held` (`terNO_PQ_KEY`) |
| `invalidTransaction`: a signature refused at ingress | `Invalid` |
| refused before an amendment (`invalidTransaction` naming it, `temDISABLED`, `notEnabled`) | `Invalid` naming the amendment (nothing cached); `Held` for a `SetManifest` envelope |
| `tefBAD_SIGNATURE`: a `PQKeySignature` (AlphaNet checks it in `preflightSigValidated`) | `Invalid` ("PQKeySignature: Invalid signature."): the mempool checks it itself |
| a `SetManifest` envelope refused for now ("Fee is not the canonical SetManifest fee", no verdict cached) | `Held` |
| `tem`/`tel`/`tef`/`ter` from a rule the mempool does not run (a claim signature in preflight, `telINSUF_FEE_P`, `temDISABLED` of a secp256k1-signed `PQKeySet`, `terNO_ACCOUNT`) | `Valid`: **known**, outside the mempool's check (`Invalid` would also agree: both refuse) |
| `invalidTransaction` for a forged multi-signer or `BatchSigner` | `Valid`: **known gap**, no multi-signature or role-signature verification |
| accepted because xrpld's open ledger holds an entry no validated ledger holds yet | `Held`: **known gap**, no open ledger (the check against the open ledger says `Valid`) |
| accepted with a fee above 10 XRP | `Invalid` ("fee too high"): **known**, the mempool's 10 XRP cap |

Every row also carried its expected engine verdict, written in the driver before the run. All 68 came out as written.

## The transactions: amendments on

Engine verdicts are on the newest validated ledger at the moment of submission; "Open ledger" is the same check on xrpld's open ledger. IDs are shortened; every full ID, blob, submit answer, metadata and engine answer is in `drill-transactions-2026-12-08-mempool.json`.

| # | Intent | Signed by | ID | xrpld at submit | xrpld final | Ledger | Engine (validated ledger) | Open ledger | Comparison |
|---|---|---|---|---|---|---|---|---|---|
| A1 | fund DA (dilithium) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `C58268BE33B40FFF…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A2 | fund UA (uov) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `307D58DA9F4E691F…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A3 | fund UX (uov) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `EDE95D299BB00F39…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A4 | fund UY (uov) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `84696289FB631E65…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A5 | fund FA (falcon) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `474B2877D57834D8…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A6 | fund FB (falcon) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `1EB29A4934AFBA1C…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A7 | fund MS (falcon) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `C756024B7DA9ABE2…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A8 | fund S (secp256k1) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `E65A883C5F1FBEF1…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A9 | fund E (ed25519) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `6B0A24821DC95DDF…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A10 | fund QA (uov master (its F2 reference's account)) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `92FD8C58F2E5F44F…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A11 | fund QFA (falcon master) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `DCF1549904A59D16…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| B1 | ML-DSA-44 Payment (10 XRP), raw 1,312-byte key | ML-DSA-44 raw, our SDK `sign` | `84777FC7BD135672…` | tesSUCCESS | tesSUCCESS | 8 | Valid | Valid | agree |
| B2 | ML-DSA-44 Payment (5 XRP), raw 1,312-byte key | ML-DSA-44 raw, our SDK `sign` | `FE0A7090DC3F0DAD…` | tesSUCCESS | tesSUCCESS | 9 | Valid | Valid | agree |
| U1 | PQKeySet (242) proof (a) at 46,602 drops, one under base + 1 per key-form byte | UOV, its own F1 reference | `71026939F1F8E888…` | telINSUF_FEE_P | never in a ledger | — | Valid | Valid | **known**: outside the mempool's check: telINSUF_FEE_P (preflight, fee floor or account rule) |
| U2 | PQKeySet (242) proof (a) at exactly 46,603 drops: UA publishes its UOV key | UOV, its own F1 reference | `A6A3397138AAA5EE…` | tesSUCCESS | tesSUCCESS | 10 | Valid | Valid | agree |
| U3 | Payment (2 XRP) signed by UA's F1 reference as its master key | UOV F1 (master key) | `4B364EDECB1BD5FC…` | tesSUCCESS | tesSUCCESS | 11 | Valid | Valid | agree |
| U4 | PQKeySet proof (b): S (secp256k1) publishes UOV key K2 with a 135-byte PQKeySignature | secp256k1 + PQKeySignature (UOV) | `5F9D3BDB0A005606…` | tesSUCCESS | tesSUCCESS | 12 | Valid | Valid | agree |
| U5 | SetRegularKey (Ed25519-signed): E's regular key = K2's account | Ed25519 | `5C2834047A239AD4…` | tesSUCCESS | tesSUCCESS | 14 | Valid | Valid | agree |
| U6 | Payment (1 XRP) from E signed by K2's F1 reference as E's regular key | UOV F1 (regular key) | `068E84649375A9E0…` | tesSUCCESS | tesSUCCESS | 15 | Valid | Valid | agree |
| U7 | Payment (1 XRP) by UX's F1 reference, a key never published | UOV F1, unpublished | `BAFB97027006F6B1…` | terNO_PQ_KEY | never in a ledger | — | Held: terNO_PQ_KEY: The UOV key that the signature references i… | Held | agree |
| U8 | UA publishes the same UOV key again (its entry exists) | UOV, its own F1 reference | `9C91781579D36788…` | tecDUPLICATE | tecDUPLICATE | 16 | Valid | Valid | agree |
| U9 | PQKeySet proof (a): UY publishes its UOV key (U10 follows at once) | UOV, its own F1 reference | `B0D4277ADD08D66C…` | tesSUCCESS | tesSUCCESS | 17 | Valid | Valid | agree |
| U10 | Payment by UY's F1 reference, sent right after U9: the entry is in xrpld's open ledger, not yet in a validated one | UOV F1 (master key) | `CA80B4371A483A77…` | tesSUCCESS | tesSUCCESS | 17 | Held: terNO_PQ_KEY: The UOV key that the signature references i… | Valid | **known**: no open ledger: the entry is in xrpld's open ledger, not yet in a validated one |
| D1 | Falcon-512 Payment (10 XRP) | Falcon-512, our SDK `falcon-sign` | `3BD1E04A3E1B90DC…` | tesSUCCESS | tesSUCCESS | 18 | Valid | Valid | agree |
| D2 | Falcon-512 Payment (3 XRP) | Falcon-512, our SDK `falcon-sign` | `3EF4574464C29BC3…` | tesSUCCESS | tesSUCCESS | 19 | Valid | Valid | agree |
| M1 | SignerListSet (Falcon-signed): Falcon, UOV, ML-DSA-44 and secp256k1 signers, quorum 4 | Falcon-512 | `BF38D3672A08D408…` | tesSUCCESS | tesSUCCESS | 20 | Valid | Valid | agree |
| M2 | Payment (4 XRP) multi-signed by Falcon, UOV F1, ML-DSA-44 and secp256k1 signers | multi-sign: Falcon-512 + UOV F1 + ML-DSA-44 + secp256k1 | `448CB6BAF17464CD…` | tesSUCCESS | tesSUCCESS | 21 | Valid | Valid | agree |
| M3 | forgery: that multi-signed Payment with one byte of the Falcon signer's signature flipped | multi-sign, Falcon signer forged | `ADB1D3EE5C06B7E5…` | invalidTransaction | never in a ledger | — | Valid | Valid | **known**: the mempool verifies no multi-signature |
| F1 | multi-signed Payment (4 signers) at 49 drops, one under base × (1 + 4) | multi-sign: Falcon-512 + UOV F1 + ML-DSA-44 + secp256k1 | `B70E5517C7483440…` | telINSUF_FEE_P | never in a ledger | — | Valid | Valid | **known**: outside the mempool's check: telINSUF_FEE_P (preflight, fee floor or account rule) |
| Bt1 | Batch (all or nothing) signed by UA's UOV F1 reference, BatchSigners Falcon (FA) and ML-DSA-44 (DA); 3 inner payments | UOV F1; BatchSigners Falcon-512 + ML-DSA-44 | `D1873585B82C5B70…` | tesSUCCESS | tesSUCCESS | 23 | Valid | Valid | agree |
| Bt1.1 | inner: UA pays DA 1 XRP | none (the Batch's signers) | `DD1304B053CB7FE3…` | (inside Bt1) | tesSUCCESS | 23 | — | — | n/a (inner) |
| Bt1.2 | inner: FA pays DA 1 XRP | none (the Batch's signers) | `18280DABB520F552…` | (inside Bt1) | tesSUCCESS | 23 | — | — | n/a (inner) |
| Bt1.3 | inner: DA pays FB 1 XRP | none (the Batch's signers) | `0BD07EE46548EB80…` | (inside Bt1) | tesSUCCESS | 23 | — | — | n/a (inner) |
| Bt2 | forgery: a Batch (outer Falcon) whose ML-DSA-44 BatchSigner signature has one byte flipped | Falcon-512; BatchSigner ML-DSA-44 forged | `A499F28F0C3454CB…` | invalidTransaction | never in a ledger | — | Valid | Valid | **known**: the mempool verifies no role signature |
| C1 | PaymentChannelCreate (10 XRP), channel key FA's 897-byte Falcon key | Falcon-512 | `3E8566C2DB3CC5BA…` | tesSUCCESS | tesSUCCESS | 24 | Valid | Valid | agree |
| C2 | forgery: PaymentChannelClaim whose Falcon claim signature has one byte flipped | Falcon-512; claim signature Falcon-512 forged | `9FBBB508FBDA3700…` | temBAD_SIGNATURE | never in a ledger | — | Valid | Valid | **known**: outside the mempool's check: temBAD_SIGNATURE (preflight, fee floor or account rule) |
| C3 | PaymentChannelClaim (2 XRP) with FA's 666-byte Falcon claim signature | Falcon-512; claim signature Falcon-512 | `2FEEECFFD2CEA455…` | tesSUCCESS | tesSUCCESS | 26 | Valid | Valid | agree |
| X1 | forgery: ML-DSA-44 Payment, one signature byte flipped | ML-DSA-44 raw, forged | `376F5C8EC252E59C…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| X2 | forgery: ML-DSA-44 Payment, signature cut to 2,419 bytes (wrong length) | ML-DSA-44 raw, 2,419-byte signature | `086CD3D3054047C5…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| X3 | the genuine ML-DSA-44 Payment X1 and X2 were made from | ML-DSA-44 raw | `BE54D758E2E472B1…` | tesSUCCESS | tesSUCCESS | 27 | Valid | Valid | agree |
| X4 | forgery: UOV F1 Payment, one signature byte flipped | UOV F1, forged | `C7E3D035FB00E1DD…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| X5 | forgery: UOV F1 Payment, signature cut to 134 bytes (wrong length) | UOV F1, 134-byte signature | `4B082D6CABF1E6F7…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| X6 | forgery: that UOV Payment naming another published key's F1 reference (K2's), signature kept | UOV F1 swapped | `13E94CAC2B7CFBBC…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| X7 | forgery: PQKeySet proof (b) (S publishes K3), one PQKeySignature byte flipped | secp256k1 + PQKeySignature (UOV) forged | `83744CED588E5D4B…` | tefBAD_SIGNATURE | never in a ledger | — | Invalid: PQKeySignature: Invalid signature. | Invalid | agree |
| X8 | UA's 33-byte F2 validator reference as SigningPubKey, signed by its UOV key | F2 validator reference (33 bytes) | `AC81CA7E5CD4764E…` | invalidTransaction | never in a ledger | — | Invalid: temBAD_SIGNATURE: a validator reference (0xF2) is not a t… | Invalid | agree |
| X9 | UA's 46,593-byte UOV key form as SigningPubKey, signed by its key | UOV key form (46,593 bytes) | `B80F6455CFA2687F…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| X10 | the genuine UOV F1 Payment X4-X6 were made from | UOV F1 (master key) | `B1DC3B7B25702D3D…` | tesSUCCESS | tesSUCCESS | 28 | Valid | Valid | agree |
| X11 | forgery: Falcon Payment, signature flip (666 bytes) | Falcon-512, `falcon-forge flip` | `4DC880339354E329…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| X12 | forgery: Falcon Payment, signature unpadded (654 bytes) | Falcon-512, `falcon-forge unpadded` | `CDDFA0DB4C8EE1FD…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| X13 | forgery: Falcon Payment, signature nonzero-padding (666 bytes) | Falcon-512, `falcon-forge nonzero-padding` | `FD3BE3FD23C3F719…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| X14 | forgery: Falcon Payment, signature header (666 bytes) | Falcon-512, `falcon-forge header` | `73CB99CD82F3C8D2…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| X15 | forgery: Falcon Payment, signature 667 bytes (a zero byte appended: wrong length) | Falcon-512, 667-byte signature | `0B202069543C70BF…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| X16 | the genuine Falcon Payment X11-X15 were made from | Falcon-512 | `E5FD5464639479EA…` | tesSUCCESS | tesSUCCESS | 29 | Valid | Valid | agree |
| X17 | control: secp256k1 Payment, one signature byte flipped | secp256k1, forged | `F90E35225063D1E0…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| F2 | Falcon Payment at 9 drops, one under the base fee | Falcon-512 | `C6A36F6ED989248B…` | telINSUF_FEE_P | never in a ledger | — | Valid | Valid | **known**: outside the mempool's check: telINSUF_FEE_P (preflight, fee floor or account rule) |
| F3 | Falcon Payment with a fee of 10,000,001 drops, above the mempool's 10 XRP cap | Falcon-512 | `4C1712C2638B0D1A…` | tesSUCCESS | tesSUCCESS | 31 | Invalid: fee too high: 10000001 drops | Invalid | **known**: the mempool's 10 XRP fee cap |
| F4 | SetManifest envelope (UOV master + UOV signing key, 93,474-byte manifest) built by our SDK at 9,348,399 drops, one under base × (100 + 10 × bytes) | none (SetManifest envelope); the manifest's UOV keys | `D86EF016A21D0158…` | invalidTransaction | never in a ledger | — | Held: Fee is not the canonical SetManifest fee for this server'… | Held | agree |
| F5 | submit {manifest}: a UOV + UOV manifest (93,474 bytes) at 9,348,400 drops; the engine checks our SDK's identical envelope | none (SetManifest envelope); the manifest's UOV keys | `7825AE23627721CB…` | tesSUCCESS | tesSUCCESS | 32 | Valid | Valid | agree |
| F6 | submit {manifest}: a Falcon + Falcon manifest (3,144 bytes) at 315,400 drops | none (SetManifest envelope); the manifest's Falcon keys | `45F0597A4DCC5A30…` | tesSUCCESS | tesSUCCESS | 33 | Valid | Valid | agree |
| F7 | submit {manifest}: a UOV + UOV manifest whose master's account does not exist | none (SetManifest envelope); the manifest's UOV keys | `AD2623B62E741430…` | terNO_ACCOUNT | never in a ledger | — | Valid | Valid | **known**: outside the mempool's check: terNO_ACCOUNT (preflight, fee floor or account rule) |

## The transactions: amendments off

| # | Intent | Signed by | ID | xrpld at submit | xrpld final | Ledger | Engine (validated ledger) | Open ledger | Comparison |
|---|---|---|---|---|---|---|---|---|---|
| A1 | fund DA (dilithium) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `E3732483E5C8A040…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A2 | fund UA (uov) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `0473354607937E00…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A3 | fund FA (falcon) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `73BCF65210A4B416…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A4 | fund S (secp256k1) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `BE6D01713F0B5E4E…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| O1 | ML-DSA-44 Payment, raw key, Quantum off | ML-DSA-44 raw | `E18DF60120AD88EB…` | invalidTransaction | never in a ledger | — | Invalid: ML-DSA-44 (dilithium) key before Quantum | Invalid | agree |
| O2 | Falcon-512 Payment, QuantumFalcon off | Falcon-512 | `678A16D2DDC50993…` | invalidTransaction | never in a ledger | — | Invalid: Falcon-512 (falcon) key before QuantumFalcon | Invalid | agree |
| O3 | PQKeySet proof (a), signed by its own UOV F1 reference, QuantumUOV off | UOV, its own F1 reference | `DA94A21A3A51CFA4…` | invalidTransaction | never in a ledger | — | Invalid: Transaction signs with a UOV reference before QuantumUOV. | Invalid | agree |
| O4 | Payment by a UOV F1 reference, QuantumUOV off | UOV F1 | `98694BFE679CF1B1…` | invalidTransaction | never in a ledger | — | Invalid: Transaction signs with a UOV reference before QuantumUOV. | Invalid | agree |
| O5 | PQKeySet proof (b), secp256k1 sender + UOV PQKeySignature, QuantumUOV off | secp256k1 + PQKeySignature (UOV) | `276317E9770E3CBB…` | temDISABLED | never in a ledger | — | Valid | Valid | **known**: outside the mempool's check: preflight (temDISABLED) is not run |
| O6 | SetManifest envelope (UOV + UOV manifest) built by our SDK, submitted as a blob with OnChainManifests and QuantumUOV off | none (SetManifest envelope); the manifest's UOV keys | `303FA13A1D214200…` | invalidTransaction | never in a ledger | — | Held: An amendment this SetManifest needs is not enabled. | Held | agree |
| O7 | secp256k1 Payment (control) | secp256k1 | `9296BFA2BE341315…` | tesSUCCESS | tesSUCCESS | 7 | Valid | Valid | agree |

## What each group showed

**Accepted, and the engine agrees (37 rows).** Every kind of valid transaction xrpld applied, the engine called `Valid` on the validated ledger:
- ML-DSA-44 raw keys (B1, B2, X3); Falcon-512 (D1, D2, X16, C1, C3, M1); secp256k1 and Ed25519;
- UOV: `PQKeySet` proof (a) at exactly 46,603 drops (U2, U9) and proof (b) by a secp256k1 account with a 135-byte `PQKeySignature` (U4); a payment by `F1` as master key (U3, X10) and as regular key (U6), each resolved from the live `PQPublicKey` entry; the key published again (U8, `tecDUPLICATE`, applied and charged);
- the payment multi-signed by Falcon, UOV `F1`, ML-DSA-44 and secp256k1 together (M2; its `F1` signer resolved);
- the `Batch` (Bt1): outer UOV `F1`, `BatchSigners` Falcon and ML-DSA-44, three inner payments, all applied;
- the `SetManifest` envelopes: UOV + UOV (93,474-byte manifest, 9,348,400 drops) and Falcon + Falcon (3,144 bytes, 315,400 drops), each priced by the engine from the live `FeeSettings` (F5, F6).

**Refused for a signature, and the engine agrees (15 rows).** A forgery of every kind, for each algorithm, refused by both: one byte flipped (ML-DSA-44 X1, UOV X4, Falcon X11, secp256k1 X17); a wrong length (ML-DSA-44 2,419 bytes X2, UOV 134 bytes X5, Falcon 667 bytes X15); UOV: a payment naming another published key's `F1` with the signature kept (X6), the 33-byte `F2` as `SigningPubKey` (X8), the 46,593-byte key form as `SigningPubKey` (X9); Falcon: unpadded (X12), non-zero padding (X13), another header byte (X14). Before the amendments, the ML-DSA-44 and Falcon keys (O1, O2): xrpld's gates answer "Invalid signature." without naming the amendment (AUF `apply.cpp:149-157`); the engine's reason names it.

**Held, and the engine agrees (2 rows).** The payment by an `F1` reference no entry holds (U7): xrpld `terNO_PQ_KEY` ("The UOV key that the signature references is not in the ledger.", `Transactor.cpp:1004`), never applied; the engine `Held` with the same words. The `SetManifest` envelope one drop under the canonical fee (F4): xrpld refuses it for now ("Fee is not the canonical SetManifest fee for this server's open ledger", `OnChainManifests.cpp:92`, no verdict cached), the engine holds it with the same words.

**The forged `PQKeySignature` (X7).** xrpld `tefBAD_SIGNATURE` from `PQKeySet::preflightSigValidated` (`PQKeySet.cpp:113-124`); the engine `Invalid("PQKeySignature: Invalid signature.")`: it checks the proof itself, as it runs no preflight.

**The amendment gates (off network).** A UOV `PQKeySet` and a UOV `F1` payment (O3, O4): both refuse with xrpld's words, "Transaction signs with a UOV reference before QuantumUOV." (`apply.cpp:183-186`). A canonical `SetManifest` envelope (O6): xrpld "An amendment this SetManifest needs is not enabled." (`apply.cpp:142-143`), the engine holds it with the same words; `submit {"manifest"}` for the same manifest answered `notEnabled`.

**The known differences (10 rows), each as the mapping said:**

| Row | xrpld | Engine | Why (pre-existing, not post-quantum) |
|---|---|---|---|
| M3 | `invalidTransaction` "Invalid signature on account …" (`STTx.cpp:762`) | `Valid` | the mempool verifies no multi-signature: the Falcon signer's flipped byte is never read |
| Bt2 | `invalidTransaction` "Invalid signature." (`checkBatchSign`, `STTx.cpp:326-363`) | `Valid` | the mempool verifies no `BatchSigner`; the outer Falcon signature, which it does verify, is good (`BatchSigners` is `kNotSigning`, `sfields.macro:453`) |
| U10 | `tesSUCCESS` in ledger 17, the same ledger as its key's `PQKeySet` (U9) | `Held` (`terNO_PQ_KEY`); on the open ledger `Valid` | **no open ledger**: at submission the entry was in xrpld's open ledger only; the validated ledger was 16 |
| C2 | `temBAD_SIGNATURE`, the claim signature in preflight (`PaymentChannelClaim.cpp:86-87`) | `Valid` | no preflight |
| O5 | `temDISABLED`: `PQKeySet` waits for `QuantumUOV` (`PQKeySet.cpp:43-47`) | `Valid` | no preflight; its only signature is secp256k1 (as `catchup-2` §7 records for `Quantum`) |
| U1, F1, F2 | `telINSUF_FEE_P` one drop under: `PQKeySet` 46,602, a four-signer payment 49, a Falcon payment 9 (`Transactor.cpp:551`) | `Valid` | no fee floor: `validate` caps the fee at 10 XRP and checks nothing below |
| F7 | `terNO_ACCOUNT`: the manifest's master has no account (`SetManifest.cpp:286`) | `Valid` | no account check (on AlphaNet's rules the envelope's sequence is not read either) |
| F3 | `tesSUCCESS`, 10.000001 XRP charged | `Invalid` "fee too high" | the mempool's 10 XRP cap (`uov-2026-12-08.md` §5) |

No row the engine judged differently from xrpld falls outside these. Everything the mempool does check agreed.

## The SDK's two tool fixes (and one more the drill needed)

All three are in `pq_referee` only (SDK `pq/algorithms` @`f5244e2`, local commit); the library is unchanged.

| Change | Why | Test |
|---|---|---|
| **`uov-validator-token`** `<master seed> <master key type> <signing seed> <sequence>` | the UOV run had to build tokens by hand from `uov-manifest` and the derived 32-byte seed ([`uov_keys.py`](uov_keys.py)); xrpld took that form. The command writes exactly it and reports the `[validators]` entry (a UOV master's 66-hex `F2`, any other master's node token) and the entries' `'&'` indexes | in the example: the token decoded field by field, the secret derived independently, compact JSON byte for byte, the indexes against `keylet::manifest_in`; **live: the three validators of this drill ran on its tokens** and formed a network trusting all three |
| **`falcon-manifest`, `falcon-revoke`, `falcon-validator-token`** report the `Manifest` entry index under the numbering chosen | they carry no transaction, so nothing told them the network: they always answered in develop's space `'M'`. With AlphaNet's numbering (`--network-id 24100` or `--profile alphanet`) they now answer `'&'`, and say which (`"numbering"`) | in the example: all three under five option sets, options before and after the command; **live: F6's two `Manifest` entries sat at the `'&'` indexes `falcon-manifest` reported** (the `'M'` index, without the options, differs) |
| numbering options `--profile alphanet --network-id N` | the UOV commands were bound to AlphaNet's 24100 and refused `NetworkID` 24199; the Falcon commands used develop's numbering for 24199. A private network of AlphaNet's code needs AlphaNet's numbers under its own ID | in the example: a UOV payment, `PQKeySet` 242 and the envelope for 24199; **live: every transaction of the drill** |

3 tests pass with `--features pq,falcon`, 2 with `pq`; `clippy -D warnings` clean for both feature sets in the normal and the test profile; `rustfmt --check` clean.

## Other things the run showed

- **AlphaNet's code writes a published UOV key into the metadata.** U2's metadata is 46,913 bytes: the `PQPublicKey` entry's `CreatedNode` carries the whole 46,591-byte `PQPublicKeyData`. On AUF the field has the default metadata flags (`sfields.macro:340`, `VL 245`); on `xrplf/quantum` @`683bd971f0` it is `kSmdNever` (the same line, `VL 51`), which is why the ML-DSA-44 drill found no key data in any metadata. Not an engine matter today (the engine applies no `PQKeySet` yet); one for whoever builds that.
- **The amendment gates' words differ by algorithm**: before its amendment, xrpld answers "Invalid signature." for an ML-DSA-44 or a Falcon key and names `QuantumUOV` for a UOV reference. The engine names the amendment in all three.
- **The engine's amendment guard printed its mainnet alarm** ("enabled on mainnet, not built by the engine: OnChainManifests, Quantum, QuantumFalcon, QuantumUOV") when the example gave it this network's `Amendments` object: cosmetic, the example's stderr only.
- **The transaction log mislabelled an earlier run.** `build_log.py` read a drill record without setting its numbering, so each drill record inherited the numbering of the run read before it, and the 8 December ML-DSA-44 drill's 14 `F1` rows (and its `F2` row) read "(UOV)". Each record's own numbering is now read; those rows read `F1 reference` again. The cards did not show the label, so no screenshot changed.

## Failures and lessons

- **No mismatch is a result, not a shortcut.** The mapping was written first, with every row's expected engine verdict, so "agree" and "known" were decided before any verdict existed; all 68 came out as written.
- **The driver fetched no metadata** for a row it followed after its successor (U9) or for the `Batch`'s inner rows, so the card renderer found none (the compacted ledger record points back to the transactions record). The four rows' metadata was filled from the run's own `ledger` answers, noted in the record (`notes.meta_filled_after_the_run`), and the driver now fetches it.
- **The card renderer expected JSON metadata**; this record keeps xrpld's binary metadata. `render_cards.py` now decodes it.
- **An `ssh` that starts a detached run still stays attached** (as in the Falcon run); the run was followed from a second `ssh`. The runs were unaffected.
- **The whole network run took three minutes**: the private network closed a ledger every 3 s, and every step waited for its validation.

## The data

| File | What | No secrets because |
|---|---|---|
| `drill-transactions-2026-12-08-mempool.json`, `…-mempool-off.json` | every row: intent, signer, algorithms, ID, blob, xrpld's submit answer and final result, ledger, metadata, the engine's answer (both ledgers, reasons, amendments read, state reads), the expected results, the comparison; the mapping; accounts (public parts) | public keys, signatures and blobs only; seeds and tokens stayed on the build machine |
| `drill-ledgers-2026-12-08-mempool.json`, `…-mempool-off.json` | the validated ledgers that hold them (binary, API v2); a blob or metadata over 10 kB is kept once, in the transactions record | — |
| `logs/2026-12-08-mempool-on.log`, `…-off.log` | the consoles, the build machine's home path replaced by `~` | — |
| [`mempool.sh`](mempool.sh), [`mempool_drill.py`](mempool_drill.py) | the network script and the driver (with the mapping) | the genesis seed is the public `masterpassphrase` seed of every rippled test network |
| `../tx-log/` | 71 rows (runs `drill-2026-12-08-mempool`, `drill-2026-12-08-mempool-off`) and 71 screenshots | — |

Raw output (node logs, the redacted config, the ledger answers in full, the engine checker's stderr) is in `research/evidence/mempool-drill-2026-12-08/` (git-ignored).

## How to reproduce

1. xrpld: XRPLF `xrplf/alphanet-uov-falcon` @`8b755aec22`, as in [`uov-2026-12-08.md`](uov-2026-12-08.md).
2. The SDK tool: `cargo build --release -p halcyon-xrpl-core --features pq,falcon --example pq_referee` on `pq/algorithms` @`f5244e2`, copied to `~/pq-work/privnet/bin/pq_referee_mempool`. The engine's checker: `cargo build -p xrpl-node --features pq --example pq_mempool_check` on `pq/algorithms` @`2e1553b7`, copied to `~/pq-work/privnet/bin/pq_mempool_check`.
3. `mempool.sh`, `mempool_drill.py` and `with-lock.sh` in `~/pq-work/privnet/`; `python3 -I mempool_drill.py smoke --ref bin/pq_referee_mempool`; then `mempool.sh on` and `mempool.sh off` under the shared lock (above). Each refuses to start if a port is taken, never leaves `xrpld` running, and checks that every socket stayed on 127.0.0.1.

## What's left

- **The engine's known gaps, measured live for the first time, none new:** multi-signature and role-signature verification in the mempool (any key type); an open ledger (a key published in the current ledger holds its first payment until the next validation); no fee floor, preflight or account check in `validate` (a peer's under-fee, malformed-claim or unfunded transaction would be added and relayed where xrpld neither applies nor relays it); the 10 XRP fee cap.
- **Not tried:** a `PQKeySet` delete and the payment by the deleted key (done on AlphaNet's code in the UOV referee, not through the engine); `CounterpartySignature` and `SponsorSignature` by reference; `AccountDelete` of an account that owns a `PQPublicKey` entry (no 256-ledger wait this time).
- **The engine's own validators and `live_viewer`** still cannot resolve a UOV validator's `F2` (no `TMManifests` gossip, no ledger `Manifest` entries read): engine item 5, unchanged.
