# The mempool drill, again: xrpld and our engine's complete mempool, verdict by verdict (2026-12-09)

**What this is.** The second run of the mempool drill ([`mempool-drill-2026-12-08.md`](mempool-drill-2026-12-08.md)).
On 8 December our validator engine's mempool agreed with XRPLF's `xrpld` on 58 of 68 transactions; the other 10 were
known gaps: it verified no multi-signature and no role signature, ran no preflight, no fee floor and no account check,
had no open ledger, and refused fees above 10 XRP. The engine now runs xrpld's whole signature check (every multi-signer,
counterparty, sponsor and batch signer, every key type), its local checks, a preflight subset and a preclaim subset
(engine branch `pq/algorithms`, `docs/post-quantum/mempool-complete-2026-12-09.md`).
This run checks it the same way: the same two private networks of the code AlphaNet runs, the same transactions, and
rows added for what is new.

## Results at a glance

| | Result |
|---|---|
| Transactions | **118 rows**: 106 on the network with the post-quantum amendments on (97 submissions and the 9 inner transactions of three `Batch`es), 12 with them off. **All 118 as expected** for xrpld (results written before the run) |
| Compared with the engine | **109** (the inner transactions never travel alone) |
| **Agree** | **107 of 109**: every one of the 8 December rows but two, and all 41 rows added |
| Documented differences | **2**, both deliberate: U10 (the engine has **no open ledger**: a key published in xrpld's open ledger is held until a validated ledger holds it; the same check against the open ledger says `Valid`) and F3 (the mempool's **10 XRP fee cap, a local policy**, now configurable) |
| **Mismatches** | **0** |
| The ten differences of 8 December | 8 now agree (M3, Bt2, C2, O5, U1, F1, F2, F7); U10 and F3 are the two documented ones |
| The rows added | 41, all agree: multi-signatures with two signers of one key type, each of the five types, valid and forged (MK1-MK5); `Batch`es with batch signers of every type and a forgery of each (BK1-BK6), Batch's rules (a missing batch signer, one drop under the fee, an inner fee, an inner transaction alone: BK7-BK10); the classic refusals the engine now decides (a used sequence, an unfunded account, another network's or no `NetworkID`, an oversized memo, a flag no `OfferCancel` takes, a fee above the balance, the owner-reserve fee of `AccountDelete`: Q1-Q8); a `Batch` before `BatchV1_1` (O8) |
| Codes | where both name one, the engine's result code is xrpld's: `temBAD_SIGNATURE`, `temDISABLED` (2), `temBAD_SIGNER`, `temBAD_FEE`, `temINVALID_FLAG`, `tefPAST_SEQ`, `telINSUF_FEE_P` (5), `telWRONG_NETWORK`, `telREQUIRES_NETWORK_ID`, `terNO_ACCOUNT` (2), `terINSUF_FEE_B`, `terNO_PQ_KEY`; no row agreed in class with another code |
| One correction after the run | BK10 (BK1's first inner transaction sent alone) was refused at submit and the engine agreed; the run's last step then looked every refused row up by its ID and found that inner transaction's application inside BK1, so it judged BK10 as applied. The record is corrected (`mempool_drill.py rejudge`, noted in `notes.corrected_after_the_run`) and the driver no longer looks up such IDs (below) |
| Isolation | every socket of every node, before and after each run, on 127.0.0.1; the shared build lock held for the whole session, the checker's build and both networks included; no `xrpld` left running |

By algorithm (a row counts for each algorithm that signs any part of it; the 109 compared rows):

| Algorithm | Rows | Applied | Refused at submit | `ter`/`tel`, never applied | Engine `Valid` / `Invalid` / `Held` | Agree | Documented |
|---|---|---|---|---|---|---|---|
| secp256k1 | 51 | 32 | 12 | 7 | 32 / 12 / 7 | 51 | 0 |
| UOV (`F1` reference, `PQKeySignature`, manifest keys) | 32 | 13 | 14 | 5 | 12 / 12 / 8 | 31 | 1 (U10) |
| Falcon-512 | 25 | 12 | 11 | 2 | 11 / 12 / 2 | 24 | 1 (F3) |
| ML-DSA-44 (raw 1,312-byte keys) | 16 | 7 | 8 | 1 | 7 / 8 / 1 | 16 | 0 |
| Ed25519 | 6 | 3 | 2 | 1 | 3 / 2 / 1 | 6 | 0 |
| none (BK10, an inner transaction alone) | 1 | 0 | 1 | 0 | 0 / 1 / 0 | 1 | 0 |


## Setup

| | |
|---|---|
| Server | XRPLF `xrpld`, `xrplf/alphanet-uov-falcon` @`8b755aec22` ("AUF"), `xrpld version 0.0.0-dev+8b755ae`, sha256 `e9f62ece…f05f`: the binary of 8 December, not rebuilt |
| Engine | `pq/algorithms` @`b9da35c1` (the complete mempool check, from `38bb3f31`), the example `pq_mempool_check`, debug build, feature `pq`, sha256 `ade110018f570c5e1e035bb96bce51d8289d7c9eb2728db269f0833f75345637`; the build copy checked against the commit before the build (no source file differed). Run with `--profile alphanet` and its default fee cap (10 XRP) |
| SDK | `pq_referee` of 8 December (`pq/algorithms` @`f5244e2`, `--features pq,falcon`, sha256 `f52570b1…4bcd`), every command with `--profile alphanet --network-id 24199` except Q3 and Q4 (below) |
| Networks | the same as on 8 December (`mempool.sh`): three validators on 127.0.0.1 (peer 15911-15913, admin JSON-RPC 15921-15923, admin WebSocket 15931-15933), `[peer_private] 1`, network 24199, `--quorum 2`. **On**: UOV validator tokens from the SDK's `uov-validator-token` (n1 a UOV master, n2 Ed25519, n3 secp256k1); the `Amendments` object held Quantum, QuantumUOV, QuantumFalcon, OnChainManifests, BatchV1_1 and the build's default fixes (fixBatchV1_2, fixCleanup3_1_3, fixRemoveNFTokenAutoTrustLine), recorded in `notes.amendments_object`; fixCleanup3_4_0 was off. **Off**: three secp256k1 validators, only the three default fixes |
| When | on: 2026-12-09 03:19-03:23 UTC; off: 03:23-03:25 UTC |
| Fees | base 10 drops, reserve 1 XRP + 0.2 XRP per object; 20 drops per signature-unit except where the fee was the point |
| Keys | all throwaway, made by the SDK during the run; seeds and tokens stayed on the build machine (mode 700); no record holds one |

**Method**, as on 8 December: every transaction built with `Sequence` from the open ledger, `LastLedgerSequence` 15 ahead and `NetworkID` 24199; signed by our SDK; **checked by the engine's mempool** (`pq_mempool_check`, one JSON line: the newest validated ledger, and xrpld's open ledger for the record) **before** it went to xrpld; then `submit` to n1 and `tx` until it was in a validated ledger or could not be. The checker reads the network's state over its admin JSON-RPC (`ledger_entry … binary`) and its `Amendments` object, as on 8 December; since the engine's checks now read more of it, it read `FeeSettings` 66 times, `AccountRoot` 60 times and `PQPublicKey` entries 16 times on the validated ledger of the on network.

**What changed in the driver** ([`mempool_drill.py`](mempool_drill.py), [`mempool.sh`](mempool.sh)):
- the mapping (version 2, below) and each row's expected engine verdict, now with the code its reason must start with (`"Held:telINSUF_FEE_P"`), written before the run;
- the rows added (MK, BK, Q, O8), and a `smoke` check of every new SDK command, offline, on the exact build, before the run;
- `--name` (the records are `drill-transactions-2026-12-09-mempool-complete[-off].json`), `CHECK` for the checker binary, the `Amendments` object recorded;
- Q3 and Q4 are signed without the numbering options: the SDK's tool refuses, under `--network-id 24199`, a transaction carrying another `NetworkID` or none (a Payment encodes the same under either numbering);
- after the run: `settle()` no longer looks up a refused row whose ID is an inner transaction's (BK10), and `rejudge` corrects a record that it settled before.

## The mapping, written before the run (version 2)

The engine's mempool answers `Valid`, `Invalid(reason)` or `Held(reason)`; a reason in xrpld's terms starts with xrpld's
code (`"temDISABLED: …"`). The mapping, and every row's expected engine verdict, were written in
[`mempool_drill.py`](mempool_drill.py) before the run:

| xrpld's answer | The engine verdict that agrees |
|---|---|
| applied (`tesSUCCESS`, `tec`) or queued (`terQUEUED`) | `Valid` |
| `invalidTransaction` at ingress: a bad signature, the local checks, an inner `Batch` transaction alone, an amendment gate | `Invalid` |
| `tem…` (preflight) or `tef…` | `Invalid`, with the same code when the engine names one |
| `ter…` or `tel…` (`terNO_PQ_KEY`, `terNO_ACCOUNT`, `terINSUF_FEE_B`, `telINSUF_FEE_P`, the `NetworkID` codes) | `Held`, with the same code |
| a `SetManifest` envelope refused for now (`invalidTransaction`, no verdict cached: "Fee is not the canonical SetManifest fee", "An amendment this SetManifest needs is not enabled.") | `Held` |
| **documented**: accepted because xrpld's open ledger holds an entry the validated ledger does not yet | `Held` (`terNO_PQ_KEY`): the engine has no open ledger |
| **documented**: accepted with a fee above the mempool's cap | `Invalid` ("fee too high … local policy"): a deliberate local policy |

A row whose verdict class matches but whose code differs would be "agree (another code)"; none was expected.

## The transactions: amendments on

Engine verdicts on the newest validated ledger at the moment of submission; "Open ledger" is the same check on xrpld's
open ledger. IDs shortened; every full ID, blob, submit answer, metadata and both engine answers (with the state they
read) are in `drill-transactions-2026-12-09-mempool-complete.json`.

| # | Intent | Signed by | ID | xrpld at submit | xrpld final | Ledger | Engine (validated ledger) | Open ledger | Comparison |
|---|---|---|---|---|---|---|---|---|---|
| A1 | fund DA (dilithium) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `5A6E4E52C297378D…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A2 | fund UA (uov) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `97A90BE9A72FC3FD…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A3 | fund UX (uov) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `665BFA1E1534D466…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A4 | fund UY (uov) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `B66F4A881A7F3153…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A5 | fund FA (falcon) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `69BB3702C7B54682…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A6 | fund FB (falcon) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `C05FCEA2C14CF464…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A7 | fund MS (falcon) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `D615C2ECBC259ED9…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A8 | fund S (secp256k1) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `7F73422E7BF5627C…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A9 | fund E (ed25519) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `25CB48A00784D7C7…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A10 | fund QA (uov master (its F2 reference's account)) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `30AF28296670E17D…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A11 | fund QFA (falcon master) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `FB7F3E27A7589C75…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A12 | fund MKS (secp256k1) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `6828E2262C4943B4…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A13 | fund MKE (secp256k1) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `F0BDAC92E26C7BA4…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A14 | fund MKD (secp256k1) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `269B435438919EDB…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A15 | fund MKU (secp256k1) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `95479FDB8B7621B7…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A16 | fund MKF (secp256k1) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `959925715C4B5119…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| B1 | ML-DSA-44 Payment (10 XRP), raw 1,312-byte key | ML-DSA-44 raw, our SDK `sign` | `EDE6C48FF610AD53…` | tesSUCCESS | tesSUCCESS | 7 | Valid | Valid | agree |
| B2 | ML-DSA-44 Payment (5 XRP), raw 1,312-byte key | ML-DSA-44 raw, our SDK `sign` | `43F35695D8D3986E…` | tesSUCCESS | tesSUCCESS | 8 | Valid | Valid | agree |
| U1 | PQKeySet (242) proof (a) at 46,602 drops, one under base + 1 per key-form byte | UOV, its own F1 reference | `A5D116BA2309DFE4…` | telINSUF_FEE_P | never in a ledger | — | Held: telINSUF_FEE_P: Fee insufficient. | Held | agree |
| U2 | PQKeySet (242) proof (a) at exactly 46,603 drops: UA publishes its UOV key | UOV, its own F1 reference | `9A6D7A518C9736FD…` | tesSUCCESS | tesSUCCESS | 9 | Valid | Valid | agree |
| U3 | Payment (2 XRP) signed by UA's F1 reference as its master key | UOV F1 (master key) | `EFA83FD2A6A2E5A1…` | tesSUCCESS | tesSUCCESS | 10 | Valid | Valid | agree |
| U4 | PQKeySet proof (b): S (secp256k1) publishes UOV key K2 with a 135-byte PQKeySignature | secp256k1 + PQKeySignature (UOV) | `450F7F31D7C7BDA3…` | tesSUCCESS | tesSUCCESS | 12 | Valid | Valid | agree |
| U5 | SetRegularKey (Ed25519-signed): E's regular key = K2's account | Ed25519 | `BCFFB18AE7652639…` | tesSUCCESS | tesSUCCESS | 13 | Valid | Valid | agree |
| U6 | Payment (1 XRP) from E signed by K2's F1 reference as E's regular key | UOV F1 (regular key) | `95F067FC2C9F6DB5…` | tesSUCCESS | tesSUCCESS | 14 | Valid | Valid | agree |
| U7 | Payment (1 XRP) by UX's F1 reference, a key never published | UOV F1, unpublished | `462A533346BB22CF…` | terNO_PQ_KEY | never in a ledger | — | Held: terNO_PQ_KEY: The UOV key that the signature references is not… | Held | agree |
| U8 | UA publishes the same UOV key again (its entry exists) | UOV, its own F1 reference | `327AE8CF8FCB2015…` | tecDUPLICATE | tecDUPLICATE | 15 | Valid | Valid | agree |
| U9 | PQKeySet proof (a): UY publishes its UOV key (U10 follows at once) | UOV, its own F1 reference | `944B73CE2EA1014C…` | tesSUCCESS | tesSUCCESS | 16 | Valid | Valid | agree |
| U10 | Payment by UY's F1 reference, sent right after U9: the entry is in xrpld's open ledger, not yet in a validated one | UOV F1 (master key) | `DC3347C47608C90B…` | tesSUCCESS | tesSUCCESS | 16 | Held: terNO_PQ_KEY: The UOV key that the signature references is not… | Valid | **documented**: no open ledger: the entry is in xrpld's open ledger, not yet in a validated one |
| D1 | Falcon-512 Payment (10 XRP) | Falcon-512, our SDK `falcon-sign` | `92F49D7FF1CEF809…` | tesSUCCESS | tesSUCCESS | 17 | Valid | Valid | agree |
| D2 | Falcon-512 Payment (3 XRP) | Falcon-512, our SDK `falcon-sign` | `2137F1BD9236BB3A…` | tesSUCCESS | tesSUCCESS | 18 | Valid | Valid | agree |
| M1 | SignerListSet (Falcon-signed): Falcon, UOV, ML-DSA-44 and secp256k1 signers, quorum 4 | Falcon-512 | `157923C8CA2701BC…` | tesSUCCESS | tesSUCCESS | 19 | Valid | Valid | agree |
| M2 | Payment (4 XRP) multi-signed by Falcon, UOV F1, ML-DSA-44 and secp256k1 signers | multi-sign: Falcon-512 + UOV F1 + ML-DSA-44 + secp256k1 | `1F60A64D1211CA3F…` | tesSUCCESS | tesSUCCESS | 20 | Valid | Valid | agree |
| M3 | forgery: that multi-signed Payment with one byte of the Falcon signer's signature flipped | multi-sign, Falcon signer forged | `88B3F35F2120ECD2…` | invalidTransaction | never in a ledger | — | Invalid: Invalid signature on account rKz1RGB5owmN7nyRPVosY9aJuTrqeyNakk. | Invalid | agree |
| F1 | multi-signed Payment (4 signers) at 49 drops, one under base × (1 + 4) | multi-sign: Falcon-512 + UOV F1 + ML-DSA-44 + secp256k1 | `6D55545E73C07B37…` | telINSUF_FEE_P | never in a ledger | — | Held: telINSUF_FEE_P: Fee insufficient. | Held | agree |
| Bt1 | Batch (all or nothing) signed by UA's UOV F1 reference, BatchSigners Falcon (FA) and ML-DSA-44 (DA); 3 inner payments | UOV F1; BatchSigners Falcon-512 + ML-DSA-44 | `2691ADC89FA9994B…` | tesSUCCESS | tesSUCCESS | 21 | Valid | Valid | agree |
| Bt1.1 | inner: UA pays DA 1 XRP | none (the Batch's signers) | `9E20076DC510AB12…` | (inside Bt1) | tesSUCCESS | 21 | — | — | n/a (inner) |
| Bt1.2 | inner: FA pays DA 1 XRP | none (the Batch's signers) | `C4A0D4E36F855586…` | (inside Bt1) | tesSUCCESS | 21 | — | — | n/a (inner) |
| Bt1.3 | inner: DA pays FB 1 XRP | none (the Batch's signers) | `DCC6A0BD93B5185D…` | (inside Bt1) | tesSUCCESS | 21 | — | — | n/a (inner) |
| Bt2 | forgery: a Batch (outer Falcon) whose ML-DSA-44 BatchSigner signature has one byte flipped | Falcon-512; BatchSigner ML-DSA-44 forged | `0D5D89B27A060D2C…` | invalidTransaction | never in a ledger | — | Invalid: Invalid signature. | Invalid | agree |
| C1 | PaymentChannelCreate (10 XRP), channel key FA's 897-byte Falcon key | Falcon-512 | `C2CBD8AAB09C53D5…` | tesSUCCESS | tesSUCCESS | 23 | Valid | Valid | agree |
| C2 | forgery: PaymentChannelClaim whose Falcon claim signature has one byte flipped | Falcon-512; claim signature Falcon-512 forged | `D10FDBA32D4BA950…` | temBAD_SIGNATURE | never in a ledger | — | Invalid: temBAD_SIGNATURE: the claim signature does not verify | Invalid | agree |
| C3 | PaymentChannelClaim (2 XRP) with FA's 666-byte Falcon claim signature | Falcon-512; claim signature Falcon-512 | `CA038CC087CFD89C…` | tesSUCCESS | tesSUCCESS | 24 | Valid | Valid | agree |
| X1 | forgery: ML-DSA-44 Payment, one signature byte flipped | ML-DSA-44 raw, forged | `DD6C2E55554EC019…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| X2 | forgery: ML-DSA-44 Payment, signature cut to 2,419 bytes (wrong length) | ML-DSA-44 raw, 2,419-byte signature | `0B22EDE14BE303A0…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| X3 | the genuine ML-DSA-44 Payment X1 and X2 were made from | ML-DSA-44 raw | `DA050AAC9F350886…` | tesSUCCESS | tesSUCCESS | 25 | Valid | Valid | agree |
| X4 | forgery: UOV F1 Payment, one signature byte flipped | UOV F1, forged | `CE37027EA9BB6BF2…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| X5 | forgery: UOV F1 Payment, signature cut to 134 bytes (wrong length) | UOV F1, 134-byte signature | `340EAC43C67B41B9…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| X6 | forgery: that UOV Payment naming another published key's F1 reference (K2's), signature kept | UOV F1 swapped | `180FDED7E26DAEFE…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| X7 | forgery: PQKeySet proof (b) (S publishes K3), one PQKeySignature byte flipped | secp256k1 + PQKeySignature (UOV) forged | `0598BFBDA3DE680E…` | tefBAD_SIGNATURE | never in a ledger | — | Invalid: PQKeySignature: Invalid signature. | Invalid | agree |
| X8 | UA's 33-byte F2 validator reference as SigningPubKey, signed by its UOV key | F2 validator reference (33 bytes) | `21184C335C8EAA8F…` | invalidTransaction | never in a ledger | — | Invalid: temBAD_SIGNATURE: a validator reference (0xF2) is not a transa… | Invalid | agree |
| X9 | UA's 46,593-byte UOV key form as SigningPubKey, signed by its key | UOV key form (46,593 bytes) | `2C5B272D906C6FEA…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| X10 | the genuine UOV F1 Payment X4-X6 were made from | UOV F1 (master key) | `067C2676FBFB6D7E…` | tesSUCCESS | tesSUCCESS | 26 | Valid | Valid | agree |
| X11 | forgery: Falcon Payment, signature flip (666 bytes) | Falcon-512, `falcon-forge flip` | `9BF1D818658E4F1E…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| X12 | forgery: Falcon Payment, signature unpadded (656 bytes) | Falcon-512, `falcon-forge unpadded` | `E6554039B79B0F28…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| X13 | forgery: Falcon Payment, signature nonzero-padding (666 bytes) | Falcon-512, `falcon-forge nonzero-padding` | `547551CC9BE47E94…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| X14 | forgery: Falcon Payment, signature header (666 bytes) | Falcon-512, `falcon-forge header` | `463F901BD688891E…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| X15 | forgery: Falcon Payment, signature 667 bytes (a zero byte appended: wrong length) | Falcon-512, 667-byte signature | `0FBCC673CB364094…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| X16 | the genuine Falcon Payment X11-X15 were made from | Falcon-512 | `65991A19480EDAA1…` | tesSUCCESS | tesSUCCESS | 28 | Valid | Valid | agree |
| X17 | control: secp256k1 Payment, one signature byte flipped | secp256k1, forged | `CB9AAFD0189B1D2B…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| F2 | Falcon Payment at 9 drops, one under the base fee | Falcon-512 | `8ED6804F26C3EBD1…` | telINSUF_FEE_P | never in a ledger | — | Held: telINSUF_FEE_P: Fee insufficient. | Held | agree |
| F3 | Falcon Payment with a fee of 10,000,001 drops, above the mempool's 10 XRP cap | Falcon-512 | `7FBA30704BB9F1B1…` | tesSUCCESS | tesSUCCESS | 29 | Invalid: fee too high: 10000001 drops (local policy: the mempool's cap … | Invalid | **documented**: a local policy: the mempool's 10 XRP fee cap (XRPL_MEMPOOL_MAX_FEE_DROPS) |
| F4 | SetManifest envelope (UOV master + UOV signing key, 93,474-byte manifest) built by our SDK at 9,348,399 drops, one under base × (100 + 10 × bytes) | none (SetManifest envelope); the manifest's UOV keys | `2F0A3A7352FEC7C0…` | invalidTransaction | never in a ledger | — | Held: Fee is not the canonical SetManifest fee for this server's ope… | Held | agree |
| F5 | submit {manifest}: a UOV + UOV manifest (93,474 bytes) at 9,348,400 drops; the engine checks our SDK's identical envelope | none (SetManifest envelope); the manifest's UOV keys | `95C6030C3D677236…` | tesSUCCESS | tesSUCCESS | 30 | Valid | Valid | agree |
| F6 | submit {manifest}: a Falcon + Falcon manifest (3,144 bytes) at 315,400 drops | none (SetManifest envelope); the manifest's Falcon keys | `8A2802EAAAFEFFE8…` | tesSUCCESS | tesSUCCESS | 31 | Valid | Valid | agree |
| F7 | submit {manifest}: a UOV + UOV manifest whose master's account does not exist | none (SetManifest envelope); the manifest's UOV keys | `F17968870048F799…` | terNO_ACCOUNT | never in a ledger | — | Held: terNO_ACCOUNT: The source account does not exist. | Held | agree |
| MK1.1 | SignerListSet: MKS's signers are two secp256k1 keys, quorum 2 | secp256k1 | `C4218A1048565797…` | tesSUCCESS | tesSUCCESS | 32 | Valid | Valid | agree |
| MK1.2 | Payment (1 XRP) from MKS, multi-signed by its two secp256k1 signers | multi-sign: secp256k1 + secp256k1 | `AF6E0421E221D4E7…` | tesSUCCESS | tesSUCCESS | 33 | Valid | Valid | agree |
| MK1.3 | forgery: that payment, one byte of a secp256k1 signer's signature flipped | multi-sign: secp256k1 + secp256k1, one signer forged | `B4833ABE185BE0FB…` | invalidTransaction | never in a ledger | — | Invalid: Invalid signature on account r3uhqZ9M3AuHcf9AYeBiwiGxFQGJWZmuZa. | Invalid | agree |
| MK2.1 | SignerListSet: MKE's signers are two Ed25519 keys, quorum 2 | secp256k1 | `3FB4361150AA9020…` | tesSUCCESS | tesSUCCESS | 34 | Valid | Valid | agree |
| MK2.2 | Payment (1 XRP) from MKE, multi-signed by its two Ed25519 signers | multi-sign: Ed25519 + Ed25519 | `D2AA3B55718E7E59…` | tesSUCCESS | tesSUCCESS | 35 | Valid | Valid | agree |
| MK2.3 | forgery: that payment, one byte of a Ed25519 signer's signature flipped | multi-sign: Ed25519 + Ed25519, one signer forged | `F7FDAB05F39DABEC…` | invalidTransaction | never in a ledger | — | Invalid: Invalid signature on account rUuvbqJX941zPfbniwBAuH4YTRzqbh2HF1. | Invalid | agree |
| MK3.1 | SignerListSet: MKD's signers are two ML-DSA-44 keys, quorum 2 | secp256k1 | `513E5E754D6AB668…` | tesSUCCESS | tesSUCCESS | 36 | Valid | Valid | agree |
| MK3.2 | Payment (1 XRP) from MKD, multi-signed by its two ML-DSA-44 signers | multi-sign: ML-DSA-44 + ML-DSA-44 | `C5479023CE6D5E40…` | tesSUCCESS | tesSUCCESS | 37 | Valid | Valid | agree |
| MK3.3 | forgery: that payment, one byte of a ML-DSA-44 signer's signature flipped | multi-sign: ML-DSA-44 + ML-DSA-44, one signer forged | `9A41E56C66B052DB…` | invalidTransaction | never in a ledger | — | Invalid: Invalid signature on account rMukrJ5FdJLpKDubU8g3A8Zpum4fJEeyD. | Invalid | agree |
| MK4.1 | SignerListSet: MKU's signers are two UOV (F1) keys, quorum 2 | secp256k1 | `5887DD1BDC33579B…` | tesSUCCESS | tesSUCCESS | 39 | Valid | Valid | agree |
| MK4.2 | Payment (1 XRP) from MKU, multi-signed by its two UOV (F1) signers | multi-sign: UOV (F1) + UOV (F1) | `002EC28BFC847E8C…` | tesSUCCESS | tesSUCCESS | 40 | Valid | Valid | agree |
| MK4.3 | forgery: that payment, one byte of a UOV (F1) signer's signature flipped | multi-sign: UOV (F1) + UOV (F1), one signer forged | `A0838DAE2AFDE2EA…` | invalidTransaction | never in a ledger | — | Invalid: Invalid signature on account rKrMN1882QV5DmP22qqZJojez4vYG5NwDE. | Invalid | agree |
| MK5.1 | SignerListSet: MKF's signers are two Falcon-512 keys, quorum 2 | secp256k1 | `A1DA9B1514C3991F…` | tesSUCCESS | tesSUCCESS | 41 | Valid | Valid | agree |
| MK5.2 | Payment (1 XRP) from MKF, multi-signed by its two Falcon-512 signers | multi-sign: Falcon-512 + Falcon-512 | `D5605B7B5631441B…` | tesSUCCESS | tesSUCCESS | 42 | Valid | Valid | agree |
| MK5.3 | forgery: that payment, one byte of a Falcon-512 signer's signature flipped | multi-sign: Falcon-512 + Falcon-512, one signer forged | `BA99168DFBEC2B0D…` | invalidTransaction | never in a ledger | — | Invalid: Invalid signature on account rJKamhVqfrkrkrwaR7E1GvkF6NFWG3CLJ6. | Invalid | agree |
| BK3 | forgery: BK1 with its Ed25519 BatchSigner's signature byte 20 flipped | secp256k1; BatchSigner Ed25519 forged | `15B43F2B233679F1…` | invalidTransaction | never in a ledger | — | Invalid: Invalid signature. | Invalid | agree |
| BK4 | forgery: BK1 with its UOV F1 BatchSigner's signature byte 20 flipped | secp256k1; BatchSigner UOV F1 forged | `22EFBA5CFC47AE70…` | invalidTransaction | never in a ledger | — | Invalid: Invalid signature. | Invalid | agree |
| BK1 | Batch (all or nothing) by S (secp256k1), BatchSigners Ed25519 (E) and UOV F1 (UA); 3 inner payments | secp256k1; BatchSigners Ed25519 + UOV F1 | `8E7F7250D13EEA97…` | tesSUCCESS | tesSUCCESS | 43 | Valid | Valid | agree |
| BK1.1 | inner: S pays FB 1 XRP | none (the Batch's signers) | `044871498BE60CB8…` | (inside BK1) | tesSUCCESS | 43 | — | — | n/a (inner) |
| BK1.2 | inner: E pays FB 1 XRP | none (the Batch's signers) | `386CA1553AEC664F…` | (inside BK1) | tesSUCCESS | 43 | — | — | n/a (inner) |
| BK1.3 | inner: UA pays FB 1 XRP | none (the Batch's signers) | `CFCC94703FC4CCEB…` | (inside BK1) | tesSUCCESS | 43 | — | — | n/a (inner) |
| BK5 | forgery: BK2 with its secp256k1 BatchSigner's signature byte 20 flipped | ML-DSA-44; BatchSigner secp256k1 forged | `DC816C67D0578C05…` | invalidTransaction | never in a ledger | — | Invalid: Invalid signature. | Invalid | agree |
| BK6 | forgery: BK2 with its Falcon-512 BatchSigner's signature byte 20 flipped | ML-DSA-44; BatchSigner Falcon-512 forged | `EA7252C158AA31B8…` | invalidTransaction | never in a ledger | — | Invalid: Invalid signature. | Invalid | agree |
| BK2 | Batch (all or nothing) by DA (ML-DSA-44), BatchSigners secp256k1 (S) and Falcon-512 (FB); 3 inner payments | ML-DSA-44; BatchSigners secp256k1 + Falcon-512 | `3E1383A6DFF80423…` | tesSUCCESS | tesSUCCESS | 44 | Valid | Valid | agree |
| BK2.1 | inner: DA pays FB 1 XRP | none (the Batch's signers) | `97A15E96B4EC1583…` | (inside BK2) | tesSUCCESS | 44 | — | — | n/a (inner) |
| BK2.2 | inner: S pays FB 1 XRP | none (the Batch's signers) | `F85DC320F8715E59…` | (inside BK2) | tesSUCCESS | 44 | — | — | n/a (inner) |
| BK2.3 | inner: FB pays FA 1 XRP | none (the Batch's signers) | `32C50CD0E773B2F8…` | (inside BK2) | tesSUCCESS | 44 | — | — | n/a (inner) |
| BK7 | Batch by S with an inner payment from E but no BatchSigner for E | secp256k1 | `F8B3C08617088FAA…` | temBAD_SIGNER | never in a ledger | — | Invalid: temBAD_SIGNER: Malformed: No signer may duplicate account or o… | Invalid | agree |
| BK8 | Batch like BK1 at 69 drops, one under 10 + 10 + 3 × 10 + 2 × 10 | secp256k1; BatchSigners Ed25519 + UOV F1 | `E6337222D652D8A5…` | telINSUF_FEE_P | never in a ledger | — | Held: telINSUF_FEE_P: Fee insufficient. | Held | agree |
| BK9 | Batch by S whose first inner payment carries a fee of 1 drop | secp256k1 | `DD14EA5CAB792D4D…` | temBAD_FEE | never in a ledger | — | Invalid: temBAD_FEE: Invalid fee, negative or not XRP. | Invalid | agree |
| BK10 | BK1's first inner transaction (S pays FB) submitted on its own | none (an inner transaction) | `044871498BE60CB8…` | invalidTransaction | never in a ledger | — | Invalid: Batch inner transactions are never considered validly signed. | Invalid | agree |
| Q1 | S pays with the sequence its last transaction used | secp256k1 | `DC5D8EDE78F4536F…` | tefPAST_SEQ | never in a ledger | — | Invalid: tefPAST_SEQ: This sequence number has already passed. | Invalid | agree |
| Q2 | a payment from an account that was never funded (NA) | secp256k1 | `A93699CBAE92FE39…` | terNO_ACCOUNT | never in a ledger | — | Held: terNO_ACCOUNT: The source account does not exist. | Held | agree |
| Q3 | S pays with NetworkID 24100 on network 24199 | secp256k1 | `1FE3399AA9C402E1…` | telWRONG_NETWORK | never in a ledger | — | Held: telWRONG_NETWORK: Transaction specifies a Network ID that diff… | Held | agree |
| Q4 | S pays with no NetworkID on network 24199 | secp256k1 | `C687D3D2C2754098…` | telREQUIRES_NETWORK_ID | never in a ledger | — | Held: telREQUIRES_NETWORK_ID: Transactions submitted to this node/ne… | Held | agree |
| Q5 | S pays with a 1,100-byte memo (the limit is 1,024 bytes serialized) | secp256k1 | `F4BD478679E1C21F…` | invalidTransaction | never in a ledger | — | Invalid: The memo exceeds the maximum allowed size. | Invalid | agree |
| Q6 | OfferCancel with flag 0x00010000, which no OfferCancel takes (the universal mask) | secp256k1 | `88D216D37718FC4F…` | temINVALID_FLAG | never in a ledger | — | Invalid: temINVALID_FLAG: The transaction has an invalid flag. | Invalid | agree |
| Q7.1 | fund LB with 1.000005 XRP (the reserve and 5 drops) | secp256k1 (genesis), our SDK `sign-as` | `D78749FC3E622C65…` | tesSUCCESS | tesSUCCESS | 46 | Valid | Valid | agree |
| Q7.2 | LB pays a fee of 2 XRP, more than its balance | secp256k1 | `446DA7933EB7D44B…` | terINSUF_FEE_B | never in a ledger | — | Held: terINSUF_FEE_B: Account balance can't pay fee. | Held | agree |
| Q8.1 | AccountDelete of MKS at 199,999 drops (one owner reserve is 200,000) | secp256k1 | `95A8205FD3CEF556…` | telINSUF_FEE_P | never in a ledger | — | Held: telINSUF_FEE_P: Fee insufficient. | Held | agree |
| Q8.2 | AccountDelete of MKS at 200,000 drops (one owner reserve is 200,000) | secp256k1 | `DD5FF5BD764517D1…` | tecTOO_SOON | tecTOO_SOON | 47 | Valid | Valid | agree |

## The transactions: amendments off

| # | Intent | Signed by | ID | xrpld at submit | xrpld final | Ledger | Engine (validated ledger) | Open ledger | Comparison |
|---|---|---|---|---|---|---|---|---|---|
| A1 | fund DA (dilithium) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `BC74042DAA0AB9B8…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A2 | fund UA (uov) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `BF103FD9D7A17046…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A3 | fund FA (falcon) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `E694B020E31BD984…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A4 | fund S (secp256k1) with 1000 XRP | secp256k1 (genesis), our SDK `sign-as` | `18AE5CF629594BC6…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| O1 | ML-DSA-44 Payment, raw key, Quantum off | ML-DSA-44 raw | `070D06991350804A…` | invalidTransaction | never in a ledger | — | Invalid: ML-DSA-44 (dilithium) key before Quantum | Invalid | agree |
| O2 | Falcon-512 Payment, QuantumFalcon off | Falcon-512 | `EFDE8D80780260FD…` | invalidTransaction | never in a ledger | — | Invalid: Falcon-512 (falcon) key before QuantumFalcon | Invalid | agree |
| O3 | PQKeySet proof (a), signed by its own UOV F1 reference, QuantumUOV off | UOV, its own F1 reference | `1A051BFF38C0DC94…` | invalidTransaction | never in a ledger | — | Invalid: Transaction signs with a UOV reference before QuantumUOV. | Invalid | agree |
| O4 | Payment by a UOV F1 reference, QuantumUOV off | UOV F1 | `3B02326B64664215…` | invalidTransaction | never in a ledger | — | Invalid: Transaction signs with a UOV reference before QuantumUOV. | Invalid | agree |
| O5 | PQKeySet proof (b), secp256k1 sender + UOV PQKeySignature, QuantumUOV off | secp256k1 + PQKeySignature (UOV) | `764ECA2FE5523770…` | temDISABLED | never in a ledger | — | Invalid: temDISABLED: The transaction requires logic that is currently … | Invalid | agree |
| O6 | SetManifest envelope (UOV + UOV manifest) built by our SDK, submitted as a blob with OnChainManifests and QuantumUOV off | none (SetManifest envelope); the manifest's UOV keys | `E60891C555FAD176…` | invalidTransaction | never in a ledger | — | Held: An amendment this SetManifest needs is not enabled. | Held | agree |
| O7 | secp256k1 Payment (control) | secp256k1 | `2D0282EEA7903520…` | tesSUCCESS | tesSUCCESS | 8 | Valid | Valid | agree |
| O8 | Batch (secp256k1, two inner payments of its own) with BatchV1_1 off | secp256k1 | `E79A1172E8014501…` | temDISABLED | never in a ledger | — | Invalid: temDISABLED: The transaction requires logic that is currently … | Invalid | agree |

## What each group showed

**The ten differences of 8 December.**

| Row | xrpld | 8 December | Now | |
|---|---|---|---|---|
| M3: a forged Falcon multi-signer | `invalidTransaction` "Invalid signature on account …" | `Valid` | `Invalid`, the same words and account | agree |
| Bt2: a forged ML-DSA-44 `BatchSigner` | `invalidTransaction` "Invalid signature." | `Valid` | `Invalid` "Invalid signature." | agree |
| C2: a forged Falcon claim signature | `temBAD_SIGNATURE` | `Valid` | `Invalid` `temBAD_SIGNATURE` | agree |
| O5: a secp256k1-signed `PQKeySet` before QuantumUOV | `temDISABLED` | `Valid` | `Invalid` `temDISABLED` | agree |
| U1, F1, F2: one drop under the fee (a UOV `PQKeySet`, four signers, a Falcon payment) | `telINSUF_FEE_P` | `Valid` | `Held` `telINSUF_FEE_P` | agree |
| F7: a `SetManifest` whose master has no account | `terNO_ACCOUNT` | `Valid` | `Held` `terNO_ACCOUNT` | agree |
| U10: a UOV payment sent while its key was in xrpld's open ledger only | applied (ledger 16, with U9) | `Held` | `Held` (open ledger: `Valid`) | **documented**: no open ledger |
| F3: a fee of 10.000001 XRP | applied | `Invalid` | `Invalid`, the reason naming the policy | **documented**: local policy |

**Multi-signatures of every key type (MK1-MK5).** Five secp256k1 accounts, each with a signer list of two signers of one
type (secp256k1, Ed25519, ML-DSA-44, UOV by `F1` reference, Falcon-512), quorum 2: each list set, each payment signed by
both applied, each payment with one signer's signature byte flipped refused by xrpld ("Invalid signature on account
r…") and by the engine in the same words, naming the same account.

**Batch signers of every key type (BK1-BK6).** BK1, a `Batch` by a secp256k1 account with batch signers Ed25519 and UOV
`F1`, and BK2, by an ML-DSA-44 account with batch signers secp256k1 and Falcon-512, applied with their six inner
payments; each batch signer's signature flipped in turn (BK3-BK6): refused by both ("Invalid signature."). With Bt1
(UOV outer, Falcon and ML-DSA-44 batch signers) and Bt2, every key type has signed a batch signer, valid and forged.

**Batch's rules (BK7-BK10).** An inner payment whose account has no batch signer: `temBAD_SIGNER` from both; one drop
under the Batch's floor (10 + 10 + 3 × 10 + 2 × 10 = 70: 69 drops): `telINSUF_FEE_P` from both; an inner fee of 1 drop:
`temBAD_FEE` from both; an inner transaction sent alone: refused by both ("Batch inner transactions are never considered
validly signed.").

**Classic refusals (Q1-Q8).** A used sequence `tefPAST_SEQ`; an unfunded account `terNO_ACCOUNT`; `NetworkID` 24100
`telWRONG_NETWORK` and none `telREQUIRES_NETWORK_ID`; a 1,100-byte memo ("fails local checks: The memo exceeds the
maximum allowed size."); flag `0x00010000` on an `OfferCancel` `temINVALID_FLAG`; a 2 XRP fee from an account holding
1.000005 XRP `terINSUF_FEE_B`; an `AccountDelete` at 199,999 drops `telINSUF_FEE_P` and at 200,000 (one owner reserve)
applied with `tecTOO_SOON`. Each the same verdict and code from the engine.

**Before BatchV1_1 (O8).** A `Batch` of a secp256k1 account's own two payments on the off network: `temDISABLED` from
both, the engine reading BatchV1_1's absence from that network's `Amendments` object.

**Everything else** agreed as on 8 December: every algorithm's signatures, valid and forged in every way; the `F1`
references; an unpublished key held (U7); the `SetManifest` envelopes, one drop short held (F4); the gates.

## Failures and lessons

- **A row that sends an inner transaction alone carries that inner transaction's ID.** BK10 sent BK1's first inner
  payment alone; xrpld refused it and the engine agreed. The run's last step (`settle()`) looks every refused row up
  by its ID once its `LastLedgerSequence` has passed, and found the inner payment's application inside BK1 (ledger 43),
  so it re-judged BK10 as an applied transaction the engine had refused: a false `MISMATCH`. The submission's own answer
  (`invalidTransaction`, never applied, never charged) is what the comparison is about. Corrected in the record with the
  reason written in it, and `settle()` now skips such IDs. The tx-log names it a resend of BK1.1's bytes.
- **The SDK's tool guards the numbering**: under `--network-id 24199` it refuses to sign a transaction for another
  network or for none; the smoke run caught it before the network did, and those two rows are signed without the
  options.
- **Rules come from the ledger**: the checker gave the engine each network's `Amendments` object, so O8 (`BatchV1_1`
  off) and O5 (`QuantumUOV` off) are `temDISABLED` from the same reading that let Bt1 and BK1 through on the other
  network.
- **Lock time**: the whole session (the engine's red run, the checker's build, both networks, the engine's full test
  suites and binaries) held the shared build lock 8.5 minutes, of a 41-minute wait behind other jobs; the networks ran
  3 minutes (on) and 1 (off).
- **Before the run, the 8 December records were replayed** through the new engine offline (the engine's
  `tests/mempool_drill.rs`): 58 rows as then, 8 fixed, 2 documented, the same split this run measured live.

## The data

| File | What | No secrets because |
|---|---|---|
| `drill-transactions-2026-12-09-mempool-complete.json`, `…-off.json` | every row: intent, signer, algorithms, ID, blob, xrpld's submit answer and final result, ledger, metadata, the engine's answer on both ledgers (reasons, amendments read, every state read), the expected results, the comparison; the mapping; the `Amendments` object; accounts (public parts); BK10's correction | public keys, signatures and blobs only |
| `drill-ledgers-2026-12-09-mempool-complete.json`, `…-off.json` | the validated ledgers that hold them (binary, API v2) | — |
| `logs/2026-12-09-mempool-complete-on.log`, `…-off.log` | the consoles, the build machine's home path replaced by `~` | — |
| [`mempool.sh`](mempool.sh), [`mempool_drill.py`](mempool_drill.py) | the network script and the driver (with the mapping) | the genesis seed is the public `masterpassphrase` seed |
| `../tx-log/` | 118 rows (runs `drill-2026-12-09-mempool-complete`, `drill-2026-12-09-mempool-complete-off`) and 118 screenshots | — |

Raw output (node logs, the redacted configs, the engine checker's stderr, the build session's log) is in
`research/evidence/mempool-drill-2026-12-09/` (git-ignored).

**How to reproduce.** As on 8 December, with the engine's `pq_mempool_check` built from `pq/algorithms` @`b9da35c1`
(`cargo build -p xrpl-node --features pq --example pq_mempool_check`) at `bin/pq_mempool_check_complete`:
`python3 -I mempool_drill.py smoke --ref bin/pq_referee_mempool`, then, under the shared lock,
`NAME=mempool-complete DATE=2026-12-09 CHECK=bin/pq_mempool_check_complete bash mempool.sh on` and the same with `off`.

## What's left

- **The open ledger** (U10) stays out of scope for a mempool without consensus: an account funded, a key published or
  funds received since the newest ledger the engine holds are held until the next one, never refused.
- **The fee cap** stays a local policy at 10 XRP by default (`XRPL_MEMPOOL_MAX_FEE_DROPS=off` makes the mempool agree with
  xrpld on such fees). With the default, a UOV + UOV `SetManifest` envelope is refused above a 10-drop base fee.
- **Not drilled live:** role signatures (`CounterpartySignature` needs the lending setup, and the engine's codec cannot
  decode `SponsorSignature` today: the engine's tests cover both eras with every key type); a multi-signed
  `BatchSigner` (the SDK's tool signs batch signers singly: the engine's tests cover it); load (the fee floor is the base
  load's; a loaded xrpld's escalation is not modelled); signer-list checks (`tefBAD_QUORUM` and the like, preclaim's).
- What the engine does not run is listed in its doc (`mempool-complete-2026-12-09.md` §4, §5): the full template of each
  type, the per-type preflight of the other types and their flag masks, MPT amounts, a delegate's permissions.
