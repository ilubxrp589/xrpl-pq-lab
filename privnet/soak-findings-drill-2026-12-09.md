# The AlphaNet soak's findings, drilled: xrpld and our engine's mempool, live (2026-12-09)

**What this is.** The eight-hour AlphaNet soak ([`../alphanet/soak-2026-12-09.md`](../alphanet/soak-2026-12-09.md)) held
our validator engine's mempool against what AlphaNet did with its real transactions and found four places where they
differed, all in how the mempool decodes a transaction: (1) an `MPTokenIssuanceCreate` with a `MaximumAmount` refused;
(2) a field the engine's codec does not know skipped, so a genuine signature "failed"; (3) rippled 3.5.0's `VaultCreate`
fields undecodable; (4) a `Batch` holding a `PQKeySet` called forged. The engine's branch `pq/algorithms` now handles
each (its log: `docs/post-quantum/soak-findings-2026-12-09.md`): 1 and 4 fixed, 2 and 3 refused as xrpld refuses a field
it does not know. This run checks that the way the mempool drills did: our own transactions of each kind on a private
network of the code AlphaNet runs, each judged by the engine's mempool before it went to xrpld, verdict against verdict.
Nothing was sent to AlphaNet or any public network.

## Results at a glance

| | Result |
|---|---|
| Transactions | **27 rows**: 25 submissions and the 2 inner transactions of a `Batch`. **All 27 as expected** (xrpld's result and the engine's verdict, written in the driver before the run) |
| Compared with the engine | **25** (the inner transactions never travel alone) |
| **Agree** | **23 of 25** |
| Documented differences | **2**, one cause: a field the engine's codec does not know, which xrpld of AlphaNet's code knows and applies (`IssuerEncryptionKey`, F1; the closed-ended `VaultCreate`'s `VaultKind` and dates, V1). The engine refuses each as an xrpld without the field refuses it (`invalidTransaction: Unknown field`), not as a forged signature |
| **Mismatches** | **0** |
| Finding 1 | `MPTokenIssuanceCreate` with `MaximumAmount` 1,000,000, 1,000,000,000,000,000 and 1,234,567, signed with secp256k1, Falcon-512, ML-DSA-44 and a UOV reference: **all applied, all `Valid`** (live on AlphaNet, the engine refused every one); a forged one refused by both |
| Finding 2 | `MPTokenIssuanceSet` with `IssuerEncryptionKey`: applied by xrpld, refused by the engine as **`Unknown field (type 7, field 35)`** (live: "signature verification failed"); its forgery refused by both |
| Finding 3 | `VaultCreate`, closed-ended: applied by xrpld, refused by the engine as **`Unknown field (type 2, field 75)`** (live: "decode failed"); the open-ended control **`Valid`** and applied; the forgery refused by both |
| Finding 4 | a `Batch` holding a UOV `PQKeySet` with its 135-byte `PQKeySignature` and a `SetRegularKey`: **applied, `Valid`** (live: "signature verification failed"), at **46,633 drops**, the floor both computed; the published key then signed a payment; one drop under **`telINSUF_FEE_P`** from both; the `PQKeySignature` missing, by another key, one byte flipped or 134 bytes: **`temINVALID_INNER_BATCH`** from both; the outer signature flipped refused by both |
| Isolation | every socket of every node, before and after, on 127.0.0.1; the shared build lock held for the whole session (the engine's build, the smoke check, the network); every `xrpld` stopped by its PID; nothing left running |

By algorithm (a row counts for each algorithm that signs any part of it; the 25 compared rows):

| Algorithm | Rows | Applied | Refused at submit | `tel`, never applied | Engine `Valid` / `Invalid` / `Held` | Agree | Documented |
|---|---|---|---|---|---|---|---|
| secp256k1 | 20 | 11 | 8 | 1 | 9 / 10 / 1 | 18 | 2 (F1, V1) |
| UOV (`F1` reference, `PQKeySignature`) | 10 | 4 | 5 | 1 | 4 / 5 / 1 | 10 | 0 |
| Falcon-512 | 1 | 1 | 0 | 0 | 1 / 0 / 0 | 1 | 0 |
| ML-DSA-44 (raw 1,312-byte key) | 1 | 1 | 0 | 0 | 1 / 0 / 0 | 1 | 0 |

## Setup

| | |
|---|---|
| Server | XRPLF `xrpld`, `xrplf/alphanet-uov-falcon` @`8b755aec22` ("AUF"), `xrpld version 0.0.0-dev+8b755ae`, sha256 `e9f62ece…`: the binary of 8 December, not rebuilt |
| Engine | `pq/algorithms` @`d7286d7e` (the findings' code), the example `pq_mempool_check`, debug build, feature `pq`, sha256 `c91f670b8ad43c75…2113`; the build copy checked against the commit before the build. Run with `--profile alphanet` and its default fee cap (10 XRP) |
| The Batch builder | the engine's `examples/pq_batch_pq_key_set.rs` (`pq/algorithms` @`900ca9ef`; sha256 `7c4f9a363effc37b…cd4e`): our SDK's drill tool signs a `PQKeySet` only at the top level (its proof (b) sets the sender's `SigningPubKey` before it makes the `PQKeySignature`, and an inner transaction carries an empty one). Before each run the SDK decoded its `Batch` and wrote back the same bytes and ID, and verified its outer signature |
| SDK | `pq_referee` of 8 December (`pq/algorithms` @`f5244e2`, `--features pq,falcon`, sha256 `f52570b1…4bcd`), every command with `--profile alphanet --network-id 24199`; it writes `MaximumAmount` base 10 as rippled does |
| Network | the mempool drill's "on" network (`soak-findings.sh`, from `mempool.sh`): three validators on 127.0.0.1 (peer 15911-15913, admin JSON-RPC 15921-15923, admin WebSocket 15931-15933), `[peer_private] 1`, network 24199, `--quorum 2`, UOV validator tokens from the SDK's `uov-validator-token`. In genesis: Quantum, QuantumUOV, QuantumFalcon, OnChainManifests, BatchV1_1 (as before) and **MPTokensV1, SingleAssetVault, LendingProtocol, LendingProtocolV1_1, ConfidentialTransfer** (for the rows' types; all `Supported::Yes` in AUF); the build's default fixes; recorded in `notes.amendments_object` (13 amendments) |
| When | 2026-12-09 10:23-10:24 UTC (ledgers 5-19; the network formed at ledger 4) |
| Fees | base 10 drops, reserve 1 XRP + 0.2 XRP per object; 20 drops per transaction except the `PQKeySet` and `Batch` fees |
| Keys | all throwaway, made during the run; seeds and tokens stayed on the build machine (mode 700); no record holds one |

**Method**, as in the mempool drills: every transaction built with `Sequence` from the open ledger and `NetworkID` 24199
(`LastLedgerSequence` 15 ahead; 60 for the `Batch`es, built when sent); **checked by the engine's mempool**
(`pq_mempool_check`: the newest validated ledger, and xrpld's open ledger for the record) **before** it went to xrpld; then
`submit` to n1 and `tx` until it was in a validated ledger or could not be. The checker reads the network's state and its
`Amendments` object over n1's admin JSON-RPC.

**The driver** ([`soak_findings_drill.py`](soak_findings_drill.py)) reuses the mempool drill's plumbing
([`mempool_drill.py`](mempool_drill.py): the SDK tool, the checker, `submit`, `settle`, the record, the mapping) and adds
the rows below and one documented class. Every row's expected xrpld result and engine verdict (with the start of its
reason) is in the driver, written before the run; the record carries the driver's sha256 (`driver_sha256`).
[`soak-findings.sh`](soak-findings.sh) is `mempool.sh`'s network with the five more amendments.

## The mapping, written before the run

The mempool drill's mapping (version 2, [`mempool-drill-2026-12-09.md`](mempool-drill-2026-12-09.md)), and one class:

| xrpld's answer | The engine verdict that agrees |
|---|---|
| applied (`tesSUCCESS`, `tec`) or queued | `Valid` |
| `invalidTransaction` at ingress | `Invalid` |
| `tem…` or `tef…` | `Invalid`, with the same code when the engine names one |
| `ter…` or `tel…` | `Held`, with the same code |
| **documented**: accepted, carrying a field the engine's codec does not know (one rippled 3.5.0 and AUF have) | `Invalid` ("invalidTransaction: Unknown field (type T, field F)"): refused as an xrpld without the field refuses it, before any signature; the codec is behind |

## The transactions

Engine verdicts on the newest validated ledger at the moment of submission; "Open ledger" is the same check on xrpld's
open ledger. IDs shortened; every full ID, blob, submit answer, metadata and both engine answers (with the state they
read) are in `drill-transactions-2026-12-09-soak-findings.json`. "Live" is what the engine said about the same kind of
transaction on AlphaNet during the soak (`38bb3f31`'s mempool).

| # | Intent | Signed by | ID | xrpld at submit | xrpld final | Ledger | Engine (validated ledger) | Open ledger | Comparison |
|---|---|---|---|---|---|---|---|---|---|
| A1 | fund S (secp256k1) with 1000 XRP | secp256k1 (genesis), our SDK | `9261C87F3BAF3809…` | tesSUCCESS | tesSUCCESS | 5 | Valid | Valid | agree |
| A2 | fund FA (Falcon-512) with 1000 XRP | secp256k1 (genesis), our SDK | `81A17A5A7A481370…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A3 | fund DA (ML-DSA-44) with 1000 XRP | secp256k1 (genesis), our SDK | `F093428AFFA16E32…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| A4 | fund UA (UOV) with 1000 XRP | secp256k1 (genesis), our SDK | `0818B75BBF239437…` | tesSUCCESS | tesSUCCESS | 6 | Valid | Valid | agree |
| P1 | `PQKeySet` (242) proof (a): UA publishes its UOV key, 46,603 drops | UOV, its own F1 reference | `F962E32A0FC5E8B9…` | tesSUCCESS | tesSUCCESS | 7 | Valid | Valid | agree |
| M1 | `MPTokenIssuanceCreate`, `MaximumAmount` 1,000,000 (7 digits). Live: "encode_for_signing failed" | secp256k1 | `47D6399C47C742F7…` | tesSUCCESS | tesSUCCESS | 8 | Valid | Valid | agree |
| M2 | the same, `MaximumAmount` 1,000,000,000,000,000 (16 digits). Live: "signature verification failed" | secp256k1 | `B4FDE8433A4FBA3A…` | tesSUCCESS | tesSUCCESS | 9 | Valid | Valid | agree |
| M3 | the same, 16 digits | Falcon-512, our SDK `falcon-sign` | `5F3A54FBC4721AAD…` | tesSUCCESS | tesSUCCESS | 10 | Valid | Valid | agree |
| M4 | the same, 1,000,000 | ML-DSA-44 raw, our SDK `sign` | `215C32B2ABD60B62…` | tesSUCCESS | tesSUCCESS | 11 | Valid | Valid | agree |
| M5 | the same, 1,234,567 | UOV F1 (master key) | `644BF79E9B7759F3…` | tesSUCCESS | tesSUCCESS | 12 | Valid | Valid | agree |
| M6 | forgery: an `MPTokenIssuanceCreate` with `MaximumAmount` 1,000,000, one signature byte flipped | secp256k1, forged | `1722B9CC78BEF350…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| F0 | `MPTokenIssuanceCreate` that can hold confidential balances (flag 0x80) | secp256k1 | `D2D20892FCC508A0…` | tesSUCCESS | tesSUCCESS | 13 | Valid | Valid | agree |
| F2 | forgery: F1 with one signature byte flipped | secp256k1, forged | `17DCE8856B267882…` | invalidTransaction | never in a ledger | — | Invalid: invalidTransaction: Unknown field (type 7, field 35) | Invalid | agree |
| F1 | `MPTokenIssuanceSet` setting `IssuerEncryptionKey` (S's 33-byte public key) on F0's issuance. Live: "signature verification failed" | secp256k1 | `57A85D7470C56120…` | tesSUCCESS | tesSUCCESS | 14 | Invalid: invalidTransaction: Unknown field (type 7, field 35) | Invalid | **documented**: a field the engine's codec does not know |
| V2 | `VaultCreate` (XRP, open-ended, none of the new fields): the control | secp256k1 | `7B87659D7E80A4AE…` | tesSUCCESS | tesSUCCESS | 15 | Valid | Valid | agree |
| V3 | forgery: V1 with one signature byte flipped | secp256k1, forged | `B160D65A54F4E440…` | invalidTransaction | never in a ledger | — | Invalid: invalidTransaction: Unknown field (type 2, field 75) | Invalid | agree |
| V1 | `VaultCreate` (XRP), closed-ended: `VaultKind` 1, `SubscriptionDate` 10 minutes ahead, `RedemptionDate` an hour after it. Live: "decode failed" | secp256k1 | `B8040384423CCB5E…` | tesSUCCESS | tesSUCCESS | 16 | Invalid: invalidTransaction: Unknown field (type 2, field 75) | Invalid | **documented**: a field the engine's codec does not know |
| B2 | `Batch` (`PQKeySet` + `SetRegularKey`) at 46,632 drops, one under 10 + 10 + (10 + 46,593) + 10 | secp256k1; inner `PQKeySignature` (UOV) | `0909AC672F8FDD80…` | telINSUF_FEE_P | never in a ledger | — | Held: telINSUF_FEE_P: Fee insufficient. | Held | agree |
| B3 | `Batch` whose inner `PQKeySet` carries no `PQKeySignature` | secp256k1 | `9FBB8C5057887146…` | temINVALID_INNER_BATCH | never in a ledger | — | Invalid: temINVALID_INNER_BATCH | Invalid | agree |
| B4 | `Batch` whose inner `PQKeySignature` is made by another UOV key | secp256k1; inner `PQKeySignature` (UOV, another key) | `44AC41A8FF41444F…` | temINVALID_INNER_BATCH | never in a ledger | — | Invalid: temINVALID_INNER_BATCH | Invalid | agree |
| B5 | forgery: the inner `PQKeySignature` with one byte flipped, the outer signed over it | secp256k1; inner `PQKeySignature` forged | `BAB8122BA5314D17…` | temINVALID_INNER_BATCH | never in a ledger | — | Invalid: temINVALID_INNER_BATCH | Invalid | agree |
| B6 | the inner `PQKeySignature` cut to 134 bytes, the outer signed over it | secp256k1; inner `PQKeySignature` 134 bytes | `F515F1E97523790A…` | temINVALID_INNER_BATCH | never in a ledger | — | Invalid: temINVALID_INNER_BATCH | Invalid | agree |
| B7 | forgery: B1 with one byte of its outer signature flipped | secp256k1, forged | `EF54399B6CFBCCB6…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed | Invalid | agree |
| B1 | `Batch` (all or nothing) by S: a `PQKeySet` publishing UOV key K with its 135-byte `PQKeySignature`, and a `SetRegularKey` (S's regular key = K's account); 46,633 drops. Live: "signature verification failed" | secp256k1; inner `PQKeySignature` (UOV) | `4F83AC951EB915F8…` | tesSUCCESS | tesSUCCESS | 18 | Valid | Valid | agree |
| B1.1 | inner: S publishes UOV key K (`PQKeySet` 242, `PQKeySignature`) | none (the Batch's signers) | `7C64EFBEE729057D…` | (inside B1) | tesSUCCESS | 18 | — | — | n/a (inner) |
| B1.2 | inner: S's regular key becomes K's account (`SetRegularKey`) | none (the Batch's signers) | `30929C494978AB88…` | (inside B1) | tesSUCCESS | 18 | — | — | n/a (inner) |
| B8 | Payment (1 XRP) from S signed by K's F1 reference as S's regular key: the key B1 published signs | UOV F1 (regular key) | `D78C900CE1D5230E…` | tesSUCCESS | tesSUCCESS | 19 | Valid | Valid | agree |

## What each group showed

**Finding 1 (M1-M6).** The soak's 50 refusals came in two faces: an odd number of digits could not be written back as
hex at all, and 16 digits were written back as another number. Both faces, with every key type (secp256k1, Falcon-512,
ML-DSA-44 and a UOV reference), were applied by xrpld and are now `Valid`: the engine checks the signature over the
transaction's own bytes. A flipped signature byte is still a forgery to both.

**Finding 2 (F0-F2).** AUF knows `IssuerEncryptionKey` and set it (ConfidentialTransfer, an issuance created with
`tfMPTCanHoldConfidentialBalance`). The engine's codec does not know it; the engine now refuses the transaction for the
field, before any signature, with xrpld's words for a field it does not know, instead of calling the genuine signature
forged. That is still a disagreement, and it is documented as one: it goes away when the engine builds with a codec that
knows rippled 3.5.0's fields. F2, the same transaction forged, shows the order: xrpld refuses the signature, the engine
the field, both refuse.

**Finding 3 (V1-V3).** The same for `VaultCreate`'s `VaultKind`, `SubscriptionDate` and `RedemptionDate` (SingleAssetVault,
LendingProtocolV1_1): applied by AUF, refused by the engine at the first field it cannot read (`SubscriptionDate`, UInt32
75), where it used to stop at `VaultKind` with "decode failed". The open-ended `VaultCreate` without them (V2) shows the
type itself is fine.

**Finding 4 (B1-B8).** The transaction AlphaNet's users sent five times during the soak, our own: a `Batch` from a
secp256k1 account holding a `PQKeySet` (a 46,593-byte UOV key form, a 135-byte `PQKeySignature` over `SMT\0`, the inner
fields and the account) and a `SetRegularKey`. AUF applied it and the engine said `Valid`; the key it published then
signed a payment for the account (B8). Every way the inner proof can be wrong was refused by both with the same code,
`temINVALID_INNER_BATCH`: AUF runs the inner `PQKeySet`'s preflight and `PQKeySignature` check inside the `Batch`'s
preflight, and so does the engine now. The fee floor, which counts the inner key's bytes, is the same in both: one drop
under is `telINSUF_FEE_P` from both. AUF's `PQKeySet` takes UOV key forms only, so UOV is the one key type an inner
`PQKeySet` can publish there; the engine's tests cover the quantum profile's ML-DSA-44 form the same way.

## Failures and lessons

- **The SDK's tool cannot make an inner `PQKeySet`'s proof.** Its `uov-pqkeyset-b` sets the sender's `SigningPubKey`
  before it signs the `PQKeySignature`, which is right for a top-level transaction and wrong for an inner one (an inner
  transaction's `SigningPubKey` is empty and is part of what the proof signs). The `Batch` was built by the engine's
  example instead, and the SDK checked it by decoding it back to the same bytes and verifying the outer signature.
- **A label was wrong in the record.** The driver passed the mempool drill's default label to `submit()`, so B1-B7 were
  recorded as "signed by our SDK"; they were built by the engine's example. Corrected in the record after the run
  (`notes.corrected_after_the_run`); the driver is kept as it ran, so its sha256 in the record still matches.
- **The engine's amendment guard spoke.** The checker's stderr has one line from the engine's amendment guard listing
  ConfidentialTransfer and the post-quantum amendments as "enabled on mainnet, not built by the engine": the guard's
  words for a ledger enabling amendments the engine does not implement, here the private network's. It changed no
  verdict.
- **Lock time**: one session, 5 minutes from the engine's build to the last `xrpld` stopped; the network ran 4 minutes.

## The data

| File | What | No secrets because |
|---|---|---|
| `drill-transactions-2026-12-09-soak-findings.json` | every row: intent, signer, algorithms, ID, blob, xrpld's submit answer and final result, ledger, metadata, the engine's answer on both ledgers (reasons, amendments read, every state read), the expected results, the comparison; the mapping; the `Amendments` object; the binaries' and the driver's sha256; accounts (public parts); the label correction | public keys, signatures and blobs only |
| `drill-ledgers-2026-12-09-soak-findings.json` | the validated ledgers that hold them (binary, API v2) | — |
| `logs/2026-12-09-soak-findings.log` | the console, the build machine's home path replaced by `~` | — |
| [`soak-findings.sh`](soak-findings.sh), [`soak_findings_drill.py`](soak_findings_drill.py) | the network script and the driver (with every expected result) | the genesis seed is the public `masterpassphrase` seed |
| `../tx-log/` | 27 rows (run `drill-2026-12-09-soak-findings`) and 27 screenshots | — |

Raw output (node logs, the redacted config, the engine checker's stderr, sockets, the build sessions' logs, and the
engine's attempt at the SDK's 0.9.0 codec as a patch) is in `research/evidence/soak-findings-drill-2026-12-09/`
(git-ignored).

**How to reproduce.** With the engine's `pq_mempool_check` and `pq_batch_pq_key_set` built from `pq/algorithms`
(`cargo build -p xrpl-node --features pq --example pq_mempool_check --example pq_batch_pq_key_set`) at
`bin/pq_mempool_check_soakf` and `bin/pq_batch_pq_key_set`: `python3 -I soak_findings_drill.py smoke --ref
bin/pq_referee_mempool --batch bin/pq_batch_pq_key_set`, then, under the shared lock, `DATE=2026-12-09 bash
soak-findings.sh`.

## What's left

- **Findings 2 and 3** stay documented differences until the engine builds with a codec that knows rippled 3.5.0's
  fields. The engine's log assesses the switch to the SDK's 0.9.0 core and why it was not done here (84 of today's
  passing tests fail with it, in the ledger engine among them).
- **On mainnet** (the engine's `main` builds the same codec): finding 1 matters today (`MPTokensV1` is enabled), 2 and 3
  from the day such fields appear; the engine's log has the note for its owner.
- Not drilled: a `Batch` holding a `SetManifest` (refused as an inner transaction by both, by the engine's tests);
  `IssuerEncryptionKey`'s rotation (ConfidentialMPTKeyRotation, not needed for a first key).
