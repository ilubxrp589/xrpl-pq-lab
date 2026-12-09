# Three items the SDK's 0.9.0 merge left open, closed against `xrpld` (2026-12-09)

**What this is.** The SDK's post-quantum branch (`pq/algorithms`) took in the 0.9.0 release this morning ([`sdk-090-merge-2026-12-09.md`](sdk-090-merge-2026-12-09.md)). That run left three questions open, and this run answers each against a standalone `xrpld`:

1. **A `Batch`'s inner transactions and `NetworkID`.** The SDK's `autofill` put the network's `NetworkID` on the outer `Batch` only; the end-to-end test had set it on the inner transactions by hand for AlphaNet (network 24100). Does `xrpld` require it there?
2. **Weak Ed25519 signing keys.** `rippled` 3.5.0 refuses a transaction signed with a weak Ed25519 key once `fixCleanup3_5_0` is enabled. 0.9.0 checked that rule offline only.
3. **A `LoanSet`'s `CounterpartySignature` in the old form.** The same `fixCleanup3_5_0` rule that refuses an empty `SigningPubKey` beside the `Signers` of a `BatchSigner` covers a `CounterpartySignature`. A live `LoanSet` needs a vault and a loan broker first, so the merge run did not test it.

Line numbers are XRPLF's files at `xrplf/quantum` @`ab285170bf` (Q) and `xrplf/alphanet-uov-falcon` @`8b755aec22` (AUF).

## What the code says (read before the run)

**1. `NetworkID` on inner transactions: required wherever the outer one is.** `Batch::preflight` runs the whole `preflight` on each inner transaction, with `TapBatch` (Q `Batch.cpp:454-463`, AUF `:400-409`). Any result other than `tesSUCCESS` refuses the batch with `temINVALID_INNER_BATCH` (Q `:463`, AUF `:409`). `preflight` is `Transactor::invokePreflight`, which starts with `preflight1` (Q `Transactor.h:727`), and `preflight1` starts with `preflight0` (Q `Transactor.cpp:306`, AUF `:256`). `preflight0` applies the network rule to every transaction that is not a pseudo-transaction (Q and AUF `Transactor.cpp:77-99`), and an inner transaction is not one:

- on a network whose ID is 1024 or less, any `NetworkID` is `telNETWORK_ID_MAKES_TX_NON_CANONICAL` (`:82-88`);
- above 1024, none is `telREQUIRES_NETWORK_ID` (`:93-94`), and another network's is `telWRONG_NETWORK` (`:96-97`).

Nothing in `preflight0` exempts `TapBatch` or `tfInnerBatchTxn`. So on AlphaNet's 24100 each inner transaction must carry 24100, exactly as the outer one must, and on mainnet, Testnet or Devnet neither may carry one. The SDK's fix: `autofill` (and `autofill_batch` on its own) gives each inner transaction without a `NetworkID` the outer transaction's when that is above 1024, and none otherwise. It keeps an inner transaction's own `NetworkID` as it is.

**2. Weak Ed25519 keys.** `preflightCheckSigningKeys` (Q `Transactor.cpp:126-177`, from `preflight1`) refuses a `SigningPubKey` that `isWeakEd25519Key` calls weak, with `temBAD_SIGNATURE` once `fixCleanup3_5_0` is enabled (`:149-153`), and the same for each `Signers` entry (`:168-172`). `isWeakEd25519Key` (Q `PublicKey.cpp:97-122`) matches the ten small-order encodings of `kEd25519SmallOrderPoints` and any `y` that is not reduced (`y ≥ 2^255 − 19`). Without the amendment, nothing else looks at the key. `xrpld`'s Ed25519 check is ed25519-donna's `ed25519_sign_open` (`Ed25519Algorithm.cpp:46-56`), which tests R = S·B − h·A and nothing about A's order. For A = the identity point, h·A is the identity, so R = the base point's encoding and S = 1 verify for every message. Anyone can make that signature, with no secret key. The same holds for the identity written with `y = p + 1` (`EDEE FF…FF 7F`), which donna reduces to `y = 1`.

What 0.9.0 does (commit `5b4f855`): `ed25519::is_weak_public_key` is `isWeakEd25519Key`; `ed25519::verify`, and so `verify_transaction`, refuses a weak key; a key derived from a seed or a secret key is never weak. It did not refuse to sign. A `SigningKey` of one's own that reports a weak key (a remote signer, a hardware key) was signed for by the synchronous `sign_transaction` without a check; only the asynchronous paths verify the signature they get back. This run adds the refusal: every signing path refuses a weak Ed25519 public key (`SigningKeyFailed`). That covers single, multi, `Batch`, sponsor, counterparty, payment-channel claim and manifest signing, sync and async.

**3. `CounterpartySignature`.** `LoanSet::preflight` checks a `CounterpartySignature` with `preflightCheckSigningKeys` as an inner signature object (Q `LoanSet.cpp:102-106`). Under `fixCleanup3_5_0` that refuses a present but empty `SigningPubKey` beside its `Signers` (`Transactor.cpp:135-140`), `temBAD_SIGNATURE`. The SDK's `loan::add_counterparty_signers` writes no `SigningPubKey` there. A loan needs `SingleAssetVault`, `MPTokensV1` and `LendingProtocol` (`checkLendingProtocolDependencies`, `LendingHelpers.cpp:225-237`). Without `LendingProtocolV1_1` a broker may lend from an open-ended vault, so no subscription dates are needed.

## Expected (written before the run, 2026-12-09 06:24 UTC)

Five runs, each a standalone `xrpld` (`-a --start`) on 127.0.0.1 only, on the build machine, under the shared build lock. Each is stopped by its PID afterwards, and its log is at debug level so each refusal's reason is in its own words:

| Run | `xrpld` | Config | Network | Tests |
|---|---|---|---|---|
| `net1025` | Q `ab285170bf` | [`xrpld-fix350-net1025.cfg`](xrpld-fix350-net1025.cfg): `xrpld-fix350.cfg` with `[network_id] 1025` | 1025 | the inner-`NetworkID` test, and the merge's multi-signed `BatchSigner` test, now without the `NetworkID` set by hand |
| `net1024` | the same | [`xrpld-fix350-net1024.cfg`](xrpld-fix350-net1024.cfg): `[network_id] 1024` | 1024 | the inner-`NetworkID` test |
| `alphanet` | AUF `8b755aec22` | [`xrpld-alphanet.cfg`](xrpld-alphanet.cfg) | 24100 | the two `Batch` tests, as `net1025` |
| `lending` | Q | [`xrpld-fix350-lending.cfg`](xrpld-fix350-lending.cfg): `xrpld-fix350.cfg` plus `MPTokensV1`, `SingleAssetVault`, `LendingProtocol` | 0 | the inner-`NetworkID` test, the weak-key test, the `LoanSet` test |
| `lending-off` (control) | Q | [`xrpld-fix350-lending-off.cfg`](xrpld-fix350-lending-off.cfg): the same without `fixCleanup3_5_0` | 0 | the weak-key test, the `LoanSet` test |

The base fee is 10 drops on each.

### 1. Inner transactions and `NetworkID`

Two funded secp256k1 accounts pay each other in a `Batch` (all or nothing); the second approves it with a `BatchSigner`.

| Row | `net1025`, `alphanet` (above 1024) | `net1024`, `lending` (1024 or less) |
|---|---|---|
| the batch as `autofill` fills it | `NetworkID` N on the outer and on both inner transactions (asserted before signing); `Fee` 50 (10 × (2 + 2 inner + 1 signer)); **`tesSUCCESS`**, both payments applied | no `NetworkID` anywhere (asserted); **`tesSUCCESS`** |
| the same kind of batch, the inner `NetworkID` taken out before signing (outer keeps N) | **`temINVALID_INNER_BATCH`**, in no ledger; inside, `telREQUIRES_NETWORK_ID` | — |
| the inner `NetworkID` N + 1 (another network's) | **`temINVALID_INNER_BATCH`**, in no ledger; inside, `telWRONG_NETWORK` | — |
| both inner transactions carrying the network's own ID (0 or 1024; the outer has none) | — | **`temINVALID_INNER_BATCH`**, in no ledger; inside, `telNETWORK_ID_MAKES_TX_NON_CANONICAL` |

"Inside" is the inner transaction's own result, which `xrpld` logs at debug level (`inner txn preflight failed: <its message>`, `Batch.cpp:458-462`). The merge's multi-signed `BatchSigner` test on `net1025` and `alphanet`, with the inner `NetworkID` now from `autofill` (asserted), should give what it gave at 05:46. Every kind of member is `tesSUCCESS`. The old form is `temBAD_SIGNATURE` on `net1025` (`fixCleanup3_5_0` on), then the SDK's form is `tesSUCCESS`; on `alphanet`, which has no such amendment, the old form is `tesSUCCESS`.

### 2. Weak Ed25519 keys

The SDK refuses to sign with either key (single and multi: `SigningKeyFailed`, "weak Ed25519"). Its `verify_transaction` refuses each transaction below. So each is built by hand: the key, and the signature R = the base point, S = 1.

| Row | `lending` (`fixCleanup3_5_0` on) | `lending-off` |
|---|---|---|
| genesis funds the account whose master key is the identity point (`ED01 00…00`), and the one of `EDEE FF…FF 7F` | `tesSUCCESS` | `tesSUCCESS` |
| a 1 XRP payment from the identity account, signed as above | **`temBAD_SIGNATURE`**, in no ledger ("weak Ed25519 signing key") | **`tesSUCCESS`** |
| the same from the `EDEE…7F` account | **`temBAD_SIGNATURE`**, in no ledger | **`tesSUCCESS`** |
| a secp256k1 account whose signer list's one member is the identity account (quorum 1): its funding and `SignerListSet` | `tesSUCCESS` | `tesSUCCESS` |
| a 1 XRP payment from it, multi-signed by that member as above (`Fee` 20) | **`temBAD_SIGNATURE`**, in no ledger ("weak Ed25519 multi-sig signing key") | **`tesSUCCESS`** |

### 3. `LoanSet`, multi-signed `CounterpartySignature`

The broker's owner (secp256k1) signs through its signer list: a secp256k1 and an ML-DSA-44 member, quorum 2. The borrower is Ed25519.

| Row | `lending` | `lending-off` |
|---|---|---|
| fundings, `SignerListSet`, `VaultCreate` (XRP, open ended), `VaultDeposit` (50 XRP), `LoanBrokerSet` | `tesSUCCESS` each | the same |
| `LoanSet` for 10 XRP as the SDK writes it (no `SigningPubKey` in the `CounterpartySignature`); `Fee` 30 from `autofill` (10 × (1 + 2 signers)) | **`tesSUCCESS`** | **`tesSUCCESS`** |
| the same kind of `LoanSet` with `SigningPubKey: ""` beside the `Signers` | **`temBAD_SIGNATURE`**, in no ledger ("empty SigningPubKey in inner signature") | **`tesSUCCESS`** |
| the same `LoanSet` as the SDK writes it, right after the refusal | `tesSUCCESS` | — |

If any `LoanSet` precondition we have not met shows up (a `tec` from the vault or broker), the setup is fixed and the run repeated, as long as that takes under an hour. Otherwise this item stops here with what it would take.

## Results (2026-12-09, 06:35–06:38 UTC)

Every expectation above held: **89 submissions, every one as expected** (78 applied, 11 refused), each in the [transaction log](../tx-log/README.md) with its screenshot.

| Run | `xrpld` (sha256) | Network | Amendments enabled (`feature`) | Tests | Submissions |
|---|---|---|---|---|---|
| [`sdk-e2e-net1025-ab28517-2026-12-09-013505`](sdk-e2e-net1025-ab28517-2026-12-09-013505.json) | `0.0.0-dev+ab28517` (`b0645892…12a6f`) | 1025 | `BatchV1_1`, `OnChainManifests`, `Quantum`, `Sponsor`, `WitnessSeparation`, `fixBatchV1_2`, `fixCleanup3_1_3`, `fixCleanup3_4_0`, **`fixCleanup3_5_0`**, `fixRemoveNFTokenAutoTrustLine` | 2 of 2 | 24 (21 applied, 3 refused) |
| [`sdk-e2e-net1024-ab28517-2026-12-09-013554`](sdk-e2e-net1024-ab28517-2026-12-09-013554.json) | the same | 1024 | the same | 1 of 1 | 4 (3, 1) |
| [`sdk-e2e-alphanet-8b755ae-2026-12-09-013606`](sdk-e2e-alphanet-8b755ae-2026-12-09-013606.json) | `0.0.0-dev+8b755ae` (`e9f62ece…ff05f`) | 24100 | `BatchV1_1`, `OnChainManifests`, `Quantum`, `QuantumFalcon`, `QuantumUOV`, `fixBatchV1_2`, `fixCleanup3_1_3`, `fixRemoveNFTokenAutoTrustLine` | 2 of 2 | 26 (24, 2) |
| [`sdk-e2e-lending-ab28517-2026-12-09-013701`](sdk-e2e-lending-ab28517-2026-12-09-013701.json) | `ab28517` | 0 | as `net1025`, plus `LendingProtocol`, `MPTokensV1`, `SingleAssetVault` | 3 of 3 | 20 (15, 5) |
| [`sdk-e2e-lending-off-ab28517-2026-12-09-013738`](sdk-e2e-lending-off-ab28517-2026-12-09-013738.json) (control) | `ab28517` | 0 | the same without `fixCleanup3_5_0` | 2 of 2 | 15 (15, 0) |

### 1. Inner transactions and `NetworkID`: `xrpld` requires it

| Row | Expected | `net1025` | `alphanet` (24100) | `net1024` | `lending` (0) |
|---|---|---|---|---|---|
| the batch as `autofill` fills it | `tesSUCCESS` | inner `NetworkID` 1025, 1025: **`tesSUCCESS`** (ledger 9) | 24100, 24100: **`tesSUCCESS`** (9) | none: **`tesSUCCESS`** (9) | none: **`tesSUCCESS`** (9) |
| inner `NetworkID` taken out | `temINVALID_INNER_BATCH` | **`temINVALID_INNER_BATCH`**; inside: "…must include a correct NetworkID field." (`telREQUIRES_NETWORK_ID`) | the same | — | — |
| inner `NetworkID` N + 1 | `temINVALID_INNER_BATCH` | **`temINVALID_INNER_BATCH`**; inside: "Transaction specifies a Network ID that differs from that of the local node." (`telWRONG_NETWORK`) | the same | — | — |
| inner `NetworkID` = the network's own (1024, 0) | `temINVALID_INNER_BATCH` | — | — | **`temINVALID_INNER_BATCH`**; inside: "…must NOT include a NetworkID field." (`telNETWORK_ID_MAKES_TX_NON_CANONICAL`) | the same |

"Inside" is `xrpld`'s own debug line for the inner transaction (`BatchTrace[<batch ID>]: inner txn preflight failed: <message> txID: <inner ID>`, `Batch.cpp:459-462`), kept in `reasons-<record>.txt` beside each record; the messages are `TER.cpp:159-161`. Each applied batch paid 50 drops, and both of its inner payments were applied too: the next batch `autofill` filled took the outer account's sequence 6 and the other account's 7, after 4 and 5 (outer) and 6 (other) in the applied one. Under all or nothing, a refused inner payment would have left those sequences unused. Each refused batch is in no ledger (`tx` over every ledger of the run). The two refused batches of a run used the same sequences, so nothing of them was applied. AlphaNet's code logged each of its two refusals eight times, at the submission and then at each of the next seven open ledgers, the same reason every time; `ab285170bf` logged each once.

The merge's multi-signed `BatchSigner` test, now with the inner `NetworkID` from `autofill` (asserted) and no longer set by hand, gave what it gave at 05:46. On `net1025`: secp256k1, Ed25519, ML-DSA-44 by key and ML-DSA-44 by `F1` members, each `tesSUCCESS` (ledgers 32, 41, 50, 58); the old form `temBAD_SIGNATURE` (inside: "empty SigningPubKey in inner signature"), then the SDK's form `tesSUCCESS` (61). On `alphanet`: the same with UOV by `F1` and Falcon-512, each `tesSUCCESS`, and the old form `tesSUCCESS` (no `fixCleanup3_5_0` in that code).

So `xrpld` checks an inner transaction's `NetworkID` exactly as an outer one's, on both codes. Before this fix the SDK's `autofill` left it out, so every network above 1024 (AlphaNet among them) refused a batch it filled, unless the caller added the inner `NetworkID` by hand. The released 0.9.0 has the same gap.

### 2. Weak Ed25519 keys

| Row | Expected (`lending` / `lending-off`) | `lending` (`fixCleanup3_5_0` on) | `lending-off` |
|---|---|---|---|
| the SDK signing with the identity key, with `EDEE…7F`, and multi-signing with the identity key | refused | `SigningKeyFailed` ("its public key is a weak Ed25519 key …"), each | the same |
| the SDK's `verify_transaction` of each hand-built transaction | refused | `false`, each | the same |
| payment from the identity account (`r3rAk2rb…`, key `ED01 00…00`) | `temBAD_SIGNATURE` / `tesSUCCESS` | **`temBAD_SIGNATURE`**, in no ledger; inside: "weak Ed25519 signing key" | **`tesSUCCESS`** (ledger 29) |
| payment from the `EDEE FF…FF 7F` account (`rHCBtBQB…`) | the same | **`temBAD_SIGNATURE`**; "weak Ed25519 signing key" | **`tesSUCCESS`** (35) |
| payment multi-signed by the identity account as the one signer-list member | the same | **`temBAD_SIGNATURE`**; "weak Ed25519 multi-sig signing key" | **`tesSUCCESS`** (44) |

The signature was the same 64 bytes every time: R = the base point (`5866…66`), S = 1. No secret key exists behind it. Without the amendment `xrpld` applied all three, from two different accounts and as a signer-list member: anyone, holding no key at all, can spend from such an account or sign as such a member. With it, all three are refused before any signature check. The key types read in the log: `ed25519 (weak: a small-order point)` and `ed25519 (weak: y not reduced)`.

### 3. `LoanSet` with a multi-signed `CounterpartySignature`

| Row | Expected | `lending` | `lending-off` |
|---|---|---|---|
| fundings, `SignerListSet`, `VaultCreate` (XRP), `VaultDeposit` (50 XRP), `LoanBrokerSet` | `tesSUCCESS` | `tesSUCCESS` each (ledgers 13–27) | the same (4–18) |
| `LoanSet` for 10 XRP as the SDK writes it; `Fee` 30 from `autofill` | `tesSUCCESS` | **`tesSUCCESS`** (30), `Fee` 30 | **`tesSUCCESS`** (20), `Fee` 30 |
| the same kind of `LoanSet` with `SigningPubKey: ""` beside the `Signers` | `temBAD_SIGNATURE` / `tesSUCCESS` | **`temBAD_SIGNATURE`**, in no ledger; inside: "empty SigningPubKey in inner signature" | **`tesSUCCESS`** (23) |
| the same `LoanSet` as the SDK writes it, after the refusal | `tesSUCCESS` | **`tesSUCCESS`** (32) | — |

The setup took four transactions and no waiting (no `LendingProtocolV1_1`, so the vault is open ended), well under the hour budgeted. The counterparty signed under `SigningRules::Current` (`fixCleanup3_4_0` on); its two members were a secp256k1 key and an ML-DSA-44 key, so a post-quantum member co-signed a loan too. The refused and the applied `LoanSet` of the `lending` run carry the same members' signatures; only the empty `SigningPubKey` differs, so the amendment alone decided.

### The evidence

- the five records above (`XRPL_PQ_RECORD`; hex strings of 4,096 digits or more kept once in `hex_blobs`), each with every submission, its expected and actual results, the `ledger_entry` answers and the checks;
- beside each, `sockets-<record>.txt`: the one 127.0.0.1:15905 listener before and after the tests (and `network_id`), and `reasons-<record>.txt`: `xrpld`'s debug lines for each refusal (empty for the control, which refused nothing);
- the configs: [`xrpld-fix350-net1025.cfg`](xrpld-fix350-net1025.cfg), [`xrpld-fix350-net1024.cfg`](xrpld-fix350-net1024.cfg), [`xrpld-fix350-lending.cfg`](xrpld-fix350-lending.cfg), [`xrpld-fix350-lending-off.cfg`](xrpld-fix350-lending-off.cfg) and the existing [`xrpld-alphanet.cfg`](xrpld-alphanet.cfg);
- the expectations above as written before the runs (sha256 `3fd310e3ebbea858…`, written 06:25:44 UTC), kept with their time beside the records on the build machine;
- 89 rows in [`../tx-log/`](../tx-log/README.md), each with its screenshot (`tx-log/screenshots/sdk-e2e-*-2026-12-09-01*`). The log's reader now marks a weak Ed25519 key and reads a `LoanSet`'s `CounterpartySignature` (and a vault's `Asset`, which it could not parse before); no earlier row changed.

Each `xrpld` listened on 127.0.0.1:15905 only and was stopped by its PID; none was left running. Its log went to debug level through the admin `log_level` call after it started. File names carry the build machine's local date (UTC−5): `2026-12-09-0135…` ran at 06:35 UTC.

## The SDK side

On the SDK's `pq/algorithms` branch (local, not pushed):

| Commit | What |
|---|---|
| `bd12bc5` | `autofill` / `autofill_batch` give a `Batch`'s inner transactions the outer `NetworkID` above 1024 and none otherwise; every signing path refuses a weak Ed25519 key; unit tests for both; the end-to-end tests above; `TESTING.md` |
| `dbda0fb` | the SDK's log `docs/post-quantum/sdk-batch-networkid-2026-12-09.md` and two CHANGELOG lines |

Neither fix is post-quantum: 0.9.0 (`main`) has both gaps, for any network above 1024 and any `SigningKey` that reports a weak key.

The SDK's test matrix (Cargo 1.96.0, every count passed, doc tests included; the before column run again today as a whole):

| Suite | before (`0162898`) | now (`bd12bc5`) |
|---|---|---|
| default features, workspace | 1607 | 1609 |
| `pq` (core, client, SDK) | 1709 | 1714 |
| `falcon` (core, client, SDK) | 1763 | 1768 |
| core `pq,falcon` | 1244 | 1245 |
| `--all-features`, workspace | 1857 | 1862 |
| the two algorithm crates | 68 | 68 |

Test by test, every test that passed before passes after; the new ones are the two unit tests and the three end-to-end tests. Clippy and rustdoc with `-D warnings` in every feature set, `cargo fmt --check`, the `no_std` builds and `cargo package --workspace --locked`: clean before and after.
