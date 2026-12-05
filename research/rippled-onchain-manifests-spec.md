# XRPLF on-chain manifests (OnChainManifests, SetManifest): byte-level spec (research 2026-12-05)

Refs: **OM** = XRPLF/rippled `xrplf/onchain-manifests` @cc887d12fc (develop merge base 3f571b94db + 14 commits; draft PR #8835, **closed** 2026-12-04 21:56Z, branch still updated) · **AN** = `xrplf/alphanet-quantum-uov` @69ab2cd898 (2026-12-05 00:50Z) · **XU** = `xrplf/uov` @1166ef1520 (OM + 43 commits; read only through `gh`, not cloned). Evidence clones: `research/evidence/onchain-src/OM` (shallow: the 14 commits + the base at depth 1) and `research/evidence/uov-src/AN` (now detached at 69ab2cd898; the old head 09586011b2 that `rippled-uov-spec.md` cites is still in the object store). Both HEADs verified after checkout. Line numbers are against these commits. Unless marked AN or XU, every number below is OM's. "Computed" means I worked it out by the standard rule; no test states it.

## A. Refs and lineage
- OM = develop @3f571b94db + 14 commits, 2026-12-04 20:53Z to 2026-12-05 14:37Z (`gh api compare/develop...xrplf/onchain-manifests`: ahead 14, behind 8).
- The first two commits are authored by Richard Holland: 7f4a4ed90f "feat: Onchain manifests (port of Xahau #779)" and 8e7b3859f7 "feat: On chain manifest canonical envelope (port of Xahau #862)". They carry Xahau's numbers (tx 91, `sfManifest` OBJECT 90, `sfManifestID` UINT256 91) and `Supported::Yes`. 7c1fd6118e "assign develop numbers" moves them to 97 / 40 / 43 and to `Supported::No` (`git log` of the macros per commit). PR #8835: "this PR is for a squash merge only".
- The last two OM commits (c552eb3e34, cc887d12fc, 2026-12-05) change tests only (13 files, all under `src/test`, `src/tests` and levelization).
- **AN contains OM's first 12 commits unchanged** (7f4a4ed90f … 089c67933b; same SHAs; `git merge-base --is-ancestor`). It lacks the two test-only commits. On top it adds:
  1. UOV rebuilt on OM: 88b450de1b "Add UOV post-quantum signatures (port of Xahau/xahaud#892)" and the UOV commits after it.
  2. 3f1762b116 "Publish UOV validator manifests with SetManifest under QuantumUOV".
  3. 99bc4505e2 + ac524eb46d: `ManifestLookup` (find a UOV key in the last validated ledger, in a job).
  4. 95ac35347d "Renumber OnChainManifests into the alphanet registry table".
  5. 69ab2cd898 `[manifest_gossip]`.
  So on-chain manifests in AN = OM's rules, plus UOV support, a validated-ledger lookup, new numbers and a gossip switch (section G).
- AN was force-pushed since the UOV spec: 09586011b2 is not an ancestor of 69ab2cd898 (`gh api compare`: ahead 90, behind 33).
- XU (newer than AN) = OM + 43 and keeps OM's develop numbers: tx 97, `ltMANIFEST` 0x004D, namespace `'M'`, `PQKeySet` 96, `ltPQ_PUBLIC_KEY` 0x0092 (`transactions.macro:1090,1106@XU`; `ledger_entries.macro:633,661@XU`; `Indexes.cpp:119-120@XU`).
- The composed `alphanet` branch @797495e521 ("compose: alphanet … (25 branches)") sits on AN (base 69ab2cd898, ahead 1481) and also has `OnChainManifests` at `Supported::No` (`features.macro:172@alphanet`, via `gh`).
- Related PRs #8825 (UOV), #8826, #8816 and #8835 were all closed 2026-12-04 21:55-21:56Z. Open draft #8838 "Add a key algorithm table for validator keys" says "No behaviour changes" and pins manifest bytes. I did not read it further.

## B. The amendment
- `XRPL_FEATURE(OnChainManifests, Supported::No, VoteBehavior::DefaultNo)` (`features.macro:18@OM`; `:19@AN`).
- **ID = sha512Half("OnChainManifests") = `68348F3451254D4AB206603B962241ADCFC1B22E945B59B5474F5DFBE3A5DE7C`.** Rule: `sha512Half(name)` (`Feature.cpp:248@OM`). Computed. My script also reproduces the known QuantumUOV ID `B397C96A…542C`.
- **`Supported::No` matters.**
  - A server built from OM, AN or XU does not vote for it: only supported amendments with an up vote are voted (`AmendmentTable.cpp:793-794@AN`).
  - If it is enabled anyway, that server logs "Unsupported amendment … activated" and becomes amendment-blocked (`:742-745@AN`).
  - A `[features]` config line makes an amendment a Rules preset, on regardless of the ledger (`Config.cpp:1196-1207@AN`; `Rules.cpp:142@AN`).
  - So "the validators voted it in" on AlphaNet needs a build that marks it supported, or presets. The code at AN does not show which (section K).
- **What it gates.**
  - The tx type: `.amendment = featureOnChainManifests` (`transactions.macro:1094`), so `invokePreflight` returns `temDISABLED` (`Transactor.h:668-671`).
  - The manifest-authority path in `checkValidity` (`apply.cpp:74-78, 155-157`).
  - The sequence, consume and `checkSign` skips (`Transactor.cpp:720, 826, 1069`).
  - TxQ direct apply (`TxQ.cpp:1988-1989`).
  - The Batch-inner refusal (`Batch.cpp:336`).
  - The `AccountDelete` guard (`AccountDelete.cpp:284-285`).
  - The ingress fee check (`OnChainManifests.cpp:50`).
  - Round-start ledger reads and republishing (`NetworkOPs.cpp:2367`).
  - The validation signing-key probe (`RCLValidations.cpp:180`).
  - `submit {manifest}` (`Submit.cpp:107-114`).
- Not gated:
  - the Cosign proposal refusal (`ProposalHelpers.cpp:57-60, 83`);
  - the invariant `ValidManifestEntry` (`ManifestInvariant.cpp:22-36`);
  - `ledger_entry manifest_entry` (`LedgerEntry.cpp:590-626`).
- **AN adds QuantumUOV** for any manifest holding a UOV key form (`SetManifest.cpp:136-158, 237-241@AN`). `ManifestLookup` needs both amendments (`ManifestLookup.cpp:51-53@AN`).

## C. SetManifest
### C1. Numbers and fields
| Item | OM | AN | Citation |
|---|---|---|---|
| `ttMANIFEST_SET` "SetManifest" | **97** (`12 00 61`) | **253** (`12 00 FD`) | `transactions.macro:1093@OM`, `:1106@AN` |
| `sfManifest` OBJECT (14) | nth **40** (`E0 28`) | nth **240** (`E0 F0`) | `sfields.macro:419@OM`, `:424@AN` |
| `sfManifestID` UINT256 (5) | nth **43** (`50 2B`) | nth **239** (`50 EF`) | `sfields.macro:224@OM`, `:226@AN` |
| `telMANIFEST_FEE_MISMATCH` | **-382** (implicit: `telLOCAL_ERROR` -399 + 17) | **-301** (explicit) | `TER.h:38,55@OM`; `TER.h:55@AN` |
| `tefPAST_MANIFEST_SEQ` | **-171** (`tefFAILURE` -199 + 28) | **-103** | `TER.h:161,189@OM`; `:189@AN` |
| `tefREVOKED_MANIFEST` | **-170** | **-104** | `TER.h:190` |
| `tefMANIFEST_KEY_IN_USE` | **-169** | **-105** | `TER.h:191` |

- Field-ID bytes are computed by the standard rule.
- The OM TER numbers come from counting the enum. They are not stated in the code. AN gives explicit values.
- Format: `{sfManifest, SoeRequired}` plus the common fields (`transactions.macro:1093-1097`). `Delegation::NotDelegable` (`:1094`). The autogen header says `Privilege::NoPriv` (`protocol_autogen/transactions/SetManifest.h:20-23`).
- `sfManifest` has no inner-object template. The inner fields are checked when the manifest is parsed: `applyTemplate(kManifestFormat)` (`Manifest.cpp:74-104`).
- Fields reused inside the manifest:
  - `sfSequence` UINT32 4 (`sfields.macro:52`);
  - `sfVersion` UINT16 16 (`:43`);
  - `sfPublicKey` VL 1 (`:290`);
  - `sfSigningPubKey` VL 3 (`:292`);
  - `sfSignature` VL 6, **non-signing** (`:295`);
  - `sfDomain` VL 7 (`:296`);
  - `sfMasterSignature` VL 18, **non-signing** (`:308`).
- **Not a pseudo-transaction.** `isPseudoTx` = `ttAMENDMENT`, `ttFEE`, `ttUNL_MODIFY` only (`STTx.cpp:889-899`). It is a normal account transaction with no account signature.

### C2. The canonical envelope: one exact transaction per manifest
- **Unsigned.** `SigningPubKey` and `TxnSignature` are both present and empty (the "authority markers", `SetManifest.cpp:42-55`). "Its authority is the manifest's own master and ephemeral signatures" (`transactions.macro:1085-1089`).
- The only allowed envelope is built by `canonicalSetManifest` (`SetManifest.cpp:69-87`):
  - `Account` = `calcAccountID(master key)`;
  - `Sequence` = 0;
  - `NetworkID` only if this server's network ID > 1024 (`:95-101`);
  - `Fee`;
  - empty `SigningPubKey` and `TxnSignature`;
  - `sfManifest` = the manifest object.
  - Nothing else. `sfFlags` is optional (`TxFormats.cpp:17`) and is never set.
- `hasCanonicalSetManifestShape` rebuilds that envelope, copying only the candidate's Fee, and compares the serialized bytes (`SetManifest.cpp:111-135`). Any other field, a different Account, a Sequence ≠ 0 or a wrong NetworkID fails.
- Byte layout (computed from the field codes and canonical order; no hex vector in the tests):
  ```
  12 0061              TransactionType 97            [AN: 12 00FD]
  21 <u32>             NetworkID, only if network ID > 1024
  24 00000000          Sequence 0
  68 <8-byte native>   Fee
  73 00                SigningPubKey, empty
  74 00                TxnSignature, empty
  81 14 <20>           Account = calcAccountID(master)
  E0 28                sfManifest                    [AN: E0 F0]
     [10 10 0000]      Version (only if the manifest has it)
     24 <u32>          Sequence (the manifest's)
     71 <vl> <key>     PublicKey (master)
     73 <vl> <key>     SigningPubKey (absent in a revocation)
     76 <vl> <sig>     Signature (absent in a revocation)
     77 <vl> <domain>  Domain (optional)
     70 12 <vl> <sig>  MasterSignature
  E1                   end of object
  ```
  Envelope overhead = 46 bytes, or 51 with NetworkID (computed).
- One manifest gives one txid per fee setting, because Account and NetworkID are derived and the Fee is fixed (`SetManifest.h:67-83`). The txid is the usual `sha512Half('TXN\0' ‖ all fields)` (`STTx.cpp:111`; `HashPrefix.h:39`). A fee vote changes the txid once (test `SetManifest_test.cpp:1029-1041`).
- **Account in AN.** A UOV master key is named by its 33-byte `F2` reference, so **Account = calcAccountID(`F2` ref)** = RIPEMD-160(SHA-256(`F2`‖sha512Half(key form))) (`manifestMasterKey`, `SetManifest.cpp:111-118, 166-171@AN`).
  - Inference: that AccountID equals the validator's NodeID (`calcNodeID` is the same hash, `rippled-uov-spec.md` B).
  - Inference: no key can sign ordinary transactions for that account (an `F1` account needs the key id of the 46,593-byte form). Its XRP can therefore only pay SetManifest fees.

### C3. Rule order and results
Order: `invokePreflight` = amendment gate → `preflight1` → `preflightUniversal` → `SetManifest::preflight` → `preflight2` (which calls `checkValidity`) (`Transactor.h:664-689`). Then preclaim: the ordinary sequence, fee and sign checks, with SetManifest's overrides, then `SetManifest::preclaim`. Then `doApply`.

| Step | Rule | Result | Citation |
|---|---|---|---|
| gate | OnChainManifests off | `temDISABLED` | `Transactor.h:670-671`; test `:1274-1276` |
| preflight1 | NetworkID wrong / missing / forbidden | `telWRONG_NETWORK` etc. (generic) | test `:899-904` |
| preflight1 | a non-universal flag | `temINVALID_FLAG` | test `:824-828` |
| preflight1 | Fee not native / negative / illegal | `temBAD_FEE` | `Transactor.cpp:266-271` |
| preflight1 | `Delegate` (not delegable), `Sponsor*` | a `tem` code | test `:722-737` |
| preflight | envelope not canonical | `temMALFORMED` | `SetManifest.cpp:182-186` |
| preflight (AN) | a UOV key form without QuantumUOV | `temDISABLED` | `SetManifest.cpp:237-241@AN` |
| preflight | manifest does not parse (template, size bound, version ≠ 0, bad key, bad domain, revocation with a key, normal without key/sig, master = signing) | `temMALFORMED` | `SetManifest.cpp:189-195`; `Manifest.cpp:63-177` |
| preflight (AN) | key types not allowed (UOV master needs a UOV signing key; Dilithium needs Quantum) | `temMALFORMED` | `SetManifest.cpp:255-259@AN`; `Manifest.cpp:212-230@AN` |
| preflight | `manifest.verify()` fails | `temMALFORMED` | `SetManifest.cpp:197-201` |
| preflight | Account ≠ calcAccountID(master) | `temMALFORMED` (the shape check already catches it) | `:205-209` |
| preflight2 | `checkValidity`: shape, then parse + verify of the manifest; before activation a canonical envelope gives SigBad, **not cached** | `temINVALID` on SigBad | `Transactor.cpp:330-339`; `apply.cpp:90-100, 124-125` |
| preclaim | account sequence | **skipped** (Sequence 0 pinned, account seq not checked) | `Transactor.cpp:717-721` |
| preclaim | `checkSign` | **skipped** | `Transactor.cpp:1067-1070` |
| preclaim | Fee ≠ canonical Fee for this view's base | **`telMANIFEST_FEE_MISMATCH`** | `SetManifest.cpp:422-438` |
| preclaim | Fee below the load-scaled floor (open ledger) / balance | `telINSUF_FEE_P` / ordinary | `SetManifest.cpp:440-441`; `Transactor.cpp:522-552` |
| preclaim | the master key's account does not exist | `terNO_ACCOUNT` | `SetManifest.cpp:217-222`; test `:606-610` |
| preclaim | the stored manifest is a revocation (seq 0xFFFFFFFF) | `tefREVOKED_MANIFEST` | `:245-250` |
| preclaim | new seq ≤ stored seq | `tefPAST_MANIFEST_SEQ` | `:252-256` |
| preclaim | the master key's keylet holds another account's entry (it is someone's ephemeral key) | `tefMANIFEST_KEY_IN_USE` | `:270-277` |
| preclaim | the signing key's keylet is held by another account | `tefMANIFEST_KEY_IN_USE` | `:281-288` |
| preclaim | the signing key's keylet is held by this account (a newer manifest keeps the current signing key) | `tefMANIFEST_KEY_IN_USE` | `:296-302` |
| doApply | the old copies are missing, misowned or self-referential, or a target keylet is occupied | `tefBAD_LEDGER` | `:329-357, 367-372` |
| (outer) | as a Batch inner tx | `temINVALID_INNER_BATCH` | `Batch.cpp:334-342` |
| (outer) | as a Cosign proposed tx | refused (`temINVALID` in the test) | `ProposalHelpers.cpp:57-60, 83`; test `:795-797` |
| (outer) | with `CounterpartySignature` | does not deserialize | test `:739-763` |

- Every ledger-state refusal is `tef`, not `tec`. "The envelope is unsigned and consumes no account sequence, so once relayed anyone can resubmit it, in every ledger … A tec would charge the master account its fee each time" (`SetManifest.cpp:234-239`).
- This replaces Xahau #862's `tecDUPLICATE` (PR #8835 body).
- A byte-identical resubmission is `tefALREADY` through `checkPriorTxAndLastLedger` (`:228-233`).

### C4. Fee and reserve
- **Canonical Fee = base × (100 + 10 × bytes)** (`SetManifest.cpp:137-167`):
  - `base` = `view.fees().base`, the voted reference fee of the parent ledger. Local load never enters (`SetManifest.h:67-83`).
  - `bytes` = the serialized length of the `sfManifest` object's fields, i.e. the raw manifest blob.
  - No canonical Fee when `base ≤ 0`, when `bytes == 0`, when the product overflows int64, or when the result is not a legal amount (`:154-165`).
- Then the **ordinary fee check**. The floor is `calculateBaseFee` = base fee + **1 drop per manifest byte** (`SetManifest.cpp:408-420`), scaled by load in an open ledger (`Transactor.cpp:541-551`).
  - At base 10 the canonical Fee is exactly 100× that floor (computed: 10(100+10b) = 100(10+b)).
  - Inference: when the load factor is above 100×, an open ledger refuses it with `telINSUF_FEE_P`. No test covers this.
- Test values: an Ed25519/Ed25519 manifest is **208 bytes** (`SetManifest_test.cpp:965-967`). Fee 10 × (100 + 2,080) = **21,800 drops** (`:990-992`; also on a legacy network, `:1312-1313`). Floor **218 drops** (`:1021-1026`). Base 1 → 2,180 (`:998-1000`). Base 100,000 → 218,000,000 (`:1038-1040`).
- **No reserve.**
  - doApply creates no directory entry and does not touch OwnerCount (`SetManifest.cpp:308-406`).
  - "A Manifest entry has no owner and no reserve" (`ManifestInvariant.h:16`).
  - The paying account must exist (`terNO_ACCOUNT`). It cannot be deleted while it holds `sfManifestID`: `tecHAS_OBLIGATIONS` (`AccountDelete.cpp:282-286`; test `:666-703`).
- **The master key's account pays** (it is `Account`). Fee examples at base 10 (computed):

| Manifest | Bytes | Fee (drops) | Floor (drops) |
|---|---|---|---|
| Ed25519 master + Ed25519 signing | 208 | 21,800 | 218 |
| Ed25519 master + UOV signing | 46,841 | 4,685,100 | 46,851 |
| secp256k1 master (72-byte DER) + UOV signing | 46,849 | 4,685,900 | 46,859 |
| UOV master + UOV signing | 93,474 | 9,348,400 | 93,484 |
| UOV + UOV + Version + 128-byte domain (largest) | 93,608 | 9,361,800 | 93,618 |

### C5. Sequence, replacement and revocation
- The envelope's `Sequence` is always 0.
  - The account sequence is not checked (`Transactor.cpp:717-721`) and not consumed (`:820-827`).
  - The reason: "the write below is seqProx.value() + 1, which for a seq-0 txn sets the account sequence to 1 and makes every previously used sequence replayable."
  - Test: the account sequence is unchanged (`SetManifest_test.cpp:372-376`).
- **Replacement needs a strictly higher manifest sequence** (`tefPAST_MANIFEST_SEQ`, `SetManifest.cpp:252-256`). A newer manifest must also **name a new signing key** (`:290-302`).
- An update erases both old copies and writes two new ones, "so they can never drift apart" (`:323-357, 379-403`; test `:396-404`). The superseded signing key's copy disappears (test `:401`).
- **Revocation** = sequence 0xFFFFFFFF with no `SigningPubKey` and no `Signature` (`Manifest.cpp:135-144`; `Manifest::revoked`, `:241-247`).
  - It is stored **once**, under the master key, with no `sfManifestID` (`SetManifest.cpp:359-362, 398-400`; test `:437-446`).
  - Nothing supersedes it: `tefREVOKED_MANIFEST` (test `:448-450`).
  - A test also publishes a revocation as the first manifest (`testcase "Revocation as the first manifest"`, `:1897-1946`).

### C6. Size limits, and does a UOV manifest fit?
- **OM: no.** OM parses manifests with develop's `kMaxManifestBytes = 358` (`Manifest.h:196@OM`; `Manifest.cpp:71-72@OM`). Anything larger is `temMALFORMED`. OM accepts only secp256k1 and Ed25519 manifests.
- **AN: yes.**
  - Preflight bounds the manifest by `maxManifestBytes(rules)` (`SetManifest.cpp:245@AN`): **96,000 with QuantumUOV**, 7,616 with Quantum only, 358 otherwise (`Manifest.cpp:270-275@AN`; `Manifest.h:221, 249, 278@AN`). The largest real manifest is 93,608 (`Manifest.h:256-272@AN`).
  - `checkValidity`'s manifest check uses the default bound of 96,000 (`apply.cpp:107@AN`; `Manifest.h:386-392@AN`).
- A 46,593-byte key form takes a 3-byte VL prefix `F1 85 40`; a 135-byte signature takes `87`.
- **Transaction bound = `kTxMaxSizeBytes` = 1 MiB = 1,048,576 bytes** (`Protocol.h:38`; `STTx.cpp:81@OM`, `:83@AN`). The largest envelope is 93,608 + 51 = **93,659 bytes, 8.9% of the bound**. Classical master + UOV signing: 46,892 bytes with NetworkID. Computed.
- JSON-RPC request bound: `kMaxRequestSize` = 1,000,000 bytes (`Tuning.h:70@AN`; `ServerHandler.cpp:341, 617@AN`). `submit {manifest}` of the largest manifest is 187,216 hex characters. It fits.
- Peer message bound: 64 MiB (`Message.h:22@AN`).
- **Conclusion: a UOV manifest fits every transaction limit, but only under AN's rules with QuantumUOV on.**

### C7. Ingress, relay and submission
- **`submit {"manifest": "<hex>"}`** (`Submit.cpp:56-135`; `API-CHANGELOG.md:31`):
  - Exactly one of `tx_blob` / `manifest` is allowed.
  - `notEnabled` while OnChainManifests is off in the open ledger (`:107-114`).
  - `makeSetManifestTx` parses and verifies the manifest, prices it against the **open ledger's** base fee and builds the envelope (`SetManifest.cpp:471-499`).
  - `invalidParams` "The manifest does not parse or verify, or it has no canonical Fee."
  - Anyone can submit any validator's manifest. The master account pays.
- **`checkManifestIngressFee`** runs before any manifest signature work (`OnChainManifests.cpp:47-93`):
  - Not applicable unless OnChainManifests is on and the markers are present, or when the shape is non-canonical (`:50-56`).
  - **Refused** when the server is amendment-blocked or has no validated ledger (`:61-64`), or when Fee ≠ the canonical Fee for the open ledger's base (`:79-92`).
  - A refusal is never cached as bad. A peer is charged `kFeeUselessData` (`PeerImp.cpp:3107-3122`). `submit` answers `invalidTransaction` "fails local checks" (`Submit.cpp:158-168`). Local processing gives `telMANIFEST_FEE_MISMATCH` (`NetworkOPs.cpp:1576-1583`). `submitTransaction` drops it (`:1431-1440`).
- **Before activation** a canonical envelope gets SigBad, but **BAD is not cached and the peer is not charged**, because the same txid verifies after activation (`apply.cpp:124-125`; `PeerImp.cpp:3139-3148`; `NetworkOPs.cpp:1602-1609`). Any other SetManifest takes the ordinary bad-signature path.
- **TxQ**: direct apply even though Sequence 0 never matches. **No fee escalation**: the required fee level is 0 (`TxQ.cpp:1983-2006`). PR #8835 says the fixed fee limits the cost.

## D. The Manifest ledger entry
- **`ltMANIFEST` = 0x004D** in OM (`ledger_entries.macro:633@OM`); **0x021A** in AN (`:633@AN`). Name `Manifest`, RPC `manifest_entry`.
- **Keylet = sha512Half(uint16 namespace ‖ the 33 key bytes)** (`indexHash`, `Indexes.cpp:131-135`; `keylet::manifest`, `:598-602`).
  - Namespace **`'M'` = 0x004D** in OM (`Indexes.cpp:119@OM`); **`'&'` = 0x0026** in AN (`:119@AN`). In OM the namespace and the type number are both 0x004D.
  - The key is the master key or the signing key: secp256k1 `02/03…` or Ed25519 `ED…`.
  - In AN a UOV key is keyed by its **33-byte `F2` reference**, while the entry stores the 46,593-byte form (`SetManifest.h@AN` class comment; `Manifest.cpp:73-86@AN`; AN test "uov keys stored by their references", `SetManifest_test.cpp:1133@AN`).
  - Master and signing copies share one namespace (`SetManifest.cpp:266-269`).
- **Two copies per manifest**, each pointing at the other (`SetManifest.cpp:323-328, 398-400`; `ManifestEntry.h:14-19`):
  - `keylet::manifest(master)`: `sfManifestID` = the signing copy's key.
  - `keylet::manifest(signing)`: `sfManifestID` = the master copy's key.
  - A revocation has only the master copy, with no `sfManifestID`.
  - **AccountRoot.`sfManifestID`** (new optional field, `ledger_entries.macro:156`) = the master copy's key (`SetManifest.cpp:402-403`).
  - **No owner directory**: "sfManifestID is its only link" (`AccountDelete.cpp:282-283`).
- **Fields** (`ledger_entries.macro:633-651`): `Account` (req), `PublicKey` (req), `SigningPubKey` (opt), `Sequence` (req, the manifest's), `Version` (opt), `Domain` (opt), `MasterSignature` (req), `Signature` (opt), `ManifestID` (opt), `PreviousTxnID` and `PreviousTxnLgrSeq` (req). Plus the common `LedgerEntryType` and `Flags` (req) (`LedgerFormats.cpp:15-17`).
  - The entry is a **lossless mirror**. Field presence is copied, so an absent `sfVersion` stays absent (`SetManifest.cpp:374-396`; `ledger_entries.macro:638-645`).
  - `Account` = the master key's account, also in the signing copy (test `:355-356`).
- Byte layout (OM; computed):
  ```
  11 004D  LedgerEntryType [AN: 11 021A]
  [10 10 0000 Version]
  22 00000000 Flags
  24 Sequence
  25 PreviousTxnLgrSeq
  55 PreviousTxnID
  50 2B ManifestID [AN: 50 EF]
  71 PublicKey
  73 SigningPubKey
  76 Signature
  77 Domain
  70 12 MasterSignature
  81 14 Account
  ```
  Inference: Flags is 0 because doApply never sets it, and PreviousTxn* come from the usual apply threading; doApply writes neither.
- **Rebuilding the manifest** (`manifestFromSLE`, `Manifest.cpp:411-427@OM`; `manifestFromLedgerEntry`, `:540@AN`):
  - Build an STObject with Sequence, PublicKey, MasterSignature, then SigningPubKey, Signature and Domain if present, then Version if present.
  - Serialize it canonically and parse it with `deserializeManifest`.
  - The signatures are **not** checked there. `applyManifest` checks them (section E).
- **Invariants.**
  - `ValidManifestEntry`: only a SetManifest may create, change or delete an `ltMANIFEST` (`ManifestInvariant.cpp:16-36`; registered `InvariantCheck.h:489`).
  - SetManifest's own check: every Manifest entry it writes has `Account` = the transaction's Account (`SetManifest.cpp:444-469`).
  - Nothing checks the fields' contents or that the entry sits at the keylet of its own key. Compare `ValidPQPublicKey` in `rippled-uov-spec.md` F1.
- **State cost** (computed): about 102 bytes of entry overhead per copy. UOV master + UOV signing = 2 × 93,576 ≈ **187 KB per validator**. Classical master + UOV signing ≈ 94 KB. All of it is paid by the one-time fee; there is no reserve.
- `ledger_entry {"manifest_entry": {"public_key": <base58 NodePublic | hex>}}` or a 64-hex index (`LedgerEntry.cpp:590-626`). Inference: in AN an `F2` reference must be given as hex, because UOV has no base58 (`rippled-uov-spec.md` B). I did not test the AN path.

## E. How a node uses it
### E1. Sources and precedence
- Every source goes through **`ManifestCache::applyManifest`**: gossip (`TMManifests`), validator lists, `[validator_token]`, the wallet DB, and now the ledger (`Manifest.cpp:511-722`).
  - The same rules apply to all of them:
    - stale if seq ≤ held (`:529-538`);
    - signature verify (`:540-549`);
    - `BadMasterKey` if the master key is someone's signing key (`:565-571`);
    - `BadEphemeralKey` if the signing key is in use (`:586-602`);
    - the untrusted cap unless Uncapped (`:612-632`).
  - "It is a third source of manifests, not a more trusted one" (`Manifest.h:636-637`).
  - **So the highest sequence wins, whatever its source.** A revocation (0xFFFFFFFF) is final. The ledger never rolls a node back: `applyLedger` skips a copy whose sequence is not newer (`Manifest.cpp:444-445`).
- Ledger copies of **trusted** master keys are applied `Uncapped` (`:447-450`). A copy found through a signing key is applied `Capped` (`:505`).

### E2. Round start: read the ledger (OM and AN)
- At `beginConsensus`, if the **previous ledger** (the LCL, which is not necessarily validated) has OnChainManifests, the node calls `applyLedgerManifests(cache, *prevLedger, trustedMasterKeys)` (`NetworkOPs.cpp:2362-2379@OM`; `:2434-2445@AN`).
  - That is one keylet read per trusted master key **every round** (`Manifest.cpp:431-454`).
  - The trusted master keys come from the validator lists, so "this needs no bootstrap" (`NetworkOPs.cpp:2362-2366`).
- There is **no separate startup load** of ledger manifests. The first read is at the first round under the amendment, and the existing DB load still runs.
- In OM and AN, `applyLedger` does **not** check that the copy's master key is the key it was read under. XU adds that check (36ff085a03: "A ledger that is not validated can hold an entry under a key that did not sign it").

### E3. Round start: write the ledger (`publishNewerManifests`)
- Right after E2, for each trusted master key (`NetworkOPs.cpp:1472-1533@OM`):
  - if the ledger already holds a copy (**opt-in**: "an account that has never used the feature is left alone", `:1476-1481`);
  - and the cache holds a **newer** manifest (`:1483-1485`; `getRawManifest` also returns revocations, `Manifest.cpp:390-399`);
  - and the master account's balance ≥ Fee (`:1515-1520`);
  - then **every such node submits the canonical SetManifest** through the job queue (`:1525-1530`).
- The envelope is canonical, so all nodes produce the same txid. Inference: HashRouter de-duplicates them.
- So the first publication must be explicit (`submit {manifest}`). Later rotations reach the ledger automatically once any node hears them by gossip or from a list. Inference: on AlphaNet the 6 SetManifest transactions were explicit first publications.

### E4. An unknown signing key in a validation (OM, classical)
- `handleNewValidation`: if the signing key maps to no master key and the **open ledger** has OnChainManifests, it calls `applyLedgerSigningKey(cache, openLedger, signingKey)` (`RCLValidations.cpp:165-182`).
  - That reads `keylet::manifest(signingKey)`: the signing copy, which holds the whole manifest.
  - It applies the copy `Capped` and reads the answer back from the cache (`Manifest.cpp:456-509`).
  - At most one read per key per ledger. A negative map is cleared at `kProbeLimit` = 4096 (`Manifest.h:466, 475`; `Manifest.cpp:480-491`).
- Inference: this path does not help UOV. A UOV validation is dropped in `PeerImp` before `handleNewValidation` when its key form is unknown (`PeerImp.cpp:2614-2629@AN`). AN adds E5 for UOV.

### E5. A 33-byte UOV reference → full key (AN only)
1. `PeerImp::validatorKeyForm(pk)` (`PeerImp.cpp:2086-2103@AN`) is used by proposals (`:1989-2001@AN`) and validations (`:2597@AN`). First it calls `ManifestCache::getSigningKeyForm`: signing ref → master → current manifest's `signingKeyForm`, with **no ledger read** (`rippled-uov-spec.md` F2).
2. On a miss it calls `ManifestLookup::keyFromLedger` (`ManifestLookup.cpp:34-96@AN`):
   - It needs the **last validated ledger** with **both OnChainManifests and QuantumUOV** (`:51-53`).
   - It schedules **one job per validated ledger** (`JtManifest`, `:74-83`) and reads nothing itself.
   - **The message that missed is dropped, uncharged and not relayed.** A later message finds the key in the cache (`:73`; `PeerImp.cpp:2623-2629@AN`).
   - Once that ledger is applied, a still-unknown reference goes into a per-ledger negative cache, which is cleared at 4,096 entries (`:86-95`; `ManifestLookup.h:65@AN`).
3. The job (`applyTrustedManifests`, `ManifestLookup.cpp:125-193@AN`) reads **only the master copies of trusted validators**: `keylet::manifest(masterKey)` (`:131-136`). It never reads the copy keyed by the signing reference, so an untrusted reference costs no read and no key expansion (`ManifestLookup.h:37-42@AN`). It skips the copy if:
   - the master key is revoked, or the copy's sequence is not newer (`:142-146`);
   - the same copy was refused before (`:149-151`);
   - it does not parse (`:159-164`);
   - **its master key is not the key it is stored under** (for UOV: sha512Half(key form) must equal the reference) (`:166-173`);
   - its keys are not allowed (`:175-179`).
   Otherwise it calls `applyManifest(…, Uncapped)`. That verifies both signatures and keeps the expanded signing key (`:181-191`).
4. Then the validation or proposal is verified with the cached key form over the 32-byte signing hash (`rippled-uov-spec.md` E).
- Bootstrap gap: with no validated ledger nothing is read (`ManifestLookup.cpp:48-49@AN`). A node that has no manifest cannot count UOV validations, so it cannot validate a ledger. XU fixes this with 1166ef1520 `readManifestsBelowQuorum`: once the last validated ledger is ≥ 1 minute old, it reads the trusted manifests from a complete ledger that peers supplied but that lacks quorum. Each manifest carries its master signature (`LedgerMaster.cpp@XU`, via `gh`).

### E6. `[manifest_gossip]` (AN 69ab2cd898)
- `[manifest_gossip] 0` drops **every received `TMManifests` message**. Nothing is applied or relayed, and each drop is logged at warning level (`OverlayImpl.cpp:687-693@AN`; `Config.cpp:825-826@AN`; `Config.h:256@AN`, default `true`; doc `cfg/xrpld-example.cfg:919-927@AN`).
- The node then "learns validator manifests only from its own [validator_token], the wallet database, validator lists and the ledger" (cfg text).
- Lists carry no UOV validator manifests (`maxListedValidatorManifestBytes`, `Manifest.h:280-294@AN`). **With gossip off, the ledger is the only way to get another validator's UOV manifest.**
- Inference: AlphaNet uses this switch to prove that the ledger path works alone. Test: "[manifest_gossip] 0 drops each received TMManifests message" (`UOVPeerGate_test.cpp:568@AN`).

## F. What is signed
- **The manifest signatures are unchanged from classic manifests.** Both sign `'MAN\0'` (`HashPrefix::Manifest` = `4D 41 4E 00`, `HashPrefix.h:84`) ‖ the manifest's fields without the signing fields. The excluded fields are `sfSignature` and `sfMasterSignature`, both `kNotSigning` (`Sign.cpp:76-100`; `Manifest.cpp:202-220@OM`).
  - The signing key's signature goes in `sfSignature`; the master key's in `sfMasterSignature`. Both cover the same bytes.
  - In AN a UOV key verifies the same raw bytes with its key form (`Manifest::verify`, `Manifest.cpp:301-341@AN`; `:325-326` builds `MAN\0`‖fields).
  - For a UOV manifest the signed message includes the key forms and is about 46.7-93.5 KB (computed). There is no hashing before `ov_sign`, as in the UOV spec E.
- **On-chain storage changes no signed bytes.** The ledger entry mirrors the fields and both signatures, and the rebuild reproduces the canonical blob (`Manifest.cpp:403-427@OM`).
- **The SetManifest transaction has no signature.** `SigningPubKey` and `TxnSignature` are empty (`SetManifest.cpp:82-83`). `checkSign` is skipped (`Transactor.cpp:1067-1070`). `checkValidity` checks the shape and the manifest signatures instead (`apply.cpp:90-100, 155-157`). The txid covers every field, including the inner signatures (`STTx.cpp:111`).

## G. OM vs AN, and draft items
| Item | OM | AN |
|---|---|---|
| tx / entry / namespace | 97 / 0x004D / `'M'` | 253 / 0x021A / `'&'` |
| `sfManifest` / `sfManifestID` | OBJECT 40 / UINT256 43 | OBJECT 240 / UINT256 239 |
| TER | -382 / -171 / -170 / -169 | -301 / -103 / -104 / -105 |
| largest manifest | 358 B | 96,000 B with QuantumUOV |
| UOV keys | refused (they do not parse) | keyed by `F2`, forms stored; temDISABLED without QuantumUOV; SigBad not cached before QuantumUOV (`SetManifest.cpp:136-158@AN`) |
| Account of a UOV master | n/a | calcAccountID(`F2` ref) |
| validated-ledger lookup | none | `ManifestLookup` |
| `[manifest_gossip]` | none | yes |
| `Supported` | No | No |

- The `ManifestEntry` header, the invariant, `OnChainManifests.{h,cpp}` and the TxQ change are **byte-identical** between OM and AN (`diff`). NetworkOPs and RCLValidations differ only in log text (`toNodePublicText`).
- **Numbering is not final.** OM and XU use develop numbers; AN uses the "alphanet registry table". The table is not in the repo; no comment names it (grep). One of the two will change, as for PQKeySet (`rippled-uov-spec.md` H/K).
- `Supported::No` everywhere. PR #8835 is closed; there is no open PR for on-chain manifests.
- **XU changes after AN** (behaviour, not bytes): 36ff085a03 (master-key check in `applyLedger`) and 1166ef1520 (read manifests below quorum).
- There is no `TODO`/`FIXME` in the added code (scan of the OM diff and the AN manifest files).
- XU 1166ef1520 is dated 2026-12-05 17:36Z, still moving.
- Not done in this port (PR #8835 body): Xahau #861's "directory, cache tiers and partial sync". A later port could add a directory, which would change entry or owner bytes (inference).

## H. Vectors and tests to reuse
- **No hex vectors.** The tests build manifests from deterministic jtx accounts: `Account(name, Ed25519)` = `generateKeyPair(type, generateSeed(name))` (`test/jtx/impl/Account.cpp:59-61`). Ed25519 signing is deterministic, so the bytes can be reproduced.
  - `makeManifest(master, ephemeral, seq, domain)` signs `MAN\0` with both keys (`test/jtx/manifest.h:54-79`).
  - Network ID 21337, reference fee 10 (`SetManifest_test.cpp:92-100`).
  - Known values: 208 B / 21,800 / 218 / 2,180 / 218,000,000 drops (C4).
- `SetManifest_test.cpp@OM` (suite `SetManifest`, app):
  - envelope and storage: submission (`:331`), update and stale rejection (`:380`), revocation (`:416`);
  - ledger reads: retrieval into the cache (`:454`), retrieval by ephemeral key (`:509`);
  - refusals: malformed submissions (`:575`), account delete (`:666`), refused carriers (`:706`), envelope rejections (`:805`);
  - fees and gates: canonical fee (`:952`), amendment gate (`:1253`), network without NetworkID (`:1282`);
  - node behaviour: round start loads (`:1512`), newer cached manifest is published (`:1560`), validation resolves its signing key from the ledger (`:1697`), one ledger read per unknown key and ledger (`:1950`), no canonical Fee at base 0 (`:1993`), verdict before activation is not cached (`:2157`).
- Other OM tests: `src/tests/libxrpl/ledger/ManifestEntry.cpp` (keylet constructor). Autogen round-trips: `protocol_autogen/ledger_entries/ManifestTests.cpp` and `transactions/SetManifestTests.cpp`. Also `LedgerEntry_test`, `Submit_test`, `AccountDelete_test`, `Batch_test`, `InvariantsMisc_test` and `NetworkOPs_test` additions.
- AN only:
  - `SetManifest_test.cpp@AN`: "uov keys stored by their references" (`:1133`), "uov rotation and revocation" (`:1211`), "uov references already in use" (`:1254`), "uov keys need QuantumUOV and OnChainManifests" (`:1295`).
  - `UOVPeerGate_test.cpp@AN`: "A validation or proposal by a reference verifies from the ledger" (`:917`), "A validation before its SetManifest is validated is dropped, not charged" (`:971`), the ManifestLookup cases (`:1042, 1207, 1256`), `[manifest_gossip]` (`:568`).
- xrpl.js `xrplf/uov` @5feb115f75 has **no** SetManifest, `ManifestID` or `manifest_entry` definitions (grep).

## I. Impact on us
**Our Rust SDK needs:**
- Definitions with **switchable numbering** (OM/develop vs AN), next to the PQKeySet switch:
  - `ttMANIFEST_SET` 97/253;
  - `ltMANIFEST` 0x004D/0x021A;
  - `sfManifest` OBJECT 40/240;
  - `sfManifestID` UINT256 43/239 (also optional on AccountRoot);
  - namespace `'M'`/`'&'`;
  - the four TER codes (C1).
- Codec: a nested `sfManifest` object with the manifest fields; 3-byte VL lengths; transactions up to about 94 KB.
- A **canonical envelope builder**, not the normal autofill and sign path. It needs:
  - exactly the fields in C2; `Sequence` 0; no `Flags`, `LastLedgerSequence` or `Memos`;
  - empty `SigningPubKey` and `TxnSignature`;
  - `NetworkID` only above 1024;
  - `Account` = calcAccountID(master), or calcAccountID(`F2` ref) for a UOV master;
  - `Fee` = base × (100 + 10 × manifest bytes), with the overflow checks.
  - Inference: the SDK cannot easily know the open ledger's parent base fee. Calling `submit {"manifest": hex}` and letting the server build the envelope is simpler.
- A manifest builder and signer (`MAN\0` ‖ fields, master + signing). For UOV this reuses the UOV signer. Plus `keylet::manifest` and a decoder for `ltMANIFEST` that rebuilds and verifies the manifest.
- RPC: the `submit` `manifest` parameter; `ledger_entry` `manifest_entry` (`{public_key}` or index).
- Result handling:
  - `telMANIFEST_FEE_MISMATCH` is local: retry at the current fee setting.
  - The three `tef` codes are final.
  - `terNO_ACCOUNT`: fund the master account first.

**Our validator engine needs, to follow such a network:**
- Gating: OnChainManifests in the apply view's rules; QuantumUOV as well for UOV forms. For peer traffic: the validated ledger's rules.
- **Apply SetManifest exactly**, to keep state hashes:
  - the canonical-shape check;
  - the manifest verify in the signature stage;
  - the Fee check against the parent base;
  - no sequence check and no sequence consumption;
  - two `ltMANIFEST` writes with cross `sfManifestID`, erase-and-rewrite on update, the master copy only on revocation;
  - `AccountRoot.sfManifestID`;
  - fee deduction;
  - the two invariants;
  - the `AccountDelete` guard; the Batch and Cosign refusals.
- **Read Manifest entries from the state we mirror.** For each trusted master key from the list, read `keylet::manifest(key or F2 ref)` in the **validated** ledger and rebuild the manifest. Then:
  - check that the stored-under key equals the master key (for UOV, sha512Half(form) = ref);
  - check the key rules and that the sequence is newer;
  - verify both `MAN\0` signatures;
  - update our manifest map.
  Do it once per validated ledger, as AN does, and also at round start, as OM does. Keep **signing `F2` ref → key form** for validation and proposal checks.
- Drop a UOV validation or proposal whose key form is still unknown, **without penalty and without relay**, and schedule one ledger read.
- **Bootstrap**: a cold start on a gossip-off network has no validated ledger to read. We need XU's "below quorum" read or our own equivalent.
- Today our engine stores no manifests and has no ledger reader. Both are new. The ledger itself can be the persistent store.
- Cost: about 94-187 KB of state per UOV validator (D).

**Mainnet today:** nothing changes.
- OnChainManifests is `Supported::No` in every branch and is in no release.
- A current mainnet node does not know tx type 97 or entry type 0x004D. Inference: it would reject such a transaction as an unknown type. If a network ever enabled the amendment, a node without the code would be amendment-blocked, as for any unknown amendment.
- Our engine following mainnet needs no work now. Watch develop for the final numbers.

## J. Credit (where the origin is stated)
- **Commit authorship:** 7f4a4ed90f and 8e7b3859f7 are authored by Richard Holland; Denis Angell committed them (`git log`, OM). The commit titles say "port of Xahau #779" and "port of Xahau #862".
- **PR #8835 body:**
  - "This is a port of Xahau/xahaud#779 and Xahau/xahaud#862 by Richard Holland (RichardAH on GitHub). The first two commits keep his authorship."
  - The per-type preflight structure follows Xahau/xahaud#910 and #932 by tequdev.
  - From #861 it takes only the three `tefMANIFEST_KEY_IN_USE` refusals and the `AccountDelete` guard.
- **The Xahau PRs** (`gh pr view -R Xahau/xahaud`):

  | PR | Author | Merged | Title |
  |---|---|---|---|
  | #779 | RichardAH | 2026-09-07 | Onchain manifests |
  | #862 | RichardAH | 2026-10-05 | On Chain Manifest Canonical Envelope (port from 854) |
  | #861 | RichardAH | 2026-10-11 | On Chain Manifests Directory, Partial Sync and Gossip Bloom Filter |
  | #910 | tequdev | 2026-11-12 | (preflight refactor) |
  | #932 | tequdev | 2026-11-06 | (preflight refactor) |

- **The source files carry no Xahau credit** (grep of OM finds none).
- The GitHub login in the PR text is **RichardAH**, not "RichardXRPL". The UOV port's credit (Xahau #892, same author) is in `rippled-uov-spec.md` J.

## K. Unresolved
1. **How AlphaNet enabled OnChainManifests.** It is `Supported::No` at AN, at `alphanet` @797495e521 and at XU. A build from those neither votes for it nor runs with it enabled without being amendment-blocked (B). Either the deployed build differs from 69ab2cd898, or the nodes used `[features]` presets. The code cannot tell us which. Also "6 SetManifest transactions" for 7 nodes is not checkable from code.
2. **Which numbering AlphaNet runs.** Inference: AN's (253 / 0x021A / `'&'` / 240 / 239 / -301, -103..-105), since AN is "the branch AlphaNet runs". Not confirmed from a live ledger. A `ledger_entry` or `tx` on AlphaNet would settle it.
3. Whether the canonical Fee can drop below the load-scaled floor under heavy load (C4). Inference only; no test.
4. Whether AN's `ledger_entry manifest_entry` accepts a 66-hex `F2` reference. Not tested here.
5. `checkValidity` in AN bounds the manifest at 96,000 even before QuantumUOV, while preflight bounds it by the rules. I saw no byte effect: a UOV form before QuantumUOV is SigBad-not-cached or `temDISABLED` either way. Not exercised.
