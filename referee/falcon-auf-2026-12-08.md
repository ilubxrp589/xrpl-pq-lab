# Falcon-512 against the xrpld code AlphaNet runs: the referee's Falcon suite (2026-12-08)

Real Falcon-512 transactions, signed by our Rust SDK, applied (or refused) by XRPLF's own `xrpld` built from
`xrplf/alphanet-uov-falcon` @`8b755aec22`, the post-quantum code AlphaNet runs. The server ran standalone and offline,
on 127.0.0.1 only, with AlphaNet's network ID (24100) and AlphaNet's post-quantum amendments. Every transaction of the
run is in the [transaction log](../tx-log/), and every request and answer is in the transcript.

**Result: all nine checks (F0–F8) passed on the second run.** 36 submissions and 3 inner `Batch` transactions; each
ended as the referee expected before the run (29 `tesSUCCESS`, 7 refused, none held). The first run stopped at F7 on
an expectation of the referee itself, not of `xrpld` or the SDK's library: the entry index the SDK's `falcon-manifest`
answer names is develop's keylet, not AlphaNet's ([below](#where-this-differs-from-the-specs-or-the-sdk-or-adds-to-them)).

This run also covers the two Falcon submissions made earlier the same day, before the referee existed: their records
were rebuilt from that `xrpld`'s own log and are in the log as the run `falcon-sdk-drill-2026-12-08`
([below](#the-first-falcon-submissions-before-the-referee)).

"The build machine" is the separate machine every build and run used; nothing was built or run on the development
machine. Nothing in this run touched a public network; the AlphaNet drill that followed is written up in
[`alphanet-drill-2026-12-08.md`](alphanet-drill-2026-12-08.md).

## Versions and pins

| What | Pin | Identity |
|---|---|---|
| xrpld | XRPLF/rippled `xrplf/alphanet-uov-falcon` @`8b755aec22774413c135765352ec1cda39f0f0d8`, with AlphaNet's `force_supported` step ([alphanet-build-plan.md](../research/alphanet-build-plan.md) section 4); the same binary as the [UOV suite](uov-auf-2026-12-08.md) | `xrpld version 0.0.0-dev+8b755ae`; SHA-256 `e9f62ece04bfceb9bc8d740b58e0ec4b5e04a379e56a73b98f94a3e0e6cff05f` |
| SDK under test | `pq/algorithms` @`a6a45a6` (ML-DSA-44, UOV and Falcon-512 together; its log is `docs/post-quantum/algorithms-2026-12-08.md` on that branch); the Falcon bytes are those of `falcon-2026-12-08.md` (PQClean falcon-padded-512 from liboqs 0.16.0) | `pq_referee` release build, `--features pq,falcon`, SHA-256 `80c09eefac2fc3720be3823a540d7e2ca68563ac9531f696b2fe53c92f400c25` (the build the SDK's offline smoke test used; `8a1d40e` changed only documents) |
| Harness | [`referee.py`](referee.py) (`--falcon`: checks F0–F8), [`run.sh`](run.sh) (`FALCON=1`), [`xrpld-alphanet.cfg`](xrpld-alphanet.cfg) | the copy on the build machine had the same MD5 as the lab's for every harness file |
| Build machine | Linux 7.0.0-31, Python 3.12.3 | — |

## Method

- **Config** ([`xrpld-alphanet.cfg`](xrpld-alphanet.cfg), unchanged since the UOV suite): one admin JSON-RPC port on
  127.0.0.1:15905, `[peer_private] 1`, no peer port, no `[ips]`, no validators; `-a --start` (standalone, a fresh
  genesis ledger). `[network_id] 24100`; `[amendments]` votes up `Quantum`, `QuantumUOV`, `QuantumFalcon`,
  `OnChainManifests` and `BatchV1_1`, all five enabled on AlphaNet too.
- **Numbers.** Falcon adds no transaction type, field or entry. The SDK's Falcon commands encode a transaction under
  the numbering its `NetworkID` asks for: AlphaNet's for 24100, so every transaction here is numbered as on AlphaNet
  (`SetManifest` 253, `Manifest` entry 0x021A in key space `'&'`, `PQKeySet` 242 for the UOV signer's key).
- **Isolation.** The run held the build machine's shared build lock from before `xrpld` started until after it stopped
  (`flock <build lock> … bash run.sh`); `run.sh` stops the xrpld it started before it exits, and no `xrpld` was left
  running. Each run records the server's sockets before and after (`sockets-transcript-sdk-falcon-*.txt`): the
  127.0.0.1:15905 listener only, no outbound connection.
- **Expectations first.** Every expected result is written in [`referee.py`](referee.py) before the run; the referee
  stops at the first one that fails and writes the transcript up to there.
- **Randomness.** Falcon signing is randomized (a 40-byte nonce and a 48-byte sampler seed per signature). The SDK
  draws them from the operating system, except in one step of F2, where `--random <hex>` gives the 88 bytes so that the
  same signature can be made twice.
- **Records.** The transcripts keep every request and answer. Throwaway test secrets are redacted (family seeds;
  `validation_create`'s `validation_private_key`, which for `key_type: falcon` is the 1,756-character `L9…` token of
  the 1,281-byte secret key); the redactor then checks that no redacted value is left anywhere and that nothing shaped
  like a Falcon secret key (2,562 hex digits starting `59`) or an `L9…`/`ML…` token remains. The SDK reports secret
  keys only by their SHA-256. Public keys, signatures, blobs and hashes are kept; long hex strings (UOV key forms, the
  manifests) are kept once, in `hex_blobs`, under the SHA-256 of their bytes. The server's host name is replaced by
  `build-machine`.

Commands (build machine, from `~/pq-work/referee`):

```text
# the SDK's tool (pq/algorithms @a6a45a6; 8a1d40e changed only documents), under the lock and the disk/RAM guard
cargo build --release -p halcyon-xrpl-core --features pq,falcon --example pq_referee

# the Falcon suite
flock <build lock> env XRPLD=~/pq-work/bin/xrpld-auf-8b755ae CONF=xrpld-alphanet.cfg \
    TOOL=<pq_referee> FALCON=1 NAME=transcript-sdk-falcon-8b755ae-alphanet LEDGERS=<file> bash run.sh
```

## The checks

| Check | What | Result |
|---|---|---|
| **F0** | The referee itself: 0 peers, `network_id` 24100, the five amendments enabled, no `WitnessSeparation` | **PASS.** Base fee 10 drops, reserve 1 XRP |
| **F1** | `wallet_propose` and `validation_create` with `key_type: falcon` against the SDK, for 6 SDK seeds, 3 seeds `xrpld` made and rippled's seeded vector (seed `00..0F`) | **PASS.** For all 10: the address, the 897-byte key (header `09`), the `ht…` token `wallet_propose` answers and the `hf…` token `validation_create` answers (1,232 characters each), and the `L9…` secret token (compared by SHA-256) are the same on both sides. The vector gives key hash `0415C929…A0DE` and `rEhdoydvjTGJ5L3UQE2vn9Du2nQDNt1gtK`, as rippled and xrpl.js publish |
| **F2** | Falcon payments | **PASS.** The SDK's (`8D9F3664…FA22`, ledger 5): `tesSUCCESS`, `xrpld`'s ID = the SDK's, the ledger holds the SDK's blob, the sender paid 10 XRP + **10 drops** (the base fee: Falcon adds none). The same payment signed twice from one `--random` stream gave the same bytes (88 bytes drawn; the signature's first 40 after the `0x39` header are the stream's nonce), the operating system's randomness another valid signature; the stream's one applied (`45D81CDD…CECE`). `xrpld` `sign` with `key_type: falcon` for an account of its own seed (`5C22D6F7…625D`): the SDK verifies its 666-byte signature, re-encodes the blob byte for byte, refuses it with one bit flipped; applied |
| **F3** | Multi-sign with Falcon and the other key types | **PASS.** A SignerList of a Falcon, a secp256k1, an ML-DSA-44 (raw 1,312-byte key) and a UOV signer (by its 21-byte `F1` reference; its key published first by `PQKeySet`, 46,603 drops), quorum 4. One blob from the SDK with four `Signers` (`50170FAB…EA48`): `tesSUCCESS`, fee 50 (base × 5); the SDK verifies it with `xrpld`'s own `PQPublicKey` entry. The same four kinds of `Signers` through `submit_multisigned` (`A04F1CE8…11CB`): `tesSUCCESS`, `xrpld`'s ID = the SDK's |
| **F4** | `Batch` with Falcon outer and inner signers | **PASS.** All or nothing, signed with Falcon, `BatchSigners` a Falcon key (897 bytes) and an ML-DSA-44 key (1,312 bytes), three inner payments (`CE8CD4A1…844A`, fee 70 = base × (2 + 3 + 2)): `tesSUCCESS`, all three inner payments `tesSUCCESS` in the same ledger |
| **F5** | A payment channel with a Falcon key | **PASS.** `PaymentChannelCreate` with the 897-byte Falcon key as the channel's `PublicKey` (`26083E0B…0AB7`). The SDK's 666-byte claim signature: `xrpld`'s `channel_verify` says `true`, and `false` with one byte flipped. A claim carrying the flipped signature → **`temBAD_SIGNATURE`** "Malformed: Bad signature.", nothing changed, the channel paid nothing. The claim with the SDK's signature (`334DB1FC…81D9`) → `tesSUCCESS`, channel `Balance` 3 XRP, the destination +3 XRP less its fee |
| **F6** | Forged Falcon signatures | **PASS.** Four forgeries of one genuine payment, made by the SDK's `falcon-forge`: one bit flipped (666 bytes), the compressed form with its zero padding removed (654 bytes), a padding byte set to `0x01`, the header byte changed. Each → `invalidTransaction` "fails local checks: Invalid signature.", and each changed nothing (Sequence, balance); the SDK refused each first. The genuine payment (`2D9B89A0…2236`) then applied |
| **F7** | `submit {"manifest": hex}` of validator manifests with Falcon keys (`SetManifest`, 253) | **PASS.** A Falcon master + Falcon signing manifest of **3,144 bytes**. With one `MasterSignature` byte flipped → `invalidParams` ("The manifest does not parse or verify, or it has no canonical Fee."), nothing written. The SDK's envelope one drop under the fee → `invalidTransaction` "Fee is not the canonical SetManifest fee for this server's open ledger". `submit` → `SetManifest` `AB75935D…04F2`, `tesSUCCESS`, **fee 315,400 drops**, Sequence 0, empty `SigningPubKey`/`TxnSignature`, `NetworkID` 24100, Account = the account ID of the 897-byte master; **`xrpld`'s envelope is the SDK's byte for byte**. Both `Manifest` entries at SHA-512Half(`00 26` ‖ key), each holding both 897-byte keys and naming the other; the SDK rebuilds the manifest from either copy byte for byte. AccountRoot `ManifestID` = the master copy; OwnerCount 0. The master's revocation (1,575 bytes, fee 158,500, `45895A97…632A`) leaves one copy, at the master. Then, each charged exactly its fee: Falcon + Falcon with a 22-byte domain (**3,168 bytes**, the size of each AlphaNet validator's manifest; fee 317,800), secp256k1 + Falcon (1,682 bytes, 169,200), Ed25519 + Falcon (1,676 bytes, 168,600) and **Falcon master + UOV signing key** (48,309 bytes, 4,831,900) |
| **F8** | Every ledger of the run through the SDK's `verify_ledger_response` (AlphaNet's numbers) | **PASS.** 29 ledgers with transactions, 32 transactions (Batch, PQKeySet, Payment, PaymentChannelClaim, PaymentChannelCreate, SetManifest, SignerListSet): each header hashes to its `ledger_hash`, the transactions with their metadata rebuild its `transaction_hash`, every blob hashes to its ID; none of the 7 forged blobs' IDs is in any of them |

Full hashes, results and ledgers are in [`../tx-log/transactions.csv`](../tx-log/transactions.csv) (run
`referee-sdk-falcon-8b755ae-alphanet-2026-12-08`); every request and answer is in the transcript.

### The fees

| Transaction | Bytes priced | Rule (AlphaNet, `8b755aec22`) | Expected | Charged |
|---|---|---|---|---|
| Payment signed with Falcon | — | the base fee; Falcon adds no fee (spec E4) | 10 | 10 (measured from balances) |
| Multi-signed Payment, 4 signers | — | base × (1 + signers) | 50 | 50 (measured) |
| `Batch` of 3 inner transactions, 2 `BatchSigners` | — | base × (2 + 3 + 2) | 70 | `Fee` 70, accepted (not measured from balances) |
| `PaymentChannelCreate`, `PaymentChannelClaim` | — | the base fee | 10 | 10 (the claim measured) |
| `PQKeySet` publishing the UOV signer's key | 46,593 | base + 1 drop per byte | 46,603 | `Fee` 46,603, accepted |
| `SetManifest`, Falcon + Falcon | 3,144 | base × (100 + 10 × bytes) | 315,400 | 315,400; 315,399 refused |
| `SetManifest`, revocation of the Falcon master | 1,575 | as above | 158,500 | 158,500 |
| `SetManifest`, Falcon + Falcon with a 22-byte domain | 3,168 | as above | 317,800 | 317,800 |
| `SetManifest`, secp256k1 + Falcon | 1,682 | as above | 169,200 | 169,200 |
| `SetManifest`, Ed25519 + Falcon | 1,676 | as above | 168,600 | 168,600 |
| `SetManifest`, Falcon + UOV | 48,309 | as above | 4,831,900 | 4,831,900 |

The base fee was 10 drops and the open ledger never escalated (one transaction per ledger).

### The transactions in the log

The passing run added 39 rows to [the transaction log](../tx-log/): 36 submissions and the 3 inner transactions of its
`Batch`. The first run, which stopped at F7, added 30 (F0–F6 passed the same way, then F7's first four
submissions). Every row was as expected; `build_log.py --check` is clean, and its consistency checks (every hash =
SHA-512Half of its blob, every validated row in the ledgers F8 read, every transaction of those ledgers a row, every
hex blob = its digest) found nothing new.

## The first Falcon submissions (before the referee)

Earlier on 8 December, while the SDK's Falcon work was being tested, a throwaway driver submitted two payments the SDK
signed to a standalone `xrpld` of the same commit (only `QuantumFalcon` enabled): a copy with one byte in the middle of
its 666-byte signature flipped (`invalidTransaction` "fails local checks: Invalid signature.", nothing changed), then
the genuine one (`606ABE19…36F0`, `tesSUCCESS`, ledger 5, the balance 1,000,012 drops lower). The SDK's own log
describes it (`falcon-2026-12-08.md`, "The drill"). Its driver printed to a console and was removed, so that run kept
no record of its own; but its `xrpld` logged at DBG level, and that log holds every RPC reply of the run, verbatim and
in order. [`falcon_sdk_drill_record.py`](falcon_sdk_drill_record.py) copies the 11 replies into
[`falcon-sdk-drill-2026-12-08.json`](falcon-sdk-drill-2026-12-08.json) (it stops unless they are exactly the replies
the driver's requests would get, in that order; it changes only the host name). The record is complete enough for the
log: both blobs (the refused one from `xrpld`'s echo of the request), every result, the genuine payment's ID, ledger
and metadata, and the account before and after. Two things it does not hold: the refused copy's ID (no record names it;
the card computes it from the blob), and a `tx` answer for the genesis funding (its ledger and result are read from the
next `account_info`, which names it as the account's `PreviousTxnID`). The raw log stays with the lab's raw records
(SHA-256 in the record).

## Where this differs from the specs or the SDK, or adds to them

1. **The SDK's `falcon-manifest` names develop's keylet, not AlphaNet's.** A manifest carries no `NetworkID`, so the
   example's Falcon manifest commands (`falcon-manifest`, `falcon-revoke`, `falcon-validator-token`) compute the
   `Manifest` entry index under develop's numbering (key space `'M'`, 0x004D: `0A2E666E…D432` for the first run's
   master), while AlphaNet's `xrpld` stores it under `'&'` (0x0026: `7AC6C912…7499`). The first run stopped there. The
   manifest bytes are the same under every numbering; only the index differs. The referee now takes AlphaNet's
   keylets from `uov-manifest-entry`, which runs under AlphaNet's numbering, and checks that the two differ. The
   library is right (`keylet::manifest` follows the definitions in scope); the example's answer is the one to change
   (left undone, below).
2. **`sign` refuses AlphaNet's `NetworkID` on `pq/algorithms`.** Found when the AlphaNet drill started: since the
   numbering profiles, develop's definitions refuse a transaction with `NetworkID` 24100
   (`CoreError::WrongDefinitions`), so `pq_referee sign` could no longer sign an ML-DSA-44 payment for AlphaNet, as it
   did on 4 December. Fixed in the example (`pq/algorithms` @`e44cbce`): `sign`, `msign` and the drill commands encode
   such a transaction under AlphaNet's numbering, and `verify` decodes it the same way. The referee ran before that
   commit and used no such command.
3. **The unpadded (compressed) signature is refused with the same message as the others.** The spec has `xrpld`
   refuse any length but 666 before decoding (`FalconAlgorithm.cpp:51-61`); the answer is the generic
   "Invalid signature.", so a log cannot tell a length refusal from a failed verification.
4. **A forged claim signature is `temBAD_SIGNATURE` at submit** ("Malformed: Bad signature."): `PaymentChannelClaim`
   checks the claim in preflight; nothing is applied or charged.
5. **A Falcon master may sign for a UOV signing key on AlphaNet's code** (spec H.5): the 48,309-byte manifest applied,
   and its signing key's copy is found by the UOV key's `F2` reference.
6. **Confirmed as the spec computed them** (spec E4, H.6): the manifest sizes (3,144; 3,168; 1,682; 1,676), the
   `SetManifest` fee (317,800 for 3,168 bytes), the keylet SHA-512Half(`00 26` ‖ 897 bytes), the account of a Falcon
   master (RIPEMD-160(SHA-256(897 bytes))), no extra fee for Falcon transactions, and the tokens' prefixes and lengths.
7. **Everything else matched the specs and the SDK**, including `xrpld`'s verification of signatures made by another
   implementation (the SDK's), which the spec listed as untested anywhere (§L.2).

No bug was found in the SDK's library code.

## Failures and lessons

- **A command that has no `NetworkID` cannot choose a numbering.** The Falcon commands choose AlphaNet's numbering
  from a transaction's `NetworkID`; a manifest has none, so its entry index came out under develop's. Check every
  derived value an answer reports (here, a keylet), not only the bytes it signs.
- **Moving a failed run's record aside keeps the dated name for the passing run.** The first transcript is kept as
  `transcript-sdk-falcon-8b755ae-alphanet-2026-12-08-1429.json` (`run.sh`'s same-day naming), and its console log
  still names the plain path it was first written to.
- **A forgery needs a signature with padding.** Two of the four forgeries change the zero padding at the end of a
  padded signature; the referee re-signs (randomized) until the signature ends in a zero byte. Both runs got one at
  the first try.

## Left undone

- **The example's Falcon manifest commands** should report the entry index under AlphaNet's numbering too (or take a
  network), so a referee does not need `uov-manifest-entry` for it.
- **The xrpl.js cross-check** for Falcon (`xrplf/falcon` of xrpl.js): not run here; the SDK's tests already regenerate
  xrpl.js's fixture signature byte for byte.
- **Falcon validators on the private network** are written up in [`../privnet/falcon-2026-12-08.md`](../privnet/falcon-2026-12-08.md).

## Files

| File | What |
|---|---|
| [`transcript-sdk-falcon-8b755ae-alphanet-2026-12-08.json`](transcript-sdk-falcon-8b755ae-alphanet-2026-12-08.json) | the Falcon suite: every request, answer, SDK call and expectation (redacted; long hex strings in `hex_blobs`) |
| [`transcript-sdk-falcon-8b755ae-alphanet-2026-12-08-1429.json`](transcript-sdk-falcon-8b755ae-alphanet-2026-12-08-1429.json) | the first run, stopped at F7 |
| `sockets-transcript-sdk-falcon-*.txt` | the server's sockets before and after each run |
| [`run-output-falcon-8b755ae-alphanet-2026-12-08-1433.log`](run-output-falcon-8b755ae-alphanet-2026-12-08-1433.log), [`run-output-falcon-8b755ae-alphanet-2026-12-08-1429.log`](run-output-falcon-8b755ae-alphanet-2026-12-08-1429.log) | the console of each run |
| [`falcon-sdk-drill-2026-12-08.json`](falcon-sdk-drill-2026-12-08.json), [`falcon_sdk_drill_record.py`](falcon_sdk_drill_record.py) | the first Falcon submissions, from `xrpld`'s log, and the script that made the record |
| [`../tx-log/`](../tx-log/) | the transaction log, rebuilt with these runs |

The binary ledgers F8 read (0.7 MB) are kept with the raw records, outside the repository.
