# UOV and Falcon-512: our SDK against XRPLF's xrpl.js, both ways, judged by AlphaNet's xrpld (2026-12-08)

Our Rust SDK and XRPLF's own JavaScript library, xrpl.js, were checked against each other for UOV and Falcon-512, the
way check x checked them for ML-DSA-44: the same keys from the same seeds; each library's signatures verified by the
other; transactions encoded to the same bytes under AlphaNet's numbering; forgeries refused by both. Then both
libraries' transactions, and transactions carrying signatures from both at once, were submitted to XRPLF's `xrpld`
built from `xrplf/alphanet-uov-falcon` @`8b755aec22`, the post-quantum code AlphaNet runs. It ran standalone and
offline, on 127.0.0.1 only, with AlphaNet's network ID (24100) and post-quantum amendments, as for the
[UOV](uov-auf-2026-12-08.md) and [Falcon](falcon-auf-2026-12-08.md) suites. Nothing touched a public network.

**Result: every check passed (UX0–UX6 for UOV, FX0–FX7 for Falcon-512), and the two libraries agree with each other and
with `xrpld` on every byte compared: 649 comparisons for UOV and 1,052 for Falcon, none disagreeing.**
- **Keys:** 64 UOV seeds and 123 Falcon seeds gave the same keys in the SDK, in xrpl.js and in `xrpld`. For Falcon this
  closes the gap the [spec](../research/rippled-falcon-spec.md) left open (L1): byte equality of xrpl.js's noble keygen
  with PQClean's had been shown for one seed only.
- **Signatures, byte for byte:** given one UOV salt, the SDK and xrpl.js made the same UOV signatures, so the same
  `PQKeySet`, payment and `Signers` entry. Given the same 88 random bytes, the SDK (PQClean, as `xrpld`) and xrpl.js
  (noble) made the same Falcon-512 signatures, payment and claim. Otherwise each verified the other's, and
  both verified `xrpld`'s.
- **xrpld:** 42 submissions besides 19 fundings (three runs), all as expected:
  - 30 applied, with 6 inner `Batch` payments: payments, `PQKeySet`s, multi-signed payments whose `Signers` came from
    both libraries (two Falcon and two UOV signers on one payment), and `Batch`es with one library's outer signature
    and the other's `BatchSigner`;
  - 9 forgeries, each refused by both libraries and by `xrpld`;
  - 2 `PQKeySet`s one drop under the fee, refused;
  - 1 payment by an unpublished key's reference, held as `terNO_PQ_KEY` and never applied.

**No disagreement between the libraries was found.** What differs is listed [below](#disagreements-and-differences):
one difference in how JSON writes a UInt64, which stopped the first UOV run on the referee's own comparison, and what
xrpl.js cannot do (Falcon tokens, `PQKeySignature`, on-chain manifests, both algorithms in one branch).

"The build machine" is the separate machine every build and run used; nothing was built or run on the development
machine. Every transaction of the runs is in the [transaction log](../tx-log/), each with its screenshot.

## Versions and pins

The xrpl.js heads were read again with `gh api repos/XRPLF/xrpl.js/branches/<ref>` at 2026-12-08 22:07:45Z, just
before the build. Neither had moved since the specs read them on 12-05 and 12-08.

| What | Pin | Identity |
|---|---|---|
| xrpl.js for UOV | XRPLF/xrpl.js `xrplf/alphanet-quantum-uov` @`cfd6d692ab1cce647f61cbe1881a2c9388ee53ae` (2026-12-04 01:11Z): `xrplf/uov` @`5feb115f75` + AlphaNet's UOV numbers (`5f37f9e2fc`) + ML-DSA-44 ([UOV spec](../research/rippled-uov-spec.md) I) | `xrpl` 5.4.0, `ripple-keypairs` 3.1.0, `ripple-binary-codec` 2.11.1; UOV is xrpl.js's own TypeScript port of pqov (`signing-schemes/uov/ov.ts`) |
| xrpl.js for Falcon-512 | XRPLF/xrpl.js `xrplf/falcon` @`3522e88f8f02dc5b046b426a06dcacf6cc85de10` (2026-12-06 23:39Z): main @`ae78d9ac49` + 4 commits ([Falcon spec](../research/rippled-falcon-spec.md) G) | `xrpl` 5.4.0, `ripple-keypairs` 3.1.0; Falcon is `@noble/post-quantum` **0.7.1** (`falcon512padded`), the version `package-lock.json` locks |
| xrpld | XRPLF/rippled `xrplf/alphanet-uov-falcon` @`8b755aec22774413c135765352ec1cda39f0f0d8` with AlphaNet's `force_supported` step: the binary of the UOV and Falcon suites | `xrpld version 0.0.0-dev+8b755ae`; SHA-256 `e9f62ece04bfceb9bc8d740b58e0ec4b5e04a379e56a73b98f94a3e0e6cff05f` |
| SDK | `pq/algorithms` @`ba25e66` = `f5244e2` + one commit to the `pq_referee` example only (`--salt`, `claim-verify`; [below](#method)) | `pq_referee` release build, `--features pq,falcon`, SHA-256 `3c31601749438bae06653c3f4bd489b3f84f541fd17b7aa99c536a2cce363c78` |
| Harness | [`referee.py`](referee.py) (`--uovx`: UX0–UX6, `--falconx`: FX0–FX7), [`run.sh`](run.sh) (`UOVX=1`, `FALCONX=1`), [`xrpljs_tool.cjs`](xrpljs_tool.cjs), [`xrpld-alphanet.cfg`](xrpld-alphanet.cfg) (unchanged) | MD5 on the build machine = the lab's: `referee.py` `3d561cc3…` (the first UOV run: `e00b27e1…`, before the fix below), `run.sh` `364603c3…`, `xrpljs_tool.cjs` `9f593dfd…`, config `38473cf8…` |
| Build machine | Linux 7.0.0-31, Python 3.12.3, Node 22.23.5, npm 10.9.9 | — |

Not used, but new since the specs: xrpl.js **`xrplf/alphanet-pq-kem`** @`ec0d7b6d4cd5b808974c0552119792ffea42a433`
(2026-12-08 07:27Z, "Encrypt memos to an account's ML-KEM-1024 key"). It carries UOV, Falcon, ML-DSA-44 and SLH-DSA in one
branch, with AlphaNet's UOV numbers (`PQKeySet` 242, `PQPublicKey` 532, `terNO_PQ_KEY` −1) plus a `KEMKeySet` (254).
Its UOV files (`ov.ts`, `uov/index.ts`) and its Falcon file (`falcon/index.ts`) have the same git blob IDs as the two
branches tested here (`aeec8ec2`, `0959d7fb`, `5e8e7795`), so the crypto tested here is the crypto it carries. It is
the one xrpl.js branch that could verify the two-algorithm transactions of FX3 in one place.

## Method

- **Builds** (build machine, under the shared build lock and the disk/RAM guard): each xrpl.js branch in its own
  folder, `~/pq-work/xrpljs-uov` and `~/pq-work/xrpljs-falcon` (377 MB each), with `npm ci` and `npx lerna run build`,
  npm's cache inside `~/pq-work` (it already held every package, 145 MB). The SDK's example was rebuilt and its tests
  run under the same lock.
- **The xrpl.js driver.** [`xrpljs_tool.cjs`](xrpljs_tool.cjs), the 12-04 ML-DSA-44 driver, now also answers the
  SDK's `uov-*` and `falcon-*` commands with the same JSON: keys from a seed, `sign`, `msign`, a `PQKeySet` proof (a), a
  `BatchSigner`, xrpl.js's `multisign`, verify, encode and decode, and the definitions. Each command loads the checkout
  of its algorithm. The driver uses xrpl.js's own API throughout: `Wallet.fromSeed`, `Wallet.sign`,
  `verifySignature`, `ripple-keypairs` `verify`, `signMultiBatch`, `multisign`, `signPaymentChannelClaim` /
  `verifyPaymentChannelClaim` and the codec. There are two exceptions, both used to give the two libraries the same
  randomness:
  - `--salt <hex>` signs a UOV transaction through xrpl.js's own `signWithSalt` (`signing-schemes/uov/index.ts:96`),
    the function its random-salt `sign` wraps.
  - `--random <hex>` signs a Falcon transaction or claim through `falcon512padded.sign` of the noble 0.7.1 that xrpl.js
    locks, with `opts.random` returning the given bytes. noble draws the 40-byte nonce, then the 48-byte sampler seed
    from it (`falcon.ts:2206-2240, 2340-2352`, noble 0.7.1), in PQClean's order. xrpl.js's own `sign` passes noble 48
    bytes of `extraEntropy` instead, which seed an AES-CTR generator (`falcon/index.ts:41-54`), so a stream cannot be
    given through it.
- **The SDK side** is `pq_referee` at `ba25e66`. That commit adds two things to the example only, both needed for
  the comparisons here:
  - `--salt <hex>` on `uov-sign`, `uov-msign` and `uov-pqkeyset-a`, through `uov::sign_with_salt`. Falcon already had
    `--random`.
  - `claim-verify`, so that the SDK can check a claim signature xrpl.js made.
  
  Its 5 example tests pass, clippy `-D warnings` is clean, and rustfmt has nothing to change in the file.
- **Three-way comparisons.** Each check compares what the SDK, xrpl.js and, where it has one, `xrpld` answer. Each
  comparison, agreeing or not, goes into the transcript's `comparisons` list, and the check ends by expecting that all
  of its comparisons agree. So a disagreement is recorded before the run stops on it. Expected results are fixed in
  [`referee.py`](referee.py) before the run, as in every suite. Where a library is known to lack a feature, the
  expectation says so in advance:
  - xrpl.js's numbering lacks the 8 on-chain-manifest items (spec I.1);
  - it cannot write Falcon tokens (spec G);
  - it has no `PQKeySignature` helper (spec I.5).
- **Seeds.** Besides seeds each side drew at random, each suite derives seeds from a public label: the 16 bytes of
  seed *i* are the first 16 of SHAKE256(`"<label> <i>"`). Anyone can re-derive the same keys. Three edge seeds are
  added: `00…00`, `FF…FF` and `000102…0F`, rippled's and xrpl.js's seeded Falcon vector. Family seeds are redacted in
  the transcripts as always, but these are reproducible from [`referee.py`](referee.py).
- **Bulk logging.** The UOV keys of UX1 are compared by the SHA-256 of their 46,593-byte key form. The transcript keeps
  those answers with each long hex string replaced by `sha256:<digest> (<n> bytes, not kept)`, about 6 MB less. Every
  key form that a transaction carries is kept whole, in its blob.
- **Isolation.** Each run held the build machine's shared build lock from before `xrpld` started until after it
  stopped (`with-lock.sh … bash run.sh`). `run.sh` stopped its `xrpld`; none was left running. The server's sockets
  before and after each run show only the 127.0.0.1:15905 listener (`sockets-transcript-sdk-x-*.txt`).
- **Records** are redacted with `tools/redact_transcripts.py`: 789, 814 and 1,659 values, 0 left. The server's host
  name reads `build-machine`, and `~` replaces the home folder in the console logs. One change to the (local)
  redactor was needed: the three public edge entropies above are no longer searched for as leftovers. 32 zeros also
  occur in hashes and padding, so the first pass flagged the all-zero seed's bytes in two files. The edge seeds'
  family seeds are still redacted where they stand.

Commands (build machine):

```text
# xrpl.js, each branch in its own folder, npm's cache in ~/pq-work (lock + guard)
npm ci --no-audit --no-fund && npx lerna run build
# the SDK's example (lock + guard)
cargo build --release -p halcyon-xrpl-core --features pq,falcon --example pq_referee
cargo test  --release -p halcyon-xrpl-core --features pq,falcon --example pq_referee
# the two cross-checks, each under the lock
env XRPLD=~/pq-work/bin/xrpld-auf-8b755ae CONF=xrpld-alphanet.cfg TOOL=<pq_referee> \
    TOOL2="node ~/pq-work/referee/xrpljs_tool.cjs" UOVX=1 NAME=transcript-sdk-x-uov-8b755ae-alphanet bash run.sh
env … FALCONX=1 NAME=transcript-sdk-x-falcon-8b755ae-alphanet bash run.sh
```

## The checks

### UOV: xrpl.js `xrplf/alphanet-quantum-uov` (run `referee-sdk-x-uov-8b755ae-alphanet-2026-12-08`, 18 s)

| Check | What | Result |
|---|---|---|
| **UX0** | The referee as in U0. `xrpld`'s `server_definitions` read by the SDK and by xrpl.js's `definitions.json` | **PASS.** The SDK recomputes the hash `9A4F67BD…` and holds all 16 post-quantum items. xrpl.js holds 8 of them, each numbered as `xrpld` numbers it: `PQKeySet` 242, `PQPublicKey` 532, `terNO_PQ_KEY` −1, `PQPublicKeyType` 247, `PQKeyID` 254, `PQPublicKeyData` 245, `PQPublicKey` 246, `PQKeySignature` 247 (not a signing field, as in `xrpld`). It lacks the 8 on-chain-manifest items. **No name that both know is numbered otherwise** (same / differ / only `xrpld` / only xrpl.js: types 30/0/0/1, entries 30/0/2/3, transactions 76/0/5/8, results 196/0/12/0, fields 345/0/17/21; the "only" names are other features, such as XChain in xrpl.js) |
| **UX1** | The same UOV keys from the same seeds, three ways | **PASS, 577 comparisons.** 64 seeds: 50 from the label, 3 edge seeds, 4 the SDK drew, 4 xrpl.js drew, 2 `xrpld` drew, and XRPLF's wallet vector. For each, the SDK, xrpl.js and `xrpld` (`wallet_propose`, `validation_create`) agree on the address, the `F1` reference, the key form (46,593 bytes, by SHA-256), the `F2` reference, the node ID and the 32-byte seed (by SHA-256). xrpl.js's `deriveAddress(key form)` = the key ID's address. The wallet vector gives its published key ID, `F2` and seed in both libraries |
| **UX2** | `PQKeySet` (242) from xrpl.js; each library reads the other's | **PASS, 12 comparisons.** xrpl.js's `PQKeySet` one drop under the fee (46,602) → `telINSUF_FEE_P`, nothing changed; the SDK verified it first (by the key it carries) and re-encoded it byte for byte. **With one salt given to both, the SDK and xrpl.js built the same 46,807-byte blob** (`40F9492A…8BDD`), applied, charged exactly 46,603. Its `PQPublicKey` entry is at the SDK's keylet and holds xrpl.js's key. xrpl.js decodes the entry's bytes (`ledger_entry` binary) into `xrpld`'s JSON and encodes them back byte for byte. The SDK's `PQKeySet` (`5A5A7083…5794`) was verified by xrpl.js and applied. xrpl.js's `PQKeySet` for the key of `xrpld`'s seed (`F7F5F191…0608`) was verified by the SDK and applied. The SDK's proof (b) (`059E5548…CAC`): xrpl.js verifies the secp256k1 signature, encodes the same bytes from the SDK's JSON, and reports that it cannot check the `PQKeySignature`; applied |
| **UX3** | Payments by `F1` reference, both ways | **PASS, 10 comparisons.** **With one salt, the same payment blob from both** (`1F00B978…C52E`), each library verifying the other's with `xrpld`'s entry; applied. The SDK's payment (`F2C84AA9…F46F`) was verified by xrpl.js with `xrpld`'s entry and applied. xrpl.js's (`F93F4683…7C40`, a 135-byte signature by the 21-byte `F1`) was verified by the SDK and applied. `xrpld`'s `sign` (`7E8CC789…96C4`) was verified by both, re-encoded by both, called Invalid by both with a byte flipped, and applied. The destination received 13 XRP |
| **UX4** | One transaction, signatures from both libraries | **PASS, 6 comparisons.** A SignerList of two UOV signers, quorum 2. With one salt, both libraries make the same `Signers` entry. xrpl.js signs for A and the SDK for B: through `submit_multisigned` (`6080023A…BB80`) and as one blob from xrpl.js's `multisign` (`1BCB46C0…CFC0`), both applied, both verified by both libraries. A `Batch` with xrpl.js's outer `F1` signature and the SDK's `F1` `BatchSigner` (`666CE013…C5C2`): verified by both, applied with its two inner payments |
| **UX5** | Forgeries | **PASS, 5 comparisons.** Both libraries say Invalid, and `xrpld` refuses each with `invalidTransaction` "fails local checks: Invalid signature.", changing nothing, for: xrpl.js's payment with signature byte 60 flipped; the SDK's with byte 130 flipped (in the salt); xrpl.js's signature under another published key's `F1`; and xrpl.js's `PQKeySet` with a signature byte flipped (no entry written). A payment by the `F1` of an unpublished key: **both libraries answer `Unresolved(<key id>)`**, `xrpld` `terNO_PQ_KEY` (−1), never applied |
| **UX6** | Every ledger of the run, in both libraries | **PASS, 39 comparisons.** 19 ledgers, 21 transactions (Batch, PQKeySet, Payment, SignerListSet). The SDK rebuilds every ledger's hashes. xrpl.js decodes every transaction and encodes it back byte for byte, and its IDs are `xrpld`'s and the SDK's. None of the 6 refused blobs is in any ledger. A `PQKeySet` deleting by `PQKeyID` (254, not submitted): xrpl.js encodes the SDK's JSON to the SDK's bytes |

### Falcon-512: xrpl.js `xrplf/falcon` (run `referee-sdk-x-falcon-8b755ae-alphanet-2026-12-08`, 45 s)

| Check | What | Result |
|---|---|---|
| **FX0** | The referee; xrpl.js `xrplf/falcon`'s numbering against `xrpld`'s | **PASS.** xrpl.js numbers every name it shares with `xrpld` as `xrpld` does (types 30/0/0/1, entries 29/0/3/3, transactions 75/0/6/8, results 195/0/13/0, fields 340/0/22/21). It has none of the 16 post-quantum items: Falcon adds none (spec H). The UOV signers of FX3 are therefore handled by the UOV branch |
| **FX1** | The same Falcon keys from the same seeds, three ways | **PASS, 985 comparisons.** **123 seeds**: 100 from the label, 3 edge seeds (`00…00`, `FF…FF`, and `00…0F`, the published vector: key hash `0415C929…A0DE`, `rEhdoydvjTGJ5L3UQE2vn9Du2nQDNt1gtK` in both libraries), 8 the SDK drew, 8 xrpl.js drew, 4 `xrpld` drew. For each, the SDK (PQClean keygen) and xrpl.js (noble keygen) agree on the address, the 897-byte public key, its SHA-512Half and the 1,281-byte secret key (by SHA-256). `xrpld` agrees on the address and the key, and the SDK and `xrpld` agree on the `ht…`, `hf…` and `L9…` tokens. xrpl.js writes no token ([below](#disagreements-and-differences)) |
| **FX2** | Payments, both ways | **PASS, 7 comparisons.** **The same 88 random bytes gave PQClean (the SDK) and noble (xrpl.js) the same 666-byte signature and blob** (`0C2A3C8F…9D0C`), applied. The SDK's payment (operating-system randomness, `39C25043…7339`) was verified by xrpl.js's `verifySignature` and applied. xrpl.js's `Wallet.sign` payment (`93AE5D7F…A51C`) was verified by the SDK and applied. `xrpld`'s `sign` (`77E30047…1BF3`) was verified by both, ID and re-encoding equal, and applied |
| **FX3** | Falcon and UOV signers, two signed by each library, on one transaction | **PASS, 4 comparisons.** Each UOV signer's key was published by the library that signs with it (xrpl.js's `PQKeySet` and the SDK's, both applied). A SignerList of four, quorum 4: a Falcon key and a UOV key signed by xrpl.js, a Falcon key and a UOV key signed by the SDK. `submit_multisigned` (`2475E8DD…1C7B`) and xrpl.js's `multisign` of the same four kinds of entries (`92C393B0…FC51`), both applied, fee 50. The SDK verifies all four signers. xrpl.js verifies each signer in the branch of its algorithm: neither branch here knows the other's keys ([below](#disagreements-and-differences)) |
| **FX4** | `Batch`, one library's outer signature, the other's `BatchSigner` | **PASS, 4 comparisons.** xrpl.js's outer Falcon signature with the SDK's Falcon `BatchSigner` (`6DE7C989…5A97`), and the SDK's outer signature with xrpl.js's `BatchSigner` from `signMultiBatch` (`5F5B82E6…0350`). Both libraries verify every signature. Both applied, with their four inner payments |
| **FX5** | A Falcon payment channel | **PASS, 6 comparisons.** xrpl.js's `PaymentChannelCreate` with the 897-byte key (`1B8503C6…B01D`), verified by the SDK. **The same 88 random bytes gave the same claim signature from both.** xrpl.js's `signPaymentChannelClaim` signature: the SDK's `claim-verify` and `xrpld`'s `channel_verify` say true. The SDK's: xrpl.js's `verifyPaymentChannelClaim` and `channel_verify` say true. With one byte flipped, all three say false, and a claim carrying it → `temBAD_SIGNATURE`. The claim with xrpl.js's claim signature, signed by xrpl.js (`82C0B59E…4F3C`): `tesSUCCESS`, channel `Balance` 3 XRP |
| **FX6** | Forged Falcon signatures on an xrpl.js payment | **PASS, 4 comparisons.** The SDK's `falcon-forge` broke a payment xrpl.js signed (one ending in zero padding) four ways: a bit flipped, the compressed form (657 bytes), a padding byte set to `0x01`, the header byte changed. For each, the SDK, xrpl.js's `verifySignature` and `ripple-keypairs` `verify` say false. `xrpld` refuses each (`invalidTransaction`) and nothing changes. The genuine payment (`F9B044E4…7BE7`) then applied |
| **FX7** | Every ledger of the run, in both libraries | **PASS, 42 comparisons.** 21 ledgers, 25 transactions (Batch, PQKeySet, Payment, PaymentChannelClaim, PaymentChannelCreate, SignerListSet). The SDK rebuilds every ledger's hashes. xrpl.js decodes every transaction and encodes it back byte for byte with `xrpld`'s ID (the `PQKeySet`s in the UOV branch, which alone knows type 242). None of the 5 refused blobs is in any ledger |

Full hashes, results and ledgers are in [`../tx-log/transactions.csv`](../tx-log/transactions.csv); every request,
answer, tool call, expectation and comparison is in the transcripts.

### The transactions in the log

67 rows, each with its screenshot in [`../tx-log/screenshots/`](../tx-log/screenshots/README.md) (67 PNGs, 8.5 MB):

| Run | Rows | Applied | Refused | `ter`, never applied |
|---|---|---|---|---|
| `referee-sdk-x-uov-8b755ae-alphanet-2026-12-08-1732` (the first UOV run, stopped at the end of UX2) | 10 | 9 | 1 | 0 |
| `referee-sdk-x-uov-8b755ae-alphanet-2026-12-08` | 27 (2 inner) | 21 | 5 | 1 |
| `referee-sdk-x-falcon-8b755ae-alphanet-2026-12-08` | 30 (4 inner) | 25 | 5 | 0 |

The log's signing-tool column names both libraries where both signed:
- `our SDK and xrpl.js (the same bytes)` for the 4 blobs both made byte for byte (UX2.6 in both UOV runs, UX3.1,
  FX2.5);
- `our SDK + xrpl.js` for the 7 transactions that carry signatures from each (UX4.3-5, FX3.7-8, FX4.1-2).

A forgery of an xrpl.js blob that our SDK broke is xrpl.js's, with a note saying how it was broken.

## Disagreements and differences

**Between the libraries: none.** In both runs that completed, every key, signature verdict, ID, encoding and decoding
compared agreed, and each agreed with `xrpld` wherever `xrpld` answers the same question. Below is every difference
the runs met, and which side matches `xrpld`.

1. **UInt64 in JSON (the first UOV run stopped on it; not a byte difference).** UX2 compared xrpl.js's decoding of the
   `PQPublicKey` entry's bytes with `xrpld`'s JSON as text. The only difference was `OwnerNode`: `xrpld` writes `"0"`,
   xrpl.js `"0000000000000000"`.
   - `xrpld`'s `STUInt64::getJson` prints the value with `std::to_chars` in base 16 and no padding
     (`src/libxrpl/protocol/STInteger.cpp:201-218@8b755ae`). xrpl.js's `UInt64.toJSON` prints all 8 bytes as 16 hex
     digits (`ripple-binary-codec/src/types/uint-64.ts:112-122`).
   - Both mean the same 8 bytes: xrpl.js encoded the entry back to `xrpld`'s bytes exactly. Neither side is wrong;
     the referee's comparison was.
   - Fix: UX2 compares UInt64 fields (`OwnerNode`, `DestinationNode`, `BookNode`, `LowNode`, `HighNode`) as
     numbers. That run's record is kept as
     [`transcript-sdk-x-uov-8b755ae-alphanet-2026-12-08-1732.json`](transcript-sdk-x-uov-8b755ae-alphanet-2026-12-08-1732.json):
     its 10 submissions are in the log, and its UX1 had already compared the same 50 label seeds and 3 edge seeds,
     with 10 other random ones, without a disagreement (577 comparisons).
2. **xrpl.js writes no Falcon key token.** `encodeAccountPublic` and `encodeNodePublic` take only 33-byte keys
   (`expectedLength: 33`, `ripple-address-codec/src/xrp-codec.ts:231-239`). For the 897-byte key they throw
   "unexpected_payload_length: bytes.length does not match expectedLength." (`:117`).
   - `xrpld` answers the 1,232-character `ht…` (`wallet_propose`) and `hf…` (`validation_create`) tokens, and the
     1,756-character `L9…` secret, and the SDK makes the same tokens for all 123 seeds. **The SDK matches `xrpld`**;
     xrpl.js has no such feature (the spec's G, now shown).
   - It matters only for validator and node keys: accounts and transactions carry the raw key.
3. **xrpl.js's UOV private key is `F0 01` ‖ the 32-byte seed (34 bytes)** (`uov/index.ts:21-22`). `xrpld`'s
   `validation_create` and the SDK hold the bare 32-byte seed. The seed inside is the same for all 64 seeds. It is
   local only: no wire format carries it (spec I.3).
4. **xrpl.js cannot check a `PQKeySignature`** (proof (b)): it has no helper (spec I.5). It does treat field 247 as not
   signed, as `xrpld` does: it verified the secp256k1 signature of the SDK's proof (b) and encoded its bytes.
   `xrpld` applied it. So **xrpl.js reads proof (b) correctly but cannot build or verify one**.
5. **xrpl.js's AlphaNet branch has no on-chain-manifest items** (`SetManifest` 253, `Manifest` entry 538 and field 240,
   `ManifestID` 239, the four manifest results). UX0 confirms they are the only 8 post-quantum items missing, so
   xrpl.js cannot encode a `SetManifest` envelope. The SDK holds all 16, as `xrpld` does.
6. **No single xrpl.js branch of the two verifies a transaction with both Falcon and UOV signers.** In FX3 the UOV
   branch refused the Falcon keys and the Falcon branch refused the `F1` references. Each answered `invalid_key` and
   listed the formats it knows (`ripple-keypairs/src/utils/getAlgorithmFromKey.ts:96`). The full text is in the
   transcript and in FX3's detail in the run log. Each branch verified its own signers, and together they cover all
   four. The SDK and `xrpld` handle both algorithms in one place. `xrplf/alphanet-pq-kem` (above) would, by its code,
   but it was not built here.
7. **No randomness hook in xrpl.js's `Wallet`**, so the byte-for-byte comparisons used xrpl.js's own `signWithSalt` and
   noble's `random` option ([Method](#method)). That is a test convenience, not a defect. The randomized paths
   (`Wallet.sign`, `signPaymentChannelClaim`) were checked separately and verified both ways.

**The one-seed gap, closed.** The Falcon spec (L1) recorded that noble's keygen had been shown equal to PQClean's for
seed `00…0F` only. Here 123 seeds, among them `00…00` and `FF…FF`, gave the same 897-byte key and the same 1,281-byte
secret key in both, and the same key in `xrpld`. Signing is also equal, not only compatible. Given the same nonce and
sampler seed, noble's and PQClean's signatures were identical in FX2 (a payment) and FX5 (a claim), and in an offline
smoke test before the runs.

## Failures and lessons

- **Compare bytes, or values, not JSON text.** The first UOV run stopped on xrpld's and xrpl.js's JSON spellings of
  the same UInt64. Where the run compares JSON across implementations, it now normalises the types whose text form
  differs.
- **A pinned salt or random stream turns "both verify" into "both make the same bytes".** For UOV the salt fixes the
  signature. For Falcon the 88 bytes (nonce, then sampler seed) fix it, in PQClean and noble alike. That is a much
  stronger statement than mutual verification, and it is cheap: one option in each driver.
- **Record every comparison, then expect them all to agree.** A check that stops at the first mismatch hides the rest.
  The `comparisons` list keeps all 1,701 of the completed runs, so a reader sees what was compared, not only that it
  passed.
- **A redactor's leftover search must skip public vectors.** The all-zero seed's bytes also occur as plain zeros. The
  edge seeds are now named public, and the first, flagged pass was redone from the unredacted copies, so that the
  final "0 left" is a real search, not a second pass over already-redacted files.
- **A combined branch can make a cross-check simpler.** Two xrpl.js branches were needed because no single one of the
  two pinned branches has both algorithms. `xrplf/alphanet-pq-kem` appeared the same day with both.
- The FX3 detail line in the run log carries xrpl.js's full `invalid_key` messages, each with the whole rejected key.
  They are verbatim and correct, but long. A later run could shorten them; this one was not re-run for wording.

## Left undone

- **xrpl.js's autofill of a `PQKeySet` fee** (base + bytes × load factor, spec I.6) is not checked. It needs an
  xrpl.js `Client`, which talks WebSocket, and the referee serves admin HTTP only. Adding a WebSocket port to the
  config is possible, but it changes the harness every suite shares.
- **`xrplf/alphanet-pq-kem`** (UOV, Falcon, ML-DSA-44, SLH-DSA and ML-KEM in one branch) is not built or run. Its UOV and
  Falcon files equal the tested ones (blob IDs), so only its codec additions and the one-branch verification of mixed
  transactions would be new.
- **xrpl.js `xrplf/uov` @`5feb115f75`** (develop-track numbering, `terNO_PQ_KEY` −81) is not tested: it matches neither
  AlphaNet nor rippled's develop branch (spec I and K). Its UOV crypto files are the ones tested here (blob IDs).
- **Multi-signed `BatchSigners`** (a `BatchSigner` with its own `Signers`) are not exercised. Neither library's driver
  builds one here.
- The tx-log's pins file (`tools/pq_pins.json`, local) does not list the two xrpl.js pins; the watcher reports only
  the pins it lists.

## Files

| File | What |
|---|---|
| [`transcript-sdk-x-uov-8b755ae-alphanet-2026-12-08.json`](transcript-sdk-x-uov-8b755ae-alphanet-2026-12-08.json) | the UOV cross-check: every request, answer, tool call, expectation and comparison (redacted; long hex strings in `hex_blobs`) |
| [`transcript-sdk-x-uov-8b755ae-alphanet-2026-12-08-1732.json`](transcript-sdk-x-uov-8b755ae-alphanet-2026-12-08-1732.json) | the first UOV run, stopped at the end of UX2 (renamed with its start time, as the Falcon suite's first run was) |
| [`transcript-sdk-x-falcon-8b755ae-alphanet-2026-12-08.json`](transcript-sdk-x-falcon-8b755ae-alphanet-2026-12-08.json) | the Falcon cross-check |
| `sockets-transcript-sdk-x-*-8b755ae-alphanet-*.txt` | the server's sockets before and after each run |
| [`run-output-x-uov-8b755ae-alphanet-2026-12-08-1733.log`](run-output-x-uov-8b755ae-alphanet-2026-12-08-1733.log), [`…-1732.log`](run-output-x-uov-8b755ae-alphanet-2026-12-08-1732.log), [`run-output-x-falcon-8b755ae-alphanet-2026-12-08-1734.log`](run-output-x-falcon-8b755ae-alphanet-2026-12-08-1734.log) | the console of each run (the first run's log names its record before the rename) |
| [`xrpljs_tool.cjs`](xrpljs_tool.cjs) | the xrpl.js driver (ML-DSA-44, UOV, Falcon-512) |
| [`referee.py`](referee.py), [`run.sh`](run.sh) | the suites (`--uovx`, `--falconx`) and the runner (`UOVX=1`, `FALCONX=1`) |
| [`../tx-log/`](../tx-log/) | the transaction log and screenshots, rebuilt with these runs (545 rows) |
