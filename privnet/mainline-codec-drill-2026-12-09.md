# Our engine's codec switch, drilled against xrpld 3.5.0 (2026-12-09)

**What this is.** Our validator engine's `main` branch read and wrote the XRP Ledger's binary format through an old fork
of our SDK's codec. The branch `codec/halcyon-0.9` moves it to the SDK's published core (`halcyon-xrpl-core` 0.9 on
crates.io, whose definitions are rippled 3.5.0's), fixes every regression the move brings, and ports the MPT signature
fix of the AlphaNet soak ([`soak-findings-drill-2026-12-09.md`](soak-findings-drill-2026-12-09.md)): a transaction's
signature checked over its own bytes, and a field the engine cannot read refused as xrpld refuses it. Its log is in the
engine's repository (`docs/CODEC-HALCYON-0.9.md` on that branch, local). This run checks it against XRPLF's released
`xrpld` 3.5.0, the version mainnet runs, on a private network: our own transactions of the kinds the switch touches,
each judged by the engine **after** the switch and by the engine **before** it (the deployed `main`), verdict against
xrpld's; then the engine's peer handshake against a node, and the engine's replay of every ledger of the run, whole
state, against xrpld's account hashes. Nothing was sent to mainnet, Testnet, AlphaNet or any public network.

## Results at a glance

| | Result |
|---|---|
| Transactions | **24 rows**, every one submitted to xrpld and checked by both engines first. **All 24 as expected** (xrpld's result and both engines' verdict, reason, RPC answer and feed, written in the driver before the run) |
| xrpld against the engine after the switch | **24 of 24 agree, 0 mismatches**: 19 applied and `Valid`; 5 refused by xrpld (`invalidTransaction`) and `Invalid` |
| `MaximumAmount` (M1-M4) | 7, 16, 19 and 3 digits (1,234,567; 10^15; 2^63 − 1, the largest xrpld allows; 100), signed with secp256k1 and Ed25519: **applied by xrpld, `Valid` after the switch** (RPC `tesSUCCESS`, the feed `sig=OK`). **The engine before the switch refused all four** (an odd number of digits: "encode_for_signing failed: invalid hex"; 16 digits: "signature verification failed"; RPC `temMALFORMED`, the feed `sig=FAIL`): what mainnet's validator answers today |
| MPT holders and payments (Z1-Z2, P1-P3, D1) | `MPTokenAuthorize`, MPT `Payment`s up to an issuance's `MaximumAmount` exactly and of a whole 2^63 − 1 maximum, an `MPTokenIssuanceDestroy`: applied, `Valid` before and after |
| Forgeries (X1-X3) | a flipped `MaximumAmount` byte, a flipped Ed25519 signature byte, a flipped MPT payment amount: refused by xrpld ("fails local checks: Invalid signature."), **"signature verification failed" after the switch** (and before) |
| An unknown field (U1-U2) | a Blob 99 put into a signed Payment, at the top level and inside a `Memo`: refused by xrpld ("Unknown field"), **refused after the switch as xrpld refuses it** (`invalidTransaction: Unknown field (type 7, field 99)`; RPC error `invalidTransaction`; the feed "undecoded"). **The engine before the switch called both `Valid`**: its codec skipped a field it could size, so the signature over the rest verified |
| Controls | four fundings, a `TrustSet`, an IOU payment, two `OfferCreate`s, an XRP payment: applied, `Valid` before and after |
| Peer handshake | the engine after the switch (and before) against n1: **accepted**: xrpld checked the engine's session signature, the engine xrpld's (now with the 0.9 core's `secp256k1::verify`); 21 messages followed in 8 s (1 `Manifests`, 5 `StatusChange`, 9 `ProposeSet`, 6 `Validation`) |
| Whole-ledger replay | from n1's state at ledger 4 (the network had just formed; 4 objects) through ledger 54: **50 ledgers, 19 transactions, every ledger `MATCH`** (the root of the state the engine computed = xrpld's `account_hash`), base root `MATCH`, census 0 mismatches, 0 lazy decode failures; **the same with the engine before the switch**. The MPT objects (issuances with `MaximumAmount`, `OutstandingAmount` at its maximum, holders' `MPTAmount` up to 2^63 − 1, a destroyed issuance) are in those ledgers |
| Isolation | every socket of every node, before and after, on 127.0.0.1; the shared build lock held for the whole run, nodes included; every `xrpld` stopped by its PID; nothing left running. Nothing sent to any public network |
| Attempts | 3: two stopped before any transaction by bugs in the drill's own scripts (§ Failures and lessons); the third is the record |

## The transactions

IDs shortened; every full ID, blob, xrpld answer, metadata and both engines' answers are in
`drill-transactions-2026-12-09-mainline-codec.json`; the ledgers in `drill-ledgers-2026-12-09-mainline-codec.json`.
"After" is the engine on `codec/halcyon-0.9`, "before" the deployed `main` (`faffe5e`). Each answer: the mempool's
verdict (and reason), what the engine's RPC `submit` answers, what `live_viewer`'s feed shows.

| # | Intent | Signed by | ID | xrpld at submit | xrpld final | Ledger | Engine after the switch | Engine before it | After vs xrpld |
|---|---|---|---|---|---|---|---|---|---|
| F1 | Payment: 1,000 XRP from the genesis account to A (secp256k1) | secp256k1 | `3AA6E21DDFCF5705…` | tesSUCCESS | tesSUCCESS | 6 | Valid; RPC `tesSUCCESS`; sig=OK | Valid; RPC `tesSUCCESS`; sig=OK | agree |
| F2 | Payment: 1,000 XRP from the genesis account to B (ed25519) | secp256k1 | `0434992FEE1AD47B…` | tesSUCCESS | tesSUCCESS | 7 | Valid; RPC `tesSUCCESS`; sig=OK | Valid; RPC `tesSUCCESS`; sig=OK | agree |
| F3 | Payment: 1,000 XRP from the genesis account to C (secp256k1) | secp256k1 | `D4C2AED2DC0DA83B…` | tesSUCCESS | tesSUCCESS | 8 | Valid; RPC `tesSUCCESS`; sig=OK | Valid; RPC `tesSUCCESS`; sig=OK | agree |
| F4 | Payment: 1,000 XRP from the genesis account to D (ed25519) | secp256k1 | `FAAD9B34413214AA…` | tesSUCCESS | tesSUCCESS | 9 | Valid; RPC `tesSUCCESS`; sig=OK | Valid; RPC `tesSUCCESS`; sig=OK | agree |
| T1 | `TrustSet`: B trusts C for 1,000 USD | ed25519 | `32952976D10F4EF8…` | tesSUCCESS | tesSUCCESS | 10 | Valid; RPC `tesSUCCESS`; sig=OK | Valid; RPC `tesSUCCESS`; sig=OK | agree |
| I1 | Payment: 100 USD (an IOU) from its issuer C to B | secp256k1 | `7C9DD9BDC6085541…` | tesSUCCESS | tesSUCCESS | 11 | Valid; RPC `tesSUCCESS`; sig=OK | Valid; RPC `tesSUCCESS`; sig=OK | agree |
| O1 | `OfferCreate`: D offers 10 XRP for 10 USD.C | ed25519 | `01D74C75F6C4C775…` | tesSUCCESS | tesSUCCESS | 12 | Valid; RPC `tesSUCCESS`; sig=OK | Valid; RPC `tesSUCCESS`; sig=OK | agree |
| O2 | `OfferCreate`: C offers 10 USD.C for 20 XRP (no crossing: D pays 1 XRP a USD, C asks 2) | secp256k1 | `3095509A2687CD20…` | tesSUCCESS | tesSUCCESS | 13 | Valid; RPC `tesSUCCESS`; sig=OK | Valid; RPC `tesSUCCESS`; sig=OK | agree |
| C1 | Payment: 5 XRP from A to D | secp256k1 | `B3C7BBE24E48B6A3…` | tesSUCCESS | tesSUCCESS | 14 | Valid; RPC `tesSUCCESS`; sig=OK | Valid; RPC `tesSUCCESS`; sig=OK | agree |
| M1 | `MPTokenIssuanceCreate` by A (secp256k1), MaximumAmount 1,234,567 (7 digits) | secp256k1 | `D0918496EC1E7AC7…` | tesSUCCESS | tesSUCCESS | 16 | Valid; RPC `tesSUCCESS`; sig=OK | Invalid: encode_for_signing failed: invalid hex: Odd number of digits; RPC `temMALFORMED`; sig=FAIL | agree |
| M2 | `MPTokenIssuanceCreate` by A (secp256k1), MaximumAmount 1,000,000,000,000,000 (16 digits) | secp256k1 | `06326E6A8E36F5EB…` | tesSUCCESS | tesSUCCESS | 17 | Valid; RPC `tesSUCCESS`; sig=OK | Invalid: signature verification failed; RPC `temMALFORMED`; sig=FAIL | agree |
| M3 | `MPTokenIssuanceCreate` by B (ed25519), MaximumAmount 9,223,372,036,854,775,807 (19 digits) | ed25519 | `E0A0DC66D1A42839…` | tesSUCCESS | tesSUCCESS | 19 | Valid; RPC `tesSUCCESS`; sig=OK | Invalid: encode_for_signing failed: invalid hex: Odd number of digits; RPC `temMALFORMED`; sig=FAIL | agree |
| M4 | `MPTokenIssuanceCreate` by C (secp256k1), MaximumAmount 100 (3 digits) | secp256k1 | `BD106B29444F2C9B…` | tesSUCCESS | tesSUCCESS | 20 | Valid; RPC `tesSUCCESS`; sig=OK | Invalid: encode_for_signing failed: invalid hex: Odd number of digits; RPC `temMALFORMED`; sig=FAIL | agree |
| Z1 | `MPTokenAuthorize`: B holds M1 (A's issuance) | ed25519 | `486B03720CD7D28A…` | tesSUCCESS | tesSUCCESS | 21 | Valid; RPC `tesSUCCESS`; sig=OK | Valid; RPC `tesSUCCESS`; sig=OK | agree |
| Z2 | `MPTokenAuthorize`: D holds M3 (B's issuance) | ed25519 | `7E561812BEC53208…` | tesSUCCESS | tesSUCCESS | 22 | Valid; RPC `tesSUCCESS`; sig=OK | Valid; RPC `tesSUCCESS`; sig=OK | agree |
| P1 | Payment: 1,000 of M1 from its issuer A to B | secp256k1 | `37E93AFA08DF6A3D…` | tesSUCCESS | tesSUCCESS | 23 | Valid; RPC `tesSUCCESS`; sig=OK | Valid; RPC `tesSUCCESS`; sig=OK | agree |
| P2 | Payment: 1,233,567 more of M1 from A to B: M1's OutstandingAmount reaches its MaximumAmount (1,234,567) exactly | secp256k1 | `91174826B98A1926…` | tesSUCCESS | tesSUCCESS | 24 | Valid; RPC `tesSUCCESS`; sig=OK | Valid; RPC `tesSUCCESS`; sig=OK | agree |
| P3 | Payment: 9,223,372,036,854,775,807 of M3 (its whole maximum, 19 digits) from its issuer B (ed25519) to D | ed25519 | `76B338E24EE6B899…` | tesSUCCESS | tesSUCCESS | 25 | Valid; RPC `tesSUCCESS`; sig=OK | Valid; RPC `tesSUCCESS`; sig=OK | agree |
| X1 | `MPTokenIssuanceCreate` by A, MaximumAmount 10^15, the amount's last byte flipped after signing | secp256k1, forged | `00CDA78463453735…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed; RPC `temMALFORMED`; sig=FAIL | Invalid: signature verification failed; RPC `temMALFORMED`; sig=FAIL | agree |
| X2 | `MPTokenIssuanceCreate` by B (ed25519), MaximumAmount 2^63 - 1, a byte of the signature flipped | ed25519, forged | `73F4E84F610E234E…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed; RPC `temMALFORMED`; sig=FAIL | Invalid: encode_for_signing failed: invalid hex: Odd number of digits; RPC `temMALFORMED`; sig=FAIL | agree |
| X3 | Payment: 1,000 of M1 from A to B, the MPT amount's last value byte flipped after signing | secp256k1, forged | `B69A2FCA28C02A5E…` | invalidTransaction | never in a ledger | — | Invalid: signature verification failed; RPC `temMALFORMED`; sig=FAIL | Invalid: signature verification failed; RPC `temMALFORMED`; sig=FAIL | agree |
| U1 | Payment: 1 XRP from A to D, with a Blob 99 (7063 02 ABCD) put in at the top level after signing | secp256k1 | `BB804780D7BF5149…` | invalidTransaction | never in a ledger | — | Invalid: invalidTransaction: Unknown field (type 7, field 99); RPC `invalidTransaction`; undecoded | Valid; RPC `tesSUCCESS`; sig=OK | agree |
| U2 | Payment: 1 XRP from A to D with a Memo, a Blob 99 (7063 01 CD) put inside the Memo after signing | secp256k1 | `5B9B63DA3BBA7E8F…` | invalidTransaction | never in a ledger | — | Invalid: invalidTransaction: Unknown field (type 7, field 99); RPC `invalidTransaction`; undecoded | Valid; RPC `tesSUCCESS`; sig=OK | agree |
| D1 | `MPTokenIssuanceDestroy`: C destroys M4 (MaximumAmount 100, no holders) | secp256k1 | `501ABAB681782C4E…` | tesSUCCESS | tesSUCCESS | 26 | Valid; RPC `tesSUCCESS`; sig=OK | Valid; RPC `tesSUCCESS`; sig=OK | agree |

## What each group showed

**`MaximumAmount` (M1-M4).** The MPT signature fix, live: each transaction was signed by xrpld itself, applied by xrpld,
and is `Valid` to the engine after the switch, which checks a signature over the transaction's own bytes, as xrpld
builds the signing data. The engine before it (the deployed `main`) re-encoded its codec's decode for the check, and its
codec wrote `MaximumAmount` back as hex: 7, 19 and 3 digits (an odd count) did not encode at all, 16 digits encoded as
another number. Its RPC `submit` answered `temMALFORMED` and its feed would show `sig=FAIL`: what the AlphaNet soak saw
and what mainnet's validator answers today. M4's 100 is the value the old canon, under the new codec, would have written
into ledger state as 64; here it is 100 in xrpld's metadata, in the engine's mempool and in the replayed state.

**MPT objects in state (Z, P, D, and the replay).** The holders' opt-ins and the payments exercise `OutstandingAmount`
(up to its `MaximumAmount` exactly, P2) and `MPTAmount` (up to 2^63 − 1, P3), the fields the old canon re-spelled. The
engine after the switch replayed every ledger of the run from xrpld's state and computed every ledger's state root as
xrpld did: no object differs by a byte.

**Forgeries (X1-X3).** A byte flipped after signing, in the amount, in an Ed25519 signature, in an MPT payment's amount:
refused by both. xrpld's answer is `invalidTransaction` ("fails local checks: Invalid signature."); the drilled engine's
RPC answered a bad signature `temMALFORMED`. Aligned afterwards on the same branch (`7c1319a`, 9 December): its RPC
`submit` now answers it as the released xrpld 3.5.0 does, field for field (`invalidTransaction`, "fails local checks:
Invalid signature.", checked against xrpld 3.5.0 in standalone mode); the rows above are the drilled build's answers.

**An unknown field (U1-U2).** The finding of the soak's finding 2, and a sharper one: put into a transaction **after** it
was signed, a field no rippled defines leaves the signature over the other fields intact. xrpld refuses the transaction
when it deserializes it ("Unknown field"). The engine before the switch dropped the field, checked the signature over the
rest and said `Valid` (its RPC `tesSUCCESS`): it would have put such a transaction in its own mempool. After the switch it
refuses it first, as xrpld does, at any depth (U2's field is inside a `Memo`), and reports no fields.

**Handshake and replay.** Both engines completed a peer handshake with xrpld 3.5.0 (each side verifies the other's
session signature before any message) and replayed the run's 50 ledgers to xrpld's account hashes. The engine's own
signatures are byte for byte the old codec's (the engine's `tests/node_signatures.rs`); this shows them accepted by the
other side.

## Failures and lessons

- **Attempt 1** (10:09 local): the network script's one-line Python that lists the validator keys used an escaped quote
  inside an f-string, which this Python refuses; the keys file was not written, the nodes started with no validator list,
  and the run was stopped by its PID after 20 seconds (before any transaction; every `xrpld` stopped, the lock released).
  Fixed: plain `%` formatting, and the script now stops before starting a node when the keys file is missing.
- **Attempt 2** (10:10): the driver's first `sign` call sent the seed as `secret` together with `key_type`; xrpld answers
  "The secret field is not allowed if key_type is used." The driver stopped (`need`), the script stopped the nodes. Fixed:
  the key goes as `seed`. No transaction was submitted.
- **Attempt 3** (10:14-10:17 local, ledgers 5-54): the record.
- The lab's card renderer showed `MaximumAmount` as `Field3_24` in hex (100 as `64`, a misleading picture for this very
  drill): it now names the MPT fields and transaction types and writes the `kSmdBaseTen` UInt64 fields in base 10, as
  rippled's JSON does. 11 cards of the soak-findings drill holding those fields were shot again with the names.

## How to reproduce

```sh
# On the build machine, beside the lab: the engine trees (codec/halcyon-0.9, and main at faffe5e with the SDK of
# validator-k256-vault @48828ff beside it), each built in release with:
#   cargo +1.94.0 build --release -p xrpl-node --bin state_replay --example mempool_check --example handshake_check
# (the two examples build unchanged on faffe5e); copied to ~/pq-work/privnet/bin/mlcodec as <name>_new / <name>_old,
# with xrpld and validator-keys from the xrpld_3.5.0-1_amd64 package (dpkg-deb -x).
LOCK=<the shared build lock> DATE=2026-12-09 bash privnet/with-lock.sh bash privnet/mainline-codec.sh
python3 -I tx-log/build_log.py && bash tx-log/screenshots.sh
```


## Setup

| | |
|---|---|
| Server | XRPLF's released `xrpld` **3.5.0** (the `xrpld_3.5.0-1_amd64` package, `Git commit hash: fc46e966d2`, binary sha256 `f01fc87d519c0737…`), the version mainnet runs; its `validator-keys` from the same package |
| Network | three validators on 127.0.0.1 (peer 16311-16313, admin JSON-RPC 16321-16323, admin WebSocket 16331-16333), `[peer_private] 1` (no automatic outbound connections), each node's `[ips_fixed]` the other two, network 1000, classic validator keys (an Ed25519 master and a secp256k1 signing key each, `validator-keys create_keys` / `create_token`). In genesis: the 39 amendments mainnet had enabled at ledger 107,606,611 that rippled 3.5.0 still lists as features ([`mainline-codec-amendments.txt`](mainline-codec-amendments.txt); the 58 retired ones are on by definition), MPTokensV1 among them. Script: [`mainline-codec.sh`](mainline-codec.sh) |
| The engine after the switch | `codec/halcyon-0.9` @`4824728` (the tree its final gate ran; the log, `d021e25`, is `docs/CODEC-HALCYON-0.9.md`): `halcyon-xrpl-core` 0.9.1 from crates.io; `examples/mempool_check`, `examples/handshake_check` and `state_replay`, release builds (sha256 `57d1cfe6…`, `a282340d…`, `9ed6cae4…`; every binary's in the record, `binaries_sha256`) |
| The engine before it | `main` @`faffe5e` (deployed: the old codec, the k256 fork @48828ff), the same two examples (the files build unchanged there) and its `state_replay`, release builds |
| Signer | xrpld itself: every transaction signed by its `sign` method (admin, 127.0.0.1), secp256k1 and Ed25519 accounts from its `wallet_propose`; the genesis account's public test seed |
| Keys | all throwaway, made during the run; the validator keys stayed on the build machine (mode 700); no record holds a seed or token |

**Method.** Every transaction built with `Sequence` from the open ledger, `Fee` 12 drops, `LastLedgerSequence` 20
ahead, signed by xrpld; a forgery or an unknown field made from the signed blob afterwards; **checked by both engines**
(their `mempool_check`: the mempool's verdict, what `live_viewer`'s feed shows, and what the engine's own RPC `submit`
answers) **before** it went to xrpld; then `submit` to n1 and `tx` until it was in a validated ledger or could not be.
After the transactions: each engine's `handshake_check` against n1's peer port, and each engine's `state_replay` from n1's
whole state at the validated ledger just before the first transaction (`ledger_data`, binary) through every ledger of
the run, `XRPL_FLOW_ENGINE=port` as the live validator runs it: the engine applies each ledger's transactions itself and
compares the root of the state it computed with the `account_hash` xrpld gives the ledger. Every expected result (xrpld's,
and both engines' verdict, reason, RPC answer and feed) is in the driver, [`mainline_codec_drill.py`](mainline_codec_drill.py),
written before the run; the record carries its sha256.

## The rows and what was expected, written before the run

| Rows | What | xrpld | The engine after the switch | The engine before it |
|---|---|---|---|---|
| F1-F4, T1, I1, O1, O2, C1 | controls: four fundings, a TrustSet, an IOU Payment, two OfferCreates (no crossing), an XRP Payment | tesSUCCESS | `Valid`, RPC `tesSUCCESS`, `sig=OK` | the same |
| M1-M4 | `MPTokenIssuanceCreate` with `MaximumAmount` 1,234,567 (7 digits, secp256k1), 10^15 (16, secp256k1), 2^63 − 1 (19, the largest xrpld allows, Ed25519), 100 (3: the value the old canon turned into 64; secp256k1) | tesSUCCESS | `Valid`, `tesSUCCESS`, `sig=OK` | `Invalid`: an odd number of digits does not encode ("encode_for_signing failed: invalid hex"), 16 digits encode as another number ("signature verification failed"); RPC `temMALFORMED`, `sig=FAIL` |
| Z1, Z2 | `MPTokenAuthorize`: holders opt in to M1 (secp256k1 issuer) and M3 (Ed25519 issuer) | tesSUCCESS | `Valid` | `Valid` |
| P1-P3 | MPT Payments: 1,000 of M1; 1,233,567 more, bringing M1's `OutstandingAmount` to its `MaximumAmount` exactly; M3's whole maximum, 2^63 − 1, to one holder | tesSUCCESS | `Valid` | `Valid` |
| X1-X3 | forgeries: M2's kind with the amount's last byte flipped after signing; M3's kind with a signature byte flipped (Ed25519); P1's kind with the MPT amount's last byte flipped | `invalidTransaction` (its local signature check), never in a ledger | `Invalid` "signature verification failed", `temMALFORMED`, `sig=FAIL` | the same, except X2: "encode_for_signing failed" (19 digits) |
| U1, U2 | a field no rippled defines (Blob 99) put into a signed Payment after signing, at the top level and inside a `Memo` | `invalidTransaction` ("Unknown field"), never in a ledger | `Invalid` "invalidTransaction: Unknown field (type 7, field 99)", RPC error `invalidTransaction`, feed "undecoded" | **`Valid`**: the old codec skipped a field it could size, so the signature over the rest verified |
| D1 | `MPTokenIssuanceDestroy` of M4 (no holders) | tesSUCCESS | `Valid` | `Valid` |
| handshake | each engine's peer handshake with n1 | accepts the engine's session signature | completes, n1's messages follow | the same |
| replay | each engine's whole-state replay of every ledger of the run | (the `account_hash` of each ledger) | base root and every ledger `MATCH` | the same |

