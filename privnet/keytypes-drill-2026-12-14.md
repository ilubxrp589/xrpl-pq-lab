# Every key type as a channel key and a message key: xrpld 5f17c29 and our engine (2026-12-14)

The fourth mempool drill ([`mempool-drill-2026-12-14.md`](mempool-drill-2026-12-14.md) was the third). It closes
open question Q4 of our engine's three-algorithm work. XRPLF's `xrpld` at `5f17c29` (the code AlphaNet runs) holds
three transaction fields to `enabledPublicKeyType(key, rules)`:

- a `PaymentChannelCreate`'s `PublicKey` (`temMALFORMED`);
- a `PaymentChannelClaim`'s `PublicKey` when it carries a `Signature` (`temMALFORMED`, before the signature);
- a non-empty `AccountSet` `MessageKey` (`telBAD_PUBLIC_KEY`).

That function takes secp256k1 and Ed25519 always. ML-DSA-44 needs `Quantum`, Falcon-512 `QuantumFalcon`, ML-DSA-65,
SLH-DSA and SHRINCS their own amendments, and P-256 `Passkey`. A UOV reference is never taken.

Our engine had checked those fields for ML-DSA-65, SLH-DSA and SHRINCS only. Two tests written first showed the gap.
With feature `pq`, 128 of 360 answers differed: a Falcon-512 channel key with `QuantumFalcon` off, for example, was
`Valid` in the engine and `temMALFORMED` in xrpld. Without `pq`, against mainline's rule (secp256k1 and Ed25519
only), 16 of 30 differed. The engine now follows the rule for every key type, in both builds and both profiles
(test branch `pq/algorithms`, `f7dee398`; the mapping's §10).

## Results at a glance

| | Result |
|---|---|
| Networks | three private networks of xrpld 5f17c29, three classic secp256k1 validators each, 127.0.0.1 only, network 24199: the seven key-type amendments **all off** (K-off), **all on** (K-on), and **mixed** (K-mix: Quantum, QuantumMLDSA65, QuantumShrincs on; QuantumFalcon, QuantumSphincs, Passkey, QuantumUOV off) |
| Rows | **96**: per net, 2 fundings and, for 10 key forms, a channel create, a claim and a `MessageKey` |
| As expected | **96 of 96**, both sides, against the verdicts committed before the first submission (engine `75a7fd66`, §10.5) |
| Agree | **95** |
| Documented differences | **1**, written down in advance: a P-256 claim under `Passkey` (xrpld verifies it; the engine has no P-256 verification and holds it) |
| **Mismatches** | **0** |
| Engine suites | feature `pq` 2,563 passed, 0 failed, 7 ignored; default 2,429 passed, 0 failed, 6 ignored |

## The rows

Per cell: xrpld's answer ("applied": `tesSUCCESS`, in a validated ledger) / the engine's verdict, taken before xrpld
saw the transaction. C: channel create, L: claim, M: `MessageKey`.

| # | Key form | K-off: C · L · M | K-on: C · L · M | K-mix: C · L · M |
|---|---|---|---|---|
| 1 | secp256k1 | applied / Valid · applied / Valid · applied / Valid | applied / Valid · applied / Valid · applied / Valid | applied / Valid · applied / Valid · applied / Valid |
| 2 | Ed25519 | applied / Valid · applied / Valid · applied / Valid | applied / Valid · applied / Valid · applied / Valid | applied / Valid · applied / Valid · applied / Valid |
| 3 | ML-DSA-44 | temMALFORMED / Invalid · temMALFORMED / Invalid · telBAD_PUBLIC_KEY / Held | applied / Valid · applied / Valid · applied / Valid | applied / Valid · applied / Valid · applied / Valid |
| 4 | Falcon-512 | temMALFORMED / Invalid · temMALFORMED / Invalid · telBAD_PUBLIC_KEY / Held | applied / Valid · applied / Valid · applied / Valid | temMALFORMED / Invalid · temMALFORMED / Invalid · telBAD_PUBLIC_KEY / Held |
| 5 | UOV account reference (F1) | temMALFORMED / Invalid · temMALFORMED / Invalid · telBAD_PUBLIC_KEY / Held | temMALFORMED / Invalid · temMALFORMED / Invalid · telBAD_PUBLIC_KEY / Held | temMALFORMED / Invalid · temMALFORMED / Invalid · telBAD_PUBLIC_KEY / Held |
| 6 | UOV validator reference (F2) | temMALFORMED / Invalid · temMALFORMED / Invalid · telBAD_PUBLIC_KEY / Held | temMALFORMED / Invalid · temMALFORMED / Invalid · telBAD_PUBLIC_KEY / Held | temMALFORMED / Invalid · temMALFORMED / Invalid · telBAD_PUBLIC_KEY / Held |
| 7 | ML-DSA-65 | temMALFORMED / Invalid · temMALFORMED / Invalid · telBAD_PUBLIC_KEY / Held | applied / Valid · applied / Valid · applied / Valid | applied / Valid · applied / Valid · applied / Valid |
| 8 | SLH-DSA-SHA2-128s | temMALFORMED / Invalid · temMALFORMED / Invalid · telBAD_PUBLIC_KEY / Held | applied / Valid · applied / Valid · applied / Valid | temMALFORMED / Invalid · temMALFORMED / Invalid · telBAD_PUBLIC_KEY / Held |
| 9 | SHRINCS | temMALFORMED / Invalid · temMALFORMED / Invalid · telBAD_PUBLIC_KEY / Held | applied / Valid · applied / Valid · applied / Valid | applied / Valid · applied / Valid · applied / Valid |
| 10 | P-256 | temMALFORMED / Invalid · temMALFORMED / Invalid · telBAD_PUBLIC_KEY / Held | applied / Valid · temBAD_SIGNATURE / Held (documented) · applied / Valid | temMALFORMED / Invalid · temMALFORMED / Invalid · telBAD_PUBLIC_KEY / Held |

- **Each gate is independent**, on both sides: in K-mix, ML-DSA-44, ML-DSA-65 and SHRINCS keys were applied in all
  three fields while Falcon-512, SLH-DSA and P-256 keys were refused.
- **A UOV reference is never a channel key or a message key** in xrpld, even with `QuantumUOV` on.
- **P-256 under `Passkey`** (AlphaNet enables it) is taken as a channel key and a message key by both. Its claim,
  with 64 bytes that are no P-256 signature, xrpld refused as `temBAD_SIGNATURE`: it checks P-256 claim signatures. The
  engine holds such a claim and never relays it. That is the one known difference.

## Setup

| | |
|---|---|
| Server | XRPLF `xrpld` at `5f17c293ab`, built from source, sha256 `e68e3674bf9c3797e46ccba65e2cbcb6848e3638fb2b025c2bbc0904acf7e555` (the binary of the third drill) |
| Engine | `pq/algorithms` @`f7dee398`, the example `pq_mempool_check`, debug build, feature `pq`, profile AlphaNet, the rules read from the ledger; sha256 `f86d4efda910b1f5185ead6d7686bc5d1cd65fc6a394e3d0840d5f1c1308d06f` |
| SDK | `pq_referee` from `pq/shrincs` @`e8df739`, sha256 `05b76edc8c3deddf3f401f060e5f260b55fa99cd70be525a14a7b37b0efdec91`, with `--profile alphanet --network-id 24199` |
| Keys | secp256k1, Ed25519, ML-DSA-44, Falcon-512, ML-DSA-65, SLH-DSA and SHRINCS from the SDK (`keys-as` of a fresh seed); each claim signature from `channel-claim`, checked by the SDK's `claim-verify` before it was sent. UOV references from `uov-keygen`; P-256 as its shape only (`F6` and 64 random bytes). All throwaway; no record holds a seed |
| Amendments | in `[features]` and `[amendments]`; an amendment not on also in `[veto_amendments]` (all seven are `DefaultNo` at 5f17c29, so the veto only rules out a default vote). The `feature` RPC confirmed each net before its first submission |
| When | K-off 20:20-20:22 UTC, K-on 20:22-20:25, K-mix 20:26-20:28 |
| Fees | base 10 drops, reserve 1 XRP + 0.2 XRP per object |

The claims of refused types named the secp256k1 channel; those of the SDK's types carried a real signature by their
own key over it. xrpld refused them by type, before the signature or the channel, and so did the engine.

## The data

- [`drill-transactions-2026-12-14-keytypes-off.json`](drill-transactions-2026-12-14-keytypes-off.json), [`-on.json`](drill-transactions-2026-12-14-keytypes-on.json), [`-mix.json`](drill-transactions-2026-12-14-keytypes-mix.json): every row, with xrpld's whole `submit`
  answer, its final result and metadata, the blob, the engine's verdict and reasons against the validated and the
  current ledger, the expected answers, and the public keys used.
- [`drill-ledgers-2026-12-14-keytypes-off.json`](drill-ledgers-2026-12-14-keytypes-off.json), [`-on.json`](drill-ledgers-2026-12-14-keytypes-on.json), [`-mix.json`](drill-ledgers-2026-12-14-keytypes-mix.json): the ledgers the rows were validated in.

## The scripts

The third drill's [`three.sh`](three.sh) and [`three_drill.py`](three_drill.py), with three new modes: `kt-off`,
`kt-on` and `kt-mix` (classic validators, the amendments, the veto), the key-type rows (`drill_keytypes`), the
expected verdicts (`kt_expected`, the same table as §10.5), and an offline check of every key type's claim signature
(`smoke-keytypes`). The earlier modes are unchanged.

## What's left

- **P-256 on AlphaNet.** AlphaNet enables `Passkey` (its public `feature` answer, 14 December), and our engine verifies no P-256 signature. This drill covers P-256 only as a channel key and a message key; a transaction *signed* by a P-256 key was not tested here.
