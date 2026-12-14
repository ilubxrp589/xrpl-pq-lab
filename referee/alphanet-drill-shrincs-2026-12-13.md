# SHRINCS on XRPLF's public AlphaNet (2026-12-13)

XRPLF switched on **SHRINCS** on AlphaNet on 11 December (amendment `QuantumShrincs`) and moved every validator's
master and signing key, and the validator-list publisher's keys, to it. SHRINCS is a hash-based signature scheme from
a draft BIP: a 49-byte key, and either a short *stateful* signature (548 to 4,619 bytes, each leaf usable once) or a
*stateless* one (exactly 5,777 bytes, usable any number of times). The same night as the
[ML-DSA-65 and SLH-DSA drill](alphanet-drill-mldsa65-slhdsa-2026-12-13.md), our Rust SDK gained SHRINCS keys (test
branch [`pq/shrincs`](https://github.com/ilubxrp589/xrpl-sdk/tree/pq/shrincs) @`0628caa`), and this drill put them on
AlphaNet. Every transaction was signed by our SDK and submitted to XRPLF's public AlphaNet (network 24100) through its
public JSON-RPC server.

The steps:

- SHRINCS payments, one of them signed twice first to show the signature is deterministic;
- a Falcon account paying with a SHRINCS regular key;
- one payment multi-signed by a SHRINCS, an ML-DSA-65 and an SLH-DSA key;
- a `Batch` signed with SHRINCS with an ML-DSA-65 `BatchSigner`, and one signed with SLH-DSA with a SHRINCS
  `BatchSigner`;
- a payment channel with a SHRINCS key, claimed and closed by its destination;
- four forgeries;
- five `AccountDelete`s that returned all the XRP left to the faucet's account.

Before anything was submitted, our SDK also verified every SHRINCS signature in AlphaNet's live validator list: 15
signatures, 9 stateful and 6 stateless.

**Result: 21 submissions, all as expected.** 17 applied (`tesSUCCESS`), with the 4 inner `Batch` payments also applied;
4 refused at submit and never in a validated ledger. All five accounts were deleted and the channel closed, so nothing
the drill made is left on AlphaNet. The explorer screenshots were taken the same night, one for each transaction
(inner ones included) that reached a validated ledger.

Every row is in the [transaction log](../tx-log/) as run `alphanet-drill-shrincs-2026-12-13`, with a card and the
explorer screenshot beside it ([gallery](../tx-log/screenshots/README.md#alphanet-drill-shrincs-2026-12-13)).

The run's date is 13 December US Eastern time; on AlphaNet's clock (UTC) the transactions closed on 14 December,
04:30:42 to 04:46:00.

## What ran where

| What | Pin | Identity |
|---|---|---|
| AlphaNet | XRPLF's public test network, network ID 24100; JSON-RPC `https://alphanet.rpc.xrplf.org`, faucet `https://alphanet.faucet.xrplf.org/accounts`, validator list `https://alphanet.vl.xrplf.org/vl.json`, explorer `https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/<ID>` | `build_version` `3.5.0-alphanet.3+5f17c29`, which takes SHRINCS from AppliedPQC/shrincs-rs @`4bef57d3b9`; `server_definitions` hash `42FEACC3E793389C5C866D7F34DB4B4BF6486468591DFA4AC634C9F43E64AEA7`; enabled: `Quantum`, `QuantumUOV`, `QuantumFalcon`, `QuantumShrincs`, `QuantumMLDSA65`, `QuantumSphincs`, `OnChainManifests`, `ConfidentialTransferLattice`, `BatchV1_1`; base fee 10 drops, reserve 1 XRP + 0.2 XRP per object, load factor normal at the start |
| SDK | `pq_referee`, the SDK's drill tool, from [`pq/shrincs`](https://github.com/ilubxrp589/xrpl-sdk/tree/pq/shrincs) @`0628caa`, `--features falcon,mldsa65,slhdsa,shrincs`, release build | SHA-256 `5e8d3ba53fe84305f5d5b132df30214abb2d4e9d7968364e0b57c6361e7b5746` |
| Driver | [`alphanet_drill_shrincs.py`](alphanet_drill_shrincs.py), run on the build machine; it talks only to AlphaNet's public endpoints | the helpers of [`alphanet_drill.py`](alphanet_drill.py) (submit, wait, record), new steps |
| Explorer screenshots | [`../tx-log/explorer_shots.sh`](../tx-log/explorer_shots.sh) + [`../tx-log/shoot_explorer.cjs`](../tx-log/shoot_explorer.cjs), on the separate render host | headless Firefox through geckodriver, software rendering |

**The SDK's SHRINCS**, as XRPLF's branch `xrplf/alphanet-shrincs` @`c9e7eeeb5e` defines it (the code AlphaNet runs).
The SDK's
[documentation](https://github.com/ilubxrp589/xrpl-sdk/blob/pq/shrincs/docs/post-quantum/shrincs-2026-12-13.md) has
every rule with its source line in xrpld, and the tests.

| | SHRINCS |
|---|---|
| Scheme | the draft BIP SHRINCS (`SHRINCS/shrincs-bip` @`f6ec72b`), SHA-256 only, empty context; stateful paths (WOTS+C one-time signatures in a tree) and a stateless SLH-DSA-style path |
| Library | AppliedPQC/shrincs-rs @`4bef57d3b9` (CC0), the one xrpld uses, vendored into the SDK as the crate `halcyon-xrpl-shrincs`; no line of the scheme changed |
| `KeyType` | 7 |
| Key on the ledger | 49 bytes: `F7`, `pk_seed` and two 16-byte roots |
| Signature | stateless: exactly 5,777 bytes (first byte `FF`); stateful: 548 to 4,619 bytes |
| What is signed | SHA-512Half of the signing data, like secp256k1 (Falcon, ML-DSA and SLH-DSA sign the data itself) |
| Keys | an account key from a family seed: SHA-512 of a role tag and the 16 seed bytes gives the 48-byte SHRINCS seed; the account tree has 32 stateful leaves |
| Our SDK signs | **stateless only**: deterministic, 5,777 bytes, safe to repeat. It verifies both kinds. *Update, 14 December:* it now also signs statefully, with a crash-safe leaf counter ([the stateful drill](alphanet-drill-shrincs-stateful-2026-12-14.md)) |
| Size of a signed Payment | 5,917 bytes |

**Why stateless only.** A stateful SHRINCS signature uses up one leaf of the key's tree. Two different messages signed
with the same leaf let anyone watching forge signatures for that key. A program that signs again after a crash, a
restart or a restored backup can reuse a leaf without knowing it. XRPLF's xrpld signs only stateless too. Its
validator-key tool keeps a counter file per key, and its xrpl.js branch counts in memory, so a new `Wallet` from the
same seed starts at leaf 0 again. Our SDK makes no stateful signature until it has a crash-safe counter.

*Update, 14 December:* the SDK now has that counter and signs statefully too, opt-in per key (a leaf file written
to disk before each signature, one signer at a time). Drilled on AlphaNet the next night, 50 of 50 as expected:
[`alphanet-drill-shrincs-stateful-2026-12-14.md`](alphanet-drill-shrincs-stateful-2026-12-14.md).

**Checked before anything was submitted.**

- The SDK's keys match xrpld's and xrpl.js's published vectors: the account key of seed `snMwVWs2hZzfDUF3p2tHZ3EgmyhFs`
  (`F74526AC…`, `rp4sjGtLGKoMGNri5vHmhx93U3hMW7gkAj`), xrpld's validator signing key and stateful signature, and
  xrpl.js's key of seed `sp6JdwovBCsiwnMhXuvZGZtPUoGVj` (`F7B6634E…`). All 12 rows of the draft's test vectors pass,
  and the stateless row is re-signed byte for byte.
- AlphaNet's `server_definitions`, as in the earlier drills: the SDK recomputed the hash (`42FEACC3…`) and read it as
  the AlphaNet profile. SHRINCS adds no field or transaction type; the one difference from the SDK's bundled set is
  the lattice field `ConfidentialAdds`, which no transaction here carries. The driver also required
  `QuantumShrincs`, `QuantumMLDSA65`, `QuantumSphincs`, `QuantumFalcon` and `BatchV1_1` to be enabled.
- **AlphaNet's live validator list** (74,126 bytes, SHA-256 `e1c0c153…0931`, list sequence 1797013071, fetched at
  04:29:41 UTC): the SDK verified all 15 SHRINCS signatures in it.

| Signature | Key | Path | Bytes | Verifies |
|---|---|---|---|---|
| the publisher's manifest | publisher master | stateful, leaf 1 at height 254 | 548 | yes |
| the publisher's manifest | publisher signing key | stateful, leaf 0 at height 245 | 693 | yes |
| the list itself | publisher signing key | stateful, leaf 20 at height 245 | 693 | yes |
| each of the 6 validators' manifests | validator master | stateful, leaf 1 at height 251 | 596 | yes (6 of 6) |
| each of the 6 validators' manifests | validator signing key | stateless | 5,777 | yes (6 of 6) |

## Method

- Five faucet accounts, all made by the SDK: `HA` and `HB` (SHRINCS), `MA` (ML-DSA-65), `SA` (SLH-DSA), `FA`
  (Falcon-512). One key without an account: `K1` (SHRINCS, `FA`'s regular key). Funded with 1,000 XRP each in ledgers
  1096855–1096867.
- Before the faucet, the driver ran every SDK command it uses once, offline, with throwaway keys (`--smoke`): each
  signature checked, each forgery refused by the SDK, and the live validator list verified.
- One submission at a time, 4 s apart, each with `LastLedgerSequence` = the validated ledger + 20.
- 20 drops per signature-unit (AlphaNet's base fee is 10): 20 for a single signature, 80 for the 3-signer payment,
  100 for each `Batch`, 200,000 for each `AccountDelete`. xrpld adds no fee surcharge for SHRINCS, and every
  transaction was applied at these fees.
- Every expected result was written in the driver before it ran. The SDK checked every signature before it was
  submitted, and AlphaNet's ID of each blob was checked against the SDK's.
- The forgeries are refused at submit. Each was looked up again once every forged transaction's
  `LastLedgerSequence` had passed (ledger 1096960).
- Seeds were kept only in the driver's memory and a mode-600 file on the build machine. The `AccountDelete` step used
  the file, then it was shredded. The record keeps no seed and no secret key. It and both console logs were checked
  for each seed before the file was shredded: none found.
- Signing time: each SHRINCS signature took 0.22 s, measured around the SDK tool, process start included.

## The transactions

Explorer: `https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/<ID>` (add `:443` after the host if a page
spins: see the [8 December notes](alphanet-drill-2026-12-08.md#the-explorer-screenshots)).

| Step | What | Signed by | ID | Submit | Final | Ledger | Explorer |
|---|---|---|---|---|---|---|---|
| P1 | SHRINCS Payment (10 XRP), 49-byte key, 5,777-byte stateless signature, signed by our SDK | our SDK `shrincs-sign` | `2B071FDFE3D3F9CC30239A5988CFCE7B04F42EEA78E318B038585F516AB41396` | tesSUCCESS | tesSUCCESS | 1096873 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/2B071FDFE3D3F9CC30239A5988CFCE7B04F42EEA78E318B038585F516AB41396) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-2026-12-13/P1-2B071FDFE3D3-explorer.png) |
| P2 | SHRINCS Payment (3 XRP), 5,777-byte stateless signature, signed by our SDK (signed twice first: the same bytes both times) | our SDK `shrincs-sign` | `A8D152C29F536627C606C5F413A81C21A717516AE6C9923F398AAF56D2D66975` | tesSUCCESS | tesSUCCESS | 1096878 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/A8D152C29F536627C606C5F413A81C21A717516AE6C9923F398AAF56D2D66975) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-2026-12-13/P2-A8D152C29F53-explorer.png) |
| R1 | SetRegularKey (Falcon-signed) to a SHRINCS key's account (K1, no account of its own) | our SDK `falcon-sign` | `8A27C77196F68039E7A6ABB8679E449D5B6487F928ED04C530D0C5B890C006BA` | tesSUCCESS | tesSUCCESS | 1096883 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/8A27C77196F68039E7A6ABB8679E449D5B6487F928ED04C530D0C5B890C006BA) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-2026-12-13/R1-8A27C77196F6-explorer.png) |
| R2 | Payment (1 XRP) from the Falcon account, signed by its SHRINCS regular key | our SDK `shrincs-sign` (regular key) | `6A6687C58B1475B4747E27F3ECF3FC54955A555417865362380FD32026B740CE` | tesSUCCESS | tesSUCCESS | 1096888 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/6A6687C58B1475B4747E27F3ECF3FC54955A555417865362380FD32026B740CE) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-2026-12-13/R2-6A6687C58B14-explorer.png) |
| M1 | SignerListSet (Falcon-signed): a SHRINCS, an ML-DSA-65 and an SLH-DSA signer, quorum 3 | our SDK `falcon-sign` | `E14377E75D69C9D0A3B9E25221727EC9292A01F257297BC25DE0BDBE1C104785` | tesSUCCESS | tesSUCCESS | 1096892 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/E14377E75D69C9D0A3B9E25221727EC9292A01F257297BC25DE0BDBE1C104785) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-2026-12-13/M1-E14377E75D69-explorer.png) |
| M2 | Payment (4 XRP) multi-signed by a SHRINCS, an ML-DSA-65 and an SLH-DSA key | our SDK `shrincs-multisign` | `26F820CED8B18251F465240E25299A7A8CE7D21E9047AC1DB36EC30E322922DB` | tesSUCCESS | tesSUCCESS | 1096896 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/26F820CED8B18251F465240E25299A7A8CE7D21E9047AC1DB36EC30E322922DB) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-2026-12-13/M2-26F820CED8B1-explorer.png) |
| B1 | Batch (all or nothing) signed with SHRINCS, with an ML-DSA-65 BatchSigner; 2 inner payments | our SDK `shrincs-batch` | `65177F0034D082EA0429873E7537AA5B053DB724C39ECCBEC4F15F163B7B5FD9` | tesSUCCESS | tesSUCCESS | 1096900 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/65177F0034D082EA0429873E7537AA5B053DB724C39ECCBEC4F15F163B7B5FD9) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-2026-12-13/B1-65177F0034D0-explorer.png) |
| B1.inner1 | inner payment of the Batch | (the Batch's signers) | `E914512ACE753EFEBC3FEB03FB9F4E8E1CF422C0C3CCEABEECD4483070C81413` | inside the Batch | tesSUCCESS | 1096900 | [shot](../tx-log/screenshots/alphanet-drill-shrincs-2026-12-13/B1.inner1-E914512ACE75-explorer.png) |
| B1.inner2 | inner payment of the Batch | (the Batch's signers) | `90B60A4EDB064186A15ABF117E397D23941ECB5292AE6090235D89694D0D3656` | inside the Batch | tesSUCCESS | 1096900 | [shot](../tx-log/screenshots/alphanet-drill-shrincs-2026-12-13/B1.inner2-90B60A4EDB06-explorer.png) |
| B2 | Batch (all or nothing) signed with SLH-DSA, with a SHRINCS BatchSigner; 2 inner payments | our SDK `shrincs-batch` | `FB9F0E8B5EEBB2E4D3E1C4332EAEBB17A3FC3C80E8D0FC356E443A60CAD622F8` | tesSUCCESS | tesSUCCESS | 1096905 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/FB9F0E8B5EEBB2E4D3E1C4332EAEBB17A3FC3C80E8D0FC356E443A60CAD622F8) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-2026-12-13/B2-FB9F0E8B5EEB-explorer.png) |
| B2.inner1 | inner payment of the Batch | (the Batch's signers) | `28E86FBD8A99707763AFAAA49F0C64BC57D9FA15B1A4D8FEB39C965BA392C2C8` | inside the Batch | tesSUCCESS | 1096905 | [shot](../tx-log/screenshots/alphanet-drill-shrincs-2026-12-13/B2.inner1-28E86FBD8A99-explorer.png) |
| B2.inner2 | inner payment of the Batch | (the Batch's signers) | `919B93FA580FF73C6FA200CFAD5851EAA0F57E01A4384402CD696E5D01E290BD` | inside the Batch | tesSUCCESS | 1096905 | [shot](../tx-log/screenshots/alphanet-drill-shrincs-2026-12-13/B2.inner2-919B93FA580F-explorer.png) |
| C1 | PaymentChannelCreate (10 XRP) with the 49-byte SHRINCS key as the channel key | our SDK `shrincs-sign` | `5D70913C3BDE4311711131C51CFE787838A7F784D8D3656AC1FD60CF08029E70` | tesSUCCESS | tesSUCCESS | 1096909 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/5D70913C3BDE4311711131C51CFE787838A7F784D8D3656AC1FD60CF08029E70) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-2026-12-13/C1-5D70913C3BDE-explorer.png) |
| C2 | **forgery**: PaymentChannelClaim whose SHRINCS claim signature has one byte flipped | our SDK `mldsa65-sign` (claim signature from `shrincs-claim`, one byte flipped) | `AD32E5DF72FDCF6D2CDD03CF88FC5CB046AF4B9F959DFA9877F30A737E35FF07` | temBAD_SIGNATURE | never validated | — | — |
| C3 | PaymentChannelClaim (2 XRP) with our SDK's 5,777-byte SHRINCS claim signature, submitted by the ML-DSA-65 destination | our SDK `mldsa65-sign` (claim signature from `shrincs-claim`) | `5E53BB32DA778D4C2C5CBEC26F534D810B0613F4293762919F7B4821CBF3ABD4` | tesSUCCESS | tesSUCCESS | 1096915 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/5E53BB32DA778D4C2C5CBEC26F534D810B0613F4293762919F7B4821CBF3ABD4) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-2026-12-13/C3-5E53BB32DA77-explorer.png) |
| C4 | PaymentChannelClaim with tfClose by the destination: the SHRINCS channel closed, its remaining XRP back to the owner | our SDK `mldsa65-sign` | `102C9940881D4A9D88431E9D99E563B95D17D71261AADB9811E3552EE01FCD1F` | tesSUCCESS | tesSUCCESS | 1096920 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/102C9940881D4A9D88431E9D99E563B95D17D71261AADB9811E3552EE01FCD1F) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-2026-12-13/C4-102C9940881D-explorer.png) |
| X1 | **forgery**: SHRINCS Payment, one signature byte flipped | our SDK `shrincs-sign`, then `shrincs-forge flip` | `5A707BC160063D7494B25C48BEBC476BD4A0F15AE6CCE54D5B52F1566ED7DFBD` | invalidTransaction | never validated | — | — |
| X2 | **forgery**: SHRINCS Payment, signature cut to 5,776 bytes | our SDK `shrincs-sign`, then `shrincs-forge truncate` | `D55B48340615F957DD7237F6B640739379643344DBA67492D8627C50AA021BFF` | invalidTransaction | never validated | — | — |
| X3 | **forgery**: SHRINCS Payment, the key's header byte F7 changed to F6 | our SDK `shrincs-sign`, then `shrincs-forge key-header` | `E91D3D01495891ED8C7A8A23B905539192EC70DD6C7C96E1E9D66B0CE3BC8275` | invalidTransaction | never validated | — | — |
| X4 | the genuine SHRINCS Payment (1 XRP) X1-X3 were made from | our SDK `shrincs-sign` | `F9AF97295CAA7EB68324B51642A5226E51B0410F40FC886DD0A896635665DDD6` | tesSUCCESS | tesSUCCESS | 1096929 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/F9AF97295CAA7EB68324B51642A5226E51B0410F40FC886DD0A896635665DDD6) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-2026-12-13/X4-F9AF97295CAA-explorer.png) |
| ZHA | AccountDelete (signed by its SHRINCS key): the account's XRP back to the faucet's account | our SDK `shrincs-sign` | `DCBF92405A607DEEC5F0301506E283CB1F8A7C5B984F098E88B5C4F0F65FFF3B` | tesSUCCESS | tesSUCCESS | 1097136 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/DCBF92405A607DEEC5F0301506E283CB1F8A7C5B984F098E88B5C4F0F65FFF3B) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-2026-12-13/ZHA-DCBF92405A60-explorer.png) |
| ZHB | AccountDelete (signed by its SHRINCS key): the account's XRP back to the faucet's account | our SDK `shrincs-sign` | `33F16E74AE64DAA87769B7C248B92DBEE8AF5030CB7C2AD94FD8D539228ECB4A` | tesSUCCESS | tesSUCCESS | 1097140 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/33F16E74AE64DAA87769B7C248B92DBEE8AF5030CB7C2AD94FD8D539228ECB4A) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-2026-12-13/ZHB-33F16E74AE64-explorer.png) |
| ZMA | AccountDelete (signed by its ML-DSA-65 key): the account's XRP back to the faucet's account | our SDK `mldsa65-sign` | `16E290D681B8442F0BEC07D9774CA0DA7441570CC645AF3AB19B6F2BB5700AE4` | tesSUCCESS | tesSUCCESS | 1097144 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/16E290D681B8442F0BEC07D9774CA0DA7441570CC645AF3AB19B6F2BB5700AE4) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-2026-12-13/ZMA-16E290D681B8-explorer.png) |
| ZSA | AccountDelete (signed by its SLH-DSA key): the account's XRP back to the faucet's account | our SDK `slhdsa-sign` | `D66DD55206A4E0F47B6FD4DB960587A4E6363284A085809C502EF11CD8D719C2` | tesSUCCESS | tesSUCCESS | 1097148 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/D66DD55206A4E0F47B6FD4DB960587A4E6363284A085809C502EF11CD8D719C2) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-2026-12-13/ZSA-D66DD55206A4-explorer.png) |
| ZFA | AccountDelete (signed by its SHRINCS regular key K1): the account's XRP back to the faucet's account | our SDK `shrincs-sign` (regular key) | `3D64A5B60290D0E3666EB2BEB5EF5424D1E2B71B8EA5A05E729EEBAFC87E0DE1` | tesSUCCESS | tesSUCCESS | 1097152 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/3D64A5B60290D0E3666EB2BEB5EF5424D1E2B71B8EA5A05E729EEBAFC87E0DE1) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-2026-12-13/ZFA-3D64A5B60290-explorer.png) |


**D1, the same payment signed twice.** Before P2 was submitted, the driver had the SDK sign the same payment a second
time. Both signatures were byte for byte the same, so both blobs had the same ID
(`A8D152C29F536627C606C5F413A81C21A717516AE6C9923F398AAF56D2D66975`). Only one was submitted. SHRINCS's stateless
signing takes no randomness, as in xrpld; our SDK's Falcon, ML-DSA-65 and SLH-DSA signing does.

## The refusals

| Step | What was forged | AlphaNet's answer |
|---|---|---|
| C2 | the SHRINCS claim signature of a `PaymentChannelClaim`, one byte flipped (the transaction itself correctly signed with ML-DSA-65) | `temBAD_SIGNATURE` "Malformed: Bad signature." |
| X1 | a SHRINCS Payment, one signature byte flipped | `invalidTransaction` "fails local checks: Invalid signature." |
| X2 | a SHRINCS Payment, the signature cut to 5,776 bytes | the same |
| X3 | a SHRINCS Payment whose key's header byte `F7` was changed to `F6` | the same |

Our SDK refused each forged blob before it was submitted, and AlphaNet then refused each at submit. At ledger 1096960
`tx` answered `txnNotFound` for X1–X3 and "not validated" for C2 (kept in the server's cache unvalidated, as with
the earlier drills' claim forgeries). No forged transaction was ever charged. X4, the genuine payment X1–X3 were made
from, was applied.

## The fees and the XRP

All fees together: 1,000,460 drops (1.00046 XRP). The 12 transactions before the deletes cost 460 drops: 20 each, 80
for the 3-signer payment, 100 for each `Batch`. The five `AccountDelete`s cost 200,000 drops each.

The channel was funded with 10 XRP. The destination claimed 2 XRP, then closed the channel, and the other 8 XRP went
back to its owner. After the close, `ledger_entry` found no channel (`entryNotFound`).

The five `AccountDelete`s returned 987.79986 (`HA`), 998.79996 (`HB`), 1,011.79996 (`MA`), 1,001.7999 (`SA`) and
998.79986 XRP (`FA`): 4,998.99954 XRP, to the faucet's account `rNj5nA6c4dBv7JjveJbYCPU8x1V6EMeBqX`. That is the
5,000 XRP the faucet gave, less the fees. `FA`'s `SignerList` was deleted with it. `HA`'s and `HB`'s `AccountDelete`s
were signed with their SHRINCS keys, `MA`'s with its ML-DSA-65 key, `SA`'s with its SLH-DSA key, and `FA`'s with its
SHRINCS regular key `K1`. No account of this drill is left on AlphaNet.

## What this shows

1. **Our SDK signs SHRINCS the way AlphaNet's xrpld accepts it, in every role an account key has**: master key,
   regular key, multi-signer, `Batch` signer and `BatchSigner`, channel key and claim signature, and the key that
   deletes the account. All of it with stateless signatures.
2. **SHRINCS mixes with the other post-quantum algorithms in one transaction.** M2 carries a SHRINCS, an ML-DSA-65 and
   an SLH-DSA signature (19,157 bytes); B1 and B2 pair SHRINCS with ML-DSA-65 and with SLH-DSA; C3 is signed with
   ML-DSA-65 and carries a SHRINCS claim signature.
3. **Our SDK reads AlphaNet's validators' keys.** It verified both kinds of SHRINCS signature in the live validator
   list: the validators' stateless signing-key signatures and the stateful ones of their master keys and the
   publisher.
4. **Damage to a SHRINCS signature or key is refused at submit**: a flipped byte, a signature one byte short, a changed
   key header. A forged claim signature is refused as malformed.
5. **Not covered.**
   - Stateful signing, by design (above). The SDK verifies stateful signatures but does not make them. (*Update,
     14 December:* it makes them now: [`alphanet-drill-shrincs-stateful-2026-12-14.md`](alphanet-drill-shrincs-stateful-2026-12-14.md).)
   - Validator manifests: this drill is account-level only. The SDK's tests build and check SHRINCS manifests
     offline, with stateless signatures (11,668 bytes for two SHRINCS keys, under xrpld's 11,802-byte bound);
     AlphaNet's are smaller because their master keys sign statefully.
   - xrpl.js: its `xrplf/shrincs` branch's test key is reproduced by the SDK, but no transaction here was signed by
     xrpl.js.

## Failures and lessons

- **The X3 key-header forgery was refused by the SDK with a length message.** The SDK read the `F6` key as no SHRINCS
  key and said "invalid key length: expected 33 bytes, got 49". The refusal is right; a clearer "unknown key type"
  message, as the SDK now gives for an unknown 33-byte key, is still to do for other lengths.
- Nothing else failed: no retry, no stop. The driver ran every step as written.

## Files

| File | What |
|---|---|
| [`alphanet-drill-shrincs-2026-12-13.json`](alphanet-drill-shrincs-2026-12-13.json) | the record: every transaction with its blob, results, ledger, ledger header, explorer URL and xrpld's `tx` answer (with the metadata); the live definitions check; the live validator-list check, signature by signature; every post-quantum amendment on AlphaNet with its ID; the accounts (public parts only); the refusals' later lookups; the channel; the signing times |
| [`alphanet_drill_shrincs.py`](alphanet_drill_shrincs.py) | the driver (`--smoke` runs every SDK command offline; `--delete` runs the `AccountDelete` step) |
| [SDK documentation](https://github.com/ilubxrp589/xrpl-sdk/blob/pq/shrincs/docs/post-quantum/shrincs-2026-12-13.md) | how xrpld defines SHRINCS keys and signatures, and the SDK's tests of them |
| [`../tx-log/`](../tx-log/) | the log (run `alphanet-drill-shrincs-2026-12-13`), the cards and the explorer screenshots |

The console logs of the run and of the `AccountDelete` step are kept with the raw records, outside the repository.
