# ML-DSA-44, UOV and Falcon-512 on XRPLF's public AlphaNet: the transaction drill (2026-12-08)

Real transactions, every one signed by our Rust SDK, submitted to XRPLF's **public AlphaNet** (network 24100) through
its public JSON-RPC server: payments with each of the three post-quantum algorithms AlphaNet runs, a UOV key published
with `PQKeySet` and used as master key, regular key, multi-signer and `Batch` signer, a payment multi-signed by all
three algorithms at once, two `Batch` transactions mixing them, a payment channel with a Falcon key, nine forgeries,
and at the end three `AccountDelete`s that returned the XRP to the faucet. Each transaction that reached a validated
ledger was photographed on AlphaNet's public explorer the same day.

**Result: 28 submissions, all as expected.** 19 applied (`tesSUCCESS`), with 4 inner `Batch` payments also applied;
9 refused at submit, never in a validated ledger. 23 live explorer screenshots, one for each transaction (inner ones
included) that reached a validated ledger.

Every row is in the [transaction log](../tx-log/) as run `alphanet-drill-2026-12-08`, with a card and, for the 23
validated ones, the explorer screenshot beside it ([gallery](../tx-log/screenshots/README.md#alphanet-drill-2026-12-08)).
The Falcon referee that came first, against the same code offline, is [`falcon-auf-2026-12-08.md`](falcon-auf-2026-12-08.md).

## What ran where

| What | Pin | Identity |
|---|---|---|
| AlphaNet | XRPLF's public test network, network ID 24100; JSON-RPC `https://alphanet.rpc.xrplf.org`, faucet `https://alphanet.faucet.xrplf.org/accounts`, explorer `https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/<ID>` | `build_version` `3.5.0-alphanet.3+3d9b1ab` before and during the run; `server_definitions` hash `3E5A4A09365B9F7D3E2DC5186A946FF891F9E2566F2B308C769229EA1D8D8E2B`; `Quantum`, `QuantumUOV`, `QuantumFalcon`, `OnChainManifests`, `BatchV1_1` enabled (140 amendments known, 76 enabled); base fee 10 drops, reserve 1 XRP + 0.2 XRP per object |
| SDK | `pq/algorithms` @`e44cbce` (`a6a45a6`, the Falcon referee's, plus the `pq_referee` numbering fix below) | `pq_referee` release build, `--features pq,falcon`, SHA-256 `135ce0691d0dfc1a11edb338d9cb4031ad5df186d3375c95822b817e19018d15` |
| Driver | [`alphanet_drill.py`](alphanet_drill.py), run on the build machine (where the SDK's tool is); it talks only to AlphaNet's public endpoints | Python 3.12.3 |
| Explorer screenshots | [`../tx-log/explorer_shots.sh`](../tx-log/explorer_shots.sh) + [`../tx-log/shoot_explorer.cjs`](../tx-log/shoot_explorer.cjs), on the separate render host | headless Firefox 162.0 through geckodriver, software rendering |

**AlphaNet had not changed builds.** Before the faucet was asked for anything, the driver checked the build, then had
the SDK read AlphaNet's live `server_definitions` and recompute its hash: `3E5A4A09…8E2B`, the SDK's bundled
AlphaNet set, the whole hash equal and every post-quantum number equal (profile `AlphaNet`). It would have stopped on
any difference.

## Method

- **Accounts.** The SDK made every key: five accounts (`DA` ML-DSA-44, `UA` UOV, `FA`, `FB` and `MS` Falcon-512), and
  two UOV keys without an account of their own (`K2`, published by `FB` and made its regular key; `K3`, used only in
  a forgery). AlphaNet's faucet funded the five, 1,000 XRP each, from its account
  `rNj5nA6c4dBv7JjveJbYCPU8x1V6EMeBqX` (ledgers 948655–948667). Seeds lived only in the driver's memory and a
  mode-600 file on the build machine, needed for the `AccountDelete` step; the file was shredded after it. The record
  keeps no seed and no secret key.
- **One at a time.** Each submission waited for its result (validated, or confirmed absent) before the next, with
  4 s between submissions; 28 submissions over about 20 minutes, no loop. Every transaction carried
  `LastLedgerSequence` = the validated ledger + 20, so nothing could linger.
- **Fees.** 20 drops per signature-unit (twice the base fee, so a little load would not stop a step); `PQKeySet` at
  exactly the fee AlphaNet's rule gives, base + 1 drop per byte of the 46,593-byte key form = **46,603 drops**;
  `AccountDelete` at the owner reserve, 200,000 drops.
- **Expectations first.** Every step's expected preliminary and final result is in the driver before it runs. The SDK
  checked each signature before it was submitted (its own verify, and for UOV with AlphaNet's own `PQPublicKey`
  entry), and AlphaNet's ID of each submitted blob was checked against the SDK's.
- **Forgeries** were submitted only where they are refused at submit (`invalidTransaction`, `tem`, `tef`), so none
  could be relayed or charged. After the last one the driver waited until every forged transaction's
  `LastLedgerSequence` had passed (ledger 948834) and looked each up with `tx`.
- **Records.** [`alphanet-drill-2026-12-08.json`](alphanet-drill-2026-12-08.json): per transaction the intent, the
  signer and key types, the hash, the blob, the submit answer, the expected and actual results, the validated ledger
  and its header, the explorer URL and xrpld's `tx` answer with the metadata; long hex strings (UOV key forms) kept
  once in `hex_blobs`. No validator, manifest or `SetManifest` was submitted: we run no validators on AlphaNet.

```text
python3 -I alphanet_drill.py --sdk <pq_referee> --out alphanet-drill-2026-12-08.json --secrets <mode-600 file>
python3 -I alphanet_drill.py --sdk <pq_referee> --out alphanet-drill-2026-12-08.json --delete <that file>   # Z*
```

## The transactions

Explorer: `https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/<ID>`; each validated row's screenshot is
`../tx-log/screenshots/alphanet-drill-2026-12-08/<step>-<ID12>-explorer.png`.

| Step | Type | Signed with (read from the blob) | ID | Submit | Final | Ledger | Explorer |
|---|---|---|---|---|---|---|---|
| D1 | Payment 10 XRP | ML-DSA-44, raw 1,312-byte key | `0477FD396D24894C98FB0945C26BB0FE0DA521810E2FAD40D7EB4DA70F586AF7` | tesSUCCESS | tesSUCCESS | 948721 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/0477FD396D24894C98FB0945C26BB0FE0DA521810E2FAD40D7EB4DA70F586AF7) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-08/D1-0477FD396D24-explorer.png) |
| D2 | Payment 5 XRP | ML-DSA-44, raw key | `B8CD37E324BF8CFB6EB3A777C7767BCB0760AA542EFF271DAE11A806CDF8E2B7` | tesSUCCESS | tesSUCCESS | 948726 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/B8CD37E324BF8CFB6EB3A777C7767BCB0760AA542EFF271DAE11A806CDF8E2B7) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-08/D2-B8CD37E324BF-explorer.png) |
| F1 | Payment 10 XRP | Falcon-512 (897-byte key, 666-byte signature) | `4479981B3C9AE31DCEF9277B37DD763F9AF4225CA03CDFF82479C821BB28259E` | tesSUCCESS | tesSUCCESS | 948731 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/4479981B3C9AE31DCEF9277B37DD763F9AF4225CA03CDFF82479C821BB28259E) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-08/F1-4479981B3C9A-explorer.png) |
| F2 | Payment 3 XRP | Falcon-512 | `B0FBFC7B2030DD24A37EB0DE5FCF00427291DE99BC7A00E123BD081F676AB456` | tesSUCCESS | tesSUCCESS | 948735 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/B0FBFC7B2030DD24A37EB0DE5FCF00427291DE99BC7A00E123BD081F676AB456) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-08/F2-B0FBFC7B2030-explorer.png) |
| U1 | PQKeySet (242), proof (a), fee 46,603 | UOV, by its own 21-byte F1 reference | `BE2EF86C90CE4A7A2C721720A5CD5445FFF05F777C6281F268AEC6E4DEAB7F81` | tesSUCCESS | tesSUCCESS | 948739 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/BE2EF86C90CE4A7A2C721720A5CD5445FFF05F777C6281F268AEC6E4DEAB7F81) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-08/U1-BE2EF86C90CE-explorer.png) |
| U2 | Payment 2 XRP | UOV F1 reference, master key | `9D7219BBA9007B6AE4E261C41C5D8392704A0A15957AE5AB6B51A2F1C39E160A` | tesSUCCESS | tesSUCCESS | 948744 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/9D7219BBA9007B6AE4E261C41C5D8392704A0A15957AE5AB6B51A2F1C39E160A) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-08/U2-9D7219BBA900-explorer.png) |
| U3 | PQKeySet proof (b), fee 46,603 | Falcon-512 sender + 135-byte UOV PQKeySignature | `4A27233D38BFC3E43AEE09AFB33ED24BA101019469A23084CC2D9B2EA91D89C4` | tesSUCCESS | tesSUCCESS | 948748 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/4A27233D38BFC3E43AEE09AFB33ED24BA101019469A23084CC2D9B2EA91D89C4) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-08/U3-4A27233D38BF-explorer.png) |
| U4 | SetRegularKey to K2's account | Falcon-512 | `D954CAD19998FC3D03C14CDA181E5C92B54D977EFC0DF52561961E843F2EADB4` | tesSUCCESS | tesSUCCESS | 948752 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/D954CAD19998FC3D03C14CDA181E5C92B54D977EFC0DF52561961E843F2EADB4) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-08/U4-D954CAD19998-explorer.png) |
| U5 | Payment 1 XRP from the Falcon account | UOV F1 reference, regular key | `5D2AE9CEE72B5ED0414A62D318A9823967F28F44BB51A1F7E97C9DF1D07B028C` | tesSUCCESS | tesSUCCESS | 948756 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/5D2AE9CEE72B5ED0414A62D318A9823967F28F44BB51A1F7E97C9DF1D07B028C) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-08/U5-5D2AE9CEE72B-explorer.png) |
| M1 | SignerListSet [Falcon, UOV, ML-DSA-44], quorum 3 | Falcon-512 | `EB9B9FB255EDE559BD9CB0657F95925E55E9065438E87DD67B44418A6310477E` | tesSUCCESS | tesSUCCESS | 948760 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/EB9B9FB255EDE559BD9CB0657F95925E55E9065438E87DD67B44418A6310477E) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-08/M1-EB9B9FB255ED-explorer.png) |
| M2 | Payment 4 XRP, multi-signed, fee 80 | ML-DSA-44 + Falcon-512 + UOV F1 | `9DB68E62E19A5260EDB2C5DF43A5412E7E2AA21B61DEFCCA2276E758ECDC28B3` | tesSUCCESS | tesSUCCESS | 948764 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/9DB68E62E19A5260EDB2C5DF43A5412E7E2AA21B61DEFCCA2276E758ECDC28B3) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-08/M2-9DB68E62E19A-explorer.png) |
| B1 | Batch (all or nothing), fee 100 | UOV F1; BatchSigner Falcon-512 | `50EA47A9051232043D0E485EA7F69A1C3BD2B41E1E00AAE836CB68FDF7E1ABCF` | tesSUCCESS | tesSUCCESS | 948769 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/50EA47A9051232043D0E485EA7F69A1C3BD2B41E1E00AAE836CB68FDF7E1ABCF) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-08/B1-50EA47A90512-explorer.png) |
| B1.inner1, .inner2 | its 2 inner payments, 1 XRP each | (the Batch's signers) | `4FA160863F3E…`, `8D92137E2EE0…` | inside the Batch | tesSUCCESS | 948769 | shots: [1](../tx-log/screenshots/alphanet-drill-2026-12-08/B1.inner1-4FA160863F3E-explorer.png), [2](../tx-log/screenshots/alphanet-drill-2026-12-08/B1.inner2-8D92137E2EE0-explorer.png) |
| B2 | Batch (all or nothing), fee 100 | Falcon-512; BatchSigner ML-DSA-44 | `8520D92CD819CCAABBBB381907076B09C91AEA9691C0F4CD109D99906B6A06E5` | tesSUCCESS | tesSUCCESS | 948774 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/8520D92CD819CCAABBBB381907076B09C91AEA9691C0F4CD109D99906B6A06E5) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-08/B2-8520D92CD819-explorer.png) |
| B2.inner1, .inner2 | its 2 inner payments, 1 XRP each | (the Batch's signers) | `AE9F48757B11…`, `EF8B070B7391…` | inside the Batch | tesSUCCESS | 948774 | shots: [1](../tx-log/screenshots/alphanet-drill-2026-12-08/B2.inner1-AE9F48757B11-explorer.png), [2](../tx-log/screenshots/alphanet-drill-2026-12-08/B2.inner2-EF8B070B7391-explorer.png) |
| C1 | PaymentChannelCreate 10 XRP, channel key Falcon | Falcon-512 | `C26B5BE0444C6E9783E368BC6FA8A5413F5739098D4E26E52149EBBCDA604EF0` | tesSUCCESS | tesSUCCESS | 948779 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/C26B5BE0444C6E9783E368BC6FA8A5413F5739098D4E26E52149EBBCDA604EF0) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-08/C1-C26B5BE0444C-explorer.png) |
| C2 | **forgery**: PaymentChannelClaim, claim signature byte 333 flipped | Falcon-512; claim signature Falcon-512 | `C90026630CDB69ED817F20C087C3DAA7777D1CE8DA24F7B9C1F8E96525B0D068` | temBAD_SIGNATURE | never validated | — | — |
| C3 | PaymentChannelClaim 2 XRP | Falcon-512; 666-byte Falcon claim signature | `EB453A13031AC08836F5F0299865F5C41141D38E1BF9747D13EFE9105FB0355B` | tesSUCCESS | tesSUCCESS | 948785 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/EB453A13031AC08836F5F0299865F5C41141D38E1BF9747D13EFE9105FB0355B) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-08/C3-EB453A13031A-explorer.png) |
| X1 | **forgery**: ML-DSA-44 signature byte 1000 flipped | ML-DSA-44 | `66B770B5664F91C0FCF9606D0EC1A2B04FFB098833746C3E1432DC1E78C4D721` | invalidTransaction | never validated | — | — |
| X2 | **forgery**: UOV signature byte 60 flipped | UOV F1 | `496AA342F5D360A4B9AA278435CC54E56D639393260C0C04D9564358C813CDE9` | invalidTransaction | never validated | — | — |
| X3 | **forgery**: a UOV signature under another published key's F1 (K2's) | UOV F1 | `D254667504D2552DF88BFC166F92B3F384469578AA0B47C2479BF84EE4419E96` | invalidTransaction | never validated | — | — |
| X4 | **forgery**: PQKeySet proof (b), PQKeySignature byte 60 flipped | Falcon-512 + UOV PQKeySignature | `B031E1245BB55A0A297C6A9B67237C7167FFEC73A7A1D41D038CE5E693431533` | tefBAD_SIGNATURE | never validated | — | — |
| X5 | **forgery**: Falcon signature, one bit flipped | Falcon-512 | `171B444B0EC75CED35CBD9D46A32C1189841FB023850BA318D6A28C656174F3A` | invalidTransaction | never validated | — | — |
| X6 | **forgery**: Falcon signature cut to the compressed form (no padding) | Falcon-512 | `7C67BB490E633A0E955531E5E189500A541772676864A8ABE5488E98B82235B9` | invalidTransaction | never validated | — | — |
| X7 | **forgery**: a Falcon padding byte set to `0x01` | Falcon-512 | `76AE88D87A33A6B0E8CCF1A00143DEA920E3C1ED0BB4AC14D1AE42A7C41BF8FC` | invalidTransaction | never validated | — | — |
| X8 | **forgery**: the Falcon header byte changed | Falcon-512 | `21AC2F4DE153778515CD9440823E563186DBFCEB9E345C03ABFF90867C7BBED3` | invalidTransaction | never validated | — | — |
| X9 | Payment 1 XRP: the genuine one X5–X8 were made from | Falcon-512 | `5E2539433400BC9E8F9B048B5E342CD0CE0788889275BC0A186B2F7D8B6CD627` | tesSUCCESS | tesSUCCESS | 948803 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/5E2539433400BC9E8F9B048B5E342CD0CE0788889275BC0A186B2F7D8B6CD627) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-08/X9-5E2539433400-explorer.png) |
| ZDA | AccountDelete → the faucet's account | ML-DSA-44 | `D4919749CBAE6C7631BC1E1C8D65C02AA99B8F4C2E2656273CDB50B0CDDE83E0` | tesSUCCESS | tesSUCCESS | 949107 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/D4919749CBAE6C7631BC1E1C8D65C02AA99B8F4C2E2656273CDB50B0CDDE83E0) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-08/ZDA-D4919749CBAE-explorer.png) |
| ZMS | AccountDelete (its SignerList deleted with it) | Falcon-512 | `85C958268D0B9D6AF70EE127B1F6AF1DBDF6BA7C15FDA6477A7AB28AF4A6C935` | tesSUCCESS | tesSUCCESS | 949112 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/85C958268D0B9D6AF70EE127B1F6AF1DBDF6BA7C15FDA6477A7AB28AF4A6C935) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-08/ZMS-85C958268D0B-explorer.png) |
| ZUA | AccountDelete (its PQPublicKey entry deleted with it) | UOV F1 | `813E943AF02556AB776A0AAAA75EC64B55C8785BF748F87CC25D78489BA9E616` | tesSUCCESS | tesSUCCESS | 949116 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/813E943AF02556AB776A0AAAA75EC64B55C8785BF748F87CC25D78489BA9E616) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-08/ZUA-813E943AF025-explorer.png) |

By algorithm (a row counts for each algorithm that signs any part of it):

| Algorithm | Submissions | Applied | Refused at submit | Steps |
|---|---|---|---|---|
| ML-DSA-44 (raw 1,312-byte keys) | 6 | 5 | 1 | D1, D2, M2, B2, X1, ZDA |
| UOV (21-byte F1 reference, or a 135-byte PQKeySignature) | 10 | 7 | 3 | U1, U2, U3, U5, M2, B1, X2, X3, X4, ZUA |
| Falcon-512 (key, multi-signer, Batch signer, claim) | 18 | 12 | 6 | F1, F2, U3, U4, M1, M2, B1, B2, C1, C2, C3, X4, X5–X8, X9, ZMS |

Read from each submitted blob by the transaction log; M2 counts for all three, U3, B1 and X4 for two. The 4 inner
`Batch` payments carry no signature of their own.

## What was refused, and why

| Step | AlphaNet's answer | Why |
|---|---|---|
| C2 | `temBAD_SIGNATURE` "Malformed: Bad signature." | `PaymentChannelClaim` verifies the claim signature in preflight; the transaction's own Falcon signature was valid |
| X1, X2, X5–X8 | `invalidTransaction` "fails local checks: Invalid signature." | the transaction signature fails verification (ML-DSA-44, UOV, and each of the four Falcon forgeries, the 654-byte compressed one included) |
| X3 | the same | a UOV signature checked against the key another `F1` reference names (K2's, published) does not verify |
| X4 | `tefBAD_SIGNATURE` "A signature is provided for a non-signer." | AlphaNet's `PQKeySet` checks the `PQKeySignature` in `preflightSigValidated`; nothing is applied or charged (the same as the [UOV referee](uov-auf-2026-12-08.md)'s U4) |

Each was confirmed absent after ledger 948834, once every forged transaction's `LastLedgerSequence` had passed: `tx`
answered `txnNotFound` for X1–X3 and X5–X8, and "not validated" for C2 and X4 (the server keeps a transaction it
judged with a `tem`/`tef` code in its cache, unvalidated). The accounts' sequences and balances show no forged
transaction was ever charged.

## The fees and the XRP

| Transaction | Fee paid |
|---|---|
| Payments, SetRegularKey, SignerListSet, PaymentChannelCreate/Claim | 20 drops |
| PQKeySet (U1, U3) | 46,603 drops each: exactly AlphaNet's rule, base 10 + 1 per byte of the key form |
| Multi-signed payment (3 signers) | 80 |
| Batch (2 inner, 1 BatchSigner) | 100 |
| AccountDelete | 200,000 (the owner reserve) |

All fees together: 693,706 drops (0.69 XRP). The three `AccountDelete`s returned 986.79996, 995.7999 and
1,001.753277 XRP (2,984.353137 XRP) to the faucet's account `rNj5nA6c4dBv7JjveJbYCPU8x1V6EMeBqX`. `FA` and `FB` were
not deleted: `FA` owns the payment channel (8 XRP still in it) and `FB` is its destination and owns K2's
`PQPublicKey`; they hold 991.99984 and 1,014.953317 XRP.

## The explorer screenshots

23 screenshots, taken on 8 December between 20:11 and 20:14 UTC, 30–80 minutes after the transactions, by
[`../tx-log/explorer_shots.sh`](../tx-log/explorer_shots.sh). For each validated row it opened the transaction's page on
the public explorer, closed the site's cookie notice, waited until the page's text showed the transaction's ID and its
result with no spinner left (4–5 s each), and photographed the whole page. [`manifest.json`](../tx-log/screenshots/manifest.json)
lists each with its URL, the URL opened, the time and what the page showed. Every page shows the transaction type,
"Success", the ID and the validated ledger; the explorer names `PQKeySet` and shows the `Batch`'s inner transactions.

Two things had to be found first:

- **The render host's Chrome cannot load any web page** (every http(s) navigation hangs before it commits; known since
  20 November, cause not found; flags tried again here: network service in process or unsandboxed, single process,
  old headless). The lab's own cards are local files, so Chrome still shoots those. For the explorer, the script uses
  the host's Firefox (162.0, headless, software rendering) through its WebDriver, geckodriver, on 127.0.0.1. Nothing
  was installed.
- **The explorer, given a custom host without a port, connects to `wss://<host>:51233` as well as `wss://<host>`
  and waits on the first** (its bundle: `XrplClient([…:51233, …], {tryAllNodes: true})`). AlphaNet does not answer on
  51233, so a page such as `…/alphanet.ws.xrplf.org/transactions/<ID>` spun for minutes or for good (one page in nine
  attempts loaded, after about a minute). With the port written out, `…/alphanet.ws.xrplf.org:443/transactions/<ID>`,
  it connects only to the endpoint that answers and loads in about 4 s. The screenshots open that form: the same
  explorer, network and page; its header shows "Custom: alphanet.ws.xrplf.org:443". Anyone opening the plain links
  above may have to wait, or add `:443`.

## Where this differs from the specs or the SDK, or adds to them

1. **The SDK's `sign` command refused AlphaNet's `NetworkID`.** The first attempt stopped before its first submission
   (the five accounts funded, nothing sent): on `pq/algorithms`, develop's numbering refuses a transaction with
   `NetworkID` 24100, and `pq_referee sign` (ML-DSA-44) does not choose a numbering, as it did not need to on
   4 December. Fixed in the example (`e44cbce`): `sign`, `msign` and the drill commands encode such a transaction under
   AlphaNet's numbering, and `verify` decodes it the same way. The drill then resumed with the same accounts
   (`--resume`), so no extra faucet request was made. The library was right to refuse: it cannot encode an AlphaNet
   transaction under another network's numbers.
2. **Everything AlphaNet did matched the specs and the standalone referee runs** on its code (`8b755aec22`): the same
   results for the same forgeries, `PQKeySet` at exactly base + 1 drop per byte, a UOV key usable by `F1` as master,
   regular key, multi-signer and `Batch` signer, Falcon usable everywhere a key goes (single, multi, `Batch` outer
   and `BatchSigner`, channel key, claim signature, the sender of a `PQKeySet` proof (b)), and ML-DSA-44 raw keys as on
   4 December.
3. **`AccountDelete` of an account that owns a `PQPublicKey` entry applies on AlphaNet** (ZUA): the entry is deleted
   with the account. The private-network drill had shown it on `xrplf/quantum` @`683bd97`; this is the first time on
   AlphaNet's code.
4. **A Falcon account can publish a UOV key for another key** (proof (b) with a Falcon sender, U3) and take it as its
   regular key (U4, U5): the algorithms mix freely on AlphaNet.

## Failures and lessons

- **Smoke-test every command the drill uses on the exact build**, not only the new ones: the ML-DSA-44 `sign` that
  worked on 4 December had been changed underneath by the numbering profiles. The driver checked everything before
  the faucet except that, so the first attempt funded five accounts and stopped at its first signature; resuming with
  the same accounts kept the faucet use at five accounts.
- **A spinner can be the client, not the network.** Two hypotheses were wrong first (the explorer cannot show a
  post-quantum key; the render host's browser). Reading the explorer's own bundle found the second websocket endpoint.
- **A pattern that matches your own shell kills it.** A cleanup by `pgrep -f <profile path>` over ssh matched the
  remote shell's own command line and ended the session; the cleanups now find processes by a pattern the shell does
  not contain, or by parent PID.
- **The faucet's account is the funding payment's sender**, read from each account's `PreviousTxnID`; the faucet's
  answer names only the destination.

## Files

| File | What |
|---|---|
| [`alphanet-drill-2026-12-08.json`](alphanet-drill-2026-12-08.json) | the record: every transaction, its results, ledger, explorer URL and xrpld's `tx` answer; accounts (public parts only); the refusals' later lookups |
| [`alphanet_drill.py`](alphanet_drill.py) | the driver |
| [`../tx-log/`](../tx-log/) | the log (run `alphanet-drill-2026-12-08`), the cards and the explorer screenshots |

The console logs of the two attempts and of the `AccountDelete` step are kept with the raw records, outside the
repository.
