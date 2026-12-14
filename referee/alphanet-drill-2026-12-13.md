# ML-DSA-44, UOV and Falcon-512 on XRPLF's public AlphaNet, run again on its newer build (2026-12-13)

The [8 December drill](alphanet-drill-2026-12-08.md), run again unchanged on AlphaNet's newer build. Since then XRPLF
has moved AlphaNet's validators to SHRINCS keys (11 December) and switched on three more algorithms there:
ML-DSA-65 and SLH-DSA-SHA2-128s (13 December, 16:32 UTC) and lattice confidential transfers (11 December). Each
transaction was signed by our Rust SDK and submitted to XRPLF's public AlphaNet (network 24100) through its public
JSON-RPC server. The steps were the 8 December ones: payments with each of the three algorithms our SDK has, a UOV key
published with `PQKeySet` and used as master key, regular key, multi-signer and `Batch` signer, a payment multi-signed
by all three algorithms at once, two `Batch` transactions mixing them, a payment channel with a Falcon key, nine
forgeries, and three `AccountDelete`s that returned the XRP to the faucet.

**Result: 28 submissions, all as expected, the same outcome as on 8 December.** 19 applied (`tesSUCCESS`), with the 4
inner `Batch` payments also applied; 9 refused at submit and never in a validated ledger. The fees came to the drop
the 8 December run paid, and so did the XRP returned to the faucet. 23 live explorer screenshots were taken, one for
each transaction (inner ones included) that reached a validated ledger.

Every row is in the [transaction log](../tx-log/) as run `alphanet-drill-2026-12-13`, with a card and, for the 23
validated ones, the explorer screenshot beside it ([gallery](../tx-log/screenshots/README.md#alphanet-drill-2026-12-13)).

## What ran where

| What | Pin | Identity |
|---|---|---|
| AlphaNet | XRPLF's public test network, network ID 24100; JSON-RPC `https://alphanet.rpc.xrplf.org`, faucet `https://alphanet.faucet.xrplf.org/accounts`, explorer `https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/<ID>` | `build_version` `3.5.0-alphanet.3+5f17c29` (8 December: `+3d9b1ab`); `server_definitions` hash `42FEACC3E793389C5C866D7F34DB4B4BF6486468591DFA4AC634C9F43E64AEA7`; enabled: `Quantum`, `QuantumUOV`, `QuantumFalcon`, `QuantumShrincs`, `QuantumMLDSA65`, `QuantumSphincs`, `OnChainManifests`, `ConfidentialTransferLattice`, `BatchV1_1`; base fee 10 drops, reserve 1 XRP + 0.2 XRP per object, load factor normal at the start |
| SDK | the same `pq_referee` binary as on 8 December (`pq/algorithms` @`e44cbce`, `--features pq,falcon`) | SHA-256 `135ce0691d0dfc1a11edb338d9cb4031ad5df186d3375c95822b817e19018d15` |
| Driver | [`alphanet_drill.py`](alphanet_drill.py), run on the build machine; it talks only to AlphaNet's public endpoints | the 8 December driver with one change: its build check (below) |
| Explorer screenshots | [`../tx-log/explorer_shots.sh`](../tx-log/explorer_shots.sh) + [`../tx-log/shoot_explorer.cjs`](../tx-log/shoot_explorer.cjs), on the separate render host | headless Firefox 162.0 through geckodriver, software rendering |

**What changed on AlphaNet, and why the same SDK still applies.** Before the faucet was asked for anything, the driver
had the SDK read AlphaNet's live `server_definitions` and compare them, entry by entry, with the SDK's bundled
AlphaNet set (`3E5A4A09…`). The SDK recomputed the live hash (`42FEACC3…`) and read it as the AlphaNet profile. All
16 post-quantum numbers were equal: the transaction types `PQKeySet` 242 and `SetManifest` 253, the ledger entries,
the result codes and the fields. Every type, transaction type, ledger entry type and result code was also equal. The
one difference was a new field, `ConfidentialAdds` (UInt8, 245), from the lattice work; no transaction of this drill
carries it. The driver now accepts exactly this pair of build and hash (`KNOWN_BUILDS`): any other build, or any
other difference, stops it before the faucet, as before.

## Method

The same as on [8 December](alphanet-drill-2026-12-08.md#method):

- five faucet accounts (`DA` ML-DSA-44, `UA` UOV, `FA`, `FB` and `MS` Falcon-512) and two UOV keys without accounts
  (`K2`, `K3`), all made by the SDK; funded with 1,000 XRP each in ledgers 1091398–1091410;
- one submission at a time, 4 s apart, each with `LastLedgerSequence` = the validated ledger + 20;
- 20 drops per signature-unit, `PQKeySet` at exactly 46,603 drops, `AccountDelete` at 200,000;
- every expected result written in the driver before it ran; every signature checked by the SDK before it was
  submitted; AlphaNet's ID of each blob checked against the SDK's;
- forgeries only where refused at submit, then each looked up after every forged transaction's
  `LastLedgerSequence` had passed (ledger 1091519);
- seeds only in the driver's memory and a mode-600 file on the build machine. The file was used by the
  `AccountDelete` step, then shredded. The record keeps no seed and no secret key, and was checked for each seed
  before and after the deletes.

Times: the first payment closed at 23:33:52 UTC and the last `AccountDelete` at 23:49:20 UTC, on 13 December.

## The transactions

Explorer: `https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/<ID>` (add `:443` after the host if a page
spins: see the [8 December notes](alphanet-drill-2026-12-08.md#the-explorer-screenshots)).

| Step | What | Signed by | ID | Submit | Final | Ledger | Explorer |
|---|---|---|---|---|---|---|---|
| D1 | ML-DSA-44 Payment (10 XRP), raw 1,312-byte key, signed by our SDK | our SDK `sign` (ML-DSA-44, raw key) | `B9D72F6D0C3288003326156D19EF82DB74A7114101CB35DF78E196A8914E83AC` | tesSUCCESS | tesSUCCESS | 1091417 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/B9D72F6D0C3288003326156D19EF82DB74A7114101CB35DF78E196A8914E83AC) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/D1-B9D72F6D0C32-explorer.png) |
| D2 | ML-DSA-44 Payment (5 XRP), raw 1,312-byte key, signed by our SDK | our SDK `sign` (ML-DSA-44, raw key) | `720A122E6A9460641C95C606ABC8363AA3B09D3A53B2D22E70F637DDB65979D3` | tesSUCCESS | tesSUCCESS | 1091420 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/720A122E6A9460641C95C606ABC8363AA3B09D3A53B2D22E70F637DDB65979D3) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/D2-720A122E6A94-explorer.png) |
| F1 | Falcon-512 Payment (10 XRP), 897-byte key, signed by our SDK | our SDK `falcon-sign` | `7298C1074774F4149382C12F7707E50A737D71927E7F74377AAD0D4F1116F24E` | tesSUCCESS | tesSUCCESS | 1091424 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/7298C1074774F4149382C12F7707E50A737D71927E7F74377AAD0D4F1116F24E) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/F1-7298C1074774-explorer.png) |
| F2 | Falcon-512 Payment (3 XRP), 897-byte key, signed by our SDK | our SDK `falcon-sign` | `19C896C669FD9B0203B7D34DF7D609AB327A78228821D1B05E4765B04543D6BF` | tesSUCCESS | tesSUCCESS | 1091428 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/19C896C669FD9B0203B7D34DF7D609AB327A78228821D1B05E4765B04543D6BF) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/F2-19C896C669FD-explorer.png) |
| U1 | PQKeySet (242) proof (a): a UOV key signed by its own F1 reference, at exactly 46,603 drops (base + 1 per byte of the 46,593-byte key form) | our SDK `uov-pqkeyset-a` | `FAC403E6A9F8C721D9538D7EDFB8EE91059C57DAB70C2710BE7A759B14F66E0D` | tesSUCCESS | tesSUCCESS | 1091432 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/FAC403E6A9F8C721D9538D7EDFB8EE91059C57DAB70C2710BE7A759B14F66E0D) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/U1-FAC403E6A9F8-explorer.png) |
| U2 | Payment (2 XRP) signed by a UOV F1 reference as the master key | our SDK `uov-sign` | `A06EAF71C48D6AD35DE605445B55B72B53A4D4B12FEE5E744405C56ED3E4EB99` | tesSUCCESS | tesSUCCESS | 1091436 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/A06EAF71C48D6AD35DE605445B55B72B53A4D4B12FEE5E744405C56ED3E4EB99) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/U2-A06EAF71C48D-explorer.png) |
| U3 | PQKeySet proof (b): a Falcon account publishes a UOV key with a 135-byte PQKeySignature | our SDK `uov-pqkeyset-b` (Falcon sender) | `A890CDBCFF13B7BBBD01F0CA55C004AC449B8765F3515C45962A5E7ADADF9C96` | tesSUCCESS | tesSUCCESS | 1091440 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/A890CDBCFF13B7BBBD01F0CA55C004AC449B8765F3515C45962A5E7ADADF9C96) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/U3-A890CDBCFF13-explorer.png) |
| U4 | SetRegularKey (Falcon-signed) to the published UOV key's account (its key id) | our SDK `falcon-sign` | `547E6A5CA88D6C215DDE417F24C71E92EE9F0B9029DE4E0B023D78F9EE155320` | tesSUCCESS | tesSUCCESS | 1091445 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/547E6A5CA88D6C215DDE417F24C71E92EE9F0B9029DE4E0B023D78F9EE155320) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/U4-547E6A5CA88D-explorer.png) |
| U5 | Payment (1 XRP) from the Falcon account, signed by its UOV regular key's F1 reference | our SDK `uov-sign` (regular key) | `96182E7706F0D4A90B0FB2DB440D5C79934526CF962457D996D85B3284F4650C` | tesSUCCESS | tesSUCCESS | 1091448 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/96182E7706F0D4A90B0FB2DB440D5C79934526CF962457D996D85B3284F4650C) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/U5-96182E7706F0-explorer.png) |
| M1 | SignerListSet (Falcon-signed): a Falcon, a UOV and an ML-DSA-44 signer, quorum 3 | our SDK `falcon-sign` | `AFD841C621D3047671BEDBE8900AAF0ECA218E30331FDA39EAF724F2F4674E5F` | tesSUCCESS | tesSUCCESS | 1091452 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/AFD841C621D3047671BEDBE8900AAF0ECA218E30331FDA39EAF724F2F4674E5F) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/M1-AFD841C621D3-explorer.png) |
| M2 | Payment (4 XRP) multi-signed by a Falcon key, a UOV F1 reference and an ML-DSA-44 key | our SDK `falcon-multisign` | `84FAD76A01F61614A1D3E99AD94C81D3C5B98278E59BBC55B03D14A3F6A106E8` | tesSUCCESS | tesSUCCESS | 1091456 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/84FAD76A01F61614A1D3E99AD94C81D3C5B98278E59BBC55B03D14A3F6A106E8) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/M2-84FAD76A01F6-explorer.png) |
| B1 | Batch (all or nothing) signed by a UOV F1 reference, with a Falcon BatchSigner; 2 inner payments | our SDK `uov-batch` | `EB60D514ECD0A61AE16BD67FD3D070C82BB0036DD1B63767896AB57B20117704` | tesSUCCESS | tesSUCCESS | 1091460 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/EB60D514ECD0A61AE16BD67FD3D070C82BB0036DD1B63767896AB57B20117704) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/B1-EB60D514ECD0-explorer.png) |
| B1.inner1 | inner payment of the Batch | (the Batch's signers) | `DC5ED97D0F0F8EAF1AA8103CA9EF8BAD7CF4EE6126823D0DA06FAE48811D7D02` | inside the Batch | tesSUCCESS | 1091460 | [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/B1.inner1-DC5ED97D0F0F-explorer.png) |
| B1.inner2 | inner payment of the Batch | (the Batch's signers) | `3D4EA65F9A1EC7A654E43B203BA8B002508E9AD63A17657712CF0569399189F5` | inside the Batch | tesSUCCESS | 1091460 | [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/B1.inner2-3D4EA65F9A1E-explorer.png) |
| B2 | Batch (all or nothing) signed with Falcon, with an ML-DSA-44 BatchSigner; 2 inner payments | our SDK `falcon-batch` | `ED8907CCD6F5030F33575237DFCC60780823B70E7414CF7368D61BF5CD2946E1` | tesSUCCESS | tesSUCCESS | 1091465 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/ED8907CCD6F5030F33575237DFCC60780823B70E7414CF7368D61BF5CD2946E1) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/B2-ED8907CCD6F5-explorer.png) |
| B2.inner1 | inner payment of the Batch | (the Batch's signers) | `52718E931A2E2A0C3279A2F6DF3C2E8C997A1962C991DFE461CE8E9155EC7DA7` | inside the Batch | tesSUCCESS | 1091465 | [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/B2.inner1-52718E931A2E-explorer.png) |
| B2.inner2 | inner payment of the Batch | (the Batch's signers) | `FA0AA970DA910C8BE0E4F1DCDD1B247DE813A9B35B572797D40C3819D0BB216B` | inside the Batch | tesSUCCESS | 1091465 | [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/B2.inner2-FA0AA970DA91-explorer.png) |
| C1 | PaymentChannelCreate (10 XRP) with the 897-byte Falcon key as the channel key | our SDK `falcon-sign` | `EEA877DC82902001154B93B36A780B609F076729B45939070955530A616533A5` | tesSUCCESS | tesSUCCESS | 1091469 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/EEA877DC82902001154B93B36A780B609F076729B45939070955530A616533A5) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/C1-EEA877DC8290-explorer.png) |
| C2 | **forgery**: PaymentChannelClaim whose Falcon claim signature has one byte flipped | our SDK `falcon-sign` (claim signature from `falcon-claim`, one byte flipped) | `5DBA7F839C3C2CB1686DADD999523CEB82C144291C17A9DA40CAF5478FF6B4DC` | temBAD_SIGNATURE | never validated | — | — |
| C3 | PaymentChannelClaim (2 XRP) with our SDK's 666-byte Falcon claim signature | our SDK `falcon-sign` (claim signature from `falcon-claim`) | `81AEEDCE2DBE17C99D37B052B13534A2FE98EA4BF3020DD98D0F55B86CEB5B1F` | tesSUCCESS | tesSUCCESS | 1091475 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/81AEEDCE2DBE17C99D37B052B13534A2FE98EA4BF3020DD98D0F55B86CEB5B1F) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/C3-81AEEDCE2DBE-explorer.png) |
| X1 | **forgery**: ML-DSA-44 Payment with one signature byte flipped | our SDK `sign`, then one byte flipped | `64E5FDDF1CB17F3B3E1C0919C141A5051D72B0D7E4075B4D6EF7012A90817A01` | invalidTransaction | never validated | — | — |
| X2 | **forgery**: Payment by UOV F1 reference with one signature byte flipped | our SDK `uov-sign`, then one byte flipped | `46BE1312AF5B24F93923E66665434FD5C9BE89211ADFD2F991CEB2B886C0EC42` | invalidTransaction | never validated | — | — |
| X3 | **forgery**: that UOV Payment naming another published UOV key's F1 reference | our SDK `uov-sign`, then `uov-forge-ref` | `3DE162A03E7BF55A20A086C3C37588D0B97963BF3A5F91368D86F507442BA8E0` | invalidTransaction | never validated | — | — |
| X4 | **forgery**: PQKeySet proof (b) with one PQKeySignature byte flipped | our SDK `uov-pqkeyset-b`, then one byte flipped | `05427C447DC37CCE2D875CE7FC0A9CF750E087541B6CCA7FF462B1D8AB94A49B` | tefBAD_SIGNATURE | never validated | — | — |
| X5 | **forgery**: Falcon Payment, signature flip (666 bytes) | our SDK `falcon-sign`, then `falcon-forge flip` | `7D35AE0AAEAB84F58272D115F7467F7541841C3D10D4EB2B6694BBC196494BE5` | invalidTransaction | never validated | — | — |
| X6 | **forgery**: Falcon Payment, signature unpadded (654 bytes) | our SDK `falcon-sign`, then `falcon-forge unpadded` | `7B124750CB71D215D0594735EB15AEFCC5DF51619A9323AE4CEAC0303BBBC130` | invalidTransaction | never validated | — | — |
| X7 | **forgery**: Falcon Payment, signature nonzero-padding (666 bytes) | our SDK `falcon-sign`, then `falcon-forge nonzero-padding` | `FF3272A4F7A10685031BB649C49C7D81AD6F0B336A9E0A423CA5B89E75F73300` | invalidTransaction | never validated | — | — |
| X8 | **forgery**: Falcon Payment, signature header (666 bytes) | our SDK `falcon-sign`, then `falcon-forge header` | `9D627F2318D715BA25F1BD38244BCAAF1BC1A0B010CB46C10C903B97F613F24F` | invalidTransaction | never validated | — | — |
| X9 | the genuine Falcon Payment (1 XRP) the four Falcon forgeries were made from | our SDK `falcon-sign` | `B363C69657F901AE7D92DC8919CE981677A57653367E21B449669DAD8637CD1A` | tesSUCCESS | tesSUCCESS | 1091492 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/B363C69657F901AE7D92DC8919CE981677A57653367E21B449669DAD8637CD1A) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/X9-B363C69657F9-explorer.png) |
| ZDA | AccountDelete (dilithium-signed): the account's XRP back to the faucet's account | our SDK `sign` | `2D41E1F65DF0BAD609A7B98F97CE8361DEC1A04A93DC568400ABC9A61CB62B8E` | tesSUCCESS | tesSUCCESS | 1091683 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/2D41E1F65DF0BAD609A7B98F97CE8361DEC1A04A93DC568400ABC9A61CB62B8E) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/ZDA-2D41E1F65DF0-explorer.png) |
| ZMS | AccountDelete (falcon-signed): the account's XRP back to the faucet's account | our SDK `falcon-sign` | `4F4B07F134AB992C7B92E8CD904B83D2BB412F37989ED8B816E1EE83BDAA0A25` | tesSUCCESS | tesSUCCESS | 1091687 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/4F4B07F134AB992C7B92E8CD904B83D2BB412F37989ED8B816E1EE83BDAA0A25) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/ZMS-4F4B07F134AB-explorer.png) |
| ZUA | AccountDelete (uov-signed): the account's XRP back to the faucet's account | our SDK `uov-sign` | `D0479C7B8B48693232E80F698D297E48E0948941EB19B7B511675ADF0E950B24` | tesSUCCESS | tesSUCCESS | 1091691 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/D0479C7B8B48693232E80F698D297E48E0948941EB19B7B511675ADF0E950B24) · [shot](../tx-log/screenshots/alphanet-drill-2026-12-13/ZUA-D0479C7B8B48-explorer.png) |

## The refusals

Each forgery was refused with exactly the answer it got on 8 December:

| Step | AlphaNet's answer |
|---|---|
| C2 (Falcon claim signature, one byte flipped) | `temBAD_SIGNATURE` "Malformed: Bad signature." |
| X1, X2, X5–X8 (ML-DSA-44, UOV and four Falcon forgeries) | `invalidTransaction` "fails local checks: Invalid signature." |
| X3 (a UOV signature under another published key's `F1`) | the same |
| X4 (a flipped `PQKeySignature` in a `PQKeySet` proof (b)) | `tefBAD_SIGNATURE` "A signature is provided for a non-signer." |

At ledger 1091522, `tx` answered `txnNotFound` for X1–X3 and X5–X8, and "not validated" for C2 and X4. Those two are
kept in the server's cache unvalidated, as on 8 December. No forged transaction was ever charged.

## The fees and the XRP

All fees together: 693,706 drops (0.69 XRP), the same as on 8 December: 20 drops for each single-signed transaction,
46,603 for each `PQKeySet`, 80 for the 3-signer payment, 100 for each `Batch`, 200,000 for each `AccountDelete`.

The three `AccountDelete`s returned 986.79996, 995.7999 and 1,001.753277 XRP (2,984.353137 XRP) to the faucet's
account `rNj5nA6c4dBv7JjveJbYCPU8x1V6EMeBqX`. Deleted with them: `MS`'s `SignerList` and `UA`'s `PQPublicKey` entry.
`FA` and `FB` were not deleted, as on 8 December: `FA` owns the payment channel (8 XRP still in it) and `FB` owns
K2's `PQPublicKey`; they hold 991.99984 and 1,014.953317 XRP.

## What this shows

1. **Nothing our SDK signs for AlphaNet changed with its newer build.** Five days, four new amendments and a move of
   every validator key to SHRINCS later, the same binary produced transactions AlphaNet judged exactly as before:
   the same results, step for step, the same fees to the drop.
2. **The three newer account algorithms, and SHRINCS, are not covered.** Our SDK has no ML-DSA-65, SLH-DSA-SHA2-128s
   or SHRINCS key type yet, and no lattice confidential transfer. From XRPLF's branch `alphanet` @`a867de5e66`:
   ML-DSA-65 is `KeyType` 8, a raw 1,952-byte key with a 3,309-byte signature over the data with an empty context;
   SLH-DSA-SHA2-128s is `KeyType` 6, the header byte `0xF5` and a 32-byte key, with a 7,856-byte signature; SHRINCS
   is `KeyType` 7. ML-DSA-65 keys are refused in manifests (`3aee469323`). These need SDK work before a drill.
   *Update, the same night:* ML-DSA-65 and SLH-DSA-SHA2-128s were added to the SDK and drilled on AlphaNet, 31 of 31
   as expected: [`alphanet-drill-mldsa65-slhdsa-2026-12-13.md`](alphanet-drill-mldsa65-slhdsa-2026-12-13.md). Then
   SHRINCS, 21 of 21 as expected: [`alphanet-drill-shrincs-2026-12-13.md`](alphanet-drill-shrincs-2026-12-13.md).
   And the next night, SHRINCS's stateful signatures, 50 of 50 as expected: [`alphanet-drill-shrincs-stateful-2026-12-14.md`](alphanet-drill-shrincs-stateful-2026-12-14.md).

## Failures and lessons

- **A quote inside a single-quoted remote command ends it.** The first launch of the `AccountDelete` wait sent its
  script to the build machine inside a single-quoted ssh argument. An apostrophe in a comment ("drill's") closed the
  quote, so the wait loop ran on the controller, not the build machine (it only read AlphaNet's ledger index; its last
  step could not have found the driver). It was stopped by its task ID before it did anything else, and the script
  was copied over as a file and started as a unit. Scripts for another host now go as files, not inline.

## Files

| File | What |
|---|---|
| [`alphanet-drill-2026-12-13.json`](alphanet-drill-2026-12-13.json) | the record: every transaction, its results, ledger, explorer URL and xrpld's `tx` answer; the live definitions check; every post-quantum amendment on AlphaNet with its ID; accounts (public parts only); the refusals' later lookups |
| [`alphanet_drill.py`](alphanet_drill.py) | the driver (8 December's, with `KNOWN_BUILDS`) |
| [`../tx-log/`](../tx-log/) | the log (run `alphanet-drill-2026-12-13`), the cards and the explorer screenshots |

The console logs of the run and of the `AccountDelete` step are kept with the raw records, outside the repository.
