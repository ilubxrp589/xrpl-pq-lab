# ML-DSA-65 and SLH-DSA-SHA2-128s on XRPLF's public AlphaNet (2026-12-13)

XRPLF switched on two more post-quantum account algorithms on AlphaNet on 13 December (ledger 1,083,649, 16:32 UTC):
**ML-DSA-65** (FIPS 204, amendment `QuantumMLDSA65`) and **SLH-DSA-SHA2-128s** (FIPS 205, amendment
`QuantumSphincs`). The same evening our Rust SDK gained both key types (branch
[`pq/mldsa65-slhdsa`](https://github.com/ilubxrp589/xrpl-sdk/tree/pq/mldsa65-slhdsa) @`ef97aea`) and this drill put
them on AlphaNet. Every transaction was signed by our SDK and submitted to XRPLF's public AlphaNet (network 24100)
through its public JSON-RPC server.

The steps:

- payments with each algorithm;
- each algorithm as another account's regular key (a Falcon account paying with an SLH-DSA key, an SLH-DSA account
  paying with an ML-DSA-65 key);
- one payment multi-signed by an ML-DSA-65 key and an SLH-DSA key;
- two `Batch` transactions, each signed with one algorithm, with a `BatchSigner` of the other;
- a payment channel with an SLH-DSA key and one with an ML-DSA-65 key, each claimed and closed by its destination;
- six forgeries;
- five `AccountDelete`s that returned all the XRP left to the faucet's account.

**Result: 31 submissions, all as expected.** 25 applied (`tesSUCCESS`), with the 4 inner `Batch` payments also applied;
6 refused at submit and never in a validated ledger. All five accounts were deleted and both channels closed, so
nothing the drill made is left on AlphaNet. The explorer screenshots were taken the same night, one for each
transaction (inner ones included) that reached a validated ledger.

Every row is in the [transaction log](../tx-log/) as run `alphanet-drill-mldsa65-slhdsa-2026-12-13`, with a card and
the explorer screenshot beside it
([gallery](../tx-log/screenshots/README.md#alphanet-drill-mldsa65-slhdsa-2026-12-13)).

The run's date is 13 December US Eastern time; on AlphaNet's clock (UTC) the transactions closed on 14 December,
01:51:31 to 02:07:00.

## What ran where

| What | Pin | Identity |
|---|---|---|
| AlphaNet | XRPLF's public test network, network ID 24100; JSON-RPC `https://alphanet.rpc.xrplf.org`, faucet `https://alphanet.faucet.xrplf.org/accounts`, explorer `https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/<ID>` | `build_version` `3.5.0-alphanet.3+5f17c29`; `server_definitions` hash `42FEACC3E793389C5C866D7F34DB4B4BF6486468591DFA4AC634C9F43E64AEA7`; enabled: `Quantum`, `QuantumUOV`, `QuantumFalcon`, `QuantumShrincs`, `QuantumMLDSA65`, `QuantumSphincs`, `OnChainManifests`, `ConfidentialTransferLattice`, `BatchV1_1`; base fee 10 drops, reserve 1 XRP + 0.2 XRP per object, load factor normal at the start |
| SDK | `pq_referee`, the SDK's drill tool, from [`pq/mldsa65-slhdsa`](https://github.com/ilubxrp589/xrpl-sdk/tree/pq/mldsa65-slhdsa) @`ef97aea`, `--features falcon,mldsa65,slhdsa`, release build | SHA-256 `e35358eb34bf778f66724f5c01b27d8e5f8383c13482777e2a96ee3333b42000` |
| Driver | [`alphanet_drill_mldsa65_slhdsa.py`](alphanet_drill_mldsa65_slhdsa.py), run on the build machine; it talks only to AlphaNet's public endpoints | the helpers of [`alphanet_drill.py`](alphanet_drill.py) (submit, wait, record), new steps |
| Explorer screenshots | [`../tx-log/explorer_shots.sh`](../tx-log/explorer_shots.sh) + [`../tx-log/shoot_explorer.cjs`](../tx-log/shoot_explorer.cjs), on the separate render host | headless Firefox through geckodriver, software rendering |

**The SDK's two new key types**, as XRPLF's branch `alphanet` @`a867de5e66` defines them. The SDK's
[documentation](https://github.com/ilubxrp589/xrpl-sdk/blob/pq/mldsa65-slhdsa/docs/post-quantum/mldsa65-slhdsa-2026-12-13.md)
has every rule with its source line in xrpld, and the tests.

| | ML-DSA-65 | SLH-DSA-SHA2-128s |
|---|---|---|
| Standard | FIPS 204, pure mode, empty context, hedged signing | FIPS 205, pure mode, empty context, hedged signing |
| `KeyType` | 8 | 6 |
| Key on the ledger | the raw 1,952-byte key, told apart by its length | 33 bytes: `F5` and the 32-byte key |
| Signature | 3,309 bytes | 7,856 bytes |
| Our SDK's feature | `mldsa65` | `slhdsa` (adds the RustCrypto `slh-dsa` 0.2.0 crate) |
| Size of a signed Payment | 5,353 bytes | 7,980 bytes |

**Before anything was submitted**, the SDK checked these against XRPLF's own two payments, fetched from AlphaNet: the
ML-DSA-65 payment `C3D7A6A803FD6CE8EC8D2763FF65B0B8B546B5FDA80F5CFD2035786CCC305B95` (ledger 1083720, 5,342 bytes)
and the SLH-DSA payment `A5040E8A923703EF7FAED516C852729AFC4D5E5AB99B28FB0646A039E5B03C67` (ledger 1083711, 7,980
bytes). The SDK verified both signatures, decoded and re-encoded both to the same bytes, and refused each with one
signature byte flipped. The SDK's tests also pass NIST's ACVP vectors for both algorithms, and an SLH-DSA signature
from xrpld's own tests is reproduced byte for byte.

**AlphaNet itself was checked first, as in the earlier drills.** The driver had the SDK read AlphaNet's live
`server_definitions`. The SDK recomputed the hash (`42FEACC3…`) and read it as the AlphaNet profile, and every
post-quantum number was equal; the one difference from the SDK's bundled set is the lattice field
`ConfidentialAdds`, which no transaction here carries. The driver also required `QuantumMLDSA65`, `QuantumSphincs`,
`QuantumFalcon` and `BatchV1_1` to be enabled. Any other build or difference would have stopped it before the faucet.

## Method

- Five faucet accounts, all made by the SDK: `MA` and `MB` (ML-DSA-65), `SA` and `SB` (SLH-DSA), `FA`
  (Falcon-512). Two keys without accounts: `K1` (SLH-DSA, `FA`'s regular key) and `K2` (ML-DSA-65, `SA`'s regular
  key). Funded with 1,000 XRP each in ledgers 1093926–1093938.
- Before the faucet, the driver ran every SDK command it uses once, offline, with throwaway keys (`--smoke`): each
  signature checked, each forgery refused by the SDK.
- One submission at a time, 4 s apart, each with `LastLedgerSequence` = the validated ledger + 20.
- 20 drops per signature-unit (AlphaNet's base fee is 10): 20 for a single signature, 60 for the 2-signer payment,
  100 for each `Batch`, 200,000 for each `AccountDelete`. xrpld adds no fee surcharge for either algorithm, and every
  transaction was applied at these fees.
- Every expected result was written in the driver before it ran. The SDK checked every signature before it was
  submitted, and AlphaNet's ID of each blob was checked against the SDK's.
- The forgeries are refused at submit. Each was looked up again once every forged transaction's
  `LastLedgerSequence` had passed (ledger 1094071).
- Seeds were kept only in the driver's memory and a mode-600 file on the build machine. The `AccountDelete` step used
  the file, then it was shredded. The record keeps no seed and no secret key. It and both console logs were checked
  for each seed before the file was shredded: none found.

## The transactions

Explorer: `https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/<ID>` (add `:443` after the host if a page
spins: see the [8 December notes](alphanet-drill-2026-12-08.md#the-explorer-screenshots)).

| Step | What | Signed by | ID | Submit | Final | Ledger | Explorer |
|---|---|---|---|---|---|---|---|
| P1 | ML-DSA-65 Payment (10 XRP), 1,952-byte key, 3,309-byte signature, signed by our SDK | our SDK `mldsa65-sign` | `60BB53E7968C049C6CDEEEE3B7297B4AEB9D5D7288850F981CB581BCE70ED48B` | tesSUCCESS | tesSUCCESS | 1093944 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/60BB53E7968C049C6CDEEEE3B7297B4AEB9D5D7288850F981CB581BCE70ED48B) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/P1-60BB53E7968C-explorer.png) |
| P2 | SLH-DSA Payment (10 XRP), 33-byte key, 7,856-byte signature, signed by our SDK | our SDK `slhdsa-sign` | `792B4ED6D0EB3673DAA27D16053BF8411325DC089E5BC890776EA7195A282D2E` | tesSUCCESS | tesSUCCESS | 1093949 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/792B4ED6D0EB3673DAA27D16053BF8411325DC089E5BC890776EA7195A282D2E) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/P2-792B4ED6D0EB-explorer.png) |
| P3 | ML-DSA-65 Payment (3 XRP), 1,952-byte key, 3,309-byte signature, signed by our SDK | our SDK `mldsa65-sign` | `5D30BB55EA81065ABAE935F7E32B8D8B413411B09C712CC8420F2CE524B8934B` | tesSUCCESS | tesSUCCESS | 1093953 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/5D30BB55EA81065ABAE935F7E32B8D8B413411B09C712CC8420F2CE524B8934B) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/P3-5D30BB55EA81-explorer.png) |
| P4 | SLH-DSA Payment (3 XRP), 33-byte key, 7,856-byte signature, signed by our SDK | our SDK `slhdsa-sign` | `0463F0B5928D29A37C43F05B40AFF64257A83861F33268B5B03D808B77A3F76A` | tesSUCCESS | tesSUCCESS | 1093957 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/0463F0B5928D29A37C43F05B40AFF64257A83861F33268B5B03D808B77A3F76A) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/P4-0463F0B5928D-explorer.png) |
| R1 | SetRegularKey (Falcon-signed) to an SLH-DSA key's account (K1, no account of its own) | our SDK `falcon-sign` | `5EE554BCDE57765465CFA7E9AFDB2D9654BAC12DBDC97A5FAEF172D695367729` | tesSUCCESS | tesSUCCESS | 1093962 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/5EE554BCDE57765465CFA7E9AFDB2D9654BAC12DBDC97A5FAEF172D695367729) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/R1-5EE554BCDE57-explorer.png) |
| R2 | Payment (1 XRP) from the Falcon account, signed by its SLH-DSA regular key | our SDK `slhdsa-sign` (regular key) | `CEB70C224BC3F573357D3E6685E117E40438DA26EC0BCB8712ED629A88740703` | tesSUCCESS | tesSUCCESS | 1093966 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/CEB70C224BC3F573357D3E6685E117E40438DA26EC0BCB8712ED629A88740703) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/R2-CEB70C224BC3-explorer.png) |
| R3 | SetRegularKey (SLH-DSA-signed) to an ML-DSA-65 key's account (K2, no account of its own) | our SDK `slhdsa-sign` | `1CE3019DFB6A9A49B932259A507CF265BF004676E4CC18CEBABE9E759CAD3D32` | tesSUCCESS | tesSUCCESS | 1093970 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/1CE3019DFB6A9A49B932259A507CF265BF004676E4CC18CEBABE9E759CAD3D32) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/R3-1CE3019DFB6A-explorer.png) |
| R4 | Payment (1 XRP) from the SLH-DSA account, signed by its ML-DSA-65 regular key | our SDK `mldsa65-sign` (regular key) | `2131F6E02320AE8AE70456809E3569770FA30BA95280A7B60EC1661A013B29EB` | tesSUCCESS | tesSUCCESS | 1093974 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/2131F6E02320AE8AE70456809E3569770FA30BA95280A7B60EC1661A013B29EB) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/R4-2131F6E02320-explorer.png) |
| M1 | SignerListSet (Falcon-signed): an ML-DSA-65 and an SLH-DSA signer, quorum 2 | our SDK `falcon-sign` | `1CB514B18CD50090DD19FC20F59AC15B56158000097AE07412C900143871A78C` | tesSUCCESS | tesSUCCESS | 1093978 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/1CB514B18CD50090DD19FC20F59AC15B56158000097AE07412C900143871A78C) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/M1-1CB514B18CD5-explorer.png) |
| M2 | Payment (4 XRP) multi-signed by an ML-DSA-65 key and an SLH-DSA key | our SDK `mldsa65-multisign` | `AB0EE92E0256AD7A688E6207BB4AE6B521701013DB2984BE7A7ED81270BDF9D9` | tesSUCCESS | tesSUCCESS | 1093983 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/AB0EE92E0256AD7A688E6207BB4AE6B521701013DB2984BE7A7ED81270BDF9D9) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/M2-AB0EE92E0256-explorer.png) |
| B1 | Batch (all or nothing) signed with ML-DSA-65, with an SLH-DSA BatchSigner; 2 inner payments | our SDK `slhdsa-batch` | `D4E0960A0A7CED07EB7F370E3EABA91DE828CC2DF5DFB22FEE14D1C954B8AC79` | tesSUCCESS | tesSUCCESS | 1093988 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/D4E0960A0A7CED07EB7F370E3EABA91DE828CC2DF5DFB22FEE14D1C954B8AC79) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/B1-D4E0960A0A7C-explorer.png) |
| B1.inner1 | inner payment of the Batch | (the Batch's signers) | `08639A0A5004BED6D96992ACEF35FF4BC45A150509A0C59E87C51B509B22D09D` | inside the Batch | tesSUCCESS | 1093988 | [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/B1.inner1-08639A0A5004-explorer.png) |
| B1.inner2 | inner payment of the Batch | (the Batch's signers) | `9B07CF9B554836EB950B1F99078474D585E22BA983EAF4EF6E9E745FDF117321` | inside the Batch | tesSUCCESS | 1093988 | [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/B1.inner2-9B07CF9B5548-explorer.png) |
| B2 | Batch (all or nothing) signed with SLH-DSA, with an ML-DSA-65 BatchSigner; 2 inner payments | our SDK `mldsa65-batch` | `F15C7A613CF38141063DC15E4D491824CA7553EA1C6D9E205BB87C5F3E09E2FA` | tesSUCCESS | tesSUCCESS | 1093994 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/F15C7A613CF38141063DC15E4D491824CA7553EA1C6D9E205BB87C5F3E09E2FA) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/B2-F15C7A613CF3-explorer.png) |
| B2.inner1 | inner payment of the Batch | (the Batch's signers) | `34E4C222167635C90CF2EA85B6B923F11D95692936E138E9BBEA0B0579ADF146` | inside the Batch | tesSUCCESS | 1093994 | [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/B2.inner1-34E4C2221676-explorer.png) |
| B2.inner2 | inner payment of the Batch | (the Batch's signers) | `14E03A8273B60E9622A7A9F3DEE3621F562471DC1DECA8854C331CE4A4756E91` | inside the Batch | tesSUCCESS | 1093994 | [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/B2.inner2-14E03A8273B6-explorer.png) |
| C1 | PaymentChannelCreate (10 XRP) with the 33-byte SLH-DSA key as the channel key | our SDK `slhdsa-sign` | `050B566F5AD29C00F4A6CBB06F804834D75FEFBA17D603D259E5805E2216D47E` | tesSUCCESS | tesSUCCESS | 1093999 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/050B566F5AD29C00F4A6CBB06F804834D75FEFBA17D603D259E5805E2216D47E) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/C1-050B566F5AD2-explorer.png) |
| C2 | **forgery**: PaymentChannelClaim whose SLH-DSA claim signature has one byte flipped | our SDK `mldsa65-sign` (claim signature from `slhdsa-claim`, one byte flipped) | `C1E95E13D2D98FF1B543E46732B85F334DC426AE2506AA06B6F7C0F318D30CEA` | temBAD_SIGNATURE | never validated | — | — |
| C3 | PaymentChannelClaim (2 XRP) with our SDK's 7,856-byte SLH-DSA claim signature, submitted by the ML-DSA-65 destination | our SDK `mldsa65-sign` (claim signature from `slhdsa-claim`) | `45C065F6017AB6A10990EFABD418891254BC5F64B6821DCE291A72A491B32B7B` | tesSUCCESS | tesSUCCESS | 1094005 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/45C065F6017AB6A10990EFABD418891254BC5F64B6821DCE291A72A491B32B7B) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/C3-45C065F6017A-explorer.png) |
| C4 | PaymentChannelClaim with tfClose by the destination: the SLH-DSA channel closed, its remaining XRP back to the owner | our SDK `mldsa65-sign` | `61529706C2DBFEA8FC8C34036B4E0DE0B3FC2F61F49E823D9E96DECCB99B1923` | tesSUCCESS | tesSUCCESS | 1094009 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/61529706C2DBFEA8FC8C34036B4E0DE0B3FC2F61F49E823D9E96DECCB99B1923) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/C4-61529706C2DB-explorer.png) |
| C5 | PaymentChannelCreate (10 XRP) with the 1,952-byte ML-DSA-65 key as the channel key | our SDK `mldsa65-sign` | `99614044F60B6B69AD26EF609AEA96A9A2E13565CD44FE5D4ECB2CAA37BA1AE0` | tesSUCCESS | tesSUCCESS | 1094014 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/99614044F60B6B69AD26EF609AEA96A9A2E13565CD44FE5D4ECB2CAA37BA1AE0) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/C5-99614044F60B-explorer.png) |
| C6 | PaymentChannelClaim (2 XRP) with our SDK's 3,309-byte ML-DSA-65 claim signature, submitted by the SLH-DSA destination | our SDK `slhdsa-sign` (claim signature from `mldsa65-claim`) | `FB14689CCB4010DBA69D635B41018D554309CD018670192653701679200C0B46` | tesSUCCESS | tesSUCCESS | 1094019 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/FB14689CCB4010DBA69D635B41018D554309CD018670192653701679200C0B46) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/C6-FB14689CCB40-explorer.png) |
| C7 | PaymentChannelClaim with tfClose by the destination: the ML-DSA-65 channel closed, its remaining XRP back to the owner | our SDK `slhdsa-sign` | `833D08766E75E0F808B6A68004F618B49707AC7AEF9EA7A96FA4F5A83DA0D607` | tesSUCCESS | tesSUCCESS | 1094024 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/833D08766E75E0F808B6A68004F618B49707AC7AEF9EA7A96FA4F5A83DA0D607) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/C7-833D08766E75-explorer.png) |
| X1 | **forgery**: ML-DSA-65 Payment, one signature byte flipped | our SDK `mldsa65-sign`, then `mldsa65-forge flip` | `9AA26F04E6F65BE2E4A644204FAFB4079D0213A99A1D055883840CE6CD75385F` | invalidTransaction | never validated | — | — |
| X2 | **forgery**: ML-DSA-65 Payment, signature cut to 3,308 bytes | our SDK `mldsa65-sign`, then `mldsa65-forge truncate` | `66D5A6B38B2B3052005C2259D591F6121455BCDA0DCD4579C0F35699EB99024B` | invalidTransaction | never validated | — | — |
| X3 | **forgery**: SLH-DSA Payment, one signature byte flipped | our SDK `slhdsa-sign`, then `slhdsa-forge flip` | `66E8B3DD69FC915B84C247F151E484DB2298D58E0BD41D4BC97DC190F77D2802` | invalidTransaction | never validated | — | — |
| X4 | **forgery**: SLH-DSA Payment, signature cut to 7,855 bytes | our SDK `slhdsa-sign`, then `slhdsa-forge truncate` | `DB0EBABE2EC329825907BE4892855288B880043E763DC3A2A6F8127181C0DBEC` | invalidTransaction | never validated | — | — |
| X5 | **forgery**: SLH-DSA Payment, the key's header byte F5 changed to F4 | our SDK `slhdsa-sign`, then `slhdsa-forge key-header` | `3A68941C61149C16AB2E84B89356E5FB95591B6940DCF6134365CDC042129BCD` | invalidTransaction | never validated | — | — |
| X6 | the genuine ML-DSA-65 Payment (1 XRP) X1 and X2 were made from | our SDK `mldsa65-sign` | `0A5A44F1114AFAF186D452DED893CA973815520BA697513CAC43A0C8F4F88291` | tesSUCCESS | tesSUCCESS | 1094036 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/0A5A44F1114AFAF186D452DED893CA973815520BA697513CAC43A0C8F4F88291) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/X6-0A5A44F1114A-explorer.png) |
| X7 | the genuine SLH-DSA Payment (1 XRP) X3-X5 were made from | our SDK `slhdsa-sign` | `5EF5B97D6498C91A600ECB9C284741D63B7807D9FB56C735F552E77DB337AA04` | tesSUCCESS | tesSUCCESS | 1094040 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/5EF5B97D6498C91A600ECB9C284741D63B7807D9FB56C735F552E77DB337AA04) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/X7-5EF5B97D6498-explorer.png) |
| ZMA | AccountDelete (signed by its ML-DSA-65 key): the account's XRP back to the faucet's account | our SDK `mldsa65-sign` | `1BF85C4DC3364E0A1D22EE01A61D586D5A81C0D7E7484B97B1D5904243ABAC8D` | tesSUCCESS | tesSUCCESS | 1094211 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/1BF85C4DC3364E0A1D22EE01A61D586D5A81C0D7E7484B97B1D5904243ABAC8D) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/ZMA-1BF85C4DC336-explorer.png) |
| ZMB | AccountDelete (signed by its ML-DSA-65 key): the account's XRP back to the faucet's account | our SDK `mldsa65-sign` | `5087E45A14B76F3DDDDD6621E3E5441D7150FD42C14126386F170E7E65136B77` | tesSUCCESS | tesSUCCESS | 1094215 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/5087E45A14B76F3DDDDD6621E3E5441D7150FD42C14126386F170E7E65136B77) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/ZMB-5087E45A14B7-explorer.png) |
| ZSA | AccountDelete (signed by its SLH-DSA key): the account's XRP back to the faucet's account | our SDK `slhdsa-sign` | `D5CDF94D11AD3C14D875C7B4FD60BE66FCC4D11FDC7139EA0133EA9F71C4BF1C` | tesSUCCESS | tesSUCCESS | 1094219 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/D5CDF94D11AD3C14D875C7B4FD60BE66FCC4D11FDC7139EA0133EA9F71C4BF1C) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/ZSA-D5CDF94D11AD-explorer.png) |
| ZSB | AccountDelete (signed by its SLH-DSA key): the account's XRP back to the faucet's account | our SDK `slhdsa-sign` | `45353422EC78E1D68995C6BA5E3F9C7D36815EE77FC84EBA81F6BCB2115E95F0` | tesSUCCESS | tesSUCCESS | 1094223 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/45353422EC78E1D68995C6BA5E3F9C7D36815EE77FC84EBA81F6BCB2115E95F0) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/ZSB-45353422EC78-explorer.png) |
| ZFA | AccountDelete (signed by its SLH-DSA regular key K1): the account's XRP back to the faucet's account | our SDK `slhdsa-sign` (regular key) | `DD4249D2D30D4173D2F2CB5412CBB7D9AA6205416E07EF51D817622C1FC41219` | tesSUCCESS | tesSUCCESS | 1094227 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/DD4249D2D30D4173D2F2CB5412CBB7D9AA6205416E07EF51D817622C1FC41219) · [shot](../tx-log/screenshots/alphanet-drill-mldsa65-slhdsa-2026-12-13/ZFA-DD4249D2D30D-explorer.png) |


## The refusals

| Step | What was forged | AlphaNet's answer |
|---|---|---|
| C2 | the SLH-DSA claim signature of a `PaymentChannelClaim`, one byte flipped (the transaction itself correctly signed with ML-DSA-65) | `temBAD_SIGNATURE` "Malformed: Bad signature." |
| X1 | an ML-DSA-65 Payment, one signature byte flipped | `invalidTransaction` "fails local checks: Invalid signature." |
| X2 | an ML-DSA-65 Payment, the signature cut to 3,308 bytes | the same |
| X3 | an SLH-DSA Payment, one signature byte flipped | the same |
| X4 | an SLH-DSA Payment, the signature cut to 7,855 bytes | the same |
| X5 | an SLH-DSA Payment whose key's header byte `F5` was changed to `F4` | the same |

Our SDK refused each forged blob before it was submitted, and AlphaNet then refused each at submit. At ledger 1094071
`tx` answered `txnNotFound` for X1–X5 and "not validated" for C2 (the server keeps it in its cache unvalidated, as it
did with the Falcon claim forgery on 8 December). No forged transaction was ever charged. X6 and X7, the genuine
payments X1–X5 were made from, were applied.

## The fees and the XRP

All fees together: 1,000,600 drops (1.0006 XRP). The 21 transactions before the deletes cost 600 drops: 20 each,
60 for the 2-signer payment, 100 for each `Batch`. The five `AccountDelete`s cost 200,000 drops each.

Each channel was funded with 10 XRP. The destination claimed 2 XRP, then closed the channel, and the other 8 XRP went
back to its owner. After the closes, `ledger_entry` found neither channel (`entryNotFound`).

The five `AccountDelete`s returned 1,002.79984 (`MA`), 999.79994 (`MB`), 996.79992 (`SA`), 999.79982 (`SB`) and
999.79988 XRP (`FA`): 4,998.9994 XRP, to the faucet's account `rNj5nA6c4dBv7JjveJbYCPU8x1V6EMeBqX`. That is the
5,000 XRP the faucet gave, less the fees. `FA`'s `SignerList` was deleted with it. `MA`'s and `MB`'s
`AccountDelete`s were signed with their ML-DSA-65 keys, `SA`'s and `SB`'s with their SLH-DSA keys, and `FA`'s with its
SLH-DSA regular key `K1`. Unlike the earlier drills, no account of this one is left on AlphaNet.

## What this shows

1. **Our SDK signs ML-DSA-65 and SLH-DSA-SHA2-128s the way AlphaNet's xrpld accepts them, in every role an account
   key has**: master key, regular key, multi-signer, `Batch` signer and `BatchSigner`, channel key and claim
   signature, and the key that deletes the account.
2. **The two algorithms mix with each other and with Falcon-512 in one transaction.** M2 carries an ML-DSA-65 and an
   SLH-DSA signature (13,301 bytes); B1 and B2 carry one of each (13,417 bytes each); C3 and C6 are signed with one
   algorithm and carry a claim signature of the other; R2 is a Falcon account paying with an SLH-DSA regular key.
3. **Damage to a signature or a key is refused at submit**: a flipped byte, a signature one byte short, a changed key
   header. A forged claim signature is refused as malformed.
4. **Not covered.**
   - SHRINCS: AlphaNet's validator keys since 11 December, and allowed as an account key too. Our SDK did not have
     it when this drill ran. *Update, the same night:* SHRINCS was added to the SDK and drilled on AlphaNet, 21 of 21
     as expected: [`alphanet-drill-shrincs-2026-12-13.md`](alphanet-drill-shrincs-2026-12-13.md). (An earlier version
     of this line said SHRINCS is not an account key type. That was wrong.)
   - Validator manifests with SLH-DSA keys: xrpld allows them, but this drill is account-level only. The SDK's tests
     cover them offline. xrpld refuses ML-DSA-65 keys in manifests.
   - xrpl.js: no xrpl.js branch has ML-DSA-65. For SLH-DSA, the SDK's tests use the fixtures of xrpl.js
     `xrplf/sphincs` @`422442b`, but no transaction here was signed by xrpl.js.

## Failures and lessons

- **The SDK refused the X5 key-header forgery, but its message misleads.** It read "invalid key length: expected 33
  bytes, got 33". A 33-byte key that starts neither `ED` nor `F5` falls through to the secp256k1 check. That check
  (from October, before this branch) reports any key that does not start `02` or `03` as a length error. The refusal
  is right; only the message is wrong. To fix on the SDK branch: an "unknown key type" error.
- **The transaction log named every AlphaNet drill run `alphanet-drill-<date>`.** A second drill on the same day
  needed the file's own name as the run name. [`../tx-log/build_log.py`](../tx-log/build_log.py) now takes it, and
  it and the cards now name the two new key types (by key and signature length; the SLH-DSA key also by its `F5`).
- Nothing else failed: no retry, no stop. The driver ran every step as written.

## Files

| File | What |
|---|---|
| [`alphanet-drill-mldsa65-slhdsa-2026-12-13.json`](alphanet-drill-mldsa65-slhdsa-2026-12-13.json) | the record: every transaction with its blob, results, ledger, ledger header, explorer URL and xrpld's `tx` answer (with the metadata); the live definitions check; every post-quantum amendment on AlphaNet with its ID; the accounts (public parts only); the refusals' later lookups; the channels |
| [`alphanet_drill_mldsa65_slhdsa.py`](alphanet_drill_mldsa65_slhdsa.py) | the driver (`--smoke` runs every SDK command offline; `--delete` runs the `AccountDelete` step) |
| [SDK documentation](https://github.com/ilubxrp589/xrpl-sdk/blob/pq/mldsa65-slhdsa/docs/post-quantum/mldsa65-slhdsa-2026-12-13.md) | how xrpld defines both key types, and the SDK's tests of them |
| [`../tx-log/`](../tx-log/) | the log (run `alphanet-drill-mldsa65-slhdsa-2026-12-13`), the cards and the explorer screenshots |

The console logs of the run and of the `AccountDelete` step are kept with the raw records, outside the repository.
