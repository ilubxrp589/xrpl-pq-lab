# SHRINCS stateful signatures on XRPLF's public AlphaNet (2026-12-14)

A SHRINCS key can sign two ways. A **stateless** signature is always 5,777 bytes and safe to make any number of times.
A **stateful** signature is far shorter, 548 bytes for an account key's first, but each one uses up one *leaf* of the
key's tree, and a leaf must never sign twice: two different messages signed with the same leaf let anyone who sees both
forge signatures for that key. An XRPL account key has 32 leaves.

In the [SHRINCS drill the night before](alphanet-drill-shrincs-2026-12-13.md), our Rust SDK signed statelessly only.
It now also signs statefully (test branch [`pq/shrincs`](https://github.com/ilubxrp589/xrpl-sdk/tree/pq/shrincs)
@`9a93202`), with a counter in a file that is built so that a leaf is never used twice, not even after a crash. This
drill put that on AlphaNet. Every transaction was signed by our SDK and submitted to XRPLF's public AlphaNet (network
24100) through its public JSON-RPC server.

The steps:

- one account spends all 32 of its leaves: 31 payments, 548 bytes growing to 1,031, because one leaf is lost on purpose
  to a crash; its next payment is signed statelessly;
- midway, three refusals on the signing machine: a second signer while the file is in use, a file that does not
  exist, and a damaged copy of the file;
- an ML-DSA-65 account paying with a SHRINCS regular key, statefully;
- one payment multi-signed by two SHRINCS keys, one stateful and one stateless;
- a `Batch` signed statefully, and one with a stateful SHRINCS `BatchSigner`;
- a payment channel created and claimed with stateful signatures, then closed;
- five forgeries;
- our SDK reading every key's signatures back out of AlphaNet's history, to show that no leaf was used twice;
- three `AccountDelete`s that returned all the XRP left to the faucet's account.

**Result: 50 submissions, all as expected, and 9 of 9 checks on the signing machine.** 45 applied (`tesSUCCESS`), with
the 4 inner `Batch` payments also applied; 5 refused at submit and never in a validated ledger. AlphaNet's history shows
every leaf the drill used exactly once, and leaf 5, lost to the crash, nowhere. All three accounts were deleted and the
channel closed, so nothing the drill made is left on AlphaNet.

Every row is in the [transaction log](../tx-log/) as run `alphanet-drill-shrincs-stateful-2026-12-14`, with a card
and the explorer screenshot beside it
([gallery](../tx-log/screenshots/README.md#alphanet-drill-shrincs-stateful-2026-12-14)).

The transactions closed on 14 December, 06:53:21 to 07:03:21 UTC, and the deletes at 07:08:42 to 07:09:11 UTC (01:53
to 02:09 US Eastern).

## What ran where

| What | Pin | Identity |
|---|---|---|
| AlphaNet | XRPLF's public test network, network ID 24100; JSON-RPC `https://alphanet.rpc.xrplf.org`, faucet `https://alphanet.faucet.xrplf.org/accounts`, validator list `https://alphanet.vl.xrplf.org/vl.json`, explorer `https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/<ID>` | `build_version` `3.5.0-alphanet.3+5f17c29` (SHRINCS from AppliedPQC/shrincs-rs @`4bef57d3b9`); `server_definitions` hash `42FEACC3E793389C5C866D7F34DB4B4BF6486468591DFA4AC634C9F43E64AEA7`; enabled: `Quantum`, `QuantumUOV`, `QuantumFalcon`, `QuantumShrincs`, `QuantumMLDSA65`, `QuantumSphincs`, `OnChainManifests`, `ConfidentialTransferLattice`, `BatchV1_1`; base fee 10 drops, reserve 1 XRP + 0.2 XRP per object, load factor normal at the start |
| SDK | `pq_referee`, the SDK's drill tool, from [`pq/shrincs`](https://github.com/ilubxrp589/xrpl-sdk/tree/pq/shrincs) @`9a93202`, `--features falcon,mldsa65,slhdsa,shrincs,shrincs-leaf-file`, release build | SHA-256 `1ee70d42cb26f5154bd0435cc59b2a825d809cc283d71147ad546d216ce633f0` |
| Driver | [`alphanet_drill_shrincs_stateful.py`](alphanet_drill_shrincs_stateful.py), run on the build machine; it talks only to AlphaNet's public endpoints | the helpers of the earlier AlphaNet drivers (submit, wait, record), new steps |
| Explorer screenshots | [`../tx-log/explorer_shots.sh`](../tx-log/explorer_shots.sh) + [`../tx-log/shoot_explorer.cjs`](../tx-log/shoot_explorer.cjs), on the separate render host | headless Firefox through geckodriver, software rendering |

The SDK's
[documentation of stateful signing](https://github.com/ilubxrp589/xrpl-sdk/blob/pq/shrincs/docs/post-quantum/shrincs-stateful-2026-12-14.md)
has the design, the tests and what is left; the
[SHRINCS note of 13 December](https://github.com/ilubxrp589/xrpl-sdk/blob/pq/shrincs/docs/post-quantum/shrincs-2026-12-13.md)
has the keys and the byte rules.

## How the SDK keeps a leaf from being used twice

A stateful signer in the SDK is a SHRINCS key pair and a **leaf file**: a small text file holding the key's public key,
the next counter value and a checksum. For every signature, in this order:

1. The next counter value is written to a new file, flushed to disk, renamed over the leaf file, and the rename itself
   is flushed; then the file is read back. Only then is anything signed. A crash before this point loses no leaf; a
   crash after it loses one leaf, which is never used.
2. The leaf that counter names signs.
3. The signature is checked: stateful, at that leaf, and valid for the key. Otherwise it is not released.

Around that:

- The file is locked while a signer has it open, so a second signer on the same machine is refused.
- A file that does not exist, does not read back, or fails its checksum is refused. The SDK never starts a count again
  by itself.
- The file is read again before every signature, so a file changed under a running signer stops it.
- Once all 32 leaves are used, the signer signs statelessly, 5,777 bytes, as before.
- The default does not change: a key pair without a leaf file signs statelessly, byte for byte as it did on
  13 December.

What no code can see from inside one counter: a copy of the leaf file used somewhere else, an older backup put back,
or the same seed signing statefully on a second machine or with another tool. Each of those uses leaves twice. The
SDK's answer is `shrincs-scan`, which reads a key's signatures out of the ledger and names any leaf used twice; this
drill runs it at the end.

The SDK's tests (all on the `pq/shrincs` branch) include a crash test: a signing process killed at random moments,
1,000 rounds over 518 keys, 16,214 stateful signatures, 347 leaves lost to a kill, no leaf used twice. They also
re-sign xrpld's stateful test vector (an account key at counter 0) byte for byte.

## Method

- Three faucet accounts, all made by the SDK: `LA` and `LB` (SHRINCS, each with a leaf file) and `MA` (ML-DSA-65). One
  key without an account: `K1` (SHRINCS, with a leaf file), `MA`'s regular key. Funded with 1,000 XRP each.
- Before the faucet, the driver ran every SDK command it uses once, offline, with throwaway keys and leaf files
  (`--smoke`). That run also made two leaf files for one key, as a restored backup would, signed one payment with
  each, and checked that `shrincs-scan` names the leaf used twice. Those two signatures were never submitted anywhere.
- Before anything was submitted, the SDK verified every SHRINCS signature of AlphaNet's live validator list again: 15
  of 15 (6 stateless, 9 stateful; 74,126 bytes, SHA-256 `e1c0c153…0931`, list sequence 1797013071, fetched at
  06:52:24 UTC).
- One submission at a time, 4 s apart, each with `LastLedgerSequence` = the validated ledger + 20.
- 20 drops per signature-unit (AlphaNet's base fee is 10): 20 for a single signature, 60 for the 2-signer payment, 100
  for each `Batch`, 200,000 for each `AccountDelete`. A stateful signature costs no more than a stateless one; every
  transaction was applied at these fees.
- Every expected result, every expected leaf and every expected signature size was written in the driver before it
  ran. The SDK checked every signature before it was submitted, and AlphaNet's ID of each blob was checked against the
  SDK's.
- Seeds were kept only in the driver's memory and a mode-600 file on the build machine. The `AccountDelete` step used
  the file, then it was shredded. The record keeps no seed and no secret key; the leaf files hold only a public key and
  a count. The record, the console logs and the leaf files were checked for each seed before the file was shredded:
  none found.
- Signing time, measured around the SDK tool with process start: 0.04 to 0.06 s for a stateful signature, 0.22 s for
  a stateless one.

## The transactions

Explorer: `https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/<ID>`.

| Step | What | Signed by | ID | Submit | Final | Ledger | Explorer |
|---|---|---|---|---|---|---|---|
| S00 | SHRINCS Payment (1 XRP) signed statefully with leaf 0 of 32: a 548-byte signature | our SDK `shrincs-sign --leaves` (leaf 0) | `8DD9C81825CFED66A0ECDD70723167EBDADBD7BC2E2A55855C150A96BC98BFDE` | tesSUCCESS | tesSUCCESS | 1099501 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/8DD9C81825CFED66A0ECDD70723167EBDADBD7BC2E2A55855C150A96BC98BFDE) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S00-8DD9C81825CF-explorer.png) |
| S01 | SHRINCS Payment (1 XRP) signed statefully with leaf 1 of 32: a 564-byte signature | our SDK `shrincs-sign --leaves` (leaf 1) | `CD80111893A8335C7AF0B5B8293F7C20189A06D9515A10E6AE0A7EA5D8D93A0D` | tesSUCCESS | tesSUCCESS | 1099506 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/CD80111893A8335C7AF0B5B8293F7C20189A06D9515A10E6AE0A7EA5D8D93A0D) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S01-CD80111893A8-explorer.png) |
| S02 | SHRINCS Payment (1 XRP) signed statefully with leaf 2 of 32: a 580-byte signature | our SDK `shrincs-sign --leaves` (leaf 2) | `35BA3B8FC3052EBD84A1532E04585486CC3E3BF769AE8087D3AA3603B297C35C` | tesSUCCESS | tesSUCCESS | 1099510 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/35BA3B8FC3052EBD84A1532E04585486CC3E3BF769AE8087D3AA3603B297C35C) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S02-35BA3B8FC305-explorer.png) |
| S03 | SHRINCS Payment (1 XRP) signed statefully with leaf 3 of 32: a 596-byte signature | our SDK `shrincs-sign --leaves` (leaf 3) | `01589EEA300F31AC066FCB45EEF7C84445AFC9FB8BC44D5B0E8DD1DB4DA42F4A` | tesSUCCESS | tesSUCCESS | 1099515 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/01589EEA300F31AC066FCB45EEF7C84445AFC9FB8BC44D5B0E8DD1DB4DA42F4A) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S03-01589EEA300F-explorer.png) |
| S04 | SHRINCS Payment (1 XRP) signed statefully with leaf 4 of 32: a 612-byte signature | our SDK `shrincs-sign --leaves` (leaf 4) | `82EC91C4F6B4A91587F66C621D8C32424D74E685EF55D1B52652F25B875A99A1` | tesSUCCESS | tesSUCCESS | 1099519 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/82EC91C4F6B4A91587F66C621D8C32424D74E685EF55D1B52652F25B875A99A1) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S04-82EC91C4F6B4-explorer.png) |
| S06 | SHRINCS Payment (1 XRP) signed statefully with leaf 6 of 32: a 644-byte signature | our SDK `shrincs-sign --leaves` (leaf 6) | `12EA92C324B699BAB5EEAAFA720013F221329D14642F5ADD42F263299545BD01` | tesSUCCESS | tesSUCCESS | 1099524 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/12EA92C324B699BAB5EEAAFA720013F221329D14642F5ADD42F263299545BD01) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S06-12EA92C324B6-explorer.png) |
| S07 | SHRINCS Payment (1 XRP) signed statefully with leaf 7 of 32: a 660-byte signature | our SDK `shrincs-sign --leaves` (leaf 7) | `142D036A4F55D443921ABE7A9EC6C6FBB46FDFF7F0EDAB4D05815F656A055E87` | tesSUCCESS | tesSUCCESS | 1099528 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/142D036A4F55D443921ABE7A9EC6C6FBB46FDFF7F0EDAB4D05815F656A055E87) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S07-142D036A4F55-explorer.png) |
| S08 | SHRINCS Payment (1 XRP) signed statefully with leaf 8 of 32: a 677-byte signature | our SDK `shrincs-sign --leaves` (leaf 8) | `DC036EDB331652EAC7FB58588F665F4A6B6F2285B54725B8BB5445279F9E51CC` | tesSUCCESS | tesSUCCESS | 1099532 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/DC036EDB331652EAC7FB58588F665F4A6B6F2285B54725B8BB5445279F9E51CC) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S08-DC036EDB3316-explorer.png) |
| S09 | SHRINCS Payment (1 XRP) signed statefully with leaf 9 of 32: a 693-byte signature | our SDK `shrincs-sign --leaves` (leaf 9) | `88AE272D5F4E3B6F95697FBF495344F580AC8901DACB5FA29F39151548E217CC` | tesSUCCESS | tesSUCCESS | 1099537 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/88AE272D5F4E3B6F95697FBF495344F580AC8901DACB5FA29F39151548E217CC) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S09-88AE272D5F4E-explorer.png) |
| S10 | SHRINCS Payment (1 XRP) signed statefully with leaf 10 of 32: a 709-byte signature | our SDK `shrincs-sign --leaves` (leaf 10) | `D2E3324013AF157F7D17B81F09B739FBA278A64F2CB1478BB3AA2D944ACBFF01` | tesSUCCESS | tesSUCCESS | 1099541 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/D2E3324013AF157F7D17B81F09B739FBA278A64F2CB1478BB3AA2D944ACBFF01) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S10-D2E3324013AF-explorer.png) |
| S11 | SHRINCS Payment (1 XRP) signed statefully with leaf 11 of 32: a 725-byte signature | our SDK `shrincs-sign --leaves` (leaf 11) | `FE11C450048B80D08C8FC1C9894A1C7BE0CE86D6DB841FD142D25319E67DACFC` | tesSUCCESS | tesSUCCESS | 1099545 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/FE11C450048B80D08C8FC1C9894A1C7BE0CE86D6DB841FD142D25319E67DACFC) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S11-FE11C450048B-explorer.png) |
| S12 | SHRINCS Payment (1 XRP) signed statefully with leaf 12 of 32: a 741-byte signature | our SDK `shrincs-sign --leaves` (leaf 12) | `869ED5F1D2C0F5638AE7211AEFA0793A083E470864E24508E11E6BB6F0FE5BA4` | tesSUCCESS | tesSUCCESS | 1099549 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/869ED5F1D2C0F5638AE7211AEFA0793A083E470864E24508E11E6BB6F0FE5BA4) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S12-869ED5F1D2C0-explorer.png) |
| S13 | SHRINCS Payment (1 XRP) signed statefully with leaf 13 of 32: a 757-byte signature | our SDK `shrincs-sign --leaves` (leaf 13) | `C38E2DFD29B41A81BD783DA7EF606A08F901073F675831AEDDC5937EBE64B2EF` | tesSUCCESS | tesSUCCESS | 1099553 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/C38E2DFD29B41A81BD783DA7EF606A08F901073F675831AEDDC5937EBE64B2EF) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S13-C38E2DFD29B4-explorer.png) |
| S14 | SHRINCS Payment (1 XRP) signed statefully with leaf 14 of 32: a 773-byte signature | our SDK `shrincs-sign --leaves` (leaf 14) | `4CF18B6E2260FF67E52F163109CB48D97F6A30A393A2CC66EEDDB47BA13BE882` | tesSUCCESS | tesSUCCESS | 1099557 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/4CF18B6E2260FF67E52F163109CB48D97F6A30A393A2CC66EEDDB47BA13BE882) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S14-4CF18B6E2260-explorer.png) |
| S15 | SHRINCS Payment (1 XRP) signed statefully with leaf 15 of 32: a 789-byte signature | our SDK `shrincs-sign --leaves` (leaf 15) | `0D5950E1388F88E3B5DD26B80BD5641FECF74BCA7F3BD97DA8B430CB7D645BFE` | tesSUCCESS | tesSUCCESS | 1099561 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/0D5950E1388F88E3B5DD26B80BD5641FECF74BCA7F3BD97DA8B430CB7D645BFE) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S15-0D5950E1388F-explorer.png) |
| S16 | SHRINCS Payment (1 XRP) signed statefully with leaf 16 of 32: a 806-byte signature | our SDK `shrincs-sign --leaves` (leaf 16) | `BF8FD47D91AF0A7555D4718EE76CB3FB23D1EB1FAFBD25633E86C0B474171013` | tesSUCCESS | tesSUCCESS | 1099565 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/BF8FD47D91AF0A7555D4718EE76CB3FB23D1EB1FAFBD25633E86C0B474171013) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S16-BF8FD47D91AF-explorer.png) |
| S17 | SHRINCS Payment (1 XRP) signed statefully with leaf 17 of 32: a 822-byte signature | our SDK `shrincs-sign --leaves` (leaf 17) | `EED6D1F11ED6BFED188E45F63BB30867AA8EF83BB80D4547A4FC3DBC2CAFCBDA` | tesSUCCESS | tesSUCCESS | 1099569 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/EED6D1F11ED6BFED188E45F63BB30867AA8EF83BB80D4547A4FC3DBC2CAFCBDA) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S17-EED6D1F11ED6-explorer.png) |
| S18 | SHRINCS Payment (1 XRP) signed statefully with leaf 18 of 32: a 838-byte signature | our SDK `shrincs-sign --leaves` (leaf 18) | `0DB41C7CDA27D250565D3E129C184C8944A3F8EEFF4D9D49FEA10DC17140601F` | tesSUCCESS | tesSUCCESS | 1099574 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/0DB41C7CDA27D250565D3E129C184C8944A3F8EEFF4D9D49FEA10DC17140601F) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S18-0DB41C7CDA27-explorer.png) |
| S19 | SHRINCS Payment (1 XRP) signed statefully with leaf 19 of 32: a 854-byte signature | our SDK `shrincs-sign --leaves` (leaf 19) | `F3EF8D5B7CA5EE7D57F2F197C60DC74085F21ED049454646F722F0796E65C022` | tesSUCCESS | tesSUCCESS | 1099578 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/F3EF8D5B7CA5EE7D57F2F197C60DC74085F21ED049454646F722F0796E65C022) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S19-F3EF8D5B7CA5-explorer.png) |
| S20 | SHRINCS Payment (1 XRP) signed statefully with leaf 20 of 32: a 870-byte signature | our SDK `shrincs-sign --leaves` (leaf 20) | `EAC08C194CC60DFD2B2871CB47E140127C9233347EFCC200529C0784560829C8` | tesSUCCESS | tesSUCCESS | 1099582 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/EAC08C194CC60DFD2B2871CB47E140127C9233347EFCC200529C0784560829C8) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S20-EAC08C194CC6-explorer.png) |
| S21 | SHRINCS Payment (1 XRP) signed statefully with leaf 21 of 32: a 886-byte signature | our SDK `shrincs-sign --leaves` (leaf 21) | `91098C4D0D47FD449AC205BC83BE7C6944F010FD2333AFA76E55456931231B85` | tesSUCCESS | tesSUCCESS | 1099587 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/91098C4D0D47FD449AC205BC83BE7C6944F010FD2333AFA76E55456931231B85) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S21-91098C4D0D47-explorer.png) |
| S22 | SHRINCS Payment (1 XRP) signed statefully with leaf 22 of 32: a 902-byte signature | our SDK `shrincs-sign --leaves` (leaf 22) | `72A81180DF4A80B7A717EA240982DE75FE7AE47439CB1F1DA4008E64FAD9FE38` | tesSUCCESS | tesSUCCESS | 1099591 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/72A81180DF4A80B7A717EA240982DE75FE7AE47439CB1F1DA4008E64FAD9FE38) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S22-72A81180DF4A-explorer.png) |
| S23 | SHRINCS Payment (1 XRP) signed statefully with leaf 23 of 32: a 918-byte signature | our SDK `shrincs-sign --leaves` (leaf 23) | `B35CEDC152B56BEFD499BBA43EE6ECC5DD35D301C549AA071564BA1CDC614655` | tesSUCCESS | tesSUCCESS | 1099595 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/B35CEDC152B56BEFD499BBA43EE6ECC5DD35D301C549AA071564BA1CDC614655) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S23-B35CEDC152B5-explorer.png) |
| S24 | SHRINCS Payment (1 XRP) signed statefully with leaf 24 of 32: a 935-byte signature | our SDK `shrincs-sign --leaves` (leaf 24) | `FCD048EB2C39E4AF5D196F4B379732F990D3D4E652E397ADF53AFBA4025DAFCA` | tesSUCCESS | tesSUCCESS | 1099600 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/FCD048EB2C39E4AF5D196F4B379732F990D3D4E652E397ADF53AFBA4025DAFCA) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S24-FCD048EB2C39-explorer.png) |
| S25 | SHRINCS Payment (1 XRP) signed statefully with leaf 25 of 32: a 951-byte signature | our SDK `shrincs-sign --leaves` (leaf 25) | `F535EC7BE8EB8FF386DBB4A09CA705DFA0CA28DEF3804D480BBDBAE2829AB4EF` | tesSUCCESS | tesSUCCESS | 1099604 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/F535EC7BE8EB8FF386DBB4A09CA705DFA0CA28DEF3804D480BBDBAE2829AB4EF) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S25-F535EC7BE8EB-explorer.png) |
| S26 | SHRINCS Payment (1 XRP) signed statefully with leaf 26 of 32: a 967-byte signature | our SDK `shrincs-sign --leaves` (leaf 26) | `E0C55CBFA8737BD2DA2ED781AB53841E29DB61540B39641D4AEAFC7D4A6D2D9D` | tesSUCCESS | tesSUCCESS | 1099608 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/E0C55CBFA8737BD2DA2ED781AB53841E29DB61540B39641D4AEAFC7D4A6D2D9D) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S26-E0C55CBFA873-explorer.png) |
| S27 | SHRINCS Payment (1 XRP) signed statefully with leaf 27 of 32: a 983-byte signature | our SDK `shrincs-sign --leaves` (leaf 27) | `DA6BC5B503599A08594B6A186BBEFA0F392F6B8C12AF99A2B4D740BD12469E91` | tesSUCCESS | tesSUCCESS | 1099613 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/DA6BC5B503599A08594B6A186BBEFA0F392F6B8C12AF99A2B4D740BD12469E91) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S27-DA6BC5B50359-explorer.png) |
| S28 | SHRINCS Payment (1 XRP) signed statefully with leaf 28 of 32: a 999-byte signature | our SDK `shrincs-sign --leaves` (leaf 28) | `31B716EBA9DBEF64089D0A9A1B53BC9B4A274F974D75262B5262B735E3BF195B` | tesSUCCESS | tesSUCCESS | 1099617 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/31B716EBA9DBEF64089D0A9A1B53BC9B4A274F974D75262B5262B735E3BF195B) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S28-31B716EBA9DB-explorer.png) |
| S29 | SHRINCS Payment (1 XRP) signed statefully with leaf 29 of 32: a 1,015-byte signature | our SDK `shrincs-sign --leaves` (leaf 29) | `AA7001E71A1FBFC18CA542B9DD251E23BF3C36D17DE9C4933147572E0131078A` | tesSUCCESS | tesSUCCESS | 1099621 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/AA7001E71A1FBFC18CA542B9DD251E23BF3C36D17DE9C4933147572E0131078A) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S29-AA7001E71A1F-explorer.png) |
| S30 | SHRINCS Payment (1 XRP) signed statefully with leaf 30 of 32: a 1,031-byte signature | our SDK `shrincs-sign --leaves` (leaf 30) | `30772B644D7BB74E8DD8AA976D9AAC5B3AFA81986772FE7F9F1A908885C91665` | tesSUCCESS | tesSUCCESS | 1099626 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/30772B644D7BB74E8DD8AA976D9AAC5B3AFA81986772FE7F9F1A908885C91665) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S30-30772B644D7B-explorer.png) |
| S31 | SHRINCS Payment (1 XRP) signed statefully with leaf 31 of 32: a 1,031-byte signature | our SDK `shrincs-sign --leaves` (leaf 31) | `13A63E6DA69C327BB2E6D7EA09A6AD21339D362833F68591FA76C75B71B4802C` | tesSUCCESS | tesSUCCESS | 1099630 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/13A63E6DA69C327BB2E6D7EA09A6AD21339D362833F68591FA76C75B71B4802C) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/S31-13A63E6DA69C-explorer.png) |
| F1 | SHRINCS Payment (1 XRP), LA's leaves all spent: the SDK signs statelessly, 5,777 bytes | our SDK `shrincs-sign --leaves` (spent: stateless) | `D8512D6727A2ED143CD943454518DEC2441CC7EA8BB78942D992625FAFDFF50B` | tesSUCCESS | tesSUCCESS | 1099635 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/D8512D6727A2ED143CD943454518DEC2441CC7EA8BB78942D992625FAFDFF50B) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/F1-D8512D6727A2-explorer.png) |
| R1 | SetRegularKey (ML-DSA-65-signed) to a SHRINCS key's account (K1, no account of its own) | our SDK `mldsa65-sign` | `E52F60646B6F21345964F0688C578DB8573EBC8F9BB2D1D98210C6B3ADC7CA38` | tesSUCCESS | tesSUCCESS | 1099640 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/E52F60646B6F21345964F0688C578DB8573EBC8F9BB2D1D98210C6B3ADC7CA38) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/R1-E52F60646B6F-explorer.png) |
| R2 | Payment (2 XRP) from the ML-DSA-65 account, signed statefully by its SHRINCS regular key (K1's leaf 0, 548 bytes) | our SDK `shrincs-sign --leaves` (regular key, leaf 0) | `5E1EED48867EEF17097387ECF4C1255CE910CB75BEA61A902AA45A01F1D92D17` | tesSUCCESS | tesSUCCESS | 1099644 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/5E1EED48867EEF17097387ECF4C1255CE910CB75BEA61A902AA45A01F1D92D17) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/R2-5E1EED48867E-explorer.png) |
| M1 | SignerListSet (ML-DSA-65-signed): two SHRINCS signers, LA and LB, quorum 2 | our SDK `mldsa65-sign` | `234613BB8CB5237AC380ABDD8205CAAD9F9561A47D3B9D28E1BB5734B144622A` | tesSUCCESS | tesSUCCESS | 1099647 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/234613BB8CB5237AC380ABDD8205CAAD9F9561A47D3B9D28E1BB5734B144622A) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/M1-234613BB8CB5-explorer.png) |
| M2 | Payment (3 XRP) multi-signed by two SHRINCS keys: LB statefully (leaf 0, 548 bytes), LA statelessly (its leaves spent) | our SDK `shrincs-multisign --leaves` | `8AF3D9F7612355C3F158AFF3B6D3ADF44679CCB1D00F28812769E9094AE37F34` | tesSUCCESS | tesSUCCESS | 1099651 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/8AF3D9F7612355C3F158AFF3B6D3ADF44679CCB1D00F28812769E9094AE37F34) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/M2-8AF3D9F76123-explorer.png) |
| B1 | Batch (all or nothing) signed statefully by LB (leaf 1), with an ML-DSA-65 BatchSigner; 2 inner payments | our SDK `shrincs-batch --leaves` | `DC182A0250DEC948E2788686CC45FECB7FCF08E187FA989A47E68A3EBF7C3759` | tesSUCCESS | tesSUCCESS | 1099655 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/DC182A0250DEC948E2788686CC45FECB7FCF08E187FA989A47E68A3EBF7C3759) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/B1-DC182A0250DE-explorer.png) |
| B1.inner1 | inner payment of the Batch | (the Batch's signers) | `FD53D34F0AA339F8914EBB0B6F00E3B723750742F0AD1313F941F04F1BEE8752` | inside the Batch | tesSUCCESS | 1099655 | [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/B1.inner1-FD53D34F0AA3-explorer.png) |
| B1.inner2 | inner payment of the Batch | (the Batch's signers) | `FD0541206E40E552E2501AFF605BF217FD6828737A8B74717F140F7913C3AF11` | inside the Batch | tesSUCCESS | 1099655 | [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/B1.inner2-FD0541206E40-explorer.png) |
| B2 | Batch (all or nothing) signed by ML-DSA-65, with LB as a stateful BatchSigner (leaf 2); 2 inner payments | our SDK `shrincs-batch --leaves` | `5E47AF19AE014A24678224A97F2FE4869A7E0B502E926C431C74668ED70A9519` | tesSUCCESS | tesSUCCESS | 1099659 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/5E47AF19AE014A24678224A97F2FE4869A7E0B502E926C431C74668ED70A9519) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/B2-5E47AF19AE01-explorer.png) |
| B2.inner1 | inner payment of the Batch | (the Batch's signers) | `E67B341C0153D869F127701C27E75C2F29BAF330305D34668C8B2C6CF707D04F` | inside the Batch | tesSUCCESS | 1099659 | [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/B2.inner1-E67B341C0153-explorer.png) |
| B2.inner2 | inner payment of the Batch | (the Batch's signers) | `A373EAE61F427D6592FE37C1179EEB7D3E44B5BF04474C887AEAFC8CF9614E63` | inside the Batch | tesSUCCESS | 1099659 | [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/B2.inner2-A373EAE61F42-explorer.png) |
| C1 | PaymentChannelCreate (10 XRP), signed statefully (leaf 3), LB's 49-byte SHRINCS key as the channel key | our SDK `shrincs-sign --leaves` (leaf 3) | `D6CD153DA0F9ED64428C0460AC495D8BAC298CAA983803AA0B8A91DBC0934DEE` | tesSUCCESS | tesSUCCESS | 1099663 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/D6CD153DA0F9ED64428C0460AC495D8BAC298CAA983803AA0B8A91DBC0934DEE) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/C1-D6CD153DA0F9-explorer.png) |
| C2 | **forgery**: PaymentChannelClaim whose stateful SHRINCS claim signature has one byte flipped | our SDK `mldsa65-sign` (claim signature from `shrincs-claim --leaves`, one byte flipped) | `A55803DD1F2537BDF9E380F096B8539A2A0B57821283D6F7C2D4B1A9697402F1` | temBAD_SIGNATURE | never validated | — | — |
| C3 | PaymentChannelClaim (2 XRP) with our SDK's 612-byte stateful SHRINCS claim signature (LB's leaf 4), submitted by the ML-DSA-65 destination | our SDK `mldsa65-sign` (claim signature from `shrincs-claim --leaves`) | `CE042B750FCA5C731A70A3900F89631EFB51AD65F1FEA2D12E2BE14FD438B9D6` | tesSUCCESS | tesSUCCESS | 1099669 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/CE042B750FCA5C731A70A3900F89631EFB51AD65F1FEA2D12E2BE14FD438B9D6) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/C3-CE042B750FCA-explorer.png) |
| C4 | PaymentChannelClaim with tfClose by the destination: the channel closed, its remaining XRP back to LB | our SDK `mldsa65-sign` | `C0C55D1B4129781375197CC1675ECF21F028C9B6BFA23CC582300E91E73C6666` | tesSUCCESS | tesSUCCESS | 1099674 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/C0C55D1B4129781375197CC1675ECF21F028C9B6BFA23CC582300E91E73C6666) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/C4-C0C55D1B4129-explorer.png) |
| X1 | **forgery**: a stateful SHRINCS Payment, one signature byte flipped | our SDK `shrincs-sign --leaves`, then `shrincs-forge flip` | `83D8679F105E1E8C5D85CE5FA2EADEDCFFA8F35AC440776BFED6920DB6D22B3B` | invalidTransaction | never validated | — | — |
| X2 | **forgery**: a stateful SHRINCS Payment, signature cut to 627 bytes | our SDK `shrincs-sign --leaves`, then `shrincs-forge truncate` | `F7FB0C0E022159EFD631548F6C32A927276FE2B08501CDDD13B6D1C488A0E98F` | invalidTransaction | never validated | — | — |
| X3 | **forgery**: a stateful SHRINCS Payment, its leaf index changed (the signature claims another leaf) | our SDK `shrincs-sign --leaves`, then edited by this driver | `2F9CADD3C1B5EAADD114AB7D37C9F8ECB8168CFFE14A66EF4147BAFC8A8082A8` | invalidTransaction | never validated | — | — |
| X4 | **forgery**: a stateful SHRINCS Payment, the amount raised by one drop under the same signature | our SDK `shrincs-sign --leaves`, then edited by this driver | `2D146D76450E5146618AEA3A6F18FAC3C51AB0135F31AE2ABC39236BED1E361B` | invalidTransaction | never validated | — | — |
| X5 | the genuine stateful SHRINCS Payment (1 XRP, LB's leaf 5, 628 bytes) X1-X4 were made from | our SDK `shrincs-sign --leaves` (leaf 5) | `2E6D8E7D0EEC815BDE051B4EC1F4651CA05EACE94C7CECD481FEE4BC522C09D8` | tesSUCCESS | tesSUCCESS | 1099684 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/2E6D8E7D0EEC815BDE051B4EC1F4651CA05EACE94C7CECD481FEE4BC522C09D8) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/X5-2E6D8E7D0EEC-explorer.png) |
| ZLA | AccountDelete signed by LA's own key, statelessly: its 32 leaves are spent: the account's XRP back to the faucet's account | our SDK `shrincs-sign --leaves` | `04AE6548083CAFFCD85E59CFE15BBC904DF3C1F036E7F99B6BD1B967B3E243A9` | tesSUCCESS | tesSUCCESS | 1099784 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/04AE6548083CAFFCD85E59CFE15BBC904DF3C1F036E7F99B6BD1B967B3E243A9) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/ZLA-04AE6548083C-explorer.png) |
| ZLB | AccountDelete signed by LB's own key, statefully (leaf 6): the account's XRP back to the faucet's account | our SDK `shrincs-sign --leaves` | `B39FAC95E44D4C39CE3E9A799A0782E29BBF09CC987897097E0BE0CC72A82D7D` | tesSUCCESS | tesSUCCESS | 1099788 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/B39FAC95E44D4C39CE3E9A799A0782E29BBF09CC987897097E0BE0CC72A82D7D) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/ZLB-B39FAC95E44D-explorer.png) |
| ZMA | AccountDelete signed by its SHRINCS regular key K1, statefully (leaf 1): the account's XRP back to the faucet's account | our SDK `shrincs-sign --leaves` (regular key) | `EA823933A43BB3C453473D6D1546ED828A4C56CD97C3A9A88FAD681096EF4D29` | tesSUCCESS | tesSUCCESS | 1099792 | [page](https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/EA823933A43BB3C453473D6D1546ED828A4C56CD97C3A9A88FAD681096EF4D29) · [shot](../tx-log/screenshots/alphanet-drill-shrincs-stateful-2026-12-14/ZMA-EA823933A43B-explorer.png) |

50 of 50 as expected

**The sizes.** A stateful signature grows by 16 bytes for each leaf used: each later leaf sits one level deeper in the
key's tree, so its signature carries one more 16-byte node of the path to the root.

| Signature | Leaf | Signature bytes | Signed Payment bytes |
|---|---|---|---|
| stateful | 0 | 548 | 688 |
| stateful | 8 | 677 | 817 |
| stateful | 16 | 806 | 946 |
| stateful | 24 | 935 | 1,075 |
| stateful | 30 and 31 (the last two leaves, at the same depth) | 1,031 | 1,171 |
| stateless | none | 5,777 | 5,917 |

Every signature was the size the driver expected for its leaf, and every leaf was the one it expected.

## The checks on the signing machine

These made no transaction. They ran against `LA`'s real leaf file, between `S04` and `S06`.

| Check | What happened |
|---|---|
| A crash | A signing process was stopped with the SDK's `--crash-after-reserve`: it exits as soon as the counter is on disk, before anything is signed. Exit 9, no signature; the file said 6, so leaf 5 was lost and `S06` used leaf 6 |
| A second signer | The driver held the leaf file's lock itself, as a running signer does, and asked the SDK to sign: refused ("another signer holds it … one signer per key at a time"), and the file still said 6 |
| No file | A leaf file that does not exist: refused ("does not exist (a count is only started by `LeafFile::create` …)"); nothing was created |
| A damaged copy | A copy of the leaf file with its count edited from 6 to 3: refused ("is not a valid leaf file (its checksum or its form does not match its contents)") |
| The real file | still said 6 after all three |
| `LA` spent | after `S31` the file said 32, all 32 leaves used (31 signed, 1 lost), and `F1` was signed statelessly |

A copy with an older count *and a correct checksum*, which is what a restored backup is, would not be refused here: the
SDK cannot know about it. The ledger scan below is what finds that case; the smoke run showed it doing so.

## Reading the history back

After the forgeries' last ledgers had passed, the driver fetched every page of `account_tx` for the accounts that
carry each key's signatures and gave them to the SDK's `shrincs-scan`:

| Key | Signs as | Leaves the ledger shows | Used twice | Stateless signatures | The leaf file says next |
|---|---|---|---|---|---|
| `LA` | its account; a multi-signer on `MA` | 0–4, 6–31 (31 leaves) | none | 2 (`F1`, and its signature in `M2`) | 32 |
| `LB` | its account; a multi-signer and `BatchSigner` on `MA`; the channel key | 0–5 (6 leaves) | none | 0 | 6 |
| `K1` | `MA`'s regular key | 0 | none | 0 | 1 |

Each matches the leaves the driver recorded as used, and each leaf file is at or past the highest leaf on the ledger.
The `AccountDelete`s came after the scan: `LB` signed its own with leaf 6 and `K1` signed `MA`'s with leaf 1.

## The refusals

| Step | What was forged | AlphaNet's answer |
|---|---|---|
| C2 | `LB`'s stateful claim signature (leaf 4) on a `PaymentChannelClaim`, one byte flipped (the transaction itself correctly signed with ML-DSA-65) | `temBAD_SIGNATURE` "Malformed: Bad signature." |
| X1 | a stateful SHRINCS Payment (leaf 5), one signature byte flipped | `invalidTransaction` "fails local checks: Invalid signature." |
| X2 | the same Payment, its signature cut to 627 bytes | the same |
| X3 | the same Payment, the leaf index in its signature changed from 1 to 0 (the signature claims another leaf) | the same |
| X4 | the same Payment with its amount raised by one drop, under the same signature | the same |

Our SDK refused each forged blob before it was submitted, and AlphaNet then refused each at submit. At ledger 1099714
`tx` answered `txnNotFound` for X1–X4 and "not validated" for C2 (kept in the server's cache unvalidated, as in the
earlier drills). No forged transaction was ever charged. X5, the genuine payment X1–X4 were made from, was applied.

## The fees and the XRP

All fees together: 601,040 drops (0.60104 XRP). The 42 transactions applied before the deletes cost 1,040 drops: 20 each, 60
for the 2-signer payment, 100 for each `Batch`. The three `AccountDelete`s cost 200,000 drops each.

The channel was funded with 10 XRP. The destination claimed 2 XRP with `LB`'s stateful claim signature, then closed the
channel, and the other 8 XRP went back to `LB`. After the close, `ledger_entry` found no channel (`entryNotFound`).

The three `AccountDelete`s returned 967.79936 (`LA`), 1,001.79986 (`LB`) and 1,029.79974 XRP (`MA`): 2,999.39896 XRP, to
the faucet's account `rNj5nA6c4dBv7JjveJbYCPU8x1V6EMeBqX`. That is the 3,000 XRP the faucet gave, less the fees.
`MA`'s `SignerList` was deleted with it. `LA`'s `AccountDelete` was signed statelessly (its leaves were spent), `LB`'s
statefully with leaf 6, and `MA`'s by its SHRINCS regular key `K1` with leaf 1. No account of this drill is left on
AlphaNet.

## What this shows

1. **AlphaNet's xrpld takes our SDK's stateful SHRINCS signatures in every role an account key has**: master key,
   regular key, multi-signer, `Batch` signer and `BatchSigner`, channel key and claim signature, and the key that
   deletes the account.
2. **They are much smaller.** A Payment signed with leaf 0 is 688 bytes, against 5,917 signed statelessly; with the
   last leaf it is 1,171.
3. **A leaf is used once.** Over 40 stateful signatures on AlphaNet, a crash, a second signer, a missing file and a
   damaged one, no leaf was used twice, and AlphaNet's own history shows it.
4. **When the leaves run out, the SDK falls back to stateless signing** with no change for the caller, and the account
   goes on signing.
5. **Damage to a stateful signature is refused at submit**, including a signature that claims another leaf and an
   amount changed under a valid signature.
6. **Not covered.**
   - Power loss: the crash test and this drill stop processes; neither cuts the power. A disk that reports a flush it
     has not made could still lose the newest count.
   - Windows: the SDK's lock, rename and flush are written for it, but not yet built or tested there.
   - Validator manifests: this drill is account-level only. A validator master key's manifest signatures are not in any
     account's history, so the scan cannot see them.
   - Leaf use outside one leaf file (a copied file, a restored backup, the same seed in another tool) is found after the
     fact by the scan, not prevented. xrpl.js's `Wallet` on its `xrplf/shrincs` branch signs a SHRINCS key's first
     transaction at counter 0 and keeps that only in memory, so a seed that has signed with it has used leaf 0 at least.

## Failures and lessons

- **The scan, as first built, could not read AlphaNet's history without a transaction ID beside each blob.** In binary
  mode `account_tx` gives the blob and no ID, and the SDK worked the ID out by decoding the blob and encoding it again
  in the develop numbering, which refuses AlphaNet's `NetworkID`. The driver's offline run found it before anything was
  submitted. Fixed in `9a93202`: a blob's ID is now hashed from its own bytes, and an AlphaNet blob is read in AlphaNet's
  numbering. The drill ran on the fixed build.
- **The driver's first check of the second-signer refusal was wrong**, not the SDK: it expected no output, and the
  SDK's tool answers a refusal with a JSON error and a non-zero exit. Found in the offline run and corrected; the SDK
  had refused correctly.
- **The SDK's crash test failed its first 1,000-round run** because the test numbered its keys with a single byte, which
  wrapped at 256 keys; the leaf file then rightly refused to start key 1's count again. The test was fixed
  (`c29f754`) and the 1,000 rounds passed.
- **The record was edited once after the run**: the three refusal messages quoted the leaf file's full path on the
  build machine, and the path is now `<leaf dir>`. The driver now does that itself.
- Nothing else failed: no retry, no stop. The driver ran every step as written.

## Files

| File | What |
|---|---|
| [`alphanet-drill-shrincs-stateful-2026-12-14.json`](alphanet-drill-shrincs-stateful-2026-12-14.json) | the record: every transaction with its blob, the leaf it used, results, ledger, ledger header, explorer URL and xrpld's `tx` answer (with the metadata); the checks on the signing machine; the scans; the leaf files before and after; the live definitions and validator-list checks; the accounts (public parts only); the refusals' later lookups; the channel; the signing times |
| [`alphanet_drill_shrincs_stateful.py`](alphanet_drill_shrincs_stateful.py) | the driver (`--smoke` runs every SDK command offline; `--delete` runs the `AccountDelete` step) |
| [SDK documentation](https://github.com/ilubxrp589/xrpl-sdk/blob/pq/shrincs/docs/post-quantum/shrincs-stateful-2026-12-14.md) | stateful signing in the SDK: the design, what it enforces and what it cannot, recovery from the ledger, the tests |
| [`../tx-log/`](../tx-log/) | the log (run `alphanet-drill-shrincs-stateful-2026-12-14`), the cards and the explorer screenshots |

The console logs of the run and of the `AccountDelete` step, and the three leaf files, are kept with the raw records,
outside the repository.
