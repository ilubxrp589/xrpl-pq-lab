# The key moves of AlphaNet c755b98, drilled: QuantumSunset, PaymentChannelRotate, QuantumRecover, ConfidentialMPTMigrate (2026-12-22)

**Result: our engine and xrpld gave the expected answer on all 89 rows, 0 mismatches.** AlphaNet's build c755b98 brings
three features that are still switched off there: QuantumSunset (accounts can no longer sign with secp256k1 or Ed25519
keys) with QuantumRecover (move such an account to a new key with a proof that you know its seed), PaymentChannelRotate
(change a payment channel's key), and ConfidentialMPTMigration (move a confidential balance from elliptic curves to
lattices). We switched them on in private networks and sent every case in a table written beforehand: QuantumSunset over
every key type (29 rows), PaymentChannelRotate (12), QuantumRecover on XRPLF's three published proofs (14) and on six of
our own (14), ConfidentialMPTMigrate (13), and P-256 keys around a recovery (7). A confidential balance of 300 was moved
to lattice keys and converted back whole. We sent nothing to AlphaNet for this drill.

**A potential bug, seen live:** QuantumRecover can hand an account to a P-256 key, though its own comments say the new key
is a post-quantum one ([below](#a-potential-bug-p-256-keys-and-quantumrecover)).

**Which server.** Not AlphaNet's build: AlphaNet c755b98's source is not published. The server is **our own merge of
XRPLF's public branches**: `alphanet` @`a867de5e66` + `xrplf/paychan-key-move` @`502f5027a2` +
`xrplf/quantum-sunset` @`49dc7caf65` + `xrplf/confidential-balance-move` @`fb83da2288` (its version string
`0.0.0-dev+25d0806`). Its `server_definitions` hash is AlphaNet c755b98's, `2E6A6538…4065`, field for field. Two
builds of that merge, identical except for the image IDs of the two RISC Zero guests they verify:

| Build | Image IDs | Networks | Rows |
|---|---|---|---|
| XRPLF's guests | XRPLF's: QuantumRecover `b5d987b4…a49d`, ConfidentialMPTMigrate `6bad0894…cc6b` | S, X1, X2 | §5.1, §5.2, §5.3 on XRPLF's three published proofs |
| our guests (lab only) | ours: QuantumRecover `4f69bda4…6d52`, ConfidentialMPTMigrate `e59c8e54…4d45` | O | §5.3 on proofs we made, the P-256 rows, §5.4 |

The engine's checker on network O ran with `--lab-image-ids` (a lab-only build feature, never in a normal build) so
that it checked our guests' receipts with the same steps; on S, X1 and X2 it used XRPLF's IDs, as built.

The expected verdicts are the engine's doc `docs/post-quantum/key-moves-2026-12-21.md` §5, committed (`5b7011e0`)
before any run. The driver copies them, and none was changed after a result. Seven rows are not in that table (7-a1,
7-a2, 7-c to 7-f and 5.4-13): their expected result is in the driver only.

## Setup

- **Four private networks, side by side,** each of three secp256k1 validators, every socket on 127.0.0.1 (`[ips]` and
  `[ips_fixed]` the other two local nodes, `[peer_private] 1`, `[sntp_servers] 127.0.0.1`). A watcher listed the
  nodes' sockets every 30 s and would have stopped a network at once on any other address; at the end each record
  lists them again. None was ever elsewhere. X1 and X2 ran on network ID 0, where XRPLF's proofs are bound, with no
  peer and no address outside the machine.
- **Amendments.** AlphaNet's 78 enabled amendments of 16 December at genesis (O: less ConfidentialTransferLattice).
  The amendments under test were vetoed at genesis, then voted in during the run (`[amendment_majority_time]`
  15 minutes, the least xrpld takes): on S QuantumSunset and PaymentChannelRotate, on X1 and X2 QuantumSunset, on O
  QuantumSunset, ConfidentialTransferLattice and ConfidentialMPTMigration. Each came on at a flag ledger (S 773,
  X1 772, X2 773, O 774). AccountLeasing and FirewallLimits, supported by this server but not in the list, stayed
  vetoed.
- **The engine:** `pq_mempool_check` from the engine's `12b9d5cc` (branch
  `pq/alphanet-c755b98`, the port of c755b98), three of them per network:
  plain, `--in-flight on`, and `--in-flight overlay --signing-authority on`. Every row was checked against the
  newest validated ledger before it was submitted.
- **Signing.** Our SDK (`halcyon-xrpl-core` `7709245`, `pq_referee`) signed every transaction on network 24199. On
  network 0 xrpld's own admin `sign` (on 127.0.0.1) signed, because our SDK, under AlphaNet's numbering, writes the
  network ID into the transaction and a network at or below 1024 refuses one. On O, xrpld's admin `sign` also signed 5.3-o8 and
  5.3-o9 (a QuantumRecover whose Owner is its Account, and one with a 245,664-byte proof: our SDK refuses to sign
  both, by its own preflight check), 5.3-o6 beside them, and 5.4-1, 5.4-5, 5.4-7 and 5.4-10 (migrates of about 230 KB:
  the SDK takes a transaction as a command-line argument, and Linux caps one argument at 128 KB). Each row says who
  signed it.
- **Proofs.** XRPLF's three published seed proofs (SHA-256 checked against XRPLF's test data) on X1 and X2. On O,
  six seed proofs made by XRPLF's prover CLI (`recover-prove`) with our guest, each bound to its account's ticket,
  and the migrate receipt made by our `migrate-prove`. One proof at a time on the machine, CPU only.
- **The EC balance to migrate** (§5.4 step 1) was made before the lattice rules came on: an EC issuer key, and a
  ConfidentialMPTConvert whose ElGamal ciphertexts, blinding factor and Schnorr proof came from the lab's mpt-crypto
  driver (XRPLF/mpt-crypto, the library xrpld links).
- **Throwaway keys only.** Every seed lived in the driver's memory; a prover's seed file (0600) was shredded as soon
  as its proof was made, and the validators' configuration files when each network stopped. No seed is in a record.
- **Ledger pace.** To keep ledgers closing every few seconds through the votes, each network had one account send a
  no-op AccountSet every 1.5 s or so: 1,653 on S, 1,537 on X1, 1,536 on X2 and 4,902 on O. They are counted in each record (`notes.pace`), not logged one by one.

## The rows

### Network S: §5.1 QuantumSunset over every key type, and §5.2 PaymentChannelRotate

| Row | Transaction | Expected (xrpld / engine) | xrpld | Engine (validated ledger) | |
|---|---|---|---|---|---|
| 5.2-1 | PaymentChannelRotate before its amendment | temDISABLED / Invalid: temDISABLED | `temDISABLED` | `Invalid` temDISABLED: The transaction requires logic that is current… | as expected |
| 5.1-b-secp256k1 | before QuantumSunset: a Payment signed by A-secp256k1 | tesSUCCESS / Valid | `tesSUCCESS` (ledger 11) | `Valid` | as expected |
| 5.1-b-ed25519 | before QuantumSunset: a Payment signed by A-ed25519 | tesSUCCESS / Valid | `tesSUCCESS` (ledger 12) | `Valid` | as expected |
| 5.1-b-dilithium | before QuantumSunset: a Payment signed by A-dilithium | tesSUCCESS / Valid | `tesSUCCESS` (ledger 13) | `Valid` | as expected |
| 5.1-b-falcon | before QuantumSunset: a Payment signed by A-falcon | tesSUCCESS / Valid | `tesSUCCESS` (ledger 14) | `Valid` | as expected |
| 5.1-b-ml-dsa-65 | before QuantumSunset: a Payment signed by A-ml-dsa-65 | tesSUCCESS / Valid | `tesSUCCESS` (ledger 15) | `Valid` | as expected |
| 5.1-b-sphincs | before QuantumSunset: a Payment signed by A-sphincs | tesSUCCESS / Valid | `tesSUCCESS` (ledger 16) | `Valid` | as expected |
| 5.1-b-shrincs | before QuantumSunset: a Payment signed by A-shrincs | tesSUCCESS / Valid | `tesSUCCESS` (ledger 18) | `Valid` | as expected |
| 5.1-b-p256 | before QuantumSunset: a Payment signed by A-p256 | tesSUCCESS / Valid | `tesSUCCESS` (ledger 19) | `Valid` | as expected |
| 5.1-b-uov | before QuantumSunset: a Payment signed by U (UOV) | tesSUCCESS / Valid | `tesSUCCESS` (ledger 21) | `Valid` | as expected |
| 5.1-b-webauthn | before QuantumSunset: a Payment signed by W (P-256, WebAuthn) | tesSUCCESS / Valid | `tesSUCCESS` (ledger 22) | `Valid` | as expected |
| 5.1-b-ms-secp | before QuantumSunset: MQ (ML-DSA-44) multi-signed by its secp256k1 signer | tesSUCCESS / Valid | `tesSUCCESS` (ledger 24) | `Valid` | as expected |
| 5.1-b-ms-p256 | before QuantumSunset: MQ (ML-DSA-44) multi-signed by its p256 signer | tesSUCCESS / Valid | `tesSUCCESS` (ledger 25) | `Valid` | as expected |
| 5.1-b-bt-secp | before QuantumSunset: a Batch (BQ, ML-DSA-44) with a secp256k1 BatchSigner | tesSUCCESS / Valid | `tesSUCCESS` (ledger 26) | `Valid` | as expected |
| 5.1-b-bt-p256 | before QuantumSunset: a Batch (BQ, ML-DSA-44) with a p256 BatchSigner | tesSUCCESS / Valid | `tesSUCCESS` (ledger 27) | `Valid` | as expected |
| 5.1-a-secp256k1 | after QuantumSunset: a Payment signed by A-secp256k1 | Retired / Invalid: Key type retired by QuantumSunset. | refused at ingress: Key type retired by QuantumSunset. | `Invalid` Key type retired by QuantumSunset. | as expected |
| 5.1-a-ed25519 | after QuantumSunset: a Payment signed by A-ed25519 | Retired / Invalid: Key type retired by QuantumSunset. | refused at ingress: Key type retired by QuantumSunset. | `Invalid` Key type retired by QuantumSunset. | as expected |
| 5.1-a-dilithium | after QuantumSunset: a Payment signed by A-dilithium | tesSUCCESS / Valid | `tesSUCCESS` (ledger 774) | `Valid` | as expected |
| 5.1-a-falcon | after QuantumSunset: a Payment signed by A-falcon | tesSUCCESS / Valid | `tesSUCCESS` (ledger 775) | `Valid` | as expected |
| 5.1-a-ml-dsa-65 | after QuantumSunset: a Payment signed by A-ml-dsa-65 | tesSUCCESS / Valid | `tesSUCCESS` (ledger 776) | `Valid` | as expected |
| 5.1-a-sphincs | after QuantumSunset: a Payment signed by A-sphincs | tesSUCCESS / Valid | `tesSUCCESS` (ledger 777) | `Valid` | as expected |
| 5.1-a-shrincs | after QuantumSunset: a Payment signed by A-shrincs | tesSUCCESS / Valid | `tesSUCCESS` (ledger 778) | `Valid` | as expected |
| 5.1-a-p256 | after QuantumSunset: a Payment signed by A-p256 | tesSUCCESS / Valid | `tesSUCCESS` (ledger 779) | `Valid` | as expected |
| 5.1-a-uov | after QuantumSunset: a Payment signed by U (UOV) | tesSUCCESS / Valid | `tesSUCCESS` (ledger 781) | `Valid` | as expected |
| 5.1-a-webauthn | after QuantumSunset: a Payment signed by W (P-256, WebAuthn) | tesSUCCESS / Valid | `tesSUCCESS` (ledger 782) | `Valid` | as expected |
| 5.1-a-ms-secp | after QuantumSunset: MQ (ML-DSA-44) multi-signed by its secp256k1 signer | Retired / Invalid: Key type retired by QuantumSunset. | refused at ingress: Key type retired by QuantumSunset. | `Invalid` Key type retired by QuantumSunset. | as expected |
| 5.1-a-ms-p256 | after QuantumSunset: MQ (ML-DSA-44) multi-signed by its p256 signer | tesSUCCESS / Valid | `tesSUCCESS` (ledger 783) | `Valid` | as expected |
| 5.1-a-bt-secp | after QuantumSunset: a Batch (BQ, ML-DSA-44) with a secp256k1 BatchSigner | Retired / Invalid: Key type retired by QuantumSunset. | refused at ingress: Key type retired by QuantumSunset. | `Invalid` Key type retired by QuantumSunset. | as expected |
| 5.1-a-bt-p256 | after QuantumSunset: a Batch (BQ, ML-DSA-44) with a p256 BatchSigner | tesSUCCESS / Valid | `tesSUCCESS` (ledger 784) | `Valid` | as expected |
| 5.1-a-claim | after QuantumSunset: a claim signed by a secp256k1 channel key, sent by its ML-DSA-44 destination | tesSUCCESS / Valid | `tesSUCCESS` (ledger 785) | `Valid`; prediction Unknown: the claim's key is the channel's key; the rest of PaymentChannelClaim'… | as expected |
| 5.2-2a | Rotate with a zero Channel | temMALFORMED / Invalid: temMALFORMED | `temMALFORMED` | `Invalid` temMALFORMED: Channel is zero | as expected |
| 5.2-2b | Rotate to a UOV reference key | temMALFORMED / Invalid: temMALFORMED | `temMALFORMED` | `Invalid` temMALFORMED: the channel's PublicKey is of a key type thes… | as expected |
| 5.2-3 | Rotate by the destination | tecNO_PERMISSION / Valid, tecNO_PERMISSION | `tecNO_PERMISSION` (ledger 786) | `Valid`; prediction tecNO_PERMISSION: not the channel's source | as expected |
| 5.2-4 | Rotate to the channel's own key | tecDUPLICATE / Valid, tecDUPLICATE | `tecDUPLICATE` (ledger 787) | `Valid`; prediction tecDUPLICATE: the channel has this key | as expected |
| 5.2-5 | Rotate to a new key K2 Ledger after: PreviousKeyExpiration 851239232, SettleDelay 60, Balance 0 | tesSUCCESS / Valid, tesSUCCESS | `tesSUCCESS` (ledger 788) | `Valid`; prediction tesSUCCESS | as expected |
| 5.2-6 | A second rotate before PreviousKeyExpiration | tecTOO_SOON / Valid, tecTOO_SOON | `tecTOO_SOON` (ledger 789) | `Valid`; prediction tecTOO_SOON: the previous key's time is not over | as expected |
| 5.2-7 | A claim signed by the old key K1, well before PreviousKeyExpiration | tesSUCCESS / Valid, Unknown: the claim's key is its previous key | `tesSUCCESS` (ledger 790) | `Valid`; prediction Unknown: the claim's key is its previous key, until PreviousKeyExpiration; the … | as expected |
| 5.2-8 | A claim signed by K2 | tesSUCCESS / Valid, Unknown: the claim's key is the channel's | `tesSUCCESS` (ledger 791) | `Valid`; prediction Unknown: the claim's key is the channel's key; the rest of PaymentChannelClaim'… | as expected |
| 5.2-9 | A claim signed by K1, well after PreviousKeyExpiration | tecNO_PERMISSION / Valid, tecNO_PERMISSION | `tecNO_PERMISSION` (ledger 820) | `Valid`; prediction tecNO_PERMISSION: the previous key, whose time ended at 851239232 | as expected |
| 5.2-10 | A second rotate after PreviousKeyExpiration Ledger after: PreviousKeyExpiration 851239332, SettleDelay 60, Balance 2000000 | tesSUCCESS / Valid, tesSUCCESS | `tesSUCCESS` (ledger 821) | `Valid`; prediction tesSUCCESS | as expected |
| 5.2-11 | Rotate of an expired channel (CancelAfter passed): closed Ledger after: channel_present False | tesSUCCESS / Valid, tesSUCCESS | `tesSUCCESS` (ledger 840) | `Valid`; prediction tesSUCCESS: the channel has expired: the rotation closes it (closeChannel) | as expected |

### Network X1: §5.3 on XRPLF's published secp256k1 seed proof (network 0)

| Row | Transaction | Expected (xrpld / engine) | xrpld | Engine (validated ledger) | |
|---|---|---|---|---|---|
| 5.3-1 | a QuantumRecover before QuantumSunset (nova, Owner genesis, the secp256k1 seed proof, ticket 10) | temDISABLED / Invalid: temDISABLED | `temDISABLED` | `Invalid` temDISABLED: The transaction requires logic that is current… | as expected |
| 5.3-7 | a QuantumRecover signed by a secp256k1 key (genesis; signed before the sunset) | Retired / Invalid: Key type retired by QuantumSunset. | refused at ingress: Key type retired by QuantumSunset. | `Invalid` Key type retired by QuantumSunset. | as expected |
| 5.3-8 | Owner = Account | temMALFORMED / Invalid: temMALFORMED | `temMALFORMED` | `Invalid` temMALFORMED: Owner is Account | as expected |
| 5.3-9 | a proof of 245,664 bytes | temMALFORMED / Invalid: temMALFORMED | `temMALFORMED` | `Invalid` temMALFORMED: ZKProof has 245664 bytes | as expected |
| 5.3-6 | the fee one base fee | telINSUF_FEE_P / Held: telINSUF_FEE_P | `telINSUF_FEE_P` | `Held` telINSUF_FEE_P: Fee insufficient. | as expected |
| 5.3-12 | bob before its RegularKey (the Ed25519 seed proof, Owner bob, ticket 10) | tefBAD_AUTH / Valid, tefBAD_AUTH | `tefBAD_AUTH` | `Valid`; prediction tefBAD_AUTH: the proven account has no authority over Owner | as expected |
| 5.3-10 | Owner missing (a new account never funded), ticket 11 | tecNO_TARGET / Valid, tecNO_TARGET | `tecNO_TARGET` (ledger 774) | `Valid`; prediction tecNO_TARGET: Owner does not exist | as expected |
| 5.3-11 | a junk proof (1,000 bytes), ticket 12 | tecBAD_PROOF / Valid, tecBAD_PROOF | `tecBAD_PROOF` (ledger 775) | `Valid`; prediction tecBAD_PROOF: ZKProof is not a seed proof | as expected |
| 5.3-5 | the secp256k1 seed proof with another ticket (13) | tecBAD_PROOF / Valid, tecBAD_PROOF | `tecBAD_PROOF` (ledger 777) | `Valid`; prediction tecBAD_PROOF: the seal or the binding does not hold | as expected |
| 5.3-2 | nova, Owner genesis, XRPLF's secp256k1 seed proof, ticket 10 Ledger after: RegularKey rhyKhUprSx9a4hNyaEkqnH6Si6Bz8rBt67, master_disabled True overlay checker first: `Valid` | tesSUCCESS / Valid, tesSUCCESS | `tesSUCCESS` (ledger 778) | `Valid`; prediction tesSUCCESS | as expected |
| 5.3-14 | the first recover in flight, then a genesis payment signed by nova (overlay on); both submitted before either… | tesSUCCESS / Valid | `tesSUCCESS` (ledger 778) | `Valid` | as expected |
| 5.3-13 | genesis again after the first recover (master now disabled), ticket 14 | tefMASTER_DISABLED / Valid, tefMASTER_DISABLED | `tefMASTER_DISABLED` | `Valid`; prediction tefMASTER_DISABLED: the proof is for Owner's master key, which is disabled | as expected |

### Network X2: §5.3 on XRPLF's published Ed25519 seed and Ed25519 secret proofs (network 0)

| Row | Transaction | Expected (xrpld / engine) | xrpld | Engine (validated ledger) | |
|---|---|---|---|---|---|
| 5.3-3 | nova, Owner bob (RegularKey edMaster), XRPLF's Ed25519 seed proof, ticket 10 Ledger after: RegularKey rhyKhUprSx9a4hNyaEkqnH6Si6Bz8rBt67, master_disabled False | tesSUCCESS / Valid, tesSUCCESS | `tesSUCCESS` (ledger 774) | `Valid`; prediction tesSUCCESS | as expected |
| 5.3-4 | nova65, Owner edMaster, XRPLF's Ed25519 secret proof, ticket 10 Ledger after: RegularKey rshhxAoaNhfqzBupwXQZZ4AQ5FCcp9W1hx, master_disabled True | tesSUCCESS / Valid, tesSUCCESS | `tesSUCCESS` (ledger 776) | `Valid`; prediction tesSUCCESS | as expected |

### Network O: §5.3 with our own proofs, the P-256 rows, and §5.4 ConfidentialMPTMigrate staged

| Row | Transaction | Expected (xrpld / engine) | xrpld | Engine (validated ledger) | |
|---|---|---|---|---|---|
| 5.3-o1 | a QuantumRecover before QuantumSunset | temDISABLED / Invalid: temDISABLED | `temDISABLED` | `Invalid` temDISABLED: The transaction requires logic that is current… | as expected |
| 5.4-1 | a migrate before ConfidentialMPTMigration | temDISABLED / Invalid: temDISABLED | `temDISABLED` | `Invalid` temDISABLED: The transaction requires logic that is current… | as expected |
| 5.3-o7 | a QuantumRecover signed by a secp256k1 key (OB2, Owner OB) | Retired / Invalid: Key type retired by QuantumSunset. | refused at ingress: Key type retired by QuantumSunset. | `Invalid` Key type retired by QuantumSunset. | as expected |
| 5.3-o8 | Owner = Account | temMALFORMED / Invalid: temMALFORMED | `temMALFORMED` | `Invalid` temMALFORMED: Owner is Account | as expected |
| 5.3-o9 | a proof of 245,664 bytes | temMALFORMED / Invalid: temMALFORMED | `temMALFORMED` | `Invalid` temMALFORMED: ZKProof has 245664 bytes | as expected |
| 5.3-o6 | the fee one base fee | telINSUF_FEE_P / Held: telINSUF_FEE_P | `telINSUF_FEE_P` | `Held` telINSUF_FEE_P: Fee insufficient. | as expected |
| 5.3-o12 | OB2 (bob's part before its RegularKey: none): our Ed25519 seed proof of OE, Owner OB2 | tefBAD_AUTH / Valid, tefBAD_AUTH | `tefBAD_AUTH` | `Valid`; prediction tefBAD_AUTH: the proven account has no authority over Owner | as expected |
| 5.3-o10 | Owner missing | tecNO_TARGET / Valid, tecNO_TARGET | `tecNO_TARGET` (ledger 776) | `Valid`; prediction tecNO_TARGET: Owner does not exist | as expected |
| 5.3-o11 | a junk proof (1,000 bytes) | tecBAD_PROOF / Valid, tecBAD_PROOF | `tecBAD_PROOF` (ledger 777) | `Valid`; prediction tecBAD_PROOF: ZKProof is not a seed proof | as expected |
| 5.3-o5 | our secp256k1 seed proof with another ticket | tecBAD_PROOF / Valid, tecBAD_PROOF | `tecBAD_PROOF` (ledger 778) | `Valid`; prediction tecBAD_PROOF: the seal or the binding does not hold | as expected |
| 5.3-o2 | A1, Owner OS, our secp256k1 seed proof Ledger after: RegularKey rDQ737GHqJcyA3rPdTRmRCuytsEsBx9f1W, master_disabled True overlay checker first: `Valid` | tesSUCCESS / Valid, tesSUCCESS | `tesSUCCESS` (ledger 780) | `Valid`; prediction tesSUCCESS | as expected |
| 5.3-o14 | the first recover in flight, then OS's payment signed by A1 (overlay on); both submitted before either is val… | tesSUCCESS / Valid | `tesSUCCESS` (ledger 781) | `Valid` | as expected |
| 5.3-o13 | OS again after the first recover (master now disabled) | tefMASTER_DISABLED / Valid, tefMASTER_DISABLED | `tefMASTER_DISABLED` | `Valid`; prediction tefMASTER_DISABLED: the proof is for Owner's master key, which is disabled | as expected |
| 5.3-o3 | A1, Owner OB (RegularKey OE), our Ed25519 seed proof Ledger after: RegularKey rDQ737GHqJcyA3rPdTRmRCuytsEsBx9f1W, master_disabled False | tesSUCCESS / Valid, tesSUCCESS | `tesSUCCESS` (ledger 782) | `Valid`; prediction tesSUCCESS | as expected |
| 5.3-o4 | A65, Owner OE, our Ed25519 secret proof Ledger after: RegularKey r3EaDnotAafiq9wSV3h6xSuoRJY72yhVbM, master_disabled True | tesSUCCESS / Valid, tesSUCCESS | `tesSUCCESS` (ledger 784) | `Valid`; prediction tesSUCCESS | as expected |
| 7-a1 | AP's own payment, P-256 plain DER, after QuantumSunset | tesSUCCESS / Valid | `tesSUCCESS` (ledger 785) | `Valid` | as expected |
| 7-a2 | AP's own payment, P-256 WebAuthn, after QuantumSunset | tesSUCCESS / Valid | `tesSUCCESS` (ledger 786) | `Valid` | as expected |
| 7-b | the P-256 account AP recovers OP (secp256k1 seed proof): the authority goes to a P-256 key Ledger after: RegularKey rLbuq3DdRJx4BqMWv8zXigBi5ZNqwLWM3Q, master_disabled True | tesSUCCESS / Valid, tesSUCCESS | `tesSUCCESS` (ledger 787) | `Valid`; prediction tesSUCCESS | as expected |
| 7-c | OP's payment signed by its new RegularKey AP (P-256), after QuantumSunset | tesSUCCESS / Valid | `tesSUCCESS` (ledger 788) | `Valid` | as expected |
| 7-d | OS's payment signed by Q's passkey (OS's PasskeyList), after OS's recovery and QuantumSunset | tesSUCCESS / Valid | `tesSUCCESS` (ledger 789) | `Valid` | as expected |
| 7-e | A1 recovers OQ, a P-256 master account, through its seed-derived RegularKey OK (secp256k1) Ledger after: RegularKey rDQ737GHqJcyA3rPdTRmRCuytsEsBx9f1W, master_disabled False | tesSUCCESS / Valid, tesSUCCESS | `tesSUCCESS` (ledger 790) | `Valid`; prediction tesSUCCESS | as expected |
| 7-f | OQ's payment signed by its P-256 master key after its recovery | tesSUCCESS / Valid | `tesSUCCESS` (ledger 792) | `Valid` | as expected |
| 5.4-5 | the holder's migrate before the issuer's key move | tecNO_PERMISSION / Valid, tecNO_PERMISSION | `tecNO_PERMISSION` (ledger 793) | `Valid`; prediction tecNO_PERMISSION: no confidential balances or no lattice issuer key | as expected |
| 5.4-2 | the issuer's MPTokenIssuanceSet: a lattice key and its register proof, EC balance outstanding Ledger after: issuer_key_bytes 8800, ConfidentialOutstandingAmount 300 | tesSUCCESS / Valid, tesSUCCESS | `tesSUCCESS` (ledger 794) | `Valid`; prediction tesSUCCESS | as expected |
| 5.4-3 | the same with more than 2^32 - 1 outstanding (issuance #2: 2^32) | tecLIMIT_EXCEEDED / Valid, tecLIMIT_EXCEEDED | `tecLIMIT_EXCEEDED` (ledger 795) | `Valid`; prediction tecLIMIT_EXCEEDED: the confidential outstanding amount is above 2^32 - 1 | as expected |
| 5.4-4 | a second key set on #1 (a lattice key is never replaced) | tecNO_PERMISSION / Valid, tecNO_PERMISSION | `tecNO_PERMISSION` (ledger 796) | `Valid`; prediction tecNO_PERMISSION: a lattice issuer key is never replaced | as expected |
| 5.4-8 | a migrate with a flipped register-proof byte (with the receipt made for transaction c) | tecBAD_PROOF / Valid, tecBAD_PROOF: the register proof | `tecBAD_PROOF` (ledger 4115) | `Valid`; prediction tecBAD_PROOF: the register proof of the new key does not verify | as expected |
| 5.4-9 | a migrate with a flipped receipt byte (the receipt of c, one byte flipped) | tecBAD_PROOF / Valid, tecBAD_PROOF: the receipt | `tecBAD_PROOF` (ledger 4116) | `Valid`; prediction tecBAD_PROOF: the receipt does not hold for this transaction's binding | as expected |
| 5.4-10 | a migrate with the receipt alone | temMALFORMED / Invalid: temMALFORMED | `temMALFORMED` | `Invalid` temMALFORMED: ZKProof is not the receipt and a register pro… | as expected |
| 5.4-11 | a migrate with 34 base fees | telINSUF_FEE_P / Held: telINSUF_FEE_P | `telINSUF_FEE_P` | `Held` telINSUF_FEE_P: Fee insufficient. | as expected |
| 5.4-6 | the holder's migrate, 35 base fees, our receipt Ledger after: HolderEncryptionKey 8800, ConfidentialBalanceSpending 10208, ConfidentialBalanceInbox 10208, IssuerEncryptedBalance 10208, ConfidentialBalanceVersion 1, ConfidentialAdds 1, MPTAmount 700 in-flight checker first: `Valid` | tesSUCCESS / Valid, tesSUCCESS | `tesSUCCESS` (ledger 4118) | `Valid`; prediction tesSUCCESS | as expected |
| 5.4-12 | a confidential Send by the holder while its migrate is in flight (a junk proof; to an account with no MPToken) | as applied / Valid, Unknown: in flight | `tecOBJECT_NOT_FOUND` (ledger 4118) | `Valid`; prediction Unknown: in flight: ConfidentialMPTMigrate 1EE8E0CC74F25A54… from rL8wYVeSBeS2m… | as expected |
| 5.4-7 | the same again (the EC balance moved) | tecNO_PERMISSION / Valid, tecNO_PERMISSION | `tecNO_PERMISSION` (ledger 4119) | `Valid`; prediction tecNO_PERMISSION: no EC balance, or it moved already | as expected |
| 5.4-13 | the migrated balance converted back whole (300): the lattice balance decrypts to 300 Ledger after: MPTAmount 1000 | tesSUCCESS / Valid, tesSUCCESS | `tesSUCCESS` (ledger 4121) | `Valid`; prediction tesSUCCESS | as expected |

## Beside the expected table

No row differs from the expected verdicts of the engine's doc §5. Where the drill had to do a row in a way the table
does not spell out, it says so here:

- **§5.3 "bob before its RegularKey" on our server (5.3-o12).** Our "bob" (OB) is secp256k1, so it must set its
  RegularKey before QuantumSunset, and a QuantumRecover cannot be sent until after it. The row used a second owner, OB2,
  with no RegularKey, and a proof of OE's seed made for OB2: the same check (the proven account has no authority over
  Owner), `tefBAD_AUTH` from both. On XRPLF's proofs (5.3-12) bob was simply never given the key on network X1.
- **§5.4 "a flipped receipt byte" (5.4-9)** used the receipt made for transaction c with one byte flipped, not a
  receipt made for its own transaction: the first receipt took 2 h 15 min, so the driver skipped the second. xrpld
  and the engine both refused it at the receipt (`tecBAD_PROOF`, the engine naming the receipt, after the register
  proof passed).
- **§5.4 "a confidential Send … while its migrate is in flight" (5.4-12)** was a Send with a junk proof to an account
  with no MPToken. The table asks only that the engine's prediction be Unknown (in flight), and it was: "in flight:
  ConfidentialMPTMigrate … changes an MPToken". xrpld, as applied after the migrate: `tecOBJECT_NOT_FOUND`.
- **5.4-13, a row beyond the table: the migrated balance, decrypted.** The SDK's lattice ConvertBack prover, given
  the holder's new lattice key, refused 301 ("the balance is outside 0 to 2^32 - 1") and proved 300. xrpld applied
  the 300 ConvertBack, and the holder's public MPTAmount went from 700 back to 1,000. So the lattice balance the
  migrate wrote holds exactly the 300 the EC Convert put in.

## The ledger, checked after each move

- **PaymentChannelRotate (5.2-5):** `PreviousPublicKey` = K1 (the old key), `PublicKey` = K2,
  `PreviousKeyExpiration` = 851,239,232 = the parent close time of its ledger (851,239,172) + `SettleDelay` (60), to the
  second. After the second rotate (5.2-10): `PreviousPublicKey` = K2, `PublicKey` = K3. The expired channel (5.2-11)
  is gone from the ledger.
- **QuantumRecover:** genesis (5.3-2) and OS (5.3-o2): RegularKey = the recovering account, `lsfDisableMaster` set (the
  proof was of the master's seed). bob (5.3-3), OB (5.3-o3) and OQ (7-e): RegularKey = the recovering account, master
  not disabled (the proof was of the RegularKey's seed). edMaster (5.3-4) and OE (5.3-o4), from an Ed25519 secret: the
  master disabled. OP (7-b): RegularKey = AP, a P-256 account; master disabled.
- **The issuer's key move (5.4-2):** an 8,800-byte lattice `IssuerEncryptionKey`, `ConfidentialOutstandingAmount`
  still 300.
- **The migrate (5.4-6):** the holder's MPToken now has an 8,800-byte lattice `HolderEncryptionKey`, a 10,208-byte
  spending balance, a 10,208-byte (zero) inbox, a 10,208-byte issuer copy, `ConfidentialBalanceVersion` 1 and
  `ConfidentialAdds` 1; its public `MPTAmount` 700, unchanged.
- **The in-flight rows:** on X1 the recover (5.3-2) and the genesis payment signed by nova (5.3-14) were both
  submitted before either was validated, and both landed in ledger 778; the engine's overlay checker had judged the
  payment `Valid` while the recover was still pending ("QuantumRecover … not yet in a validated ledger changes who may
  sign"). On O the same pair landed in ledgers 780 and 781.

## A potential bug: P-256 keys and QuantumRecover

Reading XRPLF's branch `xrplf/quantum-sunset` @`49dc7caf65`, we expected the following, and all of it happened live:

| What | Rows | Live |
|---|---|---|
| a P-256 key still signs after QuantumSunset: plain, WebAuthn, as a multi-signer, as a BatchSigner | 5.1-a-p256, 5.1-a-webauthn, 5.1-a-ms-p256, 5.1-a-bt-p256, 7-a1, 7-a2 | yes: `tesSUCCESS`, engine `Valid` |
| a P-256 account can be the recovering Account, so a recovery hands an account to a P-256 key | 7-b, then 7-c (OP's payment signed by AP's P-256 key) | yes: both `tesSUCCESS` |
| after a recovery, the keys on the Owner's PasskeyList still sign for it | 7-d (OS, recovered in 5.3-o2, pays with Q's passkey) | yes: `tesSUCCESS` |
| an account with a P-256 master key can be recovered only through a seed-derived RegularKey, and its P-256 master key still signs afterwards | 7-e, 7-f | yes: both `tesSUCCESS` |

**The first row looks intended.** The code says plainly that QuantumSunset covers secp256k1 and Ed25519.

**The second may not be.** `QuantumRecover.h` says the key that signs "is a post-quantum key", and `QuantumRecover.cpp:124`
says "that key is one full post-quantum public key". The check under that comment, `enabledPublicKeyType`, accepts any
key type whose amendment is on, and with `Passkey` on that includes P-256. P-256 is an elliptic curve, which a large
quantum computer would break as it would secp256k1. So an account can leave a retired key for one with the same weakness.

**Our question:** should QuantumRecover refuse a P-256 key as the recovering account's, or is it allowed on purpose (a
passkey may be all a phone can offer)? We may be missing a reason. It was seen on our merge of the public branches, not
on AlphaNet, where the feature is off.

## Proofs and timings

- **XRPLF's three seed proofs** (`seed-proof-secp256k1.bin`, `seed-proof-ed25519.bin`, `seed-proof-ed25519-secret.bin`
  from `xrplf/quantum-sunset`, SHA-256 checked) applied on network 0 against accounts our SDK and xrpld derive from
  XRPLF's jtx passphrases (genesis, bob, edMaster, nova, nova65), each on ticket 10.
- **Our six seed proofs** (`recover-prove`, our guest, CPU only, 12 cores): 140 to 146 s for a secp256k1 seed, 312 to
  340 s for an Ed25519 seed or secret, 223,330 bytes each (as XRPLF's).
- **Our migrate receipt** (`migrate-prove`, its first run): 223,290 bytes, as the table requires, in 8,108.7 s (2 h 15
  min) on 12 CPU cores, about 9 GB of memory. Its input was 31,925 bytes (28,357 public, 3,568 secret), made by the
  SDK's `migrate-witness`, and shredded after the proof.
- **The SDK's own receipt checks** (`recover-sign`'s and `migrate-sign`'s `check`) use XRPLF's image IDs, so they say
  false for our guests' proofs; only the engine (with `--lab-image-ids`) and xrpld checked those.

## Attempts before these runs

Every attempt is kept on the lab machine with its logs; none of them sent anything anywhere but its own local nodes.

1. **01:24, all four networks never formed.** The driver wrote each validator's account key into `[validators]`;
   xrpld's key for a `[validation_seed]` is the seed's root key. Fixed, and the driver's derivation checked against a
   running node's `pubkey_validator` first.
2. **01:33, network O stopped at 5.4-1:** a 230 KB migrate given to the SDK on its command line ("Argument list too
   long"). Such rows are now signed by xrpld's admin `sign`.
3. **01:38, all four stopped on purpose and started again**, so that every record keeps every blob in full (the first
   version kept only blobs under 40 KB) and counts the pace transactions.
4. **02:19, network O stopped at 5.3-o8:** our SDK refuses to sign a QuantumRecover whose Owner is its Account. That row
   and the oversized proof are now signed by xrpld; a row the SDK refuses to sign is recorded instead of stopping the
   network.

The four runs here started at 01:39 (S, X1, X2) and 02:21 (O), local time (UTC−5). During O's migrate receipt the
driver's own 90-minute cap on a proof would have stopped the prover, so the driver was paused (SIGSTOP) and a small watcher left
to resume it when the prover exited. The watcher missed the exit (the prover stayed a zombie under its paused
parent), so the driver sat paused for 31 minutes after the receipt was made, until it was resumed at 05:48. O's record
therefore says 9,977 s for that proof; the prover's own clock says 8,109. No row was sent on O in between, and the rows after it were unaffected (the witnesses name tickets, not ledgers).

## What this does not show

- **AlphaNet's own binary.** Its source is not published. Ours has the same definitions, and may differ elsewhere.
- **A balance move with XRPLF's image ID.** We found no published receipt for it, and our build of XRPLF's guest gets a
  different ID (the build path is part of it). Only network O, with our IDs, ran §5.4.
- **The exact second a previous channel key expires.** It cannot be aimed at on a live network; the engine has unit
  tests for both sides of it.
- **A public network with these features.** They are off on AlphaNet today.

## The data

- [`drill-transactions-2026-12-22-keymoves-s.json`](drill-transactions-2026-12-22-keymoves-s.json),
  [`-x1`](drill-transactions-2026-12-22-keymoves-x1.json), [`-x2`](drill-transactions-2026-12-22-keymoves-x2.json),
  [`-o`](drill-transactions-2026-12-22-keymoves-o.json): every row with its blob, xrpld's answer, the engine's full
  check and the ledger checks; every setup transaction by its ID; the notes (amendments, fees, proofs, pace,
  sockets). The rows are in the [transaction log](../tx-log/README.md) as runs `drill-2026-12-22-keymoves-*`.
- [`keymoves_drill.py`](keymoves_drill.py) and [`keymoves-am.txt`](keymoves-am.txt): the driver and its genesis
  amendment list.
- No seed or secret in any record. The driver rebuilds the genesis account's seed from its public passphrase.
