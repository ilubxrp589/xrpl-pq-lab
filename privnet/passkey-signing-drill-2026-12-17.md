# Passkey signing in our SDK, 2026-12-17

**Result: our SDK now signs with passkeys (P-256 keys and WebAuthn assertions) as xrpld 5f17c29 (AlphaNet's code)
takes them. On a private network, xrpld applied every transaction it signed with a key allowed to sign, in every place
xrpld takes a P-256 signature. It refused every forgery, and the genuine signatures from keys not allowed to sign. Our engine agreed with xrpld on all 27 rows it checked. 29 of 29 as expected.**

On 14 December we drilled AlphaNet's `Passkey` amendment, but this driver made the P-256 signatures with its own
keys, because our SDK could not sign with a passkey. Now it can. This drill has the SDK make every P-256 signature.

## What the SDK adds (feature `passkey`, off by default)

- **A key type, `p256`.** A seed read as xrpld reads it for a P-256 key (`generateKeyPair(KeyType::P256, seed)`).
  Before the first row, this driver derived all three keys (PA, PR, Q) from their seeds itself with python3
  `cryptography`, and all three matched the SDK's.
- **The plain form.** A DER `TxnSignature`, ECDSA over SHA-256, S low.
- **The passkey form.**
  - `passkey-sign`: the SDK acts as a software authenticator.
  - `passkey-challenge`: the challenge to give a real authenticator. It is the base64url of the whole signing data.
  - `passkey-assemble`: puts the authenticator's answer in a `PasskeySignature`, with S made low.
- **`verify`.** The SDK checks a passkey-signed transaction as xrpld does.

## The rows

| | Rows | xrpld | Our engine | SDK `verify` |
|---|---|---|---|---|
| P-256 signed by the SDK: plain, passkey, multi-signer, BatchSigner, channel claim, regular key (both forms), PasskeyList key (both forms), master before it is disabled | P1, P2, M2, B1, C2, R2, R3, L2, L3, D1, D2 | `tesSUCCESS` | `Valid` | true |
| an outside authenticator's high S, made low by the SDK | P3 | `tesSUCCESS` | `Valid` | true |
| the same assertion, high S as given | F3 | `invalidTransaction` | `Invalid` | false |
| forgeries: S made high, a signature byte flipped | F1, F2 | `invalidTransaction` | `Invalid` | false |
| a channel claim with S high | C3 | `temBAD_SIGNATURE` | `Invalid` `temBAD_SIGNATURE` | false |
| genuine signature, but no authority over the account | R4, L4 | `tefBAD_AUTH` | `Invalid` `tefBAD_AUTH` | true |
| the master key after it is disabled | D3 | `tefMASTER_DISABLED` | `Invalid` `tefMASTER_DISABLED` | true |
| secp256k1 setup and a secp256k1 regular key | the 3 fundings, M1, C1, R1, L1, D4 | `tesSUCCESS` | `Valid` | true (not run for the fundings) |

B1's two inner transactions applied too (`tesSUCCESS`).

**The high-S step matters for wallets.** A browser's authenticator gives a high S about half the time, and xrpld
refuses it (F3). P3 is the same assertion after `passkey-assemble` made S low (same r), and xrpld applies it.

**OpenSSL agrees with the SDK.** Before each submission, the driver checked the SDK's signatures with OpenSSL: the
signing data (`STX\0`, `SMT\0`, `BCH\0`, `CLM\0`), each passkey challenge, and each assertion signature.

**A note on our table:** it listed the SDK's `verify` as `true` for the three fundings. The shared funding helper does
not run `verify`, so that check was not made. Those three transactions are secp256k1, signed by the SDK's `sign-as`,
and both xrpld and the engine applied them.

**What this does not show:**
- The authenticator here is software, and the "outside" one is this driver. No browser or hardware key was used.
- The SDK reads clientDataJSON more strictly than xrpld does. It says `false` to a comment or text after the object,
  which xrpld accepts and no browser writes.

The expected results were written and saved in the engine (`docs/post-quantum/passkey-signing-2026-12-17.md` §4)
before the run. The SDK change was made red then green. Engine code did not change: the checker is the L10b build,
with signing authority on.

## The data

- [`drill-transactions-2026-12-17-passkey-sdk.json`](drill-transactions-2026-12-17-passkey-sdk.json) and
  [`drill-ledgers-2026-12-17-passkey-sdk.json`](drill-ledgers-2026-12-17-passkey-sdk.json): every row, the engine's
  verdict, the SDK's `verify`, the key check. No seed or secret.
- [`three_drill.py`](three_drill.py) and [`three.sh`](three.sh), mode `ps-on` (`three_drill.py ps-table` prints the
  expected table; `smoke-passkey-sdk` checks the SDK's commands offline).
