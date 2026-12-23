# An escrow that a post-quantum key releases (2026-12-23)

**Result: on private networks, XRP in an escrow was released by an ML-DSA-44 signature, and in another by a Falcon-512 signature. xrpld gave
the expected answer on all 65 rows, and so did our engine.**

An escrow locks XRP until a condition is met. Until now the condition is a secret: whoever learns it can finish the escrow. XRPLF is
working on a second kind, in a public branch
([`xrplf/escrow-key-condition`](https://github.com/XRPLF/rippled/tree/xrplf/escrow-key-condition), 16 December): the condition names a
**public key**, and only a signature by that key finishes the escrow. No network has it yet, AlphaNet included.

The branch knows today's two kinds of key, secp256k1 and Ed25519. Its code says that an algorithm added to the server's list of
algorithms is a key of this kind "with no change here". XRPLF's post-quantum branch
([`xrplf/quantum`](https://github.com/XRPLF/rippled/tree/xrplf/quantum)) adds ML-DSA-44 to that same list, and another
([`xrplf/falcon`](https://github.com/XRPLF/rippled/tree/xrplf/falcon)) adds Falcon-512. So we put each together with the escrow branch, to see.

**Setup.** `xrplf/escrow-key-condition` 9e1d6a1f12 merged with `xrplf/quantum` 36d57223e9, and, for a second server, with `xrplf/falcon` 91d172e7f1.
Each merge had one conflict, neighbouring lines in the list of amendments; we kept both and changed nothing else but to let the
amendments be switched on. Four networks of three validators each on 127.0.0.1. The conditions and signatures are our SDK's. The expected
results were in the driver before the run. Throwaway accounts.

## How it works

- The condition is a hash of the key and the key's size: 39 or 40 bytes, however large the key. It does not say which algorithm.
- The key signs the network's number and the escrow's own ID. So a signature is good for one escrow on one network, and useless for the
  next escrow under the same key.
- The key need not belong to an account. Ours did not. Anybody may send the transaction that finishes the escrow; a stranger did.

## What we sent (EK, 41 rows)

| Rows | What | xrpld | Our engine |
|---|---|---|---|
| C, 3 | An escrow made for a secp256k1, an Ed25519 and an ML-DSA-44 key | `tesSUCCESS` | Valid |
| **F, 3** | **Finished with that key's signature** | **`tesSUCCESS`** | Valid |
| X, 3 | Another key of the same kind signs | `tecCRYPTOCONDITION_ERROR` | predicted |
| S, N, 6 | The right key's signature, for another escrow, or for another network | `tecCRYPTOCONDITION_ERROR` | predicted |
| B, 3 | One bit of the signature changed | `tecCRYPTOCONDITION_ERROR` | predicted |
| R, 3 | Finished a second time | `tecNO_TARGET` | predicted |
| K1 | An Ed25519 key's escrow, a secp256k1 key signs | `tecCRYPTOCONDITION_ERROR` | predicted |
| K2, K3 | An escrow made with a ticket: the ticket's number is the escrow's | `tesSUCCESS` twice | Valid |
| K4 to K6 | "Not before" a time: finished too early, then after it | `tecNO_PERMISSION`, then `tesSUCCESS` | predicted, Valid |
| T1, T2 | The fee for an ML-DSA-44 signature, a drop short and exactly (2,670 drops) | `telINSUF_FEE_P`, `tesSUCCESS` | Held, Valid |
| W1, W2 | A broken Ed25519 key for which one signature fits every message | `tecCRYPTOCONDITION_ERROR` | predicted |
| U1, U2 | A key this server does not know (Falcon-512): the escrow is made, and cannot be finished | `tesSUCCESS`, then `temMALFORMED` | Valid, then Invalid |
| M, 4 | Malformed conditions and signatures | `temMALFORMED` | Invalid |
| P1, P2 | The old kind, with a secret, still works | `tesSUCCESS` twice | Valid |
| Q1a, Q1 | Made, and finished at once | `tesSUCCESS` twice | Valid; it does not predict the second yet, and says why |

After every escrow that was finished, the destination had its XRP.

**EF, 11 rows:** the server with Falcon-512. The same seven rows as C to R above, the fee a drop short and exactly (1,310 drops), and an ML-DSA-44
key, which that server does not know. All as in the table.
**EN, 7 rows:** the amendment off. Nobody can make such an escrow (`temMALFORMED`); the old kind works.
**EQ, 6 rows:** the amendment on, ML-DSA-44 off. The two classic keys work. The ML-DSA-44 escrow can be made, and not finished (`temMALFORMED`).

## Worth knowing

- **What it costs.** Finishing pays by the byte. An ML-DSA-44 key and signature make a transaction of 3,981 bytes and a fee of 2,670 drops
  (0.00267 XRP); Falcon-512 one of 1,813 bytes and 1,310 drops; a classic key one of about 340 bytes.
- **Why it matters for post-quantum.** The escrow holds only a hash of the key until somebody finishes it. And the money can wait behind a
  post-quantum key though the accounts on both ends still use classic ones, as ours did.
- **Check the key before you lock money behind it.** The ledger sees only the hash, so it cannot warn you that it does not know that kind of key.
  Such an escrow waits until the kind is switched on, or until its `CancelAfter`.

## What this does not show

- That XRPLF will join these branches this way, or when. We did it for this test. ML-DSA-44 and Falcon-512 were on two separate servers.
- The other post-quantum kinds. Our SDK makes and checks the same conditions for ML-DSA-65, SLH-DSA-SHA2-128s and SHRINCS; no server has judged
  those yet. UOV keys are always named by a reference, which cannot stand here.
- Tokens in such an escrow. Ours held XRP.

**In our code:** SDK `crypto::escrow_key` (make the condition, sign, verify); engine `mempool/escrow_key.rs`. Both on their post-quantum
branches, not in a release and not in the validator we run on mainnet.

**Records:** `drill-transactions-2026-12-23-escrow-key-{ek,en,eq,ef}.json`; driver [`escrow_key_drill.py`](escrow_key_drill.py). No record holds a
seed.
