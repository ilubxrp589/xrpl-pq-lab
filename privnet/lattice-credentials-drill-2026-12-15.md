# Lether Sends with credentials, 2026-12-15: the engine now judges them as xrpld does

**Result: 36 of 36 as expected, 0 mismatches.** Every prediction (32 of 32) equals xrpld's result, none "unknown".

Until today our engine predicted "unknown" for a `ConfidentialMPTSend` that carries `CredentialIDs` (row D12 of the
earlier drills). It now ports xrpld 5f17c29's checks for them, in xrpld's order:

1. **`credentials::valid`**: every credential must exist, be a `Credential`, name the sender as its subject, and be
   accepted; otherwise `tecBAD_CREDENTIALS`.
2. **Deposit authorization**: a destination that requires it accepts the Send if it preauthorized the sender's
   account, or the exact set of (issuer, credential type) pairs the Send carries; otherwise `tecNO_PERMISSION`.
3. The lattice rules and the proof, as before.
4. **Expired credentials**: if one is past its `Expiration` (judged by the parent ledger's close time), the Send
   gives `tecEXPIRED` and xrpld deletes the credential.

| Row | Case | xrpld | Engine |
|---|---|---|---|
| D12 | A genuine Send with a valid, accepted credential | `tesSUCCESS` | `tesSUCCESS` (was "unknown") |
| Q6 | Preauthorized by account, and a valid credential | `tesSUCCESS` | `tesSUCCESS` |
| D11, Q4 | The destination requires authorization; nothing preauthorized | `tecNO_PERMISSION` | `tecNO_PERMISSION` |
| Q1, Q2, Q3 | A missing credential, another account's, one not accepted | `tecBAD_CREDENTIALS` | `tecBAD_CREDENTIALS` |
| Q7 | Preauthorized by account, but a bad credential: the credential check comes first | `tecBAD_CREDENTIALS` | `tecBAD_CREDENTIALS` |
| Q10 | An expired credential with a forged proof: the proof fails first, the credential stays | `tecBAD_PROOF` | `tecBAD_PROOF` |
| Q11 | An expired credential with a genuine proof: refused, and the credential is deleted | `tecEXPIRED` | `tecEXPIRED` |

Every proof was made by our SDK's Rust prover (`pq_referee lattice-*`). Three xrpld 5f17c29 validators on a private
network, localhost only. The expected verdicts were committed in the engine (`2da1ad72`) before the first submission.
The engine's tests: 2,582 passed with the post-quantum feature (one more than before) and 2,429 without it (unchanged),
0 failed.

**A known limit:** the engine judges expiry against the ledger it read; a credential that expires between that ledger
and the one the Send lands in would be predicted unexpired.

## The data

- [`drill-transactions-2026-12-15-lattice-credentials.json`](drill-transactions-2026-12-15-lattice-credentials.json) ([ledgers](drill-ledgers-2026-12-15-lattice-credentials.json)).
- [`three.sh`](three.sh) and [`three_drill.py`](three_drill.py), mode `lc-on`. No record holds a seed, a private key or a lattice secret.
