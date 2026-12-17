# ConfidentialVoting's ballot transactions in our engine, 2026-12-17

**Result: our engine no longer refuses AlphaNet's four ballot transactions. It now runs every check xrpld 5f17c29 makes
before the first proof, with xrpld's error codes, and checks `BallotDelete` in full. On a private network: 39 of 39 rows
as expected with ConfidentialVoting on, 6 of 6 with it off, no mismatch.** A voter's conversion sent while its vote was
not yet validated is no longer predicted wrongly: the engine says "unknown" and names the vote.

Earlier today (the [vote-lock drill](vote-lock-drill-2026-12-17.md)) the engine learned the lock a vote puts on a
balance. It still refused the ballot transactions themselves (`BallotCreate`, `BallotCastVote`, `BallotFinalize`,
`BallotDelete`) as types it did not have. AlphaNet applies all four.

## What changed in the engine

- **Before the first proof, xrpld's checks.** Each type's format, flags, fee and field rules (option count 2 to 8, the
  voting window, key and proof sizes, and the rest), then each ledger read in xrpld's order. Examples: no ballot,
  ballot finalized, window not open or closed, wrong option count, already voted, no token holding, holding frozen or
  fully locked.
- **At the first proof, "unknown".** The ballots' proofs are elliptic-curve proofs (Schnorr, Bulletproof range proofs,
  linkage and decryption proofs). The engine does not verify them, so from the first one on it predicts nothing. Two
  checks that sound early come after the proof in xrpld ("only the issuer may create a ballot", "one open ballot per
  token"), so the engine says "unknown" for them too.
- **`BallotDelete`, whole.** It has no proof, so the engine predicts its result.
- **A vote in flight.** The engine keeps a vote it accepted as "in flight" until a validated ledger holds it. Any later
  transaction from the voter (a conversion, a delete) is then "unknown", naming the vote, instead of being judged
  without the lock.

## The rows

Three classic validators of xrpld 5f17c29 with AlphaNet's 78 amendments (as in the vote-lock and account-matrix
drills); then the same less ConfidentialVoting. Four accounts, all secp256k1: the issuer (SI), a voter (AV), a holder
(AW), and an account with no holding (AX).

| Rows | What | xrpld | Our engine |
|---|---|---|---|
| S1-S4 | The token, AV and AW hold 1,000 each, the issuer's lattice key | `tesSUCCESS` | `Valid`, agrees |
| F1-F2 | `BallotCreate` with 1 option, with 9 | `temINVALID_COUNT` | the same |
| F3-F6 | Window reversed; proof of 63 bytes; flag 0x4; both a token and a domain | `temMALFORMED`, `temINVALID_FLAG` | the same |
| F7 | A vote with a 65-byte ciphertext | `temBAD_CIPHERTEXT` | the same |
| F8-F9 | A finalize with a 127-byte proof; a delete of ballot 0 | `temMALFORMED` | the same |
| F10 | A vote at fee 10 (100 due) | `telINSUF_FEE_P` | held |
| B1 | The ballot: 2 options, closing 240 s later | `tesSUCCESS` | "unknown" at the Schnorr proof |
| B2-B3 | AW creates on SI's token; SI creates a second while B1 is open | `tecNO_PERMISSION`, `tecBALLOT_EXISTS` | "unknown" at the Schnorr proof (both come after it) |
| B4 | AV votes 1,000 | `tesSUCCESS` | "unknown" at the range proof |
| B5 | AV converts 500, sent 0.09 s after B4 (same ledger) | `tecINSUFFICIENT_FUNDS` | "unknown: in flight: BallotCastVote …" |
| B6-B9 | AV votes again; AW votes 4 options; AX (no holding) votes; a vote on no ballot | `tecBALLOT_VOTED`, `tecBALLOT_BAD_OPTIONS`, `tecNO_ENTRY` ×2 | predicts each |
| B10-B13 | Finalize, owner's delete, voter's delete before closing; a stranger's delete | `tecTOO_SOON` ×3, `tecNO_PERMISSION` | predicts each |
| B14-B15 | A vote after closing; a finalize with 3 results | `tecBALLOT_CLOSED`, `tecBALLOT_BAD_OPTIONS` | predicts each |
| B16 | Finalize: results 1,000 and 0, with decryption proofs | `tesSUCCESS` | "unknown" at the decryption proofs |
| B17-B19 | Finalize again; AV deletes its vote; SI deletes the ballot | `tecDUPLICATE`, `tesSUCCESS` ×2 | predicts each |
| O1-O4 | The four types, ConfidentialVoting off | `temDISABLED` | the same |

Plus the fundings (`tesSUCCESS`, `Valid`). Before this change the engine refused every ballot row as an unknown type.
It would also have predicted B5 `tesSUCCESS`, wrongly: a second checker with the in-flight record off did exactly that.

**What the ledger showed.**
- After B4, AV's holding carried `VoteLockedAmount` 1,000 and the ballot's ID. B4 and B5 landed in the same ledger.
- The tally decrypted to 1,000 and 0. After B16 the ballot was finalized (flags 1).
- After B19 the ballot was gone. AV's holding still carried the lock fields (1,000, the deleted ballot's ID): xrpld does
  not clear them. Both xrpld and the engine treat a lock whose ballot is gone as no lock.

**Who made what.**
- Every signature and every lattice key and proof: our SDK.
- The ballot's proofs: the test-only driver [`ballot-proof-driver.c`](ballot-proof-driver.c), on the mpt-crypto
  library of xrpld's build. This step added two commands to it: decrypt a ciphertext with the tally key, and prove a
  decryption (the proof xrpld checks per option at finalize). It verifies every proof before handing it over. Its
  secrets (the tally key, each option's randomness) never left its memory.

**Things to know.**
- **A first run stopped at B7.** The driver could not make a 4-option vote. It gets its range proof from mpt-crypto's
  aggregated Bulletproof, which worked for 1 or 2 values and failed for 3, 4 and 8. B7 now repeats the members of a
  2-option vote. xrpld refuses B7 on the option count before the proof, so the test is the same. The first run's 26
  rows, up to B6, were all as expected; its record is kept. (Update: whether a ballot of 3 to 8 options can be voted on
  is now answered: no, in xrpld 5f17c29. See [`ballot-options-drill-2026-12-17.md`](ballot-options-drill-2026-12-17.md).)
- **Two row descriptions changed after the expected table was saved.** F10's last-ledger margin and B7's construction.
  The expected results did not change.

**What this does not show:**
- **The proofs themselves.** The engine verifies none of the ballots' proofs; it says "unknown" from the first one.
  Verifying them would need a Rust port of the elliptic-curve verifiers.
- **Credential-mode ballots** (by domain rather than by token). The engine says "unknown" where membership of the
  domain matters. The drill used a token ballot.
- **A ballot closing between two ledgers.** As in the vote-lock drill, the drill kept clear of that edge.

The expected results were written and saved in the engine before the run (`docs/post-quantum/ballots-2026-12-17.md`
§5). The engine change was made red then green.
- Red: every new test row for the four types failed (124 of 124), and 3 of the 4 in-flight rows.
- Green: all 128 rows pass. The full test suites pass: 2,595 with the post-quantum features (2,590 and five new
  tests), 2,429 without (unchanged).

## The data

- [`drill-transactions-2026-12-17-ballots.json`](drill-transactions-2026-12-17-ballots.json) and
  [`drill-ledgers-2026-12-17-ballots.json`](drill-ledgers-2026-12-17-ballots.json): every row, the engine's verdict and
  prediction, what the engine said before the change, B5 without the in-flight record, the ballot, the lock and the
  tally as the ledger showed them.
- [`drill-transactions-2026-12-17-ballots-off.json`](drill-transactions-2026-12-17-ballots-off.json) and
  [`drill-ledgers-2026-12-17-ballots-off.json`](drill-ledgers-2026-12-17-ballots-off.json): ConfidentialVoting off.
- [`drill-transactions-2026-12-17-ballots-run1.json`](drill-transactions-2026-12-17-ballots-run1.json): the first run,
  to B6.
- No seed or secret in any of them.
- [`three_drill.py`](three_drill.py) and [`three.sh`](three.sh), modes `bl` and `bl-off`. `three_drill.py bl-table`
  prints the expected table; `smoke-ballots` checks the driver and the SDK's encoding of the four types offline.
