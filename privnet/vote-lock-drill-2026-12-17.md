# ConfidentialVoting's vote lock, 2026-12-17

**Result: our engine now applies AlphaNet's vote lock, and it agreed with xrpld 5f17c29 on every row where the lock
matters. On a private network, a holder voted on a token ballot and xrpld locked its whole balance until the ballot
closed. While the lock held, xrpld refused a conversion larger than the unlocked part and applied one exactly equal to
it. After the ballot closed, xrpld applied a conversion again. The engine predicted each of these results (before
this change it could only say "unknown"). 17 of 17 as expected.**

AlphaNet has `ConfidentialVoting` enabled: encrypted ballots, where the holders of a token vote with weight equal to
their balance. A vote locks that balance until the ballot closes. The lock then lapses by itself, with no
transaction. Our engine stopped at any balance carrying a lock. This drill checks the new code against xrpld.

## What we found in xrpld's code

- **The lock.** `BallotCastVote` writes the voter's spendable balance to its token holding as `VoteLockedAmount`, with
  the ballot's ID. xrpld's balance function (`accountHolds`) takes the lock off until the ballot's `CloseTime`. That
  function is called from 28 files, from confidential conversions to vaults, lending and clawback. Wherever it asks
  for a token balance, the locked part is not there.
- **What we ported.** The lock in the engine's check of `ConfidentialMPTConvert`, the one confidential transaction
  whose result depends on it. It is about 30 lines.
- **What we did not port, and why.** The four ballot transactions themselves (`BallotCreate`, `BallotCastVote`,
  `BallotFinalize`, `BallotDelete`), about 1,120 lines in xrpld. Their checks rest on elliptic-curve proofs (range
  proofs, linkage proofs, decryption proofs) that the engine cannot verify today. The engine still refuses these four
  types, as before. That is rows V5 and V6 below. (Update, later on 2026-12-17: the engine now checks the four types
  up to their first proof: [`ballots-drill-2026-12-17.md`](ballots-drill-2026-12-17.md).)

## The rows

Three classic validators of xrpld 5f17c29, with AlphaNet's 78 amendments (as in the account-matrix drill). Three
accounts, all secp256k1: the issuer, a voter (AV), and a holder who does not vote (AW).

| Row | What | xrpld | Our engine |
|---|---|---|---|
| V1-V4 | The token (with confidential balances), AV and AW hold 1,000 each, the issuer's lattice key | `tesSUCCESS` | `Valid`, agrees |
| V5 | `BallotCreate`: 2 options, closing 300 s later | `tesSUCCESS` | refuses the type (known, not ported) |
| V6 | `BallotCastVote` by AV, weight 1,000. xrpld locks 1,000 on AV's holding | `tesSUCCESS` | refuses the type (known, not ported) |
| V7 | AV converts 500 (1,000 held, 1,000 locked) | `tecINSUFFICIENT_FUNDS` | predicts `tecINSUFFICIENT_FUNDS` |
| V8 | AW converts 500 (no lock: the control) | `tesSUCCESS` | predicts `tesSUCCESS` |
| V9 | The issuer pays AV 300 more (1,300 held, 300 unlocked) | `tesSUCCESS` | `Valid`, agrees |
| V10 | AV converts 301 | `tecINSUFFICIENT_FUNDS` | predicts `tecINSUFFICIENT_FUNDS` |
| V11 | AV converts 300, exactly the unlocked part | `tesSUCCESS` | predicts `tesSUCCESS` |
| V12 | After the ballot closed, AV converts 400 | `tesSUCCESS` | predicts `tesSUCCESS` |

Plus the three fundings (`tesSUCCESS`, `Valid`). Before this change the engine said "unknown" for V7, V10, V11 and
V12.

**What the ledger showed.**
- After V6, AV's holding had `VoteLockedAmount` 1,000 and the ballot's ID.
- That ID was the one the drill computed (and bound the tally key's proof to). xrpld wrote the same ID on the token.
- At the end, AV held 600, and the lock fields were still there (1,000). The lock lapsed by time, not by any
  transaction.
- V7 to V11 ran within 20 s of the ballot opening, well inside its 300-second window. V12 waited 290 s for a validated
  ledger 10 s past `CloseTime`.

**Who made what.**
- Every signature and every lattice key and proof: our SDK.
- The ballot's proofs (the tally key's proof of possession; the vote's ciphertexts, commitments, range proof and linkage
  proofs): a test-only driver, [`ballot-proof-driver.c`](ballot-proof-driver.c).
  - It follows xrpld's own test helpers and calls the mpt-crypto library of xrpld's build.
  - It checks each proof with that library's verifier before handing it over. xrpld then accepted them (V5, V6).
  - Its secrets (the tally key, each option's randomness) never left its memory.
- The cast vote is 1,597 bytes (range proof 754, two linkage proofs of 192).

**What this does not show:**
- **A Convert sent before the vote is validated.** The engine judges from validated ledgers. It refuses
  `BallotCastVote` itself, so it does not know about a vote that is only in xrpld's open ledger. A Convert sent in that
  gap would be judged without the lock. (Update: since the ballots step the engine keeps such a vote in flight, and the
  voter's Convert is "unknown", naming the vote: [`ballots-drill-2026-12-17.md`](ballots-drill-2026-12-17.md), row
  B5.)
- **A ballot closing between two ledgers.** Within a ledger or two of `CloseTime`, the engine's clock (the last
  validated ledger) and xrpld's (the ledger being built) can disagree. The drill kept clear of that edge.
- **The other users of the balance function** (vaults, lending, clawback and the rest). The engine predicts no result
  for those types, so the lock changes nothing there.
- **Ballots with other option counts.** The drill used 2 options.

The expected results were written and saved in the engine (`docs/post-quantum/vote-lock-2026-12-17.md` §5) before the
run. The engine change was made red then green.
- Red: 17 of the 19 new test rows failed.
- Green: all rows pass. The full test suites pass: 2,590 with the post-quantum features, 2,429 without (unchanged).

## The data

- [`drill-transactions-2026-12-17-vote-lock.json`](drill-transactions-2026-12-17-vote-lock.json) and
  [`drill-ledgers-2026-12-17-vote-lock.json`](drill-ledgers-2026-12-17-vote-lock.json): every row, the engine's verdict
  and prediction, what the engine said before the change, the ballot and the lock as the ledger showed them. No seed or
  secret.
- [`three_drill.py`](three_drill.py) and [`three.sh`](three.sh), mode `vl`. `three_drill.py vl-table` prints the
  expected table; `smoke-vote-lock` checks the driver and the SDK's commands offline.
