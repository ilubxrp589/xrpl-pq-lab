# Potential bug: a ConfidentialVoting ballot of 3 to 8 options can be created, but no vote on it appears to be accepted

**Summary.** In xrpld 5f17c29 (the code AlphaNet runs), `BallotCreate` accepts 2 to 8 options, but every
`BallotCastVote` on a ballot of 3 or more options seems to end `tecBAD_PROOF`, even a correctly built one. The vote's
range proof covers one commitment per option. mpt-crypto's verifier, which xrpld calls, accepts only 1 or 2
commitments. So it looks as if only 2-option ballots can be voted on. We may be missing an intended restriction; this
is a question, not a claim.

| | |
|---|---|
| xrpld | XRPLF/rippled `5f17c293ab` (AlphaNet's build `3.5.0-alphanet.3+5f17c29`), `ConfidentialVoting` enabled |
| Library | XRPLF/mpt-crypto `1.0.2` (pinned in `conanfile.py:133`) |
| Seen on | a private network of three xrpld 5f17c29 validators on one machine, with AlphaNet's enabled amendments, 2026-12-17 |
| Status | reproduced live; the code path read in both repositories |

## What we observed

One MPT issuance per ballot (a token has one open ballot at a time); the voter holds 1,000 of each. A token ballot
with 2, 3, 4 and 8 options, then a vote of all 1,000 on option 0 of each:

| Options | `BallotCreate` | `BallotCastVote` | Transaction (vote) |
|---|---|---|---|
| 2 (control) | `tesSUCCESS` | `tesSUCCESS`: 1,000 locked, one vote counted | `B7F94D49233AA28510CB328FA5656F9AB55E159348B4DA751BC8ADC565BF446C` |
| 3 | `tesSUCCESS` | `tecBAD_PROOF` ("Proof cannot be verified") | `6CD82FAE3697ED83D428651EFFB9D541C9DCF552364F6452394E9F8A4DD28887` |
| 4 | `tesSUCCESS` | `tecBAD_PROOF` | `6D959B195E89BC79278416F35BD0A02C26266A78F9ED21E6CE7ECC71E6F0D1D7` |
| 8 | `tesSUCCESS` | `tecBAD_PROOF` | `561077FE718E508887EBB695C4555D05AB4A9E740B36359C7C1C7633CFBC7D3C` |

Each refused vote is final in a validated ledger with its fee claimed; the ballot's vote count stays unset and
nothing is locked.

The 4-option vote was built as xrpld's own test helper `makeBallotCast` builds one (`src/test/jtx/Ballot.h:87-118`),
and mpt-crypto's lower-level verifier (`secp256k1_bulletproof_verify_agg`) accepted its range proof before we sent it.
For 3 and 8 options the helper's prover call itself fails, so we sent the nearest proof it can make (padded to 4, or
two proofs of 4); those cannot be right by construction, and we list them only to show that the outcome is the same.

## Where in the code

- `BallotCreate` allows `kMinBallotOptions` 2 to `kMaxBallotOptions` 8 (`src/libxrpl/tx/transactors/voting/BallotCreate.cpp:33-34`, `:69`).
- `BallotCastVote::preclaim` passes one commitment per option to `verifyBallotRangeProof` (`BallotCastVote.cpp:269-276`),
  which calls `mpt_verify_aggregated_bulletproof` with that count (`src/libxrpl/protocol/ConfidentialTransfer.cpp:752-773`).
- mpt-crypto `src/utility/mpt_utility.cpp:948-952` returns -1 unless the count is 1 or 2. Its comment explains this
  is deliberate for today's uses (ConvertBack, Send) and says to extend the check when a new use case appears. The
  prover (`mpt_get_bulletproof_agg`, `:150-156`) has the same check.
- Underneath, `secp256k1_bulletproof_prove_agg`/`_verify_agg` take a power of two up to 4 values, so 3 and 5 to 8
  options would also need padding or more than one proof.
- XRPLF's tests (`src/test/app/ConfidentialVoting_test.cpp`) apply votes on 2-option ballots only.

The same check is in mpt-crypto 1.0.5, 1.1.0-rc1 and `main` today. The `alphanet` branch's head (`a867de5e66`) holds the
same code as 5f17c29: it only records how that build was composed.

## Our question

Should a ballot of more than 2 options be votable today? If yes, the verifier (and a vote's proof) would need to
cover 3 to 8 values; if not, `BallotCreate` could refuse them, so that a voter does not pay a fee for a vote that
cannot count. We have not run XRPLF's unit tests (our build has tests off) and did not try a fix.

## How to reproduce

Our drill (mode `bo` of [`privnet/three.sh`](../privnet/three.sh)) and its write-up:
[`privnet/ballot-options-drill-2026-12-17.md`](../privnet/ballot-options-drill-2026-12-17.md). The proofs come from a
test-only driver, [`privnet/ballot-proof-driver.c`](../privnet/ballot-proof-driver.c) (command `X`), which follows
`Ballot.h` and links mpt-crypto from xrpld's own build. Records:
[`drill-transactions-2026-12-17-ballot-options.json`](../privnet/drill-transactions-2026-12-17-ballot-options.json).
