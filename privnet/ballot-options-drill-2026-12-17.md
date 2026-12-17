# Ballots of 3 to 8 options, 2026-12-17

**Result: in xrpld 5f17c29, a ballot of 3 to 8 options can be created, but no vote on it is applied. A vote on 2
options applied. Votes on 3, 4 and 8 options were each answered `tecBAD_PROOF`. That includes a 4-option vote built
exactly as xrpld's own test helper builds one. 22 of 22 rows as we expected.**

A ConfidentialVoting ballot may have 2 to 8 options. In the [ballots drill](ballots-drill-2026-12-17.md), our test
driver could make a vote's range proof for 2 options but not for 4. This drill asks whether that was our driver or
xrpld.

## What we found in the code

- **xrpld** checks a vote's range proof by passing one commitment per option, with no padding, to mpt-crypto's
  `mpt_verify_aggregated_bulletproof` (`BallotCastVote.cpp:269-276`, `ConfidentialTransfer.cpp:752-773`).
- **mpt-crypto 1.0.2** (the version xrpld 5f17c29 builds with): that function accepts only 1 or 2 commitments. Its
  comment says today's protocols call it only with 1 (ConvertBack) or 2 (Send) (`mpt_utility.cpp:948-952`). The
  library's own lower-level prover and verifier accept 1, 2 or 4.
- **xrpld's test helper** (`src/test/jtx/Ballot.h`, `makeBallotCast`) makes the range proof with the lower-level
  prover. So it makes one for 2 or 4 options and fails for 3, 5, 6, 7 or 8.
- **XRPLF's tests** vote only on 2-option ballots. Their one 4-option vote is sent to a 2-option ballot and refused for
  that, before the proof is checked.
- We did not run XRPLF's test suite. Our xrpld build has its tests switched off, and the suite has no 3+ option vote to
  run anyway.

## Isolated first

The test driver ([`ballot-proof-driver.c`](ballot-proof-driver.c), new `X` command) builds a vote of n options the way
the helper does. It then checks the range proof twice: the way xrpld calls the verifier, and with the library's own
verifier.

| Options | Range proof | The library's own verifier | The call xrpld makes |
|---|---|---|---|
| 2 | made (754 bytes) | accepts | accepts |
| 3 | not made for 3; padded to 4 (820 bytes) | accepts | refuses |
| 4 | made, as the helper makes it (820 bytes) | accepts | refuses |
| 8 | not made for 8; two 4-value proofs (1,640 bytes) | accepts | refuses |

So the failure in the ballots drill was this limit, not our driver.

## The rows

Three classic validators of xrpld 5f17c29 with AlphaNet's 78 amendments (as in the ballots drill). An issuer (SI) and
a voter (AV), both secp256k1. One token per ballot, since a token can have only one open ballot. AV holds 1,000 of each.

| Rows | What | xrpld | Our engine |
|---|---|---|---|
| S1-S12 | Four tokens; AV authorized and paid 1,000 of each | `tesSUCCESS` | `Valid`, agrees |
| C2, C3, C4, C8 | A ballot of 2, 3, 4 and 8 options | `tesSUCCESS` (each with that many tally entries) | "unknown" at the Schnorr proof |
| V2 | AV votes 1,000 on option 0 of 2 (the control) | `tesSUCCESS`: 1,000 locked, 1 vote counted | "unknown" at the range proof |
| V3 | The same on 3 options | `tecBAD_PROOF` | "unknown" at the range proof |
| V4 | The same on 4 options, built exactly as xrpld's helper builds it | `tecBAD_PROOF` | "unknown" at the range proof |
| V8 | The same on 8 options | `tecBAD_PROOF` | "unknown" at the range proof |

Plus the two fundings. xrpld's answer to V3, V4 and V8: `tecBAD_PROOF`, code 199, "Proof cannot be verified". The fee
was taken and no vote counted. The engine does not verify these proofs, so "unknown" is its answer for every vote; it
agreed with xrpld on everything it checks.

**Who made what.**
- Every signature: our SDK.
- The ballots' proofs: the test-only driver, on the mpt-crypto library of xrpld's build. Before each vote went out, it
  checked the range proof both ways, as in the table above. Its secrets (the tally key, each option's randomness) never
  left its memory.

**What this does not show:**
- **Why the limit is there.** The library comment suggests the wrapper was written for two uses (ConvertBack and
  Send). Ballots may need it widened, or xrpld may need to split or pad the proof.
- **Ballots by domain (credential mode).** They go through the same range-proof check; we used token ballots.
- **Other option counts.** We drilled 3, 4 and 8. From the code, 5 to 7 end the same way.

The expected results were written and saved in the engine (`docs/post-quantum/ballots-2026-12-17.md` §7) before the
run. The engine itself did not change.

## The data

- [`drill-transactions-2026-12-17-ballot-options.json`](drill-transactions-2026-12-17-ballot-options.json) and
  [`drill-ledgers-2026-12-17-ballot-options.json`](drill-ledgers-2026-12-17-ballot-options.json): every row; for each
  vote, how its range proof was made and both verifier answers; the ballots as the ledger showed them. No seed or
  secret.
- [`three_drill.py`](three_drill.py) and [`three.sh`](three.sh), mode `bo`. `three_drill.py bo-table` prints the
  expected table.
