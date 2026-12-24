# Potential bug: an issuer who claws back more of a token than a voter has free appears to get `tecINVARIANT_FAILED`

**Summary.** With `ConfidentialVoting`, the tokens somebody voted with are locked until the ballot closes. `Clawback` respects the lock: it takes
at most what is free. The check that runs after every clawback does not know the lock: it expects at most what is *held*. When the amount asked for is more than the free
part, the two differ, and the transaction ends `tecINVARIANT_FAILED`, takes the fee and claws back nothing. We may be missing an intended rule; this is a question, not a claim.

| | |
|---|---|
| Branch | XRPLF/rippled `xrplf/confidential-voting` @`e5b2505728`, its head on 24 December 2026; the same lines are in `alphanet` |
| Needs | `ConfidentialVoting`, and `MPTokensV2`, without which the check only writes to the log. AlphaNet has both on |
| Seen on | one server alone (`--standalone`), 127.0.0.1 only, our own merge of XRPLF's public branches with AlphaNet's amendments. Not AlphaNet itself, where we sent nothing |
| To run it | [`../privnet/vote_drill.py`](../privnet/vote_drill.py), which begins with this scene |

## What happens

A holder votes with everything it has, then gets 500 more. The ballot is open. The issuer claws back, one transaction after the other:

| Asked for | Free | Result |
|---|---|---|
| 700 | 500 | `tecINVARIANT_FAILED` |
| all it holds, or more | 500 | `tecINVARIANT_FAILED` |
| 200 | 500 | `tesSUCCESS` |
| 300 | 300 | `tesSUCCESS` |
| 1 | 0 | `tecINSUFFICIENT_FUNDS` |

The same in each of three runs, with a holder of 1 and with one of 2^40.

## Where it seems to come from

`Clawback.cpp` takes `std::min(spendableAmount, clawAmount)`, and `spendableAmount` comes from `accountHolds`, which leaves out what a vote has locked (`activeVoteLock`, `TokenHelpers.cpp`).
The invariant (`ValidClawback`, `InvariantCheck.cpp`) compares with the whole balance:

```cpp
if (after > before || (before - after) != std::min(before, clawAmount))
```

## Why it may matter

An issuer who asks for "everything", as one does in an emergency, gets nothing until the ballot closes, and a code that is meant for the impossible. No tokens are lost.

## What might help

Only a thought: let the check allow for the lock as `accountHolds` does, or let the clawback take locked tokens too, if an issuer's claim is meant to stand above a vote.

## Is this expected?

If it is meant to be so, or already known, please tell us, and we will say so here.
