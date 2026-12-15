# Lether drill with our own proofs, 2026-12-15: our Rust prover, xrpld 5f17c29 and our engine

**Result: 0 mismatches.** Lattice on: 112 of 112 as expected (1 documented). Lattice off: 10 of 10.
ConfidentialTransfer off: 10 of 10. Every proof in this drill was made by our SDK's Rust prover.

| | Lattice on | Lattice off | ConfidentialTransfer off |
|---|---|---|---|
| Rows (with fundings and setup) | 112 | 10 | 10 |
| As expected, xrpld and engine | **112 of 112** | **10 of 10** | **10 of 10** |
| Transactions with our proofs that xrpld applied | 23 (8 register, 3 refresh, 6 Send, 4 ConvertBack, 2 Clawback) | — | — |
| Forged or wrong-context proofs, refused with `tecBAD_PROOF` | 23 of 23 | — | — |
| The engine's own proof checks, same verdict as xrpld | 45 of 45 | — | — |
| Documented differences | 1 (D12, as before) | 0 | 0 |
| **Mismatches** | **0** | **0** | **0** |

This is step 6, the last of our Lether port. [Step 4's drill](lattice-proofs-drill-2026-12-15.md) used proofs made by
XRPLF's own C prover; this one repeats its rows with proofs made by our SDK's Rust prover (step 5, test branch
[`pq/lattice`](https://github.com/ilubxrp589/xrpl-sdk/tree/pq/lattice/crates/xrpl-lattice)), and adds rows only a
prover of our own could make.

**Step 5, our Rust prover.** It makes all five Lether proofs (an issuer's key registration, Send, ConvertBack,
Clawback and the refresh in MergeInbox), with what each transaction carries beside its proof. In our tests, 2,000 proofs
of each relation (random and edge cases), all 10,000 accepted by our verifier and by XRPLF's C verifier, the one xrpld
calls. It draws fresh random signs every round, rejects every masked value as the papers define it, keeps nothing
between proofs, checks the witness before proving (an amount above the balance is refused, not proved), bounds every
loop, wipes its secrets and keeps them out of timing; the audit is in the crate's `UPSTREAM.md`. While porting it we
traced XRPLF's prover and wrote up what we found as a question:
[`findings/2026-12-15-lether-prover-signs-and-rejection.md`](../findings/2026-12-15-lether-prover-signs-and-rejection.md).

**Step 6, the drill commands.** Our SDK's test tool `pq_referee` gained `lattice-*` commands (keygen, issuer-key,
convert, merge, refresh, send, convert-back, clawback): each reads the ledger entries it needs, builds the statement
and context as xrpld does, proves, fills the fee, checks the transaction and signs it. The lattice keys' seeds came
from the operating system's random source, stayed in the drill's memory and reached the tool on its standard input;
nothing secret was written to a file, a log or a record.

## The drill

Three private networks of three xrpld 5f17c29 validators (AlphaNet's code, built here), localhost only, network ID
24199, as in step 4. The engine's checker is step 4's, unchanged. The expected verdicts and predictions were
committed (engine `070c0a7f`) before the first submission.

- **Step 4's rows, again, with our proofs:** registering keys, Converts, plain and refresh merges, Sends (with
  DepositAuth, preauthorization and credentials), the `ConfidentialAdds` counter to 23, ConvertBacks, Clawbacks and
  the supply limit, each genuine row and each forgery (a flipped byte, the next sequence's proof, another transaction
  type's, another account's or another destination's, swapped parts, a stale version).
- **Edge rows only our prover makes:** amounts of 0, 1 and 2^32 − 1, the whole balance, a refresh of a balance of
  2^32 − 1, a clawback of 4,294,967,294, and a refresh at `ConfidentialAdds` 23. All 14 applied.
- **Over-spends:** asked for a proof of more than the balance (D10, B5), our prover refused to make one; the rows were
  submitted with a smaller amount's proof and refused as expected.
- **Lattice off and ConfidentialTransfer off:** our register and Convert proofs were refused exactly as before
  (`temMALFORMED`, `temDISABLED`).

**The documented row, D12**, as in step 4: a Send carrying `CredentialIDs`; xrpld applied it, the engine predicts
"unknown" because it has not ported xrpld's credential checks.

**Prover time** (53 proofs, median, on our build machine): register 86 ms, refresh 129 ms, Send 136 ms, ConvertBack
109 ms, Clawback 100 ms; the slowest single proof 423 ms (a ConvertBack that took 104 rejection rounds). Proofs are
25.4 to 40.1 KB.

**SDK suites** before and after the commands: identical (workspace 1,710 passed, all features 2,131, 0 failed); the
tool's own tests 5 → 8 with `lattice`.

## The data and the scripts

- Lattice on: [`drill-transactions-2026-12-15-lattice-ours.json`](drill-transactions-2026-12-15-lattice-ours.json) ([ledgers](drill-ledgers-2026-12-15-lattice-ours.json)); lattice off: [`-off`](drill-transactions-2026-12-15-lattice-ours-off.json) ([ledgers](drill-ledgers-2026-12-15-lattice-ours-off.json)); ConfidentialTransfer off: [`-ct-off`](drill-transactions-2026-12-15-lattice-ours-ct-off.json) ([ledgers](drill-ledgers-2026-12-15-lattice-ours-ct-off.json)).
- [`three.sh`](three.sh) (modes `lo-on`, `lo-off`, `lo-ctoff`) and [`three_drill.py`](three_drill.py) (`lo-table`, `smoke-lattice-ours`).
- No record holds a seed, a private key or a lattice secret.

## What's left

- ~~The engine's credential checks for `ConfidentialMPTSend` (D12)~~: done the same day, [`lattice-credentials-drill-2026-12-15.md`](lattice-credentials-drill-2026-12-15.md). Signing authority (as for every key), and the open
  ledger (the engine reads the last validated ledger).
- Our own transactions on AlphaNet itself: not done; that would be public traffic.
