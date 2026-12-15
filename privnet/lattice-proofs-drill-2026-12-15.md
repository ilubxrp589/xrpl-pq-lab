# Lether drill with genuine proofs, 2026-12-15: xrpld 5f17c29 and our engine, which now checks the proofs

**Result: 0 mismatches.** Lattice on: 94 of 94 as expected (1 documented). Lattice off: 10 of 10. ConfidentialTransfer
off: 10 of 10. Every proof row, genuine or forged, got the same answer from xrpld and our engine.

| | Lattice on (run 2) | Lattice off | ConfidentialTransfer off |
|---|---|---|---|
| Rows (with fundings and setup) | 94 | 10 | 10 |
| As expected, xrpld and engine | **94 of 94** | **10 of 10** | **10 of 10** |
| Proofs verified by the engine | 35, each `tesSUCCESS` exactly where xrpld applied the transaction and `tecBAD_PROOF` exactly where xrpld refused the proof | — | — |
| Engine's predicted result equal to xrpld's final result | 73 of 74, and D12 documented | — | — |
| **Mismatches** | **0** | **0** | **0** |

This follows [the first Lether drill](lattice-drill-2026-12-14.md), where our engine applied xrpld's rules but could
not check a proof. Two steps since:

**Step 3: our Rust proof verifier** (SDK test branch [`pq/lattice`](https://github.com/ilubxrp589/xrpl-sdk/tree/pq/lattice/crates/xrpl-lattice),
crate `halcyon-xrpl-lattice`, about 3,000 lines of Rust, no unsafe code, no C). It checks all five Lether proofs: an
issuer's key registration, Send, ConvertBack, Clawback and the refresh in MergeInbox.
- All 5 proofs XRPLF used on AlphaNet on 11 December verify; one byte changed anywhere, or a wrong context, and they
  fail. (AlphaNet holds no clawback or refresh proof yet.)
- Against XRPLF's C code (built on our build machine as a test reference only, never part of the SDK): 250 genuine
  proofs made by the C verify in ours, and 11,690 changed proofs and statements got the same verdict from both. Neither
  accepted any of them.
- Time per check on our build machine: 19–45 ms in Rust, 21–96 ms in the C.

**Step 4: the engine checks the proofs** (engine test branch [`pq/lattice`](https://github.com/ilubxrp589/xrpl-validator/tree/pq/lattice), doc `docs/post-quantum/lether-l4-2026-12-15.md`). Where the first drill said "proof not
verified", the engine now predicts `tesSUCCESS` or `tecBAD_PROOF`. XRPLF's 5 AlphaNet proofs are predicted
`tesSUCCESS` from the ledger state rebuilt from AlphaNet's metadata, and 32 forgeries of them `tecBAD_PROOF`. Engine
suites: feature `pq` 2,581 passed, 0 failed (2,580 before; +1, the forgeries test); default build 2,429 passed,
unchanged. The verifier is built only with feature `pq`: the default build does not contain it.

## The drill

Three private networks of three xrpld 5f17c29 validators (AlphaNet's code, built here), localhost only, network ID
24199, set up as in the first Lether drill. The proofs are genuine: made by XRPLF's own C prover (the Lether version
xrpld's build uses), through a small test-only driver, [`lattice-proof-driver.c`](lattice-proof-driver.c). Its
secrets (lattice keys, randomness, witnesses) lived only in its memory. The expected verdicts and predictions were
committed (engine `5f5221be`) before the first submission.

Rows on the lattice-on network:
- **Register the issuer key:** forgeries first (a flipped byte, the proof for the next sequence, the proof made under
  another transaction type, another key's proof), then the genuine one, then a second key (an issuer key is never
  replaced).
- **Convert with a holder key:** a flipped byte, another account's proof, the next sequence's proof; then genuine ones.
- **MergeInbox:** plain, and the refresh with a flipped byte, the next sequence's proof, a genuine one, and one made
  before an earlier merge (a stale version).
- **Send:** genuine; to an account with DepositAuth, without and then with preauthorization; a flipped byte, swapped
  parts, the next sequence's proof, a proof made for another destination, a stale version, more than the sender holds;
  to an account that preauthorizes a credential, without and with `CredentialIDs`.
- **The `ConfidentialAdds` counter:** 21 Converts take it to 23, where Convert, Send and ConvertBack stop, and a refresh
  starts it again.
- **ConvertBack:** a flipped byte, the proof of 10 used for 9, the next sequence's proof, more than the outstanding
  amount, genuine.
- **Clawback:** a flipped byte, the next sequence's proof, the proof made for another holder, genuine.
- **The confidential supply limit:** a Convert to exactly 2^32 − 1, one past it, and a ConvertBack of a balance near 2^32.

On the lattice-off and ConfidentialTransfer-off networks, the genuine register and Convert proofs were refused exactly
as the first drill's filler proofs were (`temMALFORMED`, `temDISABLED`).

**The documented row, D12:** a Send carrying `CredentialIDs`. The engine has not ported xrpld's credential checks, so it
predicts "unknown" there; xrpld applied it. Written down before the drill.

**Run 1 had one row not as expected, and the fault was in our table.** B5 asked for a ConvertBack of 1,000, more than
the issuance's confidential outstanding amount (471), so xrpld and the engine both stopped it, correctly, with
`tecINSUFFICIENT_FUNDS` before the proof. The table was corrected (engine `46ed4722`) before run 2, in which B5 reaches
its proof (`tecBAD_PROOF` in both). Run 1's records are kept.

**Verify time inside the engine's check:** median 24 ms (register) to 70 ms (Send); the first check of each kind in a
process takes up to 424 ms, while it builds its tables.

## The data and the scripts

- Lattice on: [`drill-transactions-2026-12-15-lattice-proofs.json`](drill-transactions-2026-12-15-lattice-proofs.json) ([ledgers](drill-ledgers-2026-12-15-lattice-proofs.json)); run 1: [`-run1`](drill-transactions-2026-12-15-lattice-proofs-run1.json) ([ledgers](drill-ledgers-2026-12-15-lattice-proofs-run1.json)).
- Lattice off: [`-off`](drill-transactions-2026-12-15-lattice-proofs-off.json) ([ledgers](drill-ledgers-2026-12-15-lattice-proofs-off.json)); ConfidentialTransfer off: [`-ct-off`](drill-transactions-2026-12-15-lattice-proofs-ct-off.json) ([ledgers](drill-ledgers-2026-12-15-lattice-proofs-ct-off.json)).
- [`three.sh`](three.sh) (modes `lp-on`, `lp-off`, `lp-ctoff`), [`three_drill.py`](three_drill.py) (`lp-table`, `smoke-lattice-proofs`, `--driver`) and [`lattice-proof-driver.c`](lattice-proof-driver.c) (source only, test-only).
- No record holds a seed, a private key or a lattice secret.

## What's left

- ~~Our Rust prover (step 5), and this drill again with our proofs~~: done the same day, [`lattice-ours-drill-2026-12-15.md`](lattice-ours-drill-2026-12-15.md).
- The engine's credential checks for `ConfidentialMPTSend` (D12), signing authority (as for every key), and the open
  ledger (the engine reads the last validated ledger).
