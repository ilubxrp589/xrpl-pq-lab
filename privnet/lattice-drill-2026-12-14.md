# Lether drill, 2026-12-14: confidential MPT rules without proofs, xrpld 5f17c29 and our engine

**Update, 15 December:** our Rust proof verifier exists and the engine now checks the proofs; drilled with genuine proofs in [`lattice-proofs-drill-2026-12-15.md`](lattice-proofs-drill-2026-12-15.md).

**Result: 0 mismatches.** Three private networks, 59 rows each: 59 of 59 as expected on every one.

| | Lattice on | Lattice off (EC rules) | ConfidentialTransfer off |
|---|---|---|---|
| Rows | 59 | 59 | 59 |
| As expected, xrpld and engine | **59 of 59** | **59 of 59** | **59 of 59** |
| The engine's predicted result as expected | 55 of 55 | 55 of 55 | 55 of 55 |
| Predicted `tec` code equal to xrpld's final result | 11 of 11 | none named | none named |
| Documented differences | 1 (I1, below) | 0 | 0 |
| **Mismatches** | **0** | **0** | **0** |

**What this is.** XRPLF ported Lether, lattice-based confidential MPT payments that a quantum computer cannot break,
into xrpld as the amendment `ConfidentialTransferLattice`. It is enabled on AlphaNet. It reuses XLS-96's
`ConfidentialMPT*` transactions with different field shapes, sizes (an 8,800-byte key, a 10,208-byte ciphertext,
proofs up to 49,152 bytes) and fees (35× the base fee for a transaction with a proof). Our engine (the validator's
mempool judge; test branch [`pq/lattice`](https://github.com/ilubxrp589/xrpl-validator/tree/pq/lattice)) knew none of its rules: it judged each confidential transaction by its type
and signature alone, and its field list lacked `ConfidentialAdds`, the one field the lattice adds to ledger entries.
This is step 2 of our Rust port: the engine now applies xrpld's rules for these
transactions, lattice on and off, everything **except checking the proofs** (that comes with our Rust proof
verifier, a later step). The rules, cited line by line, are in the engine's `docs/post-quantum/lether-l2-2026-12-14.md`.

**Before the change, the engine said `Valid` to 80 of 163 test transactions that xrpld refuses or holds**
(`tests/mempool_lattice.rs`, written first): wrong sizes, a coefficient not below q, a fee short of the 10× or 35×
floor, a missing proof, the issuer converting, and so on. On the other 83 rows its verdict was right, but 80 of them
lacked the predicted result the new rows also check. After the change: 0 of 163 differ. XRPLF's 13 AlphaNet
transactions it already judged `Valid`, as AlphaNet applied them; it now also predicts the result of the 7
confidential ones as far as it can without a proof check (the two plain merges `tesSUCCESS`; the five with a proof
"proof not verified"), and each of the 13 re-encodes to its recorded hash. Engine suites: feature `pq` 2,580 passed, 0 failed, 7 ignored (2,567 before, +13
new tests); default build 2,429 passed, 0 failed, 6 ignored, unchanged.

**How.** Three private networks of three xrpld 5f17c29 validators (AlphaNet's code, built here), localhost only,
network ID 24199:

| Network | Enabled at genesis | Vetoed |
|---|---|---|
| Lattice on (`lt-on`) | MPTokensV1, Credentials, ConfidentialTransfer, ConfidentialTransferLattice | — |
| Lattice off (`lt-off`) | MPTokensV1, Credentials, ConfidentialTransfer | ConfidentialTransferLattice |
| ConfidentialTransfer off (`ct-off`) | MPTokensV1, Credentials | ConfidentialTransfer, ConfidentialTransferLattice |

Every transaction went to the engine's mempool check first, then to xrpld. The expected verdicts, and the engine's
expected prediction of each row's final result, were committed (engine `1b6f3688`) before the first submission.

**Rows** (the same 59 on each network): issuances and holders set up; `ConfidentialAdds` slipped into a signed
transaction; the key-rotation types; Convert, MergeInbox (plain and refresh), ConvertBack, Send, Clawback and
IssuanceSet in the lattice form and the EC form, each with the wrong sizes, a coefficient not below q, a proof one
byte too long, a point off the curve, a fee one drop too low, a missing or extra field, a missing account or issuance,
and a destination that requires a tag.

**No secret and no genuine proof is in any row.** Lattice fields are filler bytes of the right length; proofs are
filler. So with the lattice on, xrpld stops every confidential row at the first state check that needs a registered
issuer key, or refuses the proof:

- **I1 (documented, written before the drill):** an issuer key registered with a filler proof. xrpld applies it as
  `tecBAD_PROOF` (fee taken); the engine says `Valid` and predicts "proof not verified". The engine checks no proof yet.
- Not reachable on a network without genuine proofs: Send's DepositAuth rule, the `ConfidentialAdds` counter, the
  confidential-supply limit, `tecDUPLICATE` and the decode checks of stored keys and balances. The engine's unit tests
  and the replay of XRPLF's AlphaNet drill cover them; the drill reaches them once our Rust prover exists.

**Step 1, the same day: our SDK** (test branch [`pq/lattice`](https://github.com/ilubxrp589/xrpl-sdk/tree/pq/lattice)). It now reads and writes these
transactions: AlphaNet's current field list (`server_definitions` 42FEACC3, with `ConfidentialAdds`), typed models
for the six lattice transaction shapes with xrpld's preflight checks, the 10× and 35× fees in autofill, and the first
part of our Rust port of the lattice maths: the wire forms, the five context hashes, keys, encryption and decryption.
Checks: all 13 of XRPLF's AlphaNet transactions re-encode to their recorded hashes, and the 7 confidential ones parse
and pass; keys and encryption agree byte for byte with Lether's published demo data, and with XRPLF's C code (built
only as a test reference, never shipped) on 1,000 random keys and 1,000 random encryptions. SDK suites: default
1,641 → 1,675 passed, all features 2,047 → 2,096, 0 failed; every existing test binary unchanged.

**Two corrections to our own plan**, found on the way: `ConfidentialMPTKeyRotation` is not supported at 5f17c29, so
no network can enable it (its two types are `temDISABLED` everywhere); and with ConfidentialTransfer off, an
IssuanceSet carrying a proof is `temDISABLED`, not `temMALFORMED` as the plan said.

## The data and the scripts

- [`drill-transactions-2026-12-14-lattice-on.json`](drill-transactions-2026-12-14-lattice-on.json), [`-lattice-off.json`](drill-transactions-2026-12-14-lattice-off.json), [`-lattice-ct-off.json`](drill-transactions-2026-12-14-lattice-ct-off.json), with their ledgers ([`on`](drill-ledgers-2026-12-14-lattice-on.json), [`off`](drill-ledgers-2026-12-14-lattice-off.json), [`ct-off`](drill-ledgers-2026-12-14-lattice-ct-off.json)).
- [`three.sh`](three.sh) (modes `lt-on`, `lt-off`, `ct-off`) and [`three_drill.py`](three_drill.py) (the row table `lt-table`, `smoke-lattice`, and the check of the engine's prediction on every row).
- No record holds a seed or a private key.

## What's left

- **Our Rust proof verifier** (the next step): the five proofs, byte-exact with XRPLF's, so the engine names
  `tesSUCCESS` or `tecBAD_PROOF` instead of "proof not verified".
- **Our Rust prover**, to make genuine proofs, then a drill of the rows a private network cannot reach today.
- The state the engine reads is the last validated ledger, not xrpld's open ledger, so a prediction can differ for a
  transaction queued behind another; signing authority stays unchecked, as for every key (both documented).
