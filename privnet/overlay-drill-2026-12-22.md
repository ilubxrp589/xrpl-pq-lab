# The overlay of pending transactions, drilled (2026-12-22)

**Result: 71 of 75 rows as expected, and no engine error among the other 4.** Our engine predicts a confidential
transaction's result on top of the transactions still waiting for a ledger. We compared its predictions, and the ledger
entries it computes, with a real xrpld's open ledger and with the metadata of its validated ledgers. One of the 4 is a
mistake in our table; the other 3 are the closed ledger applying two accounts' transactions in another order than they
arrived.

**Which server.** Our own merge of XRPLF's public branches (`0.0.0-dev+25d0806`, `server_definitions` `2E6A6538…4065`),
not AlphaNet's build. Private networks, three validators each, every socket on 127.0.0.1; nothing was sent to AlphaNet.
AlphaNet's enabled amendments, and ConfidentialMPTMigration.

| Network | What | Rows | As expected | Fields against the open ledger | Against the metadata |
|---|---|---|---|---|---|
| R | the 39 rows of the 2026-12-15 drill again; N1-N5, N8-N10 | 55 | 53 | 321, 0 differ | 144, 0 differ |
| X | added after R: N8 and N2 again; a refresh, ConvertBack, Clawback | 16 | 14 | 174, 0 differ | 72, 7 differ (one pair, order) |
| M | N6, N7: a balance moved from elliptic curves to lattices and spent, four transactions pending together | 4 | 4 | 120, 0 differ | 27, 0 differ |

## The four rows not as expected

| Row | Expected | xrpld | Our engine | Why |
|---|---|---|---|---|
| N8a: the issuer pays SA the token | tesSUCCESS | tecNO_PERMISSION | Valid, no prediction | our table's mistake: SA has DepositAuth and had not preauthorized the issuer |
| N2: a Send after the destination withdrew its preauthorization | tecNO_PERMISSION | open ledger tecNO_PERMISSION; final tesSUCCESS | tecNO_PERMISSION | the closed ledger took the Send first (0 and 1 in ledger 46, read from the three nodes' databases: record R holds no order inside a ledger) |
| XCa: a Clawback, then the holder's Convert | tesSUCCESS | open ledger tesSUCCESS; final tecBAD_PROOF (transaction 1 of ledger 41) | tesSUCCESS | the closed ledger took the Convert first (transaction 0) |
| XC: that Convert | entries as the overlay held them | applied; 7 fields differ from the overlay's | tesSUCCESS | the same order; right after the submission all 18 equaled the open ledger's |

## What it means

- The three dependent Sends that were `Unknown` on 2026-12-15 (L1b, L2b, L3b) are now predicted as xrpld's open ledger
  predicts them.
- On 21 of 26 second rows the engine's answer is the one it gives on xrpld's own open ledger. On the other 5 it holds or
  says `Unknown`, as designed. The validated ledger alone gives another answer on 22 of the 26.
- An open ledger does not promise the final result when two accounts' transactions depend on each other. In 3 of 26 pairs
  the closed ledger's order was the other one.

The receipt of N6 is genuine, but of our build of XRPLF's guest: that network's server and checker verify our image ID.
It took 7,736 s to make on 12 threads.

**Not measured:** AlphaNet's own build, a receipt of XRPLF's own guest, other traffic around the pairs, the queue and an
escalated fee.

**Three failed starts, before any row.** M was stopped three times: once by a fault in the driver's setup, twice because
an old database had not been moved away. **Records:** `drill-transactions-2026-12-22-overlay-{r,x,m}.json`; driver
`overlay_drill.py` (it imports `keymoves_drill.py`). No record holds a seed.
