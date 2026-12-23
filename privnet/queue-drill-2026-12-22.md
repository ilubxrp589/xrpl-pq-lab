# Predictions while transactions wait in the queue (2026-12-22)

**Result: 150 of 150 tests as expected, a known limit of our engine among them.** Our engine predicts a confidential
transaction's result on top of the transactions still pending. The earlier drills ran on quiet networks. Here other accounts
kept the network over capacity, so xrpld's fee rose and transactions waited in its queue (`terQUEUED`).

**Which server.** Our own merge of XRPLF's public branches (`0.0.0-dev+25d0806`), not AlphaNet's build. One private network of
three validators on 127.0.0.1, lattice keys, throwaway accounts. The expected results were in the driver first.

**The load.** 60 accounts sent payments at the base fee without pause: 2,946 applied at once, 2,850 queued, the rest refused by
the queue or already used. In the samples taken every 4 s the queue held up to 74 transactions, and the open ledger asked up
to 5,439 drops where 10 is the base fee.

| Test, 30 of each | xrpld | Our engine's prediction |
|---|---|---|
| A Convert at its base fee | 18 queued, 12 applied at once; all 30 applied in the end | right, 30 of 30 |
| A Convert at twice the open ledger's fee | applied at once, 30 of 30 | right, 30 of 30 |
| A Convert, then a MergeInbox by the same account, both at the base fee | both queued, both applied in the end, 30 of 30 | right for both, 30 of 30 |
| A holder's Convert at the base fee, then the issuer's Clawback at a high fee | the Convert queued each time; the Clawback applied 19 times and was `tecBAD_PROOF` 11 times | `tecBAD_PROOF` every time: **right 11 times, wrong 19** |
| A Convert one drop under its base fee | `telINSUF_FEE_P`, 30 of 30 | held, never Valid |

**The known limit.** Our engine assumes pending transactions apply in the order they arrived. It does not see that xrpld has
queued one, so a better-paid transaction that overtakes it is predicted wrongly. We expected this and wrote it down first; a
fix would need the engine to know what xrpld's queue holds.

**A setting that did not do what we meant.** We set `maximum_txn_in_ledger = 40`, and the driver's text says at most 40
transactions fit a ledger. The server's own `fee` answer showed an expected size of 256 in most samples. The network was over
capacity all the same.

**One failed start, before any test:** the server refused our first queue setting. **Records:**
`drill-transactions-2026-12-22-queue.json`; driver `queue_drill.py`. No record holds a seed.
