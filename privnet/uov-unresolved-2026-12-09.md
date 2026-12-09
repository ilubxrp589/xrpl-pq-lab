# A validation before its manifest, counted from a later copy; the untrusted manifest tiers on live gossip (2026-12-09)

**What this is.** XRPLF's merge of rippled 3.5.0 into `xrplf/quantum` (@`ab285170bf`) brought two things our
validator engine did not do:
- **A validation whose validator reference (`F2`) names no key yet is parsed again when a copy of it arrives**
  (`a5c67f8`: `HashRouterFlags::UNRESOLVED`), because its manifest may have come in the meantime. Our live node
  remembered every message for up to 30 seconds *before* checking it, so a validation that arrived a moment before its
  validator's manifest was never counted, though its copies from other peers would have resolved.
- **Manifests of validators no list names are kept in two tiers** (rippled 3.5.0): a *probation* tier held locally
  (1,200), and a *live* tier (300) that a validator enters once it has signed a valid validation; with eviction,
  a 60-second update throttle and two new dispositions, `AcceptedProbation` and `UntrustedThrottled`. Our engine had
  only the older rule: at most 300 such validators, the 301st refused.

Both are now in the engine (branch `pq/algorithms`; its log is `docs/post-quantum/unresolved-and-tiers-2026-12-09.md`,
with xrpld's own tier tests ported case for case). This run checks them live: a private network of the code AlphaNet
runs, UOV validators, real transactions, and an engine listener that hears every validation **twice**, the first copy
before any manifest.

Everything ran on one build machine, on localhost, network ID 24199, with the shared build lock held for the whole
run. Nothing touched a public network. Times are UTC. The six transactions of each attempt are in the
[transaction log](../tx-log/README.md), with a screenshot of each.

## Results at a glance (the final run, 04:33)

| | Result |
|---|---|
| Network | three XRPLF `xrpld` validators of `xrplf/alphanet-uov-falcon` @`8b755aec22`, UOV signing keys, every validation and proposal naming its key by a 33-byte `F2`; formed in 45 s; QuantumUOV and OnChainManifests on |
| The listener's two paths | n1 heard at once, **its `TMManifests` held back**; n2 heard **12 s late**, its `TMManifests` (n2's whole cache) first. So every validation reaches the engine twice: from n1 before any manifest, from n2 after |
| Before the manifests | **12 validations** (ledgers 6 to 9, three validators each) and **12 proposals**: `Unsupported`, the reference unresolved, **handed back** to the duplicate filter, not counted. xrpld drops these too, uncharged |
| The manifests (12.0 s) | 3 of 3 stored: n1's and n2's `Accepted` (trusted), **n3's `AcceptedProbation`** (left untrusted on purpose) |
| The later copies | **12 of 12 validations parsed again, `Valid`, counted**; 12 of 12 proposals `Valid`; no message `Invalid` |
| The filter as it was (a shadow, same frames, same moments) | **0 of those 12 counted**: their copies were dropped as duplicates |
| The engine's tally (n1 and n2 trusted, quorum 2 of 2) | **33 ledgers at quorum, every one the network's validated ledger** (checked against n1); with the old filter **29**: ledgers 6 to 9 missing |
| Our transactions | 3 fundings and 3 `SetManifest` 253 ([`uov_onchain.py`](uov_onchain.py)), **6 of 6 `tesSUCCESS`**, in ledgers 7 and 8: **both reached quorum in the engine's tally only through the copies parsed again** (2 of 2; the old filter 0 of 2) |
| The tiers | n3's first valid validation (a copy parsed again, 14.3 s) **promoted its manifest from probation to live** (xrpld would relay it then, 46,847 bytes); at the end: 1 live, 0 in probation |
| Checks | the listener's 9 of 9; the script's tally-against-network check passed; exit 0 |
| Isolation | every socket, before and after: 127.0.0.1 only; no `xrpld` left running |

## Setup

As [`uov-learn-2026-12-08.md`](uov-learn-2026-12-08.md): XRPLF `xrpld` `xrplf/alphanet-uov-falcon` @`8b755aec22` (sha256
`e9f62ece…`, not rebuilt), the same three validator tokens (n1 a UOV master + UOV signing key, named by its `F2`; n2
Ed25519 + UOV; n3 secp256k1 + UOV), every validator on every node's `[validators]`, peer 15911–15913, admin RPC
15921–15923, all on 127.0.0.1, `[peer_private] 1`, `--quorum 2`, a brand-new network each run (QuantumUOV and
OnChainManifests voted into genesis, `[features] QuantumUOV`).

AlphaNet's code has neither of the two new rules: it has no tiers, and it needs no `UNRESOLVED` flag, because it checks
a validation before its duplicate filter (an unresolved one is never remembered). So the nodes here behave as before;
what is tested is the engine. The listener runs the engine's 3.5.0 tiers on this network (`--rules tiers`); under
AlphaNet's profile the engine otherwise keeps AlphaNet's 300 cap.

The listener: `examples/pq_unresolved_listen.rs` of `pq/algorithms` (feature `pq`), a debug build, run as

```sh
pq_unresolved_listen --now 127.0.0.1:15911 --late 127.0.0.1:15912 --delay 12 --network-id 24199 --algo uov \
  --trusted trusted.hex --rules tiers --secs 100 --out pq-unresolved-capture.json
```

- Both connections go through the engine's own handshake; it sends nothing but pongs (answered at once on both paths).
- Every frame of both paths goes, in the order it is due, through **the calls the engine's live node makes**: the
  duplicate filter (`SeenMessages::first_copy`), the checks that hand back what xrpld would parse again
  (`check_validation`, `after_proposal`), the manifest cache (`on_gossip`), the tiers (`on_valid_validation`), and the
  engine's tally of the masters in `trusted.hex` (n1 and n2). The filter is cleared every 30 s, as the live node clears
  it.
- Beside it, a **shadow filter** applies the old rule (nothing handed back) to the same frames at the same moments,
  with its own tally: what the engine counted before this change.

Script: [`uov-unresolved.sh`](uov-unresolved.sh) (R1 the network; R2 the listener, with `uov_onchain.py` started as soon
as it connected; R3 the engine's tally against n1's validated ledgers). Run with the shared lock held:

```sh
LOCK=<the shared lock file> bash ~/pq-work/privnet/with-lock.sh bash ~/pq-work/privnet/uov-unresolved.sh
```

## What happened, copy by copy

The twelve validations that came before the manifests (the final run; times from the listener's start):

| Ledger | Validator | First copy (n1) | Second copy (n2, 12 s late) | Old filter |
|---|---|---|---|---|
| 6 | n1 (trusted) | 2.07 s `Unsupported`, unresolved, handed back | 14.08 s `Valid`, counted | dropped |
| 6 | n2 (trusted) | 2.22 s, the same | 14.18 s `Valid`, counted | dropped |
| 6 | n3 (untrusted) | 2.31 s, the same | 14.32 s `Valid`; its manifest promoted to live | dropped |
| 7 (our A1-A3) | n1, n2, n3 | 5.27, 5.45, 5.45 s, the same | 17.27, 17.41, 17.45 s `Valid` | dropped |
| 8 (our B1-B3) | n1, n2, n3 | 8.09, 8.23, 8.33 s, the same | 20.10, 20.19, 20.35 s `Valid` | dropped |
| 9 | n1, n2, n3 | 11.08, 11.23, 11.32 s, the same | 23.08, 23.19, 23.32 s `Valid` | dropped |

From ledger 10 on, n1's copy came after the manifests and resolved at once; n2's copy was then a duplicate, as it
should be. The 12 proposals before the manifests went the same way (the first at 0.07 s, its copy `Valid` at 12.10 s).

The listener also counted 33 validations checked a second time because their second copy came after one of the
filter's 30-second clears: the live node does the same, and the tally keeps one vote per validator and ledger, so no
ledger was counted with more validators than are trusted.

## The two attempts

| Attempt | What happened |
|---|---|
| 1 (04:29) | the same results (12 before their manifests, 12 counted, 0 with the old filter, 33 ledgers against 29, ledgers 7 and 8 only through the re-parse, n3 promoted at 14.3 s), but the listener **failed one of its own checks**, "no validation counted twice" (33): it counted a copy checked again after a 30 s clear. That check was wrong, not the engine: it now fails only for two `Valid` checks between the same two clears, and a new check refuses any ledger counted with more validators than are trusted. Its six transactions are in the transaction log as `drill-2026-12-09-uov-unresolved-a1` |
| 2 (04:33) | the final run above: 9 of 9 checks, exit 0 |

The transaction IDs repeat across the attempts and the earlier runs of these keys: the same keys on a fresh network make
the same fundings, and a `SetManifest` envelope is canonical (one ID per manifest and fee). The transaction log counts
each submission as its own row.

## What we learned

- **The gap was real and costly in exactly the moment that matters.** A listener that hears the network's first
  validations before the manifests (a new node, a new validator, a key rotation) lost every one of them for up to
  30 s; here that was the first four ledgers, two of them holding our transactions.
- **AlphaNet's code and `xrplf/quantum` reach the same end differently**: AlphaNet's checks a validation before
  remembering it; `xrplf/quantum` (since 3.5.0) remembers first and flags the unresolved one. The engine follows each
  under its profile; for a proposal, both check before remembering.
- **An unlisted validator named by a reference always enters probation.** Before its manifest none of its validations
  can be checked, so nothing has recorded it as active when the manifest comes; its first valid validation after that
  promotes it.
- **A drill's own checks need the same care as the code.** Attempt 1's failure was a check that forgot the live node's
  30 s clear.

## Data

| File | What |
|---|---|
| [`pq-unresolved-capture-2026-12-09.json`](pq-unresolved-capture-2026-12-09.json) | the final run: every validation (each copy: path, time, what the filter and the check did; counted by the new and the old filter; the bytes of the twelve early ones), the early proposals, the gossip with each disposition, the tier events and the tiers at the end, each ledger with the new and old counts, the checks, and the tally against the network's ledgers |
| [`pq-unresolved-capture-2026-12-09-a1.json`](pq-unresolved-capture-2026-12-09-a1.json) | the same for attempt 1 |
| `drill-transactions-2026-12-09-uov-unresolved*.json` and their `drill-ledgers-…` | the transaction log's records: the final run's (no suffix) and attempt 1's (`-a1`) |
| [`logs/2026-12-09-uov-unresolved.log`](logs/2026-12-09-uov-unresolved.log), [`logs/2026-12-09-uov-unresolved-a1.log`](logs/2026-12-09-uov-unresolved-a1.log) | each attempt's console, home path replaced by `~` |

The engine's tests replay the same situation on the UOV network's recorded messages (`tests/pq_unresolved.rs`: 30
validations and 30 proposals before their manifests, then counted from later copies; the old filter counts none).
