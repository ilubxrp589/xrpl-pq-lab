# Validator-list publisher keys of every type, 2026-12-17

**Result: 43 of 43 list documents judged as expected, and our engine agreed with xrpld on all 43.**

A validator list tells a server which validators to trust; its publisher signs it. XRPLF's "Every place a key signs"
table says publisher keys ran for secp256k1, Ed25519, ML-DSA-44, Falcon-512, SHRINCS and UOV. Our engine had checked
AlphaNet's real lists (a Falcon-512 publisher, later SHRINCS) but never an ML-DSA-44 or UOV publisher. Here every list
was signed by our SDK (`pq_referee vl-sign`, new), read by xrpld 5f17c29 (AlphaNet's code) from a file, and judged by
our engine (`pq_vl_check`, new) in the same way.

## What xrpld 5f17c29 accepts as a publisher key (from its code, confirmed by the drill)

- **When it loads its configuration:** secp256k1, Ed25519, ML-DSA-44, Falcon-512, SHRINCS, SLH-DSA and a UOV reference.
  An ML-DSA-65 or P-256 publisher key is refused, and the refusal stops the server: our ML-DSA-65 node exited with
  "Invalid validator list publisher key". Our SDK also refuses to sign an ML-DSA-65 list unless told to.
- **When it applies a list**, under the amendments of its validated ledger: the publisher's manifest must fit a size
  bound (358 bytes with no key-type amendment, up to 96,000 with `QuantumUOV`), and each key's own amendment must be
  on. A UOV list is kept until `QuantumUOV` is on.

## The drill

Three secp256k1 validators on localhost with AlphaNet's 78 amendments, and four servers that only read lists. Seven
publisher key types (XRPLF's six plus SLH-DSA), each with a genuine list and four forgeries.

| | Genuine | Flipped byte | Wrong publisher | Stale sequence (9 after 10) | Expired |
|---|---|---|---|---|---|
| AlphaNet's amendments (7 types) | 7 accepted | 7 invalid | 7 untrusted | 7 stale | 7 expired |
| No key-type amendments | secp256k1 and Ed25519 accepted; ML-DSA-44, Falcon-512, SHRINCS, SLH-DSA invalid; UOV kept by xrpld, invalid in the engine | | | | |

The server reading the genuine lists trusted the three validators from the lists alone, reached `full` and validated
ledgers. With no key-type amendments the verdicts agree but the reasons differ: xrpld says the manifest exceeds its
size bound, our engine says the master signature is invalid.

| Publisher key | Its manifest | The list document |
|---|---|---|
| ML-DSA-44 | 7,482 bytes | 17,960 bytes |
| Falcon-512 | 3,144 bytes | 7,838 bytes |
| SHRINCS | 11,668 bytes | 27,732 bytes |
| SLH-DSA | 15,794 bytes | 37,358 bytes |
| UOV | 93,474 bytes | 125,488 bytes |

Not drilled: three small differences the engine's code shows on reading (an optional pinned key, the `public_key`
field, a list with an equal sequence). Our expected section said "49 documents" where its own parts add up to 43; it
was corrected in the results, with no verdict changed. The expected verdicts were committed in the engine before the
run.

## The data

- [`drill-lists-2026-12-17-publisher-keys.json`](drill-lists-2026-12-17-publisher-keys.json): every verdict, xrpld's and the engine's.
- [`publisher-lists-2026-12-17/`](publisher-lists-2026-12-17/): the 36 list documents and the plan. They hold public keys and signatures only; the publisher seeds were never written.
- [`publisher_drill.py`](publisher_drill.py) and [`three.sh`](three.sh), mode `pl`.
