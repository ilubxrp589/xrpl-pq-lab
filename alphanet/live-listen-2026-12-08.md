# Our engine listens to XRPLF's AlphaNet: six Falcon-512 validators, 45 minutes, read-only (2026-12-08)

**What this is.** XRPLF's public AlphaNet test network (network ID 24100) runs the post-quantum branch of `xrpld`; its six validators sign every proposal and validation with **Falcon-512** keys, and its validator list is signed with Falcon-512 too. Our validator engine learned Falcon-512 today on its test branch `pq/algorithms` (feature `pq`; `docs/post-quantum/falcon-2026-12-08.md`) and had checked it against a private network of XRPLF validators. This run is the check against the real network: the engine's own peer code joins AlphaNet as a **listen-only peer**, checks every proposal and validation with the engine's own code, counts the six trusted validators' validations in the engine's own tally against AlphaNet's published validator list, and every ledger it calls validated is held against AlphaNet's public RPC. James approved connecting to AlphaNet as a listen-only peer.

**Strictly listen-only.** One outbound connection; the listener answers the hub's pings and sends nothing else: no transaction, proposal, validation, ledger request or relay. It asked the hub to keep it out of its public `/crawl` answer (`Crawl: private`), so our address is not listed there. Its node identity was a fresh, throwaway secp256k1 key. At most three reconnects, 60 s apart, were allowed; none was needed. The run connected to AlphaNet only: the listener refuses any non-local peer unless the network ID is AlphaNet's. Times are UTC.

## Results at a glance

| | |
|---|---|
| Endpoint | `alphanet.rpc.xrplf.org:51245`: the peer port of AlphaNet's hub (`pnode1`), see below |
| Duration | **2,700 s (45 min), one connection**, never dropped (22:20-23:05), after a 90-s smoke test at 22:18 |
| The list | `https://alphanet.vl.xrplf.org/vl.json`, verified by the engine (`unl_verify::verify_vl`): a Falcon-512 publisher (pinned to the key AlphaNet served at 15:45 the same day), sequence 1796668356, **6 validators, every manifest verified** (15 Falcon-512 signatures); the hub also sent the same list as a `ValidatorListCollection` (v2), which verified too |
| Messages | **10,798 proposals and validations, all from the six listed validators, all `Valid`** (5,500 distinct proposals, 5,298 distinct validations); **none `Invalid`, none `Unsupported`, nothing from any other key** |
| Forgeries | one byte flipped in a proposal's and a validation's signature: `Invalid`; a proposal's signature in its unpadded (compressed) form: `Invalid`; the same messages judged with QuantumFalcon off, or with only Quantum on: `Unsupported`. Offline, on the test vectors and on the whole capture: every message with a flipped signature, ledger-hash or key byte `Invalid` (below) |
| The engine's tally | AlphaNet's list, quorum **5 of 6**: **883 ledgers (951922-952804) with trusted full validations, all 883 reached quorum**; of the 881 between the run's edges, **all 881 with all six validators** |
| Against AlphaNet's RPC | each of the **883 ledgers** asked of `https://alphanet.rpc.xrplf.org` (`ledger`, by index): **883 agree** (the same hash, and `validated: true`), 0 differ, 0 unanswered |
| AlphaNet during the run | build `3.5.0-alphanet.3+3d9b1ab` (deploy of 2026-12-07 06:44, unchanged after); Quantum, QuantumFalcon, QuantumUOV and OnChainManifests enabled (read from the validated ledger's Amendments object), WitnessSeparation not |

By validator (the status feed's names, matched by decoding its `hf…` validator keys to the list's Falcon master keys):

| Validator | Master key | Proposals `Valid` | Validations `Valid` |
|---|---|---|---|
| vnode1 | `090CD56B3A68…` | 900 | 883 |
| vnode2 | `0917E567EA93…` | 898 | 883 |
| vnode3 | `095ACC1573B9…` | 899 | 883 |
| vnode4 | `0926D829A2BC…` | 898 | 883 |
| vnode5 | `09BDA8D3B81C…` | 976 | 883 |
| vnode6 | `091498E64532…` | 929 | 883 |

The validators sign with Falcon signing keys distinct from their Falcon masters (each list manifest binds them); every message's key was the signing key the list gave.

## Finding a peer endpoint

| Tried | What we found |
|---|---|
| The status feed `https://alphanet.ws.xrplf.org/status/api/network` (curl with a browser User-Agent; Python's default gets 403) | lists vnode1-6 and pnode1, their builds, states, validated ledgers and Falcon validator keys, but **no endpoint** |
| DNS: `alphanet.rpc.xrplf.org`, `alphanet.vl.xrplf.org` (one address), `alphanet.ws.xrplf.org` (Cloudflare); `alphanet.xrplf.org`, `alphanet.peer.xrplf.org`, `peer.alphanet.xrplf.org`, `alphanet.p2p.xrplf.org`, `alphanet.hub.xrplf.org` | the last five do not resolve |
| The public RPC's `server_info` | build `3.5.0-alphanet.3+3d9b1ab`, network 24100, `full`, 8 peers, and its `ports`: **peer 51245**. `peers` is admin-only ("Forbidden") |
| TCP to `alphanet.rpc.xrplf.org` 51245, 51235, 2459 | **51245 open**; the other two closed |
| `https://alphanet.rpc.xrplf.org:51245/crawl` | the peer port's own answer: 8 **inbound** peers (the six validators, a `vlwatch/0.1.0` and one more), so the hub (`pnode1`, 8 peers in the feed) takes inbound connections |

So the engine connected to the hub's peer port, as any other node of the network does.

## What else arrived

| Message | Count | What |
|---|---|---|
| `TMManifests` | 1 message, 36 manifests (on connect: the hub's whole manifest cache) | **6 Falcon/Falcon** (3,168 B, sequence 2): the six listed validators'. Not on the list: **6 UOV/UOV** (93,498 B), **6 ML-DSA-44/ML-DSA-44** (7,506 B), and 18 classic (secp256k1 and Ed25519 masters with secp256k1 signing keys, 237-246 B), all at sequence 2: keys that are not on today's list, presumably earlier validator generations (AlphaNet's validators signed with ML-DSA-44 before 12-04 and with Falcon-512 since 12-07; the network does not say whose the UOV and classic ones are). **All 36 verified** in the engine with the network's amendments |
| `ValidatorListCollection` | 1 | AlphaNet's list (v2), the same sequence as `vl.json`, verified |
| `Transaction` | 1,482 | relayed transactions (not checked here: the mempool drill covers them) |
| `HaveTransactionSet` | 763 | |
| `StatusChange` | 1,766 | |
| `GetLedger` | 734 | **the hub asking us for ledgers** (it asks its peers); a listen-only peer answers nothing, and the hub kept the link anyway |
| `Endpoints` | 18 | |
| Proposals or validations from keys the list does not name | **0** | |

## Offline: every captured message, flipped

The engine branch's `tests/pq_alphanet.rs` holds 60 validations (all six validators on ten consecutive ledgers, 952363-952372) and 30 proposals (five a validator) from this run, with the list and AlphaNet's RPC hash of each ledger (`tests/vectors/pq_alphanet_live_2026-12-08.json`):
- every message `Valid`; with one byte flipped in its signature, in the ledger hash it names (validations) or with another sequence (proposals), or in its Falcon key: **`Invalid`**;
- the engine's tally counts all six on each of the ten ledgers, on the hash AlphaNet's RPC gives; quorum 5;
- before QuantumFalcon every message is `Unsupported` and the list refused.

An ignored test runs the same flips over **the whole capture** (5,298 validations and 5,500 proposals) and the tally over every ledger the run validated; it passed on the build machine.

## What we learned

- **AlphaNet takes inbound peers at its hub's peer port**, which its RPC's `server_info` names; the status feed does not.
- **The engine's Falcon code agrees with AlphaNet's on every message**: 10,798 real signatures, 883 ledgers validated by the engine's own count, each the hash AlphaNet itself calls validated.
- **A node keeps every manifest it accepted.** The hub still holds ML-DSA-44, UOV and classic manifests of keys no longer listed and gives them to every new peer; a peer that keeps gossip (as the engine now does, `docs/post-quantum/ledger-manifests-2026-12-08.md`) learns them, `Capped`, as untrusted.
- **A listen-only peer is asked for ledgers.** The hub sent about one `GetLedger` every 4 s and never dropped the link when nothing came back.

## Data

| File | What |
|---|---|
| [`listen.sh`](listen.sh), [`compare_ledgers.py`](compare_ledgers.py) | the run and the comparison with AlphaNet's RPC |
| [`live-listen-2026-12-08.json`](live-listen-2026-12-08.json) | the summary: counts by validator and kind, the tally, the agreement, the manifests and other messages, the checks |
| [`logs/2026-12-08-live-listen.log`](logs/2026-12-08-live-listen.log) | the console, home path replaced by `~` |

The whole capture (38 MB: every distinct message), the list as fetched, the status feed before and after, `server_info` and the Amendments object, and the per-ledger comparison stay in the lab's git-ignored evidence folder (`research/evidence/alphanet-listen-2026-12-08/`).

## How to reproduce

```sh
# On the machine with the listener (examples/pq_peer_listen.rs of pq/algorithms, feature pq) at ~/pq-work/alphanet-listen/bin:
SECS=2700 bash alphanet/listen.sh
```
