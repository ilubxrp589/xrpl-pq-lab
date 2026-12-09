# Two potential bugs in XRPLF's post-quantum xrpld branches, checked live (2026-12-09)

**What this is.** Two places where XRPLF's post-quantum `xrpld` code looked, on reading, as if it would refuse honest messages from post-quantum validators. Both were found while reviewing code (the 12-08 catch-up review of `xrplf/quantum`, and the Falcon spec's note H3), and neither had been seen running. Here each is checked live on a private network of our own, against a control, so that a public note about them rests on measurements. Both reproduced.

| | Potential bug 1 | Potential bug 2 |
|---|---|---|
| Branch | `xrplf/quantum` @`ab285170bf` (rippled 3.5.0 merged in) | `xrplf/alphanet-uov-falcon` @`8b755aec22` (AlphaNet's post-quantum code) |
| What the code seems to do | bounds a proposal (`TMProposeSet`) at 1 KiB before parsing it; an ML-DSA-44 proposal is 3,814 bytes | bounds a manifest received from a peer at 358 bytes unless `QuantumUOV` or `Quantum` is on; a Falcon/Falcon manifest is 3,144 bytes |
| **Live result** | **reproduced**: every ML-DSA-44 proposal dropped (477 log lines, all 3,814 or 3,818 bytes); 0 proposers and 15 s rounds on every node; one validator fell out of step and stayed out | **reproduced**: with `QuantumFalcon` alone, every peer manifest refused, every peer message untrusted, no ledger validated in 218 s |
| Control | the previous head `683bd971f0`, and secp256k1 validators on the same build: 2 proposers, 2 s rounds | `QuantumUOV` or `Quantum` also on, or no manifests: formed in 39–43 s |
| Public page | [`../findings/2026-12-09-mldsa44-proposals-over-1kib.md`](../findings/2026-12-09-mldsa44-proposals-over-1kib.md) | [`../findings/2026-12-09-falcon-manifests-quantumfalcon-only.md`](../findings/2026-12-09-falcon-manifests-quantumfalcon-only.md) |

Also here: the referee's standalone checks at `ab285170bf` (catch-up #3, step 2), in [`../referee/catchup-2026-12-09.md`](../referee/catchup-2026-12-09.md).

Everything ran on one build machine shared with other agents, on 127.0.0.1 only (`[peer_private] 1`, `[ips_fixed]` the other local nodes, network 24199), with the shared build lock held from the first node started to the last one stopped. No public network was touched; the private networks submitted no transaction. Times are UTC (the build machine's file names carry its local date, UTC−5).

## 1. Proposals larger than 1 KiB are dropped before parsing (`xrplf/quantum` @`ab285170bf`)

### The code

`xrplf/quantum` @`ab285170bf5f4440195e7f36e7bc7c85b6435025` (2026-12-08) merged rippled 3.5.0 (`43d944c`, "merge: Bring in develop and the key algorithm fixes of xrplf/validator-algorithms"). 3.5.0 checks every peer message's size against a per-type bound before parsing it (`1571eeb`, "Check message sizes and repeated entries before parsing"; `a67732e`). Line numbers are at `ab285170bf`.

| Where | What it says |
|---|---|
| `src/xrpld/overlay/detail/MessageLimits.h:110` | `kSmallMessageBytes{kilobytes(1)}` |
| `MessageLimits.h:439-443` | `SmallMessageLimits`: `kMaxPayloadBytes{kSmallMessageBytes}` |
| `MessageLimits.h:537-540` | `struct MessageLimits<protocol::TMProposeSet> : SmallMessageLimits {}`: **a proposal may be at most 1,024 bytes** |
| `MessageLimits.h:543-548` | `TMValidation`: 64 KiB |
| `MessageLimits.h:454-470` | `TMManifests`: sized from the key table (`maximumManifestsMessageSize(EnabledAlgorithms::compiled(), …)`, `d324a0f`). The quantum merges widened this bound and the validator-list manifest bound; `TMProposeSet` was not touched |
| `src/xrpld/overlay/detail/ProtocolMessage.h:350-373` | `rejectFromHeader`: `size = max(payloadWireSize, uncompressedSize)`; `size > Limits::kMaxPayloadBytes` → `MessageRejection::Oversized` (`:361-363`). Compression does not help |
| `ProtocolMessage.h:555-584` | `invokeProtocolMessage` runs `rejectFromHeader` on the header alone; a rejected frame is skipped before its payload is buffered or parsed |
| `src/xrpld/overlay/detail/PeerImp.cpp:1506-1545` | `onMessageRejected`: logs at debug level `onMessageRejected: propose, <n> of <n> wire bytes received, <m> uncompressed, oversized message` (`:1531-1533`; the type's name is `propose`, `ProtocolMessage.h:73-74`), counts the bytes as `unknown` traffic (`:1535`), and charges a proposal's sender `kFeeTrivialPeer` (`:1539-1544`) |
| `include/xrpl/protocol/detail/key_algorithms.macro:79-93` | the ML-DSA-44 row: 1,312-byte key, 2,420-byte signature, `ValidatorSigning` role |
| `include/xrpl/proto/xrpl.proto:145-155` | `TMProposeSet`: `proposeSeq`, `currentTxHash` (32), `nodePubKey`, `closeTime`, `signature`, `previousledger` (32) |
| `src/libxrpl/consensus/Consensus.cpp:114-124`, `include/xrpl/consensus/ConsensusParms.h:88` | with no peer position (`total == 0`), consensus is declared only once `ledgerMaxConsensus` (15 s) has passed |

At `683bd971f0` (the previous head) none of this exists: `MessageLimits.h` is not in the tree, and no per-type bound applies to proposals.

**Sizes** (the six fields' tags, lengths and values):

| Proposal | Payload bytes | Over 1,024? |
|---|---|---|
| secp256k1 (33-byte key, ≤ 72-byte signature) | ~185 | no |
| ML-DSA-44 with its full key (1,312 + 2,420) | 3,814 (measured: 3,814 and 3,818, by the size of `proposeSeq` and `closeTime`) | yes |
| ML-DSA-44 by a 33-byte validator reference (33 + 2,420) | ~2,534 | yes |
| for comparison: Falcon-512 with its key (897 + 666), if a branch with Falcon took this merge | ~1,645 | yes |
| for comparison: UOV by a 33-byte reference (33 + ~135) | ~250 | no |

### What we ran

- **The build.** `xrplf/quantum` @`ab285170bf` on the build machine, 2026-12-09 01:14 → 02:17 UTC, the same recipe as `683bd97` (xPack GCC 15.2.0-1, conan 2, one compile job, the memory and disk watchdog, the shared lock): one attempt, lowest free memory 5.9 GB. `xrpld version 0.0.0-dev+ab28517` (git commit `ab285170bf5f4440195e7f36e7bc7c85b6435025`), sha256 `b06458921fd72d070aa3d9e8e59a36448ac966296402eb98dce1876b6bb12a6f` ([`../referee/xrpld-quantum-ab28517.sha256`](../referee/xrpld-quantum-ab28517.sha256)).
- **The control.** The `683bd97` binary of the 12-08 catch-up, unchanged (sha256 `bab56ce04ff159c9a95b656b85735e751349d8290ad4d9e723eaf80152818af8`).
- **The networks.** Our standard private network, [`run.sh`](run.sh), in both of its all-ML-DSA-44 modes, on each build, driven by [`propsize-runs.sh`](propsize-runs.sh). `run.sh` is unchanged apart from one opt-in hook added for this, `OBSERVE` (a command run at the phases below). The copy that ran also carried a per-node binary option for a patch test that was then not run (below); it was unset, and it has been removed again.
  - *rolling*: A. three secp256k1 validators from one genesis ledger; B. each restarted on an ML-DSA-44 validator key (n3 first without, then with `[features] Quantum`); C. 10 validated ledgers recorded; D. full restart; E. a new node joins.
  - *fresh*: F. three brand-new ML-DSA-44 validators with `[features] Quantum`; 10 validated ledgers recorded.
- **The measurement.** [`propobs.py`](propobs.py), for 180 s at A, after C and after F: every second, each node's `server_info` (`last_close.proposers`, `last_close.converge_time_s`, the validated ledger) and `ledger_closed`; the overlay's traffic counters from the admin `print` method at the start and the end; and the lines each node's debug log gained in the window.
- No listener and no transaction. Every socket of every node stayed on 127.0.0.1. Each build's runs held the shared lock from start to end. Times are UTC.

### Results

Each cell is n1 / n2 / n3, over one 180-second window.

| Build | Phase | Proposers in `last_close` (ledgers) | `converge_time_s` | Seconds per validated ledger | Proposals received and parsed | Proposals dropped as oversized | Validations received |
|---|---|---|---|---|---|---|---|
| `683bd97` | A: all secp256k1 | 2 (60/60) / 2 (60/60) / 2 (60/60) | 2.0 | 3.0 | 122 / 122 / 122 | 0 / 0 / 0 | 120 / 121 / 121 |
| `683bd97` | C: all ML-DSA-44, after the switch | 2 (59/59) / 2 (60/60) / 2 (60/60) | 2.0 | 3.0 | 120 / 122 / 122 | 0 / 0 / 0 | 120 / 120 / 120 |
| `683bd97` | F: brand-new all-ML-DSA-44 | 2 (60/60) / 2 (60/60) / 2 (60/60) | 2.0 | 3.0 | 120 / 121 / 121 | 0 / 0 / 0 | 120 / 120 / 120 |
| **`ab28517`** | A: all secp256k1 | 2 (60/60) / 2 (60/60) / 2 (60/60) | 2.0 | 3.0 | 124 / 121 / 122 | 0 / 0 / 0 | 120 / 120 / 120 |
| **`ab28517`** | C: all ML-DSA-44, after the switch | **0 (11/11) / 0 (11/11) / 0 (11/11)** | **15.003–15.006** | **16.4** | **0 / 0 / 0** | **46** / 0 / 0 | 22 / 11 / 11 |
| **`ab28517`** | F: brand-new all-ML-DSA-44 | **0 (11/11) / 0 (11/11) / 0 (11/11)** | **15.004–15.005** | **16.5** | **0 / 0 / 0** | **46 / 23 / 23** | 22 / 22 / 22 |

"Proposals received and parsed" is the `proposals` traffic counter; "dropped as oversized" is the number of `onMessageRejected: propose … oversized message` lines, which equals the `unknown` traffic counter's messages in every window (46 messages = 175,444 bytes = 46 × 3,814). n2 and n3 are connected only through n1 (as in every run since 12-04), so n1 receives twice as many.

All 477 rejection lines name a payload of 3,814 bytes (474) or 3,818 bytes (3), for example the first such line on n2 (rolling, 02:40:30, 22 s after n1 restarted on its ML-DSA-44 key):

```text
2026-Dec-09 02:40:30.948591036 UTC Protocol:DBG [IP Address: 127.0.0.1:35980, Public Key: n9KHbpVLp9Hc…, Id: 2] onMessageRejected: propose, 3814 of 3814 wire bytes received, 3814 uncompressed, oversized message
```

Over the whole runs at `ab28517`: 164 / 54 / 49 such lines in the rolling run and 94 / 47 / 47 in the fresh one; at `683bd97`, none. No other message type was rejected at either build. The counts and the lines: [`xrplf-bugs-2026-12-09/xrpld-log-excerpts-ab28517.txt`](xrplf-bugs-2026-12-09/xrpld-log-excerpts-ab28517.txt) and [`…-683bd97.txt`](xrplf-bugs-2026-12-09/xrpld-log-excerpts-683bd97.txt).

**What else differed at `ab28517`, all in the all-ML-DSA-44 phases:**
- **One round takes 15 s plus the close.** With no peer position, each node declares consensus alone once `ledgerMaxConsensus` (15 s) has passed, as the code says. Ledgers still validated, because validations (64 KiB bound) still flow: 22 or 11 validations in per window per node, against 120 at `683bd97`, at one ledger per 16.4 s instead of 3.0 s.
- **The validators did not stay together after the switch.** At 02:44:57, during B3f, n1 logged `Bowing out of consensus` and `Need consensus ledger …`, and it stayed `observing` (never `proposing` again) until D restarted it at 02:50:51, six minutes later, through the whole recording and window C. So at C it sent no proposals, which is why n2 and n3 dropped none in that window. The recorder of C failed two of its checks: **0 of 10 validated ledgers carried a validation from each of the three** (20 validations, two per ledger, from n2 and n3, which with `--quorum 2` still validate), and n1 ended `syncing`. At `683bd97` the same recording passed: 30 validations, 10 of 10 complete.
- **Each proposing node left `full` once per ledger.** In windows C and F every proposing node logged `STATE->syncing` → `tracking` → `full` 11 times, once per ledger (n1 at C: 0, it was observing). In window A at `ab28517`, and in every window at `683bd97`, none.
- **The brand-new network formed more slowly**: 68 s to three proposing validators with 5 validated ledgers, against 41 s at `683bd97` (and 41 s on 12-08).
- **The bootstrap outcomes did not change**: B1, B2, B3f, D1–D3, D1f–D3f and Ef ok; B3 and E stuck without `[features] Quantum`, at both builds, as on 12-04, 12-05 and 12-08. One log difference: the stuck n3 of B3 logged **0** × `Proposal: malformed` at `ab28517` (11 at `683bd97`), because a proposal is now dropped by its size before it is parsed.

**So the reading of the code held, and more.** At `ab28517`, ML-DSA-44 proposals do not reach any peer: every node rounds alone in 15 s, and a validator that fell out of step (n1 here) did not get back to proposing in the six minutes before the run restarted it. secp256k1 validators on the same binary are unaffected.

**The patch test was not run.** The plan was to rebuild `ab285170bf` with `TMProposeSet`'s bound sized from the key table (as in the fix direction of the findings page) and run the brand-new network again, all three nodes patched and then only n1. The header reaches about 25–40 translation units (through `ProtocolMessage.h` and `PeerSet.h`), so the incremental build would have held the shared build machine for about half an hour at one compile job, while three other agents' jobs were queued for it; the test was optional, so it was left out. The in-binary control above (secp256k1 validators on the same `ab28517` binary: 2 proposers, 2 s rounds) and the log lines naming the size check carry the attribution instead.

**Not tested:**
- `TMSquelch` (`MessageLimits.h:522-525`): an ML-DSA-44 validator's 1,312-byte `validatorPubKey` makes it about 1,320 bytes, over the same 1 KiB bound. Squelching is off by default (`src/xrpld/core/Config.h:334-335`) and needs more peers than three; from the code only.
- Proposals by a 33-byte validator reference (`F2`, about 2,534 bytes): over the bound by the same arithmetic; our validators here use `[validation_seed]`, so they send the full key.
- The transaction drill of 12-08 on this build.

### Data

| File | What |
|---|---|
| `xrplf-bugs-2026-12-09/propobs-<build>-<phase>.json` | the six observations: per node and closed ledger, `proposers` and `converge_time_s`; the traffic counters; the rejection lines' counts, sizes and two examples |
| `xrplf-bugs-2026-12-09/privnet-capture-<build>-{rolling,fresh}.json` | the recorder's view of C and F (validations stream, ledgers, `server_info` snapshots) |
| `xrplf-bugs-2026-12-09/run-output-<build>-{rolling,fresh}.log`, `bootstrap-results-<build>-rolling.txt` | the consoles (home path removed) and the 12 bootstrap outcomes |
| `xrplf-bugs-2026-12-09/xrpld-log-excerpts-<build>.txt` | per node: counts of each line that matters, with the first and last three |

The full node logs are kept outside the repository (`research/evidence/`, git-ignored).

## 2. Falcon manifests from peers on a network with `QuantumFalcon` alone (`xrplf/alphanet-uov-falcon` @`8b755aec22`)

### The code

`xrplf/alphanet-uov-falcon` @`8b755aec22774413c135765352ec1cda39f0f0d8` ("AUF", the post-quantum code AlphaNet's build composes; unchanged on 2026-12-09). Line numbers are at that commit.

| Where | What it says |
|---|---|
| `src/libxrpl/server/Manifest.cpp:276-282` | `maxManifestBytes(rules)`: `kMaxManifestBytes` (96,000) if `pq::isEnabled(rules)`, else `kMaxDilithiumManifestBytes` (7,616) if `featureQuantum`, else `kMaxClassicalManifestBytes` (358). **`featureQuantumFalcon` is not consulted** |
| `src/libxrpl/protocol/PQPublicKey.cpp:323-326` | `pq::isEnabled(rules)` is `rules.enabled(featureQuantumUOV)` |
| `include/xrpl/server/Manifest.h:221`, `:249`, `:278`, `:302` | the bounds: 358 (classical), 7,616 (ML-DSA-44), **3,278 (`kMaxFalconManifestBytes`)**, 96,000 (UOV) |
| `include/xrpl/server/Manifest.h:314-337` | `maxListedValidatorManifestBytes(quantum, falcon)`: for **validator lists**, QuantumFalcon alone gives 3,278. So the list path accounts for Falcon; the peer path does not |
| `include/xrpl/server/Manifest.h:537-546` | the doc comment of `maxManifestBytes`: "`kMaxManifestBytes` with QuantumUOV, else `kMaxDilithiumManifestBytes` with Quantum, else `kMaxClassicalManifestBytes`" |
| `src/xrpld/overlay/detail/OverlayImpl.cpp:705-711` | `onManifests`: `rules = getValidatedRules()`; each peer manifest is parsed with `deserializeManifest(s, journal, maxManifestBytes(rules))` |
| `OverlayImpl.cpp:715-719` | the check that does know Falcon, `validatorKeysEnabled(*mo, rules)` ("A Falcon key waits for featureQuantumFalcon"), runs only after a successful parse |
| `OverlayImpl.cpp:776-780` | a manifest that does not parse is logged at debug level, `Malformed manifest #<i>: <hex>`, and skipped |
| `src/libxrpl/server/Manifest.cpp:91-99` | `deserializeManifest` returns nothing for `s.size() > maxBytes`, before parsing |
| `src/xrpld/app/ledger/detail/LedgerMaster.cpp:1606-1616` | before a node has a validated ledger, `getValidatedRules()` is `Rules(config().features)` |
| `src/xrpld/app/misc/detail/ValidatorKeys.cpp:165` | a node's **own** `[validator_token]` manifest is parsed with the default bound (96,000), so a node always holds its own manifest |
| `src/xrpld/overlay/detail/PeerImp.cpp:238-248` | the `TMManifests` message bound also uses `maxManifestBytes(rules)` unless QuantumUOV |

A Falcon/Falcon validator manifest is 3,144 bytes (3,168 with a domain, as AlphaNet's): over 358, under 3,278.

**Other branches** (read 2026-12-09; heads unchanged since 12-08):

| Branch @commit | Peer manifest bound | Same issue? |
|---|---|---|
| `alphanet` (compose) @`f55c277147` | `Manifest.cpp:277-282`: the same function | yes (same code) |
| `xrplf/alphanet-uov-falcon-sphincs` @`0ad6930544` | `Manifest.cpp:286-291`: the same function | yes (same code) |
| `xrplf/falcon` @`f8b9b53bea` | `OverlayImpl.cpp:678`: `deserializeManifest(s)` with the default bound, `maxManifestBytes(EnabledAlgorithms::compiled())` = 3,278 (`Manifest.h:233-244`) | no |
| `xrplf/alphanet-quantum-uov` @`1d9ba0e7d4` | `OverlayImpl.cpp:713`: default bound | n/a (no Falcon) |

### What we ran

- **The binary.** `xrpld-auf-8b755ae`, built 12-08 with AlphaNet's `force_supported` build step (every amendment marked supported) and used by every AUF run since (`xrpld version 0.0.0-dev+8b755ae`, sha256 `e9f62ece04bfceb9bc8d740b58e0ec4b5e04a379e56a73b98f94a3e0e6cff05f`); not rebuilt.
- **The validators.** Three throwaway validators, each from a `[validator_token]` made by our SDK's tool (`pq_referee falcon-validator-token <master seed> falcon <signing seed> 1`, the SDK branch `pq/algorithms`): a Falcon-512 master key and a Falcon-512 signing key, and a sequence-1 manifest of **3,144 bytes** that both keys sign (the tool verifies it before printing). With `[validator_key_type] falcon`. Every node lists the three Falcon masters (`hf…`, 1,232 characters) in `[validators]`. The public side: [`xrplf-bugs-2026-12-09/falcon-token-validator-keys.json`](xrplf-bugs-2026-12-09/falcon-token-validator-keys.json).
- **The network.** As [`falcon.sh`](falcon.sh)'s fresh mode: three brand-new nodes from one genesis ledger (`--start`, `--quorum 2`), peer ports on 127.0.0.1, `[peer_private] 1`, `[ips_fixed]` the other two, network 24199. The script is [`falcon-token.sh`](falcon-token.sh); each mode waits up to 150 s for all three to be `proposing` with validated ledger ≥ 3, then runs [`propobs.py`](propobs.py) for 60 s and [`falcon_token_state.py`](falcon_token_state.py) (what each node knows: `server_info`, `validators`, `manifest` for each master, `feature`, and its debug log's `Malformed manifest` lines).
- **Four modes**, each a brand-new network with the same keys:

| Mode | `[features]` and genesis amendments | Keys | Peer manifest bound (from the code) |
|---|---|---|---|
| `qf` | `QuantumFalcon` | tokens (Falcon/Falcon manifests) | 358 |
| `qf-uov` (control) | `QuantumFalcon`, `QuantumUOV` | tokens | 96,000 |
| `qf-quantum` (control) | `QuantumFalcon`, `Quantum` | tokens | 7,616 |
| `qf-seed` (control) | `QuantumFalcon` | `[validation_seed]` = each master's seed: no manifest at all | 358 (unused) |

- No transaction, no listener. Every socket of every node stayed on 127.0.0.1. One hold of the shared lock for all four (04:02:55 → 04:12:14 UTC). Every `xrpld` was stopped after its mode.

### Results

| Mode | Formed (three `proposing`, validated ≥ 3)? | After the window: validated ledger (n1 / n2 / n3) | `last_close` | Peers' manifests held | `Malformed manifest` lines (whose, bytes) | Peers' proposals / validations in 60 s (all / untrusted, n1) |
|---|---|---|---|---|---|---|
| **`qf`** | **no, not in 150 s** | **0 / 0 / 0** (218 s after start) | proposers 0, 15.01 s | **none**: each node holds only its own | n1: n2's and n3's (3,144 each); n2: n1's (3,144); n3: n1's (3,144) | 15 / **15**, 8 / **8** |
| `qf-uov` | yes, in **39 s** | 24 / 24 / 24 | proposers 2, 2.004 s; 20 of 20 ledgers with 2 proposers, 3.0 s per ledger | all three, on every node | none | 42 / 0, 40 / 0 |
| `qf-quantum` | yes, in **43 s** | 24 / 24 / 24 | proposers 2, 2.004 s; 20 of 20, 3.0 s per ledger | all three, on every node | none | 40 / 0, 40 / 0 |
| `qf-seed` | yes, in **42 s** | 24 / 24 / 24 | proposers 2, 2.004 s; 19–20 of 19–20, 3.0 s per ledger | (no manifests) | none | 40 / 0, 40 / 0 |

In `qf`, for every node:
- **`validators`**: all three masters are listed and trusted (`trusted_validator_keys`), but `signing_keys`, which maps a listed master to its signing key once the node holds its manifest, has **only the node's own master**.
- **`manifest`** for its own master: the manifest and its Falcon signing key. For each peer's master: no `manifest` field; the answer's `ephemeral_key` is the master key itself, which is what xrpld answers when it holds no manifest for that key (`ManifestCache::getSigningKey` returns the key it was given, `src/libxrpl/server/Manifest.cpp:450-459`).
- **The debug log**: one `Malformed manifest #1: <hex>` line for each peer manifest received, whose hex is exactly that peer's 3,144-byte manifest from its token, for example (n1, 1 s after start):

  ```text
  2026-Dec-09 04:02:59.735724448 UTC Protocol:DBG [IP Address: 127.0.0.1:59400, Public Key: hfa1LPm8RNmR…, Id: 3] Malformed manifest #1: <3144 bytes, hex starts 240000000171C3C0093CDC8E…>
  ```

  n2 and n3 are connected only through n1, and n1 relays only manifests it accepted, so n2 never received n3's manifest (and n3 never n2's).
- **Every proposal and validation from a peer was untrusted** (the `proposals_untrusted` and `validations_untrusted` counters equal the totals), so each node counted only its own validation: no ledger reached the quorum of 2, and none validated. The consensus rounds ran alone, 15 s each (`proposers` 0).
- No handshake failure, no signing-gate line, no `Proposal: malformed`, no `ERR`/`FTL`. (`feature` reports `QuantumFalcon` not enabled, because there is no validated ledger; until there is one, a node judges by `[features]`, which has it.)

In the three controls everything that failed in `qf` works, with the same keys: with `QuantumUOV` or `Quantum` also on (a larger peer bound), each node holds all three manifests and the network forms in about 40 s; with `QuantumFalcon` alone but no manifests (`qf-seed`), it forms too. So on this branch, a network with `QuantumFalcon` alone works with `[validation_seed]` validators and does not form with validator tokens, and the only step that fails is the parse of a peer's Falcon manifest within 358 bytes.

The log excerpts per mode and node: [`xrplf-bugs-2026-12-09/xrpld-log-excerpts-falcon-token-8b755ae.txt`](xrplf-bugs-2026-12-09/xrpld-log-excerpts-falcon-token-8b755ae.txt). The console: [`…/run-output-falcon-token-8b755ae.log`](xrplf-bugs-2026-12-09/run-output-falcon-token-8b755ae.log).

**Why AlphaNet is not affected today** (inference): it enables `QuantumUOV` as well, so its peer bound is 96,000. A network that enables `QuantumFalcon` alone (as a Falcon-only trial would) and runs validators on tokens would be.

### Data

| File | What |
|---|---|
| `xrplf-bugs-2026-12-09/falcon-token-validator-keys.json` | the three validators' public keys (`hf…` master and signing) and their 3,144-byte manifests (no seed, no token) |
| `xrplf-bugs-2026-12-09/falcon-token-<mode>-state.json` | per node: `server_info`, trust, `signing_keys`, the `manifest` answers, the amendments, the log counts |
| `xrplf-bugs-2026-12-09/falcon-token-<mode>-propobs.json` | the 60-second observation |
| `xrplf-bugs-2026-12-09/falcon-token-<mode>-n1-xrpld.cfg.redacted` | n1's config in each mode, the token or seed redacted |

## How to reproduce

1. Build `xrpld` at `xrplf/quantum` @`ab285170bf` and @`683bd971f0`, and at `xrplf/alphanet-uov-falcon` @`8b755aec22` (the build notes are in [`../referee/results-2026-12-03.md`](../referee/results-2026-12-03.md); the same recipe builds all three).
2. Copy `run.sh`, `capture.cjs`, `propobs.py`, `propsize-runs.sh`, `falcon-token.sh`, `falcon_token_state.py` and `with-lock.sh` to `~/pq-work/privnet/`; `falcon-token.sh` also needs the SDK's `pq_referee` (branch `pq/algorithms`) as `~/pq-work/privnet/bin/pq_referee_algos`.
3. Run, each under the shared lock:
   ```sh
   LOCK=<the shared lock file> bash ~/pq-work/privnet/with-lock.sh bash ~/pq-work/privnet/propsize-runs.sh ab28517 ~/pq-work/bin/xrpld-quantum-ab28517 both
   LOCK=<the shared lock file> bash ~/pq-work/privnet/with-lock.sh bash ~/pq-work/privnet/propsize-runs.sh 683bd97 ~/pq-work/bin/xrpld-quantum-683bd97 both
   LOCK=<the shared lock file> bash ~/pq-work/privnet/with-lock.sh bash ~/pq-work/privnet/falcon-token.sh all
   ```
   Each refuses to start if one of its ports is taken, stops every node it started, and records the nodes' sockets.

## Failures and lessons

- **The shared build machine was the slowest part.** The `ab28517` build took 63 minutes. Each of our four steps then took the lock on its own, so that other agents' jobs (SDK lint-and-test passes, the engine's mempool tests and a drill) could run in between; each step waited 15–25 minutes for its turn, so the steps (56 minutes of runs) took from 02:17 to 04:33. For the same reason the optional patch test was left out (above).
- **An end-of-run check that fired too early.** `propsize-runs.sh` ended by looking for any `xrpld-quantum` process and twice printed "an xrpld is still running". Both times it ran within a second of `run.sh`'s final `kill -9`, still inside our lock hold, so it most likely saw our own nodes while they were exiting: minutes later none of them was running (the only `xrpld` then was another agent's standalone referee, started under its own lock hold after ours was released). The check now waits 3 s and looks only for nodes started from its own folder.
- **The `manifest` method answers for a key it holds no manifest for.** It returns `details` with the key itself as `ephemeral_key`, so "has details" does not mean "holds the manifest". The record reads the `manifest` field and compares the signing key instead.
- **`grep` buffered the console** behind a pipe, so the live log lagged by minutes; the observer's JSON files, written at the end of each window, were the reliable progress marker.

## What's left

- The patch test (above), when the build machine is free: it would show whether sizing the bound from the key table is enough on its own.
- Bug 1 by validator reference: the 12-08 transaction drill (validators on ML-DSA-44 tokens, manifests on the ledger, `F2` proposals of about 2,534 bytes) on `ab28517`.
- `TMSquelch` with an ML-DSA-44 validator, on a network large enough to squelch.
