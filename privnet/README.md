# A private network of post-quantum validators: full log (2026-12-04)

**Goal.** XRPLF ran ML-DSA-44 ("dilithium") on its AlphaNet validators, then moved them back to secp256k1; UOV comes next. We wanted to:
- watch a network of XRPLF's own server signing **every validation and proposal with ML-DSA-44**;
- record those messages;
- learn what it takes to start, restart and join such a network;
- give our own Rust validator engine real post-quantum traffic to check.

This file logs everything: setup, every run in order (the failed ones too), what we found, our mistakes, the data, and how to reproduce it.

- **Summary of the findings:** [`results-2026-12-04.md`](results-2026-12-04.md).
- **The transaction drill (2026-12-08, `xrplf/quantum` @683bd971f0):** [`drill-2026-12-08.md`](drill-2026-12-08.md). Validators on ML-DSA-44 validator tokens, manifests on the ledger and 33-byte validator references, 73 transactions (`PQKeySet`, signing by account reference, `Batch`, forgeries, `AccountDelete`), WitnessSeparation checked by the SDK and the engine. Scripts: [`drill.sh`](drill.sh), [`drill.py`](drill.py), [`with-lock.sh`](with-lock.sh).
- **Falcon-512 (2026-12-08, `xrplf/alphanet-uov-falcon` @8b755aec22):** [`falcon-2026-12-08.md`](falcon-2026-12-08.md). Validators signing with Falcon keys, a brand-new all-Falcon network and a rolling switch, our engine verifying every message with `QuantumFalcon` on and refusing as `xrpld` does with it off, and what `xrpld` does without the amendment. Script: [`falcon.sh`](falcon.sh).
- **UOV (2026-12-08, `xrplf/alphanet-uov-falcon` @8b755aec22):** [`uov-2026-12-08.md`](uov-2026-12-08.md). Validators whose signing keys are UOV, from validator tokens with UOV manifests (one UOV master, named by its 33-byte `F2`), the manifests put on the ledger with `SetManifest`, our engine verifying every message by its `F2` reference with `QuantumUOV` on and judging as `xrpld` does with it off, and what `xrpld` does without the amendment. Scripts: [`uov.sh`](uov.sh), [`uov_keys.py`](uov_keys.py), [`uov_onchain.py`](uov_onchain.py).
- **The mempool drill (2026-12-08, `xrplf/alphanet-uov-falcon` @8b755aec22):** [`mempool-drill-2026-12-08.md`](mempool-drill-2026-12-08.md). Every algorithm's transactions (71: ML-DSA-44, UOV, Falcon-512, multi-signed, `Batch`, channel, `SetManifest`, forgeries of every kind, fee edges, amendments on and off) through xrpld and through our engine's mempool, compared verdict by verdict: 58 of 68 agree, 10 known differences, 0 mismatches. Scripts: [`mempool.sh`](mempool.sh), [`mempool_drill.py`](mempool_drill.py).
- **The engine learns UOV manifests by itself (2026-12-08):** [`uov-learn-2026-12-08.md`](uov-learn-2026-12-08.md). The UOV network again, the engine given no manifest file: it resolves every validator from peers' `TMManifests`, from the ledger's `Manifest` entries alone, and follows a rotation (put on the ledger by the validators themselves) and a revocation. Scripts: [`uov-learn.sh`](uov-learn.sh), [`uov_rotate.py`](uov_rotate.py), [`uov_rr.py`](uov_rr.py).
- **Two potential bugs in XRPLF's code, checked live (2026-12-09):** [`xrplf-bugs-2026-12-09.md`](xrplf-bugs-2026-12-09.md). ML-DSA-44 proposals dropped by the 1 KiB proposal bound at `xrplf/quantum` @ab285170bf (with `683bd971f0` as the control), and Falcon manifests from peers refused on a network with `QuantumFalcon` alone at `xrplf/alphanet-uov-falcon` @8b755aec22. Scripts: [`propsize-runs.sh`](propsize-runs.sh), [`propobs.py`](propobs.py) (and `run.sh`'s new `OBSERVE` hook), [`falcon-token.sh`](falcon-token.sh), [`falcon_token_state.py`](falcon_token_state.py).
- **A validation before its manifest, and the untrusted tiers (2026-12-09):** [`uov-unresolved-2026-12-09.md`](uov-unresolved-2026-12-09.md). The UOV network again, our engine hearing every validation twice, the first copy before any manifest: 12 validations that came before their manifests counted from their later copies (as `xrplf/quantum` @ab285170bf parses such a copy again), 0 with the engine's old filter; ledgers 7 and 8, which hold the run's six transactions, reached quorum in the engine's tally only that way; an untrusted validator's manifest held in probation, then made live by its first valid validation (rippled 3.5.0's tiers). Script: [`uov-unresolved.sh`](uov-unresolved.sh).
- **The AlphaNet soak's findings, drilled (2026-12-09):** [`soak-findings-drill-2026-12-09.md`](soak-findings-drill-2026-12-09.md). The mempool drill's network with five more amendments, 27 transactions, each judged by our engine's mempool before xrpld: `MPTokenIssuanceCreate` with a `MaximumAmount` signed with every key type, now `Valid` and applied; `IssuerEncryptionKey` and rippled 3.5.0's `VaultCreate` fields, applied by xrpld and refused by the engine as fields its codec does not know (documented); a `Batch` holding a UOV `PQKeySet`, `Valid` and applied, and every wrong inner proof `temINVALID_INNER_BATCH` from both. 23 of 25 agree, 2 documented, 0 mismatches. Scripts: [`soak-findings.sh`](soak-findings.sh), [`soak_findings_drill.py`](soak_findings_drill.py).
- **Our engine's codec switch, against xrpld 3.5.0 (2026-12-09):** [`mainline-codec-drill-2026-12-09.md`](mainline-codec-drill-2026-12-09.md). The deployed engine's branch moved to the SDK's published core with the soak's MPT fix, on a private network of the released xrpld 3.5.0 (classic validators, mainnet's amendments): 24 transactions, each judged by the engine after the switch and before it; 24 of 24 agree after; `MaximumAmount` of every length `Valid` (refused before); an unknown field refused as xrpld refuses it (`Valid` before); both engines' handshakes accepted and the run's 50 ledgers replayed to xrpld's account hashes. Scripts: [`mainline-codec.sh`](mainline-codec.sh), [`mainline_codec_drill.py`](mainline_codec_drill.py), [`mainline-codec-amendments.txt`](mainline-codec-amendments.txt).
- **Our engine's post-quantum branch on the SDK's own codec, drilled (2026-12-09):** [`codec-switch-drill-2026-12-09.md`](codec-switch-drill-2026-12-09.md). The soak-findings drill again with the engine's post-quantum branch on the SDK's codec, reading each transaction with the node's own numbering, plus a standalone `xrplf/quantum` node for the other profile: 40 transactions, 38 judged by the engine before xrpld, **38 of 38 agree, 0 documented** (the morning: 2). `IssuerEncryptionKey` and the closed-ended `VaultCreate` now `Valid` and applied; a field of AlphaNet's other branches refused by AUF and by the engine alike; ML-DSA-44 rows, a `PQKeySet` 96 and an AlphaNet-numbered `PQKeySet` on `xrplf/quantum`. Scripts: [`codec-switch.sh`](codec-switch.sh), [`codec_switch_drill.py`](codec_switch_drill.py).
- **ML-DSA-65, SLH-DSA and SHRINCS: the mempool drill again (2026-12-14, xrpld `5f17c293ab`, the code AlphaNet runs):** [`mempool-drill-2026-12-14.md`](mempool-drill-2026-12-14.md). Three validators on SHRINCS validator tokens from XRPLF's validator-keys tool; 86 transactions of the three algorithms in every role, forgeries and the amendments off, through xrpld and our engine's mempool: 80 of 80 compared agree, 0 mismatches; 1,133 SHRINCS proposals and validations, all valid in the engine. Also a potential bug, checked live: with `QuantumShrincs` alone the validators never form a network ([`../findings/2026-12-14-shrincs-manifests-quantumshrincs-only.md`](../findings/2026-12-14-shrincs-manifests-quantumshrincs-only.md)). Scripts: [`three.sh`](three.sh), [`three_drill.py`](three_drill.py).
- **Every key type as a channel key and a message key (2026-12-14, xrpld `5f17c293ab`):** [`keytypes-drill-2026-12-14.md`](keytypes-drill-2026-12-14.md). Three networks of classic validators with the seven key-type amendments all off, all on and mixed; for ten key forms a channel create, a claim and a `MessageKey`, through xrpld and our engine's mempool: 95 of 96 agree, 1 documented (a P-256 claim: the engine verifies no P-256 signature), 0 mismatches. Scripts: [`three.sh`](three.sh), [`three_drill.py`](three_drill.py) (modes `kt-off`, `kt-on`, `kt-mix`).
- **AlphaNet c755b98's key moves (2026-12-22, our merge of XRPLF's public branches):** [`keymoves-drill-2026-12-22.md`](keymoves-drill-2026-12-22.md). QuantumSunset over every key type, PaymentChannelRotate, QuantumRecover on XRPLF's published proofs and on ours, ConfidentialMPTMigrate with a real receipt: 89 of 89 as expected, 0 mismatches. A potential bug, seen live: QuantumRecover can hand an account to a P-256 key. Script: [`keymoves_drill.py`](keymoves_drill.py).
- **The overlay of pending transactions (2026-12-22, our merge again):** [`overlay-drill-2026-12-22.md`](overlay-drill-2026-12-22.md). The engine's prediction on top of transactions still pending, against xrpld's open ledger and its metadata: 71 of 75 rows as expected, no engine error among the other 4 (one mistake in our table, three where the closed ledger took two accounts' transactions in the other order). Script: [`overlay_drill.py`](overlay_drill.py).
- **The post-quantum peer link, xrpld dialling us (2026-12-22):** [`peerlink-drill-2026-12-22.md`](peerlink-drill-2026-12-22.md). 4 of 4 as expected. Script: [`peerlink_drill.py`](peerlink_drill.py).
- **Clawing back a confidential balance (2026-12-22, our merge again):** [`clawback-drill-2026-12-22.md`](clawback-drill-2026-12-22.md). Races between an issuer's clawback and a holder's own transactions, with lattice and elliptic-curve keys: locked first, 60 of 60 on the first try; not locked, 69 of 120 and 54 of 120. Single transactions: 46 of 47 rows as expected, the other a mistake in our table. Script: [`clawback_drill.py`](clawback_drill.py).
- **Predictions while transactions wait in the queue (2026-12-22, our merge again):** [`queue-drill-2026-12-22.md`](queue-drill-2026-12-22.md). 150 of 150 tests as expected, a known limit of our engine among them. Script: [`queue_drill.py`](queue_drill.py).
- **Ballots of 3 to 8 options (2026-12-17, xrpld `5f17c293ab`):** [`ballot-options-drill-2026-12-17.md`](ballot-options-drill-2026-12-17.md). Ballots of 3, 4 and 8 options can be created, but every vote on them was `tecBAD_PROOF`, including one built exactly as xrpld's own test helper builds it; the 2-option control applied. The verifier xrpld calls takes 1 or 2 values. 22 of 22 as expected. Mode `bo`.
- **ConfidentialVoting's ballot transactions in our engine (2026-12-17, xrpld `5f17c293ab`):** [`ballots-drill-2026-12-17.md`](ballots-drill-2026-12-17.md). The engine now checks `BallotCreate`, `BallotCastVote`, `BallotFinalize` and `BallotDelete` up to their first proof (`BallotDelete` whole): 39 of 39 and 6 of 6 as expected, including a conversion sent while the voter's vote was in flight. Modes `bl`, `bl-off`.
- **Passkey signing in our SDK (2026-12-17, xrpld `5f17c293ab`):** [`passkey-signing-drill-2026-12-17.md`](passkey-signing-drill-2026-12-17.md). Every P-256 signature (plain and passkey form, multi-signer, BatchSigner, channel claim, regular key, PasskeyList key) made by our SDK: 29 of 29 as expected, the engine agreeing with xrpld on all 27 rows it checked. Mode `ps-on`.
- **Validators on ML-DSA-65 and SLH-DSA (2026-12-17, xrpld `5f17c293ab`):** [`validators-mldsa65-slhdsa-drill-2026-12-17.md`](validators-mldsa65-slhdsa-drill-2026-12-17.md). No ML-DSA-65 validator; three SLH-DSA validators ran, engine found all 1,066 messages valid. Mode `vk`.
- **Publisher keys (2026-12-17, xrpld `5f17c293ab`):** [`publisher-keys-drill-2026-12-17.md`](publisher-keys-drill-2026-12-17.md). Validator lists signed by our SDK with seven publisher key types plus forgeries: 43 of 43 as expected, engine and xrpld agree. Mode `pl`.
- **Every place a key signs (2026-12-16, xrpld `5f17c293ab`):** [`account-matrix-drill-2026-12-16.md`](account-matrix-drill-2026-12-16.md). XRPLF's account table re-run, signed by our SDK, checked by our engine: 104 of 104 and 21 of 21 agree with xrpld. Modes `am`, `am-lether`.
- **The open ledger (2026-12-15, xrpld `5f17c293ab`):** [`open-ledger-drill-2026-12-15.md`](open-ledger-drill-2026-12-15.md). The engine's in-flight record, measured with 7 dependent pairs sent back to back: 0 mismatches (35 agree, 4 documented). Mode `ol-on`.
- **Who may sign (2026-12-15, xrpld `5f17c293ab`):** [`signing-authority-drill-2026-12-15.md`](signing-authority-drill-2026-12-15.md). The engine's new signing-authority checks: 31 of 31 agree with xrpld (30 as our table expected; its D2 row was wrong). Mode `sa-on`.
- **Lether Sends with credentials (2026-12-15, xrpld `5f17c293ab`):** [`lattice-credentials-drill-2026-12-15.md`](lattice-credentials-drill-2026-12-15.md). The engine's new credential checks for `ConfidentialMPTSend`: 36 of 36, 0 mismatches, every prediction equal to xrpld's. Mode `lc-on`.
- **Lether with our own proofs (2026-12-15, xrpld `5f17c293ab`):** [`lattice-ours-drill-2026-12-15.md`](lattice-ours-drill-2026-12-15.md). Step 4's rows with proofs from our SDK's Rust prover (`pq_referee lattice-*`), plus edge amounts (0, 1, 2^32 − 1, the whole balance) and a refresh at the counter's limit. 112 of 112 (1 documented), 10 of 10, 10 of 10, 0 mismatches. Scripts: [`three.sh`](three.sh), [`three_drill.py`](three_drill.py) (modes `lo-on`, `lo-off`, `lo-ctoff`).
- **Lether with genuine proofs (2026-12-15, xrpld `5f17c293ab`):** [`lattice-proofs-drill-2026-12-15.md`](lattice-proofs-drill-2026-12-15.md). The engine verifies the five proofs in Rust; register, Convert, MergeInbox, Send, ConvertBack and Clawback with genuine and forged proofs, DepositAuth, credentials, the `ConfidentialAdds` counter and the supply limit. 94 of 94 (1 documented), 10 of 10, 10 of 10, 0 mismatches. Scripts: [`three.sh`](three.sh), [`three_drill.py`](three_drill.py) (modes `lp-on`, `lp-off`, `lp-ctoff`), [`lattice-proof-driver.c`](lattice-proof-driver.c).
- **Lether rules without proofs (2026-12-14, xrpld `5f17c293ab`):** [`lattice-drill-2026-12-14.md`](lattice-drill-2026-12-14.md). `ConfidentialTransferLattice` on, off, and ConfidentialTransfer off; every confidential type in the lattice and EC forms, wrong sizes, fees one drop short, gates, missing accounts; the engine's predicted result checked on every row. 59 of 59 on each network, 1 documented, 0 mismatches. Scripts: [`three.sh`](three.sh), [`three_drill.py`](three_drill.py) (modes `lt-on`, `lt-off`, `ct-off`).
- **Passkeys: P-256 and WebAuthn signatures (2026-12-14, xrpld `5f17c293ab`):** [`passkey-drill-2026-12-14.md`](passkey-drill-2026-12-14.md). Passkey on and off; plain and passkey signatures, forgeries, lenient clientDataJSON, `PasskeyListSet`, a P-256 multi-signer, `BatchSigner` and channel; the driver is the authenticator. 41 of 41 and 39 of 39, 1 documented, 0 mismatches. Scripts: [`three.sh`](three.sh), [`three_drill.py`](three_drill.py) (modes `pk-on`, `pk-off`).
- **Scripts:** [`run.sh`](run.sh) (the network) and [`capture.cjs`](capture.cjs) (records it).
- **Our engine's side of it** (the code that checks these signatures): branch [`pq/verify-dilithium`](https://github.com/ilubxrp589/xrpl-validator/tree/pq/verify-dilithium) of our validator, with its own full log in `docs/post-quantum/dilithium-2026-12-04.md`.

## Setup

| | |
|---|---|
| Server | XRPLF `xrpld`, branch `xrplf/quantum` @`ee54310ad4`: the referee binary from [`../referee/results-2026-12-03.md`](../referee/results-2026-12-03.md) (`xrpld version 0.0.0-dev+ee54310`, sha256 `f2c91c6b…3613`) |
| Machine | one separate build machine, 12 threads, 15 GB RAM, shared with other services; nodes run under `nice` |
| Nodes | n1–n3 validators (n4: a non-validating node for one test). Ports: peer 15911–15914, admin JSON-RPC 15921–15924, admin WebSocket 15931–15934, all bound to **127.0.0.1** |
| Isolation | `[peer_private] 1`. `[ips_fixed]` lists only the other local nodes, so xrpld never falls back to its public bootstrap hubs (`OverlayImpl.cpp:549-551` uses `[ips_fixed]` when `[ips]` is empty). Its own `[network_id]` 24199. Every socket the nodes opened was recorded before and after each run: **127.0.0.1 only, every time** |
| Keys | throwaway: made by xrpld itself (`validation_create`, `key_type` secp256k1 or dilithium) on a standalone copy. Seeds stay on the build machine; no file here has one |
| Trust | every node lists all six keys (3 secp256k1 + 3 ML-DSA-44) in `[validators]` and runs with `--quorum 2`, so consensus holds while one node restarts |
| Amendment | `[amendments]` votes `Quantum` (ID `8BDE7A46…390B`) up, so `--start` puts it in the genesis ledger |

A node's config, as `run.sh` writes it (seed redacted):

```ini
[server]
port_peer
port_rpc
port_ws
[port_peer]
port = 15911
ip = 127.0.0.1
protocol = peer
[port_rpc]
port = 15921
ip = 127.0.0.1
admin = 127.0.0.1
protocol = http
[port_ws]
port = 15931
ip = 127.0.0.1
admin = 127.0.0.1
protocol = ws
[network_id]
24199
[peer_private]
1
[ips_fixed]
127.0.0.1 15912
127.0.0.1 15913
127.0.0.1 15914
[node_size]
tiny
[validator_key_type]
dilithium              # or secp256k1
[validation_seed]
s…                     # redacted (throwaway)
[validators]
n9…  (×3 secp256k1)
p…   (×3 ML-DSA-44, 1799 characters each)
[features]
Quantum                # only where the log says "with [features] Quantum"
[amendments]
8BDE7A46A94C208C968B694659D99F89D5552A1F89F1879B7315AF2ADB3F390B Quantum
[ssl_verify]
0
```

## The runs, in order (UTC)

### Run 1, 16:53: a brand-new network, all three validators on ML-DSA-44 keys — **never formed**

Three fresh nodes, each with an ML-DSA-44 validator key, all started from one genesis ledger (`--start`).

- They stayed `disconnected` with 0 peers for 6 minutes, and every connection failed at the peer handshake:
  ```
  Peer:DBG [002] Peer 127.0.0.1:34102 fails handshake (Unsupported public key type)
  ```
- **Why:**
  - On this branch, `[validator_key_type] dilithium` also makes a fresh node's own **peer identity** an ML-DSA-44 key. Each node's `server_info.pubkey_node` was a 1799-character `p…` key.
  - A node accepts an ML-DSA-44 peer identity only once `Quantum` is enabled in its *validated* rules (`Handshake.cpp:288-300`).
  - A brand-new network has no validated ledger yet, so every node refused every other.
- Sockets: only the 127.0.0.1 listeners; nothing outbound.
- The full debug log of this run was not kept: run 2 reused the folder. The lines above are from the run's console output in our session.

### Run 2, 17:01: start on secp256k1, then switch validators to ML-DSA-44 one at a time — the last one stuck

This is the route AlphaNet took (secp256k1 keys first, then a switch).

- **A.** Three secp256k1 validators from one genesis ledger: validating within 45 s, `Quantum` enabled in the validated ledger.
- **B.** n1, then n2, were restarted on ML-DSA-44 keys. Both rejoined and validated (35 s, 85 s).
- **n3**, restarted last, never validated a ledger in 300 s. Its log:
  ```
  Protocol:WRN [… Public Key: n94n1CLk…] Proposal: malformed
  ```
  (12 of these), plus 7 × "Dilithium key before featureQuantum".
- **Why:**
  - A node that has just restarted has no validated ledger.
  - It then judges keys by `Rules(config().features)` (`LedgerMaster.cpp:1606-1615`), where `Quantum` is off.
  - So it drops Dilithium validations (`PeerImp.cpp:2532-2537`) and calls Dilithium proposals malformed (`PeerImp.cpp:1939-1948`).
  - Once no secp256k1 validator is left, it cannot reach a quorum, so it never gets the validated ledger it would need.
  - n1 and n2 got through only because a secp256k1 validator was still running.

### Run 3, 17:10–17:22: the whole experiment — [log](logs/2026-12-04-run3-rolling-switch-restart-join.log)

| Step | Result |
|---|---|
| A. 3 secp256k1 validators, one genesis ledger | validating; `Quantum` enabled |
| B1, B2. switch n1, n2 to ML-DSA-44 (a secp256k1 validator still up) | both rejoin |
| B3. switch n3 last, **no** `[features]` | **stuck** (7 × "Dilithium key before featureQuantum", 12 × "Proposal: malformed") |
| B3′. the same, **with** `[features] Quantum` | rejoined in 34 s |
| C. record the all-ML-DSA-44 network | 11 validated ledgers, 32 validations, all 2420-byte signatures and 1799-character keys → [`privnet-capture-2026-12-04.json`](privnet-capture-2026-12-04.json) |
| D. stop all three, start together with `--load`, **no** `[features]` | came back |
| D′. the same with `[features] Quantum` | came back |
| E. a brand-new **non-validating** node n4 (empty database) joins, **no** `[features]` | **stuck** at `connected` (150 × "Dilithium key before featureQuantum") |
| E′. the same with `[features] Quantum` | synced (`full`) in 6 s |

My recorder (`capture.cjs`) failed three of its own checks here. All three were wrong expectations, fixed in later runs:
- **Peer identity:** it expected the peer identity to change with the validator key. A node keeps the identity it was first given; only a fresh node gets an ML-DSA-44 one.
- **Peer count:** it expected 2 peers each. n2 and n3 only ever connected through n1.
- **Ledger count:** it counted `ledgerClosed` events as validated ledgers.

### Run 4, ~18:05–18:14: our engine joins as a listen-only peer — first try failed — [log](logs/2026-12-04-run4-listener-first-try.log)

The listener is our validator engine's own peer code (`examples/pq_peer_listen.rs` on the branch above).

- **The listener crashed before connecting.** rustls had no process-wide crypto provider: `NodeIdentity::generate()` builds rustls configs, and the engine installs the provider elsewhere. Fixed with one line.
- **The recorder stopped too early.** n1 was catching up and replayed `ledgerClosed` events in a burst, so it stopped after 1–2 validated ledgers. It now waits for `server_info.validated_ledger.seq` to advance.
- **That run overwrote the build machine's copy of run 3's recording.** The original was safe elsewhere and has been put back. Since then every run writes new, time-stamped files.

### Run 5, ~18:15–18:22: the listener on the switched network — **PASS** — [log](logs/2026-12-04-run5-listener-rolling-network.log)

The network was rebuilt as in run 3 (A, B, B′). The engine connected to n1 through its own handshake; n1's peer identity was still secp256k1. In 60 s it checked:

| From | Proposals | Validations |
|---|---|---|
| ML-DSA-44 validator 795B086D… | 20 Valid | 20 Valid |
| ML-DSA-44 validator 7B955FA1… | 20 Valid | 20 Valid |
| ML-DSA-44 validator DDFC8FBD… | 22 Valid | 20 Valid |

- A one-byte forgery of each kind: Invalid.
- Data: [`pq-peer-capture-2026-12-04-1314.json`](pq-peer-capture-2026-12-04-1314.json) (62 proposals, 60 validations, as received) and [`privnet-capture-2026-12-04-1314.json`](privnet-capture-2026-12-04-1314.json) (29 validations over 10 ledgers, from xrpld's validations stream).

### Run 6, ~19:10–19:19: a brand-new all-ML-DSA-44 network **with `[features] Quantum`** — **formed**; the engine checks an ML-DSA-44 peer identity — [log](logs/2026-12-04-run6-fresh-network-pq-identities.log)

The same as run 1, plus `[features] Quantum` in every config.

- **It formed:** all three proposing and validating within 45 s.
- **Every node is post-quantum end to end:** its peer identity (`pubkey_node`) *and* its validator key are 1799-character `p…` ML-DSA-44 keys.
- **The recording:** 10 validated ledgers, 30 validations, and every ledger has all three → [`privnet-capture-fresh-2026-12-04-1417.json`](privnet-capture-fresh-2026-12-04-1417.json).

The engine's listener, against a node whose own identity is ML-DSA-44:

| Setting | Result |
|---|---|
| `Quantum` off | refused at the handshake: `HandshakeFailed("ML-DSA-44 (dilithium) node identity before Quantum")`, as xrpld itself refuses |
| `Quantum` on | connected; the peer's 1312-byte identity and its ML-DSA-44 session signature over the TLS shared value verified; 60 proposals + 60 validations from the 3 validators, **all Valid**; forgeries Invalid → [`pq-peer-capture-fresh-2026-12-04-1414.json`](pq-peer-capture-fresh-2026-12-04-1414.json) |

## What we learned about running a post-quantum network (XRPLF `xrplf/quantum` @ee54310ad4)

1. **Before a node has a validated ledger, `[features]` is the whole story.**
   - Until then a node judges keys by `Rules(config().features)` (`LedgerMaster.cpp:1606-1615`).
   - Without `[features] Quantum`, it refuses Dilithium peer identities, validations, proposals, manifests and lists.
   - A node with `[features] Quantum` (runs 3 B3′/D′/E′, run 6) or a validated ledger in its database (`--load`, run 3 D) is fine.
2. **What fails:**
   - A brand-new all-Dilithium network never forms (run 1).
   - The last validator to switch can't rejoin (runs 2, 3 B3).
   - A brand-new node can't sync (run 3 E), and neither can one restarted without `--load` (run 3 B3).
3. **On a real network (our reading, not tested at that scale):**
   - Once more than about 20% of the trusted validators sign with Dilithium, the rest can't reach the 80% quorum.
   - At that point a new or freshly restarted node with no validated ledger and no `[features] Quantum` would hang on its first sync.
   - A rollout would want `[features] Quantum` in every node's config once the amendment is active, or another way to seed the validated rules.
   - We don't know how AlphaNet handled this. Its validators switched on a network that already had validated ledgers, which is our runs 2 and 3 B1/B2.
4. **Peer identities persist.**
   - `[validator_key_type]` sets the key type of a node's peer identity only when the identity is first created (`NodeIdentity.cpp:44-67`, stored in the node's wallet database).
   - Switching an existing node changes its validator key, not its identity.
5. **Smaller details:**
   - xrpld also signs partial validations with ML-DSA-44 (flags 0x80000000). They verify but never count toward quorum.
   - The validations stream gives `ledger_index` as a string under API v1.
   - `[peer_private] 1` nodes accept inbound peers from 127.0.0.1: the per-address limit applies only to public addresses, and 127.0.0.1 counts as a fixed peer (`Logic.h:258-300`).

## The data

| File | What | No secrets because |
|---|---|---|
| `privnet-capture-2026-12-04.json` | run 3: 32 validations (hex, as signed), 20 validated ledger headers' hashes, server_info snapshots, results of B–E | keys are public keys only |
| `privnet-capture-2026-12-04-1314.json`, `pq-peer-capture-2026-12-04-1314.json` | run 5 | same |
| `privnet-capture-fresh-2026-12-04-1417.json`, `pq-peer-capture-fresh-2026-12-04-1414.json` | run 6 | same |
| `logs/` | console logs of runs 3–6, with the build machine's name and home path removed | — |

Each validation in the captures is the full signed `STValidation` (the stream's `data` field). Anyone can verify one: the message is SHA-512Half(`VAL\0` ‖ the blob without its `Signature` field), with pure ML-DSA-44 and an empty context (`STValidation.cpp:130`, `PublicKey.cpp:253-273`).

## How to reproduce

1. Build XRPLF's `xrpld` from `xrplf/quantum` @`ee54310ad4`. The build notes, including the three fixes the build needed, are in [`../referee/results-2026-12-03.md`](../referee/results-2026-12-03.md).
2. Copy `run.sh` and `capture.cjs` to `~/pq-work/privnet/`. `capture.cjs` needs Node and the `ws` package (we used the one inside an xrpl.js checkout; set `XJS` to it).
3. Run one of:
   ```sh
   bash ~/pq-work/privnet/run.sh 10                # rolling switch + restart + join experiments (runs 2–3)
   SKIP_DE=1 LISTEN='<listener command>' bash ~/pq-work/privnet/run.sh 10   # stops after recording, runs a listener (run 5)
   MODE=fresh LISTEN='<listener command>' bash ~/pq-work/privnet/run.sh 10  # brand-new all-ML-DSA-44 network (run 6)
   ```
   It refuses to start if any of its ports is taken, never leaves xrpld running, and checks that every socket stayed on 127.0.0.1.

## Open questions
- How AlphaNet bootstraps new nodes while its validators sign with Dilithium: `[features] Quantum`, or something else?
- Whether XRPLF intends `[features] Quantum` as the answer, or plans another way for a node to learn the rules before its first validated ledger.
- UOV: we'll run the same experiments once XRPLF posts its findings from the UOV drill on AlphaNet (started 2026-12-04).
