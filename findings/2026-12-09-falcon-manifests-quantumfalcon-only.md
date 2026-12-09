# Potential bug: on a network with `QuantumFalcon` alone, peers' Falcon validator manifests appear to be refused by a 358-byte bound

**Summary.** On `xrplf/alphanet-uov-falcon` @`8b755aec22`, xrpld appears to parse validator manifests received from peers within 358 bytes unless `QuantumUOV` or `Quantum` is enabled, so a network with `QuantumFalcon` alone seems to refuse its validators' Falcon manifests (3,144 bytes each). On a private network of three Falcon validators running from validator tokens with `QuantumFalcon` alone, each node logged its peers' manifests as malformed, treated all their proposals and validations as untrusted, and validated no ledger in 218 s; with `QuantumUOV` or `Quantum` also enabled, or with `[validation_seed]` keys instead of tokens, the same network formed in about 40 s. We may be missing context (for example, that `QuantumFalcon` is meant to be enabled only together with `QuantumUOV`), so we would like to ask whether this is expected.

| | |
|---|---|
| Branch | XRPLF/rippled `xrplf/alphanet-uov-falcon` @`8b755aec22774413c135765352ec1cda39f0f0d8` (the post-quantum code AlphaNet's build composes) |
| Same code in | `alphanet` @`f55c277147` and `xrplf/alphanet-uov-falcon-sphincs` @`0ad6930544` (read, not run) |
| Not in | `xrplf/falcon` @`f8b9b53bea`, which parses peer manifests within the compiled bound (3,278 bytes) |
| Seen on | a private network of three validators on one machine, 127.0.0.1 only, 2026-12-09 |
| Status | reproduced, with three controls that form |

## What we observed

Three brand-new validators each time, the same keys, one genesis ledger, `--quorum 2`:

| Amendments (`[features]` and genesis) | Validator keys | Formed? | Validated ledger | Peers' manifests held | Peers' proposals and validations |
|---|---|---|---|---|---|
| **`QuantumFalcon`** | **tokens (Falcon/Falcon manifests, 3,144 bytes)** | **no, not in 150 s** | **0 on every node after 218 s** | **none** | **all untrusted** |
| `QuantumFalcon` + `QuantumUOV` | tokens | yes, in 39 s | 24 | all | trusted |
| `QuantumFalcon` + `Quantum` | tokens | yes, in 43 s | 24 | all | trusted |
| `QuantumFalcon` | `[validation_seed]` (no manifest) | yes, in 42 s | 24 | n/a | trusted |

With `QuantumFalcon` alone and tokens, on every node:
- the debug log has one `Malformed manifest #1: <hex>` line per peer manifest received, and the hex is exactly that peer's 3,144-byte manifest:
  ```text
  Protocol:DBG [IP Address: 127.0.0.1:59400, Public Key: hfa1LPm8RNmR…, Id: 3] Malformed manifest #1: <3144 bytes, hex starts 240000000171C3C0093CDC8E…>
  ```
- `validators` lists and trusts all three Falcon masters, but its `signing_keys` map holds only the node's own master;
- `manifest` returns the node's own manifest, and for each peer's master no manifest (its `ephemeral_key` is the master key itself);
- the `proposals_untrusted` and `validations_untrusted` traffic counters equal the totals (n1, 60 s: 15 of 15 proposals and 8 of 8 validations untrusted), so each node counts only its own validation, and every consensus round runs alone for 15 s (`last_close.proposers` 0);
- there is no handshake failure, signing-gate line, `Proposal: malformed`, or `ERR`/`FTL` line.

## Where it seems to come from

Line numbers are at `8b755aec22`.

1. A manifest received from a peer is parsed with `deserializeManifest(s, journal, maxManifestBytes(rules))`, where `rules` are the node's validated rules (`src/xrpld/overlay/detail/OverlayImpl.cpp:705-711`), or `Rules(config().features)` before it has a validated ledger (`src/xrpld/app/ledger/detail/LedgerMaster.cpp:1606-1616`).
2. `maxManifestBytes(rules)` is 96,000 bytes with `QuantumUOV`, 7,616 with `Quantum`, **else 358** (`src/libxrpl/server/Manifest.cpp:276-282`; `pq::isEnabled` is `QuantumUOV`, `src/libxrpl/protocol/PQPublicKey.cpp:323-326`). `QuantumFalcon` is not consulted.
3. `deserializeManifest` returns nothing for a manifest over the bound, before parsing (`Manifest.cpp:96-99`); `onManifests` logs `Malformed manifest #<i>: <hex>` at debug level and skips it (`OverlayImpl.cpp:776-780`). The Falcon-aware check `validatorKeysEnabled` ("A Falcon key waits for featureQuantumFalcon") comes only after a successful parse (`:715-719`).
4. A Falcon/Falcon validator manifest is 3,144 bytes (3,168 with a domain). The branch already has a Falcon bound, `kMaxFalconManifestBytes = 3278` (`include/xrpl/server/Manifest.h:278`), and uses it for **validator lists** with `QuantumFalcon` alone (`maxListedValidatorManifestBytes(quantum, falcon)`, `Manifest.h:314-337`), but not for manifests from peers.
5. A node's own `[validator_token]` manifest is parsed with the default 96,000-byte bound (`src/xrpld/app/misc/detail/ValidatorKeys.cpp:165`), so each validator holds its own manifest; only its peers' copies are refused.

AlphaNet enables `QuantumUOV` as well, so (as far as we can tell) it is not affected today.

## How to reproduce

1. Build `xrpld` at `8b755aec22` (Release, `-Dxrpld=ON`).
2. For three validators, make a Falcon-512 validator token: a Falcon master key and a Falcon signing key, a manifest (sequence 1) signed by both, and xrpld's token form (base64 of `{"manifest": <base64>, "validation_secret_key": <hex of the 1,281-byte signing secret>}`). We used our SDK's tool (`pq_referee falcon-validator-token <master seed> falcon <signing seed> 1`).
3. Start three nodes from one genesis ledger, each with:
   ```ini
   [validator_key_type]
   falcon
   [validator_token]
   <its token>
   [validators]
   <the three Falcon master public keys>
   [features]
   QuantumFalcon
   [amendments]
   8D0892BD662880DCB4ADA5A4B5D42C8CB6773E9C2A88FBBE63CBAC55B8CDA72D QuantumFalcon
   ```
   plus `[peer_private] 1`, `[ips_fixed]` naming the other two nodes, a private `[network_id]`, and `--start --quorum 2`.
4. On each node: `server_info` (validated ledger), `validators` (`signing_keys`), `manifest {"public_key": <each master>}`, and the debug log's `Malformed manifest` lines.
5. The same with `QuantumUOV` (or `Quantum`) added to `[features]` and `[amendments]`; and the same with `[validation_seed]` instead of tokens (no manifest).

Our script: [`privnet/falcon-token.sh`](../privnet/falcon-token.sh) with [`privnet/falcon_token_state.py`](../privnet/falcon_token_state.py) and [`privnet/propobs.py`](../privnet/propobs.py). Full log of the runs: [`privnet/xrplf-bugs-2026-12-09.md`](../privnet/xrplf-bugs-2026-12-09.md).

## A possible direction

- Let `maxManifestBytes(rules)` return `kMaxFalconManifestBytes` when `QuantumFalcon` is enabled and neither `QuantumUOV` nor `Quantum` is, as `maxListedValidatorManifestBytes(quantum, falcon)` already does for lists; or derive the bound from the key table for the algorithms the rules enable.
- The `TMManifests` message bound in `PeerImp::maxManifestsMessageSize` (`src/xrpld/overlay/detail/PeerImp.cpp:238-248`) uses the same function, so it would follow.

## Environment

- `xrpld` built from source: xPack GCC 15.2.0, conan 2, Release, `-Dxrpld=ON -Dtests=OFF`, with AlphaNet's build step that marks every amendment `Supported::Yes` in `features.macro` (it changes which amendments may be enabled, not the manifest code). `xrpld version 0.0.0-dev+8b755ae`, sha256 `e9f62ece04bfceb9bc8d740b58e0ec4b5e04a379e56a73b98f94a3e0e6cff05f`.
- Linux x86_64, three nodes on one machine, every socket on 127.0.0.1, `[peer_private] 1`, a private network ID. No public network was involved.

## Is this expected?

We may be missing context: for example, `QuantumFalcon` may be meant to be enabled only together with `QuantumUOV`, as on AlphaNet. If so, a note in the amendment's description would help; if not, we would be glad to know whether the peer bound is meant to follow `QuantumFalcon`.
