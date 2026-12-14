# Potential bug: with `QuantumShrincs` alone, peers' SHRINCS validator manifests appear to be refused by a 358-byte bound

**Summary.** At XRPLF/xrpld `5f17c293ab` (the tree of AlphaNet's build `3.5.0-alphanet.3+5f17c29`), xrpld appears to
parse a validator manifest received from a peer within 358 bytes unless `QuantumUOV` or `Quantum` is enabled. A
network that enables `QuantumShrincs` alone therefore seems to refuse its SHRINCS validators' manifests (6,439 bytes
each): on a private network of three SHRINCS validators running from validator tokens, each node logged its peers'
manifests as malformed, knew no signing key but its own, and validated no ledger in 240 s. With `Quantum` or
`QuantumUOV` also enabled, the same network formed in about 40 s. This looks like the same code path as our note of
2026-12-09 on Falcon ([`2026-12-09-falcon-manifests-quantumfalcon-only.md`](2026-12-09-falcon-manifests-quantumfalcon-only.md)), now for SHRINCS. We may be missing
context (for example, that `QuantumShrincs` is meant to be enabled only together with `QuantumUOV`, as on AlphaNet).

| | |
|---|---|
| Code | XRPLF/xrpld (XRPLF/rippled until 14 December) `5f17c293ab9a84bf7057388e1e1af7321a7593e3`, tree `a91d9378c370`, the tree of the `alphanet` compose head `a867de5e6` |
| Built as | `xrpld version 0.0.0-dev+5f17c29` (no AlphaNet version stamp), sha256 `e68e3674bf9c3797e46ccba65e2cbcb6848e3638fb2b025c2bbc0904acf7e555`; OnChainManifests marked supported, as AlphaNet's build does |
| Keys | XRPLF's validator-keys, branch `xrplf/alphanet-shrincs-validator-keys` @`3bcfc371`: `create_keys --key-type shrincs`, `create_token` (SHRINCS master, stateful; SHRINCS signing key, stateless) |
| Seen on | three validators on one machine, every socket on 127.0.0.1, `[peer_private] 1`, network ID 24199, 2026-12-14 |
| AlphaNet | enables `QuantumUOV`, so (as far as we can tell) not affected |
| Status | reproduced, with two controls that form |

## What we saw

Three new validators each time, the same tokens, one genesis ledger, `--quorum 2 --start`, the amendments in both
`[features]` and `[amendments]`:

| Amendments | Formed? | Validated ledger | Signing keys each node knew (`validators`) | Debug log, per node |
|---|---|---|---|---|
| **`QuantumShrincs`** | **no, not in 240 s** | **0 on every node** | **its own only** (all 3 masters trusted) | one `Malformed manifest #1: <hex>` per peer manifest received, the hex being that peer's 6,439-byte manifest |
| `QuantumShrincs` + `Quantum` | yes, in 38 s | 13 when stopped | 3 | `Manifest: AcceptedNew` for each master |
| `QuantumShrincs` + `QuantumUOV` | yes, in 40 s | 13 when stopped | 3 | `Manifest: AcceptedNew` for each master |

With `QuantumShrincs` alone, for example on n1 (two lines per peer):

```text
Protocol:DBG [IP Address: 127.0.0.1:15912, Public Key: n9KrEoB3…, Id: 1] Malformed manifest #1: 24000000017131F70AD949602DF1352698482D11E63ACCA7A0D2459AC118B61EF5DB55675D54D8…
Protocol:DBG [IP Address: 127.0.0.1:51170, Public Key: n9J5VBio…, Id: 2] Malformed manifest #1: 24000000017131F7923275F7673B3080C6A43F6B579FE2CCB16998DECC7BBD03CC75964F17A947…
```

Every node stayed `proposing` with `last_close.proposers` 0 and 15-second rounds; no handshake failure, no `ERR` or
`FTL` line, no other manifest error.

The same happens with all eight post-quantum amendments enabled in the genesis ledger when `[features]` is left out:
before its first validated ledger a node's rules are `Rules(config().features)`
(`src/xrpld/app/ledger/detail/LedgerMaster.cpp:1606-1616`), so the bound is 358 until a ledger validates, and with
peers' manifests refused none does. That is expected from the config, and is noted only because it looks the same.

## Where it seems to come from

Line numbers at `5f17c293ab`.

1. `OverlayImpl::onManifests` parses each manifest from a peer with
   `deserializeManifest(s, journal, maxManifestBytes(rules))`, `rules` being the validated rules
   (`src/xrpld/overlay/detail/OverlayImpl.cpp:705-711`); the key check `validatorKeysEnabled` ("A SHRINCS key waits for
   featureQuantumShrincs") comes only after a successful parse (`:713-719`). A failed parse is logged
   `Malformed manifest #<i>: <hex>` at debug level and skipped.
2. `maxManifestBytes(rules)` (`src/libxrpl/server/Manifest.cpp:293-298`) returns 96,000 with `QuantumUOV`, 7,616 with
   `Quantum`, else 358; `QuantumShrincs` (and `QuantumSphincs`, `QuantumFalcon`) are not read.
3. The tree has a SHRINCS bound, `kMaxShrincsManifestBytes = 11802` (`include/xrpl/server/Manifest.h:302`), and uses it
   for validator lists with `QuantumShrincs` (`maxListedValidatorManifestBytes`, `Manifest.h:380-395`), not for
   manifests from peers.
4. `PeerImp::maxManifestsMessageSize` (`src/xrpld/overlay/detail/PeerImp.cpp:246-255`) uses the same function for
   the `TMManifests` message bound, (300 + 300) × (358 + framing) here, so the message passed and each manifest in it
   was refused alone.
5. A node's own `[validator_token]` manifest is parsed with the default bound, so each validator holds its own; only
   its peers' copies are refused.

## How to reproduce

1. Build `xrpld` at `5f17c293ab` (Release, `-Dxrpld=ON`); the tree needs `conan export external/lether` first.
2. Build XRPLF's validator-keys at `3bcfc371`; for three validators: `validator-keys create_keys --key-type shrincs
   --keyfile <dir>/validator-keys.json --shrincs-state <dir>/state`, then `validator-keys create_token --keyfile
   <dir>/validator-keys.json --shrincs-state <dir>/state`.
3. Start three nodes from one genesis ledger, each with its token (the base64 lines only), and:
   ```ini
   [validator_key_type]
   shrincs
   [validators]
   <the three validator public keys>
   [features]
   QuantumShrincs
   [amendments]
   D95A1651167EC3C34C8B603B850C710B85EAA88FEF207D8405097064FE760B89 QuantumShrincs
   ```
   plus `[peer_private] 1`, `[ips_fixed]` naming the other two, a private `[network_id]`, `--start --quorum 2`.
4. On each node: `server_info` (validated ledger), `validators` (`signing_keys`), and the debug log's
   `Malformed manifest` lines.
5. The same with `Quantum` or `QuantumUOV` added to `[features]` and `[amendments]`.

Our scripts: [`privnet/three.sh`](../privnet/three.sh) (`q3a`, `q3b`, `q3c`) with [`privnet/three_drill.py`](../privnet/three_drill.py). Each node's `server_info`, `validators` and every log line that names a manifest, counted: [`privnet/q3-2026-12-14-three.json`](../privnet/q3-2026-12-14-three.json). The drill this came from: [`privnet/mempool-drill-2026-12-14.md`](../privnet/mempool-drill-2026-12-14.md).

## A possible direction

As for Falcon: let `maxManifestBytes(rules)` follow the algorithms the rules enable, as
`maxListedValidatorManifestBytes(quantum, falcon, shrincs, sphincs)` already does for lists (`kMaxShrincsManifestBytes`
with `QuantumShrincs`, `kMaxSphincsManifestBytes` with `QuantumSphincs`); the `TMManifests` bound would follow.

## Not tested

- SLH-DSA validators, by reading only: with `QuantumSphincs` alone the bound is 358 bytes, and with `Quantum` too it is 7,616, under a single SLH-DSA signature (7,856 bytes), so a peer's manifest carrying one would seem to need `QuantumUOV`. Not run.
- Any network but this private one.

## Is this expected?

We may be missing context: for example, `QuantumShrincs` may be meant to be enabled only together with `QuantumUOV`, as on AlphaNet. If so, a note in the amendment's description would help; if not, we would be glad to know whether the peer bound is meant to follow `QuantumShrincs` (and `QuantumSphincs`, `QuantumFalcon`).
