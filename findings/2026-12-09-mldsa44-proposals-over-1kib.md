# Potential bug: ML-DSA-44 proposals appear to be dropped by the 1 KiB proposal bound that `xrplf/quantum` took in with rippled 3.5.0

**Summary.** After `xrplf/quantum` merged rippled 3.5.0 (head `ab285170bf`), xrpld appears to drop every ML-DSA-44 proposal it receives before parsing it, because 3.5.0 bounds a `TMProposeSet` at 1 KiB and an ML-DSA-44 proposal is 3,814 bytes. On a private network of three ML-DSA-44 validators of this build we observed 0 proposers and 15-second consensus rounds (one validated ledger every 16.5 s) on every node, against 2 proposers and 2-second rounds (one ledger every 3 s) at the previous head `683bd971f0`; validations still flowed and ledgers still validated. We may be missing context, so we would like to ask whether this is expected.

| | |
|---|---|
| Branch | XRPLF/rippled `xrplf/quantum` @`ab285170bf5f4440195e7f36e7bc7c85b6435025` (2026-12-08) |
| Previous head (no per-type size check) | `683bd971f065dd5781a2090e8bd04bc4d09b654b` |
| Not in | AlphaNet's post-quantum code (`xrplf/alphanet-uov-falcon` @`8b755aec22`), which predates the merge |
| Seen on | a private network of three validators on one machine, 127.0.0.1 only, 2026-12-09 |
| Status | reproduced on two kinds of network; the previous head, and secp256k1 validators on the same build, do not show it. A build with the bound raised was not tested |

## What we observed

Three validators, each measured for 180 s (`server_info` every second, the overlay's traffic counters, the debug log):

| Build | Network | Proposers in `last_close` | `converge_time_s` | Seconds per validated ledger | Proposals dropped as oversized (n1 / n2 / n3) |
|---|---|---|---|---|---|
| `683bd971f0` | three brand-new ML-DSA-44 validators | 2, on 60 of 60 ledgers, every node | 2.0 | 3.0 | 0 / 0 / 0 |
| `683bd971f0` | three validators switched from secp256k1 to ML-DSA-44 | 2, on 59–60 of 59–60 ledgers | 2.0 | 3.0 | 0 / 0 / 0 |
| `ab285170bf` | three secp256k1 validators (the same binary) | 2, on 60 of 60 ledgers | 2.0 | 3.0 | 0 / 0 / 0 |
| `ab285170bf` | three validators switched from secp256k1 to ML-DSA-44 | **0, on 11 of 11 ledgers, every node** | **15.003–15.006** | **16.4** | 46 / 0 / 0 |
| `ab285170bf` | three brand-new ML-DSA-44 validators | **0, on 11 of 11 ledgers, every node** | **15.004–15.005** | **16.5** | 46 / 23 / 23 |

The drop counts differ by node because of our layout: n2 and n3 were connected only through n1, so n1 receives both peers' proposals and each of the others only n1's. In the switched network n1 had stopped proposing (below), so n2 and n3 had nothing to drop in that window.

At `ab285170bf` the overlay's `proposals` counter did not move on any node in the ML-DSA-44 windows, and its `unknown` counter grew by exactly the dropped messages (46 messages, 175,444 bytes = 46 × 3,814). Each drop is logged at debug level, for example:

```text
Protocol:DBG [IP Address: 127.0.0.1:35980, Public Key: n9KHbpVLp9Hc…, Id: 2] onMessageRejected: propose, 3814 of 3814 wire bytes received, 3814 uncompressed, oversized message
```

All 477 such lines over the runs name 3,814 bytes (474) or 3,818 bytes (3). At `683bd971f0` there were none, and no other message type was dropped at either build.

Other things we noticed at `ab285170bf`, in the ML-DSA-44 phases only:
- After the switch, one validator logged `Bowing out of consensus` and `Need consensus ledger …` and did not return to proposing in the six minutes before we restarted it. Over the next 10 validated ledgers, none carried validations from all three validators (two each, enough for our quorum of 2). At `683bd971f0` the same recording had all three on 10 of 10.
- Every proposing node logged `STATE->syncing` → `tracking` → `full` once per ledger (11 times in 180 s); none at `683bd971f0`.
- The brand-new network took 68 s to reach three proposing validators with 5 validated ledgers (41 s at `683bd971f0`).
- With secp256k1 validators, the same binary behaved as `683bd971f0` did: 2 proposers, 2-second rounds, no dropped message.

## Where it seems to come from

Line numbers are at `ab285170bf`.

1. rippled 3.5.0 checks each peer message's size against a per-type bound before parsing it (`1571eeb` "Check message sizes and repeated entries before parsing", `a67732e`; merged into `xrplf/quantum` by `43d944c`).
2. `TMProposeSet` gets the small-message bound: `struct MessageLimits<protocol::TMProposeSet> : SmallMessageLimits {}` (`src/xrpld/overlay/detail/MessageLimits.h:537-540`), that is `kMaxPayloadBytes = kSmallMessageBytes = kilobytes(1)` (`:110`, `:439-443`).
3. `rejectFromHeader` compares `max(payloadWireSize, uncompressedSize)` with that bound and returns `MessageRejection::Oversized` (`src/xrpld/overlay/detail/ProtocolMessage.h:350-373`); `invokeProtocolMessage` then skips the frame without parsing it (`:555-584`).
4. `PeerImp::onMessageRejected` logs it at debug level as `onMessageRejected: propose, <n> of <n> wire bytes received, <m> uncompressed, oversized message`, counts the bytes as `unknown` traffic, and charges the sender `kFeeTrivialPeer` (`src/xrpld/overlay/detail/PeerImp.cpp:1506-1545`).
5. An ML-DSA-44 proposal carries a 1,312-byte key (or a 33-byte validator reference) and a 2,420-byte signature (`include/xrpl/protocol/detail/key_algorithms.macro:79-93`; `xrpl.proto:145-155`), so it is about 3.8 KB (about 2.5 KB by reference).
6. With no peer position, a round is declared only after `ledgerMaxConsensus`, 15 s (`src/libxrpl/consensus/Consensus.cpp:114-124`; `include/xrpl/consensus/ConsensusParms.h:88`).

The quantum merges widened the manifest bounds for the compiled key algorithms (`MessageLimits.h:454-470`, `d324a0f`), but as far as we can see not the proposal bound. The proposal tests we found (`QuantumPeerGate_test.cpp`, `ValidatorKeyShape_test.cpp`) call `PeerImp::onMessage` directly, so they would not pass through `rejectFromHeader`.

## How to reproduce

1. Build `xrpld` at `ab285170bf` (Release, `-Dxrpld=ON`).
2. Make three ML-DSA-44 validator keys with `validation_create {"key_type": "dilithium"}` on a standalone node.
3. Start three nodes from one genesis ledger, each with:
   ```ini
   [validator_key_type]
   dilithium
   [validation_seed]
   <its seed>
   [validators]
   <the three validator public keys>
   [features]
   Quantum
   [amendments]
   8BDE7A46A94C208C968B694659D99F89D5552A1F89F1879B7315AF2ADB3F390B Quantum
   ```
   plus `[peer_private] 1`, `[ips_fixed]` naming the other two nodes, a private `[network_id]`, and `--start --quorum 2`.
4. After a few ledgers, on each node: `server_info` → `info.last_close` (`proposers`, `converge_time_s`); `print` → the overlay's `traffic` entries `proposals` and `unknown`; the debug log's `onMessageRejected: propose` lines.
5. The same at `683bd971f0` for comparison.

Our scripts: [`privnet/run.sh`](../privnet/run.sh) (the network; `MODE=fresh` is step 3, the default mode starts on secp256k1 keys and switches each validator to ML-DSA-44) and [`privnet/propobs.py`](../privnet/propobs.py) (the measurements), driven by [`privnet/propsize-runs.sh`](../privnet/propsize-runs.sh). Full log of the runs: [`privnet/xrplf-bugs-2026-12-09.md`](../privnet/xrplf-bugs-2026-12-09.md).

## A possible direction

- Size the `TMProposeSet` bound from the key table, as `TMManifests` already is, for example `kSmallMessageBytes + maxPublicKeySize(EnabledAlgorithms::compiled()) + maxSignatureSize(EnabledAlgorithms::compiled())` (4,756 bytes on this branch; both helpers are `constexpr` in `KeyAlgorithm.h:408-436`).
- `TMSquelch` may need the same: its `validatorPubKey` is 1,312 bytes for an ML-DSA-44 validator, about 1,320 bytes in all against the same 1 KiB bound (`MessageLimits.h:522-525`). Squelching is off by default (`src/xrpld/core/Config.h:334-335`), so we did not test this one.
- A test that sends an ML-DSA-44 proposal through `invokeProtocolMessage` would catch a regression of this kind.
- The same bound would apply to Falcon-512 proposals (about 1,645 bytes with the key) if a branch with Falcon took in this merge.

## Environment

- `xrpld` built from source: xPack GCC 15.2.0, conan 2, Release, `-Dxrpld=ON -Dtests=OFF`. `xrpld version 0.0.0-dev+ab28517`, sha256 `b06458921fd72d070aa3d9e8e59a36448ac966296402eb98dce1876b6bb12a6f`; the comparison build `0.0.0-dev+683bd97`, sha256 `bab56ce04ff159c9a95b656b85735e751349d8290ad4d9e723eaf80152818af8`.
- Linux x86_64, three nodes on one machine, every socket on 127.0.0.1, `[peer_private] 1`, a private network ID. No public network was involved.

## Is this expected?

We may be missing context: for example, a planned change to how proposals carry keys, or a size bound for post-quantum proposals that lives elsewhere. If the 1 KiB bound is intended for these proposals, we would be glad to know how an ML-DSA-44 validator's proposals are meant to reach its peers.
