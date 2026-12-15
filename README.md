# xrpl-pq-lab

An independent test lab for **post-quantum signatures on the XRP Ledger**.

The XRPL Foundation (XRPLF) is trialling ML-DSA-44 (NIST FIPS 204, called "dilithium" in its code) on its AlphaNet test network, behind the `Quantum` amendment. This lab implements the same thing from scratch in Rust, then checks it against NIST's official vectors, XRPLF's own server (`xrpld`, branch `xrplf/quantum`) and XRPLF's xrpl.js. Every claim here comes with a test that was run and the record of that run.

## Results (3–4 December 2026)

| Check | Result |
|---|---|
| NIST ACVP ML-DSA-44 vectors (keyGen 25, sigGen 120, sigVer 60) | 205 / 205 pass |
| XRPLF's 95 seed → key vectors (`SecretKey_test.cpp`) | 95 / 95 identical |
| Forgeries: every byte of a signature, key and message flipped in turn | 17,770 / 17,770 rejected |
| XRPLF's `xrpld` as referee (standalone, offline, `Quantum` on): it accepts payments and a multisign signed by our Rust code, rejects a one-byte forgery, and our code verifies what `xrpld` signs | all checks pass |
| The same referee run with xrpl.js, plus Rust ⇄ xrpl.js on the same account, both ways | all checks pass |
| **Live on XRPLF's public AlphaNet** (NetworkID 24100) | 2 / 2 payments validated, tesSUCCESS |
| **A private network of XRPLF's own server with every validator on ML-DSA-44** ([`privnet/`](privnet/)) | runs, records 32 + 30 validations; found what it takes to start, restart and join one (below) |
| Our Rust validator engine as a listen-only peer on that network | 122 + 120 post-quantum proposals and validations checked, all valid; forgeries caught; an ML-DSA-44 peer identity verified |

The two AlphaNet payments, each signed with a 1,312-byte ML-DSA-44 key and a 2,420-byte signature:

| Signed by | Transaction | Ledger |
|---|---|---|
| our Rust SDK | `1B42FEC9084C1D326603DE1A9EF5AE25DEBD44FD4CA92074CB5D2BA823325C39` | 828741 |
| xrpl.js (checked by our SDK before submitting) | `AA3DBFE37DDD315C8023F544F24896BA6D8778EEF4717C97808276E45E323B5D` | 828745 |

Explorer: `https://custom.xrpl.org/alphanet.ws.xrplf.org/transactions/<hash>`. AlphaNet's public server keeps only about a day of history, so the full public record of both (signed blobs, metadata, ledger headers) is kept in [`referee/alphanet-proof-2026-12-04.json`](referee/alphanet-proof-2026-12-04.json).

Full write-up: [`referee/results-2026-12-03.md`](referee/results-2026-12-03.md).

**Running a post-quantum network (XRPLF `xrplf/quantum` @ee54310ad4):**
- A brand-new network whose validators all sign with ML-DSA-44 never forms: each node refuses the others' ML-DSA-44 peer identities until `Quantum` is enabled in a *validated* ledger, which a new network doesn't have yet.
- The same goes for a brand-new or restarted node joining such a network: it can't sync.
- `[features] Quantum` in the node's config fixes all of these. A database that already holds a validated ledger (`--load`) fixes the restart case.
- Full log: [`privnet/README.md`](privnet/README.md). Findings: [`privnet/results-2026-12-04.md`](privnet/results-2026-12-04.md).

**Kept current with XRPLF.** On 3–4 December, XRPLF pushed 36 commits to `xrplf/quantum` (@ee54310ad4 → @d3b91dc310), mostly hardening its Dilithium code. The library they use did not change. We read every code change against our SDK and engine:
- One gap was found and fixed: before `Quantum`, a Dilithium key in *any* signature object (multi-signers, counterparty, batch signers) must refuse the transaction.
- The SDK's token-length limits were aligned with the new ones.
- XRPLF's xrpld was rebuilt at d3b91dc310, and every run above was repeated against it: the referee with our SDK, with xrpl.js, and the cross-check; the private network with our engine listening; and the brand-new ML-DSA-44 network with `Quantum` off and on. **All pass, with the same outcomes as before.**
- Full log: [`referee/catchup-2026-12-04.md`](referee/catchup-2026-12-04.md).

**Catch-up #2.** On 4–6 December, XRPLF pushed 67 more commits to `xrplf/quantum` (@d3b91dc310 → @683bd971f0). They add new protocol on top of the Dilithium code: the `WitnessSeparation` and `OnChainManifests` amendments, `PQKeySet` (publish an ML-DSA-44 key once, then sign by a 21-byte reference), 33-byte validator references, and `SetManifest`. The library they use did not change.
- Every change was read against our SDK and engine. The review lists what we will need to add for networks that turn the new amendments on. Both amendments are off by default.
- XRPLF's xrpld was rebuilt at 683bd971f0, and every run above was repeated against it. **All pass, with the same outcomes as before:** with the new amendments off, the server treats our SDK, xrpl.js and our engine exactly as it did at d3b91dc310.
- Full log: [`referee/catchup-2026-12-07.md`](referee/catchup-2026-12-07.md).
- **Then the new features were built and tested (8 December).**
  - The SDK learned the new transaction types, signing by reference, and checking ledgers that store transactions without their signatures. The engine learned validator references and account references.
  - Against XRPLF's xrpld with both new amendments on, 12 of 12 referee checks pass, among them a `PQKeySet` fee of exactly 1,324 drops (1,323 is refused).
  - **A transaction drill on a private network** used three validators with ML-DSA-44 signing keys whose manifests were published on the ledger (`SetManifest`). They switched to 33-byte references in ledger 10, and our engine verified 835 proposals and 831 validations, all valid, about 97% of them by reference. Of 73 real transactions (good, forged and edge cases), 72 behaved as expected; the 73rd was the drill script resending an identical transaction.
  - Full log: [`privnet/drill-2026-12-08.md`](privnet/drill-2026-12-08.md).

**More algorithms.** XRPLF is trialling several post-quantum schemes on AlphaNet: ML-DSA-44, UOV, and since 7 December **Falcon-512**, which all six AlphaNet validators now sign with. This lab is adding each one the same way: a byte spec, the SDK, the engine, the referee, then a drill.

**UOV against the code AlphaNet runs (8 December).** XRPLF's xrpld was built from `xrplf/alphanet-uov-falcon` @8b755aec22, the post-quantum code AlphaNet runs, and started standalone with AlphaNet's network ID and post-quantum amendments. Our SDK's UOV port (46,591-byte keys, 135-byte signatures, AlphaNet's numbering) then ran real transactions through it.
  - **All eight UOV checks pass, on the first run**: keys derived the same way on both sides; `PQKeySet` at exactly 46,603 drops (46,602 is refused); payments signed by a 21-byte reference as master key, regular key, multi-signer and inside a `Batch`; forgeries refused; `terNO_PQ_KEY` (−1) for an unpublished key; delete and re-publish; a 93,474-byte UOV validator manifest written to the ledger for 9,348,400 drops, with xrpld's envelope equal to the SDK's byte for byte.
  - The ML-DSA-44 checks pass on the same binary, so AlphaNet's ML-DSA-44 behaves as the 5 December results showed.
  - Full log: [`referee/uov-auf-2026-12-08.md`](referee/uov-auf-2026-12-08.md). All 40 transactions of the run are in [`tx-log/`](tx-log/).

**Falcon-512 against the code AlphaNet runs (8 December).** The same xrpld, offline, judged our SDK's Falcon-512 (897-byte keys, 666-byte signatures).
  - **All nine Falcon checks pass**: keys and tokens derived the same way on both sides (rippled's seeded vector included); payments at the base fee, among them one signed twice from the same random stream to the same bytes, and one xrpld signed that our SDK verified; a payment multi-signed by Falcon, secp256k1, ML-DSA-44 and UOV keys together; a `Batch` with Falcon and ML-DSA-44 signers; a payment channel with a Falcon key; four kinds of forged Falcon signature refused; Falcon validator manifests written to the ledger (3,144 bytes for 315,400 drops, xrpld's envelope equal to the SDK's byte for byte), with secp256k1, Ed25519 and UOV keys mixed in.
  - The first run stopped on a check of the referee itself (a manifest's ledger address, reported by the SDK's tool under the wrong numbering), not on xrpld or the SDK's library; the second passed.
  - Full log: [`referee/falcon-auf-2026-12-08.md`](referee/falcon-auf-2026-12-08.md).

**All three algorithms on the public AlphaNet (8 December).** 28 transactions signed by our SDK on XRPLF's public AlphaNet, from five faucet accounts: ML-DSA-44, UOV and Falcon-512 payments; a UOV key published with `PQKeySet` at exactly 46,603 drops and used as master key, regular key, multi-signer and `Batch` signer; one payment multi-signed by all three algorithms; two mixed `Batch`es; a Falcon payment channel; and three `AccountDelete`s that returned the XRP to the faucet.
  - **All 28 as expected**: 19 applied (and 4 inner `Batch` payments), 9 forgeries refused at submit and never in a ledger.
  - Every validated one was photographed on AlphaNet's public explorer the same day: 23 screenshots, beside the transactions' cards in [`tx-log/screenshots/`](tx-log/screenshots/README.md).
  - Full log, with every transaction and its explorer link: [`referee/alphanet-drill-2026-12-08.md`](referee/alphanet-drill-2026-12-08.md).

**The same drill on AlphaNet's newer build (13 December).** By then AlphaNet's validators signed with SHRINCS keys, and ML-DSA-65, SLH-DSA-SHA2-128s and lattice confidential transfers were switched on (build `5f17c29`). The same 28 steps were signed by the same SDK binary.
  - **All 28 as expected, step for step the same as on 8 December**: 19 applied (and 4 inner `Batch` payments), 9 forgeries refused at submit with the same answers, the same fees to the drop. The only definitions change the SDK found was one new lattice field, which no step carries.
  - 23 explorer screenshots the same day, in [`tx-log/screenshots/`](tx-log/screenshots/README.md).
  - Not covered by this run: ML-DSA-65, SLH-DSA-SHA2-128s and SHRINCS keys. All three were added to our SDK and drilled the same night (next two paragraphs).
  - Full log: [`referee/alphanet-drill-2026-12-13.md`](referee/alphanet-drill-2026-12-13.md).

**ML-DSA-65 and SLH-DSA-SHA2-128s on AlphaNet (13 December).** XRPLF switched on both algorithms on AlphaNet that afternoon. The same evening our SDK gained both key types (test branch [`pq/mldsa65-slhdsa`](https://github.com/ilubxrp589/xrpl-sdk/tree/pq/mldsa65-slhdsa), features `mldsa65` and `slhdsa`), and it verifies XRPLF's own payment of each kind. The drill then signed every step with the SDK.
  - **All 31 submissions as expected.** 25 were applied, plus 4 inner `Batch` payments. They cover payments with each algorithm, each as another account's regular key, one payment multi-signed by both, two `Batch`es mixing them, and a payment channel keyed with each, claimed and closed. The 6 forgeries (flipped byte, cut signature, changed key header, forged claim signature) were all refused at submit.
  - All five accounts were deleted afterwards and both channels closed: 4,998.9994 of the 5,000 XRP went back to the faucet, and nothing of the drill is left on AlphaNet.
  - Explorer screenshots the same night, in [`tx-log/screenshots/`](tx-log/screenshots/README.md#alphanet-drill-mldsa65-slhdsa-2026-12-13).
  - Full log: [`referee/alphanet-drill-mldsa65-slhdsa-2026-12-13.md`](referee/alphanet-drill-mldsa65-slhdsa-2026-12-13.md).

**SHRINCS on AlphaNet (13 December).** SHRINCS is the hash-based scheme AlphaNet's validators have used since 11 December: a 49-byte key, and a signature that is either short and *stateful* (each leaf usable once) or 5,777 bytes and *stateless*. Our SDK gained SHRINCS keys the same night (test branch [`pq/shrincs`](https://github.com/ilubxrp589/xrpl-sdk/tree/pq/shrincs), feature `shrincs`, built on shrincs-rs, the library xrpld uses). That night it signed **stateless only**: reusing a stateful leaf lets anyone forge, and the SDK had no crash-safe counter yet. It verifies both kinds. It gained the counter the next night (next paragraph).
  - Before the drill, the SDK reproduced xrpld's and xrpl.js's SHRINCS test keys and verified all 15 SHRINCS signatures in AlphaNet's live validator list (9 stateful, 6 stateless).
  - **All 21 submissions as expected.** 17 were applied, plus 4 inner `Batch` payments. They cover SHRINCS payments (signing twice gives the same bytes), a SHRINCS regular key, one payment multi-signed by SHRINCS, ML-DSA-65 and SLH-DSA, two `Batch`es mixing them, and a payment channel with a SHRINCS key, claimed and closed. The 4 forgeries were refused at submit.
  - All five accounts were deleted afterwards: 4,998.99954 of the 5,000 XRP went back to the faucet, and nothing of the drill is left on AlphaNet.
  - Explorer screenshots the same night, in [`tx-log/screenshots/`](tx-log/screenshots/README.md#alphanet-drill-shrincs-2026-12-13).
  - Full log: [`referee/alphanet-drill-shrincs-2026-12-13.md`](referee/alphanet-drill-shrincs-2026-12-13.md).

**SHRINCS stateful signatures on AlphaNet (14 December).** Our SDK now also makes SHRINCS's short, use-once signatures: 548 bytes for an account key's first leaf, at most 1,031, and 32 per account key. It is opt-in per key, on the same test branch ([`pq/shrincs`](https://github.com/ilubxrp589/xrpl-sdk/tree/pq/shrincs) @`9a93202`). A leaf file holds the count: the next value is on disk before each signature, one signer at a time may use it, a missing or damaged file is refused, and every signature is checked before it is released. Once the 32 leaves are spent, the SDK signs statelessly.
  - **All 50 submissions as expected, and 9 of 9 checks on the signing machine.** One account spent all 32 leaves: 31 payments, 548 growing to 1,031 bytes, with one leaf lost on purpose to a crash and never used; then it signed statelessly. Also a stateful regular key, a multi-sign with one stateful and one stateless SHRINCS signer, two `Batch`es, and a payment channel with stateful signatures. The 5 forgeries, one of them claiming another leaf, were refused at submit.
  - The SDK then read every key's signatures back out of AlphaNet's history: each leaf used exactly once, and the lost leaf nowhere.
  - A Payment signed with leaf 0 is 688 bytes, against 5,917 signed statelessly.
  - All three accounts were deleted afterwards: 2,999.39896 of the 3,000 XRP went back to the faucet, and nothing of the drill is left on AlphaNet.
  - Explorer screenshots the same night, in [`tx-log/screenshots/`](tx-log/screenshots/README.md#alphanet-drill-shrincs-stateful-2026-12-14).
  - Full log: [`referee/alphanet-drill-shrincs-stateful-2026-12-14.md`](referee/alphanet-drill-shrincs-stateful-2026-12-14.md).

**Our engine learns ML-DSA-65, SLH-DSA and SHRINCS (14 December).** Our validator engine's post-quantum test branch ([`pq/algorithms`](https://github.com/ilubxrp589/xrpl-validator/tree/pq/algorithms)) now checks the three algorithms AlphaNet added on 13 December wherever it checks a signature (transactions, the validator list, manifests, proposals, validations, the peer handshake), each behind its own amendment, by the rules of xrpld 5f17c29, the code AlphaNet runs. Before this it refused AlphaNet's whole validator list, whose publisher signs with SHRINCS.
  - Transactions recorded on AlphaNet: the engine and xrpld agree on 102 of 102. AlphaNet's live validator list: 15 of 15 SHRINCS signatures verify.
  - **Listening to AlphaNet for 30 minutes:** 6,650 proposals and validations from its six SHRINCS validators, all valid; quorum on all 553 ledgers, each the hash AlphaNet's RPC calls validated.
  - **The mempool drill on private networks of the same code: 80 of 80 compared agree, 0 mismatches.** Each algorithm in every role (single, regular key, multi-sign, `Batch`, payment channels, SHRINCS stateless and stateful), 17 forgeries refused by both, and with the amendments off each one refused by both. The three validators, made with XRPLF's validator-keys tool, sent 1,133 SHRINCS proposals and validations, all valid in the engine.
  - One potential bug, on our findings page: with `QuantumShrincs` alone, xrpld seems to refuse its peers' SHRINCS validator manifests for their size, and the network never forms ([`findings/2026-12-14-shrincs-manifests-quantumshrincs-only.md`](findings/2026-12-14-shrincs-manifests-quantumshrincs-only.md)). AlphaNet also enables `QuantumUOV`, so it is not affected.
  - Full log: [`privnet/mempool-drill-2026-12-14.md`](privnet/mempool-drill-2026-12-14.md). All 86 rows are in [`tx-log/`](tx-log/), each with its screenshot.
  - **The same day, every key type as a payment-channel key and a message key.** xrpld refuses one whose type the network has not switched on; the engine had checked only the three new algorithms. It now follows xrpld's rule for every key type. On three private networks (the key-type amendments all off, all on, and mixed), 96 transactions: **95 agree, 1 documented difference, 0 mismatches**. The difference was written down before the run: the engine does not verify P-256 (`Passkey`) signatures, so it holds a P-256 claim that xrpld checks. AlphaNet enables `Passkey`. Full log: [`privnet/keytypes-drill-2026-12-14.md`](privnet/keytypes-drill-2026-12-14.md); all 96 rows are in [`tx-log/`](tx-log/), each with its screenshot.
  - **The same day, passkeys (P-256).** AlphaNet enables `Passkey`: an account can sign with a passkey, the kind phones and laptops use for website logins. Our engine had no P-256 code; it now checks plain P-256 signatures and passkey (WebAuthn) signatures as xrpld does, behind `Passkey`. Before the change it disagreed with xrpld on 51 of 94 test verdicts; after it, on none. On two private networks, with the test script acting as the phone: **Passkey on 41 of 41, off 39 of 39, 0 mismatches**, 1 documented difference (the engine checks no signing authority for any key). Worth knowing for wallets: xrpld takes only the low-S form of a P-256 signature, and authenticators don't normalise S. Full log: [`privnet/passkey-drill-2026-12-14.md`](privnet/passkey-drill-2026-12-14.md); all 160 rows are in [`tx-log/`](tx-log/), each with its screenshot.
  - **The same day, Lether's rules (lattice confidential payments), without the proofs yet.** AlphaNet enables `ConfidentialTransferLattice`, XRPLF's port of Lether: confidential MPT payments built on lattices. Our engine knew none of its rules. It now applies xrpld's rules for these transactions, lattice on and off (types, sizes, fees, gates, account state), everything except checking the proofs, which comes with our Rust port of the lattice maths. Before the change it said `Valid` to 80 of 163 test transactions that xrpld refuses or holds (wrong sizes, fees short of the floor, missing proofs); after it, to none. XRPLF's 13 AlphaNet transactions are judged as AlphaNet applied them, as before, now with their predicted results. On three private networks: **59 of 59 each, 0 mismatches**, 1 documented difference (a filler proof, which xrpld refuses and the engine cannot check yet). Full log: [`privnet/lattice-drill-2026-12-14.md`](privnet/lattice-drill-2026-12-14.md).
  - **15 December: Lether's proofs, checked in Rust.** Our SDK's test branch [`pq/lattice`](https://github.com/ilubxrp589/xrpl-sdk/tree/pq/lattice/crates/xrpl-lattice) has a pure-Rust verifier for all five Lether proofs (no C, no unsafe code). XRPLF's 5 AlphaNet proofs verify and their forgeries fail; against XRPLF's C code, 250 genuine and 11,690 changed proofs got the same verdict from both, and neither accepted a changed one. The engine now checks the proofs too. On a private network with genuine proofs made by XRPLF's own prover: **94 of 94 as expected, 0 mismatches**, every proof judged as xrpld judged it; lattice off and ConfidentialTransfer off 10 of 10 each. Full log: [`privnet/lattice-proofs-drill-2026-12-15.md`](privnet/lattice-proofs-drill-2026-12-15.md).
  - **15 December: Lether's proofs, made in Rust.** Our SDK's Rust prover makes all five Lether proofs: in our tests 10,000 of them, every one accepted by our verifier and by XRPLF's C verifier (the one xrpld calls). The drill again, every proof ours: on a private network **112 of 112 as expected, 0 mismatches**; xrpld applied all 23 transactions carrying our genuine proofs, including amounts of 0, 1 and 2^32 − 1, refused all 23 forgeries, and the engine judged all 45 of its proof checks as xrpld did. Full log: [`privnet/lattice-ours-drill-2026-12-15.md`](privnet/lattice-ours-drill-2026-12-15.md). While porting the prover we traced XRPLF's and wrote up a question: [`findings/2026-12-15-lether-prover-signs-and-rejection.md`](findings/2026-12-15-lether-prover-signs-and-rejection.md).
  - **15 December: Lether Sends with credentials.** The engine now checks a Lether Send's credentials as xrpld does (valid and accepted, deposit authorization by credentials, expiry): on a private network **36 of 36 as expected, 0 mismatches**, every prediction equal to xrpld's. Full log: [`privnet/lattice-credentials-drill-2026-12-15.md`](privnet/lattice-credentials-drill-2026-12-15.md).

**The mempool drill: xrpld and our engine, verdict by verdict (8 December).** The last drill of the program. On a private network of the code AlphaNet runs (three validators on UOV validator tokens, every post-quantum amendment on), 57 transactions of every algorithm, all signed by our SDK, were each checked by our validator engine's mempool against the network's state at that moment, then submitted to xrpld; a second network with the amendments off took 11 more.
  - **Of 68 compared, 58 agree and 10 are known differences the mapping predicted (written before the run): 0 mismatches.** Every check the mempool makes agreed with xrpld: all three algorithms' signatures, valid and forged in every way (flipped byte, wrong length, swapped reference, Falcon's unpadded, non-zero-padded and wrong-header forms), `F1` references resolved from the live ledger, an unpublished one held with `terNO_PQ_KEY`, a forged `PQKeySignature`, the `SetManifest` envelope and the amendment gates.
  - The known differences are the mempool's documented limits, measured live for the first time: it verifies no multi-signature or `BatchSigner`, it has no open ledger, and it runs no preflight, fee floor or account check.
  - The engine gained an example that reads a live network's state over RPC for its mempool; the SDK's tool gained a UOV validator-token command (the validators ran on its tokens) and reports Falcon manifest entries under AlphaNet's numbering.
  - Full log, every transaction with both verdicts: [`privnet/mempool-drill-2026-12-08.md`](privnet/mempool-drill-2026-12-08.md). All 71 rows are in [`tx-log/`](tx-log/), each with its screenshot.

**UOV and Falcon-512: our SDK against XRPLF's xrpl.js, both ways (8 December).** The cross-check made for ML-DSA-44 on 4 December, now for the other two algorithms. It uses xrpl.js `xrplf/alphanet-quantum-uov` @cfd6d692ab (UOV, AlphaNet's numbers) and `xrplf/falcon` @3522e88f8f (Falcon-512, noble 0.7.1), with the same offline xrpld of AlphaNet's code as the referee.
  - **All checks pass (UX0–UX6, FX0–FX7), and the libraries never disagree:** 649 UOV and 1,052 Falcon comparisons, each with xrpld where it answers too.
  - The same keys from the same seeds: 64 UOV seeds and **123 Falcon seeds**. Until now, xrpl.js's Falcon key generation had been shown equal to PQClean's for one seed only.
  - Given one UOV salt, both libraries signed a `PQKeySet`, a payment and a `Signers` entry to the same bytes. Given the same 88 random bytes, PQClean (our SDK) and noble (xrpl.js) made the same Falcon-512 signatures.
  - Each library verified the other's signatures and xrpld's. Payments multi-signed by both libraries' Falcon and UOV signers together, and `Batch`es with one library's outer signature and the other's `BatchSigner`, were applied. Forgeries were refused by both libraries and by xrpld.
  - What xrpl.js lacks is listed with the code: Falcon key tokens, `PQKeySignature`, on-chain manifests, and one branch with both algorithms.
  - Full log: [`referee/xrpljs-crosscheck-2026-12-08.md`](referee/xrpljs-crosscheck-2026-12-08.md). All 67 transactions are in [`tx-log/`](tx-log/), each with its screenshot.

**Our engine listens to the public AlphaNet (8 December).** Our validator engine's own peer code joined XRPLF's public AlphaNet as a listen-only peer for 45 minutes (James's go: it answers pings and sends nothing else, and asks the hub to keep its address out of its public `/crawl`). AlphaNet's six validators sign with Falcon-512.
  - **10,798 proposals and validations, all from the six validators, all valid**; a flipped byte in any of them is refused (checked offline on the whole capture).
  - AlphaNet's validator list (Falcon-signed) verified in the engine; the engine's own tally reached quorum on **883 ledgers, and all 883 are the hashes AlphaNet's public RPC calls validated**.
  - Also received: the hub's 36 cached manifests (ML-DSA-44, UOV and classic ones of keys no longer listed among them, all verified), its list again, relayed transactions, and requests for ledgers we did not answer.
  - Full log: [`alphanet/live-listen-2026-12-08.md`](alphanet/live-listen-2026-12-08.md).

**Our engine learns UOV validators' manifests by itself (8 December).** No validator list carries a UOV manifest: peers gossip it and the ledger stores it (`SetManifest`). The engine now keeps manifests as xrpld does, from the list, from peers and from the ledger (the highest sequence wins, whatever the source), and on a private network of XRPLF validators whose signing keys are UOV it was given **no manifest file**:
  - with peers only, it resolved all three validators within 2 seconds; with the **ledger only**, within 18 seconds (read below quorum, as XRPLF's newest UOV branch does); every message it could resolve was valid;
  - when one validator **rotated** its key (the validators put the new manifest on the ledger themselves) and another's master key was **revoked** on the ledger, it followed both, ending with exactly what xrpld held.
  - Full log: [`privnet/uov-learn-2026-12-08.md`](privnet/uov-learn-2026-12-08.md). All 22 transactions of its three attempts are in [`tx-log/`](tx-log/), each with its screenshot.

**The mempool drill again, against the engine's complete mempool check (9 December).** The ten differences of 8 December were gaps in our engine's mempool; it now runs xrpld's whole signature check (every multi-signer, counterparty, sponsor and batch signer, with every key type), the local checks, a preflight subset and a preclaim subset (the account, a used sequence, the fee floor, the balance), in xrpld's order and with xrpld's result codes. The same two private networks of the code AlphaNet runs took the same transactions and 41 more.
  - **107 of 109 compared agree, 2 are documented, 0 mismatches.** Eight of the ten differences of 8 December now agree; the two left are deliberate: the engine has no open ledger (a key published in xrpld's open ledger is held until a validated ledger holds it) and refuses fees above 10 XRP as a local policy (now configurable).
  - The rows added, all in agreement: multi-signatures with signers of each of the five key types, `Batch`es with batch signers of every type, a forgery of each, Batch's rules, and the classic refusals (a used sequence, an unfunded account, the `NetworkID` rule, an oversized memo, a bad flag, a fee above the balance, the owner-reserve fee).
  - Full log: [`privnet/mempool-drill-2026-12-09.md`](privnet/mempool-drill-2026-12-09.md). All 118 rows are in [`tx-log/`](tx-log/), each with its screenshot.

**The AlphaNet soak's findings, acted on and drilled (9 December).** The eight-hour soak on AlphaNet found four places where our engine's mempool judged AlphaNet's real transactions otherwise than AlphaNet did, all in how it decodes a transaction. The engine now checks a transaction's signature over its own bytes, refuses a field it cannot read as xrpld refuses a field it does not know, and runs a `Batch`'s inner `PQKeySet` checks as xrpld does. On a private network of the code AlphaNet runs, 27 transactions of those kinds:
  - **23 of 25 compared agree, 2 are documented, 0 mismatches.** `MPTokenIssuanceCreate` with a `MaximumAmount`, signed with secp256k1, Falcon-512, ML-DSA-44 and a UOV reference: applied and `Valid` (the engine refused every one on AlphaNet). A `Batch` holding a UOV `PQKeySet`: applied and `Valid`, and a missing, foreign, flipped or short inner `PQKeySignature` `temINVALID_INNER_BATCH` from both.
  - The 2 documented: fields of rippled 3.5.0 the engine's codec does not know (`IssuerEncryptionKey`, `VaultCreate`'s `VaultKind` and dates), applied by xrpld and refused by the engine as unknown fields, not as forged signatures, until the engine builds with a newer codec.
  - Full log: [`privnet/soak-findings-drill-2026-12-09.md`](privnet/soak-findings-drill-2026-12-09.md). All 27 rows are in [`tx-log/`](tx-log/), each with its screenshot.

**Our engine's main branch on the SDK's published codec, drilled against xrpld 3.5.0 (9 December).** The fixes above moved from the post-quantum test branch into a branch of the deployed engine, which now builds on our SDK's published core (`halcyon-xrpl-core` 0.9, rippled 3.5.0's definitions) instead of an old fork of its codec. On a private network of XRPLF's released xrpld 3.5.0, 24 transactions, each judged by the engine after the switch and by the deployed one:
  - **24 of 24 agree with xrpld after the switch, all as expected.** `MPTokenIssuanceCreate` with a `MaximumAmount` of 7, 16, 19 and 3 digits: applied, `Valid` (the deployed engine refused all four); a field no rippled defines put into a signed transaction: refused by xrpld and now by the engine (the deployed engine called it `Valid`); forgeries refused by both.
  - Both engines' peer handshakes accepted by xrpld, and each replayed the run's 50 ledgers to xrpld's account hash, every one a match.
  - Full log: [`privnet/mainline-codec-drill-2026-12-09.md`](privnet/mainline-codec-drill-2026-12-09.md). All 24 rows are in [`tx-log/`](tx-log/), each with its screenshot.

**Our engine's post-quantum branch on the SDK's own codec, drilled (9 December).** The post-quantum test branch made the same switch, onto the SDK's own codec with its post-quantum work, and now reads each transaction with the numbering of the network it is on (AlphaNet's, `xrplf/quantum`'s, or the node's own `server_definitions`). The soak-findings drill again on a private network of the code AlphaNet runs, and a few rows on a standalone `xrplf/quantum` node:
  - **38 of 38 compared agree, 0 documented, 0 mismatches** (the morning's run: 23 of 25, 2 documented). The two fields the engine's old codec did not know, `IssuerEncryptionKey` and the closed-ended `VaultCreate`'s, are now read: applied and `Valid`, and their forgeries refused for the signature by both.
  - A field of AlphaNet's other feature branches, sent to a network of the post-quantum branch alone: refused as an unknown field by xrpld and by the engine. On `xrplf/quantum`: ML-DSA-44 transactions, a `PQKeySet` and a payment by reference, all agreeing.
  - Full log: [`privnet/codec-switch-drill-2026-12-09.md`](privnet/codec-switch-drill-2026-12-09.md). All 40 rows are in [`tx-log/`](tx-log/), each with its screenshot.

**Two potential bugs in XRPLF's post-quantum code, checked live (9 December).** Two places where the code read as if it would refuse honest post-quantum validators were each tested on a private network of our own, against a control. Both reproduced:
  - on `xrplf/quantum` @ab285170bf (rippled 3.5.0 merged in), every ML-DSA-44 proposal (3,814 bytes) appears to be dropped by 3.5.0's 1 KiB proposal bound: 0 proposers and 15-second rounds on every node, against 2 proposers and 2-second rounds at the previous head;
  - on `xrplf/alphanet-uov-falcon` @8b755aec22, a network with `QuantumFalcon` alone appears to refuse its validators' Falcon manifests from peers (3,144 bytes against a 358-byte bound): validators on tokens are never trusted and no ledger validates, while the same network with `QuantumUOV` or `Quantum` also on, or without manifests, forms in about 40 seconds.
  - Each has a public page with the reproduction and a possible fix direction, worded as a question, in [`findings/`](findings/README.md). Full log: [`privnet/xrplf-bugs-2026-12-09.md`](privnet/xrplf-bugs-2026-12-09.md). The referee's standalone checks at ab285170bf: [`referee/catchup-2026-12-09.md`](referee/catchup-2026-12-09.md).

## What's here

- [`research/rippled-dilithium-spec.md`](research/rippled-dilithium-spec.md): exactly what XRPLF's code does with ML-DSA-44, byte for byte, with `file:line` citations at pinned commits. It covers which FIPS 204 variant, the key and signature encodings, seed → key derivation, what gets signed on each surface, and where the XLS draft text and the code differ.
- [`research/rippled-uov-spec.md`](research/rippled-uov-spec.md): the same for XRPLF's draft **UOV** (OV-Ip) work. It has a 46,591-byte key that is published once and then referenced by a 21- or 33-byte ID. Updated 8 December to XRPLF's current branches; that code is still a draft and changing.
- [`research/rippled-falcon-spec.md`](research/rippled-falcon-spec.md): the same for **Falcon-512** (round-3 Falcon from PQClean, 897-byte keys, 666-byte padded signatures, randomized signing, a seeded key derivation of its own).
- [`research/alphanet-build-plan.md`](research/alphanet-build-plan.md): what AlphaNet actually runs (one branch carries ML-DSA-44, UOV and Falcon), the wire numbers it uses against XRPLF's development branches, and which xrpld builds our referee uses.
- [`referee/`](referee/): the referee harness (`run.sh`, `referee.py` with its ML-DSA-44, UOV and Falcon suites and their xrpl.js cross-checks, `xrpld.cfg`, `xrpld-alphanet.cfg`), the xrpl.js driver (`xrpljs_tool.cjs`, ML-DSA-44, UOV and Falcon-512), the AlphaNet scripts (`alphanet_proof.py`, `alphanet_drill.py`) and the full request/response transcripts of every run. Throwaway test secrets are redacted; everything needed to check the signatures is kept.
- [`tx-log/`](tx-log/): every transaction the lab has submitted (referee runs, AlphaNet, the private-network drill), one row per submission, refused ones included, with its hash, signer, key types, results and source record, as CSV and JSON, and a picture of each (and of each AlphaNet transaction's page on the public explorer). `build_log.py` rebuilds it from the records.
- [`alphanet/`](alphanet/): our engine listening to the public AlphaNet (`listen.sh`, `compare_ledgers.py`, the run's summary and log).
- [`findings/`](findings/README.md): potential bugs in XRPLF's post-quantum branches that we confirmed live, each with its reproduction, worded as a question.
- [`privnet/`](privnet/): the private post-quantum network: `run.sh` (rolling switch, restart, join, and brand-new-network modes, localhost only), `capture.cjs`, every run's log, the recorded validations and proposals, and the [full log](privnet/README.md).
- [`sdk-test-build/PLAN.md`](sdk-test-build/PLAN.md): the byte rules, the libraries (RustCrypto `ml-dsa` 0.1.2, cross-checked against `fips204` 0.5.0) and the four proofs.

## Status

- The Rust implementation is on the [`pq/dilithium`](https://github.com/ilubxrp589/xrpl-sdk/tree/pq/dilithium) branch of [ilubxrp589/xrpl-sdk](https://github.com/ilubxrp589/xrpl-sdk), behind the opt-in `pq` cargo feature. It is a test branch: not merged into `main` and not released on crates.io. Start with `crates/xrpl-core/src/crypto/dilithium.rs` and the tests `crates/xrpl-core/tests/dilithium*.rs`.
- Nothing here is a mainnet plan. `Quantum` is not in any `xrpld` release, and XRPLF says AlphaNet is not a mainnet plan or a date.
- `ml-dsa` 0.1.2 has not been independently audited. This is test work, not production cryptography.

## License

MIT, with an attribution requirement: see [LICENSE](LICENSE).
