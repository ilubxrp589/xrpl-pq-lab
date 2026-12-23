# The slow proofs on a graphics card (2026-12-23)

**Result: the proof that moves a confidential balance to the new keys took 105 seconds on an RTX 3080, and 1 hour 30 minutes
on the processor of the same machine, from the same input: about 52 times faster.** The proof that recovers an account from its
seed took 2 to 5 seconds instead of 97 to 228. The GPU-made proofs are ordinary ones: xrpld applied three of them on private
networks, and copies with one bit or byte changed were refused.

![Time to make the same proof: 1 h 30 min on the processor, 2 min 34 s on an RTX 3060, 1 min 45 s on an RTX 3080](gpu-proofs-2026-12-23.svg)

**Why it matters to us.** Only the person who moves a balance makes the first proof. Testing that move cost over an hour a try; now
it costs two minutes. **It does not make a validator faster:** checking a proof took 16 ms on the processor, and needs no GPU.

**Whose work this is.** The GPU code is RISC Zero's own; we only switched it on. The program being proved is XRPLF's. Ours are
the small tool around them ([`gpu-prover`](../gpu-prover)), the measurements and the drill. XRPLF's published prover code
shows no GPU option; we don't know what they use themselves.

## The times

One throwaway input (31,925 bytes), every proof 223,290 bytes.

| Run | Time | Card memory | Hottest | Most power |
|---|---|---|---|---|
| RTX 3080 (10 GB), three runs | 105.0, 104.8, 105.0 s | 6,948 MiB | 52 °C | 202 W |
| RTX 3080, a fourth, for the real move (new input) | 105.7 s | 6,924 MiB | 52 °C | 202 W |
| RTX 3060 (12 GB), one run | 154.1 s | 5,689 MiB | 60 °C | 100 W |
| Processor (Ryzen 5 4500, 6 cores, 12 threads), one run | 5,418.9 s | | | |

- The cards ran at their usual limits here: 239 W for the 3080, 100 W for the 3060. The 3080 was busy 67% of the time.
- The GPU runs used half-size pieces (58 of up to 2^19 cycles), the processor the default (28 of 2^20). See "What went wrong".
- **Our earlier processor proofs took longer,** 7,737 to 8,497 s ([key moves](keymoves-drill-2026-12-22.md),
  [clawback](clawback-drill-2026-12-22.md)). They had other inputs, and our older tool called RISC Zero's ready-made `r0vm`
  program instead of building the prover in. The seed proofs below differ the same way: 140 to 146 s then, 97 s now for
  secp256k1. We did not look into the reason, and compare only the same input here.

## A real move with a GPU-made proof

Private network of three validators on 127.0.0.1, our own merge of XRPLF's public branches (`0.0.0-dev+25d0806`), not
AlphaNet's build. The expected results were in the driver before the run. **4 of 4 as expected, and our engine predicted each
result:**

| | What | xrpld |
|---|---|---|
| G1 | The issuer's key moves to a lattice key | `tesSUCCESS` |
| G2 | The holder's Migrate, a GPU-made proof with one byte changed | `tecBAD_PROOF` |
| G3 | The holder's Migrate, a GPU-made proof | `tesSUCCESS` |
| G4 | The issuer claws back the 300, now in the lattice form | `tesSUCCESS`, outstanding amount 0 |

## The other slow proof: recovering an account from its seed

`QuantumRecover` moves an account with an old key to a new one, with a proof that you know its seed. **On the RTX 3080 that
proof took 2 seconds for a secp256k1 account and 5 for an Ed25519 one; the processor took 97 and 228.** XRPLF publishes this
prover. We switched the GPU on from the build command and left its source as it is, except for one added call for the Ed25519
proof on the 3080 (see "What went wrong"). Same input in each row, by the prover's own clock:

| Key of the old account | RTX 3080, three runs | RTX 3060, one run | Processor, one run | 3080 against processor |
|---|---|---|---|---|
| secp256k1 | 2.0, 1.9, 1.9 s | 2.7 s | 97.1 s | 50 times faster |
| Ed25519 | 5.0, 5.0, 5.0 s (half-size pieces) | 5.9 s | 227.8 s | 46 times faster |

Every proof is 223,330 bytes. Our engine accepted each one and refused each with one byte changed.

Then on a private network like the one above, with QuantumSunset voted in (it stops the old kinds of keys from signing):

| | What | xrpld |
|---|---|---|
| R1 | Recover the secp256k1 account, a GPU-made proof with one byte changed | `tecBAD_PROOF` |
| R2 | Recover the secp256k1 account, a GPU-made proof | `tesSUCCESS`, its new key set, its old one disabled |
| R3 | That account pays, signed by its new key | `tesSUCCESS` |
| R4 | Recover the Ed25519 account, a GPU-made proof | `tesSUCCESS`, its new key set, its old one disabled |
| R5 | That account pays, signed by its new key | `tesSUCCESS` |

**xrpld gave the expected result 5 of 5 times. We count 3 of 5 in this run,** because our engine was expected to predict R2 and R4 and
answered "unknown" to both. The proofs are not the reason: see below.

## What went wrong

- **The default piece size does not fit a 10 GB card.** The first try stopped after 3 seconds. Our driver then overwrote its log
  with the next try's, so we ran it once more by hand to read the error: `Failure during hash_rows … "out of memory"`. In
  half-size pieces it fits. The Ed25519 seed proof was the same: too big for the 3080 until we added one call to XRPLF's prover,
  for half-size pieces (`.segment_limit_po2(19)`). The 3060 has 12 GB and made it unchanged, using 9,575 MiB.
- **Our engine held on to a finished transaction.** It keeps a list of transactions still waiting for a ledger. One that uses a
  ticket stays on that list until its deadline (`LastLedgerSequence`), even when a ledger already has it. So after R1 it answered
  "unknown" for R2 and R4. The same engine without that list predicted `tesSUCCESS` for both. **Fixed the same day:** it now
  drops the transaction once a ledger has used the ticket. We ran the whole seed drill again with the fix: 5 of 5 as expected
  (`…-gpu-w-rerun.json`; builds ran beside it, so its processor times are not comparable and are not used here).
- **Our proofs work only on our own networks.** A program's ID depends on where it is built, and a server accepts only the ID it
  was built with. For the balance move, ours is `e59c8e54…4d45` and XRPLF's `6bad0894…cc6b`; for the seed proof, ours is
  `4f69bda4…6d52`, also not XRPLF's. The programs' source files are XRPLF's, unchanged.

## Do it yourself

You need an NVIDIA card, its driver and CUDA (here: driver 595.71.05, CUDA 12.6), Rust (here 1.97.1) and RISC Zero's Rust
toolchain. RISC Zero 3.2.0.

```sh
# in this repo's folder: XRPLF's branch, at fb83da2288, for the program that is proved
git clone -b xrplf/confidential-balance-move https://github.com/XRPLF/rippled compose
git -C compose checkout fb83da2288
cd gpu-prover
cargo build --release --locked                   # the processor version: 28 minutes here, 4 build jobs
cargo build --release --locked --features cuda   # the GPU version: 51 minutes more
target/release/migrate-prove-gpu prove <input> <proof> 19   # 19: pieces of 2^19 cycles, about 7 GB of card memory
target/release/migrate-prove-gpu verify <proof>
```

The seed prover, in `compose/crates/recover/prover` (about 50 minutes more here):

```sh
cargo build --release --locked --features risc0-zkvm/prove,risc0-zkvm/cuda
```

The input holds secrets. Ours came from our SDK's `migrate-witness`, from throwaway accounts, and was shredded afterwards.

## What this does not show

- One machine, one version. Other cards will differ, and the processor and the 3060 ran once each per proof.
- The seed proofs were too short for good card readings (we read the card once a second), so the table leaves them out.
- Our program IDs are not XRPLF's, so nothing here was tried on AlphaNet, where these features are off.

**Records:** `drill-transactions-2026-12-23-gpu-{g,w}.json` hold every row, every run's figures and the failed tries; driver
[`gpu_drill.py`](gpu_drill.py). No record holds a seed or an input; one error message had a folder path, now shortened.
