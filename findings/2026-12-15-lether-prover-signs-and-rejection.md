# Potential bug: in XRPLF/lether's prover, the bimodal signs stop being random after two rounds, and z3–z5 appear to be rejected against zero

**Summary.** XRPLF's Lether library (`XRPLF/lether`, branch `c2-xrpld` @`e8733926`, the version xrpld 5f17c29's build
uses for `ConfidentialTransferLattice`) makes its approximate range proofs with bimodal rejection sampling, which
relies on a fresh random sign β for each attempt. We traced XRPLF's prover over 2,000 Send proofs and 1,000 refresh
proofs. From the third attempt on, the signs are no longer random: an unsigned bit counter wraps around and is never
refilled, so β4 and β5 are always +1 in round 3, and all three signs are +1 in rounds 4 to 10. In 10 of the 2,000
Send proofs the loop reached round 11, where the code shifts by 32 bits or more, which is undefined behaviour in C.
Reading the same function, we also think the rejection of z3, z4 and z5 runs against a zero vector when q fits in one
64-bit limb, as Lether's does; we have not traced that one. Both concern the **prover** and what its proofs might
reveal about the hidden values. They do not affect verification, and nothing here lets anyone forge a proof. We are
not cryptographers and may be missing context, so we would like to ask whether this is expected.

| | |
|---|---|
| Code | XRPLF/lether `c2-xrpld` @`e8733926a686d872d838ee87d60523a6b98e09e5` (2026-12-09): `src/lin-proofs.c`, `src/lnp-quad.c`, `src/grandom.c` |
| Used by | xrpld 5f17c29 (the code AlphaNet runs) links this library for `ConfidentialTransferLattice`. xrpld itself only **verifies** proofs; it calls the prover only in its test helpers (`src/test/jtx/impl/LatticeConfidential.cpp`). Whoever makes proofs with this library (a wallet, a test tool) is affected; validators are not |
| Seen on | XRPLF's prover code, built on our build machine (gcc, `-O2`, x86-64) with one trace line added in the loop below, called with random witnesses; not on a network |
| Status | **sign counter: reproduced by tracing** (2,000 Send and 1,000 refresh proofs); zero vector in the z3–z5 rejection: **read in the code, not traced** |

## What we saw: the signs (traced)

The approximate range proofs' loop (`lin-proofs.c`, from line 2305) draws three signs β3, β4, β5 per round from one
random byte. Counting, for each round reached, which sign triples occurred (Send, 2,000 proofs):

| Round | Proofs reaching it | Sign triples seen (β3, β4, β5) | Bit counter in → out |
|---|---|---|---|
| 1 | 2,000 | all 8, roughly uniform | 8 → 5 |
| 2 | 1,151 | all 8, roughly uniform (β3 is round 1's β5 bit again) | 5 → 2 |
| 3 | 659 | only (−1, +1, +1) and (+1, +1, +1): **β4 = β5 = +1 always** | 2 → 4,294,967,295 |
| 4 to 10 | 397 down to 14 | only **(+1, +1, +1)** | keeps falling from 4,294,967,295 |
| 11 to 14 | 10, 5, 3, 2 | mixed again: the shift is now 32 or more (**undefined behaviour**); on this build it wraps and re-reads round 1's byte | |

Refresh, 1,000 proofs: round 3 reached by 110 (11%), the deepest round 7, never round 11; the same pattern, with
rounds 4 to 7 all (+1, +1, +1).

## The code

```c
/* lin-proofs.c, e873392 */
2062:  uint8_t rbits;
2063:  unsigned int nrbits, outlen, loff, off;
 ...
2312:      if (nrbits <= 0)                  /* for an unsigned int: only when exactly 0 */
2313:        {
2314:          rng_urandom (rstate_signs, &rbits, 1);
2315:          nrbits = 8;
2316:        }
 ...
          beta3 = (rbits & (1 << (8 - nrbits))) >> (8 - nrbits);
          nrbits -= 1;
 ...
          beta4 = (rbits & (1 << (8 - nrbits + 1))) >> (8 - nrbits + 1);
          nrbits -= 1;
 ...
          beta5 = (rbits & (1 << (8 - nrbits + 1))) >> (8 - nrbits + 1);
          nrbits -= 1;
```

Three signs are taken per round, and the byte is refilled only when the counter is exactly 0 at the top of a round.
From 8 it goes 8 → 5 → 2, and in round 3 it passes 0 inside the round (2 → 1 → 0 → 4,294,967,295) without stopping
at the top. From then on `8 - nrbits` (+1) is 8 or more, so the bit read lies outside the 8-bit `rbits`: it is 0, and
the sign is +1. From round 11 the shift reaches 32, which C does not define.

## Also read in the same function (not traced)

1. **z3, z4 and z5 appear to be rejected against zero.** When q fits in one limb (`Rq->q->nlimbs == 1`, Lether's
   44-bit q), the fast paths at lines 2442, 2520 and 2600 add β·R·s straight into `z3coeffs` (and z4, z5) from a
   local array, and never write `y3coeffs` (`y4coeffs`, `y5coeffs`), which line 2440 (and its twins) set to zero. The
   rejection at lines 2677, 2690 and 2702 then calls `rej_bimodal (…, z3coeffs, y3coeffs, …)` with that zero vector,
   which accepts with probability 1/M whatever z3 is. If we read this right, z3 to z5 are published as y + β·R·s with
   no rejection that depends on R·s, and the fixed signs above would then shift them all the same way.
2. **z2's bimodal step** (`lnp-quad.c:267-268`) is called with `stdev1sqr` rather than `stdev2sqr`, and with `c·s2`
   without a sign.
3. **The Gaussian sampler keeps static state** (`grandom.c:109-110`: `static int pos; static uint64_t bits;`), shared
   by every proof and every thread of the process, so a proof's randomness depends on what was sampled before it.
4. `ASSERT` is compiled out (`config.h:29`), so the prover does not check its witness first, and its rejection loops
   have no bound.

## Why it may matter

Bimodal rejection sampling (Ducas, Durmus, Lepoint and Lyubashevsky, 2013) makes a published z independent of the
secret R·s only when β is a fresh uniform sign at every attempt and the rejection uses R·s itself. With β fixed to
+1, the accepted z is no longer centred independently of R·s, and if the rejection uses zero it is not corrected at
all. R·s comes from the witness (the hidden amounts, balances and encryption randomness). We have **not** measured
whether, or how much, a proof reveals; we only note that the argument the scheme relies on seems not to apply.

## Reproduce

1. Build XRPLF/lether `c2-xrpld` @`e8733926` as xrpld's build does.
2. In `lin-proofs.c`, print the round number, `nrbits` on entry and exit, and β3, β4, β5 in each round of the loop
   that starts at line 2309 (one line of `fprintf` to stderr).
3. Make Send proofs with random witnesses through `lether_send_prove`, and count the sign triples per round.

## A possible direction

Draw a fresh byte at the start of every round (or make the counter signed and refill when fewer than three bits
are left), use R·s as the bimodal step's vector in the one-limb paths as the other path does, and keep the sampler's
state in the caller's RNG state rather than in statics.

## Our side

Our SDK's Rust prover (test branch [`pq/lattice`](https://github.com/ilubxrp589/xrpl-sdk/tree/pq/lattice/crates/xrpl-lattice),
see its `UPSTREAM.md`) draws three fresh signs every round, rejects z3 to z5 on R·s and z2 by LNP22's Rej1, keeps no
state between proofs, checks the witness first and bounds every loop. Its proofs are accepted by XRPLF's C verifier,
the one xrpld calls: 2,000 of each of the five relations in our tests. Its average number of rounds matches what the
rejection steps predict.
