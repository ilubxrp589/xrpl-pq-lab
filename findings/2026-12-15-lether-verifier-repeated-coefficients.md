# Potential bug: in XRPLF/lether's proof checks, the two repetitions of the bit and range checks use the same random coefficients

**Summary.** Lether's proofs (`XRPLF/lether`, branch `c2-xrpld` @`e8733926`, the version xrpld 5f17c29 uses to check
every `ConfidentialTransferLattice` proof on AlphaNet) bundle many equations into a few random combinations, and repeat
that λ/2 = 2 times. The function that adds two of those equations, `___schwartz_zippel_accumulate2`, draws its random
coefficients again in each repetition from the same seed and the same domain, so both repetitions get the **same**
coefficients. The two equations it adds are the bit check (the committed bits are 0 or 1) and the balance range check
(the bits add up to the amount and the balance). The other equations draw fresh coefficients for each repetition. We
confirmed this by running XRPLF's verifier, with one print line added, on 100 honest proofs. The same loop is in
LaZer, the library Lether is built on. We do **not** know whether it weakens anything: the same sums also hold
equations with fresh coefficients, and there may be a reason it is fine. We have not tried to make a false proof, and
honest proofs are not affected. We are not cryptographers and may be missing context, so we would like to ask whether
this is intended.

| | |
|---|---|
| Code | XRPLF/lether `c2-xrpld` @`e8733926a686d872d838ee87d60523a6b98e09e5` (2026-12-09), `src/lin-proofs.c`: `___schwartz_zippel_accumulate2` (line 3243, the draw at 3267), called by the bit check (`___schwartz_zippel_accumulate_bin`, line 3837) and the balance range check (`___schwartz_zippel_accumulate_range`, line 4150). The same function, with the same draw inside the loop, is in LaZer (`lazer-crypto/lazer` `main` @`b958e247a2`, 2026-10-09, `src/lin-proofs.c` line 2228) |
| Used by | xrpld 5f17c29 checks every Lether proof with this code (`ConfidentialTransferLattice`, enabled on AlphaNet). Lether's prover uses the same function |
| Seen on | XRPLF's code, built on our build machine with one print line added; 100 honest proofs (20 of each relation, random witnesses) made and then checked by it; not on a network |
| Status | **the repeated coefficients: confirmed by running**; whether it matters: unknown, our question |

## What we saw

We printed the coefficients `___schwartz_zippel_accumulate2` draws in each repetition while XRPLF's verifier checked
honest proofs, and, for contrast, the ones the β3 check draws for its two repetitions.

| Relation | Proofs (all accepted) | Calls per proof | Both repetitions got the same coefficients | For contrast: β3's two repetitions got different ones |
|---|---|---|---|---|
| Send | 20 | 2 (bits, range) | 40 of 40 | 20 of 20 |
| Refresh (MergeInbox) | 20 | 2 (bits, range) | 40 of 40 | 20 of 20 |
| ConvertBack | 20 | 2 (bits, range) | 40 of 40 | 20 of 20 |
| Clawback | 20 | 1 (bits) | 20 of 20 | 20 of 20 |
| Register (issuer key) | 20 | 1 (bits) | 20 of 20 | 20 of 20 |

One Send proof's bit check, for example: repetition 0 drew (790205921400, 5812415444985), and repetition 1 drew
(790205921400, 5812415444985). These are challenge values derived from the proof's transcript, not secrets.

## The code

```c
/* lin-proofs.c, e873392: ___schwartz_zippel_accumulate2 (LaZer main has the same loop) */
  INTVEC_T (V, 2 * M, Rq->q->nlimbs);
  ...
  for (i = 0; i < lambda / 2; i++)
    {
      intvec_urandom (V, q, log2q, seed, dom);        /* the same seed and dom each time: the same V */

      ___schwartz_zippel_accumulate (R2i[i], ..., subv1, ...);    /* first half of V  */
      ___schwartz_zippel_accumulate (R2i2[i], ..., subv2, ...);   /* second half of V */
    }
```

The β checks, by contrast, draw all the values once and give each repetition its own:

```c
/* lin-proofs.c, ___schwartz_zippel_accumulate_beta3 */
  INTVEC_T (V, (d - 1) * lambda, Rq->q->nlimbs);
  intvec_urandom (V, q, log2q, seed, dom);
  ...
      for (j = 0; j < lambda / 2; j++)
        {
          ... intvec_get_elem (V, (i - 1) * lambda + 2 * j) ...       /* repetition j's own value */
          ... intvec_get_elem (V, (i - 1) * lambda + 2 * j + 1) ...
        }
```

## Why we ask

As we understand proofs of this kind (LNP22), the verifier's equations are checked through random combinations, and
the combinations are repeated with independent coefficients so that a false equation is caught with the probability
the parameters aim for. For the bit and range checks, which are what keep amounts and balances between 0 and
2^32 − 1, the second repetition here repeats the first one's coefficients. We have not worked out whether this changes
the proofs' soundness. Each combination also holds other equations with fresh coefficients, a single false equation
may be caught either way, and there may be a reason it is fine. We have not tried to make a false proof.

## Reproduce

1. Build XRPLF/lether `c2-xrpld` @`e8733926` as xrpld's build does.
2. In `___schwartz_zippel_accumulate2` (`lin-proofs.c`), print `i` and `V` after the `intvec_urandom` call (one line of
   `fprintf` to stderr, then `intvec_out_str`).
3. Make honest proofs of each relation with random witnesses (`lether_*_prove`), check them (`lether_*_verify`), and
   compare the printed `V` of repetitions 0 and 1 within each call.

## A possible direction

Draw the values once for all repetitions and give each repetition its own slice, as the β checks do (or vary the
domain with `i`). Because the prover and the verifier must use the same coefficients, the C library, LaZer and every
other implementation would change together. Lether is only on AlphaNet today, so now may be the easiest time.

## Our side

Our SDK's Rust verifier and prover (test branch
[`pq/lattice`](https://github.com/ilubxrp589/xrpl-sdk/tree/pq/lattice/crates/xrpl-lattice)) do the same, on purpose: a
verifier has to accept exactly the proofs xrpld accepts, or it would disagree with the network. If XRPLF changes this,
we would follow.
