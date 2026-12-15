/* lattice-proof-driver.c: TEST-ONLY. Makes genuine Lether proofs for a
 * private-network drill of xrpld's ConfidentialTransferLattice amendment
 * (Lether phase L4, 2026-12-15). Never shipped, never linked into the
 * engine or the SDK; built on the build machine against the liblether.a
 * that xrpld's own build makes from XRPLF/lether e873392 (c2-xrpld).
 *
 * The secrets (each slot's s and e, the encryption randomness r, e_u, y,
 * the proof coins and the witnesses) come from getrandom(2), live only in
 * this process's memory and are wiped before it exits. Nothing secret is
 * written to stdout: only public keys, ciphertexts, messages and proofs.
 *
 * Binary protocol on stdin/stdout, little-endian; a polynomial is 64
 * int64 coefficients in [0, q):
 *   'N' slot:u8                         -> pk: 25 polys
 *   'R' slot ctx:32                     -> ok:u8 [len:u32 proof]
 *         register: pk = A^T s + e, s and e binary
 *   'S' slot ctx:32 keys:75 spend:29 amount:u32
 *                                       -> ok:u8 [c:28 parts:3 len:u32 proof]
 *         send: keys are sender (must be the slot's pk), destination, issuer;
 *         spend is the sender's spending (u: 28, v: 1); parts encrypt -m, m, m
 *   'E' slot keys:75 amount:u32         -> c:28 parts:3   (no proof; forgeries)
 *   'F' slot ctx:32 keys:50 spend:29 inbox:29
 *                                       -> ok:u8 [c:28 parts:2 len:u32 proof]
 *         refresh: the balance spend + inbox encrypted again to holder, issuer
 *   'B' slot ctx:32 spend:29 amount:u32 -> ok:u8 [len:u32 proof]
 *         convertback: spend less amount is a balance of 32 bits
 *   'C' slot ctx:32 mirror:29           -> ok:u8 [msg:1 len:u32 proof]
 *         clawback: the mirror decrypts to msg under the slot's (issuer's) key
 *   'Q'                                 -> exit
 * ok is 1, or 0 when no proof exists for the input (for instance a balance
 * outside 32 bits, or noise past the bound), or 2 when the key given is not
 * the slot's.
 *
 * The witness construction follows the C differential oracle of the SDK's
 * lattice crate (its phase L3) and Lether's relations as lether.h states
 * them (xrpld/lether.h at e873392).
 *
 * Lether (XRPLF/lether), which this driver calls, is MIT licensed:
 *
 * Copyright (c) 2022-2024 IBM
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
#include "lether.h"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

#define D LETHER_D
#define Q LETHER_Q
#define M LETHER_M
#define N LETHER_N
#define T LETHER_T
#define SLOTS 16

static void
wipe (void *p, size_t n)
{
  volatile uint8_t *v = p;
  while (n--)
    *v++ = 0;
}

static void
fill_random (void *p, size_t n)
{
  uint8_t *b = p;
  while (n > 0)
    {
      ssize_t got = getrandom (b, n, 0);
      if (got <= 0)
        {
          fprintf (stderr, "getrandom failed\n");
          exit (3);
        }
      b += got;
      n -= (size_t)got;
    }
}

/* uniform in {0, 1} */
static void
binary (int64_t *out, int npolys)
{
  uint8_t b[M * D]; /* M > N: room for either */
  fill_random (b, (size_t)npolys * D);
  for (int i = 0; i < npolys * D; i++)
    out[i] = b[i] & 1;
  wipe (b, sizeof b);
}

/* uniform in {-1, 0, 1} (rejection of 255) */
static void
ternary (int64_t *out, int npolys)
{
  for (int i = 0; i < npolys * D; i++)
    {
      uint8_t b;
      do
        fill_random (&b, 1);
      while (b == 255);
      out[i] = (int64_t)(b % 3) - 1;
      wipe (&b, 1);
    }
}

static int64_t
modq (__int128 x)
{
  __int128 r = x % Q;
  if (r < 0)
    r += Q;
  return (int64_t)r;
}

static int64_t
centre (int64_t x)
{
  int64_t r = modq (x);
  return r > Q / 2 ? r - Q : r;
}

static int64_t
round_div (int64_t a, int64_t b)
{
  if (a >= 0)
    return ((2 * a) + b) / (2 * b);
  return -(((-2 * a) + b) / (2 * b));
}

static int64_t
message_of (int64_t raw)
{
  int64_t m = round_div (raw, lether_delta ()) % (2 * T + 2);
  return m < 0 ? m + 2 * T + 2 : m;
}

typedef struct
{
  int used;
  int64_t s[M * D], e[N * D], pk[N * D];
} secret_t;

static secret_t slots[SLOTS];

typedef struct
{
  int64_t u[M * D], v[D];
} ct_t;

/* v - <u, s>, centred */
static void
decrypt_raw (const secret_t *k, const ct_t *ct, int64_t *raw)
{
  __int128 acc[D];
  for (int i = 0; i < D; i++)
    acc[i] = ct->v[i];
  for (int j = 0; j < M; j++)
    for (int x = 0; x < D; x++)
      {
        if (k->s[j * D + x] == 0)
          continue;
        for (int y = 0; y < D; y++)
          {
            int z = x + y;
            __int128 c = ct->u[j * D + y];
            if (z < D)
              acc[z] -= c;
            else
              acc[z - D] += c;
          }
      }
  for (int i = 0; i < D; i++)
    raw[i] = centre (modq (acc[i]));
  wipe (acc, sizeof acc);
}

static void
decompose (int64_t *out, int column, int64_t elem, int64_t bound, int length)
{
  int64_t beta = bound - ((int64_t)1 << (length - 1));
  int flag = elem >= beta;
  int64_t rest = flag ? elem - beta : elem;
  for (int j = 0; j + 1 < length; j++)
    out[j * D + column] = (rest >> j) & 1;
  out[(length - 1) * D + column] = flag ? 1 : 0;
}

typedef struct
{
  int64_t message[D], binh[64 * D], binm[8 * D], balance[D];
} decw_t;

/* the decryption witness of raw: 0 when the noise or the value is out of
   range */
static int
dec_witness (const int64_t *raw, const lether_layout *lay, decw_t *w)
{
  int64_t d = lether_delta ();
  int64_t h = round_div (Q, 4 * T + 4);
  memset (w, 0, sizeof *w);
  for (int i = 0; i < D; i++)
    {
      int64_t m = message_of (raw[i]);
      int64_t noise = centre (raw[i] - m * d);
      if (noise >= h || noise <= -h)
        return 0;
      w->message[i] = m;
      if (lay->length_h > 0)
        decompose (w->binh, i, noise + h, d, (int)lay->length_h);
      if (lay->length_m > 0)
        decompose (w->binm, i, m, 2 * T + 1, (int)lay->length_m);
    }
  int64_t value = 0;
  for (int j = 0; j < 32; j++)
    value += ((int64_t)1 << j) * (w->message[j] - T);
  if (lay->length_m > 0)
    {
      if (value < 0 || value >= ((int64_t)1 << 32))
        return 0;
      for (int j = 0; j < 32; j++)
        w->balance[j] = (value >> j) & 1;
    }
  return 1;
}

static void
put (int64_t *witness, unsigned col, const int64_t *src, int npolys)
{
  memcpy (&witness[(size_t)col * D], src, sizeof (int64_t) * D * npolys);
}

static void
amount_bits (uint32_t amount, int64_t *out)
{
  memset (out, 0, sizeof (int64_t) * D);
  for (int j = 0; j < 32; j++)
    out[j] = (amount >> j) & 1U;
}

static void
encrypt (const int64_t *keys, int parts, const int64_t *msg, int64_t *r,
         int64_t *c, int64_t *v)
{
  int64_t eu[M * D], y[3 * D];
  ternary (r, N);
  ternary (eu, M);
  ternary (y, parts);
  lether_encrypt (keys, (unsigned)parts, r, eu, y, msg, c, v);
  wipe (eu, sizeof eu);
  wipe (y, sizeof y);
}

static int
rd (void *p, size_t n)
{
  return fread (p, 1, n, stdin) == n;
}

static void
wr (const void *p, size_t n)
{
  fwrite (p, 1, n, stdout);
}

static uint8_t proof[2 * LETHER_MAX_PROOF_BYTES];
static size_t prooflen;

/* prove with fresh coins, a few tries */
static int
prove (int (*fn) (const lether_statement *, const int64_t *, const uint8_t *,
                  uint8_t *, size_t *),
       const lether_statement *st, const int64_t *witness)
{
  uint8_t coins[32];
  int ok = 0;
  for (int i = 0; i < 4 && !ok; i++)
    {
      fill_random (coins, sizeof coins);
      prooflen = 0;
      ok = fn (st, witness, coins, proof, &prooflen);
    }
  wipe (coins, sizeof coins);
  return ok;
}

static void
answer_proof (uint8_t ok)
{
  wr (&ok, 1);
  if (ok == 1)
    {
      uint32_t len = (uint32_t)prooflen;
      wr (&len, 4);
      wr (proof, prooflen);
    }
}

static secret_t *
slot_of (uint8_t slot)
{
  if (slot >= SLOTS)
    exit (4);
  return &slots[slot];
}

static int64_t *
witness_of (const lether_layout *lay)
{
  return calloc ((size_t)lay->ncols * D, sizeof (int64_t));
}

static void
free_witness (int64_t *w, const lether_layout *lay)
{
  wipe (w, (size_t)lay->ncols * D * sizeof (int64_t));
  free (w);
}

static void
cmd_new (secret_t *k)
{
  binary (k->s, M);
  binary (k->e, N);
  lether_public_key (k->s, k->e, k->pk);
  k->used = 1;
  wr (k->pk, sizeof k->pk);
}

static void
cmd_register (secret_t *k, const uint8_t *ctx)
{
  const lether_layout *lay = lether_register_layout ();
  int64_t *w = witness_of (lay);
  lether_statement st;
  memset (&st, 0, sizeof st);
  st.ctx = ctx;
  st.key = k->pk;
  put (w, lay->sk_col, k->s, M);
  put (w, lay->sk_col + M, k->e, N);
  uint8_t ok = k->used && prove (lether_register_prove, &st, w) ? 1 : 0;
  free_witness (w, lay);
  answer_proof (ok);
}

static int64_t keys[3 * N * D];
static ct_t spend, inbox;
static int64_t cbuf[M * D], parts[3 * D];

static void
cmd_send (secret_t *k, const uint8_t *ctx, uint32_t amount, int with_proof)
{
  const lether_layout *lay = lether_send_layout ();
  int64_t *w = witness_of (lay);
  decw_t *dec = malloc (sizeof *dec);
  int64_t mp[D], r[N * D], raw[D];
  lether_statement st;
  uint8_t ok = 0;
  ct_t after;
  if (memcmp (keys, k->pk, sizeof k->pk) != 0)
    {
      ok = 2;
      goto out;
    }
  amount_bits (amount, mp);
  encrypt (keys, 3, mp, r, cbuf, parts);
  for (int i = 0; i < D; i++)
    parts[i] = modq ((__int128)parts[i] - 2 * (__int128)lether_delta () * mp[i]);
  if (!with_proof)
    {
      wr (cbuf, sizeof cbuf);
      wr (parts, sizeof parts);
      goto done;
    }
  after = spend;
  for (int i = 0; i < M * D; i++)
    after.u[i] = modq ((__int128)after.u[i] + cbuf[i]);
  for (int i = 0; i < D; i++)
    after.v[i] = modq ((__int128)after.v[i] + parts[i]);
  decrypt_raw (k, &after, raw);
  wipe (&after, sizeof after);
  if (!dec_witness (raw, lay, dec))
    goto out;
  memset (&st, 0, sizeof st);
  st.ctx = ctx;
  st.key = keys;
  st.keys = keys;
  st.c = cbuf;
  st.parts = parts;
  st.dec_u = spend.u;
  st.dec_v = spend.v;
  put (w, lay->sk_col, k->s, M);
  put (w, 0, r, N);
  put (w, lay->mp_col, mp, 1);
  put (w, lay->binh_col, dec->binh, (int)lay->length_h);
  put (w, lay->binm_col, dec->binm, (int)lay->length_m);
  put (w, lay->bal_col, dec->balance, 1);
  ok = prove (lether_send_prove, &st, w) ? 1 : 0;
out:
  wr (&ok, 1);
  if (ok == 1)
    {
      uint32_t len = (uint32_t)prooflen;
      wr (cbuf, sizeof cbuf);
      wr (parts, sizeof parts);
      wr (&len, 4);
      wr (proof, prooflen);
    }
done:
  wipe (r, sizeof r);
  wipe (raw, sizeof raw);
  wipe (mp, sizeof mp);
  wipe (dec, sizeof *dec);
  free (dec);
  free_witness (w, lay);
}

static void
cmd_refresh (secret_t *k, const uint8_t *ctx)
{
  const lether_layout *lay = lether_refresh_layout ();
  int64_t *w = witness_of (lay);
  decw_t *dec = malloc (sizeof *dec);
  int64_t msg[D], r[N * D], raw[D];
  lether_statement st;
  uint8_t ok = 0;
  ct_t bal;
  if (memcmp (keys, k->pk, sizeof k->pk) != 0)
    {
      ok = 2;
      goto out;
    }
  for (int i = 0; i < M * D; i++)
    bal.u[i] = modq ((__int128)spend.u[i] + inbox.u[i]);
  for (int i = 0; i < D; i++)
    bal.v[i] = modq ((__int128)spend.v[i] + inbox.v[i]);
  decrypt_raw (k, &bal, raw);
  if (!dec_witness (raw, lay, dec))
    goto out;
  for (int i = 0; i < D; i++)
    msg[i] = dec->balance[i] + T;
  encrypt (keys, 2, msg, r, cbuf, parts);
  memset (&st, 0, sizeof st);
  st.ctx = ctx;
  st.key = keys;
  st.keys = keys;
  st.c = cbuf;
  st.parts = parts;
  st.dec_u = bal.u;
  st.dec_v = bal.v;
  put (w, lay->sk_col, k->s, M);
  put (w, 0, r, N);
  put (w, lay->binh_col, dec->binh, (int)lay->length_h);
  put (w, lay->binm_col, dec->binm, (int)lay->length_m);
  put (w, lay->bal_col, dec->balance, 1);
  ok = prove (lether_refresh_prove, &st, w) ? 1 : 0;
out:
  wr (&ok, 1);
  if (ok == 1)
    {
      uint32_t len = (uint32_t)prooflen;
      wr (cbuf, sizeof cbuf);
      wr (parts, 2 * D * sizeof (int64_t));
      wr (&len, 4);
      wr (proof, prooflen);
    }
  wipe (r, sizeof r);
  wipe (raw, sizeof raw);
  wipe (msg, sizeof msg);
  wipe (dec, sizeof *dec);
  free (dec);
  free_witness (w, lay);
}

static void
cmd_convertback (secret_t *k, const uint8_t *ctx, uint32_t amount)
{
  const lether_layout *lay = lether_convertback_layout ();
  int64_t *w = witness_of (lay);
  decw_t *dec = malloc (sizeof *dec);
  int64_t m[D], raw[D];
  lether_statement st;
  uint8_t ok = 0;
  ct_t after = spend;
  amount_bits (amount, m);
  for (int i = 0; i < D; i++)
    after.v[i] = modq ((__int128)after.v[i] - (__int128)lether_delta () * m[i]);
  decrypt_raw (k, &after, raw);
  wipe (&after, sizeof after);
  if (dec_witness (raw, lay, dec))
    {
      memset (&st, 0, sizeof st);
      st.ctx = ctx;
      st.key = k->pk;
      st.dec_u = spend.u;
      st.dec_v = spend.v;
      st.msg = m;
      put (w, lay->sk_col, k->s, M);
      put (w, lay->binh_col, dec->binh, (int)lay->length_h);
      put (w, lay->binm_col, dec->binm, (int)lay->length_m);
      put (w, lay->bal_col, dec->balance, 1);
      ok = prove (lether_convertback_prove, &st, w) ? 1 : 0;
    }
  answer_proof (ok);
  wipe (raw, sizeof raw);
  wipe (dec, sizeof *dec);
  free (dec);
  free_witness (w, lay);
}

static void
cmd_clawback (secret_t *k, const uint8_t *ctx)
{
  const lether_layout *lay = lether_clawback_layout ();
  int64_t *w = witness_of (lay);
  decw_t *dec = malloc (sizeof *dec);
  int64_t raw[D], msg[D];
  lether_statement st;
  uint8_t ok = 0;
  decrypt_raw (k, &spend, raw);
  if (dec_witness (raw, lay, dec))
    {
      memcpy (msg, dec->message, sizeof msg);
      memset (&st, 0, sizeof st);
      st.ctx = ctx;
      st.key = k->pk;
      st.dec_u = spend.u;
      st.dec_v = spend.v;
      st.msg = msg;
      put (w, lay->sk_col, k->s, M);
      put (w, lay->binh_col, dec->binh, (int)lay->length_h);
      ok = prove (lether_clawback_prove, &st, w) ? 1 : 0;
    }
  wr (&ok, 1);
  if (ok == 1)
    {
      uint32_t len = (uint32_t)prooflen;
      wr (msg, sizeof msg);
      wr (&len, 4);
      wr (proof, prooflen);
    }
  wipe (raw, sizeof raw);
  wipe (dec, sizeof *dec);
  free (dec);
  free_witness (w, lay);
}

static int
read_ct (ct_t *ct)
{
  return rd (ct->u, sizeof ct->u) && rd (ct->v, sizeof ct->v);
}

static void *
loop (void *arg)
{
  (void)arg;
  for (;;)
    {
      int cmd = getchar ();
      uint8_t slot, ctx[32];
      uint32_t amount;
      if (cmd == EOF || cmd == 'Q')
        break;
      if (!rd (&slot, 1))
        break;
      secret_t *k = slot_of (slot);
      switch (cmd)
        {
        case 'N':
          cmd_new (k);
          break;
        case 'R':
          if (!rd (ctx, 32))
            return NULL;
          cmd_register (k, ctx);
          break;
        case 'S':
          if (!rd (ctx, 32) || !rd (keys, 3 * N * D * 8) || !read_ct (&spend)
              || !rd (&amount, 4))
            return NULL;
          cmd_send (k, ctx, amount, 1);
          break;
        case 'E':
          if (!rd (keys, 3 * N * D * 8) || !rd (&amount, 4))
            return NULL;
          memcpy (keys, k->pk, sizeof k->pk); /* the sender is the slot */
          cmd_send (k, NULL, amount, 0);
          break;
        case 'F':
          if (!rd (ctx, 32) || !rd (keys, 2 * N * D * 8) || !read_ct (&spend)
              || !read_ct (&inbox))
            return NULL;
          cmd_refresh (k, ctx);
          break;
        case 'B':
          if (!rd (ctx, 32) || !read_ct (&spend) || !rd (&amount, 4))
            return NULL;
          cmd_convertback (k, ctx, amount);
          break;
        case 'C':
          if (!rd (ctx, 32) || !read_ct (&spend))
            return NULL;
          cmd_clawback (k, ctx);
          break;
        default:
          return NULL;
        }
      fflush (stdout);
    }
  return NULL;
}

int
main (void)
{
  pthread_attr_t attr;
  pthread_t th;
  pthread_attr_init (&attr);
  pthread_attr_setstacksize (&attr, (size_t)256 << 20);
  if (pthread_create (&th, &attr, loop, NULL) != 0)
    return 1;
  pthread_join (th, NULL);
  wipe (slots, sizeof slots);
  return 0;
}
