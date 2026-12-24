/* ballot-proof-driver.c: TEST-ONLY. Makes the proofs a ConfidentialVoting
 * ballot needs, for private-network drills of xrpld 5f17c29's vote lock
 * (GAP E, 2026-12-17) and of its four ballot types (2026-12-17). Never shipped, never linked into the engine or the
 * SDK; built on the build machine against the mpt-crypto and secp256k1
 * libraries of xrpld's own build (XRPLF/mpt-crypto 1.0.2).
 *
 * What it makes follows xrpld's own test helpers for ConfidentialVoting
 * (src/test/jtx/Ballot.h at 5f17c29): a tally key and its Schnorr proof of
 * possession for BallotCreate; for BallotCastVote, one ElGamal ciphertext and
 * one Pedersen commitment per option (one random r per option, used as both
 * the ElGamal randomness and the commitment's blinding), the aggregated
 * Bulletproof range proof over the commitments, one compact-sigma linkage
 * proof per option (the canonical vacuous balance witness sk_A = 1,
 * rho_b = 1 that xrpld's verifier expects), and the aggregate randomness
 * R = sum of r (the transaction's BlindingFactor, public by design: the
 * weight is public too). For BallotFinalize, one decryption proof per option
 * (the library's clawback proof: the tally ciphertext decrypts to the result
 * under the tally key, bound to the finalize context), as xrpld's
 * verifyClawbackProof checks it. Each proof is checked with the library's
 * verifier before it is printed.
 *
 * The secrets (the tally private key, each option's r) come from the
 * library's random generator, live only in this process's memory and are
 * wiped before it exits. Nothing secret is printed.
 *
 * Text protocol, one command per line on stdin, one answer line on stdout:
 *   K                          -> <tally public key, 33 bytes hex>
 *   S <ctx>                    -> <Schnorr proof, 64 bytes hex>   (ctx: 32 bytes hex)
 *   V <n> <choice> <weight> <ctx>
 *                              -> {"cts":[..],"pcs":[..],"links":[..],"proof":"..","blinding":".."}
 *         a cast of `weight` on option `choice` (0-based) and 0 on the others
 *   X <n> <choice> <weight> <ctx> -> as V for n options (1..8), built as xrpld's test helper builds a cast
 *         (src/test/jtx/Ballot.h makeBallotCast and ballot::rangeProof: one aggregated range proof over all n
 *         values). Where mpt-crypto's prover refuses m = n, the nearest proof it makes: the values padded with
 *         zeros to 4 (n = 3), or one proof per four options (n = 5..8). Each range proof is checked twice: by
 *         mpt_verify_aggregated_bulletproof over the n commitments, as xrpld calls it (CT:752-773), and by the
 *         library's own secp256k1_bulletproof_verify_agg over the commitments each proof covers. The output
 *         adds "range": how it was made and both answers.
 *   D <ct> <max>               -> <the amount ct encrypts under the tally key, searched in 0..max>
 *   F <amount> <ct> <ctx>      -> <decryption proof, 64 bytes hex>   (ct: 66 bytes hex)
 *   P <secret>                 -> <the public key of that 32-byte secret>, kept as the tally key (2026-12-22)
 *   E <amount> <pub> <r>       -> <mpt_encrypt_amount: 66 bytes hex>   (a Convert's EC ciphertext; 2026-12-22)
 *   C <account> <issuance> <seq> -> <mpt_get_convert_context_hash, 32 bytes hex>   (2026-12-22)
 *   M <n> <choice> <weight> <ctx> <key> [<key>]
 *                              -> as V, with the same votes under one or two more keys (an auditor's, the voter's own):
 *                                 "more" holds their ciphertexts, and each linkage proof covers them (2026-12-24)
 *   Q                          -> exit
 * An error answers "ERR <what>".
 *
 * xrpld (XRPLF/rippled), whose test helpers this follows, is ISC licensed:
 *
 * Copyright (c) 2011, Arthur Britto, David Schwartz, Jed McCaleb, Vinnie Falco,
 * Bob Way, Eric Lombrozo, Nikolaos D. Bougalis, Howard Hinnant.
 * Copyright (c) 2012-present, the XRP Ledger developers.
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
#include <utility/mpt_utility.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_OPTIONS 8
#define SIGMA_LEN SECP256K1_COMPACT_STANDARD_PROOF_SIZE

static uint8_t tally_priv[kMPT_PRIVKEY_SIZE];
static uint8_t tally_pub[kMPT_PUBKEY_SIZE];
static int have_key = 0;

static void wipe(void* p, size_t n)
{
    volatile uint8_t* v = (volatile uint8_t*)p;
    while (n--)
        *v++ = 0;
}

static void hex_out(uint8_t const* b, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        printf("%02X", b[i]);
}

static int hex_in(char const* s, uint8_t* out, size_t n)
{
    if (strlen(s) != 2 * n)
        return 0;
    for (size_t i = 0; i < n; ++i)
    {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1)
            return 0;
        out[i] = (uint8_t)v;
    }
    return 1;
}

static void err(char const* what)
{
    printf("ERR %s\n", what);
    fflush(stdout);
}

static void cmd_key(void)
{
    if (have_key)
        return err("a tally key exists already");
    if (mpt_generate_keypair(tally_priv, tally_pub) != 0)
        return err("mpt_generate_keypair");
    have_key = 1;
    hex_out(tally_pub, sizeof tally_pub);
    printf("\n");
    fflush(stdout);
}

/* P <secret hex>: the tally key from a given 32-byte secret (2026-12-22, the c755b98 drill: an EC holder key whose
 * secret the migrate witness needs). Its public key as mpt-crypto serializes it (compressed). */
static void cmd_set_key(char const* priv_hex)
{
    secp256k1_context* sc = mpt_secp256k1_context();
    secp256k1_pubkey pk;
    size_t len = sizeof tally_pub;
    if (have_key)
        return err("a tally key exists already");
    if (!hex_in(priv_hex, tally_priv, sizeof tally_priv))
        return err("the secret is not 32 bytes of hex");
    if (secp256k1_ec_pubkey_create(sc, &pk, tally_priv) != 1 ||
        secp256k1_ec_pubkey_serialize(sc, tally_pub, &len, &pk, SECP256K1_EC_COMPRESSED) != 1)
    {
        wipe(tally_priv, sizeof tally_priv);
        return err("the secret is not a key");
    }
    have_key = 1;
    hex_out(tally_pub, sizeof tally_pub);
    printf("\n");
    fflush(stdout);
}

/* E <amount> <public key hex> <blinding hex>: mpt_encrypt_amount, the EC ciphertext (66 bytes) a Convert carries. */
static void cmd_encrypt(unsigned long long amount, char const* pub_hex, char const* r_hex)
{
    uint8_t pub[kMPT_PUBKEY_SIZE], r[32], ct[66];
    if (!hex_in(pub_hex, pub, sizeof pub) || !hex_in(r_hex, r, sizeof r))
        return err("a public key (33 bytes) and a blinding factor (32 bytes), hex");
    if (mpt_encrypt_amount((uint64_t)amount, pub, r, ct) != 0)
        return err("mpt_encrypt_amount");
    hex_out(ct, sizeof ct);
    printf("\n");
    fflush(stdout);
}

/* C <account hex> <issuance hex> <sequence>: mpt_get_convert_context_hash, the context of a Convert's Schnorr proof. */
static void cmd_convert_context(char const* acct_hex, char const* iss_hex, unsigned long long seq)
{
    account_id acct;
    mpt_issuance_id iss;
    uint8_t out[kMPT_HALF_SHA_SIZE];
    if (!hex_in(acct_hex, acct.bytes, sizeof acct.bytes) || !hex_in(iss_hex, iss.bytes, sizeof iss.bytes))
        return err("an account (20 bytes) and an issuance (24 bytes), hex");
    if (mpt_get_convert_context_hash(acct, iss, (uint32_t)seq, out) != 0)
        return err("mpt_get_convert_context_hash");
    hex_out(out, sizeof out);
    printf("\n");
    fflush(stdout);
}

static void cmd_schnorr(char const* ctx_hex)
{
    uint8_t ctx[32], proof[kMPT_SCHNORR_PROOF_SIZE];
    if (!have_key)
        return err("no tally key");
    if (!hex_in(ctx_hex, ctx, sizeof ctx))
        return err("the context is not 32 bytes of hex");
    if (mpt_get_convert_proof(tally_pub, tally_priv, ctx, proof) != 0)
        return err("mpt_get_convert_proof");
    if (mpt_verify_convert_proof(proof, tally_pub, ctx) != 0)
        return err("the Schnorr proof does not verify");
    hex_out(proof, sizeof proof);
    printf("\n");
    fflush(stdout);
}

static void cmd_cast(unsigned n, unsigned choice, unsigned long long weight, char const* ctx_hex)
{
    uint8_t ctx[32];
    uint64_t values[MAX_OPTIONS] = {0};
    uint8_t r[MAX_OPTIONS][kMPT_BLINDING_FACTOR_SIZE];
    uint8_t ct[MAX_OPTIONS][kMPT_ELGAMAL_TOTAL_SIZE];
    uint8_t pc[MAX_OPTIONS][kMPT_PEDERSEN_COMMIT_SIZE];
    uint8_t link[MAX_OPTIONS][SIGMA_LEN];
    uint8_t agg[kMPT_SCALAR_SIZE] = {0};
    uint8_t range[kMPT_DOUBLE_BULLETPROOF_SIZE * MAX_OPTIONS];
    size_t range_len = sizeof range;
    uint8_t const* pcs[MAX_OPTIONS];
    secp256k1_context* sc = mpt_secp256k1_context();
    secp256k1_pubkey h, pk, pk_a, c1, c2, pcm;
    uint8_t one[32] = {0};
    int ok = 0;

    one[31] = 1;
    if (!have_key)
        return err("no tally key");
    if (n < 1 || n > MAX_OPTIONS || choice >= n)
        return err("the option count or the choice");
    if (!hex_in(ctx_hex, ctx, sizeof ctx))
        return err("the context is not 32 bytes of hex");
    values[choice] = (uint64_t)weight;
    if (secp256k1_mpt_get_h_generator(sc, &h) != 1 || secp256k1_ec_pubkey_parse(sc, &pk, tally_pub, 33) != 1 ||
        secp256k1_ec_pubkey_create(sc, &pk_a, one) != 1)
        return err("the generators");

    for (unsigned i = 0; i < n; ++i)
    {
        if (mpt_generate_blinding_factor(r[i]) != 0 || mpt_get_pedersen_commitment(values[i], r[i], pc[i]) != 0 ||
            mpt_encrypt_amount(values[i], tally_pub, r[i], ct[i]) != 0)
            goto out;
        uint8_t sum[kMPT_SCALAR_SIZE];
        secp256k1_mpt_scalar_add(sum, agg, r[i]);
        memcpy(agg, sum, sizeof agg);
        wipe(sum, sizeof sum);
        pcs[i] = pc[i];
    }
    if (secp256k1_bulletproof_prove_agg(sc, range, &range_len, values, &r[0][0], n, &h, ctx) == 0)
        goto out;
    if (mpt_verify_aggregated_bulletproof(range, range_len, pcs, n, ctx) != 0)
        goto out;
    for (unsigned i = 0; i < n; ++i)
    {
        if (!mpt_make_ec_pair(ct[i], &c1, &c2) || secp256k1_ec_pubkey_parse(sc, &pcm, pc[i], 33) != 1)
            goto out;
        if (secp256k1_compact_standard_prove(sc, link[i], values[i], 0, r[i], one, one, 1, &c1, &c2, &pk, &pcm, &pk_a,
                                             &h, &pk_a, &pk_a, ctx) != 1)
            goto out;
        if (secp256k1_compact_standard_verify(sc, link[i], 1, &c1, &c2, &pk, &pcm, &pk_a, &h, &pk_a, &pk_a, ctx) != 1)
            goto out;
    }
    ok = 1;
    printf("{\"cts\":[");
    for (unsigned i = 0; i < n; ++i)
    {
        printf(i ? ",\"" : "\"");
        hex_out(ct[i], sizeof ct[i]);
        printf("\"");
    }
    printf("],\"pcs\":[");
    for (unsigned i = 0; i < n; ++i)
    {
        printf(i ? ",\"" : "\"");
        hex_out(pc[i], sizeof pc[i]);
        printf("\"");
    }
    printf("],\"links\":[");
    for (unsigned i = 0; i < n; ++i)
    {
        printf(i ? ",\"" : "\"");
        hex_out(link[i], sizeof link[i]);
        printf("\"");
    }
    printf("],\"proof\":\"");
    hex_out(range, range_len);
    printf("\",\"blinding\":\"");
    hex_out(agg, sizeof agg);
    printf("\"}\n");
    fflush(stdout);
out:
    wipe(r, sizeof r);
    wipe(values, sizeof values);
    if (!ok)
        err("a cast proof failed or did not verify");
}

/* The library's own verifier, as mpt_verify_aggregated_bulletproof calls it but without its m check
 * (mpt_utility.cpp:938-1000): generators "BP_G" and "BP_H" of length 64*m. 1 when the proof verifies. */
static int verify_internal(uint8_t const* proof, size_t len, uint8_t const* const* pcs, size_t m, uint8_t const* ctx)
{
    secp256k1_context* sc = mpt_secp256k1_context();
    secp256k1_pubkey G[64 * 4], H[64 * 4], C[4], h;
    if (m == 0 || m > 4)
        return 0;
    for (size_t i = 0; i < m; ++i)
        if (secp256k1_ec_pubkey_parse(sc, &C[i], pcs[i], kMPT_PEDERSEN_COMMIT_SIZE) != 1)
            return 0;
    if (secp256k1_mpt_get_generator_vector(sc, G, 64 * m, (unsigned char const*)"BP_G", 4) != 1 ||
        secp256k1_mpt_get_generator_vector(sc, H, 64 * m, (unsigned char const*)"BP_H", 4) != 1 ||
        secp256k1_mpt_get_h_generator(sc, &h) != 1)
        return 0;
    return secp256k1_bulletproof_verify_agg(sc, G, H, proof, len, C, m, &h, ctx);
}

static void cmd_cast_n(unsigned n, unsigned choice, unsigned long long weight, char const* ctx_hex)
{
    uint8_t ctx[32];
    uint64_t values[MAX_OPTIONS] = {0};
    uint8_t r[MAX_OPTIONS][kMPT_BLINDING_FACTOR_SIZE];
    uint8_t ct[MAX_OPTIONS][kMPT_ELGAMAL_TOTAL_SIZE];
    uint8_t pc[MAX_OPTIONS][kMPT_PEDERSEN_COMMIT_SIZE];
    uint8_t link[MAX_OPTIONS][SIGMA_LEN];
    uint8_t agg[kMPT_SCALAR_SIZE] = {0};
    uint8_t range[2 * 1024];
    size_t range_len = 0;
    uint8_t const* pcs[MAX_OPTIONS];
    secp256k1_context* sc = mpt_secp256k1_context();
    secp256k1_pubkey h, pk, pk_a, c1, c2, pcm;
    uint8_t one[32] = {0};
    int ok = 0, prove_n = 0, wrapper = -1, internal = 1;
    char const* how = "prove_agg over all n values (as Ballot.h rangeProof)";

    one[31] = 1;
    if (!have_key)
        return err("no tally key");
    if (n < 1 || n > MAX_OPTIONS || choice >= n)
        return err("the option count or the choice");
    if (!hex_in(ctx_hex, ctx, sizeof ctx))
        return err("the context is not 32 bytes of hex");
    values[choice] = (uint64_t)weight;
    if (secp256k1_mpt_get_h_generator(sc, &h) != 1 || secp256k1_ec_pubkey_parse(sc, &pk, tally_pub, 33) != 1 ||
        secp256k1_ec_pubkey_create(sc, &pk_a, one) != 1)
        return err("the generators");
    /* Every option and the padding: one scalar r is the ElGamal randomness and the Pedersen blinding. */
    for (unsigned i = 0; i < MAX_OPTIONS; ++i)
    {
        if (mpt_generate_blinding_factor(r[i]) != 0 || mpt_get_pedersen_commitment(values[i], r[i], pc[i]) != 0)
            goto out;
        pcs[i] = pc[i];
        if (i >= n)
            continue;
        if (mpt_encrypt_amount(values[i], tally_pub, r[i], ct[i]) != 0)
            goto out;
        uint8_t sum[kMPT_SCALAR_SIZE];
        secp256k1_mpt_scalar_add(sum, agg, r[i]);
        memcpy(agg, sum, sizeof agg);
        wipe(sum, sizeof sum);
    }
    range_len = sizeof range;
    prove_n = secp256k1_bulletproof_prove_agg(sc, range, &range_len, values, &r[0][0], n, &h, ctx);
    if (prove_n == 1)
        internal = verify_internal(range, range_len, pcs, n, ctx);
    else
    {
        /* The prover refuses m = n: chunks of four, the last padded with zero values (their commitments are
         * pcs[n..], not in the cast). */
        size_t off = 0;
        how = n == 3 ? "prove_agg refused m = 3; the values padded with a zero to 4, one 4-value proof"
                     : "prove_agg refused m = n; one 4-value proof per four options, the last padded with zeros";
        for (unsigned c = 0; c < n; c += 4)
        {
            size_t len = sizeof range - off;
            if (secp256k1_bulletproof_prove_agg(sc, range + off, &len, values + c, &r[c][0], 4, &h, ctx) != 1)
                goto out;
            if (verify_internal(range + off, len, pcs + c, 4, ctx) != 1)
                internal = 0;
            off += len;
        }
        range_len = off;
    }
    wrapper = mpt_verify_aggregated_bulletproof(range, range_len, pcs, n, ctx);
    if (internal != 1)
        goto out;
    for (unsigned i = 0; i < n; ++i)
    {
        if (!mpt_make_ec_pair(ct[i], &c1, &c2) || secp256k1_ec_pubkey_parse(sc, &pcm, pc[i], 33) != 1)
            goto out;
        if (secp256k1_compact_standard_prove(sc, link[i], values[i], 0, r[i], one, one, 1, &c1, &c2, &pk, &pcm, &pk_a,
                                             &h, &pk_a, &pk_a, ctx) != 1)
            goto out;
        if (secp256k1_compact_standard_verify(sc, link[i], 1, &c1, &c2, &pk, &pcm, &pk_a, &h, &pk_a, &pk_a, ctx) != 1)
            goto out;
    }
    ok = 1;
    printf("{\"cts\":[");
    for (unsigned i = 0; i < n; ++i)
    {
        printf(i ? ",\"" : "\"");
        hex_out(ct[i], sizeof ct[i]);
        printf("\"");
    }
    printf("],\"pcs\":[");
    for (unsigned i = 0; i < n; ++i)
    {
        printf(i ? ",\"" : "\"");
        hex_out(pc[i], sizeof pc[i]);
        printf("\"");
    }
    printf("],\"links\":[");
    for (unsigned i = 0; i < n; ++i)
    {
        printf(i ? ",\"" : "\"");
        hex_out(link[i], sizeof link[i]);
        printf("\"");
    }
    printf("],\"proof\":\"");
    hex_out(range, range_len);
    printf("\",\"blinding\":\"");
    hex_out(agg, sizeof agg);
    printf("\",\"range\":{\"how\":\"%s\",\"prove_agg_m_n\":%d,\"bytes\":%zu,"
           "\"mpt_verify_aggregated_bulletproof_m_n\":%d,\"secp256k1_bulletproof_verify_agg\":%d}}\n",
           how, prove_n, range_len, wrapper, internal);
    fflush(stdout);
out:
    wipe(r, sizeof r);
    wipe(values, sizeof values);
    if (!ok)
        err("a cast proof failed or did not verify (X)");
}

static void cmd_decrypt(char const* ct_hex, unsigned long long max)
{
    uint8_t ct[kMPT_ELGAMAL_TOTAL_SIZE];
    uint64_t amount = 0;
    if (!have_key)
        return err("no tally key");
    if (!hex_in(ct_hex, ct, sizeof ct))
        return err("the ciphertext is not 66 bytes of hex");
    if (mpt_decrypt_amount(ct, tally_priv, &amount, 0, (uint64_t)max) != 0)
        return err("mpt_decrypt_amount");
    printf("%llu\n", (unsigned long long)amount);
    fflush(stdout);
}

static void cmd_finalize(unsigned long long amount, char const* ct_hex, char const* ctx_hex)
{
    uint8_t ct[kMPT_ELGAMAL_TOTAL_SIZE], ctx[32], proof[SECP256K1_COMPACT_CLAWBACK_PROOF_SIZE];
    if (!have_key)
        return err("no tally key");
    if (!hex_in(ct_hex, ct, sizeof ct) || !hex_in(ctx_hex, ctx, sizeof ctx))
        return err("the ciphertext (66 bytes) or the context (32 bytes) in hex");
    if (mpt_get_clawback_proof(tally_priv, tally_pub, ctx, (uint64_t)amount, ct, proof) != 0)
        return err("mpt_get_clawback_proof");
    if (mpt_verify_clawback_proof(proof, (uint64_t)amount, tally_pub, ct, ctx) != 0)
        return err("the decryption proof does not verify");
    hex_out(proof, sizeof proof);
    printf("\n");
    fflush(stdout);
}

/* M: a cast that others can read too. One r per option for every key, as BallotCastVote::preclaim demands (the same C1). */
static void cmd_cast_mirrored(unsigned n, unsigned choice, unsigned long long weight, char const* ctx_hex,
                              char const* const* key_hex, unsigned more)
{
    uint8_t ctx[32], keys[3][kMPT_PUBKEY_SIZE], r[2][kMPT_BLINDING_FACTOR_SIZE], ct[3][2][kMPT_ELGAMAL_TOTAL_SIZE];
    uint8_t pc[2][kMPT_PEDERSEN_COMMIT_SIZE], link[2][SIGMA_LEN], agg[kMPT_SCALAR_SIZE], one[32] = {0};
    uint8_t range[kMPT_DOUBLE_BULLETPROOF_SIZE];
    uint64_t values[2] = {0};
    size_t range_len = sizeof range;
    secp256k1_context* sc = mpt_secp256k1_context();
    secp256k1_pubkey h, pk[3], pk_a, c1, c2[3], pcm;
    int ok = 0;

    one[31] = 1;
    if (!have_key || n != 2 || choice >= n || !hex_in(ctx_hex, ctx, sizeof ctx))
        return err("a tally key, two options and a context");
    values[choice] = (uint64_t)weight;
    memcpy(keys[0], tally_pub, sizeof tally_pub);
    for (unsigned k = 0; k < more; ++k)
        if (!hex_in(key_hex[k], keys[k + 1], kMPT_PUBKEY_SIZE))
            return err("a key is 33 bytes of hex");
    if (secp256k1_mpt_get_h_generator(sc, &h) != 1 || secp256k1_ec_pubkey_create(sc, &pk_a, one) != 1)
        return err("the generators");
    for (unsigned i = 0; i < n; ++i)
    {
        if (mpt_generate_blinding_factor(r[i]) != 0 || mpt_get_pedersen_commitment(values[i], r[i], pc[i]) != 0)
            goto out;
        for (unsigned k = 0; k <= more; ++k)
            if (mpt_encrypt_amount(values[i], keys[k], r[i], ct[k][i]) != 0 ||
                secp256k1_ec_pubkey_parse(sc, &pk[k], keys[k], 33) != 1)
                goto out;
    }
    secp256k1_mpt_scalar_add(agg, r[0], r[1]);
    if (secp256k1_bulletproof_prove_agg(sc, range, &range_len, values, &r[0][0], n, &h, ctx) != 1)
        goto out;
    for (unsigned i = 0; i < n; ++i)
    {
        for (unsigned k = 0; k <= more; ++k)
            if (!mpt_make_ec_pair(ct[k][i], &c1, &c2[k]))
                goto out;
        if (secp256k1_ec_pubkey_parse(sc, &pcm, pc[i], 33) != 1 ||
            secp256k1_compact_standard_prove(sc, link[i], values[i], 0, r[i], one, one, more + 1, &c1, c2, pk, &pcm,
                                             &pk_a, &h, &pk_a, &pk_a, ctx) != 1)
            goto out;
    }
    ok = 1;
    printf("{\"cts\":[\"");
    hex_out(ct[0][0], 66);
    printf("\",\"");
    hex_out(ct[0][1], 66);
    printf("\"],\"more\":[");
    for (unsigned k = 1; k <= more; ++k)
    {
        printf(k > 1 ? ",[\"" : "[\"");
        hex_out(ct[k][0], 66);
        printf("\",\"");
        hex_out(ct[k][1], 66);
        printf("\"]");
    }
    printf("],\"pcs\":[\"");
    hex_out(pc[0], 33);
    printf("\",\"");
    hex_out(pc[1], 33);
    printf("\"],\"links\":[\"");
    hex_out(link[0], SIGMA_LEN);
    printf("\",\"");
    hex_out(link[1], SIGMA_LEN);
    printf("\"],\"proof\":\"");
    hex_out(range, range_len);
    printf("\",\"blinding\":\"");
    hex_out(agg, sizeof agg);
    printf("\"}\n");
    fflush(stdout);
out:
    wipe(r, sizeof r);
    wipe(values, sizeof values);
    if (!ok)
        err("a mirrored cast failed");
}

int main(void)
{
    char line[512];
    setvbuf(stdout, NULL, _IOFBF, 1 << 16);
    while (fgets(line, sizeof line, stdin))
    {
        char a[160] = {0}, b[160] = {0}, c[160] = {0};
        unsigned n = 0, choice = 0;
        unsigned long long weight = 0;
        int got = 0;
        line[strcspn(line, "\r\n")] = 0;
        if (strcmp(line, "Q") == 0)
            break;
        if (strcmp(line, "K") == 0)
            cmd_key();
        else if (sscanf(line, "S %127s", a) == 1)
            cmd_schnorr(a);
        else if (sscanf(line, "C %159s %159s %llu", a, b, &weight) == 3)
            cmd_convert_context(a, b, weight);
        else if (sscanf(line, "P %127s", a) == 1)
            cmd_set_key(a);
        else if (sscanf(line, "E %llu %159s %159s", &weight, a, b) == 3)
            cmd_encrypt(weight, a, b);
        else if ((got = sscanf(line, "M %u %u %llu %127s %159s %159s", &n, &choice, &weight, a, b, c)) >= 5)
        {
            char const* const keys[2] = {b, c};
            cmd_cast_mirrored(n, choice, weight, a, keys, (unsigned)got - 4);
        }
        else if (sscanf(line, "V %u %u %llu %127s", &n, &choice, &weight, a) == 4)
            cmd_cast(n, choice, weight, a);
        else if (sscanf(line, "X %u %u %llu %127s", &n, &choice, &weight, a) == 4)
            cmd_cast_n(n, choice, weight, a);
        else if (sscanf(line, "D %159s %llu", a, &weight) == 2)
            cmd_decrypt(a, weight);
        else if (sscanf(line, "F %llu %159s %159s", &weight, a, b) == 3)
            cmd_finalize(weight, a, b);
        else
            err("unknown command");
    }
    wipe(tally_priv, sizeof tally_priv);
    return 0;
}
