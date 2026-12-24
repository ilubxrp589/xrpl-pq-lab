/* curve-proof-driver.c: TEST-ONLY. Makes what the elliptic form of ConfidentialTransfer needs (XRPLF's 3.5.0), for drills on a server that is
 * alone: keys, ciphertexts and proofs, each by XRPLF's own library (mpt-crypto 1.0.2, `utility/mpt_utility.h`, which xrpld itself verifies
 * with). Never shipped, never linked into the engine or the SDK. The keys are throwaway ones of a drill.
 *
 * One command per line on stdin, one line back; everything is hex but amounts, sequences and versions. "ERR <what>" when the library refuses.
 *   key                                                           -> <secret> <key>
 *   blind                                                         -> <a number to encrypt with>
 *   encrypt <amount> <key> <number>                               -> <ciphertext>
 *   register <secret> <key> <account> <token> <sequence>          -> <proof that the key's secret is known>
 *   send <secret> <amount> <balance> <balance's ciphertext> <account> <token> <sequence> <destination> <version> <key> <key> <key> [<key>]
 *                                                                 -> <amount's commitment> <balance's commitment> <proof> <ciphertext per key>
 *   back <secret> <key> <amount> <balance> <balance's ciphertext> <account> <token> <sequence> <version>
 *                                                                 -> <balance's commitment> <proof>
 *   claw <secret> <key> <amount> <ciphertext> <account> <token> <sequence> <holder>   -> <proof>
 * The first key of `send` is the sender's own.
 */
#include <utility/mpt_utility.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MOST 24

static int in(char const* s, uint8_t* out, size_t n)
{
    if (!s || strlen(s) != 2 * n)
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

static void out(uint8_t const* b, size_t n, char const* after)
{
    for (size_t i = 0; i < n; ++i)
        printf("%02X", b[i]);
    printf("%s", after);
}

static char const* one(int n, char** w)
{
    uint8_t secret[kMPT_PRIVKEY_SIZE], key[kMPT_PUBKEY_SIZE], number[kMPT_BLINDING_FACTOR_SIZE], about[kMPT_HALF_SHA_SIZE];
    uint8_t held[kMPT_ELGAMAL_TOTAL_SIZE];
    account_id by, other;
    mpt_issuance_id token;
    if (n == 1 && !strcmp(w[0], "key"))
    {
        if (mpt_generate_keypair(secret, key))
            return "key";
        out(secret, sizeof secret, " ");
        out(key, sizeof key, "\n");
        return NULL;
    }
    if (n == 1 && !strcmp(w[0], "blind"))
    {
        if (mpt_generate_blinding_factor(number))
            return "blind";
        out(number, sizeof number, "\n");
        return NULL;
    }
    if (n == 4 && !strcmp(w[0], "encrypt"))
    {
        if (!in(w[2], key, sizeof key) || !in(w[3], number, sizeof number) || mpt_encrypt_amount(strtoull(w[1], 0, 10), key, number, held))
            return "encrypt";
        out(held, sizeof held, "\n");
        return NULL;
    }
    if (n == 6 && !strcmp(w[0], "register"))
    {
        uint8_t proof[kMPT_SCHNORR_PROOF_SIZE];
        if (!in(w[1], secret, sizeof secret) || !in(w[2], key, sizeof key) || !in(w[3], by.bytes, sizeof by.bytes) ||
            !in(w[4], token.bytes, sizeof token.bytes) || mpt_get_convert_context_hash(by, token, strtoul(w[5], 0, 10), about) ||
            mpt_get_convert_proof(key, secret, about, proof))
            return "register";
        out(proof, sizeof proof, "\n");
        return NULL;
    }
    if ((n == 13 || n == 14) && !strcmp(w[0], "send"))
    {
        size_t const readers = (size_t)n - 10;
        uint64_t const amount = strtoull(w[2], 0, 10);
        mpt_confidential_participant who[4];
        mpt_pedersen_proof_params balance;
        uint8_t of_amount[kMPT_PEDERSEN_COMMIT_SIZE], proof[2048];
        size_t len = sizeof proof;
        memset(who, 0, sizeof who);
        balance.amount = strtoull(w[3], 0, 10);
        if (!in(w[1], secret, sizeof secret) || !in(w[4], balance.ciphertext, sizeof balance.ciphertext) || !in(w[5], by.bytes, sizeof by.bytes) ||
            !in(w[6], token.bytes, sizeof token.bytes) || !in(w[8], other.bytes, sizeof other.bytes))
            return "send: words";
        if (mpt_generate_blinding_factor(number) || mpt_generate_blinding_factor(balance.blinding_factor) ||
            mpt_get_pedersen_commitment(amount, number, of_amount) ||
            mpt_get_pedersen_commitment(balance.amount, balance.blinding_factor, balance.pedersen_commitment))
            return "send: commitments";
        for (size_t i = 0; i < readers; ++i)
            if (!in(w[10 + i], who[i].pubkey, sizeof who[i].pubkey) || mpt_encrypt_amount(amount, who[i].pubkey, number, who[i].ciphertext))
                return "send: a reader";
        if (mpt_get_send_context_hash(by, token, strtoul(w[7], 0, 10), other, strtoul(w[9], 0, 10), about))
            return "send: context";
        if (mpt_get_confidential_send_proof(secret, who[0].pubkey, amount, who, readers, number, about, of_amount, &balance, proof, &len))
            return "send: proof";
        out(of_amount, sizeof of_amount, " ");
        out(balance.pedersen_commitment, sizeof balance.pedersen_commitment, " ");
        out(proof, len, "");
        for (size_t i = 0; i < readers; ++i)
        {
            printf(" ");
            out(who[i].ciphertext, sizeof who[i].ciphertext, "");
        }
        printf("\n");
        return NULL;
    }
    if (n == 10 && !strcmp(w[0], "back"))
    {
        mpt_pedersen_proof_params balance;
        uint8_t proof[SECP256K1_COMPACT_CONVERTBACK_PROOF_SIZE + kMPT_SINGLE_BULLETPROOF_SIZE];
        balance.amount = strtoull(w[4], 0, 10);
        if (!in(w[1], secret, sizeof secret) || !in(w[2], key, sizeof key) || !in(w[5], balance.ciphertext, sizeof balance.ciphertext) ||
            !in(w[6], by.bytes, sizeof by.bytes) || !in(w[7], token.bytes, sizeof token.bytes))
            return "back: words";
        if (mpt_generate_blinding_factor(balance.blinding_factor) ||
            mpt_get_pedersen_commitment(balance.amount, balance.blinding_factor, balance.pedersen_commitment) ||
            mpt_get_convert_back_context_hash(by, token, strtoul(w[8], 0, 10), strtoul(w[9], 0, 10), about))
            return "back: commitment";
        if (mpt_get_convert_back_proof(secret, key, about, strtoull(w[3], 0, 10), &balance, proof))
            return "back: proof";
        out(balance.pedersen_commitment, sizeof balance.pedersen_commitment, " ");
        out(proof, sizeof proof, "\n");
        return NULL;
    }
    if (n == 9 && !strcmp(w[0], "claw"))
    {
        uint8_t proof[SECP256K1_COMPACT_CLAWBACK_PROOF_SIZE];
        if (!in(w[1], secret, sizeof secret) || !in(w[2], key, sizeof key) || !in(w[4], held, sizeof held) || !in(w[5], by.bytes, sizeof by.bytes) ||
            !in(w[6], token.bytes, sizeof token.bytes) || !in(w[8], other.bytes, sizeof other.bytes) ||
            mpt_get_clawback_context_hash(by, token, strtoul(w[7], 0, 10), other, about) ||
            mpt_get_clawback_proof(secret, key, about, strtoull(w[3], 0, 10), held, proof))
            return "claw";
        out(proof, sizeof proof, "\n");
        return NULL;
    }
    return "unknown command";
}

int main(void)
{
    static char line[8192];
    while (fgets(line, sizeof line, stdin))
    {
        char* w[MOST];
        int n = 0;
        for (char* t = strtok(line, " \r\n"); t && n < MOST; t = strtok(NULL, " \r\n"))
            w[n++] = t;
        char const* why = n ? one(n, w) : "nothing said";
        if (why)
            printf("ERR %s\n", why);
        fflush(stdout);
    }
    return 0;
}
