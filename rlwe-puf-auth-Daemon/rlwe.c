#include "rlwe.h"
#include <string.h>

/* ============================================================================
 * Minimal FIPS 202 Keccak-f[1600] + SHAKE-128 / SHAKE-256
 * ============================================================================ */

static const uint64_t KECCAK_RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

static const unsigned int KECCAK_ROTC[24] = {
    1,  3,  6,  10, 15, 21, 28, 36, 45, 55, 2,  14,
    27, 41, 56, 8,  25, 43, 62, 18, 39, 61, 20, 44
};

static const unsigned int KECCAK_PILN[24] = {
    10, 7,  11, 17, 18, 3, 5,  16, 8,  21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9,  6,  1
};

static inline uint64_t rotl64(uint64_t x, unsigned int n) {
    return (x << n) | (x >> (64U - n));
}

static void keccak_f1600(uint64_t st[25]) {
    for (int round = 0; round < 24; round++) {
        uint64_t bc[5], t;
        for (int i = 0; i < 5; i++) {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for (int i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) {
                st[j + i] ^= t;
            }
        }
        t = st[1];
        for (int i = 0; i < 24; i++) {
            unsigned int j = KECCAK_PILN[i];
            bc[0] = st[j];
            st[j] = rotl64(t, KECCAK_ROTC[i]);
            t = bc[0];
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) {
                bc[i] = st[j + i];
            }
            for (int i = 0; i < 5; i++) {
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        st[0] ^= KECCAK_RC[round];
    }
}

static void shake_xof(uint8_t *out, size_t out_len,
                      const uint8_t *in, size_t in_len, size_t rate) {
    uint64_t st[25] = {0};
    uint8_t block[200];

    /* Absorb full rate blocks */
    while (in_len >= rate) {
        for (size_t i = 0; i < rate / 8; i++) {
            uint64_t lane = 0;
            for (int b = 0; b < 8; b++) {
                lane |= ((uint64_t)in[8 * i + b]) << (8 * b);
            }
            st[i] ^= lane;
        }
        keccak_f1600(st);
        in += rate;
        in_len -= rate;
    }

    /* Final padded block (SHAKE domain separator 0x1F) */
    memset(block, 0, rate);
    if (in_len > 0) {
        memcpy(block, in, in_len);
    }
    block[in_len] ^= 0x1FU;
    block[rate - 1] ^= 0x80U;
    for (size_t i = 0; i < rate / 8; i++) {
        uint64_t lane = 0;
        for (int b = 0; b < 8; b++) {
            lane |= ((uint64_t)block[8 * i + b]) << (8 * b);
        }
        st[i] ^= lane;
    }

    /* Squeeze */
    while (out_len > 0) {
        keccak_f1600(st);
        size_t take = out_len < rate ? out_len : rate;
        for (size_t i = 0; i < take; i++) {
            out[i] = (uint8_t)((st[i / 8] >> (8 * (i % 8))) & 0xFFU);
        }
        out += take;
        out_len -= take;
    }

    rlwe_wipe(st, sizeof(st));
    rlwe_wipe(block, sizeof(block));
}

void shake128(uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len) {
    shake_xof(out, out_len, in, in_len, 168);
}

void shake256(uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len) {
    shake_xof(out, out_len, in, in_len, 136);
}

/* ============================================================================
 * Memory wipe, expand_a (SHAKE-128), sample_cbd2
 * ============================================================================ */

void rlwe_wipe(void *ptr, size_t len) {
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

void expand_a(poly *a, const uint8_t seed[SEED_BYTES]) {
    /* Squeeze enough SHAKE-128 bytes for 12-bit rejection sampling mod 3329.
     * Acceptance rate = 3329/4096 ~= 81.3%, so 3 * RLWE_N bytes easily suffices;
     * re-seed with counter if ever exhausted. */
    uint8_t xof_in[SEED_BYTES + 2];
    uint8_t buf[3 * 168]; /* 504 bytes = 3 SHAKE-128 blocks per call */
    memcpy(xof_in, seed, SEED_BYTES);

    size_t ctr = 0;
    uint16_t blk = 0;
    while (ctr < RLWE_N) {
        xof_in[SEED_BYTES]     = (uint8_t)(blk & 0xFFU);
        xof_in[SEED_BYTES + 1] = (uint8_t)(blk >> 8);
        blk++;
        shake128(buf, sizeof(buf), xof_in, sizeof(xof_in));

        for (size_t i = 0; i + 2 < sizeof(buf) && ctr < RLWE_N; i += 3) {
            uint16_t d1 = (uint16_t)(buf[i] | ((uint16_t)(buf[i + 1] & 0x0FU) << 8));
            uint16_t d2 = (uint16_t)((buf[i + 1] >> 4) | ((uint16_t)buf[i + 2] << 4));
            if (d1 < RLWE_Q) {
                a->coeffs[ctr++] = (int16_t)d1;
            }
            if (d2 < RLWE_Q && ctr < RLWE_N) {
                a->coeffs[ctr++] = (int16_t)d2;
            }
        }
    }
}

void sample_cbd2(poly *r, const uint8_t *buf) {
    /* 4 bits per coefficient (2 coeffs per byte): a = b0 + b1, b = b2 + b3 */
    for (size_t i = 0; i < RLWE_N / 2; i++) {
        uint8_t byte = buf[i];
        int16_t a0 = (int16_t)((byte & 1U) + ((byte >> 1) & 1U));
        int16_t b0 = (int16_t)(((byte >> 2) & 1U) + ((byte >> 3) & 1U));
        int16_t a1 = (int16_t)(((byte >> 4) & 1U) + ((byte >> 5) & 1U));
        int16_t b1 = (int16_t)(((byte >> 6) & 1U) + ((byte >> 7) & 1U));
        r->coeffs[2 * i]     = fq_reduce(a0 - b0);
        r->coeffs[2 * i + 1] = fq_reduce(a1 - b1);
    }
}

/* ============================================================================
 * Compression (du=10, dv=5) & Bit-Packing
 * ============================================================================ */

uint16_t rlwe_compress_coeff(int16_t x, unsigned int d) {
    uint32_t u = (uint32_t)fq_reduce(x);
    uint32_t mask = (1U << d) - 1U;
    return (uint16_t)((((u << d) + (RLWE_Q / 2U)) / RLWE_Q) & mask);
}

int16_t rlwe_decompress_coeff(uint16_t y, unsigned int d) {
    uint32_t v = ((uint32_t)y * RLWE_Q + (1U << (d - 1U))) >> d;
    return fq_reduce((int32_t)v);
}

static void poly_pack12(uint8_t out[RLWE_POLY12_BYTES], const poly *p) {
    for (size_t i = 0; i < RLWE_N / 2; i++) {
        uint16_t t0 = (uint16_t)fq_reduce(p->coeffs[2 * i]);
        uint16_t t1 = (uint16_t)fq_reduce(p->coeffs[2 * i + 1]);
        out[3 * i + 0] = (uint8_t)(t0 & 0xFFU);
        out[3 * i + 1] = (uint8_t)((t0 >> 8) | ((t1 & 0x0FU) << 4));
        out[3 * i + 2] = (uint8_t)(t1 >> 4);
    }
}

static void poly_unpack12(poly *p, const uint8_t in[RLWE_POLY12_BYTES]) {
    for (size_t i = 0; i < RLWE_N / 2; i++) {
        uint16_t t0 = (uint16_t)(in[3 * i + 0] | ((uint16_t)(in[3 * i + 1] & 0x0FU) << 8));
        uint16_t t1 = (uint16_t)((in[3 * i + 1] >> 4) | ((uint16_t)in[3 * i + 2] << 4));
        p->coeffs[2 * i]     = fq_reduce(t0);
        p->coeffs[2 * i + 1] = fq_reduce(t1);
    }
}

static void poly_pack_u10(uint8_t *out, const poly *u) {
    /* 4 coefficients * 10 bits = 5 bytes */
    for (size_t i = 0; i < RLWE_N / 4; i++) {
        uint16_t t[4];
        for (int j = 0; j < 4; j++) {
            t[j] = rlwe_compress_coeff(u->coeffs[4 * i + j], RLWE_DU);
        }
        out[5 * i + 0] = (uint8_t)(t[0] & 0xFFU);
        out[5 * i + 1] = (uint8_t)((t[0] >> 8) | ((t[1] & 0x3FU) << 2));
        out[5 * i + 2] = (uint8_t)((t[1] >> 6) | ((t[2] & 0x0FU) << 4));
        out[5 * i + 3] = (uint8_t)((t[2] >> 4) | ((t[3] & 0x03U) << 6));
        out[5 * i + 4] = (uint8_t)(t[3] >> 2);
    }
}

static void poly_unpack_u10(poly *u, const uint8_t *in) {
    for (size_t i = 0; i < RLWE_N / 4; i++) {
        uint16_t t0 = (uint16_t)(in[5 * i + 0] | ((uint16_t)(in[5 * i + 1] & 0x03U) << 8));
        uint16_t t1 = (uint16_t)((in[5 * i + 1] >> 2) | ((uint16_t)(in[5 * i + 2] & 0x0FU) << 6));
        uint16_t t2 = (uint16_t)((in[5 * i + 2] >> 4) | ((uint16_t)(in[5 * i + 3] & 0x3FU) << 4));
        uint16_t t3 = (uint16_t)((in[5 * i + 3] >> 6) | ((uint16_t)in[5 * i + 4] << 2));
        u->coeffs[4 * i + 0] = rlwe_decompress_coeff(t0, RLWE_DU);
        u->coeffs[4 * i + 1] = rlwe_decompress_coeff(t1, RLWE_DU);
        u->coeffs[4 * i + 2] = rlwe_decompress_coeff(t2, RLWE_DU);
        u->coeffs[4 * i + 3] = rlwe_decompress_coeff(t3, RLWE_DU);
    }
}

static void poly_pack_v5(uint8_t *out, const poly *v) {
    /* 8 coefficients * 5 bits = 5 bytes */
    for (size_t i = 0; i < RLWE_N / 8; i++) {
        uint8_t t[8];
        for (int j = 0; j < 8; j++) {
            t[j] = (uint8_t)rlwe_compress_coeff(v->coeffs[8 * i + j], RLWE_DV);
        }
        out[5 * i + 0] = (uint8_t)(t[0] | (t[1] << 5));
        out[5 * i + 1] = (uint8_t)((t[1] >> 3) | (t[2] << 2) | (t[3] << 7));
        out[5 * i + 2] = (uint8_t)((t[3] >> 1) | (t[4] << 4));
        out[5 * i + 3] = (uint8_t)((t[4] >> 4) | (t[5] << 1) | (t[6] << 6));
        out[5 * i + 4] = (uint8_t)((t[6] >> 2) | (t[7] << 3));
    }
}

static void poly_unpack_v5(poly *v, const uint8_t *in) {
    for (size_t i = 0; i < RLWE_N / 8; i++) {
        uint8_t t[8];
        t[0] = (uint8_t)(in[5 * i + 0] & 0x1FU);
        t[1] = (uint8_t)(((in[5 * i + 0] >> 5) | (in[5 * i + 1] << 3)) & 0x1FU);
        t[2] = (uint8_t)((in[5 * i + 1] >> 2) & 0x1FU);
        t[3] = (uint8_t)(((in[5 * i + 1] >> 7) | (in[5 * i + 2] << 1)) & 0x1FU);
        t[4] = (uint8_t)(((in[5 * i + 2] >> 4) | (in[5 * i + 3] << 4)) & 0x1FU);
        t[5] = (uint8_t)((in[5 * i + 3] >> 1) & 0x1FU);
        t[6] = (uint8_t)(((in[5 * i + 3] >> 6) | (in[5 * i + 4] << 2)) & 0x1FU);
        t[7] = (uint8_t)((in[5 * i + 4] >> 3) & 0x1FU);
        for (int j = 0; j < 8; j++) {
            v->coeffs[8 * i + j] = rlwe_decompress_coeff(t[j], RLWE_DV);
        }
    }
}

void rlwe_pk_pack(uint8_t out[RLWE_PK_BYTES], const rlwe_pk_t *pk) {
    memcpy(out, pk->seed_a, SEED_BYTES);
    poly_pack12(out + SEED_BYTES, &pk->b);
}

void rlwe_pk_unpack(rlwe_pk_t *pk, const uint8_t in[RLWE_PK_BYTES]) {
    memcpy(pk->seed_a, in, SEED_BYTES);
    poly_unpack12(&pk->b, in + SEED_BYTES);
}

size_t rlwe_ct_pack(uint8_t *out, const rlwe_ct_t *ct) {
    if (ct->compressed) {
        size_t u_bytes = (RLWE_N * RLWE_DU) / 8;
        poly_pack_u10(out, &ct->u);
        poly_pack_v5(out + u_bytes, &ct->v);
        return RLWE_CT_COMP_BYTES;
    }
    poly_pack12(out, &ct->u);
    poly_pack12(out + RLWE_POLY12_BYTES, &ct->v);
    return RLWE_CT_RAW_BYTES;
}

void rlwe_ct_unpack(rlwe_ct_t *ct, const uint8_t *in, int compressed) {
    ct->compressed = compressed;
    if (compressed) {
        size_t u_bytes = (RLWE_N * RLWE_DU) / 8;
        poly_unpack_u10(&ct->u, in);
        poly_unpack_v5(&ct->v, in + u_bytes);
    } else {
        poly_unpack12(&ct->u, in);
        poly_unpack12(&ct->v, in + RLWE_POLY12_BYTES);
    }
}

/* ============================================================================
 * Ring-LWE KeyGen, Enc, Dec using NTT polynomial ops
 * ============================================================================ */

static void prf_cbd(uint8_t out[RLWE_CBD2_BYTES], const uint8_t seed[SEED_BYTES], uint8_t nonce) {
    uint8_t in[SEED_BYTES + 1];
    memcpy(in, seed, SEED_BYTES);
    in[SEED_BYTES] = nonce;
    shake256(out, RLWE_CBD2_BYTES, in, sizeof(in));
    rlwe_wipe(in, sizeof(in));
}

void rlwe_keygen(rlwe_pk_t *pk, rlwe_sk_t *sk, const uint8_t seed[SEED_BYTES]) {
    uint8_t seeds[2 * SEED_BYTES]; /* [seed_a || noise_seed] */
    uint8_t noise_buf[RLWE_CBD2_BYTES];
    poly a, e, prod;

    shake256(seeds, sizeof(seeds), seed, SEED_BYTES);
    memcpy(pk->seed_a, seeds, SEED_BYTES);
    const uint8_t *noise_seed = seeds + SEED_BYTES;

    expand_a(&a, pk->seed_a);

    prf_cbd(noise_buf, noise_seed, 0);
    sample_cbd2(&sk->s, noise_buf);

    prf_cbd(noise_buf, noise_seed, 1);
    sample_cbd2(&e, noise_buf);

    /* b = a * s + e mod (x^n + 1, q) */
    poly_mul_ntt(&prod, &a, &sk->s);
    poly_add(&pk->b, &prod, &e);

    rlwe_wipe(seeds, sizeof(seeds));
    rlwe_wipe(noise_buf, sizeof(noise_buf));
    rlwe_wipe(&e, sizeof(e));
    rlwe_wipe(&prod, sizeof(prod));
}

void rlwe_keygen_from_se(rlwe_pk_t *pk, rlwe_sk_t *sk, const uint8_t seed_a[SEED_BYTES],
                         const poly *s_i, const poly *e_i) {
    poly a, prod;
    memcpy(pk->seed_a, seed_a, SEED_BYTES);
    sk->s = *s_i;

    expand_a(&a, pk->seed_a);
    poly_mul_ntt(&prod, &a, &sk->s);
    poly_add(&pk->b, &prod, e_i);

    rlwe_wipe(&prod, sizeof(prod));
}

void rlwe_enc(rlwe_ct_t *ct, const rlwe_pk_t *pk, const uint8_t msg[RLWE_MSG_BYTES],
              const uint8_t coins[SEED_BYTES], int use_compress) {
    uint8_t noise_buf[RLWE_CBD2_BYTES];
    poly a, r, e1, e2, tmp;

    expand_a(&a, pk->seed_a);

    prf_cbd(noise_buf, coins, 0);
    sample_cbd2(&r, noise_buf);

    prf_cbd(noise_buf, coins, 1);
    sample_cbd2(&e1, noise_buf);

    prf_cbd(noise_buf, coins, 2);
    sample_cbd2(&e2, noise_buf);

    /* u = a * r + e1 */
    poly_mul_ntt(&tmp, &a, &r);
    poly_add(&ct->u, &tmp, &e1);

    /* v = b * r + e2 + encode(m) */
    poly_mul_ntt(&tmp, &pk->b, &r);
    poly_add(&ct->v, &tmp, &e2);

    /* 1-bit per coefficient encoding: 0 -> 0, 1 -> (q+1)/2 */
    const int16_t half_q = (RLWE_Q + 1) / 2;
    for (size_t i = 0; i < RLWE_N; i++) {
        uint8_t bit = (msg[i >> 3] >> (i & 7U)) & 1U;
        if (bit) {
            ct->v.coeffs[i] = fq_reduce((int32_t)ct->v.coeffs[i] + half_q);
        }
    }

    ct->compressed = use_compress ? 1 : 0;
    if (ct->compressed) {
        /* Apply compress(du=10, dv=5) -> decompress rounding to model wire loss */
        for (size_t i = 0; i < RLWE_N; i++) {
            uint16_t cu = rlwe_compress_coeff(ct->u.coeffs[i], RLWE_DU);
            uint16_t cv = rlwe_compress_coeff(ct->v.coeffs[i], RLWE_DV);
            ct->u.coeffs[i] = rlwe_decompress_coeff(cu, RLWE_DU);
            ct->v.coeffs[i] = rlwe_decompress_coeff(cv, RLWE_DV);
        }
    }

    rlwe_wipe(noise_buf, sizeof(noise_buf));
    rlwe_wipe(&r, sizeof(r));
    rlwe_wipe(&e1, sizeof(e1));
    rlwe_wipe(&e2, sizeof(e2));
    rlwe_wipe(&tmp, sizeof(tmp));
}

void rlwe_dec(uint8_t msg_out[RLWE_MSG_BYTES], const rlwe_sk_t *sk, const rlwe_ct_t *ct) {
    poly prod, diff;

    poly_mul_ntt(&prod, &ct->u, &sk->s);
    poly_sub(&diff, &ct->v, &prod);

    memset(msg_out, 0, RLWE_MSG_BYTES);
    const int16_t q4  = RLWE_Q / 4;
    const int16_t q34 = (3 * RLWE_Q) / 4;

    for (size_t i = 0; i < RLWE_N; i++) {
        int16_t c = fq_reduce(diff.coeffs[i]);
        if (c > q4 && c < q34) {
            msg_out[i >> 3] |= (uint8_t)(1U << (i & 7U));
        }
    }

    rlwe_wipe(&prod, sizeof(prod));
    rlwe_wipe(&diff, sizeof(diff));
}
