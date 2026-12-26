#include "ntt.h"

/* Precomputed bit-reversed powers of zeta = 17 mod 3329 (computed once on init). */
static int16_t zetas[NTT_BLOCKS];
static int zetas_ready = 0;

int16_t fq_reduce(int32_t a) {
    int32_t r = a % RLWE_Q;
    if (r < 0) {
        r += RLWE_Q;
    }
    return (int16_t)r;
}

int16_t fq_caddq(int16_t a) {
    a += (a >> 15) & RLWE_Q;
    return a;
}

static int16_t fq_pow(int16_t base, uint32_t exp) {
    int32_t res = 1;
    int32_t b = fq_reduce(base);
    while (exp > 0) {
        if (exp & 1U) {
            res = (res * b) % RLWE_Q;
        }
        b = (b * b) % RLWE_Q;
        exp >>= 1;
    }
    return (int16_t)res;
}

static uint8_t bitrev7(uint8_t x) {
    uint8_t r = 0;
    for (int i = 0; i < 7; i++) {
        r = (uint8_t)((r << 1) | (x & 1U));
        x >>= 1;
    }
    return r;
}

static void ntt_init_tables(void) {
    if (zetas_ready) {
        return;
    }
    for (uint8_t i = 0; i < NTT_BLOCKS; i++) {
        zetas[i] = fq_pow(NTT_ZETA, bitrev7(i));
    }
    zetas_ready = 1;
}

void ntt_forward(rlwe_poly_t *p) {
    ntt_init_tables();
    size_t k = 1;
    for (size_t len = RLWE_N / 2; len >= NTT_BLOCK_DEG; len >>= 1) {
        for (size_t start = 0; start < RLWE_N; start += 2 * len) {
            int32_t zeta = zetas[k++];
            for (size_t j = start; j < start + len; j++) {
                int32_t t = (zeta * (int32_t)p->coeffs[j + len]) % RLWE_Q;
                p->coeffs[j + len] = fq_reduce((int32_t)p->coeffs[j] - t);
                p->coeffs[j] = fq_reduce((int32_t)p->coeffs[j] + t);
            }
        }
    }
}

void ntt_inverse(rlwe_poly_t *p) {
    ntt_init_tables();
    size_t k = NTT_BLOCKS - 1;
    for (size_t len = NTT_BLOCK_DEG; len <= RLWE_N / 2; len <<= 1) {
        for (size_t start = 0; start < RLWE_N; start += 2 * len) {
            int32_t zeta = zetas[k--];
            for (size_t j = start; j < start + len; j++) {
                int32_t a = p->coeffs[j];
                int32_t b = p->coeffs[j + len];
                p->coeffs[j] = fq_reduce(a + b);
                p->coeffs[j + len] = fq_reduce(zeta * (b - a));
            }
        }
    }
    /* Multiply by 128^-1 mod 3329 = 3303 */
    const int32_t inv128 = 3303;
    for (size_t i = 0; i < RLWE_N; i++) {
        p->coeffs[i] = fq_reduce((int32_t)p->coeffs[i] * inv128);
    }
}

/* Multiply two degree-(D-1) polynomials mod (x^D - gamma), where D = NTT_BLOCK_DEG */
static void basemul_block(int16_t r[NTT_BLOCK_DEG],
                          const int16_t a[NTT_BLOCK_DEG],
                          const int16_t b[NTT_BLOCK_DEG],
                          int16_t gamma) {
    int32_t t[2 * NTT_BLOCK_DEG - 1] = {0};
    for (int i = 0; i < NTT_BLOCK_DEG; i++) {
        for (int j = 0; j < NTT_BLOCK_DEG; j++) {
            t[i + j] += (int32_t)a[i] * (int32_t)b[j];
        }
    }
    for (int i = 0; i < NTT_BLOCK_DEG - 1; i++) {
        r[i] = fq_reduce(t[i] + (int32_t)gamma * (t[i + NTT_BLOCK_DEG] % RLWE_Q));
    }
    r[NTT_BLOCK_DEG - 1] = fq_reduce(t[NTT_BLOCK_DEG - 1]);
}

void ntt_basemul(rlwe_poly_t *r, const rlwe_poly_t *a, const rlwe_poly_t *b) {
    ntt_init_tables();
    const size_t step = 2 * NTT_BLOCK_DEG;
    for (size_t i = 0; i < NTT_BLOCKS / 2; i++) {
        int16_t gamma = zetas[64 + i];
        int16_t neg_gamma = fq_reduce(-gamma);
        basemul_block(&r->coeffs[step * i],                 &a->coeffs[step * i],                 &b->coeffs[step * i],                 gamma);
        basemul_block(&r->coeffs[step * i + NTT_BLOCK_DEG], &a->coeffs[step * i + NTT_BLOCK_DEG], &b->coeffs[step * i + NTT_BLOCK_DEG], neg_gamma);
    }
}

void poly_mul_ntt(poly *c, const poly *a, const poly *b) {
    poly a_hat = *a;
    poly b_hat = *b;
    ntt_forward(&a_hat);
    ntt_forward(&b_hat);
    ntt_basemul(c, &a_hat, &b_hat);
    ntt_inverse(c);
}

void poly_add(rlwe_poly_t *r, const rlwe_poly_t *a, const rlwe_poly_t *b) {
    for (size_t i = 0; i < RLWE_N; i++) {
        r->coeffs[i] = fq_reduce((int32_t)a->coeffs[i] + (int32_t)b->coeffs[i]);
    }
}

void poly_sub(rlwe_poly_t *r, const rlwe_poly_t *a, const rlwe_poly_t *b) {
    for (size_t i = 0; i < RLWE_N; i++) {
        r->coeffs[i] = fq_reduce((int32_t)a->coeffs[i] - (int32_t)b->coeffs[i]);
    }
}
