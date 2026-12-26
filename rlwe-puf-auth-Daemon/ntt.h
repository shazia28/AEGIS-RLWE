#ifndef RLWE_PUF_NTT_H
#define RLWE_PUF_NTT_H

#include <stdint.h>
#include "params.h"

typedef struct {
    int16_t coeffs[RLWE_N];
} rlwe_poly_t;

typedef rlwe_poly_t poly;

/* Modular reduction helpers mod RLWE_Q */
int16_t fq_reduce(int32_t a);
int16_t fq_caddq(int16_t a);

/* Forward and inverse incomplete NTT over R_q = Z_q[x] / (x^RLWE_N + 1) */
void ntt_forward(rlwe_poly_t *p);
void ntt_inverse(rlwe_poly_t *p);

/* Pointwise multiplication in NTT domain (128 blocks) */
void ntt_basemul(rlwe_poly_t *r, const rlwe_poly_t *a, const rlwe_poly_t *b);

/* Full polynomial multiplication c = a * b mod (x^n + 1, q) in O(n log n) via NTT */
void poly_mul_ntt(poly *c, const poly *a, const poly *b);

/* Polynomial addition / subtraction mod q */
void poly_add(rlwe_poly_t *r, const rlwe_poly_t *a, const rlwe_poly_t *b);
void poly_sub(rlwe_poly_t *r, const rlwe_poly_t *a, const rlwe_poly_t *b);

#endif /* RLWE_PUF_NTT_H */
