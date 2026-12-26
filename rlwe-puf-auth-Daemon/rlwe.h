#ifndef RLWE_PUF_RLWE_H
#define RLWE_PUF_RLWE_H

#include <stdint.h>
#include <stddef.h>
#include "params.h"
#include "ntt.h"

typedef struct {
    uint8_t seed_a[SEED_BYTES]; /* 32-byte SHAKE-128 seed (a(x) is never transmitted) */
    poly    b;                  /* b = a*s + e mod q (coefficient domain) */
} rlwe_pk_t;

typedef struct {
    poly    s;                  /* secret polynomial s (coefficient domain) */
} rlwe_sk_t;

typedef struct {
    poly    u;                  /* u = a*r + e1 (compressed/decompressed if rounded) */
    poly    v;                  /* v = b*r + e2 + encode(m) */
    int     compressed;         /* 0 = unrounded (12-bit), 1 = rounded (du=10, dv=5) */
} rlwe_ct_t;

/* FIPS 202 SHAKE-128 / SHAKE-256 XOFs (self-contained, ESP32 + host portable) */
void shake128(uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len);
void shake256(uint8_t *out, size_t out_len, const uint8_t *in, size_t in_len);

/* Expand public polynomial a(x) from 32-byte SHAKE-128 seed (rejection sampling mod q) */
void expand_a(poly *a, const uint8_t seed[SEED_BYTES]);

/* Sample polynomial from CBD_2 using RLWE_CBD2_BYTES (n/2 bytes) of uniform randomness */
void sample_cbd2(poly *r, const uint8_t *buf);

/* Coefficient compression / decompression (ML-KEM / Kyber rounding) */
uint16_t rlwe_compress_coeff(int16_t x, unsigned int d);
int16_t  rlwe_decompress_coeff(uint16_t y, unsigned int d);

/* Serialize/deserialize pk = (seed_a, pack12(b)) -> 800 B for n=512 */
void rlwe_pk_pack(uint8_t out[RLWE_PK_BYTES], const rlwe_pk_t *pk);
void rlwe_pk_unpack(rlwe_pk_t *pk, const uint8_t in[RLWE_PK_BYTES]);

/* Serialize/deserialize ciphertext (returns byte length: 1536 B raw or 960 B compressed) */
size_t rlwe_ct_pack(uint8_t *out, const rlwe_ct_t *ct);
void   rlwe_ct_unpack(rlwe_ct_t *ct, const uint8_t *in, int compressed);

/* Ring-LWE KeyGen, Enc, Dec (use_compress: 0 = unrounded, 1 = compress du=10, dv=5) */
void rlwe_keygen(rlwe_pk_t *pk, rlwe_sk_t *sk, const uint8_t seed[SEED_BYTES]);
void rlwe_keygen_from_se(rlwe_pk_t *pk, rlwe_sk_t *sk, const uint8_t seed_a[SEED_BYTES],
                         const poly *s_i, const poly *e_i);
void rlwe_enc(rlwe_ct_t *ct, const rlwe_pk_t *pk, const uint8_t msg[RLWE_MSG_BYTES],
              const uint8_t coins[SEED_BYTES], int use_compress);
void rlwe_dec(uint8_t msg_out[RLWE_MSG_BYTES], const rlwe_sk_t *sk, const rlwe_ct_t *ct);

/* Constant-time memory wipe helper */
void rlwe_wipe(void *ptr, size_t len);

#endif /* RLWE_PUF_RLWE_H */
