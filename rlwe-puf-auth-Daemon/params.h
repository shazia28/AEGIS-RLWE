#ifndef RLWE_PUF_PARAMS_H
#define RLWE_PUF_PARAMS_H

#include <stdint.h>
#include <stddef.h>

/* Ring-LWE parameters over R_q = Z_q[x] / (x^RLWE_N + 1)
 * Replaces ModulIsing's unstructured plain-LWE (n=768, m=896, matrix A). */
#define RLWE_N          512     /* Set to 1024 for a higher security/noise margin */
#define RLWE_Q          3329
#define RLWE_ETA        2       /* Centered binomial noise CBD_2 */
#define SEED_BYTES      32      /* 32-byte seed for SHAKE-128 expansion of a(x) */

/* Incomplete NTT over Z_3329[x] / (x^RLWE_N + 1):
 * q - 1 = 3328 = 256 * 13, primitive 256th root zeta = 17.
 * 7 NTT layers split R_q into 128 blocks of degree (RLWE_N / 128). */
#define NTT_ZETA        17
#define NTT_LAYERS      7
#define NTT_BLOCKS      128
#define NTT_BLOCK_DEG   (RLWE_N / NTT_BLOCKS)

/* Message / shared-secret sizing & ciphertext compression parameters */
#define RLWE_MSG_BYTES      (RLWE_N / 8)            /* 1 bit per coefficient (64B for n=512) */
#define RLWE_CBD2_BYTES     (RLWE_N / 2)            /* 4 bits per coeff for CBD_2 (256B for n=512) */
#define RLWE_POLY12_BYTES   ((RLWE_N * 12) / 8)     /* 12-bit packed poly mod 3329 (768B for n=512) */
#define RLWE_PK_BYTES       (SEED_BYTES + RLWE_POLY12_BYTES) /* 800 B for n=512 */
#define RLWE_DU             10                      /* u compression bits */
#define RLWE_DV             5                       /* v compression bits */
#define RLWE_CT_RAW_BYTES   (2 * RLWE_POLY12_BYTES) /* 1536 B unrounded (12-bit packed u, v) */
#define RLWE_CT_COMP_BYTES  (((RLWE_N * RLWE_DU) + (RLWE_N * RLWE_DV)) / 8) /* 960 B rounded */

/* Packet header layout: authenticated payload = (ID || ver || dir || epoch || ctr || u || v) */
#define PKT_ID_BYTES        8
#define PKT_VERSION         0x01U
#define PKT_DIR_S2G         0x01U   /* Sensor -> Gateway */
#define PKT_DIR_G2S         0x02U   /* Gateway -> Sensor */
#define PKT_META_BYTES      4       /* version (1B) || direction (1B) || epoch_id_le (2B) */
#define PKT_CTR_BYTES       4
#define PKT_HDR_BYTES       (PKT_ID_BYTES + PKT_META_BYTES + PKT_CTR_BYTES) /* 16 B */

/* Wegman-Carter 3-lane MAC over GF(2^61 - 1) (matches ModulIsing v5) */
#define WC_LANES        3
#define WC_LANE_KEY     48      /* 3 lanes * (k, s) as 8-byte little-endian */
#define WC_TAG_BYTES    24      /* 3 lanes * 8 bytes over GF(2^61 - 1) */
#define WC_P61          ((uint64_t)((1ULL << 61) - 1ULL))

/* Non-destructive per-key rate limiting & lifetime failure cap */
#define MAX_FAIL_CAP    (1UL << 17) /* 131,072 lifetime failure cap before lockout */
#define RL_FAIL_BURST   8           /* initial token bucket burst */
#define RL_FAIL_RATE    1.0         /* refill rate: 1 token / second */
#define RL_KEY_TTL_SEC  3600U       /* key lifetime in seconds */

/* SRAM-PUF & Fuzzy Extractor sizing (Repetition(7,1) over 256 bytes -> 32-byte root_s) */
#define PUF_RAW_BYTES    256
#define PUF_KEY_BYTES    32
#define PUF_HELPER_BYTES 256

#endif /* RLWE_PUF_PARAMS_H */
