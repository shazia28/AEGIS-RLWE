#ifndef RLWE_PUF_WC_TAG_H
#define RLWE_PUF_WC_TAG_H

#include <stdint.h>
#include <stddef.h>
#include "params.h"

/* Compute 3-lane Wegman-Carter MAC over GF(2^61 - 1).
 * key: 48 bytes = 3 lanes of (k[0..2], s[0..2]) little-endian 64-bit masked to 61 bits.
 * tag_out: 24 bytes = 3 lanes of 8-byte little-endian digests. */
void wc_authenticate(const uint8_t key[WC_LANE_KEY],
                     const uint8_t *data, size_t data_len,
                     uint8_t tag_out[WC_TAG_BYTES]);

/* Constant-time tag comparison: returns 1 if equal, 0 otherwise. */
int wc_tags_equal(const uint8_t a[WC_TAG_BYTES], const uint8_t b[WC_TAG_BYTES]);

/* Step 5: Pre-decryption constant-time outer tag verification over (ID || ctr || u || v).
 * Returns 1 if valid, 0 if forged/corrupted. Wipes temporary tag buffer before returning. */
int wc_verify(const uint8_t *pkt, size_t len,
              const uint8_t *K_tag, const uint8_t *tag_rx);

#endif /* RLWE_PUF_WC_TAG_H */
