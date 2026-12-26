#include "wc_tag.h"
#include "rlwe.h"
#include <string.h>

static uint64_t load_le64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        v |= ((uint64_t)p[i]) << (8 * i);
    }
    return v;
}

static void store_le64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        p[i] = (uint8_t)((v >> (8 * i)) & 0xFFU);
    }
}

static uint64_t reduce_p61(uint64_t x) {
    x = (x & WC_P61) + (x >> 61);
    x = (x & WC_P61) + (x >> 61);
    uint64_t mask = (x + 1ULL) >> 61;
    return x - mask * WC_P61;
}

static uint64_t mul_p61(uint64_t a, uint64_t b) {
    /* 61-bit * 61-bit mod (2^61 - 1) using 32-bit limbs (portable to 32-bit ESP32) */
    const uint64_t M32 = 0xFFFFFFFFULL;
    const uint64_t M29 = (1ULL << 29) - 1ULL;
    uint64_t al = a & M32, ah = a >> 32;
    uint64_t bl = b & M32, bh = b >> 32;

    uint64_t ll = al * bl;
    uint64_t mid = al * bh + ah * bl;
    uint64_t hh = ah * bh;

    uint64_t res = (hh << 3)
                 + (mid >> 29)
                 + ((mid & M29) << 32)
                 + (ll & WC_P61)
                 + (ll >> 61);
    return reduce_p61(res);
}

void wc_authenticate(const uint8_t key[WC_LANE_KEY],
                     const uint8_t *data, size_t data_len,
                     uint8_t tag_out[WC_TAG_BYTES]) {
    uint64_t k[WC_LANES], s[WC_LANES], h[WC_LANES];
    for (int l = 0; l < WC_LANES; l++) {
        k[l] = load_le64(key + 8 * l) & WC_P61;
        s[l] = load_le64(key + 24 + 8 * l) & WC_P61;
        h[l] = 0;
    }

    size_t pos = 0;
    while (pos < data_len) {
        size_t chunk = (data_len - pos >= 7) ? 7 : (data_len - pos);
        uint64_t blk = 1ULL << 56; /* block marker, matches ModulIsing v5 */
        for (size_t i = 0; i < chunk; i++) {
            blk |= ((uint64_t)data[pos + i]) << (8 * i);
        }
        for (int l = 0; l < WC_LANES; l++) {
            h[l] = mul_p61(reduce_p61(h[l] + blk), k[l]);
        }
        pos += chunk;
    }

    /* Final length block */
    uint64_t len_blk = (uint64_t)data_len & WC_P61;
    for (int l = 0; l < WC_LANES; l++) {
        h[l] = mul_p61(reduce_p61(h[l] + len_blk), k[l]);
        h[l] = reduce_p61(h[l] + s[l]);
        store_le64(tag_out + 8 * l, h[l]);
    }

    rlwe_wipe(k, sizeof(k));
    rlwe_wipe(s, sizeof(s));
    rlwe_wipe(h, sizeof(h));
}

int wc_tags_equal(const uint8_t a[WC_TAG_BYTES], const uint8_t b[WC_TAG_BYTES]) {
    uint8_t diff = 0;
    for (size_t i = 0; i < WC_TAG_BYTES; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

int wc_verify(const uint8_t *pkt, size_t len,
              const uint8_t *K_tag, const uint8_t *tag_rx) {
    if (!pkt || !K_tag || !tag_rx) {
        return 0;
    }
    uint8_t expected[WC_TAG_BYTES];
    wc_authenticate(K_tag, pkt, len, expected);
    int ok = wc_tags_equal(expected, tag_rx);
    rlwe_wipe(expected, sizeof(expected));
    return ok;
}
