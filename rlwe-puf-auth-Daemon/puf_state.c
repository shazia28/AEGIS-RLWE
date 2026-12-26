#include "puf_state.h"
#include "rlwe.h"
#include <string.h>

#ifdef ESP_PLATFORM
#include "esp_attr.h"
/* Uninitialized RTC slow memory: preserves physical SRAM power-up state on ESP32-D0WD-V3 */
RTC_NOINIT_ATTR static uint8_t esp32_rtc_sram_puf[PUF_RAW_BYTES];
#endif

/* ============================================================================
 * SRAM-PUF Readout: Real RTC_NOINIT_ATTR SRAM on ESP32-D0WD-V3, simulated on Host
 * ============================================================================ */

static uint64_t noise_rng = 0x123456789ABCDEF0ULL;

static uint64_t next_u64(void) {
    uint64_t x = noise_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    noise_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

void puf_read_sram(uint8_t raw_out[PUF_RAW_BYTES], uint32_t flip_prob_ppm) {
#ifdef ESP_PLATFORM
    memcpy(raw_out, esp32_rtc_sram_puf, PUF_RAW_BYTES);
#else
    /* Deterministic baseline SRAM power-up pattern (256 bytes) */
    uint8_t base_seed[16] = "ESP32-SRAM-PUF0";
    shake128(raw_out, PUF_RAW_BYTES, base_seed, sizeof(base_seed));
#endif

    if (flip_prob_ppm == 0) {
        return;
    }
    for (size_t i = 0; i < PUF_RAW_BYTES; i++) {
        for (int b = 0; b < 8; b++) {
            if ((next_u64() % 1000000ULL) < flip_prob_ppm) {
                raw_out[i] ^= (uint8_t)(1U << b);
            }
        }
    }
}

/* ============================================================================
 * Code-Offset Fuzzy Extractor using Repetition(7,1) over 256 bytes
 * - Each byte's 7 LSBs encode 1 secret bit (0x00 or 0x7F).
 * - Corrects up to 3 bit flips per 7-bit block (~42.8% local BER).
 * - Recovers exact 256-bit (32-byte) secret -> root_s via SHAKE-256.
 * ============================================================================ */

static uint8_t popcount7(uint8_t x) {
    uint8_t c = 0;
    for (int i = 0; i < 7; i++) {
        c += (uint8_t)((x >> i) & 1U);
    }
    return c;
}

static void derive_root_from_bits(uint8_t root_s[PUF_KEY_BYTES],
                                  const uint8_t secret_bits[PUF_KEY_BYTES]) {
    uint8_t in[8 + PUF_KEY_BYTES];
    memcpy(in, "PUF_ROOT", 8);
    memcpy(in + 8, secret_bits, PUF_KEY_BYTES);
    shake256(root_s, PUF_KEY_BYTES, in, sizeof(in));
    rlwe_wipe(in, sizeof(in));
}

int puf_enroll(uint8_t *raw_sram, uint8_t *helper_out, uint8_t *root_s) {
    if (!raw_sram || !helper_out || !root_s) {
        return -1;
    }

    /* Extract 256-bit secret from raw_sram via SHAKE-256 */
    uint8_t secret_bits[PUF_KEY_BYTES];
    shake256(secret_bits, PUF_KEY_BYTES, raw_sram, PUF_RAW_BYTES);

    /* Encode each bit with Repetition(7,1) and compute code-offset helper = raw_sram XOR cw */
    for (size_t i = 0; i < PUF_RAW_BYTES; i++) {
        uint8_t bit = (secret_bits[i >> 3] >> (i & 7U)) & 1U;
        uint8_t cw  = bit ? 0x7FU : 0x00U;
        helper_out[i] = (uint8_t)(raw_sram[i] ^ cw);
    }

    derive_root_from_bits(root_s, secret_bits);
    rlwe_wipe(secret_bits, sizeof(secret_bits));
    return 0;
}

int puf_recover(const uint8_t *raw_sram, const uint8_t *helper, uint8_t *root_s) {
    if (!raw_sram || !helper || !root_s) {
        return -1;
    }

    uint8_t secret_bits[PUF_KEY_BYTES];
    memset(secret_bits, 0, sizeof(secret_bits));

    /* Decode Repetition(7,1) via majority vote on 7 LSBs of (raw_sram XOR helper) */
    for (size_t i = 0; i < PUF_RAW_BYTES; i++) {
        uint8_t noisy_cw = (uint8_t)(raw_sram[i] ^ helper[i]);
        uint8_t bit = (popcount7(noisy_cw) >= 4U) ? 1U : 0U;
        secret_bits[i >> 3] |= (uint8_t)(bit << (i & 7U));
    }

    derive_root_from_bits(root_s, secret_bits);
    rlwe_wipe(secret_bits, sizeof(secret_bits));
    return 0;
}

int puf_nvs_enroll(puf_nvs_t *nvs, uint8_t *raw_sram, uint8_t *root_s) {
    if (!nvs) {
        return -1;
    }
    memset(nvs, 0, sizeof(*nvs));
    if (puf_enroll(raw_sram, nvs->helper, root_s) != 0) {
        return -1;
    }
    nvs->slot_a = 0;
    nvs->slot_b = 0;
    nvs->enrolled = 1;
    return 0;
}

uint32_t puf_nvs_next_ctr(puf_nvs_t *nvs) {
    uint32_t cur = (nvs->slot_a >= nvs->slot_b) ? nvs->slot_a : nvs->slot_b;
    uint32_t next = cur + 1U;
    /* Wear-leveled dual-slot write: overwrite the older slot before transmitting */
    if (nvs->slot_a <= nvs->slot_b) {
        nvs->slot_a = next;
    } else {
        nvs->slot_b = next;
    }
    return next;
}

/* ============================================================================
 * Domain-separated epoch key derivation via SHAKE-128("SK" / "ERR" / "TAG_MASK")
 * ============================================================================ */

static void kdf_shake128(uint8_t *out, size_t out_len,
                         const uint8_t root_s[PUF_KEY_BYTES],
                         uint32_t ctr, const char *domain) {
    size_t dom_len = strlen(domain);
    uint8_t in[PUF_KEY_BYTES + 4 + 16];
    if (dom_len > 16) {
        dom_len = 16;
    }
    memcpy(in, domain, dom_len);
    in[dom_len + 0] = (uint8_t)(ctr & 0xFFU);
    in[dom_len + 1] = (uint8_t)((ctr >> 8) & 0xFFU);
    in[dom_len + 2] = (uint8_t)((ctr >> 16) & 0xFFU);
    in[dom_len + 3] = (uint8_t)((ctr >> 24) & 0xFFU);
    memcpy(in + dom_len + 4, root_s, PUF_KEY_BYTES);

    shake128(out, out_len, in, dom_len + 4 + PUF_KEY_BYTES);
    rlwe_wipe(in, sizeof(in));
}

void derive_epoch_keys(const uint8_t *root_s, uint32_t ctr,
                       poly *s_i, poly *e_i, uint8_t k_tag[WC_LANE_KEY]) {
    uint8_t cbd_buf[RLWE_CBD2_BYTES];

    if (s_i) {
        kdf_shake128(cbd_buf, sizeof(cbd_buf), root_s, ctr, "SK");
        sample_cbd2(s_i, cbd_buf);
    }
    if (e_i) {
        kdf_shake128(cbd_buf, sizeof(cbd_buf), root_s, ctr, "ERR");
        sample_cbd2(e_i, cbd_buf);
    }
    if (k_tag) {
        kdf_shake128(k_tag, WC_LANE_KEY, root_s, ctr, "TAG_MASK");
    }

    rlwe_wipe(cbd_buf, sizeof(cbd_buf));
}
