#ifndef RLWE_PUF_STATE_H
#define RLWE_PUF_STATE_H

#include <stdint.h>
#include <stddef.h>
#include "params.h"
#include "ntt.h"

/* Flash/NVS persistent state: stores ONLY public helper data + dual-slot wear-leveled counter.
 * No secret key material (root_s, s_i, e_i, K_tag) is ever written to flash. */
typedef struct {
    uint8_t  helper[PUF_HELPER_BYTES];
    uint32_t slot_a;
    uint32_t slot_b;
    uint8_t  enrolled;
} puf_nvs_t;

/* Simulated/hardware SRAM-PUF readout (flip_prob_ppm simulates noisy bit flips on host) */
void puf_read_sram(uint8_t raw_out[PUF_RAW_BYTES], uint32_t flip_prob_ppm);

/* Step 4.1: FE.Gen once at provisioning.
 * Generates helper_out (safe for flash/NVS) and root_s (kept in RAM only, wipe after use). */
int puf_enroll(uint8_t *raw_sram, uint8_t *helper_out, uint8_t *root_s);

/* Step 4.2: FE.Rep at boot/wake-up.
 * Rebuilds root_s in RAM from noisy raw_sram and stored helper data. */
int puf_recover(const uint8_t *raw_sram, const uint8_t *helper, uint8_t *root_s);

/* Dual-slot wear-leveled monotonic counter:
 * Computes next = max(slot_a, slot_b) + 1 and writes it to the older slot BEFORE transmitting,
 * so a power loss/crash only skips a counter value and never reuses K_tag. */
uint32_t puf_nvs_next_ctr(puf_nvs_t *nvs);

/* Convenience wrapper: enrolls into puf_nvs_t (sets helper and slot_a = slot_b = 0). */
int puf_nvs_enroll(puf_nvs_t *nvs, uint8_t *raw_sram, uint8_t *root_s);

/* Step 4.3: Derive per-epoch secrets from (root_s, ctr) using SHAKE-128 with domain separation
 * ("SK", "ERR", "TAG_MASK"):
 *   - s_i, e_i: RLWE secret & error polynomials (sampled via CBD_2)
 *   - k_tag:    48-byte one-time Wegman-Carter MAC key for counter ctr
 * Caller MUST zeroize root_s, s_i, e_i, and k_tag with rlwe_wipe() right after use. */
void derive_epoch_keys(const uint8_t *root_s, uint32_t ctr,
                       poly *s_i, poly *e_i, uint8_t k_tag[WC_LANE_KEY]);

#endif /* RLWE_PUF_STATE_H */
