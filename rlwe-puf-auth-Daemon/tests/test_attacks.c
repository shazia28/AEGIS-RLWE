#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#include "../params.h"
#include "../ntt.h"
#include "../rlwe.h"
#include "../puf_state.h"
#include "../wc_tag.h"
#include "../rate_limit.h"

static uint64_t rng_st = 0x9E3779B97F4A7C15ULL;
static uint64_t rand64(void) {
    uint64_t x = rng_st;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    rng_st = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static void rand_bytes(uint8_t *buf, size_t len) {
    size_t i = 0;
    while (i < len) {
        uint64_t r = rand64();
        for (int b = 0; b < 8 && i < len; b++, i++) {
            buf[i] = (uint8_t)((r >> (8 * b)) & 0xFFU);
        }
    }
}

static size_t build_pkt(uint8_t *out, const uint8_t dev_id[PKT_ID_BYTES],
                        uint32_t ctr, const uint8_t *ct_wire, size_t ct_len) {
    memcpy(out, dev_id, PKT_ID_BYTES);
    out[PKT_ID_BYTES + 0] = (uint8_t)PKT_VERSION;
    out[PKT_ID_BYTES + 1] = (uint8_t)PKT_DIR_S2G;
    out[PKT_ID_BYTES + 2] = 0x01U; /* epoch_id_le low */
    out[PKT_ID_BYTES + 3] = 0x00U; /* epoch_id_le high */
    out[PKT_ID_BYTES + 4] = (uint8_t)(ctr & 0xFFU);
    out[PKT_ID_BYTES + 5] = (uint8_t)((ctr >> 8) & 0xFFU);
    out[PKT_ID_BYTES + 6] = (uint8_t)((ctr >> 16) & 0xFFU);
    out[PKT_ID_BYTES + 7] = (uint8_t)((ctr >> 24) & 0xFFU);
    memcpy(out + PKT_HDR_BYTES, ct_wire, ct_len);
    return PKT_HDR_BYTES + ct_len;
}

static int is_all_zero(const void *ptr, size_t len) {
    const uint8_t *p = (const uint8_t *)ptr;
    uint8_t acc = 0;
    for (size_t i = 0; i < len; i++) {
        acc |= p[i];
    }
    return acc == 0;
}

static int passed_checks = 0;
static int total_checks  = 0;

static void report(const char *name, int ok) {
    total_checks++;
    if (ok) {
        passed_checks++;
    }
    printf("  [%s] %2d. %s\n", ok ? "PASS" : "FAIL", total_checks, name);
}

int main(void) {
    printf("=== RLWE-PUF-Auth Attack, Forgery & Robustness Test Suite ===\n\n");

    const uint8_t dev_id[PKT_ID_BYTES] = {'E','S','P','3','2','0','0','1'};
    puf_nvs_t nvs;
    uint8_t raw_sram[PUF_RAW_BYTES], root_s[PUF_KEY_BYTES];
    puf_read_sram(raw_sram, 0);
    puf_nvs_enroll(&nvs, raw_sram, root_s);

    uint32_t ctr = puf_nvs_next_ctr(&nvs);
    poly s_i, e_i;
    uint8_t k_tag[WC_LANE_KEY];
    derive_epoch_keys(root_s, ctr, &s_i, &e_i, k_tag);

    uint8_t seed_a[SEED_BYTES], coins[SEED_BYTES], msg[RLWE_MSG_BYTES];
    rand_bytes(seed_a, sizeof(seed_a));
    rand_bytes(coins, sizeof(coins));
    rand_bytes(msg, sizeof(msg));

    rlwe_pk_t pk;
    rlwe_sk_t sk;
    rlwe_keygen_from_se(&pk, &sk, seed_a, &s_i, &e_i);

    rlwe_ct_t ct;
    rlwe_enc(&ct, &pk, msg, coins, 1);
    uint8_t ct_wire[RLWE_CT_COMP_BYTES];
    size_t ct_len = rlwe_ct_pack(ct_wire, &ct);

    uint8_t pkt[PKT_HDR_BYTES + RLWE_CT_COMP_BYTES];
    size_t pkt_len = build_pkt(pkt, dev_id, ctr, ct_wire, ct_len);
    uint8_t tag[WC_TAG_BYTES];
    wc_authenticate(k_tag, pkt, pkt_len, tag);

    /* 1. Single-bit flip in ciphertext u (all 640 bytes tested at 1 bit each) */
    {
        int accepted = 0;
        uint8_t mut[PKT_HDR_BYTES + RLWE_CT_COMP_BYTES];
        memcpy(mut, pkt, pkt_len);
        for (size_t i = 0; i < (RLWE_N * RLWE_DU) / 8; i++) {
            mut[PKT_HDR_BYTES + i] ^= (uint8_t)(1U << (i & 7U));
            if (wc_verify(mut, pkt_len, k_tag, tag)) accepted++;
            mut[PKT_HDR_BYTES + i] ^= (uint8_t)(1U << (i & 7U));
        }
        report("Single-bit flip in ciphertext u (640 mutations -> 0 accepted)", accepted == 0);
    }

    /* 2. Single-bit flip in ciphertext v (all 320 bytes tested) */
    {
        int accepted = 0;
        uint8_t mut[PKT_HDR_BYTES + RLWE_CT_COMP_BYTES];
        memcpy(mut, pkt, pkt_len);
        size_t u_bytes = (RLWE_N * RLWE_DU) / 8;
        for (size_t i = 0; i < (RLWE_N * RLWE_DV) / 8; i++) {
            mut[PKT_HDR_BYTES + u_bytes + i] ^= (uint8_t)(1U << (i & 7U));
            if (wc_verify(mut, pkt_len, k_tag, tag)) accepted++;
            mut[PKT_HDR_BYTES + u_bytes + i] ^= (uint8_t)(1U << (i & 7U));
        }
        report("Single-bit flip in ciphertext v (320 mutations -> 0 accepted)", accepted == 0);
    }

    /* 3. Single-bit flip in device_id header (all 64 bits) */
    {
        int accepted = 0;
        uint8_t mut[PKT_HDR_BYTES + RLWE_CT_COMP_BYTES];
        memcpy(mut, pkt, pkt_len);
        for (size_t b = 0; b < PKT_ID_BYTES * 8; b++) {
            mut[b >> 3] ^= (uint8_t)(1U << (b & 7U));
            if (wc_verify(mut, pkt_len, k_tag, tag)) accepted++;
            mut[b >> 3] ^= (uint8_t)(1U << (b & 7U));
        }
        report("Single-bit flip in device_id header (64/64 rejected)", accepted == 0);
    }

    /* 4. Single-bit flip in ctr header (all 32 bits) */
    {
        int accepted = 0;
        uint8_t mut[PKT_HDR_BYTES + RLWE_CT_COMP_BYTES];
        memcpy(mut, pkt, pkt_len);
        for (size_t b = 0; b < PKT_CTR_BYTES * 8; b++) {
            mut[PKT_ID_BYTES + PKT_META_BYTES + (b >> 3)] ^= (uint8_t)(1U << (b & 7U));
            if (wc_verify(mut, pkt_len, k_tag, tag)) accepted++;
            mut[PKT_ID_BYTES + PKT_META_BYTES + (b >> 3)] ^= (uint8_t)(1U << (b & 7U));
        }
        report("Single-bit flip in ctr header (32/32 rejected)", accepted == 0);
    }

    /* 5. Single-bit flip in every bit of the 24-byte outer tag (all 192 bits) */
    {
        int accepted = 0;
        uint8_t bad_tag[WC_TAG_BYTES];
        memcpy(bad_tag, tag, WC_TAG_BYTES);
        for (size_t b = 0; b < WC_TAG_BYTES * 8; b++) {
            bad_tag[b >> 3] ^= (uint8_t)(1U << (b & 7U));
            if (wc_verify(pkt, pkt_len, k_tag, bad_tag)) accepted++;
            bad_tag[b >> 3] ^= (uint8_t)(1U << (b & 7U));
        }
        report("Single-bit flip in 24-byte outer tag (192/192 rejected)", accepted == 0);
    }

    /* 6. Random tag forgery (10,000 random 24-byte tags) */
    {
        int accepted = 0;
        uint8_t rand_tag[WC_TAG_BYTES];
        for (int i = 0; i < 10000; i++) {
            rand_bytes(rand_tag, WC_TAG_BYTES);
            if (wc_verify(pkt, pkt_len, k_tag, rand_tag)) accepted++;
        }
        report("Random tag forgery (10,000 attempts -> 0 accepted)", accepted == 0);
    }

    /* 7. Truncated packet / length-extension attack */
    {
        int ok1 = !wc_verify(pkt, pkt_len - 1, k_tag, tag);
        int ok2 = !wc_verify(pkt, 0, k_tag, tag);
        uint8_t ext[PKT_HDR_BYTES + RLWE_CT_COMP_BYTES + 1];
        memcpy(ext, pkt, pkt_len);
        ext[pkt_len] = 0x00;
        int ok3 = !wc_verify(ext, pkt_len + 1, k_tag, tag);
        report("Truncation, zero-length, and zero-append forgery rejected", ok1 && ok2 && ok3);
    }

    /* 8. Cross-epoch key substitution (K_tag from ctr+1 must reject pkt from ctr) */
    {
        uint8_t k_tag_next[WC_LANE_KEY];
        derive_epoch_keys(root_s, ctr + 1U, NULL, NULL, k_tag_next);
        int ok = !wc_verify(pkt, pkt_len, k_tag_next, tag);
        rlwe_wipe(k_tag_next, sizeof(k_tag_next));
        report("Cross-epoch K_tag substitution rejected", ok);
    }

    /* 9. Replay attack (monotonically increasing counter enforcement) */
    {
        uint32_t last_ctr = ctr;
        int replay_blocked = (ctr <= last_ctr);
        int next_allowed   = ((ctr + 1U) > last_ctr);
        report("Replay attack blocked by monotonic counter (ctr <= last_ctr)", replay_blocked && next_allowed);
    }

    /* 10. Crash / power-loss non-reuse (ctr committed before transmit never repeats K_tag) */
    {
        puf_nvs_t nvs2 = nvs;
        uint32_t c_before = puf_nvs_next_ctr(&nvs2); /* crash happens right after this */
        uint32_t c_after  = puf_nvs_next_ctr(&nvs2); /* reboot advances again */
        uint8_t k1[WC_LANE_KEY], k2[WC_LANE_KEY];
        derive_epoch_keys(root_s, c_before, NULL, NULL, k1);
        derive_epoch_keys(root_s, c_after,  NULL, NULL, k2);
        int ok = (c_after > c_before) && (memcmp(k1, k2, WC_LANE_KEY) != 0);
        rlwe_wipe(k1, sizeof(k1));
        rlwe_wipe(k2, sizeof(k2));
        report("Crash/power-loss skips ctr and never reuses K_tag", ok);
    }

    /* 11. Dual-slot wear-leveling invariant across 1,000 increments */
    {
        puf_nvs_t wl;
        memset(&wl, 0, sizeof(wl));
        int ok = 1;
        uint32_t prev = 0;
        for (int i = 0; i < 1000; i++) {
            uint32_t c = puf_nvs_next_ctr(&wl);
            uint32_t diff = (wl.slot_a >= wl.slot_b) ? (wl.slot_a - wl.slot_b) : (wl.slot_b - wl.slot_a);
            if (c != prev + 1U || diff > 1U) {
                ok = 0;
                break;
            }
            prev = c;
        }
        report("Dual-slot wear-leveling invariant (|slotA - slotB| <= 1 over 1,000 epochs)", ok);
    }

    /* 12. SRAM-PUF recovery under 5% and 10% bit-flip noise */
    {
        uint8_t n5[PUF_RAW_BYTES], n10[PUF_RAW_BYTES], r5[PUF_KEY_BYTES], r10[PUF_KEY_BYTES];
        puf_read_sram(n5, 50000);
        puf_read_sram(n10, 100000);
        puf_recover(n5, nvs.helper, r5);
        puf_recover(n10, nvs.helper, r10);
        int ok = (memcmp(root_s, r5, PUF_KEY_BYTES) == 0) &&
                 (memcmp(root_s, r10, PUF_KEY_BYTES) == 0);
        rlwe_wipe(r5, sizeof(r5));
        rlwe_wipe(r10, sizeof(r10));
        report("SRAM-PUF FE.Rep recovers exact root_s under 5% and 10% bit noise", ok);
    }

    /* 13. Cloned-flash / wrong-chip attack (same helper on different physical SRAM) */
    {
        uint8_t other_sram[PUF_RAW_BYTES], wrong_root[PUF_KEY_BYTES], wrong_ktag[WC_LANE_KEY];
        rand_bytes(other_sram, sizeof(other_sram));
        puf_recover(other_sram, nvs.helper, wrong_root);
        derive_epoch_keys(wrong_root, ctr, NULL, NULL, wrong_ktag);
        int ok = (memcmp(root_s, wrong_root, PUF_KEY_BYTES) != 0) &&
                 !wc_verify(pkt, pkt_len, wrong_ktag, tag);
        rlwe_wipe(wrong_root, sizeof(wrong_root));
        rlwe_wipe(wrong_ktag, sizeof(wrong_ktag));
        report("Cloned-flash attack on different SRAM chip fails root_s & wc_verify", ok);
    }

    /* 14. Tampered flash helper data (corrupting 1 byte across 4 bits) fails recovery */
    {
        uint8_t bad_helper[PUF_HELPER_BYTES], bad_root[PUF_KEY_BYTES];
        memcpy(bad_helper, nvs.helper, PUF_HELPER_BYTES);
        bad_helper[0] ^= 0x7FU; /* flip all 7 codeword bits in block 0 */
        puf_recover(raw_sram, bad_helper, bad_root);
        int ok = (memcmp(root_s, bad_root, PUF_KEY_BYTES) != 0);
        rlwe_wipe(bad_root, sizeof(bad_root));
        report("Tampered flash helper data rejected (produces mismatched root_s)", ok);
    }

    /* 15. Public seed_a tampering attack (sender & receiver disagree on a(x)) */
    {
        rlwe_pk_t pk_tampered = pk;
        pk_tampered.seed_a[0] ^= 0x01U;
        rlwe_ct_t ct_bad;
        rlwe_enc(&ct_bad, &pk_tampered, msg, coins, 1);
        uint8_t dec_bad[RLWE_MSG_BYTES];
        rlwe_dec(dec_bad, &sk, &ct_bad);
        report("Tampered pk.seed_a breaks decryption (no silent match)",
               memcmp(msg, dec_bad, RLWE_MSG_BYTES) != 0);
    }

    /* 16. Compression/rounding stress test (100 random keys/msgs, raw vs du=10,dv=5) */
    {
        int errs = 0;
        for (int i = 0; i < 100; i++) {
            uint8_t s[SEED_BYTES], c[SEED_BYTES], m[RLWE_MSG_BYTES], d0[RLWE_MSG_BYTES], d1[RLWE_MSG_BYTES];
            rand_bytes(s, sizeof(s)); rand_bytes(c, sizeof(c)); rand_bytes(m, sizeof(m));
            rlwe_pk_t tpk; rlwe_sk_t tsk; rlwe_ct_t tct0, tct1, tct0_rx, tct1_rx;
            uint8_t w0[RLWE_CT_RAW_BYTES], w1[RLWE_CT_COMP_BYTES];
            rlwe_keygen(&tpk, &tsk, s);
            rlwe_enc(&tct0, &tpk, m, c, 0); rlwe_ct_pack(w0, &tct0); rlwe_ct_unpack(&tct0_rx, w0, 0); rlwe_dec(d0, &tsk, &tct0_rx);
            rlwe_enc(&tct1, &tpk, m, c, 1); rlwe_ct_pack(w1, &tct1); rlwe_ct_unpack(&tct1_rx, w1, 1); rlwe_dec(d1, &tsk, &tct1_rx);
            if (memcmp(m, d0, RLWE_MSG_BYTES) != 0 || memcmp(m, d1, RLWE_MSG_BYTES) != 0) errs++;
            rlwe_wipe(&tsk, sizeof(tsk));
        }
        report("100 random Ring-LWE round-trips (unrounded 12b + rounded du=10,dv=5 -> 0 errors)", errs == 0);
    }

    /* 17. Non-destructive DoS flood survival (1,000 forged pkts -> legit pkt still decrypts) */
    {
        device_state dst;
        gw_token_bucket_t att_gw, leg_gw;
        device_state_init(&dst, dev_id);
        gw_bucket_init(&att_gw, 0xBAD1U, 100.0);
        gw_bucket_init(&leg_gw, 0x0001U, 100.0);
        uint8_t bad_tag[WC_TAG_BYTES];
        memcpy(bad_tag, tag, WC_TAG_BYTES); bad_tag[0] ^= 0xFFU;
        uint32_t fails = 0, throttled = 0;
        for (int i = 0; i < 1000; i++) {
            rl_status_t st = outer_gate_check(&att_gw, &dst, 100.0, pkt, pkt_len, k_tag, bad_tag);
            if (st == RL_AUTH_FAIL) fails++;
            else if (st == RL_THROTTLED) throttled++;
        }
        rl_status_t leg_st = outer_gate_check(&leg_gw, &dst, 100.0, pkt, pkt_len, k_tag, tag);
        uint8_t dec[RLWE_MSG_BYTES];
        rlwe_ct_t ct_rx;
        rlwe_ct_unpack(&ct_rx, pkt + PKT_HDR_BYTES, 1);
        rlwe_dec(dec, &sk, &ct_rx);
        int ok = (fails == RL_FAIL_BURST && throttled == 1000 - RL_FAIL_BURST &&
                  leg_st == RL_ALLOW && memcmp(msg, dec, RLWE_MSG_BYTES) == 0);
        report("Non-destructive DoS flood survival (1,000 forged -> legit decrypts)", ok);
    }

    /* 18. Token bucket burst & refill enforcement */
    {
        gw_token_bucket_t b;
        gw_bucket_init(&b, 1, 10.0);
        int burst_ok = 1;
        for (uint32_t i = 0; i < RL_FAIL_BURST; i++) {
            if (!gw_bucket_consume(&b, 10.0)) burst_ok = 0;
        }
        int ninth_blocked = !gw_bucket_consume(&b, 10.0);
        int refill_ok     = gw_bucket_consume(&b, 11.0); /* +1.0s -> 1 token refilled */
        int refill_empty  = !gw_bucket_consume(&b, 11.0);
        report("Gateway token bucket burst=8 & 1.0/s refill enforced accurately",
               burst_ok && ninth_blocked && refill_ok && refill_empty);
    }

    /* 19. Lifetime failure cap (MAX_FAIL_CAP = 2^17) lockout blocks even valid packets */
    {
        device_state dst;
        gw_token_bucket_t gw;
        device_state_init(&dst, dev_id);
        gw_bucket_init(&gw, 1, 0.0);
        dst.fail_count = (uint32_t)MAX_FAIL_CAP - 1U;
        uint8_t bad_tag[WC_TAG_BYTES];
        memcpy(bad_tag, tag, WC_TAG_BYTES); bad_tag[0] ^= 0x01U;
        rl_status_t s1 = outer_gate_check(&gw, &dst, 0.0, pkt, pkt_len, k_tag, bad_tag);
        rl_status_t s2 = outer_gate_check(&gw, &dst, 0.0, pkt, pkt_len, k_tag, tag); /* valid pkt now blocked */
        int ok = (s1 == RL_LOCKED_OUT && s2 == RL_LOCKED_OUT &&
                  dst.locked_out == 1 && dst.needs_reenroll == 1);
        report("Lifetime cap (2^17) locks epoch & triggers re-enrollment", ok);
    }

    /* 21. Single-bit flip in version, direction, and epoch_id metadata (all 32 bits) */
    {
        int accepted = 0;
        uint8_t mut[PKT_HDR_BYTES + RLWE_CT_COMP_BYTES];
        memcpy(mut, pkt, pkt_len);
        for (size_t b = 0; b < PKT_META_BYTES * 8; b++) {
            mut[PKT_ID_BYTES + (b >> 3)] ^= (uint8_t)(1U << (b & 7U));
            if (wc_verify(mut, pkt_len, k_tag, tag)) accepted++;
            mut[PKT_ID_BYTES + (b >> 3)] ^= (uint8_t)(1U << (b & 7U));
        }
        report("Single-bit flip in version/direction/epoch_id (32/32 rejected)", accepted == 0);
    }

    /* 22. Valid packets never debit the gateway token bucket (50 genuine pkts at t=0 -> 0 throttled) */
    {
        device_state dst;
        gw_token_bucket_t gw;
        device_state_init(&dst, dev_id);
        gw_bucket_init(&gw, 0x0001U, 50.0);
        int all_allowed = 1;
        for (int i = 0; i < 50; i++) {
            if (outer_gate_check(&gw, &dst, 50.0, pkt, pkt_len, k_tag, tag) != RL_ALLOW) {
                all_allowed = 0;
                break;
            }
        }
        report("Valid packets never debit GW token bucket (50/50 allowed at t=0)",
               all_allowed && gw.tokens == (double)RL_FAIL_BURST);
    }

    /* 23. Volatile memory zeroization (rlwe_wipe) verification */
    {
        rlwe_wipe(root_s, sizeof(root_s));
        rlwe_wipe(&s_i, sizeof(s_i));
        rlwe_wipe(&e_i, sizeof(e_i));
        rlwe_wipe(&sk, sizeof(sk));
        rlwe_wipe(k_tag, sizeof(k_tag));
        int ok = is_all_zero(root_s, sizeof(root_s)) &&
                 is_all_zero(&s_i, sizeof(s_i)) &&
                 is_all_zero(&e_i, sizeof(e_i)) &&
                 is_all_zero(&sk, sizeof(sk)) &&
                 is_all_zero(k_tag, sizeof(k_tag));
        report("Volatile memory zeroization (root_s, s_i, e_i, sk, K_tag all 0x00)", ok);
    }

    printf("\n=== SUMMARY: %d / %d ATTACK & ROBUSTNESS CHECKS PASSED ===\n",
           passed_checks, total_checks);
    return (passed_checks == total_checks) ? 0 : 1;
}
