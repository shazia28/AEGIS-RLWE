#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef ESP_PLATFORM
#include "esp_timer.h"
#include "esp_cpu.h"
#endif

#include "params.h"
#include "ntt.h"
#include "rlwe.h"
#include "puf_state.h"
#include "wc_tag.h"
#include "rate_limit.h"

static double now_seconds(void) {
#ifdef ESP_PLATFORM
    return (double)esp_timer_get_time() / 1e6;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
#endif
}

static uint64_t read_cycles(void) {
#ifdef ESP_PLATFORM
    return (uint64_t)esp_cpu_get_cycle_count();
#elif defined(__x86_64__) || defined(__i386__)
    uint32_t lo, hi;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
#elif defined(__aarch64__)
    uint64_t cnt;
    __asm__ __volatile__("mrs %0, cntvct_el0" : "=r"(cnt));
    return cnt;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

static size_t build_auth_packet(uint8_t *out, const uint8_t dev_id[PKT_ID_BYTES],
                                uint32_t ctr, const uint8_t *ct_wire, size_t ct_len) {
    memcpy(out, dev_id, PKT_ID_BYTES);
    out[PKT_ID_BYTES + 0] = (uint8_t)PKT_VERSION;
    out[PKT_ID_BYTES + 1] = (uint8_t)PKT_DIR_S2G;
    out[PKT_ID_BYTES + 2] = 0x01U; /* epoch_id_le low byte */
    out[PKT_ID_BYTES + 3] = 0x00U; /* epoch_id_le high byte */
    out[PKT_ID_BYTES + 4] = (uint8_t)(ctr & 0xFFU);
    out[PKT_ID_BYTES + 5] = (uint8_t)((ctr >> 8) & 0xFFU);
    out[PKT_ID_BYTES + 6] = (uint8_t)((ctr >> 16) & 0xFFU);
    out[PKT_ID_BYTES + 7] = (uint8_t)((ctr >> 24) & 0xFFU);
    memcpy(out + PKT_HDR_BYTES, ct_wire, ct_len);
    return PKT_HDR_BYTES + ct_len;
}

static uint64_t bench_rng_state = 0xD1B54A32D192ED03ULL;
static uint64_t bench_rand64(void) {
    uint64_t x = bench_rng_state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    bench_rng_state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static void fill_random(uint8_t *buf, size_t len) {
    size_t i = 0;
    while (i < len) {
        uint64_t r = bench_rand64();
        for (int b = 0; b < 8 && i < len; b++, i++) {
            buf[i] = (uint8_t)((r >> (8 * b)) & 0xFFU);
        }
    }
}

/* ============================================================================
 * Test 1: Correctness & Non-Reuse across 1,000 packets + simulated crashes
 * ============================================================================ */
static int run_correctness_and_nonreuse_test(void) {
    const uint32_t NUM_PKTS = 1000;
    const uint8_t dev_id[PKT_ID_BYTES] = {'N','O','D','E','0','0','0','1'};

    puf_nvs_t nvs;
    uint8_t raw_sram[PUF_RAW_BYTES], noisy_sram[PUF_RAW_BYTES];
    uint8_t root_s[PUF_KEY_BYTES];

    /* Provision once (FE.Gen): flash stores ONLY helper + dual-slot ctr (0, 0) */
    puf_read_sram(raw_sram, 0);
    puf_nvs_enroll(&nvs, raw_sram, root_s);
    rlwe_wipe(raw_sram, sizeof(raw_sram));

    /* Track every K_tag generated to prove zero reuse across packets & crashes */
    uint8_t (*seen_ktags)[WC_LANE_KEY] = malloc(NUM_PKTS * sizeof(*seen_ktags));
    if (!seen_ktags) {
        fprintf(stderr, "OOM allocating seen_ktags\n");
        return 0;
    }

    uint32_t passed = 0;
    uint32_t crashes = 0;
    uint32_t repeats = 0;
    uint32_t prev_ctr = 0;

    double t_start = now_seconds();

    for (uint32_t i = 0; i < NUM_PKTS; i++) {
        /* Simulate power-loss crash & reboot every 100 packets:
         * Counter advances before transmit, then node crashes -> skips a ctr value,
         * reboots with 5% noisy SRAM, recovers root_s via FE.Rep, never reuses K_tag. */
        if (i > 0 && (i % 100U) == 0U) {
            uint32_t crashed_ctr = puf_nvs_next_ctr(&nvs);
            (void)crashed_ctr;
            rlwe_wipe(root_s, sizeof(root_s));

            puf_read_sram(noisy_sram, 50000); /* 5% SRAM bit-flip noise */
            puf_recover(noisy_sram, nvs.helper, root_s);
            rlwe_wipe(noisy_sram, sizeof(noisy_sram));
            crashes++;
        }

        /* 1. Advance dual-slot counter BEFORE deriving/transmitting */
        uint32_t ctr = puf_nvs_next_ctr(&nvs);
        if (ctr <= prev_ctr) {
            fprintf(stderr, "[ERR] Non-monotonic counter at pkt %u (%u <= %u)\n",
                    i, ctr, prev_ctr);
            free(seen_ktags);
            return 0;
        }
        prev_ctr = ctr;

        /* 2. Derive epoch keys (s_i, e_i, K_tag) */
        poly s_i, e_i;
        uint8_t k_tag[WC_LANE_KEY];
        derive_epoch_keys(root_s, ctr, &s_i, &e_i, k_tag);

        /* Verify K_tag has never been used before */
        for (uint32_t j = 0; j < i; j++) {
            if (memcmp(seen_ktags[j], k_tag, WC_LANE_KEY) == 0) {
                repeats++;
                break;
            }
        }
        memcpy(seen_ktags[i], k_tag, WC_LANE_KEY);

        /* 3. RLWE KeyGen -> wire pk (800 B) */
        uint8_t seed_a[SEED_BYTES], coins[SEED_BYTES];
        uint8_t msg[RLWE_MSG_BYTES], dec[RLWE_MSG_BYTES];
        fill_random(seed_a, sizeof(seed_a));
        fill_random(coins, sizeof(coins));
        fill_random(msg, sizeof(msg));

        rlwe_pk_t pk, pk_rx;
        rlwe_sk_t sk;
        uint8_t pk_wire[RLWE_PK_BYTES];
        rlwe_keygen_from_se(&pk, &sk, seed_a, &s_i, &e_i);
        rlwe_wipe(&s_i, sizeof(s_i));
        rlwe_wipe(&e_i, sizeof(e_i));

        rlwe_pk_pack(pk_wire, &pk);
        rlwe_pk_unpack(&pk_rx, pk_wire);

        /* 4. RLWE Enc (rounded du=10, dv=5 -> 960 B) + WC tag over (ID || ctr || u || v) */
        rlwe_ct_t ct, ct_rx;
        uint8_t ct_wire[RLWE_CT_COMP_BYTES];
        rlwe_enc(&ct, &pk_rx, msg, coins, 1);
        size_t ct_len = rlwe_ct_pack(ct_wire, &ct);

        uint8_t pkt[PKT_HDR_BYTES + RLWE_CT_COMP_BYTES];
        size_t pkt_len = build_auth_packet(pkt, dev_id, ctr, ct_wire, ct_len);

        uint8_t tag[WC_TAG_BYTES];
        wc_authenticate(k_tag, pkt, pkt_len, tag);

        /* 5. Outer gate wc_verify -> RLWE Dec */
        int ok = 0;
        if (wc_verify(pkt, pkt_len, k_tag, tag)) {
            rlwe_ct_unpack(&ct_rx, pkt + PKT_HDR_BYTES, 1);
            rlwe_dec(dec, &sk, &ct_rx);
            ok = (memcmp(msg, dec, RLWE_MSG_BYTES) == 0);
        }
        if (ok) {
            passed++;
        }

        /* Zeroize per-packet secrets */
        rlwe_wipe(&sk, sizeof(sk));
        rlwe_wipe(k_tag, sizeof(k_tag));
    }

    double elapsed_ms = (now_seconds() - t_start) * 1e3;
    rlwe_wipe(root_s, sizeof(root_s));
    free(seen_ktags);

    int all_ok = (passed == NUM_PKTS && repeats == 0);
    printf("\n[TEST 1: Correctness & Non-Reuse]\n");
    printf("  Packets verified & decrypted : %u / %u (%s)\n",
           passed, NUM_PKTS, passed == NUM_PKTS ? "PASS" : "FAIL");
    printf("  Simulated crashes & reboots  : %u (5%% SRAM noise FE.Rep)\n", crashes);
    printf("  Final NVS dual-slot counter  : max=%u (slotA=%u, slotB=%u)\n",
           prev_ctr, nvs.slot_a, nvs.slot_b);
    printf("  Repeated K_tag occurrences   : %u (%s)\n",
           repeats, repeats == 0 ? "PASS" : "FAIL");
    printf("  Total time for %u packets  : %.2f ms (%.3f ms/pkt)\n",
           NUM_PKTS, elapsed_ms, elapsed_ms / (double)NUM_PKTS);

    return all_ok;
}

/* ============================================================================
 * Test 2: Flooding Benchmark (1,000 forged packets: Ungated RLWE vs. wc_verify)
 * ============================================================================ */
static int run_flooding_benchmark(void) {
    const uint32_t FLOOD_PKTS = 1000;
    const uint8_t dev_id[PKT_ID_BYTES] = {'N','O','D','E','0','0','0','1'};

    /* Setup a valid keypair + genuine packet + 1,000 forged packets with random tags */
    puf_nvs_t nvs;
    uint8_t raw_sram[PUF_RAW_BYTES], root_s[PUF_KEY_BYTES];
    puf_read_sram(raw_sram, 0);
    puf_nvs_enroll(&nvs, raw_sram, root_s);
    rlwe_wipe(raw_sram, sizeof(raw_sram));

    uint32_t ctr = puf_nvs_next_ctr(&nvs);
    poly s_i, e_i;
    uint8_t k_tag[WC_LANE_KEY];
    derive_epoch_keys(root_s, ctr, &s_i, &e_i, k_tag);
    rlwe_wipe(root_s, sizeof(root_s));

    uint8_t seed_a[SEED_BYTES] = {0x11, 0x22, 0x33, 0x44};
    uint8_t coins[SEED_BYTES]  = {0x55, 0x66, 0x77, 0x88};
    uint8_t msg[RLWE_MSG_BYTES] = "Genuine sensor telemetry packet surviving 1000-packet DoS flood.";

    rlwe_pk_t pk;
    rlwe_sk_t sk;
    rlwe_keygen_from_se(&pk, &sk, seed_a, &s_i, &e_i);
    rlwe_wipe(&s_i, sizeof(s_i));
    rlwe_wipe(&e_i, sizeof(e_i));

    rlwe_ct_t ct;
    uint8_t ct_wire[RLWE_CT_COMP_BYTES];
    rlwe_enc(&ct, &pk, msg, coins, 1);
    size_t ct_len = rlwe_ct_pack(ct_wire, &ct);

    uint8_t genuine_pkt[PKT_HDR_BYTES + RLWE_CT_COMP_BYTES];
    size_t pkt_len = build_auth_packet(genuine_pkt, dev_id, ctr, ct_wire, ct_len);
    uint8_t genuine_tag[WC_TAG_BYTES];
    wc_authenticate(k_tag, genuine_pkt, pkt_len, genuine_tag);

    /* Pre-generate 1,000 forged packets (random payload + random 24-byte tags) */
    uint8_t (*forged_pkts)[PKT_HDR_BYTES + RLWE_CT_COMP_BYTES] =
        malloc(FLOOD_PKTS * sizeof(*forged_pkts));
    uint8_t (*forged_tags)[WC_TAG_BYTES] =
        malloc(FLOOD_PKTS * sizeof(*forged_tags));
    if (!forged_pkts || !forged_tags) {
        fprintf(stderr, "OOM allocating flood buffers\n");
        free(forged_pkts);
        free(forged_tags);
        return 0;
    }
    for (uint32_t i = 0; i < FLOOD_PKTS; i++) {
        fill_random(forged_pkts[i], pkt_len);
        fill_random(forged_tags[i], WC_TAG_BYTES);
    }

    /* (A) Baseline: Ungated RLWE decryption on all 1,000 forged packets */
    uint8_t dec_sink[RLWE_MSG_BYTES];
    volatile uint8_t sink_acc = 0;

    uint64_t cyc_ungated_0 = read_cycles();
    double   t_ungated_0   = now_seconds();
    for (uint32_t i = 0; i < FLOOD_PKTS; i++) {
        rlwe_ct_t tmp_ct;
        rlwe_ct_unpack(&tmp_ct, forged_pkts[i] + PKT_HDR_BYTES, 1);
        rlwe_dec(dec_sink, &sk, &tmp_ct);
        sink_acc ^= dec_sink[0];
    }
    double   t_ungated_ms  = (now_seconds() - t_ungated_0) * 1e3;
    uint64_t cyc_ungated   = read_cycles() - cyc_ungated_0;

    /* (B) Pre-decryption wc_verify gate (all 1,000 forged packets checked by MAC) */
    device_state dev_mac_only;
    device_state_init(&dev_mac_only, dev_id);
    uint32_t mac_rejected = 0;

    uint64_t cyc_wc_0 = read_cycles();
    double   t_wc_0   = now_seconds();
    for (uint32_t i = 0; i < FLOOD_PKTS; i++) {
        if (rate_limit_check(&dev_mac_only) == RL_ALLOW) {
            if (!wc_verify(forged_pkts[i], pkt_len, k_tag, forged_tags[i])) {
                rate_limit_record_fail(&dev_mac_only);
                mac_rejected++;
            } else {
                rlwe_ct_t tmp_ct;
                rlwe_ct_unpack(&tmp_ct, forged_pkts[i] + PKT_HDR_BYTES, 1);
                rlwe_dec(dec_sink, &sk, &tmp_ct);
                sink_acc ^= dec_sink[0];
            }
        }
    }
    double   t_wc_ms = (now_seconds() - t_wc_0) * 1e3;
    uint64_t cyc_wc  = read_cycles() - cyc_wc_0;

    /* (C) Full outer gate: Gateway per-source token bucket + wc_verify */
    device_state dev_full;
    gw_token_bucket_t attacker_gw, legit_gw;
    double base_t = now_seconds();
    device_state_init(&dev_full, dev_id);
    gw_bucket_init(&attacker_gw, 0xBAD00001U, base_t);
    gw_bucket_init(&legit_gw,    0x00000001U, base_t);

    uint32_t full_auth_fail = 0, full_throttled = 0;
    uint64_t cyc_full_0 = read_cycles();
    double   t_full_0   = now_seconds();
    for (uint32_t i = 0; i < FLOOD_PKTS; i++) {
        rl_status_t st = outer_gate_check(&attacker_gw, &dev_full, base_t,
                                          forged_pkts[i], pkt_len, k_tag, forged_tags[i]);
        if (st == RL_AUTH_FAIL) {
            full_auth_fail++;
        } else if (st == RL_THROTTLED) {
            full_throttled++;
        }
    }
    double   t_full_ms = (now_seconds() - t_full_0) * 1e3;
    uint64_t cyc_full  = read_cycles() - cyc_full_0;

    /* Verify non-destructive survival: genuine packet still decrypts after flood */
    rl_status_t legit_st = outer_gate_check(&legit_gw, &dev_full, base_t,
                                            genuine_pkt, pkt_len, k_tag, genuine_tag);
    uint8_t dec_genuine[RLWE_MSG_BYTES] = {0};
    if (legit_st == RL_ALLOW) {
        rlwe_ct_t tmp_ct;
        rlwe_ct_unpack(&tmp_ct, genuine_pkt + PKT_HDR_BYTES, 1);
        rlwe_dec(dec_genuine, &sk, &tmp_ct);
    }
    int survival_ok = (legit_st == RL_ALLOW) &&
                      (memcmp(msg, dec_genuine, RLWE_MSG_BYTES) == 0);

    /* Verify MAX_FAIL_CAP (2^17) lockout + re-enrollment trigger */
    dev_full.fail_count = (uint32_t)MAX_FAIL_CAP - 1U;
    rl_status_t cap_st = rate_limit_record_fail(&dev_full);
    int cap_ok = (cap_st == RL_LOCKED_OUT && dev_full.locked_out && dev_full.needs_reenroll);

    double wc_speedup   = (cyc_wc > 0)   ? (double)cyc_ungated / (double)cyc_wc   : 0.0;
    double full_speedup = (cyc_full > 0) ? (double)cyc_ungated / (double)cyc_full : 0.0;
    double wc_saved_pct   = (cyc_ungated > 0) ? (1.0 - (double)cyc_wc / (double)cyc_ungated) * 100.0 : 0.0;
    double full_saved_pct = (cyc_ungated > 0) ? (1.0 - (double)cyc_full / (double)cyc_ungated) * 100.0 : 0.0;

    printf("\n[TEST 2: Flooding Benchmark (%u forged packets, %zu B each)]\n",
           FLOOD_PKTS, pkt_len);
    printf("  (A) Ungated RLWE Dec       : %10llu cycles (%6llu cyc/pkt) | %.3f ms\n",
           (unsigned long long)cyc_ungated,
           (unsigned long long)(cyc_ungated / FLOOD_PKTS), t_ungated_ms);
    printf("  (B) wc_verify Gate Only    : %10llu cycles (%6llu cyc/pkt) | %.3f ms | %.1fx faster (%.1f%% cycles saved)\n",
           (unsigned long long)cyc_wc,
           (unsigned long long)(cyc_wc / FLOOD_PKTS), t_wc_ms, wc_speedup, wc_saved_pct);
    printf("  (C) GW Bucket + wc_verify  : %10llu cycles (%6llu cyc/pkt) | %.3f ms | %.1fx faster (%.2f%% cycles saved)\n",
           (unsigned long long)cyc_full,
           (unsigned long long)(cyc_full / FLOOD_PKTS), t_full_ms, full_speedup, full_saved_pct);
    printf("      -> %u checked by wc_verify, %u dropped at GW bucket (0 NTT/RLWE ops)\n",
           full_auth_fail, full_throttled);
    printf("  Forged packets rejected    : %u / %u (%s)\n",
           mac_rejected, FLOOD_PKTS, mac_rejected == FLOOD_PKTS ? "PASS" : "FAIL");
    printf("  Post-flood genuine decrypt : %s (non-destructive key survival)\n",
           survival_ok ? "PASS" : "FAIL");
    printf("  MAX_FAIL_CAP (2^17) lockout: %s (re-enroll triggered)\n",
           cap_ok ? "PASS" : "FAIL");

    (void)sink_acc;
    free(forged_pkts);
    free(forged_tags);
    rlwe_wipe(&sk, sizeof(sk));
    rlwe_wipe(k_tag, sizeof(k_tag));

    return (mac_rejected == FLOOD_PKTS && survival_ok && cap_ok);
}

int main(void) {
    printf("=== rlwe-puf-auth-Daemon Verification & Flooding Benchmark ===\n");
    printf("Params: RLWE_N=%d, RLWE_Q=%d, RLWE_ETA=%d, pk=%u B, ct_comp=%u B, tag=%u B\n",
           RLWE_N, RLWE_Q, RLWE_ETA,
           (unsigned)RLWE_PK_BYTES, (unsigned)RLWE_CT_COMP_BYTES, (unsigned)WC_TAG_BYTES);

    int t1 = run_correctness_and_nonreuse_test();
    int t2 = run_flooding_benchmark();

    printf("\n=== OVERALL: %s ===\n", (t1 && t2) ? "ALL TESTS PASSED" : "FAILED");
    return (t1 && t2) ? 0 : 1;
}
