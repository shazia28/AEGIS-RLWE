#include <Arduino.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "esp_timer.h"
#include "esp_cpu.h"
#include "esp_system.h"

extern "C" {
#include "../params.h"
#include "../ntt.h"
#include "../rlwe.h"
#include "../puf_state.h"
#include "../wc_tag.h"
#include "../rate_limit.h"
}

static inline double now_seconds(void) {
    return (double)esp_timer_get_time() * 1e-6;
}

static inline uint32_t read_cycles32(void) {
    return (uint32_t)esp_cpu_get_cycle_count();
}

static size_t build_auth_packet(uint8_t *out, const uint8_t dev_id[PKT_ID_BYTES],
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
    const uint8_t dev_id[PKT_ID_BYTES] = {'E','S','P','3','2','0','0','1'};

    puf_nvs_t nvs;
    uint8_t raw_sram[PUF_RAW_BYTES], noisy_sram[PUF_RAW_BYTES];
    uint8_t root_s[PUF_KEY_BYTES];

    /* Read real RTC_NOINIT_ATTR SRAM-PUF on ESP32-D0WD-V3 and enroll */
    puf_read_sram(raw_sram, 0);
    Serial.printf("[PUF]   RTC_NOINIT SRAM sample: %02X %02X %02X %02X %02X %02X %02X %02X ...\n",
                  raw_sram[0], raw_sram[1], raw_sram[2], raw_sram[3],
                  raw_sram[4], raw_sram[5], raw_sram[6], raw_sram[7]);
    puf_nvs_enroll(&nvs, raw_sram, root_s);
    rlwe_wipe(raw_sram, sizeof(raw_sram));

    /* Store 48-byte K_tag for all 1,000 packets (48 KB in DRAM) */
    uint8_t (*seen_ktags)[WC_LANE_KEY] = (uint8_t (*)[WC_LANE_KEY])malloc(NUM_PKTS * WC_LANE_KEY);
    if (!seen_ktags) {
        Serial.println("[ERR] OOM allocating seen_ktags");
        return 0;
    }

    rlwe_pk_t *pk    = (rlwe_pk_t *)malloc(sizeof(rlwe_pk_t));
    rlwe_pk_t *pk_rx = (rlwe_pk_t *)malloc(sizeof(rlwe_pk_t));
    rlwe_sk_t *sk    = (rlwe_sk_t *)malloc(sizeof(rlwe_sk_t));
    rlwe_ct_t *ct    = (rlwe_ct_t *)malloc(sizeof(rlwe_ct_t));
    rlwe_ct_t *ct_rx = (rlwe_ct_t *)malloc(sizeof(rlwe_ct_t));
    poly      *s_i   = (poly *)malloc(sizeof(poly));
    poly      *e_i   = (poly *)malloc(sizeof(poly));

    uint32_t passed = 0, crashes = 0, repeats = 0, prev_ctr = 0;
    uint64_t cyc_keygen = 0, cyc_enc = 0, cyc_dec = 0;

    double t_start = now_seconds();

    for (uint32_t i = 0; i < NUM_PKTS; i++) {
        if ((i & 31U) == 0U) {
            vTaskDelay(1); /* feed watchdog */
        }

        /* Simulate crash & reboot every 100 packets with 5% SRAM bit-flip noise */
        if (i > 0 && (i % 100U) == 0U) {
            (void)puf_nvs_next_ctr(&nvs);
            rlwe_wipe(root_s, sizeof(root_s));
            puf_read_sram(noisy_sram, 50000);
            puf_recover(noisy_sram, nvs.helper, root_s);
            rlwe_wipe(noisy_sram, sizeof(noisy_sram));
            crashes++;
        }

        uint32_t ctr = puf_nvs_next_ctr(&nvs);
        if (ctr <= prev_ctr) {
            Serial.println("[ERR] Non-monotonic counter");
            break;
        }
        prev_ctr = ctr;

        uint8_t k_tag[WC_LANE_KEY];
        derive_epoch_keys(root_s, ctr, s_i, e_i, k_tag);

        for (uint32_t j = 0; j < i; j++) {
            if (memcmp(seen_ktags[j], k_tag, WC_LANE_KEY) == 0) {
                repeats++;
                break;
            }
        }
        memcpy(seen_ktags[i], k_tag, WC_LANE_KEY);

        uint8_t seed_a[SEED_BYTES], coins[SEED_BYTES];
        uint8_t msg[RLWE_MSG_BYTES], dec[RLWE_MSG_BYTES];
        fill_random(seed_a, sizeof(seed_a));
        fill_random(coins, sizeof(coins));
        fill_random(msg, sizeof(msg));

        uint8_t pk_wire[RLWE_PK_BYTES];
        uint32_t c0 = read_cycles32();
        rlwe_keygen_from_se(pk, sk, seed_a, s_i, e_i);
        cyc_keygen += (uint32_t)(read_cycles32() - c0);
        rlwe_wipe(s_i, sizeof(*s_i));
        rlwe_wipe(e_i, sizeof(*e_i));

        rlwe_pk_pack(pk_wire, pk);
        rlwe_pk_unpack(pk_rx, pk_wire);

        uint8_t ct_wire[RLWE_CT_COMP_BYTES];
        uint32_t c1 = read_cycles32();
        rlwe_enc(ct, pk_rx, msg, coins, 1);
        size_t ct_len = rlwe_ct_pack(ct_wire, ct);
        cyc_enc += (uint32_t)(read_cycles32() - c1);

        uint8_t pkt[PKT_HDR_BYTES + RLWE_CT_COMP_BYTES];
        size_t pkt_len = build_auth_packet(pkt, dev_id, ctr, ct_wire, ct_len);

        uint8_t tag[WC_TAG_BYTES];
        wc_authenticate(k_tag, pkt, pkt_len, tag);

        int ok = 0;
        if (wc_verify(pkt, pkt_len, k_tag, tag)) {
            uint32_t c2 = read_cycles32();
            rlwe_ct_unpack(ct_rx, pkt + PKT_HDR_BYTES, 1);
            rlwe_dec(dec, sk, ct_rx);
            cyc_dec += (uint32_t)(read_cycles32() - c2);
            ok = (memcmp(msg, dec, RLWE_MSG_BYTES) == 0);
        }
        if (ok) {
            passed++;
        }

        rlwe_wipe(sk, sizeof(*sk));
        rlwe_wipe(k_tag, sizeof(k_tag));
    }

    double elapsed_ms = (now_seconds() - t_start) * 1e3;
    rlwe_wipe(root_s, sizeof(root_s));

    free(seen_ktags);
    free(pk); free(pk_rx); free(sk); free(ct); free(ct_rx); free(s_i); free(e_i);

    int all_ok = (passed == NUM_PKTS && repeats == 0);
    Serial.println("\n[TEST 1: Correctness & Non-Reuse]");
    Serial.printf("  Packets verified & decrypted : %u / %u (%s)\n",
                  passed, NUM_PKTS, passed == NUM_PKTS ? "PASS" : "FAIL");
    Serial.printf("  Simulated crashes & reboots  : %u (5%% SRAM noise FE.Rep)\n", crashes);
    Serial.printf("  Final NVS dual-slot counter  : max=%u (slotA=%u, slotB=%u)\n",
                  prev_ctr, nvs.slot_a, nvs.slot_b);
    Serial.printf("  Repeated K_tag occurrences   : %u (%s)\n",
                  repeats, repeats == 0 ? "PASS" : "FAIL");
    Serial.printf("  Avg cycles @ 240 MHz         : KeyGen=%llu, Enc=%llu, Dec=%llu\n",
                  (unsigned long long)(cyc_keygen / NUM_PKTS),
                  (unsigned long long)(cyc_enc / NUM_PKTS),
                  (unsigned long long)(cyc_dec / NUM_PKTS));
    Serial.printf("  Avg latency @ 240 MHz        : KeyGen=%.2f ms, Enc=%.2f ms, Dec=%.2f ms\n",
                  (double)(cyc_keygen / NUM_PKTS) / 240000.0,
                  (double)(cyc_enc / NUM_PKTS) / 240000.0,
                  (double)(cyc_dec / NUM_PKTS) / 240000.0);
    Serial.printf("  Total time for %u packets  : %.2f ms (%.2f ms/pkt)\n",
                  NUM_PKTS, elapsed_ms, elapsed_ms / (double)NUM_PKTS);

    return all_ok;
}

/* ============================================================================
 * Test 2: Flooding Benchmark (1,000 forged packets on ESP32-D0WD-V3 @ 240 MHz)
 * ============================================================================ */
static int run_flooding_benchmark(void) {
    const uint32_t FLOOD_PKTS = 1000;
    const uint32_t POOL_SIZE  = 16; /* 16 * 972 B = 15.5 KB fits easily in ESP32 DRAM */
    const uint8_t dev_id[PKT_ID_BYTES] = {'E','S','P','3','2','0','0','1'};

    puf_nvs_t nvs;
    uint8_t raw_sram[PUF_RAW_BYTES], root_s[PUF_KEY_BYTES];
    puf_read_sram(raw_sram, 0);
    puf_nvs_enroll(&nvs, raw_sram, root_s);
    rlwe_wipe(raw_sram, sizeof(raw_sram));

    uint32_t ctr = puf_nvs_next_ctr(&nvs);
    poly *s_i = (poly *)malloc(sizeof(poly));
    poly *e_i = (poly *)malloc(sizeof(poly));
    uint8_t k_tag[WC_LANE_KEY];
    derive_epoch_keys(root_s, ctr, s_i, e_i, k_tag);
    rlwe_wipe(root_s, sizeof(root_s));

    uint8_t seed_a[SEED_BYTES] = {0x11, 0x22, 0x33, 0x44};
    uint8_t coins[SEED_BYTES]  = {0x55, 0x66, 0x77, 0x88};
    uint8_t msg[RLWE_MSG_BYTES] = "Genuine ESP32-D0WD-V3 sensor packet surviving 1000-pkt flood.";

    rlwe_pk_t *pk = (rlwe_pk_t *)malloc(sizeof(rlwe_pk_t));
    rlwe_sk_t *sk = (rlwe_sk_t *)malloc(sizeof(rlwe_sk_t));
    rlwe_ct_t *ct = (rlwe_ct_t *)malloc(sizeof(rlwe_ct_t));
    rlwe_keygen_from_se(pk, sk, seed_a, s_i, e_i);
    rlwe_wipe(s_i, sizeof(*s_i));
    rlwe_wipe(e_i, sizeof(*e_i));
    free(s_i); free(e_i);

    uint8_t ct_wire[RLWE_CT_COMP_BYTES];
    rlwe_enc(ct, pk, msg, coins, 1);
    size_t ct_len = rlwe_ct_pack(ct_wire, ct);

    uint8_t genuine_pkt[PKT_HDR_BYTES + RLWE_CT_COMP_BYTES];
    size_t pkt_len = build_auth_packet(genuine_pkt, dev_id, ctr, ct_wire, ct_len);
    uint8_t genuine_tag[WC_TAG_BYTES];
    wc_authenticate(k_tag, genuine_pkt, pkt_len, genuine_tag);

    /* Pool of 16 forged packets + 1,000 unique random 24-byte tags */
    uint8_t (*forged_pool)[PKT_HDR_BYTES + RLWE_CT_COMP_BYTES] =
        (uint8_t (*)[PKT_HDR_BYTES + RLWE_CT_COMP_BYTES])malloc(POOL_SIZE * sizeof(*forged_pool));
    uint8_t (*forged_tags)[WC_TAG_BYTES] =
        (uint8_t (*)[WC_TAG_BYTES])malloc(FLOOD_PKTS * WC_TAG_BYTES);

    for (uint32_t i = 0; i < POOL_SIZE; i++) {
        fill_random(forged_pool[i], pkt_len);
    }
    for (uint32_t i = 0; i < FLOOD_PKTS; i++) {
        fill_random(forged_tags[i], WC_TAG_BYTES);
    }

    uint8_t dec_sink[RLWE_MSG_BYTES];
    volatile uint8_t sink_acc = 0;

    /* (A) Baseline: Ungated RLWE Decryption on 1,000 forged packets */
    uint64_t cyc_ungated = 0;
    double t_ungated_0 = now_seconds();
    for (uint32_t i = 0; i < FLOOD_PKTS; i++) {
        if ((i & 63U) == 0U) vTaskDelay(1);
        uint32_t c0 = read_cycles32();
        rlwe_ct_unpack(ct, forged_pool[i & (POOL_SIZE - 1U)] + PKT_HDR_BYTES, 1);
        rlwe_dec(dec_sink, sk, ct);
        cyc_ungated += (uint32_t)(read_cycles32() - c0);
        sink_acc ^= dec_sink[0];
    }
    double t_ungated_ms = (double)cyc_ungated / 240000.0; /* pure CPU time excluding vTaskDelay */
    (void)t_ungated_0;

    /* (B) Pre-decryption wc_verify gate only (all 1,000 forged packets checked by MAC) */
    device_state dev_mac_only;
    device_state_init(&dev_mac_only, dev_id);
    uint32_t mac_rejected = 0;
    uint64_t cyc_wc = 0;
    for (uint32_t i = 0; i < FLOOD_PKTS; i++) {
        if ((i & 127U) == 0U) vTaskDelay(1);
        uint32_t c0 = read_cycles32();
        if (rate_limit_check(&dev_mac_only) == RL_ALLOW) {
            if (!wc_verify(forged_pool[i & (POOL_SIZE - 1U)], pkt_len, k_tag, forged_tags[i])) {
                rate_limit_record_fail(&dev_mac_only);
                mac_rejected++;
            } else {
                rlwe_ct_unpack(ct, forged_pool[i & (POOL_SIZE - 1U)] + PKT_HDR_BYTES, 1);
                rlwe_dec(dec_sink, sk, ct);
                sink_acc ^= dec_sink[0];
            }
        }
        cyc_wc += (uint32_t)(read_cycles32() - c0);
    }
    double t_wc_ms = (double)cyc_wc / 240000.0;

    /* (C) Full outer gate: Gateway per-source token bucket + wc_verify */
    device_state dev_full;
    gw_token_bucket_t attacker_gw, legit_gw;
    double base_t = now_seconds();
    device_state_init(&dev_full, dev_id);
    gw_bucket_init(&attacker_gw, 0xBAD00001U, base_t);
    gw_bucket_init(&legit_gw,    0x00000001U, base_t);

    uint32_t full_auth_fail = 0, full_throttled = 0;
    uint64_t cyc_full = 0;
    for (uint32_t i = 0; i < FLOOD_PKTS; i++) {
        uint32_t c0 = read_cycles32();
        rl_status_t st = outer_gate_check(&attacker_gw, &dev_full, base_t,
                                          forged_pool[i & (POOL_SIZE - 1U)], pkt_len,
                                          k_tag, forged_tags[i]);
        cyc_full += (uint32_t)(read_cycles32() - c0);
        if (st == RL_AUTH_FAIL) {
            full_auth_fail++;
        } else if (st == RL_THROTTLED) {
            full_throttled++;
        }
    }
    double t_full_ms = (double)cyc_full / 240000.0;

    /* Non-destructive key survival check */
    rl_status_t legit_st = outer_gate_check(&legit_gw, &dev_full, base_t,
                                            genuine_pkt, pkt_len, k_tag, genuine_tag);
    uint8_t dec_genuine[RLWE_MSG_BYTES] = {0};
    if (legit_st == RL_ALLOW) {
        rlwe_ct_unpack(ct, genuine_pkt + PKT_HDR_BYTES, 1);
        rlwe_dec(dec_genuine, sk, ct);
    }
    int survival_ok = (legit_st == RL_ALLOW) &&
                      (memcmp(msg, dec_genuine, RLWE_MSG_BYTES) == 0);

    /* MAX_FAIL_CAP (2^17) lockout check */
    dev_full.fail_count = (uint32_t)MAX_FAIL_CAP - 1U;
    rl_status_t cap_st = rate_limit_record_fail(&dev_full);
    int cap_ok = (cap_st == RL_LOCKED_OUT && dev_full.locked_out && dev_full.needs_reenroll);

    double wc_speedup     = (cyc_wc > 0)   ? (double)cyc_ungated / (double)cyc_wc   : 0.0;
    double full_speedup   = (cyc_full > 0) ? (double)cyc_ungated / (double)cyc_full : 0.0;
    double wc_saved_pct   = (cyc_ungated > 0) ? (1.0 - (double)cyc_wc / (double)cyc_ungated) * 100.0 : 0.0;
    double full_saved_pct = (cyc_ungated > 0) ? (1.0 - (double)cyc_full / (double)cyc_ungated) * 100.0 : 0.0;

    Serial.printf("\n[TEST 2: Flooding Benchmark (%u forged packets, %u B each, ESP32 @ 240 MHz)]\n",
                  FLOOD_PKTS, (unsigned)pkt_len);
    Serial.printf("  (A) Ungated RLWE Dec       : %10llu cycles (%7llu cyc/pkt) | %.2f ms\n",
                  (unsigned long long)cyc_ungated,
                  (unsigned long long)(cyc_ungated / FLOOD_PKTS), t_ungated_ms);
    Serial.printf("  (B) wc_verify Gate Only    : %10llu cycles (%7llu cyc/pkt) | %.2f ms | %.1fx faster (%.1f%% saved)\n",
                  (unsigned long long)cyc_wc,
                  (unsigned long long)(cyc_wc / FLOOD_PKTS), t_wc_ms, wc_speedup, wc_saved_pct);
    Serial.printf("  (C) GW Bucket + wc_verify  : %10llu cycles (%7llu cyc/pkt) | %.2f ms | %.1fx faster (%.2f%% saved)\n",
                  (unsigned long long)cyc_full,
                  (unsigned long long)(cyc_full / FLOOD_PKTS), t_full_ms, full_speedup, full_saved_pct);
    Serial.printf("      -> %u checked by wc_verify, %u dropped at GW bucket (0 NTT/RLWE ops)\n",
                  full_auth_fail, full_throttled);
    Serial.printf("  Forged packets rejected    : %u / %u (%s)\n",
                  mac_rejected, FLOOD_PKTS, mac_rejected == FLOOD_PKTS ? "PASS" : "FAIL");
    Serial.printf("  Post-flood genuine decrypt : %s (non-destructive key survival)\n",
                  survival_ok ? "PASS" : "FAIL");
    Serial.printf("  MAX_FAIL_CAP (2^17) lockout: %s (re-enroll triggered)\n",
                  cap_ok ? "PASS" : "FAIL");

    (void)sink_acc;
    free(forged_pool);
    free(forged_tags);
    rlwe_wipe(sk, sizeof(*sk));
    rlwe_wipe(k_tag, sizeof(k_tag));
    free(pk); free(sk); free(ct);

    return (mac_rejected == FLOOD_PKTS && survival_ok && cap_ok);
}

static void bench_task(void *arg) {
    (void)arg;
    delay(1500);
    Serial.println("\n=== rlwe-puf-auth-Daemon on ESP32-D0WD-V3 ===");
    Serial.printf("CPU: %u MHz | Free Heap: %u B | Params: n=%d, q=%d, eta=%d, pk=%u B, ct=%u B, tag=%u B\n",
                  (unsigned)ESP.getCpuFreqMHz(), (unsigned)ESP.getFreeHeap(),
                  RLWE_N, RLWE_Q, RLWE_ETA,
                  (unsigned)RLWE_PK_BYTES, (unsigned)RLWE_CT_COMP_BYTES, (unsigned)WC_TAG_BYTES);

    int t1 = run_correctness_and_nonreuse_test();
    int t2 = run_flooding_benchmark();

    Serial.printf("\n=== OVERALL ON ESP32-D0WD-V3: %s | Free Heap: %u B ===\n",
                  (t1 && t2) ? "ALL TESTS PASSED" : "FAILED",
                  (unsigned)ESP.getFreeHeap());
    Serial.println("=== BENCH_DONE ===");
    vTaskDelete(NULL);
}

void setup(void) {
    Serial.begin(115200);
    xTaskCreatePinnedToCore(bench_task, "rlwe_bench", 32768, NULL, 1, NULL, 1);
}

void loop(void) {
    delay(1000);
}
