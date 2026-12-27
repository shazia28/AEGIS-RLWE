#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#include "params.h"
#include "ntt.h"
#include "rlwe.h"
#include "puf_state.h"
#include "wc_tag.h"
#include "net_proto.h"

static void sleep_ms(int ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

int main(int argc, char **argv) {
    int num_pkts = (argc > 1) ? atoi(argv[1]) : 5;
    int delay_ms = (argc > 2) ? atoi(argv[2]) : 500;

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("socket");
        return 1;
    }

    struct sockaddr_in gw;
    memset(&gw, 0, sizeof(gw));
    gw.sin_family = AF_INET;
    gw.sin_port = htons(DEMO_GW_PORT);
    inet_pton(AF_INET, DEMO_GW_HOST, &gw.sin_addr);

    const uint8_t dev_id[PKT_ID_BYTES] = {'E','S','P','3','2','0','0','1'};
    puf_nvs_t nvs;
    uint8_t raw_sram[PUF_RAW_BYTES], noisy_sram[PUF_RAW_BYTES], root_s[PUF_KEY_BYTES];

    /* Step 1: Provision once (FE.Gen), send ENROLL to gateway, wipe root_s from RAM */
    puf_read_sram(raw_sram, 0);
    puf_nvs_enroll(&nvs, raw_sram, root_s);
    rlwe_wipe(raw_sram, sizeof(raw_sram));

    enroll_pkt_t ep;
    ep.type = MSG_TYPE_ENROLL;
    memcpy(ep.device_id, dev_id, PKT_ID_BYTES);
    memcpy(ep.root_s, root_s, PUF_KEY_BYTES);
    sendto(sock, &ep, sizeof(ep), 0, (struct sockaddr *)&gw, sizeof(gw));
    printf("[SENSOR]  Enrolled '%.8s' with gateway (helper=%u B stored in NVS; root_s wiped)\n",
           (const char *)dev_id, (unsigned)PUF_HELPER_BYTES);
    fflush(stdout);

    rlwe_wipe(root_s, sizeof(root_s));
    rlwe_wipe(&ep, sizeof(ep));

    sleep_ms(200);

    /* Step 2: Wake up per packet -> FE.Rep (5% SRAM noise) -> advance ctr -> RLWE Enc -> WC tag */
    for (int i = 1; i <= num_pkts; i++) {
        puf_read_sram(noisy_sram, 50000); /* 5% bit flips */
        puf_recover(noisy_sram, nvs.helper, root_s);
        rlwe_wipe(noisy_sram, sizeof(noisy_sram));

        uint32_t ctr = puf_nvs_next_ctr(&nvs);
        poly s_i, e_i;
        uint8_t k_tag[WC_LANE_KEY];
        derive_epoch_keys(root_s, ctr, &s_i, &e_i, k_tag);
        rlwe_wipe(root_s, sizeof(root_s));

        uint8_t seed_a[SEED_BYTES] = {0};
        uint8_t coins[SEED_BYTES]  = {0};
        seed_a[0] = (uint8_t)ctr;
        coins[0]  = (uint8_t)(ctr ^ 0xA5U);

        rlwe_pk_t pk;
        rlwe_sk_t sk;
        rlwe_keygen_from_se(&pk, &sk, seed_a, &s_i, &e_i);
        rlwe_wipe(&s_i, sizeof(s_i));
        rlwe_wipe(&e_i, sizeof(e_i));
        rlwe_wipe(&sk, sizeof(sk));

        uint8_t msg[RLWE_MSG_BYTES] = {0};
        snprintf((char *)msg, sizeof(msg), "Sensor telemetry #%d (ctr=%u, temp=24.%dC)",
                 i, ctr, i % 10);

        rlwe_ct_t ct;
        rlwe_enc(&ct, &pk, msg, coins, 1);

        data_pkt_t dp;
        memset(&dp, 0, sizeof(dp));
        dp.type = MSG_TYPE_DATA;
        memcpy(dp.device_id, dev_id, PKT_ID_BYTES);
        dp.version = PKT_VERSION;
        dp.direction = PKT_DIR_S2G;
        dp.epoch_id_le = 1U;
        dp.ctr_le = ctr;
        rlwe_ct_pack(dp.ct_wire, &ct);
        memcpy(dp.seed_a, seed_a, SEED_BYTES);

        size_t auth_len = PKT_HDR_BYTES + RLWE_CT_COMP_BYTES;
        wc_authenticate(k_tag, dp.device_id, auth_len, dp.tag);
        rlwe_wipe(k_tag, sizeof(k_tag));

        sendto(sock, &dp, sizeof(dp), 0, (struct sockaddr *)&gw, sizeof(gw));
        printf("[SENSOR]  Sent authenticated RLWE packet #%d (ctr=%u, %zu B)\n",
               i, ctr, sizeof(dp));
        fflush(stdout);

        if (i < num_pkts && delay_ms > 0) {
            sleep_ms(delay_ms);
        }
    }

    close(sock);
    return 0;
}
