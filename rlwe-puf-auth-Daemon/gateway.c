#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <sys/time.h>
#include <signal.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#include "params.h"
#include "ntt.h"
#include "rlwe.h"
#include "puf_state.h"
#include "wc_tag.h"
#include "rate_limit.h"
#include "net_proto.h"

#define MAX_GW_SOURCES 64

static volatile sig_atomic_t keep_running = 1;
static void on_sigint(int sig) { (void)sig; keep_running = 0; }

static double now_seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static gw_token_bucket_t buckets[MAX_GW_SOURCES];
static size_t num_buckets = 0;

static gw_token_bucket_t *get_source_bucket(uint32_t src_id, double now) {
    for (size_t i = 0; i < num_buckets; i++) {
        if (buckets[i].src_id == src_id) {
            return &buckets[i];
        }
    }
    if (num_buckets < MAX_GW_SOURCES) {
        gw_bucket_init(&buckets[num_buckets], src_id, now);
        return &buckets[num_buckets++];
    }
    return &buckets[0];
}

int main(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigint;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("socket");
        return 1;
    }

    int opt = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct timeval tv = {0, 200000};
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(DEMO_GW_PORT);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(sock);
        return 1;
    }

    printf("[GATEWAY] Listening on %s:%d (outer wc_verify gate + per-source token bucket)\n",
           DEMO_GW_HOST, DEMO_GW_PORT);
    fflush(stdout);

    uint8_t enrolled = 0;
    uint8_t root_s[PUF_KEY_BYTES] = {0};
    device_state dev_st;
    uint32_t last_ctr = 0;

    uint32_t ok_cnt = 0, fail_cnt = 0, throttle_cnt = 0;
    uint8_t rxbuf[2048];

    while (keep_running) {
        struct sockaddr_in peer;
        socklen_t peer_len = sizeof(peer);
        ssize_t n = recvfrom(sock, rxbuf, sizeof(rxbuf), 0,
                             (struct sockaddr *)&peer, &peer_len);
        if (n <= 0) {
            continue;
        }

        uint32_t src_id = (uint32_t)ntohs(peer.sin_port);
        double now = now_seconds();

        if (rxbuf[0] == MSG_TYPE_ENROLL && (size_t)n == sizeof(enroll_pkt_t)) {
            const enroll_pkt_t *ep = (const enroll_pkt_t *)rxbuf;
            memcpy(root_s, ep->root_s, PUF_KEY_BYTES);
            device_state_init(&dev_st, ep->device_id);
            last_ctr = 0;
            enrolled = 1;
            printf("[GATEWAY] Provisioned device '%.8s' from port %u (fail_cap=%lu)\n",
                   (const char *)ep->device_id, src_id, (unsigned long)MAX_FAIL_CAP);
            fflush(stdout);
            continue;
        }

        if (rxbuf[0] == MSG_TYPE_DATA && (size_t)n == sizeof(data_pkt_t)) {
            if (!enrolled) {
                printf("[GATEWAY] Dropped DATA from port %u (not enrolled yet)\n", src_id);
                fflush(stdout);
                continue;
            }

            const data_pkt_t *dp = (const data_pkt_t *)rxbuf;
            gw_token_bucket_t *b = get_source_bucket(src_id, now);

            /* 1. Non-debiting transport-peer bucket check (keyed by L3/transport peer, never device_id) */
            if (!gw_bucket_allow(b, now)) {
                throttle_cnt++;
                if (throttle_cnt <= 3 || (throttle_cnt % 250U) == 0U) {
                    printf("[GATEWAY] THROTTLED src_port=%u (total throttled=%u, 0 MAC / 0 NTT ops)\n",
                           src_id, throttle_cnt);
                    fflush(stdout);
                }
                continue;
            }

            /* 2. Check epoch failure cap (2^17) and protocol version/direction */
            if (rate_limit_check(&dev_st) != RL_ALLOW) {
                printf("[GATEWAY] LOCKED_OUT (fail_count=%u) -> re-enrollment required!\n",
                       dev_st.fail_count);
                fflush(stdout);
                continue;
            }
            if (dp->version != PKT_VERSION || dp->direction != PKT_DIR_S2G) {
                gw_bucket_penalize(b, now);
                rate_limit_record_fail(&dev_st);
                fail_cnt++;
                continue;
            }

            /* 3. Derive epoch (s_i, K_tag) for claimed ctr and verify outer WC tag over
             *    (device_id || version || direction || epoch_id_le || ctr_le || ct_wire) */
            uint32_t ctr = dp->ctr_le;
            poly s_i, e_i;
            uint8_t k_tag[WC_LANE_KEY];
            derive_epoch_keys(root_s, ctr, &s_i, &e_i, k_tag);
            rlwe_wipe(&e_i, sizeof(e_i));

            const uint8_t *auth_body = dp->device_id;
            size_t auth_len = PKT_HDR_BYTES + RLWE_CT_COMP_BYTES;

            if (!wc_verify(auth_body, auth_len, k_tag, dp->tag)) {
                gw_bucket_penalize(b, now); /* Debit token ONLY on failed verification */
                rl_status_t st = rate_limit_record_fail(&dev_st);
                fail_cnt++;
                printf("[GATEWAY] AUTH_FAIL src_port=%u ctr=%u (fail_count=%u/%u, status=%d, 0 NTT ops)\n",
                       src_id, ctr, dev_st.fail_count, dev_st.max_fail, (int)st);
                fflush(stdout);
                rlwe_wipe(&s_i, sizeof(s_i));
                rlwe_wipe(k_tag, sizeof(k_tag));
                continue;
            }

            /* Replay check on monotonic counter */
            if (ctr <= last_ctr) {
                printf("[GATEWAY] REPLAY_DROP ctr=%u <= last_ctr=%u\n", ctr, last_ctr);
                fflush(stdout);
                rlwe_wipe(&s_i, sizeof(s_i));
                rlwe_wipe(k_tag, sizeof(k_tag));
                continue;
            }
            last_ctr = ctr;

            /* 4. Tag verified! Now run NTT / RLWE decryption */
            rlwe_sk_t sk;
            sk.s = s_i;
            rlwe_ct_t ct;
            rlwe_ct_unpack(&ct, dp->ct_wire, 1);

            uint8_t plain[RLWE_MSG_BYTES + 1];
            memset(plain, 0, sizeof(plain));
            rlwe_dec(plain, &sk, &ct);
            ok_cnt++;

            printf("[GATEWAY] ALLOW src_port=%u ctr=%u -> NTT Dec OK (#%u): \"%s\"\n",
                   src_id, ctr, ok_cnt, (const char *)plain);
            fflush(stdout);

            rlwe_wipe(&s_i, sizeof(s_i));
            rlwe_wipe(&sk, sizeof(sk));
            rlwe_wipe(k_tag, sizeof(k_tag));
            rlwe_wipe(plain, sizeof(plain));
        }
    }

    printf("[GATEWAY] Shutdown summary: ok=%u, wc_auth_fail=%u, gw_throttled=%u, dev_fail_count=%u\n",
           ok_cnt, fail_cnt, throttle_cnt, dev_st.fail_count);
    rlwe_wipe(root_s, sizeof(root_s));
    close(sock);
    return 0;
}
