#ifndef RLWE_PUF_RATE_LIMIT_H
#define RLWE_PUF_RATE_LIMIT_H

#include <stdint.h>
#include <stddef.h>
#include "params.h"

typedef enum {
    RL_ALLOW = 0,
    RL_THROTTLED = 1,   /* Gateway per-peer token bucket empty: dropped before MAC/NTT */
    RL_AUTH_FAIL = 2,   /* Outer wc_verify failed: fail_count++, token debited, key NOT erased */
    RL_LOCKED_OUT = 3   /* fail_count >= MAX_FAIL_CAP (2^17): epoch locked, trigger re-enrollment */
} rl_status_t;

/* Sensor/key epoch state (non-destructive on individual failures) */
typedef struct {
    uint8_t  device_id[PKT_ID_BYTES];
    uint32_t fail_count;
    uint32_t max_fail;
    uint8_t  locked_out;
    uint8_t  needs_reenroll;
} device_state;

/* Gateway-side per-transport-peer token bucket (keyed by L2/L3 peer, NEVER payload device_id).
 * Tokens are debited ONLY on failed wc_verify checks so genuine traffic never exhausts its burst. */
typedef struct {
    uint32_t src_id;
    double   tokens;
    double   last_refill_sec;
    uint32_t burst;
    double   refill_rate;
} gw_token_bucket_t;

/* Initialize sensor device_state (fail_count=0, max_fail=MAX_FAIL_CAP) */
void device_state_init(device_state *st, const uint8_t device_id[PKT_ID_BYTES]);

/* Initialize gateway per-transport-peer token bucket */
void gw_bucket_init(gw_token_bucket_t *b, uint32_t src_id, double now_sec);

/* Refill and check if bucket has >= 1 token available WITHOUT debiting.
 * Returns 1 if allowed to proceed to wc_verify, 0 if throttled. */
int gw_bucket_allow(gw_token_bucket_t *b, double now_sec);

/* Debit 1 token ONLY after a failed wc_verify check. */
void gw_bucket_penalize(gw_token_bucket_t *b, double now_sec);

/* Legacy helper: check and immediately consume 1 token (for burst/refill unit tests). */
int gw_bucket_consume(gw_token_bucket_t *b, double now_sec);

/* Check if sensor key/epoch is still active (fail_count < MAX_FAIL_CAP). */
rl_status_t rate_limit_check(device_state *st);

/* Record a failed wc_verify non-destructively (does NOT erase key unless cap reached). */
rl_status_t rate_limit_record_fail(device_state *st);

/* Complete pre-decryption outer gate:
 *   1. gw_bucket_allow(gw, now_sec): non-debiting check per transport peer.
 *   2. rate_limit_check(st): enforces MAX_FAIL_CAP = 2^17 lockout + re-enrollment trigger.
 *   3. Constant-time wc_verify over (ID || ver || dir || epoch || ctr || u || v).
 *   4. On wc_verify failure ONLY: debits gw token bucket & increments st->fail_count.
 * Returns RL_ALLOW iff caller may proceed to NTT/RLWE decryption. */
rl_status_t outer_gate_check(gw_token_bucket_t *gw, device_state *st, double now_sec,
                             const uint8_t *pkt, size_t pkt_len,
                             const uint8_t *K_tag, const uint8_t *tag_rx);

#endif /* RLWE_PUF_RATE_LIMIT_H */
