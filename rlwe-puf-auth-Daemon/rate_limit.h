#ifndef RLWE_PUF_RATE_LIMIT_H
#define RLWE_PUF_RATE_LIMIT_H

#include <stdint.h>
#include <stddef.h>
#include "params.h"

typedef enum {
    RL_ALLOW = 0,
    RL_THROTTLED = 1,   /* Gateway per-source token bucket empty: dropped before touching sensor */
    RL_AUTH_FAIL = 2,   /* Outer wc_verify failed: fail_count incremented, key NOT erased */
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

/* Gateway-side per-source token bucket to absorb floods without touching the sensor */
typedef struct {
    uint32_t src_id;
    double   tokens;
    double   last_refill_sec;
    uint32_t burst;
    double   refill_rate;
} gw_token_bucket_t;

/* Initialize sensor device_state (fail_count=0, max_fail=MAX_FAIL_CAP) */
void device_state_init(device_state *st, const uint8_t device_id[PKT_ID_BYTES]);

/* Initialize gateway per-source token bucket */
void gw_bucket_init(gw_token_bucket_t *b, uint32_t src_id, double now_sec);

/* Gateway-side flood absorber: returns 1 if allowed (consumes 1 token), 0 if throttled.
 * Never touches sensor device_state when dropping flooded packets. */
int gw_bucket_consume(gw_token_bucket_t *b, double now_sec);

/* Step 5: Check if sensor key/epoch is still active (fail_count < MAX_FAIL_CAP).
 * Sets locked_out=1 and needs_reenroll=1 once cap is reached. */
rl_status_t rate_limit_check(device_state *st);

/* Record a failed wc_verify non-destructively (does NOT erase key unless cap reached). */
rl_status_t rate_limit_record_fail(device_state *st);

/* Complete pre-decryption outer gate:
 *   1. Gateway per-source token bucket (absorbs floods without touching sensor).
 *   2. rate_limit_check(st) (enforces MAX_FAIL_CAP = 2^17 lockout + re-enrollment trigger).
 *   3. Constant-time wc_verify over (ID || ctr || u || v).
 * Returns RL_ALLOW iff caller may proceed to NTT/RLWE decryption. */
rl_status_t outer_gate_check(gw_token_bucket_t *gw, device_state *st, double now_sec,
                             const uint8_t *pkt, size_t pkt_len,
                             const uint8_t *K_tag, const uint8_t *tag_rx);

#endif /* RLWE_PUF_RATE_LIMIT_H */
