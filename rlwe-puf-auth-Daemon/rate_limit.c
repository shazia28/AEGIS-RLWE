#include "rate_limit.h"
#include "wc_tag.h"
#include <string.h>

void device_state_init(device_state *st, const uint8_t device_id[PKT_ID_BYTES]) {
    memset(st, 0, sizeof(*st));
    if (device_id) {
        memcpy(st->device_id, device_id, PKT_ID_BYTES);
    }
    st->fail_count = 0;
    st->max_fail = (uint32_t)MAX_FAIL_CAP;
    st->locked_out = 0;
    st->needs_reenroll = 0;
}

void gw_bucket_init(gw_token_bucket_t *b, uint32_t src_id, double now_sec) {
    b->src_id = src_id;
    b->tokens = (double)RL_FAIL_BURST;
    b->last_refill_sec = now_sec;
    b->burst = RL_FAIL_BURST;
    b->refill_rate = RL_FAIL_RATE;
}

static void gw_bucket_refill(gw_token_bucket_t *b, double now_sec) {
    if (now_sec > b->last_refill_sec) {
        double elapsed = now_sec - b->last_refill_sec;
        b->tokens += elapsed * b->refill_rate;
        if (b->tokens > (double)b->burst) {
            b->tokens = (double)b->burst;
        }
        b->last_refill_sec = now_sec;
    }
}

int gw_bucket_allow(gw_token_bucket_t *b, double now_sec) {
    gw_bucket_refill(b, now_sec);
    return (b->tokens >= 1.0) ? 1 : 0;
}

void gw_bucket_penalize(gw_token_bucket_t *b, double now_sec) {
    gw_bucket_refill(b, now_sec);
    if (b->tokens >= 1.0) {
        b->tokens -= 1.0;
    } else {
        b->tokens = 0.0;
    }
}

int gw_bucket_consume(gw_token_bucket_t *b, double now_sec) {
    if (!gw_bucket_allow(b, now_sec)) {
        return 0;
    }
    b->tokens -= 1.0;
    return 1;
}

rl_status_t rate_limit_check(device_state *st) {
    if (st->locked_out || st->fail_count >= st->max_fail) {
        st->locked_out = 1;
        st->needs_reenroll = 1;
        return RL_LOCKED_OUT;
    }
    return RL_ALLOW;
}

rl_status_t rate_limit_record_fail(device_state *st) {
    st->fail_count++;
    if (st->fail_count >= st->max_fail) {
        st->locked_out = 1;
        st->needs_reenroll = 1;
        return RL_LOCKED_OUT;
    }
    return RL_AUTH_FAIL;
}

rl_status_t outer_gate_check(gw_token_bucket_t *gw, device_state *st, double now_sec,
                             const uint8_t *pkt, size_t pkt_len,
                             const uint8_t *K_tag, const uint8_t *tag_rx) {
    /* 1. Non-debiting transport-peer bucket check (genuine traffic never drains burst) */
    if (gw && !gw_bucket_allow(gw, now_sec)) {
        return RL_THROTTLED;
    }

    /* 2. Check sensor epoch lockout cap (2^17) */
    if (rate_limit_check(st) != RL_ALLOW) {
        return RL_LOCKED_OUT;
    }

    /* 3. Constant-time 3-lane Wegman-Carter MAC check over (ID||ver||dir||epoch||ctr||u||v) */
    if (!wc_verify(pkt, pkt_len, K_tag, tag_rx)) {
        if (gw) {
            gw_bucket_penalize(gw, now_sec);
        }
        return rate_limit_record_fail(st);
    }

    return RL_ALLOW;
}
