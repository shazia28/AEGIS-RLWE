#ifndef RLWE_PUF_NET_PROTO_H
#define RLWE_PUF_NET_PROTO_H

#include <stdint.h>
#include "params.h"

#define DEMO_GW_PORT        9000
#define DEMO_GW_HOST        "127.0.0.1"

#define MSG_TYPE_ENROLL     0x01U
#define MSG_TYPE_DATA       0x02U

/* Provisioning packet (sent once over trusted link during setup) */
typedef struct __attribute__((packed)) {
    uint8_t type;                       /* MSG_TYPE_ENROLL */
    uint8_t device_id[PKT_ID_BYTES];
    uint8_t root_s[PUF_KEY_BYTES];
} enroll_pkt_t;

/* Authenticated Ring-LWE wire packet:
 * Outer 3-lane Wegman-Carter tag covers auth_body =
 *   (device_id || version || direction || epoch_id_le || ctr_le || ct_wire)
 * binding protocol version, direction, and key epoch against reflection/downgrade. */
typedef struct __attribute__((packed)) {
    uint8_t  type;                      /* MSG_TYPE_DATA */
    uint8_t  device_id[PKT_ID_BYTES];
    uint8_t  version;                   /* PKT_VERSION */
    uint8_t  direction;                 /* PKT_DIR_S2G or PKT_DIR_G2S */
    uint16_t epoch_id_le;               /* Key epoch identifier */
    uint32_t ctr_le;                    /* Monotonic counter within epoch */
    uint8_t  ct_wire[RLWE_CT_COMP_BYTES];
    uint8_t  tag[WC_TAG_BYTES];
    uint8_t  seed_a[SEED_BYTES];
} data_pkt_t;

#endif /* RLWE_PUF_NET_PROTO_H */
