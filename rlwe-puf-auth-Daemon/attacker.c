#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#include "params.h"
#include "net_proto.h"

int main(int argc, char **argv) {
    int count = (argc > 1) ? atoi(argv[1]) : 1000;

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

    data_pkt_t forged;
    memset(&forged, 0xAB, sizeof(forged));
    forged.type = MSG_TYPE_DATA;
    memcpy(forged.device_id, "ESP32001", PKT_ID_BYTES);
    forged.version = PKT_VERSION;
    forged.direction = PKT_DIR_S2G;
    forged.epoch_id_le = 1U;

    printf("[ATTACKER] Flooding %s:%d with %d forged RLWE packets (random tags)...\n",
           DEMO_GW_HOST, DEMO_GW_PORT, count);
    fflush(stdout);

    for (int i = 0; i < count; i++) {
        forged.ctr_le = (uint32_t)(i + 1);
        forged.tag[0] = (uint8_t)(i & 0xFF);
        forged.tag[1] = (uint8_t)((i >> 8) & 0xFF);
        sendto(sock, &forged, sizeof(forged), 0, (struct sockaddr *)&gw, sizeof(gw));
    }

    printf("[ATTACKER] Flood complete (%d forged packets sent).\n", count);
    fflush(stdout);
    close(sock);
    return 0;
}
