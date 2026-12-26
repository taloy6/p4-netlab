#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    bool enabled;
    bool wifi_ready;
    bool online;
    bool ping_ok;
    bool tcp_ok;
    int http_code;
    int latency_ms;
    uint16_t port;
    char host[64];
    char detail[96];
    char last_time[24];
    uint32_t checks;
    uint32_t fails;
} cloud_status_t;

void cloud_monitor_prepare(void);
void cloud_monitor_get_status(cloud_status_t *st);
void cloud_monitor_trigger(void);

#ifdef __cplusplus
}
#endif
