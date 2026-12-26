/*
 * P4 NETLAB - 告警中心实现
 * 文件: alerts.c
 *
 * 实现告警环形缓冲区、级别过滤统计、告警持久化/串口记录与 CSV 生成。
 */

#include "alerts.h"
#include "config.h"
#include "time_utils.h"
#include "storage.h"

#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "esp_log.h"

static const char *TAG = "alerts";

static alert_entry_t s_ring[ALERTS_MAX];
static int s_head = 0;
static int s_count = 0;
static uint32_t s_seq = 0;
static SemaphoreHandle_t s_mutex = NULL;

void alerts_prepare(void)
{
    if (s_mutex == NULL) {
        s_mutex = xSemaphoreCreateMutex();
        configASSERT(s_mutex != NULL);
    }
}

const char *alerts_level_str(uint8_t level)
{
    switch (level) {
    case ALERT_CRIT: return "严重";
    case ALERT_WARN: return "警告";
    default: return "信息";
    }
}

void alerts_push(alert_level_t level, const char *source, const char *fmt, ...)
{
    netlab_config_t *cfg = config_get();
    if (!cfg->alerts_enabled) {
        return;
    }
    if (s_mutex == NULL) {
        alerts_prepare();
    }
    alert_entry_t e;
    memset(&e, 0, sizeof(e));
    e.level = (uint8_t)level;
    snprintf(e.source, sizeof(e.source), "%.15s", source ? source : "system");
    va_list args;
    va_start(args, fmt);
    vsnprintf(e.msg, sizeof(e.msg), fmt, args);
    va_end(args);

    xSemaphoreTake(s_mutex, portMAX_DELAY);
    s_seq++;
    e.seq = s_seq;
    time_now_str(e.time_str, sizeof(e.time_str));
    s_ring[s_head] = e;
    s_head = (s_head + 1) % ALERTS_MAX;
    if (s_count < ALERTS_MAX) {
        s_count++;
    }
    xSemaphoreGive(s_mutex);

    ESP_LOGI(TAG, "[%s] %s: %s", alerts_level_str(e.level), e.source, e.msg);
    if (storage_sd_mounted()) {
        storage_log("ALERT %s [%s] %s", alerts_level_str(e.level), e.source, e.msg);
    }
}

int alerts_get(alert_entry_t *out, int max)
{
    if (out == NULL || max <= 0) {
        return 0;
    }
    if (s_mutex == NULL) {
        alerts_prepare();
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    int n = 0;
    for (int i = 0; i < s_count && n < max; i++) {
        int idx = (s_head - 1 - i + ALERTS_MAX * 2) % ALERTS_MAX;
        out[n++] = s_ring[idx];
    }
    xSemaphoreGive(s_mutex);
    return n;
}

void alerts_clear(void)
{
    if (s_mutex == NULL) {
        alerts_prepare();
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    memset(s_ring, 0, sizeof(s_ring));
    s_head = 0;
    s_count = 0;
    xSemaphoreGive(s_mutex);
}

int alerts_count(void)
{
    if (s_mutex == NULL) {
        alerts_prepare();
    }
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    int n = s_count;
    xSemaphoreGive(s_mutex);
    return n;
}

int alerts_count_level(alert_level_t level)
{
    if (s_mutex == NULL) {
        alerts_prepare();
    }
    int n = 0;
    xSemaphoreTake(s_mutex, portMAX_DELAY);
    for (int i = 0; i < s_count; i++) {
        if (s_ring[i].level == (uint8_t)level) {
            n++;
        }
    }
    xSemaphoreGive(s_mutex);
    return n;
}

uint32_t alerts_total_seq(void)
{
    return s_seq;
}

bool alerts_build_csv(char *buf, size_t sz)
{
    if (buf == NULL || sz == 0) {
        return false;
    }
    alert_entry_t arr[ALERTS_MAX];
    int n = alerts_get(arr, ALERTS_MAX);
    int len = snprintf(buf, sz, "time,level,source,message\n");
    for (int i = 0; i < n; i++) {
        if (len < 0 || (size_t)len >= sz - 1) {
            break;
        }
        char msg[96];
        snprintf(msg, sizeof(msg), "%s", arr[i].msg);
        for (size_t k = 0; k < sizeof(msg) && msg[k]; k++) {
            if (msg[k] == ',' || msg[k] == '"' || msg[k] == '\n' || msg[k] == '\r') {
                msg[k] = ';';
            }
        }
        int w = snprintf(buf + len, sz - (size_t)len, "%s,%s,%s,%s\n",
                         arr[i].time_str, alerts_level_str(arr[i].level), arr[i].source, msg);
        if (w < 0 || (size_t)w >= sz - (size_t)len) {
            break;
        }
        len += w;
    }
    return n > 0 || len > 0;
}
