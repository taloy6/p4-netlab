/*
 * P4 NETLAB - 告警中心接口
 * 文件: alerts.h
 *
 * 声明告警级别、告警记录结构及添加、查询、清除、计数与 CSV 生成接口。
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ALERTS_MAX 64

typedef enum {
    ALERT_INFO = 0,
    ALERT_WARN = 1,
    ALERT_CRIT = 2,
} alert_level_t;

typedef struct {
    uint32_t seq;
    char time_str[24];
    uint8_t level;
    char source[16];
    char msg[96];
} alert_entry_t;

void alerts_prepare(void);
void alerts_push(alert_level_t level, const char *source, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
int alerts_get(alert_entry_t *out, int max);
void alerts_clear(void);
int alerts_count(void);
int alerts_count_level(alert_level_t level);
const char *alerts_level_str(uint8_t level);
bool alerts_build_csv(char *buf, size_t sz);
uint32_t alerts_total_seq(void);

#ifdef __cplusplus
}
#endif
