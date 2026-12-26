/*
 * P4 NETLAB - 时间工具实现
 * 文件: time_utils.c
 *
 * 实现 RTC/系统时间初始化与设置、时间有效性判断及完整/短时间字符串格式化。
 */

#include "time_utils.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <sys/time.h>
#include "esp_timer.h"

#define TIME_VALID_EPOCH 1704067200 /* 2024-01-01 */

void time_utils_prepare(void)
{
    setenv("TZ", "UTC0", 1);
    tzset();
}

bool time_is_valid(void)
{
    time_t now = time(NULL);
    return now >= TIME_VALID_EPOCH;
}

bool time_uptime_str(char *buf, size_t sz)
{
    if (buf == NULL || sz == 0) {
        return false;
    }
    uint32_t secs = (uint32_t)(esp_timer_get_time() / 1000000);
    snprintf(buf, sz, "开机 +%02u:%02u:%02u",
             (unsigned)((secs / 3600) % 100), (unsigned)((secs / 60) % 60), (unsigned)(secs % 60));
    return true;
}

void time_now_str(char *buf, size_t sz)
{
    if (buf == NULL || sz == 0) {
        return;
    }
    time_t now = time(NULL);
    if (now >= TIME_VALID_EPOCH) {
        struct tm tm;
        gmtime_r(&now, &tm);
        strftime(buf, sz, "%Y-%m-%d %H:%M:%S", &tm);
    } else {
        time_uptime_str(buf, sz);
    }
}

void time_file_str(char *buf, size_t sz)
{
    if (buf == NULL || sz == 0) {
        return;
    }
    time_t now = time(NULL);
    if (now >= TIME_VALID_EPOCH) {
        struct tm tm;
        gmtime_r(&now, &tm);
        strftime(buf, sz, "%Y%m%d_%H%M%S", &tm);
    } else {
        uint32_t secs = (uint32_t)(esp_timer_get_time() / 1000000);
        snprintf(buf, sz, "boot_%06u", (unsigned)secs);
    }
}

void time_short_str(char *buf, size_t sz)
{
    if (buf == NULL || sz == 0) {
        return;
    }
    time_t now = time(NULL);
    if (now >= TIME_VALID_EPOCH) {
        struct tm tm;
        gmtime_r(&now, &tm);
        strftime(buf, sz, "%H:%M:%S", &tm);
    } else {
        uint32_t secs = (uint32_t)(esp_timer_get_time() / 1000000);
        snprintf(buf, sz, "开机+%02u:%02u:%02u",
                 (unsigned)((secs / 3600) % 100), (unsigned)((secs / 60) % 60), (unsigned)(secs % 60));
    }
}

bool time_set_from_str(const char *str, char *err, size_t err_sz)
{
    if (str == NULL) {
        if (err && err_sz) {
            snprintf(err, err_sz, "输入为空");
        }
        return false;
    }
    int Y = 0, M = 0, D = 0, h = 0, m = 0, s = 0;
    int n = sscanf(str, "%d-%d-%d %d:%d:%d", &Y, &M, &D, &h, &m, &s);
    if (n == 6) {
        if (Y < 2024 || Y > 2099 || M < 1 || M > 12 || D < 1 || D > 31 ||
                h < 0 || h > 23 || m < 0 || m > 59 || s < 0 || s > 59) {
            if (err && err_sz) {
                snprintf(err, err_sz, "日期时间无效");
            }
            return false;
        }
        struct tm tm;
        memset(&tm, 0, sizeof(tm));
        tm.tm_year = Y - 1900;
        tm.tm_mon = M - 1;
        tm.tm_mday = D;
        tm.tm_hour = h;
        tm.tm_min = m;
        tm.tm_sec = s;
        time_t t = mktime(&tm);
        if (t < TIME_VALID_EPOCH) {
            if (err && err_sz) {
                snprintf(err, err_sz, "日期时间无效");
            }
            return false;
        }
        struct timeval tv = {.tv_sec = t, .tv_usec = 0};
        settimeofday(&tv, NULL);
        return true;
    }
    n = sscanf(str, "%d:%d:%d", &h, &m, &s);
    if (n == 3) {
        if (h < 0 || h > 23 || m < 0 || m > 59 || s < 0 || s > 59) {
            if (err && err_sz) {
                snprintf(err, err_sz, "时间无效");
            }
            return false;
        }
        time_t now = time(NULL);
        struct tm tm;
        if (now >= TIME_VALID_EPOCH) {
            gmtime_r(&now, &tm);
        } else {
            memset(&tm, 0, sizeof(tm));
            tm.tm_year = 2025 - 1900;
            tm.tm_mon = 0;
            tm.tm_mday = 1;
        }
        tm.tm_hour = h;
        tm.tm_min = m;
        tm.tm_sec = s;
        time_t t = mktime(&tm);
        struct timeval tv = {.tv_sec = t, .tv_usec = 0};
        settimeofday(&tv, NULL);
        return true;
    }
    if (err && err_sz) {
        snprintf(err, err_sz, "格式: YYYY-MM-DD HH:MM:SS");
    }
    return false;
}
