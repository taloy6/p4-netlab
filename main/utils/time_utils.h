/*
 * P4 NETLAB - 时间工具接口
 * 文件: time_utils.h
 *
 * 声明 RTC/系统时间准备、时间设置、UTC/运行时间格式化接口。
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

void time_utils_prepare(void);
bool time_is_valid(void);
void time_now_str(char *buf, size_t sz);
void time_file_str(char *buf, size_t sz);
void time_short_str(char *buf, size_t sz);
bool time_set_from_str(const char *str, char *err, size_t err_sz);
bool time_uptime_str(char *buf, size_t sz);

#ifdef __cplusplus
}
#endif
