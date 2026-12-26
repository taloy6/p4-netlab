/*
 * P4 NETLAB - 网络工具接口
 * 文件: net_utils.h
 *
 * 声明 IPv4 解析/校验/格式化、MAC 格式化与主机名校验等工具函数。
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

bool net_parse_ipv4(const char *str, uint8_t out[4]);
bool net_validate_ipv4(const char *str);
void net_format_ipv4(const uint8_t ip[4], char *out, size_t sz);
void net_format_mac(const uint8_t mac[6], char *out, size_t sz, bool reverse);
bool net_host_valid(const char *host);

#ifdef __cplusplus
}
#endif
