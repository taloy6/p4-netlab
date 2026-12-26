/*
 * P4 NETLAB - 网络工具实现
 * 文件: net_utils.c
 *
 * 实现 IPv4 地址解析与校验、IP/MAC 字符串格式化及主机名/IP 合法性检查。
 */

#include "net_utils.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

bool net_parse_ipv4(const char *str, uint8_t out[4])
{
    if (str == NULL || out == NULL) {
        return false;
    }
    unsigned a = 0, b = 0, c = 0, d = 0;
    char tail = 0;
    int n = sscanf(str, "%u.%u.%u.%u%c", &a, &b, &c, &d, &tail);
    if (n != 4) {
        return false;
    }
    if (a > 255 || b > 255 || c > 255 || d > 255) {
        return false;
    }
    out[0] = (uint8_t)a;
    out[1] = (uint8_t)b;
    out[2] = (uint8_t)c;
    out[3] = (uint8_t)d;
    return true;
}

bool net_validate_ipv4(const char *str)
{
    uint8_t ip[4];
    return net_parse_ipv4(str, ip);
}

void net_format_ipv4(const uint8_t ip[4], char *out, size_t sz)
{
    if (out == NULL || sz == 0) {
        return;
    }
    snprintf(out, sz, "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
}

void net_format_mac(const uint8_t mac[6], char *out, size_t sz, bool reverse)
{
    if (out == NULL || sz == 0) {
        return;
    }
    if (reverse) {
        snprintf(out, sz, "%02x:%02x:%02x:%02x:%02x:%02x",
                 mac[5], mac[4], mac[3], mac[2], mac[1], mac[0]);
    } else {
        snprintf(out, sz, "%02x:%02x:%02x:%02x:%02x:%02x",
                 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    }
}

bool net_host_valid(const char *host)
{
    if (host == NULL || host[0] == 0) {
        return false;
    }
    size_t len = strlen(host);
    if (len >= 64) {
        return false;
    }
    bool all_num_dot = true;
    for (size_t i = 0; i < len; i++) {
        char c = host[i];
        if (!(isalnum((unsigned char)c) || c == '.' || c == '-' || c == '_')) {
            return false;
        }
        if (!(isdigit((unsigned char)c) || c == '.')) {
            all_num_dot = false;
        }
    }
    if (all_num_dot) {
        return net_validate_ipv4(host);
    }
    return true;
}
