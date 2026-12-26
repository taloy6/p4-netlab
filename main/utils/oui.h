/*
 * P4 NETLAB - OUI 查询接口
 * 文件: oui.h
 *
 * 声明根据 MAC 地址查询厂商名称的 OUI 查询函数。
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

const char *oui_lookup(const uint8_t mac[6], char *buf, size_t buf_sz);

#ifdef __cplusplus
}
#endif
