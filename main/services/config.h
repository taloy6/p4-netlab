/*
 * P4 NETLAB - 配置管理接口
 * 文件: config.h
 *
 * 定义 NVS 持久化配置结构（以太网、Wi-Fi、云端、亮度、告警、BLE 收藏）及读写接口。
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NETLAB_CFG_VERSION 2
#define NETLAB_MAX_BLE_FAV 16

typedef struct {
    uint32_t version;
    char wifi_ssid[33];
    char wifi_pass[65];
    uint8_t eth_use_dhcp;
    char eth_ip[16];
    char eth_mask[16];
    char eth_gw[16];
    uint8_t alerts_enabled;
    uint8_t cloud_enabled;
    char cloud_host[64];
    uint16_t cloud_port;
    uint16_t cloud_interval;
    uint8_t brightness;
    uint16_t auto_sleep_s;
    uint8_t ble_fav_count;
    uint8_t ble_fav[NETLAB_MAX_BLE_FAV][7];
} netlab_config_t;

void config_prepare(void);
netlab_config_t *config_get(void);
void config_save(void);

bool config_wifi_has(void);
void config_wifi_set(const char *ssid, const char *pass);
void config_wifi_clear(void);

bool config_ble_fav_has(const uint8_t addr[6], uint8_t addr_type);
bool config_ble_fav_toggle(const uint8_t addr[6], uint8_t addr_type);
int config_ble_fav_count(void);

#ifdef __cplusplus
}
#endif
