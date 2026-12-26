/*
 * P4 NETLAB - 配置管理实现
 * 文件: config.c
 *
 * 实现 NVS 配置加载/保存、默认值初始化、Wi-Fi 凭据读写清除及 BLE 收藏管理。
 */

#include "config.h"

#include <stdio.h>
#include <string.h>
#include "nvs.h"
#include "nvs_flash.h"
#include "esp_log.h"

static const char *TAG = "config";
static netlab_config_t s_cfg;
static nvs_handle_t s_nvs = 0;
static bool s_ready = false;

static void config_defaults(void)
{
    memset(&s_cfg, 0, sizeof(s_cfg));
    s_cfg.version = NETLAB_CFG_VERSION;
    s_cfg.eth_use_dhcp = 1;
    strlcpy(s_cfg.eth_ip, "192.168.1.100", sizeof(s_cfg.eth_ip));
    strlcpy(s_cfg.eth_mask, "255.255.255.0", sizeof(s_cfg.eth_mask));
    strlcpy(s_cfg.eth_gw, "192.168.1.1", sizeof(s_cfg.eth_gw));
    s_cfg.alerts_enabled = 1;
    s_cfg.cloud_enabled = 0;
    strlcpy(s_cfg.cloud_host, "example.com", sizeof(s_cfg.cloud_host));
    s_cfg.cloud_port = 80;
    s_cfg.cloud_interval = 30;
    s_cfg.brightness = 100;
    s_cfg.auto_sleep_s = 0;
    s_cfg.ble_fav_count = 0;
}

void config_prepare(void)
{
    if (s_ready) {
        return;
    }
    config_defaults();
    esp_err_t err = nvs_open("netlab", NVS_READWRITE, &s_nvs);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "nvs_open failed: %s", esp_err_to_name(err));
        s_ready = true;
        return;
    }
    netlab_config_t loaded;
    size_t len = sizeof(loaded);
    err = nvs_get_blob(s_nvs, "cfg", &loaded, &len);
    if (err == ESP_OK && len == sizeof(loaded) && loaded.version == NETLAB_CFG_VERSION) {
        memcpy(&s_cfg, &loaded, sizeof(s_cfg));
        /* sanitize */
        s_cfg.wifi_ssid[sizeof(s_cfg.wifi_ssid) - 1] = 0;
        s_cfg.wifi_pass[sizeof(s_cfg.wifi_pass) - 1] = 0;
        s_cfg.cloud_host[sizeof(s_cfg.cloud_host) - 1] = 0;
        if (s_cfg.ble_fav_count > NETLAB_MAX_BLE_FAV) {
            s_cfg.ble_fav_count = NETLAB_MAX_BLE_FAV;
        }
        if (s_cfg.brightness > 100) {
            s_cfg.brightness = 100;
        }
    } else {
        ESP_LOGI(TAG, "using default configuration");
        config_save();
    }
    s_ready = true;
}

netlab_config_t *config_get(void)
{
    if (!s_ready) {
        config_prepare();
    }
    return &s_cfg;
}

void config_save(void)
{
    if (s_nvs == 0) {
        return;
    }
    s_cfg.version = NETLAB_CFG_VERSION;
    esp_err_t err = nvs_set_blob(s_nvs, "cfg", &s_cfg, sizeof(s_cfg));
    if (err == ESP_OK) {
        err = nvs_commit(s_nvs);
    }
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "config save failed: %s", esp_err_to_name(err));
    }
}

bool config_wifi_has(void)
{
    netlab_config_t *c = config_get();
    return c->wifi_ssid[0] != 0;
}

void config_wifi_set(const char *ssid, const char *pass)
{
    netlab_config_t *c = config_get();
    snprintf(c->wifi_ssid, sizeof(c->wifi_ssid), "%.32s", ssid ? ssid : "");
    snprintf(c->wifi_pass, sizeof(c->wifi_pass), "%.64s", pass ? pass : "");
    config_save();
}

void config_wifi_clear(void)
{
    netlab_config_t *c = config_get();
    c->wifi_ssid[0] = 0;
    c->wifi_pass[0] = 0;
    config_save();
}

bool config_ble_fav_has(const uint8_t addr[6], uint8_t addr_type)
{
    netlab_config_t *c = config_get();
    for (int i = 0; i < c->ble_fav_count; i++) {
        if (c->ble_fav[i][6] == addr_type && memcmp(c->ble_fav[i], addr, 6) == 0) {
            return true;
        }
    }
    return false;
}

bool config_ble_fav_toggle(const uint8_t addr[6], uint8_t addr_type)
{
    netlab_config_t *c = config_get();
    for (int i = 0; i < c->ble_fav_count; i++) {
        if (c->ble_fav[i][6] == addr_type && memcmp(c->ble_fav[i], addr, 6) == 0) {
            for (int k = i; k < c->ble_fav_count - 1; k++) {
                memcpy(c->ble_fav[k], c->ble_fav[k + 1], 7);
            }
            c->ble_fav_count--;
            config_save();
            return false;
        }
    }
    if (c->ble_fav_count < NETLAB_MAX_BLE_FAV) {
        memcpy(c->ble_fav[c->ble_fav_count], addr, 6);
        c->ble_fav[c->ble_fav_count][6] = addr_type;
        c->ble_fav_count++;
        config_save();
        return true;
    }
    return false;
}

int config_ble_fav_count(void)
{
    return config_get()->ble_fav_count;
}
