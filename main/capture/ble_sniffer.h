/*
 * P4 NETLAB - 蓝牙抓包与分析接口
 * 文件: ble_sniffer.h
 *
 * 声明 BLE 广播扫描、设备表、GATT 服务/特征浏览、GATT 通知/读取数据抓包及收藏状态接口。
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "sniffer_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define BLE_MAX_DEVS 64
#define BLE_MAX_UUIDS 4

typedef struct {
    bool used;
    uint8_t addr[6];
    uint8_t addr_type;
    uint8_t evt_type;
    int8_t rssi;
    uint32_t count;
    uint32_t first_ms;
    uint32_t last_ms;
    uint16_t len;
    char name[32];
    bool name_valid;
    bool flags_valid;
    uint8_t flags;
    bool tx_power_valid;
    int8_t tx_power;
    bool mfr_valid;
    uint16_t mfr_id;
    uint8_t mfr_len;
    uint8_t mfr_data[8];
    uint8_t uuid_count;
    uint16_t uuids[BLE_MAX_UUIDS];
} ble_dev_t;

typedef struct {
    bool inited;
    bool running;
    bool synced;
    bool scan_active;
    bool passive_mode;
    uint32_t adv_total;
    uint32_t adv_bytes;
    uint32_t drops;
    uint32_t c_adv_ind;
    uint32_t c_adv_direct;
    uint32_t c_adv_scan;
    uint32_t c_adv_nonconn;
    uint32_t c_scan_rsp;
    uint32_t c_other;
    uint32_t devices_count;
    char last_err[48];
    char gatt_state[48];
    bool gatt_busy;
    bool gatt_connected;
} ble_info_t;

void ble_sniffer_prepare(void);
esp_err_t ble_sniffer_preinit(void);
esp_err_t ble_sniffer_start(void);
void ble_sniffer_stop(void);
void ble_sniffer_get_status(sniffer_status_t *st);
void ble_sniffer_get_info(ble_info_t *out);

void ble_sniffer_toggle_scan_mode(void);
bool ble_sniffer_passive_mode(void);
int ble_sniffer_get_devices(ble_dev_t *out, int max);
void ble_sniffer_clear_devices(void);

esp_err_t ble_sniffer_gatt_connect(const uint8_t addr[6], uint8_t addr_type);
void ble_sniffer_gatt_disconnect(void);
void ble_sniffer_gatt_get_text(char *buf, size_t sz);


#define BLE_MAX_CAPTURES 32
typedef struct {
    bool used;
    uint32_t id;
    uint32_t ts_ms;
    uint8_t addr[6];
    uint8_t addr_type;
    uint8_t evt_type;
    int8_t rssi;
    uint16_t len;
    bool name_valid;
    char name[32];
    bool mfr_valid;
    uint16_t mfr_id;
} ble_capture_t;

int ble_sniffer_get_captures(ble_capture_t *out, int max);
void ble_sniffer_clear_captures(void);
uint32_t ble_sniffer_capture_count(void);


#define BLE_MAX_DATA_PKTS 32
#define BLE_DATA_CAPLEN 32
typedef struct {
    bool used;
    uint32_t id;
    uint32_t ts_ms;
    uint8_t dir; /* 0 notify, 1 read, 2 write, 3 indication */
    uint16_t attr_handle;
    uint16_t len;
    uint8_t data[BLE_DATA_CAPLEN];
} ble_data_pkt_t;

int ble_sniffer_get_data_pkts(ble_data_pkt_t *out, int max);
void ble_sniffer_clear_data_pkts(void);
bool ble_sniffer_format_data_detail(uint32_t id, char *buf, size_t sz);
uint32_t ble_sniffer_data_count(void);

#ifdef __cplusplus
}
#endif
