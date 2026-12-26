/*
 * P4 NETLAB - 抓包公共接口
 * 文件: sniffer_common.h
 *
 * 定义抓包接口枚举、事件/状态结构与命令队列接口，供以太网/Wi-Fi/蓝牙/USB 模块和 UI 共用。
 */

#pragma once

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    SNIFFER_IFACE_ETH = 0,
    SNIFFER_IFACE_WIFI,
    SNIFFER_IFACE_BLE,
    SNIFFER_IFACE_USB,
    SNIFFER_IFACE_COUNT
} sniffer_iface_t;

typedef enum {
    SNIFFER_CMD_START = 0,
    SNIFFER_CMD_STOP,
    SNIFFER_CMD_WIFI_NEXT_CH,
    SNIFFER_CMD_ETH_PCAP_TOGGLE,
    SNIFFER_CMD_ETH_ARP_TOGGLE,
    SNIFFER_CMD_ETH_ARP_SCAN,
    SNIFFER_CMD_WIFI_CONNECT,
    SNIFFER_CMD_WIFI_DISCONNECT,
    SNIFFER_CMD_BLE_GATT_CONNECT,
    SNIFFER_CMD_BLE_GATT_DISCONNECT,
} sniffer_cmd_t;

/* Event kinds used by UI */
#define SNIFFER_KIND_STATUS 0xFE

typedef struct {
    uint32_t ts_ms;
    uint16_t len;
    uint8_t iface;
    uint8_t kind;
    int16_t rssi;
    uint8_t channel;
    uint8_t addr[6];
    char text[88];
} sniffer_event_t;

typedef struct {
    bool initialized;
    bool running;
    bool link_up;
    uint32_t packets;
    uint32_t bytes;
    uint32_t drops;
    char state[40];
    char info[72];
} sniffer_status_t;

void sniffer_common_init(void);
bool sniffer_emit(const sniffer_event_t *ev);
bool sniffer_emit_line(uint8_t iface, uint8_t kind, uint16_t len, int16_t rssi,
                       uint8_t channel, const uint8_t addr[6], const char *fmt, ...)
    __attribute__((format(printf, 7, 8)));
bool sniffer_poll_event(sniffer_event_t *ev);
void sniffer_submit_cmd(sniffer_iface_t iface, sniffer_cmd_t cmd);
void sniffer_submit_wifi_connect(const char *ssid, const char *pass);
void sniffer_submit_wifi_disconnect(void);
void sniffer_submit_ble_connect(const uint8_t addr[6], uint8_t addr_type);
void sniffer_submit_ble_disconnect(void);
const char *sniffer_iface_name(sniffer_iface_t iface);
const char *sniffer_iface_tag(sniffer_iface_t iface);
void sniffer_get_status(sniffer_iface_t iface, sniffer_status_t *st);

#ifdef __cplusplus
}
#endif
