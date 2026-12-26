/*
 * P4 NETLAB - 抓包公共调度
 * 文件: sniffer_common.c
 *
 * 创建并处理抓包命令队列与事件队列，负责接口名称、命令分发及统一状态查询。
 */

#include "sniffer_common.h"
#include "eth_sniffer.h"
#include "wifi_sniffer.h"
#include "ble_sniffer.h"
#include "usb_sniffer.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "esp_timer.h"
#include "esp_log.h"

static const char *TAG = "sniffer";

#define EVENT_QUEUE_LEN 64
#define CMD_QUEUE_LEN   8

typedef struct {
    uint8_t iface;
    uint8_t cmd;
    uint8_t addr[6];
    uint8_t addr_type;
    char a[33];
    char b[65];
} sniffer_cmd_item_t;

static QueueHandle_t s_event_q;
static QueueHandle_t s_cmd_q;
static TaskHandle_t s_cmd_task;

static const char *s_iface_names[SNIFFER_IFACE_COUNT] = {
    "ETHERNET", "WI-FI (ESP32-C6)", "BLUETOOTH LE (ESP32-C6)", "USB HOST"
};

static const char *s_iface_tags[SNIFFER_IFACE_COUNT] = {
    "EMAC", "WIFI", "BLE", "USB"
};

const char *sniffer_iface_name(sniffer_iface_t iface)
{
    return (iface < SNIFFER_IFACE_COUNT) ? s_iface_names[iface] : "UNKNOWN";
}

const char *sniffer_iface_tag(sniffer_iface_t iface)
{
    return (iface < SNIFFER_IFACE_COUNT) ? s_iface_tags[iface] : "?";
}

bool sniffer_emit(const sniffer_event_t *ev)
{
    if (s_event_q == NULL || ev == NULL) {
        return false;
    }
    if (xQueueSend(s_event_q, ev, 0) != pdTRUE) {
        return false;
    }
    return true;
}

bool sniffer_emit_line(uint8_t iface, uint8_t kind, uint16_t len, int16_t rssi,
                       uint8_t channel, const uint8_t addr[6], const char *fmt, ...)
{
    sniffer_event_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.ts_ms = (uint32_t)(esp_timer_get_time() / 1000);
    ev.iface = iface;
    ev.kind = kind;
    ev.len = len;
    ev.rssi = rssi;
    ev.channel = channel;
    if (addr) {
        memcpy(ev.addr, addr, 6);
    }
    if (fmt) {
        va_list args;
        va_start(args, fmt);
        vsnprintf(ev.text, sizeof(ev.text), fmt, args);
        va_end(args);
    }
    return sniffer_emit(&ev);
}

bool sniffer_poll_event(sniffer_event_t *ev)
{
    if (s_event_q == NULL || ev == NULL) {
        return false;
    }
    return xQueueReceive(s_event_q, ev, 0) == pdTRUE;
}

void sniffer_submit_cmd(sniffer_iface_t iface, sniffer_cmd_t cmd)
{
    if (s_cmd_q == NULL) {
        return;
    }
    sniffer_cmd_item_t item;
    memset(&item, 0, sizeof(item));
    item.iface = (uint8_t)iface;
    item.cmd = (uint8_t)cmd;
    if (xQueueSend(s_cmd_q, &item, 0) != pdTRUE) {
        ESP_LOGW(TAG, "command queue full");
    }
}

void sniffer_submit_wifi_connect(const char *ssid, const char *pass)
{
    if (s_cmd_q == NULL) {
        return;
    }
    sniffer_cmd_item_t item;
    memset(&item, 0, sizeof(item));
    item.iface = SNIFFER_IFACE_WIFI;
    item.cmd = SNIFFER_CMD_WIFI_CONNECT;
    if (ssid) {
        snprintf(item.a, sizeof(item.a), "%.32s", ssid);
    }
    if (pass) {
        snprintf(item.b, sizeof(item.b), "%.64s", pass);
    }
    if (xQueueSend(s_cmd_q, &item, 0) != pdTRUE) {
        ESP_LOGW(TAG, "command queue full");
    }
}

void sniffer_submit_wifi_disconnect(void)
{
    sniffer_submit_cmd(SNIFFER_IFACE_WIFI, SNIFFER_CMD_WIFI_DISCONNECT);
}

void sniffer_submit_ble_connect(const uint8_t addr[6], uint8_t addr_type)
{
    if (s_cmd_q == NULL || addr == NULL) {
        return;
    }
    sniffer_cmd_item_t item;
    memset(&item, 0, sizeof(item));
    item.iface = SNIFFER_IFACE_BLE;
    item.cmd = SNIFFER_CMD_BLE_GATT_CONNECT;
    memcpy(item.addr, addr, 6);
    item.addr_type = addr_type;
    if (xQueueSend(s_cmd_q, &item, 0) != pdTRUE) {
        ESP_LOGW(TAG, "command queue full");
    }
}

void sniffer_submit_ble_disconnect(void)
{
    sniffer_submit_cmd(SNIFFER_IFACE_BLE, SNIFFER_CMD_BLE_GATT_DISCONNECT);
}

static void sniffer_cmd_task(void *arg)
{
    (void)arg;
    sniffer_cmd_item_t item;
    while (1) {
        if (xQueueReceive(s_cmd_q, &item, portMAX_DELAY) != pdTRUE) {
            continue;
        }
        if (item.iface >= SNIFFER_IFACE_COUNT) {
            continue;
        }
        switch (item.cmd) {
        case SNIFFER_CMD_START:
            switch (item.iface) {
            case SNIFFER_IFACE_ETH:
                eth_sniffer_start();
                break;
            case SNIFFER_IFACE_WIFI:
                wifi_sniffer_start();
                break;
            case SNIFFER_IFACE_BLE:
                ble_sniffer_start();
                break;
            case SNIFFER_IFACE_USB:
                usb_sniffer_start();
                break;
            default:
                break;
            }
            break;
        case SNIFFER_CMD_STOP:
            switch (item.iface) {
            case SNIFFER_IFACE_ETH:
                eth_sniffer_stop();
                break;
            case SNIFFER_IFACE_WIFI:
                wifi_sniffer_stop();
                break;
            case SNIFFER_IFACE_BLE:
                ble_sniffer_stop();
                break;
            case SNIFFER_IFACE_USB:
                usb_sniffer_stop();
                break;
            default:
                break;
            }
            break;
        case SNIFFER_CMD_WIFI_NEXT_CH:
            wifi_sniffer_next_channel();
            break;
        case SNIFFER_CMD_ETH_PCAP_TOGGLE: {
            eth_info_t info;
            eth_sniffer_get_info(&info);
            if (info.pcap_recording) {
                eth_sniffer_pcap_stop();
            } else {
                eth_sniffer_pcap_start();
            }
            break;
        }
        case SNIFFER_CMD_ETH_ARP_TOGGLE: {
            eth_info_t info;
            eth_sniffer_get_info(&info);
            if (info.arp_running) {
                eth_sniffer_arp_stop();
            } else {
                eth_sniffer_arp_start();
            }
            break;
        }
        case SNIFFER_CMD_ETH_ARP_SCAN:
            eth_sniffer_arp_trigger();
            break;
        case SNIFFER_CMD_WIFI_CONNECT:
            wifi_sniffer_connect(item.a, item.b);
            break;
        case SNIFFER_CMD_WIFI_DISCONNECT:
            wifi_sniffer_disconnect();
            break;
        case SNIFFER_CMD_BLE_GATT_CONNECT:
            ble_sniffer_gatt_connect(item.addr, item.addr_type);
            break;
        case SNIFFER_CMD_BLE_GATT_DISCONNECT:
            ble_sniffer_gatt_disconnect();
            break;
        default:
            break;
        }
    }
}

void sniffer_get_status(sniffer_iface_t iface, sniffer_status_t *st)
{
    if (st == NULL) {
        return;
    }
    memset(st, 0, sizeof(*st));
    switch (iface) {
    case SNIFFER_IFACE_ETH:
        eth_sniffer_get_status(st);
        break;
    case SNIFFER_IFACE_WIFI:
        wifi_sniffer_get_status(st);
        break;
    case SNIFFER_IFACE_BLE:
        ble_sniffer_get_status(st);
        break;
    case SNIFFER_IFACE_USB:
        usb_sniffer_get_status(st);
        break;
    default:
        break;
    }
}

void sniffer_common_init(void)
{
    if (s_event_q != NULL) {
        return;
    }
    s_event_q = xQueueCreate(EVENT_QUEUE_LEN, sizeof(sniffer_event_t));
    s_cmd_q = xQueueCreate(CMD_QUEUE_LEN, sizeof(sniffer_cmd_item_t));
    configASSERT(s_event_q != NULL);
    configASSERT(s_cmd_q != NULL);
    BaseType_t ok = xTaskCreatePinnedToCore(sniffer_cmd_task, "sniff_cmd", 4096,
                                            NULL, 3, &s_cmd_task, 0);
    configASSERT(ok == pdPASS);
}
