/*
 * P4 NETLAB - USB 抓包接口
 * 文件: usb_sniffer.h
 *
 * 声明 USB Host 抓包、设备枚举列表、传输记录查询与状态接口。
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "sniffer_common.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    bool used;
    uint8_t addr;
    uint16_t vid;
    uint16_t pid;
    uint8_t dev_class;
    uint8_t speed;
    char product[36];
    char manufacturer[28];
    char serial[24];
    int n_interfaces;
    int n_in_eps;
    int n_claimed;
    char iface_desc[150];
} usb_dev_info_t;

typedef struct {
    bool inited;
    bool running;
    uint32_t packets;
    uint32_t bytes;
    uint32_t drops;
    int dev_count;
    char last_err[48];
} usb_info_t;

esp_err_t usb_sniffer_enumerate(void);
esp_err_t usb_sniffer_start(void);
void usb_sniffer_stop(void);
void usb_sniffer_get_status(sniffer_status_t *st);
void usb_sniffer_get_info(usb_info_t *out);
int usb_sniffer_get_devices(usb_dev_info_t *out, int max);


#define USB_MAX_CAPTURES 32
typedef struct {
    bool used;
    uint32_t id;
    uint32_t ts_ms;
    uint8_t dev_addr;
    uint16_t vid;
    uint16_t pid;
    uint8_t ep_addr;
    uint16_t len;
    uint8_t data[24];
    uint8_t data_len;
} usb_capture_t;

int usb_sniffer_get_captures(usb_capture_t *out, int max);
void usb_sniffer_clear_captures(void);
uint32_t usb_sniffer_capture_count(void);

#ifdef __cplusplus
}
#endif
