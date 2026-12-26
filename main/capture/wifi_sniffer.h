/*
 * P4 NETLAB - Wi-Fi 抓包与分析接口
 * 文件: wifi_sniffer.h
 *
 * 声明 Wi-Fi 扫描、STA 连接、STA 数据包抓包、STA ARP 扫描、AP/捕获记录与信息查询接口。
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "sniffer_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define WIFI_MAX_APS 64
#define WIFI_MAX_ARP_HOSTS 64

typedef struct {
    bool used;
    uint8_t bssid[6];
    char ssid[33];
    uint8_t channel;
    int8_t rssi;
    uint8_t authmode;
    uint8_t pairwise_cipher;
    uint8_t group_cipher;
    uint8_t phy_mask; /* bit0 11b, bit1 11g, bit2 11n, bit3 LR, bit4 11ax */
    uint8_t wps;
    uint32_t seen;
    uint32_t first_ms;
    uint32_t last_ms;
} wifi_ap_t;

typedef struct {
    bool inited;
    bool scanning;
    bool scan_active_mode;
    int channel_mode;
    int cur_ch;
    uint32_t scans;
    uint32_t sightings;
    uint32_t drops;
    int ap_count;
    bool sta_netif_ready;
    bool sta_connecting;
    bool sta_connected;
    bool sta_got_ip;
    char sta_state[40];
    char sta_ssid[33];
    char sta_ip[16];
    char sta_gw[16];
    char sta_mask[16];
    int8_t sta_rssi;
    uint8_t sta_channel;
    uint8_t sta_bssid[6];
    char last_err[48];
} wifi_info_t;

void wifi_sniffer_prepare(void);
esp_err_t wifi_sniffer_preinit(void);
esp_err_t wifi_sniffer_start(void);
void wifi_sniffer_stop(void);
void wifi_sniffer_get_status(sniffer_status_t *st);
void wifi_sniffer_get_info(wifi_info_t *out);

void wifi_sniffer_next_channel(void);
int wifi_sniffer_channel_mode(void);
int wifi_sniffer_scan_channel(void);
const char *wifi_sniffer_channel_str(void);
void wifi_sniffer_toggle_scan_mode(void);
bool wifi_sniffer_scan_mode_active(void);

int wifi_sniffer_get_aps(wifi_ap_t *out, int max);
void wifi_sniffer_clear_aps(void);

esp_err_t wifi_sniffer_connect(const char *ssid, const char *pass);
void wifi_sniffer_disconnect(void);


typedef struct {
    bool used;
    uint8_t ip[4];
    uint8_t mac[6];
    bool is_gateway;
    uint32_t count;
    uint32_t first_ms;
    uint32_t last_ms;
} wifi_arp_host_t;

void wifi_sniffer_arp_trigger(void);
void wifi_sniffer_arp_set_auto(bool en);
bool wifi_sniffer_arp_auto(void);
uint32_t wifi_sniffer_arp_sweeps(void);
int wifi_sniffer_get_arp_hosts(wifi_arp_host_t *out, int max);
void wifi_sniffer_clear_arp_hosts(void);


#define WIFI_MAX_CAPTURES 32
typedef struct {
    bool used;
    uint32_t id;
    uint32_t ts_ms;
    uint8_t bssid[6];
    char ssid[33];
    uint8_t channel;
    int8_t rssi;
    uint8_t authmode;
    uint8_t cipher;
    uint8_t wps;
    uint8_t hidden;
    uint16_t len;
} wifi_capture_t;

void wifi_sniffer_clear_captures(void);
int wifi_sniffer_get_captures(wifi_capture_t *out, int max);
uint32_t wifi_sniffer_capture_count(void);


#define WIFI_MAX_DATA_PKTS 48
#define WIFI_DATA_CAPLEN 128
typedef struct {
    bool used;
    uint32_t id;
    uint32_t ts_ms;
    uint8_t dir; /* 0 RX, 1 TX */
    uint16_t len;
    uint8_t flags;
    uint8_t caplen;
    uint8_t data[WIFI_DATA_CAPLEN];
    char summary[96];
} wifi_data_pkt_t;

void wifi_sniffer_data_start(void);
void wifi_sniffer_data_stop(void);
bool wifi_sniffer_data_running(void);
void wifi_sniffer_clear_data_pkts(void);
int wifi_sniffer_get_data_pkts(wifi_data_pkt_t *out, int max);
bool wifi_sniffer_format_data_detail(uint32_t id, char *buf, size_t sz);
uint32_t wifi_sniffer_data_count(void);
uint32_t wifi_sniffer_data_bytes(void);
uint32_t wifi_sniffer_data_drops(void);

#ifdef __cplusplus
}
#endif
