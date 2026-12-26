/*
 * P4 NETLAB - 以太网抓包接口
 * 文件: eth_sniffer.h
 *
 * 声明以太网抓包、过滤、ARP 主机扫描、PCAP 录制、帧缓存与网络配置接口及数据结构。
 */

#pragma once

#include <stdbool.h>
#include <stdint.h>
#include "sniffer_common.h"

#ifdef __cplusplus
extern "C" {
#endif

#define ETH_MAX_HOSTS 64
#define ETH_FRAME_RING 32

typedef enum {
    ETH_FILTER_ALL = 0,
    ETH_FILTER_ARP,
    ETH_FILTER_IPV4,
    ETH_FILTER_IPV6,
    ETH_FILTER_TCP,
    ETH_FILTER_UDP,
    ETH_FILTER_ICMP,
    ETH_FILTER_DNS,
    ETH_FILTER_COUNT
} eth_filter_t;

typedef struct {
    bool used;
    uint8_t ip[4];
    uint8_t mac[6];
    uint8_t other_mac[6];
    bool conflict;
    bool is_gateway;
    uint32_t count;
    uint32_t first_ms;
    uint32_t last_ms;
} eth_host_t;

typedef struct {
    uint32_t id;
    uint32_t ts_ms;
    uint16_t len;
    uint8_t flags;
    uint16_t ethertype;
    uint16_t vlan;
    uint8_t src_mac[6];
    uint8_t dst_mac[6];
    uint8_t src_ip[4];
    uint8_t dst_ip[4];
    uint8_t ip_proto;
    uint16_t sport;
    uint16_t dport;
    char summary[96];
} eth_frame_t;

typedef struct {
    bool inited;
    bool link_up;
    bool ip_valid;
    bool running;
    bool arp_running;
    bool pcap_recording;
    bool eth_use_dhcp;
    uint32_t pcap_frames;
    uint32_t pcap_bytes;
    char pcap_path[64];
    char ip[16];
    char netmask[16];
    char gw[16];
    char mac[20];
    eth_filter_t filter;
    uint32_t packets;
    uint32_t bytes;
    uint32_t drops;
    uint32_t c_arp;
    uint32_t c_ipv4;
    uint32_t c_ipv6;
    uint32_t c_tcp;
    uint32_t c_udp;
    uint32_t c_icmp;
    uint32_t c_dns;
    uint32_t c_other;
    uint32_t arp_alerts;
    uint32_t sweeps;
    int hosts_count;
    char last_err[48];
} eth_info_t;

void eth_sniffer_prepare(void);
esp_err_t eth_sniffer_init(void);
esp_err_t eth_sniffer_start(void);
void eth_sniffer_stop(void);
void eth_sniffer_get_status(sniffer_status_t *st);
void eth_sniffer_get_info(eth_info_t *out);

void eth_sniffer_next_filter(void);
void eth_sniffer_set_filter(eth_filter_t f);
eth_filter_t eth_sniffer_get_filter(void);
const char *eth_sniffer_filter_str(void);

bool eth_sniffer_pcap_start(void);
void eth_sniffer_pcap_stop(void);

esp_err_t eth_sniffer_arp_start(void);
void eth_sniffer_arp_stop(void);
void eth_sniffer_arp_trigger(void);

int eth_sniffer_get_hosts(eth_host_t *out, int max);
void eth_sniffer_clear_hosts(void);
void eth_sniffer_reset_stats(void);

int eth_sniffer_get_frames(eth_frame_t *out, int max);
bool eth_sniffer_format_frame_detail(uint32_t id, char *buf, size_t sz);
void eth_sniffer_clear_frames(void);
bool eth_sniffer_get_host_packets(const uint8_t ip[4], const uint8_t mac[6],
                                  char *buf, size_t sz);
esp_err_t eth_sniffer_apply_net_config(bool use_dhcp, const char *ip,
                                       const char *mask, const char *gw);

#ifdef __cplusplus
}
#endif
