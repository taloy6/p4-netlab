/*
 * P4 NETLAB - 以太网抓包实现
 * 文件: eth_sniffer.c
 *
 * 驱动 ESP32-P4 EMAC 混杂模式收包，完成帧分类/过滤/环形缓存/详情解析、ARP 主机学习与扫描告警、PCAP 录制和以太网 IP 配置。
 */

#include "eth_sniffer.h"
#include "storage.h"
#include "alerts.h"
#include "oui.h"
#include "net_utils.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdarg.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "freertos/queue.h"
#include "esp_log.h"
#include "esp_event.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "esp_eth.h"
#include "esp_eth_mac_esp.h"
#include "esp_eth_phy.h"
#include "esp_eth_netif_glue.h"
#include "esp_netif.h"

static const char *TAG = "eth_sniffer";

#define ETH_PHY_RESET_GPIO 51
#define ETH_ARP_SWEEP_PERIOD_MS 5000
#define ETH_ARP_MAX_SWEEP 512
#define ETH_PCAP_QUEUE_LEN 48
#define ETH_FRAME_MAX 1600

typedef enum {
    PF_ARP = 0x01,
    PF_IPV4 = 0x02,
    PF_IPV6 = 0x04,
    PF_TCP = 0x08,
    PF_UDP = 0x10,
    PF_ICMP = 0x20,
    PF_DNS = 0x40,
} proto_flag_t;

typedef struct {
    uint8_t flags;
    uint16_t ethertype;
    uint32_t l3_off;
    uint16_t vlan;
} frame_cls_t;

typedef struct {
    uint8_t type;
    uint8_t *data;
    uint16_t len;
    uint32_t sec;
    uint32_t usec;
} pcap_item_t;

typedef struct {
    bool used;
    eth_frame_t f;
    uint16_t raw_len;
} frame_slot_t;

static esp_eth_handle_t s_eth = NULL;
static esp_netif_t *s_netif = NULL;
static esp_eth_netif_glue_handle_t s_glue = NULL;
static bool s_inited = false;
static SemaphoreHandle_t s_init_mutex = NULL;
static volatile bool s_running = false;
static volatile bool s_link_up = false;
static volatile bool s_ip_valid = false;
static volatile bool s_arp_running = false;
static volatile bool s_arp_force = false;
static volatile bool s_pcap_recording = false;
static volatile bool s_eth_use_dhcp = true;
static volatile eth_filter_t s_filter = ETH_FILTER_ALL;
static uint32_t s_last_sweep_ms = 0;
static volatile uint32_t s_sweeps = 0;

static uint8_t s_mac_bytes[6];
static char s_mac[20] = "--";
static char s_ip[16] = "-";
static char s_mask[16] = "-";
static char s_gw[16] = "-";
static uint8_t s_ip_bytes[4];
static uint8_t s_mask_bytes[4];
static uint8_t s_gw_bytes[4];
static char s_last_err[48] = "";
static uint8_t *s_arp_frame = NULL;

static volatile uint32_t s_packets = 0;
static volatile uint32_t s_bytes = 0;
static volatile uint32_t s_drops = 0;
static volatile uint32_t s_c_arp = 0, s_c_ipv4 = 0, s_c_ipv6 = 0, s_c_tcp = 0, s_c_udp = 0;
static volatile uint32_t s_c_icmp = 0, s_c_dns = 0, s_c_other = 0;
static volatile uint32_t s_arp_alerts = 0;

static eth_host_t s_hosts[ETH_MAX_HOSTS];
static volatile int s_hosts_count = 0;
static SemaphoreHandle_t s_host_mutex = NULL;

static frame_slot_t s_frames[ETH_FRAME_RING];
static uint8_t *s_raw_ring = NULL;
static uint8_t s_detail_raw[ETH_FRAME_MAX];
static int s_frames_head = 0;
static int s_frames_count = 0;
static uint32_t s_frame_seq = 0;
static SemaphoreHandle_t s_frame_mutex = NULL;

static FILE *s_pcap_fp = NULL;
static volatile uint32_t s_pcap_frames = 0;
static volatile uint32_t s_pcap_bytes = 0;
static char s_pcap_path[64] = "";
static QueueHandle_t s_pcap_q = NULL;
static SemaphoreHandle_t s_pcap_mutex = NULL;
static SemaphoreHandle_t s_pcap_done = NULL;

static uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

static void fmt_ip(const uint8_t *p, char *out, size_t n)
{
    snprintf(out, n, "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
}

static const char *eth_type_name(uint16_t et)
{
    switch (et) {
    case 0x0800: return "IPv4";
    case 0x0806: return "ARP";
    case 0x86DD: return "IPv6";
    case 0x8100: return "VLAN";
    case 0x88CC: return "LLDP";
    case 0x8847: return "MPLS";
    case 0x8863: return "PPPoE-D";
    case 0x8864: return "PPPoE-S";
    default: return NULL;
    }
}

static frame_cls_t classify_frame(const uint8_t *buf, uint32_t len, uint32_t *l3_off_out)
{
    frame_cls_t c;
    memset(&c, 0, sizeof(c));
    if (len < 14) {
        return c;
    }
    uint16_t et = ((uint16_t)buf[12] << 8) | buf[13];
    uint32_t off = 14;
    if ((et == 0x8100 || et == 0x88a8) && len >= 18) {
        c.vlan = (uint16_t)((((uint16_t)buf[14] << 8) | buf[15]) & 0x0FFF);
        et = ((uint16_t)buf[16] << 8) | buf[17];
        off = 18;
    }
    c.ethertype = et;
    c.l3_off = off;
    if (l3_off_out) {
        *l3_off_out = off;
    }

    if (et == 0x0806 && len >= off + 28) {
        c.flags |= PF_ARP;
    } else if (et == 0x0800 && len >= off + 20) {
        c.flags |= PF_IPV4;
        const uint8_t *ip = buf + off;
        uint8_t ihl = (uint8_t)((ip[0] & 0x0F) * 4);
        uint8_t proto = ip[9];
        if (proto == 6) {
            c.flags |= PF_TCP;
        } else if (proto == 17) {
            c.flags |= PF_UDP;
        } else if (proto == 1) {
            c.flags |= PF_ICMP;
        }
        if ((proto == 6 || proto == 17) && ihl >= 20 && len >= off + ihl + 4) {
            uint16_t sp = ((uint16_t)ip[ihl] << 8) | ip[ihl + 1];
            uint16_t dp = ((uint16_t)ip[ihl + 2] << 8) | ip[ihl + 3];
            if (sp == 53 || dp == 53) {
                c.flags |= PF_DNS;
            }
        }
    } else if (et == 0x86DD && len >= off + 40) {
        c.flags |= PF_IPV6;
        uint8_t nh = buf[off + 6];
        if (nh == 6) {
            c.flags |= PF_TCP;
        } else if (nh == 17) {
            c.flags |= PF_UDP;
        } else if (nh == 58) {
            c.flags |= PF_ICMP;
        }
    }
    return c;
}

static bool filter_match(eth_filter_t f, uint8_t flags)
{
    switch (f) {
    case ETH_FILTER_ALL: return true;
    case ETH_FILTER_ARP: return (flags & PF_ARP) != 0;
    case ETH_FILTER_IPV4: return (flags & PF_IPV4) != 0;
    case ETH_FILTER_IPV6: return (flags & PF_IPV6) != 0;
    case ETH_FILTER_TCP: return (flags & PF_TCP) != 0;
    case ETH_FILTER_UDP: return (flags & PF_UDP) != 0;
    case ETH_FILTER_ICMP: return (flags & PF_ICMP) != 0;
    case ETH_FILTER_DNS: return (flags & PF_DNS) != 0;
    default: return true;
    }
}

static void format_summary(const uint8_t *buf, uint32_t len, const frame_cls_t *c,
                           char *out, size_t out_sz)
{
    out[0] = 0;
    if (len < 14) {
        snprintf(out, out_sz, "短帧 %u 字节", (unsigned)len);
        return;
    }
    size_t off = c->l3_off;
    const char *et_name = eth_type_name(c->ethertype);
    char prefix[24];
    if (c->vlan) {
        snprintf(prefix, sizeof(prefix), "V%u ", (unsigned)c->vlan);
    } else {
        prefix[0] = 0;
    }

    if ((c->flags & PF_ARP) && len >= off + 28) {
        const uint8_t *arp = buf + off;
        uint16_t op = ((uint16_t)arp[6] << 8) | arp[7];
        char spa[16], tpa[16];
        fmt_ip(arp + 14, spa, sizeof(spa));
        fmt_ip(arp + 24, tpa, sizeof(tpa));
        if (op == 1) {
            snprintf(out, out_sz, "%sARP 询问 %s 来自 %s", prefix, tpa, spa);
        } else if (op == 2) {
            snprintf(out, out_sz, "%sARP 应答 %s 位于 %02x:%02x:%02x:%02x:%02x:%02x",
                     prefix, spa, arp[8], arp[9], arp[10], arp[11], arp[12], arp[13]);
        } else {
            snprintf(out, out_sz, "%sARP 操作=%u", prefix, op);
        }
    } else if ((c->flags & PF_IPV4) && len >= off + 20) {
        const uint8_t *ip = buf + off;
        uint8_t ihl = (uint8_t)((ip[0] & 0x0F) * 4);
        uint8_t proto = ip[9];
        char src[16], dst[16];
        fmt_ip(ip + 12, src, sizeof(src));
        fmt_ip(ip + 16, dst, sizeof(dst));
        if ((proto == 6 || proto == 17) && ihl >= 20 && len >= off + ihl + 4) {
            uint16_t sp = ((uint16_t)ip[ihl] << 8) | ip[ihl + 1];
            uint16_t dp = ((uint16_t)ip[ihl + 2] << 8) | ip[ihl + 3];
            snprintf(out, out_sz, "%s%s %s:%u > %s:%u",
                     prefix, (proto == 6) ? "TCP" : "UDP", src, sp, dst, dp);
        } else if (proto == 1) {
            snprintf(out, out_sz, "%sICMP %s -> %s", prefix, src, dst);
        } else {
            snprintf(out, out_sz, "%sIPv4 %s -> %s 协议 %u", prefix, src, dst, proto);
        }
    } else if ((c->flags & PF_IPV6) && len >= off + 40) {
        const uint8_t *ip6 = buf + off;
        uint8_t nh = ip6[6];
        snprintf(out, out_sz, "%sIPv6 %02x%02x:%02x%02x.. -> %02x%02x:%02x%02x.. 下一头 %u",
                 prefix, ip6[8], ip6[9], ip6[10], ip6[11],
                 ip6[24], ip6[25], ip6[26], ip6[27], nh);
    } else if (et_name) {
        snprintf(out, out_sz, "%s%s", prefix, et_name);
    } else {
        snprintf(out, out_sz, "%s以太类型 0x%04x", prefix, c->ethertype);
    }
}

static void decode_fields(const uint8_t *buf, uint32_t len, const frame_cls_t *c, eth_frame_t *f)
{
    memset(f, 0, sizeof(*f));
    f->len = (uint16_t)len;
    f->flags = c->flags;
    f->ethertype = c->ethertype;
    f->vlan = c->vlan;
    if (len >= 14) {
        memcpy(f->dst_mac, buf, 6);
        memcpy(f->src_mac, buf + 6, 6);
    }
    size_t off = c->l3_off;
    if ((c->flags & PF_ARP) && len >= off + 28) {
        const uint8_t *arp = buf + off;
        memcpy(f->src_mac, arp + 8, 6);
        memcpy(f->src_ip, arp + 14, 4);
        memcpy(f->dst_ip, arp + 24, 4);
        f->ip_proto = 0;
    } else if ((c->flags & PF_IPV4) && len >= off + 20) {
        const uint8_t *ip = buf + off;
        uint8_t ihl = (uint8_t)((ip[0] & 0x0F) * 4);
        f->ip_proto = ip[9];
        memcpy(f->src_ip, ip + 12, 4);
        memcpy(f->dst_ip, ip + 16, 4);
        if ((ip[9] == 6 || ip[9] == 17) && ihl >= 20 && len >= off + ihl + 4) {
            f->sport = (uint16_t)(((uint16_t)ip[ihl] << 8) | ip[ihl + 1]);
            f->dport = (uint16_t)(((uint16_t)ip[ihl + 2] << 8) | ip[ihl + 3]);
        }
    }
}

static void eth_host_update(const uint8_t ip[4], const uint8_t mac[6])
{
    if (s_host_mutex == NULL) {
        return;
    }
    uint32_t now = now_ms();
    char ipstr[16], macstr1[18], oui[32];
    fmt_ip(ip, ipstr, sizeof(ipstr));
    net_format_mac(mac, macstr1, sizeof(macstr1), false);
    oui_lookup(mac, oui, sizeof(oui));

    xSemaphoreTake(s_host_mutex, portMAX_DELAY);
    bool is_gw = (s_ip_valid && memcmp(ip, s_gw_bytes, 4) == 0);
    int idx = -1;
    for (int i = 0; i < ETH_MAX_HOSTS; i++) {
        if (s_hosts[i].used && memcmp(s_hosts[i].ip, ip, 4) == 0) {
            idx = i;
            break;
        }
    }
    int alert_kind = 0;
    char alert_msg[96];
    alert_msg[0] = 0;

    if (idx >= 0) {
        eth_host_t *h = &s_hosts[idx];
        h->count++;
        h->last_ms = now;
        if (is_gw) {
            h->is_gateway = true;
        }
        if (memcmp(h->mac, mac, 6) != 0) {
            if (!h->conflict) {
                h->conflict = true;
                memcpy(h->other_mac, mac, 6);
                s_arp_alerts++;
                char macstr2[18];
                net_format_mac(mac, macstr2, sizeof(macstr2), false);
                if (is_gw) {
                    alert_kind = 3;
                    snprintf(alert_msg, sizeof(alert_msg), "网关 MAC 变更 %s %s -> %s",
                             ipstr, macstr1, macstr2);
                } else {
                    alert_kind = 2;
                    snprintf(alert_msg, sizeof(alert_msg), "IP 冲突 %s：%s 与 %s",
                             ipstr, macstr1, macstr2);
                }
            } else if (memcmp(h->other_mac, mac, 6) != 0) {
                memcpy(h->other_mac, mac, 6);
            }
        }
    } else {
        idx = -1;
        for (int i = 0; i < ETH_MAX_HOSTS; i++) {
            if (!s_hosts[i].used) {
                idx = i;
                break;
            }
        }
        if (idx < 0) {
            uint32_t oldest = 0xFFFFFFFFu;
            for (int i = 0; i < ETH_MAX_HOSTS; i++) {
                if (s_hosts[i].is_gateway) {
                    continue;
                }
                if (s_hosts[i].last_ms < oldest) {
                    oldest = s_hosts[i].last_ms;
                    idx = i;
                }
            }
        }
        if (idx >= 0) {
            eth_host_t *h = &s_hosts[idx];
            memset(h, 0, sizeof(*h));
            h->used = true;
            memcpy(h->ip, ip, 4);
            memcpy(h->mac, mac, 6);
            h->count = 1;
            h->first_ms = now;
            h->last_ms = now;
            h->is_gateway = is_gw;
            s_hosts_count = 0;
            for (int i = 0; i < ETH_MAX_HOSTS; i++) {
                if (s_hosts[i].used) {
                    s_hosts_count++;
                }
            }
            alert_kind = 1;
            snprintf(alert_msg, sizeof(alert_msg), "%s %s %s (%s)",
                     is_gw ? "新网关" : "新主机", ipstr, macstr1, oui);
        }
    }
    xSemaphoreGive(s_host_mutex);

    if (alert_kind == 1) {
        alerts_push(ALERT_INFO, "以太网", "%s", alert_msg);
    } else if (alert_kind == 2) {
        alerts_push(ALERT_CRIT, "以太网", "%s", alert_msg);
    } else if (alert_kind == 3) {
        alerts_push(ALERT_CRIT, "以太网", "%s", alert_msg);
    }
}

static void arp_learn(const uint8_t *arp)
{
    if (arp == NULL) {
        return;
    }
    if (arp[0] != 0 || arp[1] != 1 || arp[2] != 0x08 || arp[3] != 0x00 ||
            arp[4] != 6 || arp[5] != 4) {
        return;
    }
    uint16_t op = ((uint16_t)arp[6] << 8) | arp[7];
    if (op != 1 && op != 2) {
        return;
    }
    const uint8_t *sha = arp + 8;
    const uint8_t *spa = arp + 14;
    if (spa[0] == 0 && spa[1] == 0 && spa[2] == 0 && spa[3] == 0) {
        return;
    }
    if (sha[0] & 0x01) {
        return;
    }
    eth_host_update(spa, sha);
}

static void frame_store(const uint8_t *buf, uint32_t len, const frame_cls_t *cls)
{
    if (s_frame_mutex == NULL || s_raw_ring == NULL) {
        return;
    }
    eth_frame_t f;
    uint32_t ts = now_ms();
    decode_fields(buf, len, cls, &f);
    f.ts_ms = ts;
    format_summary(buf, len, cls, f.summary, sizeof(f.summary));
    uint16_t rlen = (uint16_t)(len > ETH_FRAME_MAX ? ETH_FRAME_MAX : len);

    xSemaphoreTake(s_frame_mutex, portMAX_DELAY);
    int slot = s_frames_head;
    s_frames_head = (s_frames_head + 1) % ETH_FRAME_RING;
    if (s_frames_count < ETH_FRAME_RING) {
        s_frames_count++;
    }
    s_frame_seq++;
    f.id = s_frame_seq;
    s_frames[slot].used = true;
    s_frames[slot].f = f;
    s_frames[slot].raw_len = rlen;
    memcpy(s_raw_ring + (size_t)slot * ETH_FRAME_MAX, buf, rlen);
    xSemaphoreGive(s_frame_mutex);
}

static void pcap_queue_frame(const uint8_t *buf, uint32_t len)
{
    if (s_pcap_q == NULL || len == 0 || len > 65535) {
        return;
    }
    uint8_t *copy = malloc(len);
    if (copy == NULL) {
        return;
    }
    memcpy(copy, buf, len);
    int64_t us = esp_timer_get_time();
    pcap_item_t it = {
        .type = 0,
        .data = copy,
        .len = (uint16_t)len,
        .sec = (uint32_t)(us / 1000000),
        .usec = (uint32_t)(us % 1000000),
    };
    if (xQueueSend(s_pcap_q, &it, 0) != pdTRUE) {
        free(copy);
        s_drops++;
    }
}

static esp_err_t eth_rx_cb(esp_eth_handle_t hdl, uint8_t *buffer, uint32_t length,
                           void *priv, void *info)
{
    (void)hdl;
    (void)priv;
    (void)info;

    s_packets++;
    s_bytes += length;

    frame_cls_t cls = classify_frame(buffer, length, NULL);
    if (cls.flags & PF_ARP) {
        s_c_arp++;
        if (length >= cls.l3_off + 28) {
            arp_learn(buffer + cls.l3_off);
        }
    } else if (cls.flags & PF_IPV4) {
        s_c_ipv4++;
    } else if (cls.flags & PF_IPV6) {
        s_c_ipv6++;
    } else {
        s_c_other++;
    }
    if (cls.flags & PF_TCP) {
        s_c_tcp++;
    }
    if (cls.flags & PF_UDP) {
        s_c_udp++;
    }
    if (cls.flags & PF_ICMP) {
        s_c_icmp++;
    }
    if (cls.flags & PF_DNS) {
        s_c_dns++;
    }

    if (s_running && filter_match(s_filter, cls.flags)) {
        frame_store(buffer, length, &cls);
        if (s_pcap_recording) {
            pcap_queue_frame(buffer, length);
        }
    }

    if (s_netif != NULL) {
        return esp_netif_receive(s_netif, buffer, length, NULL);
    }
    free(buffer);
    return ESP_OK;
}

static void eth_event_handler(void *arg, esp_event_base_t event_base,
                              int32_t event_id, void *event_data)
{
    (void)arg;
    (void)event_base;
    (void)event_data;
    if (event_id == ETHERNET_EVENT_CONNECTED) {
        s_link_up = true;
        ESP_LOGI(TAG, "Link up");
        alerts_push(ALERT_INFO, "以太网", "以太网链路已连接");
    } else if (event_id == ETHERNET_EVENT_DISCONNECTED) {
        s_link_up = false;
        ESP_LOGW(TAG, "Link down");
        alerts_push(ALERT_WARN, "以太网", "以太网链路已断开");
    }
}

static void apply_ip_info(const esp_netif_ip_info_t *ip_info)
{
    char ipb[16], nzb[16], gwb[16];
    esp_ip4addr_ntoa(&ip_info->ip, ipb, sizeof(ipb));
    esp_ip4addr_ntoa(&ip_info->netmask, nzb, sizeof(nzb));
    esp_ip4addr_ntoa(&ip_info->gw, gwb, sizeof(gwb));
    snprintf(s_ip, sizeof(s_ip), "%s", ipb);
    snprintf(s_mask, sizeof(s_mask), "%s", nzb);
    snprintf(s_gw, sizeof(s_gw), "%s", gwb);
    memcpy(s_ip_bytes, &ip_info->ip.addr, 4);
    memcpy(s_mask_bytes, &ip_info->netmask.addr, 4);
    memcpy(s_gw_bytes, &ip_info->gw.addr, 4);
    s_ip_valid = true;
    if (s_host_mutex) {
        xSemaphoreTake(s_host_mutex, portMAX_DELAY);
        for (int i = 0; i < ETH_MAX_HOSTS; i++) {
            if (s_hosts[i].used) {
                s_hosts[i].is_gateway = (memcmp(s_hosts[i].ip, s_gw_bytes, 4) == 0);
            }
        }
        xSemaphoreGive(s_host_mutex);
    }
    ESP_LOGI(TAG, "IP %s mask %s gw %s", ipb, nzb, gwb);
}

static void ip_event_handler(void *arg, esp_event_base_t event_base,
                             int32_t event_id, void *event_data)
{
    (void)arg;
    (void)event_base;
    if (event_id == IP_EVENT_ETH_GOT_IP) {
        ip_event_got_ip_t *ev = (ip_event_got_ip_t *)event_data;
        apply_ip_info(&ev->ip_info);
    } else if (event_id == IP_EVENT_ETH_LOST_IP) {
        if (s_eth_use_dhcp) {
            s_ip_valid = false;
            snprintf(s_ip, sizeof(s_ip), "-");
            snprintf(s_mask, sizeof(s_mask), "-");
            snprintf(s_gw, sizeof(s_gw), "-");
            ESP_LOGW(TAG, "Lost IP");
        }
    }
}

esp_err_t eth_sniffer_apply_net_config(bool use_dhcp, const char *ip,
                                       const char *mask, const char *gw)
{
    if (s_netif == NULL) {
        return ESP_ERR_INVALID_STATE;
    }
    s_eth_use_dhcp = use_dhcp;
    if (use_dhcp) {
        esp_netif_dhcpc_start(s_netif);
        ESP_LOGI(TAG, "Ethernet DHCP client enabled");
        return ESP_OK;
    }
    uint8_t ipb[4], mkb[4], gwb[4];
    if (!net_parse_ipv4(ip, ipb) || !net_parse_ipv4(mask, mkb) || !net_parse_ipv4(gw, gwb)) {
        return ESP_ERR_INVALID_ARG;
    }
    esp_netif_dhcpc_stop(s_netif);
    esp_netif_ip_info_t ipi;
    memset(&ipi, 0, sizeof(ipi));
    memcpy(&ipi.ip.addr, ipb, 4);
    memcpy(&ipi.netmask.addr, mkb, 4);
    memcpy(&ipi.gw.addr, gwb, 4);
    esp_err_t err = esp_netif_set_ip_info(s_netif, &ipi);
    if (err != ESP_OK) {
        snprintf(s_last_err, sizeof(s_last_err), "static ip: %s", esp_err_to_name(err));
        return err;
    }
    esp_netif_dns_info_t dns;
    memset(&dns, 0, sizeof(dns));
    dns.ip.type = ESP_IPADDR_TYPE_V4;
    dns.ip.u_addr.ip4.addr = ipi.gw.addr;
    esp_netif_set_dns_info(s_netif, ESP_NETIF_DNS_MAIN, &dns);
    apply_ip_info(&ipi);
    s_last_err[0] = 0;
    ESP_LOGI(TAG, "Ethernet static IP applied: %s/%s gw %s", ip, mask, gw);
    return ESP_OK;
}

static void arp_send_request(uint32_t target_host)
{
    if (s_arp_frame == NULL || s_eth == NULL) {
        return;
    }
    uint8_t *f = s_arp_frame;
    memset(f, 0, 60);
    memset(f, 0xFF, 6);
    memcpy(f + 6, s_mac_bytes, 6);
    f[12] = 0x08;
    f[13] = 0x06;
    f[14] = 0x00;
    f[15] = 0x01;
    f[16] = 0x08;
    f[17] = 0x00;
    f[18] = 6;
    f[19] = 4;
    f[20] = 0x00;
    f[21] = 0x01;
    memcpy(f + 22, s_mac_bytes, 6);
    memcpy(f + 28, s_ip_bytes, 4);
    f[38] = (uint8_t)(target_host >> 24);
    f[39] = (uint8_t)(target_host >> 16);
    f[40] = (uint8_t)(target_host >> 8);
    f[41] = (uint8_t)(target_host);
    esp_eth_transmit(s_eth, f, 60);
}

static void arp_sweep(void)
{
    if (!s_ip_valid) {
        return;
    }
    uint8_t ipb[4], maskb[4];
    memcpy(ipb, s_ip_bytes, 4);
    memcpy(maskb, s_mask_bytes, 4);
    uint32_t ip = ((uint32_t)ipb[0] << 24) | ((uint32_t)ipb[1] << 16) |
                  ((uint32_t)ipb[2] << 8) | ipb[3];
    uint32_t mask = ((uint32_t)maskb[0] << 24) | ((uint32_t)maskb[1] << 16) |
                    ((uint32_t)maskb[2] << 8) | maskb[3];
    if (mask == 0 || mask == 0xFFFFFFFFu) {
        return;
    }
    uint32_t net = ip & mask;
    uint32_t bcast = net | ~mask;
    int sent = 0;
    for (uint32_t h = net + 1; h < bcast && sent < ETH_ARP_MAX_SWEEP; h++) {
        if (h == ip) {
            continue;
        }
        if (!s_arp_running) {
            break;
        }
        arp_send_request(h);
        sent++;
        if ((sent & 0x0F) == 0) {
            vTaskDelay(pdMS_TO_TICKS(4));
        }
    }
    s_sweeps++;
    ESP_LOGI(TAG, "ARP sweep sent %d requests", sent);
}

static void arp_task(void *arg)
{
    (void)arg;
    while (1) {
        vTaskDelay(pdMS_TO_TICKS(100));
        if (!s_arp_running || !s_inited) {
            s_arp_force = false;
            continue;
        }
        uint32_t now = now_ms();
        if (!s_arp_force && (now - s_last_sweep_ms) < ETH_ARP_SWEEP_PERIOD_MS) {
            continue;
        }
        s_arp_force = false;
        arp_sweep();
        s_last_sweep_ms = now_ms();
    }
}

static void pcap_task(void *arg)
{
    (void)arg;
    pcap_item_t it;
    while (1) {
        if (xQueueReceive(s_pcap_q, &it, portMAX_DELAY) != pdTRUE) {
            continue;
        }
        if (it.type == 1) {
            xSemaphoreTake(s_pcap_mutex, portMAX_DELAY);
            if (s_pcap_fp != NULL) {
                fflush(s_pcap_fp);
                fclose(s_pcap_fp);
                s_pcap_fp = NULL;
            }
            xSemaphoreGive(s_pcap_mutex);
            xSemaphoreGive(s_pcap_done);
            continue;
        }
        if (it.data == NULL) {
            continue;
        }
        xSemaphoreTake(s_pcap_mutex, portMAX_DELAY);
        if (s_pcap_fp != NULL) {
            uint32_t rec[4] = {it.sec, it.usec, it.len, it.len};
            fwrite(rec, sizeof(uint32_t), 4, s_pcap_fp);
            fwrite(it.data, 1, it.len, s_pcap_fp);
            s_pcap_bytes += it.len;
            s_pcap_frames++;
            if ((s_pcap_frames & 0x0F) == 0) {
                fflush(s_pcap_fp);
            }
        }
        xSemaphoreGive(s_pcap_mutex);
        free(it.data);
    }
}

void eth_sniffer_prepare(void)
{
    if (s_init_mutex == NULL) {
        s_init_mutex = xSemaphoreCreateMutex();
        s_host_mutex = xSemaphoreCreateMutex();
        s_frame_mutex = xSemaphoreCreateMutex();
        s_pcap_mutex = xSemaphoreCreateMutex();
        s_pcap_done = xSemaphoreCreateBinary();
        s_pcap_q = xQueueCreate(ETH_PCAP_QUEUE_LEN, sizeof(pcap_item_t));
        configASSERT(s_init_mutex && s_host_mutex && s_frame_mutex &&
                     s_pcap_mutex && s_pcap_done && s_pcap_q);
    }
}

static esp_err_t eth_ensure_init_locked(void)
{
    if (s_inited) {
        return ESP_OK;
    }
    s_last_err[0] = 0;

    if (s_arp_frame == NULL) {
        s_arp_frame = heap_caps_malloc(60, MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
        configASSERT(s_arp_frame != NULL);
    }
    if (s_raw_ring == NULL) {
        s_raw_ring = heap_caps_malloc((size_t)ETH_FRAME_RING * ETH_FRAME_MAX,
                                      MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (s_raw_ring == NULL) {
            s_raw_ring = heap_caps_malloc((size_t)ETH_FRAME_RING * ETH_FRAME_MAX,
                                          MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
        }
        configASSERT(s_raw_ring != NULL);
    }

    eth_mac_config_t mac_config = ETH_MAC_DEFAULT_CONFIG();
    eth_phy_config_t phy_config = ETH_PHY_DEFAULT_CONFIG();
    phy_config.phy_addr = ESP_ETH_PHY_ADDR_AUTO;
    phy_config.reset_gpio_num = ETH_PHY_RESET_GPIO;
    eth_esp32_emac_config_t emac_config = ETH_ESP32_EMAC_DEFAULT_CONFIG();

    esp_eth_mac_t *mac = esp_eth_mac_new_esp32(&emac_config, &mac_config);
    esp_eth_phy_t *phy = esp_eth_phy_new_generic(&phy_config);
    if (mac == NULL || phy == NULL) {
        snprintf(s_last_err, sizeof(s_last_err), "MAC/PHY create failed");
        if (mac) {
            mac->del(mac);
        }
        if (phy) {
            phy->del(phy);
        }
        return ESP_FAIL;
    }

    esp_eth_config_t config = ETH_DEFAULT_CONFIG(mac, phy);
    esp_err_t err = esp_eth_driver_install(&config, &s_eth);
    if (err != ESP_OK) {
        snprintf(s_last_err, sizeof(s_last_err), "install: %s", esp_err_to_name(err));
        mac->del(mac);
        phy->del(phy);
        return err;
    }

    uint8_t mac_addr[6] = {0};
    if (esp_eth_ioctl(s_eth, ETH_CMD_G_MAC_ADDR, mac_addr) == ESP_OK) {
        memcpy(s_mac_bytes, mac_addr, 6);
        snprintf(s_mac, sizeof(s_mac), "%02x:%02x:%02x:%02x:%02x:%02x",
                 mac_addr[0], mac_addr[1], mac_addr[2],
                 mac_addr[3], mac_addr[4], mac_addr[5]);
    }

    esp_netif_config_t ncfg = ESP_NETIF_DEFAULT_ETH();
    s_netif = esp_netif_new(&ncfg);
    s_glue = esp_eth_new_netif_glue(s_eth);
    if (s_netif == NULL || s_glue == NULL) {
        snprintf(s_last_err, sizeof(s_last_err), "netif create failed");
        return ESP_FAIL;
    }
    esp_err_t aerr = esp_netif_attach(s_netif, s_glue);
    if (aerr != ESP_OK) {
        snprintf(s_last_err, sizeof(s_last_err), "netif attach: %s", esp_err_to_name(aerr));
        return aerr;
    }

    esp_event_handler_register(ETH_EVENT, ESP_EVENT_ANY_ID, &eth_event_handler, NULL);
    esp_event_handler_register(IP_EVENT, IP_EVENT_ETH_GOT_IP, &ip_event_handler, NULL);
    esp_event_handler_register(IP_EVENT, IP_EVENT_ETH_LOST_IP, &ip_event_handler, NULL);

    esp_eth_update_input_path_info(s_eth, eth_rx_cb, NULL);
    bool promisc = true;
    esp_eth_ioctl(s_eth, ETH_CMD_S_PROMISCUOUS, &promisc);

    err = esp_eth_start(s_eth);
    if (err != ESP_OK) {
        snprintf(s_last_err, sizeof(s_last_err), "start: %s", esp_err_to_name(err));
        return err;
    }

    s_inited = true;
    xTaskCreatePinnedToCore(arp_task, "eth_arp", 3072, NULL, 4, NULL, 1);
    xTaskCreatePinnedToCore(pcap_task, "eth_pcap", 4096, NULL, 3, NULL, 1);
    ESP_LOGI(TAG, "Ethernet driver ready, MAC %s", s_mac);
    return ESP_OK;
}

esp_err_t eth_sniffer_init(void)
{
    eth_sniffer_prepare();
    xSemaphoreTake(s_init_mutex, portMAX_DELAY);
    esp_err_t err = eth_ensure_init_locked();
    xSemaphoreGive(s_init_mutex);
    return err;
}

esp_err_t eth_sniffer_start(void)
{
    if (s_running) {
        return ESP_OK;
    }
    esp_err_t err = eth_sniffer_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Ethernet init failed: %s", esp_err_to_name(err));
        return err;
    }
    s_running = true;
    ESP_LOGI(TAG, "Capture started (filter %s)", eth_sniffer_filter_str());
    return ESP_OK;
}

void eth_sniffer_stop(void)
{
    if (!s_running) {
        return;
    }
    s_running = false;
    ESP_LOGI(TAG, "Capture stopped");
}

static const char *s_filter_names[ETH_FILTER_COUNT] = {
    "ALL", "ARP", "IPv4", "IPv6", "TCP", "UDP", "ICMP", "DNS"
};

void eth_sniffer_next_filter(void)
{
    s_filter = (eth_filter_t)((s_filter + 1) % ETH_FILTER_COUNT);
}

void eth_sniffer_set_filter(eth_filter_t f)
{
    if ((int)f >= 0 && (int)f < ETH_FILTER_COUNT) {
        s_filter = f;
    }
}

eth_filter_t eth_sniffer_get_filter(void)
{
    return s_filter;
}

const char *eth_sniffer_filter_str(void)
{
    return s_filter_names[s_filter % ETH_FILTER_COUNT];
}

bool eth_sniffer_pcap_start(void)
{
    if (s_pcap_recording) {
        return true;
    }
    if (eth_sniffer_init() != ESP_OK) {
        return false;
    }
    if (storage_sd_mount() != ESP_OK) {
        snprintf(s_last_err, sizeof(s_last_err), "SD %.30s", storage_sd_status());
        return false;
    }
    char path[64];
    FILE *fp = storage_open_in("pcap", "eth", "pcap", path, sizeof(path));
    if (fp == NULL) {
        snprintf(s_last_err, sizeof(s_last_err), "SD open failed");
        return false;
    }
    uint32_t magic = 0xA1B2C3D4u;
    uint16_t vmajor = 2, vminor = 4;
    uint32_t thiszone = 0, sigfigs = 0, snaplen = 65535, network = 1;
    fwrite(&magic, sizeof(uint32_t), 1, fp);
    fwrite(&vmajor, sizeof(uint16_t), 1, fp);
    fwrite(&vminor, sizeof(uint16_t), 1, fp);
    fwrite(&thiszone, sizeof(uint32_t), 1, fp);
    fwrite(&sigfigs, sizeof(uint32_t), 1, fp);
    fwrite(&snaplen, sizeof(uint32_t), 1, fp);
    fwrite(&network, sizeof(uint32_t), 1, fp);

    xSemaphoreTake(s_pcap_mutex, portMAX_DELAY);
    s_pcap_fp = fp;
    s_pcap_bytes = 0;
    s_pcap_frames = 0;
    snprintf(s_pcap_path, sizeof(s_pcap_path), "%s", path);
    xSemaphoreGive(s_pcap_mutex);
    s_pcap_recording = true;
    s_last_err[0] = 0;
    ESP_LOGI(TAG, "PCAP recording started: %s", s_pcap_path);
    return true;
}

void eth_sniffer_pcap_stop(void)
{
    if (!s_pcap_recording) {
        return;
    }
    s_pcap_recording = false;
    pcap_item_t it;
    memset(&it, 0, sizeof(it));
    it.type = 1;
    if (s_pcap_q) {
        xQueueSend(s_pcap_q, &it, pdMS_TO_TICKS(100));
        xSemaphoreTake(s_pcap_done, pdMS_TO_TICKS(1500));
    }
    ESP_LOGI(TAG, "PCAP saved: %s (%u frames, %u bytes)",
             s_pcap_path, (unsigned)s_pcap_frames, (unsigned)s_pcap_bytes);
}

esp_err_t eth_sniffer_arp_start(void)
{
    esp_err_t err = eth_sniffer_init();
    if (err != ESP_OK) {
        return err;
    }
    if (!s_arp_running) {
        s_arp_running = true;
        s_last_sweep_ms = 0;
        ESP_LOGI(TAG, "ARP monitor started");
    }
    return ESP_OK;
}

void eth_sniffer_arp_stop(void)
{
    if (!s_arp_running) {
        return;
    }
    s_arp_running = false;
    ESP_LOGI(TAG, "ARP monitor stopped");
}

void eth_sniffer_arp_trigger(void)
{
    if (!s_arp_running) {
        eth_sniffer_arp_start();
    }
    s_arp_force = true;
    s_last_sweep_ms = 0;
}

int eth_sniffer_get_hosts(eth_host_t *out, int max)
{
    if (out == NULL || max <= 0 || s_host_mutex == NULL) {
        return 0;
    }
    xSemaphoreTake(s_host_mutex, portMAX_DELAY);
    int n = 0;
    for (int i = 0; i < ETH_MAX_HOSTS && n < max; i++) {
        if (s_hosts[i].used) {
            out[n++] = s_hosts[i];
        }
    }
    xSemaphoreGive(s_host_mutex);
    return n;
}

void eth_sniffer_clear_hosts(void)
{
    if (s_host_mutex == NULL) {
        return;
    }
    xSemaphoreTake(s_host_mutex, portMAX_DELAY);
    memset(s_hosts, 0, sizeof(s_hosts));
    s_hosts_count = 0;
    xSemaphoreGive(s_host_mutex);
}

void eth_sniffer_reset_stats(void)
{
    s_packets = 0;
    s_bytes = 0;
    s_drops = 0;
    s_c_arp = 0;
    s_c_ipv4 = 0;
    s_c_ipv6 = 0;
    s_c_tcp = 0;
    s_c_udp = 0;
    s_c_icmp = 0;
    s_c_dns = 0;
    s_c_other = 0;
    s_sweeps = 0;
}

int eth_sniffer_get_frames(eth_frame_t *out, int max)
{
    if (out == NULL || max <= 0 || s_frame_mutex == NULL) {
        return 0;
    }
    xSemaphoreTake(s_frame_mutex, portMAX_DELAY);
    int n = 0;
    for (int i = 0; i < s_frames_count && n < max; i++) {
        int idx = (s_frames_head - 1 - i + ETH_FRAME_RING * 2) % ETH_FRAME_RING;
        if (s_frames[idx].used) {
            out[n++] = s_frames[idx].f;
        }
    }
    xSemaphoreGive(s_frame_mutex);
    return n;
}

void eth_sniffer_clear_frames(void)
{
    if (s_frame_mutex == NULL) {
        return;
    }
    xSemaphoreTake(s_frame_mutex, portMAX_DELAY);
    memset(s_frames, 0, sizeof(s_frames));
    s_frames_head = 0;
    s_frames_count = 0;
    xSemaphoreGive(s_frame_mutex);
}

static void dadd(char *buf, size_t sz, int *len, const char *fmt, ...)
{
    if (*len < 0 || (size_t)*len >= sz - 1) {
        return;
    }
    va_list args;
    va_start(args, fmt);
    int n = vsnprintf(buf + *len, sz - (size_t)*len, fmt, args);
    va_end(args);
    if (n < 0) {
        return;
    }
    if ((size_t)n >= sz - (size_t)*len) {
        *len = (int)sz - 1;
    } else {
        *len += n;
    }
}

bool eth_sniffer_format_frame_detail(uint32_t id, char *buf, size_t sz)
{
    if (buf == NULL || sz == 0 || s_frame_mutex == NULL) {
        return false;
    }
    eth_frame_t f;
    uint16_t raw_len = 0;
    bool found = false;
    xSemaphoreTake(s_frame_mutex, portMAX_DELAY);
    for (int i = 0; i < ETH_FRAME_RING; i++) {
        if (s_frames[i].used && s_frames[i].f.id == id) {
            f = s_frames[i].f;
            raw_len = s_frames[i].raw_len;
            memcpy(s_detail_raw, s_raw_ring + (size_t)i * ETH_FRAME_MAX, raw_len);
            found = true;
            break;
        }
    }
    xSemaphoreGive(s_frame_mutex);
    if (!found) {
        snprintf(buf, sz, "Frame #%u is no longer in the capture buffer.", (unsigned)id);
        return false;
    }

    int len = 0;
    dadd(buf, sz, &len, "帧 #%u   %6.2fs   %u 字节\n",
         (unsigned)f.id, f.ts_ms / 1000.0, (unsigned)f.len);
    const char *etn = eth_type_name(f.ethertype);
    dadd(buf, sz, &len, "以太网 目标 %02x:%02x:%02x:%02x:%02x:%02x  源 %02x:%02x:%02x:%02x:%02x:%02x\n",
         f.dst_mac[0], f.dst_mac[1], f.dst_mac[2], f.dst_mac[3], f.dst_mac[4], f.dst_mac[5],
         f.src_mac[0], f.src_mac[1], f.src_mac[2], f.src_mac[3], f.src_mac[4], f.src_mac[5]);
    if (f.vlan) {
        dadd(buf, sz, &len, "     类型 0x%04x (%s)  VLAN %u\n",
             f.ethertype, etn ? etn : "未知", (unsigned)f.vlan);
    } else {
        dadd(buf, sz, &len, "     类型 0x%04x (%s)\n", f.ethertype, etn ? etn : "未知");
    }

    frame_cls_t cls = classify_frame(s_detail_raw, raw_len, NULL);
    size_t off = cls.l3_off;
    if ((f.flags & PF_ARP) && raw_len >= off + 28) {
        const uint8_t *arp = s_detail_raw + off;
        uint16_t op = ((uint16_t)arp[6] << 8) | arp[7];
        char spa[16], tpa[16];
        fmt_ip(arp + 14, spa, sizeof(spa));
        fmt_ip(arp + 24, tpa, sizeof(tpa));
        dadd(buf, sz, &len, "ARP  操作=%s (%u)\n", op == 1 ? "请求" : (op == 2 ? "应答" : "其他"), op);
        dadd(buf, sz, &len, "     发送方 %s  %02x:%02x:%02x:%02x:%02x:%02x\n",
             spa, arp[8], arp[9], arp[10], arp[11], arp[12], arp[13]);
        dadd(buf, sz, &len, "     目标   %s  %02x:%02x:%02x:%02x:%02x:%02x\n",
             tpa, arp[18], arp[19], arp[20], arp[21], arp[22], arp[23]);
    } else if ((f.flags & PF_IPV4) && raw_len >= off + 20) {
        const uint8_t *ip = s_detail_raw + off;
        uint8_t ihl = (uint8_t)((ip[0] & 0x0F) * 4);
        char src[16], dst[16];
        fmt_ip(ip + 12, src, sizeof(src));
        fmt_ip(ip + 16, dst, sizeof(dst));
        dadd(buf, sz, &len, "IPv4 %s -> %s\n", src, dst);
        dadd(buf, sz, &len, "     版本 %u 首部长度 %u TTL %u 协议 %u 总长 %u\n",
             ip[0] >> 4, ihl / 4, ip[8], ip[9],
             ((uint16_t)ip[2] << 8) | ip[3]);
        if ((ip[9] == 6 || ip[9] == 17) && ihl >= 20 && raw_len >= off + ihl + 4) {
            uint16_t sp = ((uint16_t)ip[ihl] << 8) | ip[ihl + 1];
            uint16_t dp = ((uint16_t)ip[ihl + 2] << 8) | ip[ihl + 3];
            if (ip[9] == 6) {
                uint8_t fl = (raw_len >= off + ihl + 14) ? ip[ihl + 13] : 0;
                dadd(buf, sz, &len, "TCP  %u -> %u   标志 0x%02x\n", sp, dp, fl);
            } else {
                dadd(buf, sz, &len, "UDP  %u -> %u%s\n", sp, dp,
                     (sp == 53 || dp == 53) ? "   (DNS)" : "");
            }
        } else if (ip[9] == 1) {
            dadd(buf, sz, &len, "ICMP 类型 %u 代码 %u\n",
                 raw_len >= off + ihl + 1 ? ip[ihl] : 0,
                 raw_len >= off + ihl + 2 ? ip[ihl + 1] : 0);
        }
    } else if (f.flags & PF_IPV6) {
        dadd(buf, sz, &len, "IPv6  下一报头 %u (详见摘要)\n", f.ip_proto);
    }
    dadd(buf, sz, &len, "摘要：%s\n", f.summary);
    dadd(buf, sz, &len, "十六进制数据\n");
    for (uint32_t i = 0; i < raw_len; i += 8) {
        if (len > (int)sz - 80) {
            dadd(buf, sz, &len, "... 已截断\n");
            break;
        }
        dadd(buf, sz, &len, "%04x: ", (unsigned)i);
        for (uint32_t k = 0; k < 8; k++) {
            if (i + k < raw_len) {
                dadd(buf, sz, &len, "%02x ", s_detail_raw[i + k]);
            } else {
                dadd(buf, sz, &len, "   ");
            }
        }
        dadd(buf, sz, &len, " ");
        for (uint32_t k = 0; k < 8 && i + k < raw_len; k++) {
            uint8_t ch = s_detail_raw[i + k];
            dadd(buf, sz, &len, "%c", (ch >= 32 && ch < 127) ? ch : '.');
        }
        dadd(buf, sz, &len, "\n");
    }
    return true;
}

bool eth_sniffer_get_host_packets(const uint8_t ip[4], const uint8_t mac[6],
                                  char *buf, size_t sz)
{
    if (buf == NULL || sz == 0 || s_frame_mutex == NULL) {
        return false;
    }
    int len = snprintf(buf, sz, "RECENT PACKETS FOR HOST\n");
    int shown = 0;
    xSemaphoreTake(s_frame_mutex, portMAX_DELAY);
    for (int i = 0; i < s_frames_count && shown < 10; i++) {
        int idx = (s_frames_head - 1 - i + ETH_FRAME_RING * 2) % ETH_FRAME_RING;
        if (!s_frames[idx].used) {
            continue;
        }
        eth_frame_t *f = &s_frames[idx].f;
        bool match = false;
        if (ip != NULL && (memcmp(f->src_ip, ip, 4) == 0 || memcmp(f->dst_ip, ip, 4) == 0)) {
            match = true;
        }
        if (mac != NULL && (memcmp(f->src_mac, mac, 6) == 0 || memcmp(f->dst_mac, mac, 6) == 0)) {
            match = true;
        }
        if (!match) {
            continue;
        }
        if (len < (int)sz - 1) {
            int n = snprintf(buf + len, sz - (size_t)len, "#%u %6.2fs %3u %s\n",
                             (unsigned)f->id, f->ts_ms / 1000.0, (unsigned)f->len, f->summary);
            if (n > 0 && (size_t)n < sz - (size_t)len) {
                len += n;
            }
        }
        shown++;
    }
    xSemaphoreGive(s_frame_mutex);
    if (shown == 0 && len < (int)sz - 1) {
        snprintf(buf + len, sz - (size_t)len, "(no recent packets captured for this host)\n");
    }
    return true;
}

void eth_sniffer_get_info(eth_info_t *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->inited = s_inited;
    out->link_up = s_link_up;
    out->ip_valid = s_ip_valid;
    out->running = s_running;
    out->arp_running = s_arp_running;
    out->pcap_recording = s_pcap_recording;
    out->eth_use_dhcp = s_eth_use_dhcp;
    out->pcap_frames = s_pcap_frames;
    out->pcap_bytes = s_pcap_bytes;
    snprintf(out->pcap_path, sizeof(out->pcap_path), "%s", s_pcap_path);
    snprintf(out->ip, sizeof(out->ip), "%s", s_ip);
    snprintf(out->netmask, sizeof(out->netmask), "%s", s_mask);
    snprintf(out->gw, sizeof(out->gw), "%s", s_gw);
    snprintf(out->mac, sizeof(out->mac), "%s", s_mac);
    out->filter = s_filter;
    out->packets = s_packets;
    out->bytes = s_bytes;
    out->drops = s_drops;
    out->c_arp = s_c_arp;
    out->c_ipv4 = s_c_ipv4;
    out->c_ipv6 = s_c_ipv6;
    out->c_tcp = s_c_tcp;
    out->c_udp = s_c_udp;
    out->c_icmp = s_c_icmp;
    out->c_dns = s_c_dns;
    out->c_other = s_c_other;
    out->arp_alerts = s_arp_alerts;
    out->sweeps = s_sweeps;
    out->hosts_count = s_hosts_count;
    snprintf(out->last_err, sizeof(out->last_err), "%s", s_last_err);
}

void eth_sniffer_get_status(sniffer_status_t *st)
{
    if (st == NULL) {
        return;
    }
    memset(st, 0, sizeof(*st));
    st->initialized = s_inited;
    st->running = s_running;
    st->link_up = s_link_up;
    st->packets = s_packets;
    st->bytes = s_bytes;
    st->drops = s_drops;
    if (!s_inited) {
        snprintf(st->state, sizeof(st->state), "Idle");
    } else if (s_running) {
        snprintf(st->state, sizeof(st->state), "Capturing (%s)", eth_sniffer_filter_str());
    } else if (s_arp_running) {
        snprintf(st->state, sizeof(st->state), "ARP monitor");
    } else {
        snprintf(st->state, sizeof(st->state), "Ready");
    }
    snprintf(st->info, sizeof(st->info), "IP %s | GW %s | %s",
             s_ip_valid ? s_ip : "--", s_ip_valid ? s_gw : "--",
             s_link_up ? "link up" : "link down");
}
