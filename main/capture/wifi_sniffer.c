/*
 * P4 NETLAB - Wi-Fi 抓包与分析实现
 * 文件: wifi_sniffer.c
 *
 * 初始化 ESP-Hosted C6 Wi-Fi，实现 AP 扫描任务、STA 连接状态机、lwIP netif 钩子抓取 STA 收发数据包、ARP 扫描及 AP/数据包环形缓存。
 */

#include "wifi_sniffer.h"

#include <stdio.h>
#include <string.h>
#include <inttypes.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "esp_netif_net_stack.h"
#include "lwip/etharp.h"
#include "lwip/ip4_addr.h"
#include "lwip/netif.h"
#include "lwip/tcpip.h"
#include "lwip/pbuf.h"

static const char *TAG = "wifi_sniffer";

#define WIFI_MAX_RECORDS 64
#define WIFI_MAX_CHANNEL 13
#define WIFI_PASSIVE_SCAN_MS 150
#define WIFI_ACTIVE_SCAN_MIN_MS 40
#define WIFI_ACTIVE_SCAN_MAX_MS 90
#define WIFI_SCAN_TASK_STACK 5120
#define WIFI_SCAN_TASK_PRIO  5

static bool s_inited = false;
static SemaphoreHandle_t s_init_mutex = NULL;
static volatile bool s_running = false;
static TaskHandle_t s_task = NULL;
static SemaphoreHandle_t s_done_sem = NULL;
static SemaphoreHandle_t s_ap_mutex = NULL;
static SemaphoreHandle_t s_info_mutex = NULL;
static wifi_ap_record_t *s_records = NULL;

static volatile bool s_scan_active_mode = false;
static volatile int s_channel_mode = 0;
static volatile int s_scan_ch = 1;

static volatile uint32_t s_sightings = 0;
static volatile uint32_t s_drops = 0;
static volatile uint32_t s_scans = 0;
static volatile int s_last_num = 0;

static wifi_ap_t s_aps[WIFI_MAX_APS];
static int s_ap_count = 0;

static esp_netif_t *s_sta_netif = NULL;
static bool s_handlers_registered = false;
static bool s_sta_connecting = false;
static bool s_sta_connected = false;
static bool s_sta_got_ip = false;
static char s_sta_state[40] = "空闲";
static char s_sta_ssid[33] = "";
static char s_sta_ip[16] = "-";
static char s_sta_gw[16] = "-";
static char s_sta_mask[16] = "-";
static int8_t s_sta_rssi = 0;
static uint8_t s_sta_channel = 0;
static uint8_t s_sta_bssid[6] = {0};
static char s_last_err[48] = "";

static bool s_arp_auto = false;
static volatile bool s_arp_force = false;
static TaskHandle_t s_arp_task_h = NULL;
static SemaphoreHandle_t s_arp_mutex = NULL;
static wifi_arp_host_t s_arp_hosts[WIFI_MAX_ARP_HOSTS];
static uint32_t s_arp_sweeps = 0;

static wifi_capture_t s_caps[WIFI_MAX_CAPTURES];
static int s_cap_pos = 0;
static uint32_t s_cap_seq = 0;
static uint32_t s_cap_total = 0;
static SemaphoreHandle_t s_cap_mutex = NULL;

static wifi_data_pkt_t s_data_pkts[WIFI_MAX_DATA_PKTS];
static int s_data_pos = 0;
static uint32_t s_data_seq = 0;
static volatile uint32_t s_data_total = 0;
static volatile uint32_t s_data_bytes = 0;
static volatile uint32_t s_data_drops = 0;
static volatile bool s_data_enabled = false;
static SemaphoreHandle_t s_data_mutex = NULL;
static struct netif *s_hooked_netif = NULL;
static err_t (*s_orig_input)(struct pbuf *, struct netif *) = NULL;
static err_t (*s_orig_linkoutput)(struct netif *, struct pbuf *) = NULL;
static bool s_hooks_installed = false;

static uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

static void set_last_err(const char *msg)
{
    if (s_info_mutex) {
        xSemaphoreTake(s_info_mutex, portMAX_DELAY);
    }
    snprintf(s_last_err, sizeof(s_last_err), "%s", msg);
    if (s_info_mutex) {
        xSemaphoreGive(s_info_mutex);
    }
}


static uint8_t wifi_classify_pkt(const uint8_t *b, int len, char *sum, size_t sumsz)
{
    uint8_t flags = 0;
    if (sum && sumsz) sum[0] = 0;
    if (len < 14) {
        if (sum) snprintf(sum, sumsz, "短帧 %d B", len);
        return 0;
    }
    uint16_t et = ((uint16_t)b[12] << 8) | b[13];
    int off = 14;
    if (et == 0x8100 && len >= 18) {
        et = ((uint16_t)b[16] << 8) | b[17];
        off = 18;
    }
    if (et == 0x0806 && len >= off + 28) {
        flags |= 0x01;
        const uint8_t *a = b + off;
        int op = ((int)a[6] << 8) | a[7];
        if (sum) snprintf(sum, sumsz, "ARP %s %u.%u.%u.%u -> %u.%u.%u.%u",
                          op == 1 ? "询问" : (op == 2 ? "应答" : "其他"),
                          a[14], a[15], a[16], a[17], a[24], a[25], a[26], a[27]);
    } else if (et == 0x0800 && len >= off + 20) {
        flags |= 0x02;
        const uint8_t *ip = b + off;
        int ihl = (ip[0] & 0x0F) * 4;
        uint8_t proto = ip[9];
        uint16_t sport = 0, dport = 0;
        if ((proto == 6 || proto == 17) && len >= off + ihl + 4) {
            sport = ((uint16_t)ip[ihl] << 8) | ip[ihl + 1];
            dport = ((uint16_t)ip[ihl + 2] << 8) | ip[ihl + 3];
        }
        if (proto == 6) flags |= 0x08;
        else if (proto == 17) flags |= 0x10;
        else if (proto == 1) flags |= 0x20;
        if (sport == 53 || dport == 53) flags |= 0x40;
        if (sum) {
            if (proto == 6 || proto == 17) {
                snprintf(sum, sumsz, "IPv4 %s %u.%u.%u.%u:%u -> %u.%u.%u.%u:%u",
                         proto == 6 ? "TCP" : "UDP",
                         ip[12], ip[13], ip[14], ip[15], sport,
                         ip[16], ip[17], ip[18], ip[19], dport);
            } else {
                snprintf(sum, sumsz, "IPv4 %s %u.%u.%u.%u -> %u.%u.%u.%u",
                         proto == 1 ? "ICMP" : (proto == 2 ? "IGMP" : "其他"),
                         ip[12], ip[13], ip[14], ip[15], ip[16], ip[17], ip[18], ip[19]);
            }
        }
    } else if (et == 0x86DD && len >= off + 40) {
        flags |= 0x04;
        if (sum) snprintf(sum, sumsz, "IPv6 下一头部 %u", b[off + 6]);
    } else {
        if (sum) snprintf(sum, sumsz, "EtherType 0x%04x", et);
    }
    return flags;
}

static void wifi_data_capture_pkt(struct pbuf *p, uint8_t dir)
{
    if (!p || p->tot_len == 0) {
        return;
    }
    wifi_data_pkt_t tmp;
    memset(&tmp, 0, sizeof(tmp));
    tmp.dir = dir;
    tmp.len = (uint16_t)p->tot_len;
    tmp.caplen = (uint8_t)(p->tot_len > WIFI_DATA_CAPLEN ? WIFI_DATA_CAPLEN : p->tot_len);
    pbuf_copy_partial(p, tmp.data, tmp.caplen, 0);
    tmp.flags = wifi_classify_pkt(tmp.data, tmp.caplen, tmp.summary, sizeof(tmp.summary));
    if (s_data_mutex == NULL || xSemaphoreTake(s_data_mutex, 0) != pdTRUE) {
        s_data_drops++;
        return;
    }
    tmp.used = true;
    tmp.id = ++s_data_seq;
    tmp.ts_ms = now_ms();
    s_data_pkts[s_data_pos] = tmp;
    s_data_pos = (s_data_pos + 1) % WIFI_MAX_DATA_PKTS;
    s_data_total++;
    s_data_bytes += tmp.len;
    xSemaphoreGive(s_data_mutex);
}

static err_t wifi_input_hook(struct pbuf *p, struct netif *inp)
{
    if (s_data_enabled) {
        wifi_data_capture_pkt(p, 0);
    }
    return s_orig_input ? s_orig_input(p, inp) : ERR_OK;
}

static err_t wifi_linkoutput_hook(struct netif *netif, struct pbuf *p)
{
    if (s_data_enabled) {
        wifi_data_capture_pkt(p, 1);
    }
    return s_orig_linkoutput ? s_orig_linkoutput(netif, p) : ERR_IF;
}

static void wifi_data_install_hooks(void)
{
    if (s_sta_netif == NULL) {
        return;
    }
    struct netif *nif = (struct netif *)esp_netif_get_netif_impl(s_sta_netif);
    if (nif == NULL) {
        return;
    }
    if (!s_hooks_installed || s_hooked_netif != nif ||
            nif->input != wifi_input_hook || nif->linkoutput != wifi_linkoutput_hook) {
        if (nif->input != wifi_input_hook) {
            s_orig_input = nif->input;
            nif->input = wifi_input_hook;
        }
        if (nif->linkoutput != wifi_linkoutput_hook) {
            s_orig_linkoutput = nif->linkoutput;
            nif->linkoutput = wifi_linkoutput_hook;
        }
        s_hooked_netif = nif;
        s_hooks_installed = true;
        ESP_LOGI(TAG, "WiFi STA data capture hooks installed");
    }
}

static void wifi_update_ap(const wifi_ap_record_t *r)
{
    if (s_ap_mutex == NULL) {
        return;
    }
    uint32_t now = now_ms();
    xSemaphoreTake(s_ap_mutex, portMAX_DELAY);
    wifi_ap_t *ap = NULL;
    for (int i = 0; i < WIFI_MAX_APS; i++) {
        if (s_aps[i].used && memcmp(s_aps[i].bssid, r->bssid, 6) == 0) {
            ap = &s_aps[i];
            break;
        }
    }
    if (ap == NULL) {
        /* free slot, or evict the weakest/oldest entry */
        int evict = -1;
        for (int i = 0; i < WIFI_MAX_APS; i++) {
            if (!s_aps[i].used) {
                ap = &s_aps[i];
                break;
            }
            if (evict < 0 || s_aps[i].last_ms < s_aps[evict].last_ms) {
                evict = i;
            }
        }
        if (ap == NULL) {
            ap = &s_aps[evict];
        }
        memset(ap, 0, sizeof(*ap));
        ap->used = true;
        memcpy(ap->bssid, r->bssid, 6);
        ap->first_ms = now;
        ap->seen = 0;
    }
    memcpy(ap->ssid, r->ssid, 32);
    ap->ssid[32] = 0;
    ap->channel = r->primary;
    ap->rssi = r->rssi;
    ap->authmode = (uint8_t)r->authmode;
    ap->pairwise_cipher = (uint8_t)r->pairwise_cipher;
    ap->group_cipher = (uint8_t)r->group_cipher;
    ap->phy_mask = (r->phy_11b ? 0x01 : 0) | (r->phy_11g ? 0x02 : 0) |
                   (r->phy_11n ? 0x04 : 0) | (r->phy_lr ? 0x08 : 0) |
                   (r->phy_11ax ? 0x10 : 0);
    ap->wps = r->wps ? 1 : 0;
    ap->seen++;
    ap->last_ms = now;

    s_ap_count = 0;
    for (int i = 0; i < WIFI_MAX_APS; i++) {
        if (s_aps[i].used) {
            s_ap_count++;
        }
    }
    xSemaphoreGive(s_ap_mutex);
}

static void wifi_event_handler(void *arg, esp_event_base_t event_base,
                               int32_t event_id, void *event_data)
{
    (void)arg;
    if (event_base == WIFI_EVENT) {
        if (event_id == WIFI_EVENT_STA_CONNECTED) {
            if (s_info_mutex) {
                xSemaphoreTake(s_info_mutex, portMAX_DELAY);
            }
            s_sta_connected = true;
            s_sta_connecting = false;
            snprintf(s_sta_state, sizeof(s_sta_state), "已连接(等待IP)");
            if (s_info_mutex) {
                xSemaphoreGive(s_info_mutex);
            }
            ESP_LOGI(TAG, "STA connected");
        } else if (event_id == WIFI_EVENT_STA_DISCONNECTED) {
            wifi_event_sta_disconnected_t *ev = (wifi_event_sta_disconnected_t *)event_data;
            uint8_t reason = ev ? ev->reason : 0;
            if (s_info_mutex) {
                xSemaphoreTake(s_info_mutex, portMAX_DELAY);
            }
            s_sta_connected = false;
            s_sta_connecting = false;
            s_sta_got_ip = false;
            snprintf(s_sta_ip, sizeof(s_sta_ip), "-");
            snprintf(s_sta_gw, sizeof(s_sta_gw), "-");
            snprintf(s_sta_mask, sizeof(s_sta_mask), "-");
            snprintf(s_sta_state, sizeof(s_sta_state), "已断开(原因 %u)", reason);
            if (s_info_mutex) {
                xSemaphoreGive(s_info_mutex);
            }
            ESP_LOGW(TAG, "STA disconnected, reason %u", reason);
        }
    } else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *ev = (ip_event_got_ip_t *)event_data;
        char ipb[16], gwb[16], mkb[16];
        esp_ip4addr_ntoa(&ev->ip_info.ip, ipb, sizeof(ipb));
        esp_ip4addr_ntoa(&ev->ip_info.gw, gwb, sizeof(gwb));
        esp_ip4addr_ntoa(&ev->ip_info.netmask, mkb, sizeof(mkb));
        wifi_ap_record_t ap;
        memset(&ap, 0, sizeof(ap));
        bool have_ap = (esp_wifi_sta_get_ap_info(&ap) == ESP_OK);

        if (s_info_mutex) {
            xSemaphoreTake(s_info_mutex, portMAX_DELAY);
        }
        s_sta_connected = true;
        s_sta_connecting = false;
        s_sta_got_ip = true;
        snprintf(s_sta_ip, sizeof(s_sta_ip), "%s", ipb);
        snprintf(s_sta_gw, sizeof(s_sta_gw), "%s", gwb);
        snprintf(s_sta_mask, sizeof(s_sta_mask), "%s", mkb);
        snprintf(s_sta_state, sizeof(s_sta_state), "已连接(IP就绪)");
        if (have_ap) {
            s_sta_rssi = ap.rssi;
            s_sta_channel = ap.primary;
            memcpy(s_sta_bssid, ap.bssid, 6);
        }
        if (s_info_mutex) {
            xSemaphoreGive(s_info_mutex);
        }
        ESP_LOGI(TAG, "STA got IP %s gw %s", ipb, gwb);
    } else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_LOST_IP) {
        if (s_info_mutex) {
            xSemaphoreTake(s_info_mutex, portMAX_DELAY);
        }
        s_sta_got_ip = false;
        snprintf(s_sta_ip, sizeof(s_sta_ip), "-");
        snprintf(s_sta_gw, sizeof(s_sta_gw), "-");
        snprintf(s_sta_mask, sizeof(s_sta_mask), "-");
        if (s_sta_connected) {
            snprintf(s_sta_state, sizeof(s_sta_state), "已连接(无IP)");
        }
        if (s_info_mutex) {
            xSemaphoreGive(s_info_mutex);
        }
    }
}


typedef struct {
    struct netif *nif;
    uint32_t start;
    uint32_t end;
    uint32_t own;
} wifi_arp_req_ctx_t;

typedef struct {
    struct netif *nif;
    uint32_t gw;
    uint32_t net;
    uint32_t mask;
    int n;
    struct {
        uint32_t ip;
        uint8_t mac[6];
    } items[WIFI_MAX_ARP_HOSTS];
} wifi_arp_col_ctx_t;

static bool wifi_parse_ipv4(const char *s, uint32_t *out)
{
    ip4_addr_t a;
    if (s == NULL || s[0] == 0 || !ip4addr_aton(s, &a)) {
        return false;
    }
    *out = ntohl(ip4_addr_get_u32(&a));
    return true;
}

static void wifi_arp_req_cb(void *arg)
{
    wifi_arp_req_ctx_t *c = (wifi_arp_req_ctx_t *)arg;
    for (uint32_t h = c->start; h <= c->end; h++) {
        if (h == c->own) {
            continue;
        }
        ip4_addr_t target;
        ip4_addr_set_u32(&target, lwip_htonl(h));
        etharp_request(c->nif, &target);
    }
}

static void wifi_arp_collect_cb(void *arg)
{
    wifi_arp_col_ctx_t *c = (wifi_arp_col_ctx_t *)arg;
    c->n = 0;
    for (size_t i = 0; i < 64 && c->n < WIFI_MAX_ARP_HOSTS; i++) {
        ip4_addr_t *ip = NULL;
        struct netif *nif = NULL;
        struct eth_addr *eth = NULL;
        if (!etharp_get_entry(i, &ip, &nif, &eth) || ip == NULL || nif == NULL || eth == NULL) {
            continue;
        }
        if (nif != c->nif) {
            continue;
        }
        uint32_t u = ntohl(ip4_addr_get_u32(ip));
        if ((u & c->mask) != c->net) {
            continue;
        }
        c->items[c->n].ip = u;
        memcpy(c->items[c->n].mac, eth->addr, 6);
        c->n++;
    }
}

static void wifi_arp_merge(const wifi_arp_col_ctx_t *col, uint32_t now)
{
    if (s_arp_mutex) {
        xSemaphoreTake(s_arp_mutex, portMAX_DELAY);
    }
    for (int i = 0; i < col->n; i++) {
        uint32_t u = col->items[i].ip;
        wifi_arp_host_t *h = NULL;
        for (int k = 0; k < WIFI_MAX_ARP_HOSTS; k++) {
            if (s_arp_hosts[k].used &&
                    (((uint32_t)s_arp_hosts[k].ip[0] << 24) |
                     ((uint32_t)s_arp_hosts[k].ip[1] << 16) |
                     ((uint32_t)s_arp_hosts[k].ip[2] << 8) |
                     (uint32_t)s_arp_hosts[k].ip[3]) == u) {
                h = &s_arp_hosts[k];
                break;
            }
        }
        if (h == NULL) {
            int evict = -1;
            for (int k = 0; k < WIFI_MAX_ARP_HOSTS; k++) {
                if (!s_arp_hosts[k].used) {
                    h = &s_arp_hosts[k];
                    break;
                }
                if (evict < 0 || s_arp_hosts[k].last_ms < s_arp_hosts[evict].last_ms) {
                    evict = k;
                }
            }
            if (h == NULL && evict >= 0) {
                h = &s_arp_hosts[evict];
            }
            if (h != NULL) {
                memset(h, 0, sizeof(*h));
                h->used = true;
                h->first_ms = now;
                h->ip[0] = (uint8_t)(u >> 24);
                h->ip[1] = (uint8_t)(u >> 16);
                h->ip[2] = (uint8_t)(u >> 8);
                h->ip[3] = (uint8_t)u;
            }
        }
        if (h != NULL) {
            memcpy(h->mac, col->items[i].mac, 6);
            h->is_gateway = (u == col->gw);
            h->count++;
            h->last_ms = now;
        }
    }
    if (s_arp_mutex) {
        xSemaphoreGive(s_arp_mutex);
    }
}

static void wifi_arp_task(void *arg);

static void wifi_arp_task(void *arg)
{
    (void)arg;
    uint32_t last = 0;
    while (1) {
        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(250));
        uint32_t now = now_ms();
        bool force = s_arp_force;
        if (!force && (!s_arp_auto || (now - last) < 5000)) {
            continue;
        }
        s_arp_force = false;
        last = now;

        wifi_info_t wi;
        wifi_sniffer_get_info(&wi);
        if (!wi.sta_got_ip) {
            set_last_err("Wi-Fi 未获取 IP，无法 ARP");
            continue;
        }
        uint32_t own = 0, mask = 0, gw = 0;
        if (!wifi_parse_ipv4(wi.sta_ip, &own) || !wifi_parse_ipv4(wi.sta_mask, &mask) ||
                !wifi_parse_ipv4(wi.sta_gw, &gw)) {
            set_last_err("IP/掩码解析失败");
            continue;
        }
        struct netif *nif = (struct netif *)esp_netif_get_netif_impl(s_sta_netif);
        if (nif == NULL) {
            set_last_err("STA netif 不可用");
            continue;
        }
        uint32_t net = own & mask;
        uint32_t bcast = net | ~mask;
        if (mask == 0 || bcast <= net + 1) {
            set_last_err("子网无效");
            continue;
        }
        uint32_t end = bcast - 1;
        if (end - net > 256) {
            end = net + 256;
        }
        uint32_t start = net + 1;
        while (start <= end) {
            uint32_t bend = start + 31;
            if (bend > end) {
                bend = end;
            }
            wifi_arp_req_ctx_t rc = { .nif = nif, .start = start, .end = bend, .own = own };
            tcpip_callback_wait(wifi_arp_req_cb, &rc);
            start = bend + 1;
            vTaskDelay(pdMS_TO_TICKS(12));
        }
        vTaskDelay(pdMS_TO_TICKS(800));
        wifi_arp_col_ctx_t col;
        memset(&col, 0, sizeof(col));
        col.nif = nif;
        col.gw = gw;
        col.net = net;
        col.mask = mask;
        tcpip_callback_wait(wifi_arp_collect_cb, &col);
        wifi_arp_merge(&col, now_ms());
        s_arp_sweeps++;
        set_last_err("");
    }
}

void wifi_sniffer_arp_trigger(void)
{
    wifi_sniffer_prepare();
    s_arp_force = true;
    if (s_arp_task_h) {
        xTaskNotifyGive(s_arp_task_h);
    }
}

void wifi_sniffer_arp_set_auto(bool en)
{
    wifi_sniffer_prepare();
    s_arp_auto = en;
    if (en && s_arp_task_h) {
        xTaskNotifyGive(s_arp_task_h);
    }
}

bool wifi_sniffer_arp_auto(void)
{
    return s_arp_auto;
}

uint32_t wifi_sniffer_arp_sweeps(void)
{
    return s_arp_sweeps;
}

int wifi_sniffer_get_arp_hosts(wifi_arp_host_t *out, int max)
{
    if (out == NULL || max <= 0 || s_arp_mutex == NULL) {
        return 0;
    }
    xSemaphoreTake(s_arp_mutex, portMAX_DELAY);
    int n = 0;
    for (int i = 0; i < WIFI_MAX_ARP_HOSTS && n < max; i++) {
        if (s_arp_hosts[i].used) {
            out[n++] = s_arp_hosts[i];
        }
    }
    xSemaphoreGive(s_arp_mutex);
    return n;
}

void wifi_sniffer_clear_arp_hosts(void)
{
    if (s_arp_mutex) {
        xSemaphoreTake(s_arp_mutex, portMAX_DELAY);
    }
    memset(s_arp_hosts, 0, sizeof(s_arp_hosts));
    s_arp_sweeps = 0;
    if (s_arp_mutex) {
        xSemaphoreGive(s_arp_mutex);
    }
}


void wifi_sniffer_clear_captures(void)
{
    if (s_cap_mutex) {
        xSemaphoreTake(s_cap_mutex, portMAX_DELAY);
    }
    memset(s_caps, 0, sizeof(s_caps));
    s_cap_pos = 0;
    s_cap_total = 0;
    if (s_cap_mutex) {
        xSemaphoreGive(s_cap_mutex);
    }
}

int wifi_sniffer_get_captures(wifi_capture_t *out, int max)
{
    if (out == NULL || max <= 0 || s_cap_mutex == NULL) {
        return 0;
    }
    xSemaphoreTake(s_cap_mutex, portMAX_DELAY);
    int n = 0;
    for (int k = 0; k < WIFI_MAX_CAPTURES && n < max; k++) {
        int idx = (s_cap_pos - 1 - k + WIFI_MAX_CAPTURES * 2) % WIFI_MAX_CAPTURES;
        if (s_caps[idx].used) {
            out[n++] = s_caps[idx];
        }
    }
    xSemaphoreGive(s_cap_mutex);
    return n;
}

uint32_t wifi_sniffer_capture_count(void)
{
    return s_cap_total;
}


void wifi_sniffer_data_start(void)
{
    if (!s_data_enabled) {
        wifi_sniffer_clear_data_pkts();
        s_data_enabled = true;
    }
    wifi_data_install_hooks();
}

void wifi_sniffer_data_stop(void)
{
    s_data_enabled = false;
}

bool wifi_sniffer_data_running(void)
{
    return s_data_enabled;
}

void wifi_sniffer_clear_data_pkts(void)
{
    if (s_data_mutex) {
        xSemaphoreTake(s_data_mutex, portMAX_DELAY);
    }
    memset(s_data_pkts, 0, sizeof(s_data_pkts));
    s_data_pos = 0;
    s_data_total = 0;
    s_data_bytes = 0;
    s_data_drops = 0;
    if (s_data_mutex) {
        xSemaphoreGive(s_data_mutex);
    }
}

int wifi_sniffer_get_data_pkts(wifi_data_pkt_t *out, int max)
{
    if (out == NULL || max <= 0 || s_data_mutex == NULL) {
        return 0;
    }
    xSemaphoreTake(s_data_mutex, portMAX_DELAY);
    int n = 0;
    for (int k = 0; k < WIFI_MAX_DATA_PKTS && n < max; k++) {
        int idx = (s_data_pos - 1 - k + WIFI_MAX_DATA_PKTS * 2) % WIFI_MAX_DATA_PKTS;
        if (s_data_pkts[idx].used) {
            out[n++] = s_data_pkts[idx];
        }
    }
    xSemaphoreGive(s_data_mutex);
    return n;
}

bool wifi_sniffer_format_data_detail(uint32_t id, char *buf, size_t sz)
{
    if (buf == NULL || sz == 0) {
        return false;
    }
    buf[0] = 0;
    if (s_data_mutex) {
        xSemaphoreTake(s_data_mutex, portMAX_DELAY);
    }
    wifi_data_pkt_t *p = NULL;
    for (int i = 0; i < WIFI_MAX_DATA_PKTS; i++) {
        if (s_data_pkts[i].used && s_data_pkts[i].id == id) {
            p = &s_data_pkts[i];
            break;
        }
    }
    if (p == NULL) {
        if (s_data_mutex) xSemaphoreGive(s_data_mutex);
        snprintf(buf, sz, "数据包已不在抓包缓冲区。");
        return false;
    }
    wifi_data_pkt_t copy = *p;
    if (s_data_mutex) xSemaphoreGive(s_data_mutex);
    int len = snprintf(buf, sz,
                       "Wi-Fi STA 数据包 #%u\n\n"
                       "时间   : %u.%03u s\n"
                       "方向   : %s\n"
                       "长度   : %u B (捕获 %u B)\n"
                       "摘要   : %s\n\nHex:\n",
                       (unsigned)copy.id,
                       (unsigned)(copy.ts_ms / 1000),
                       (unsigned)(copy.ts_ms % 1000),
                       copy.dir ? "TX 发送" : "RX 接收",
                       (unsigned)copy.len, (unsigned)copy.caplen, copy.summary);
    for (int i = 0; i < copy.caplen && len < (int)sz - 8; i++) {
        if (i % 16 == 0) {
            len += snprintf(buf + len, sz - (size_t)len, "%04x: ", i);
        }
        len += snprintf(buf + len, sz - (size_t)len, "%02x ", copy.data[i]);
        if (i % 16 == 15 || i + 1 == copy.caplen) {
            len += snprintf(buf + len, sz - (size_t)len, "\n");
        }
    }
    return true;
}

uint32_t wifi_sniffer_data_count(void) { return s_data_total; }
uint32_t wifi_sniffer_data_bytes(void) { return s_data_bytes; }
uint32_t wifi_sniffer_data_drops(void) { return s_data_drops; }

void wifi_sniffer_prepare(void)
{
    if (s_done_sem == NULL) {
        s_done_sem = xSemaphoreCreateBinary();
        s_ap_mutex = xSemaphoreCreateMutex();
        s_info_mutex = xSemaphoreCreateMutex();
        s_init_mutex = xSemaphoreCreateMutex();
        s_arp_mutex = xSemaphoreCreateMutex();
        s_cap_mutex = xSemaphoreCreateMutex();
        s_data_mutex = xSemaphoreCreateMutex();
        configASSERT(s_done_sem && s_ap_mutex && s_info_mutex && s_init_mutex && s_arp_mutex && s_cap_mutex && s_data_mutex);
    }
    if (s_arp_task_h == NULL) {
        xTaskCreatePinnedToCore(wifi_arp_task, "wifi_arp", 4096, NULL, 4, &s_arp_task_h, 0);
    }
}

static esp_err_t wifi_ensure_init_locked(void)
{
    if (s_inited) {
        return ESP_OK;
    }
    s_last_err[0] = 0;
    if (s_done_sem == NULL) {
        wifi_sniffer_prepare();
    }
    if (s_records == NULL) {
        s_records = heap_caps_malloc(WIFI_MAX_RECORDS * sizeof(wifi_ap_record_t),
                                     MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (s_records == NULL) {
            s_records = heap_caps_malloc(WIFI_MAX_RECORDS * sizeof(wifi_ap_record_t),
                                         MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
        }
        configASSERT(s_records != NULL);
    }

    if (!s_handlers_registered) {
        esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_event_handler, NULL);
        esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &wifi_event_handler, NULL);
        esp_event_handler_register(IP_EVENT, IP_EVENT_STA_LOST_IP, &wifi_event_handler, NULL);
        s_handlers_registered = true;
    }

    if (s_sta_netif == NULL) {
        s_sta_netif = esp_netif_create_default_wifi_sta();
        if (s_sta_netif == NULL) {
            set_last_err("网络接口创建失败");
            return ESP_FAIL;
        }
    }

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    esp_err_t err = esp_wifi_init(&cfg);
    if (err != ESP_OK) {
        snprintf(s_last_err, sizeof(s_last_err), "初始化: %s", esp_err_to_name(err));
        return err;
    }
    esp_wifi_set_storage(WIFI_STORAGE_RAM);
    err = esp_wifi_set_mode(WIFI_MODE_STA);
    if (err != ESP_OK) {
        snprintf(s_last_err, sizeof(s_last_err), "模式: %s", esp_err_to_name(err));
        return err;
    }
    err = esp_wifi_start();
    if (err != ESP_OK) {
        snprintf(s_last_err, sizeof(s_last_err), "启动: %s", esp_err_to_name(err));
        return err;
    }
    esp_wifi_set_ps(WIFI_PS_NONE);
    wifi_data_install_hooks();

    s_inited = true;
    ESP_LOGI(TAG, "WiFi remote (ESP32-C6) initialized");
    return ESP_OK;
}

static esp_err_t wifi_ensure_init(void)
{
    if (s_inited) {
        return ESP_OK;
    }
    if (s_init_mutex == NULL) {
        wifi_sniffer_prepare();
    }
    xSemaphoreTake(s_init_mutex, portMAX_DELAY);
    esp_err_t err = wifi_ensure_init_locked();
    xSemaphoreGive(s_init_mutex);
    return err;
}

esp_err_t wifi_sniffer_preinit(void)
{
    return wifi_ensure_init();
}

static void wifi_scan_task(void *arg)
{
    (void)arg;
    ESP_LOGI(TAG, "WiFi scan task started");

    while (s_running) {
        int ch = (s_channel_mode == 0) ? s_scan_ch : s_channel_mode;

        wifi_scan_config_t scan_cfg;
        memset(&scan_cfg, 0, sizeof(scan_cfg));
        scan_cfg.channel = (uint8_t)ch;
        scan_cfg.show_hidden = true;
        if (s_scan_active_mode) {
            scan_cfg.scan_type = WIFI_SCAN_TYPE_ACTIVE;
            scan_cfg.scan_time.active.min = WIFI_ACTIVE_SCAN_MIN_MS;
            scan_cfg.scan_time.active.max = WIFI_ACTIVE_SCAN_MAX_MS;
        } else {
            scan_cfg.scan_type = WIFI_SCAN_TYPE_PASSIVE;
            scan_cfg.scan_time.passive = WIFI_PASSIVE_SCAN_MS;
        }

        esp_err_t err = esp_wifi_scan_start(&scan_cfg, true);
        if (err != ESP_OK) {
            char msg[48];
            snprintf(msg, sizeof(msg), "扫描: %s", esp_err_to_name(err));
            set_last_err(msg);
            vTaskDelay(pdMS_TO_TICKS(400));
            continue;
        }

        uint16_t num = 0;
        esp_err_t get_num_err = esp_wifi_scan_get_ap_num(&num);
        if (get_num_err != ESP_OK) {
            char msg[48];
            snprintf(msg, sizeof(msg), "AP数量: %s", esp_err_to_name(get_num_err));
            set_last_err(msg);
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }
        if (num > WIFI_MAX_RECORDS) {
            num = WIFI_MAX_RECORDS;
        }
        if (num > 0) {
            esp_err_t rec_err = esp_wifi_scan_get_ap_records(&num, s_records);
            if (rec_err == ESP_OK) {
                s_last_num = num;
                s_scans++;
                set_last_err("");
                for (int i = 0; i < num; i++) {
                    wifi_update_ap(&s_records[i]);
                    s_sightings++;
                    if (s_cap_mutex) {
                        xSemaphoreTake(s_cap_mutex, portMAX_DELAY);
                        wifi_capture_t *c = &s_caps[s_cap_pos];
                        memset(c, 0, sizeof(*c));
                        c->used = true;
                        c->id = ++s_cap_seq;
                        c->ts_ms = now_ms();
                        memcpy(c->bssid, s_records[i].bssid, 6);
                        snprintf(c->ssid, sizeof(c->ssid), "%.32s", (const char *)s_records[i].ssid);
                        c->hidden = c->ssid[0] ? 0 : 1;
                        c->channel = s_records[i].primary;
                        c->rssi = s_records[i].rssi;
                        c->authmode = s_records[i].authmode;
                        c->cipher = s_records[i].pairwise_cipher;
                        c->wps = (s_records[i].wps >> 4) & 1;
                        c->len = (uint16_t)(sizeof(wifi_ap_record_t) + (c->hidden ? 0 : strlen(c->ssid)));
                        s_cap_pos = (s_cap_pos + 1) % WIFI_MAX_CAPTURES;
                        s_cap_total++;
                        xSemaphoreGive(s_cap_mutex);
                    }
                }
            } else {
                char msg[48];
                snprintf(msg, sizeof(msg), "AP记录: %s", esp_err_to_name(rec_err));
                set_last_err(msg);
            }
        } else {
            s_last_num = 0;
            esp_wifi_clear_ap_list();
            s_scans++;
            set_last_err("");
        }

        s_scan_ch = (s_scan_ch % WIFI_MAX_CHANNEL) + 1;
        vTaskDelay(pdMS_TO_TICKS(20));
    }

    ESP_LOGI(TAG, "WiFi scan task stopped");
    if (s_done_sem) {
        xSemaphoreGive(s_done_sem);
    }
    vTaskDelete(NULL);
}

esp_err_t wifi_sniffer_start(void)
{
    if (s_running) {
        return ESP_OK;
    }
    esp_err_t err = wifi_ensure_init();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "WiFi init failed: %s", esp_err_to_name(err));
        return err;
    }

    if (s_task != NULL && s_done_sem != NULL) {
        xSemaphoreTake(s_done_sem, pdMS_TO_TICKS(500));
        s_task = NULL;
    }

    s_sightings = 0;
    s_drops = 0;
    s_scans = 0;
    s_last_num = 0;
    set_last_err("");
    s_scan_ch = 1;
    if (s_done_sem) {
        xSemaphoreTake(s_done_sem, 0);
    }
    s_running = true;

    BaseType_t ok = xTaskCreatePinnedToCore(wifi_scan_task, "wifi_scan",
                                            WIFI_SCAN_TASK_STACK, NULL,
                                            WIFI_SCAN_TASK_PRIO, &s_task, 0);
    if (ok != pdPASS) {
        s_running = false;
        s_task = NULL;
        set_last_err("任务内存不足");
        return ESP_FAIL;
    }
    ESP_LOGI(TAG, "WiFi capture started");
    return ESP_OK;
}

void wifi_sniffer_stop(void)
{
    if (!s_running && s_task == NULL) {
        return;
    }
    s_running = false;
    if (s_task != NULL && s_done_sem != NULL) {
        if (xSemaphoreTake(s_done_sem, pdMS_TO_TICKS(2500)) == pdTRUE) {
            s_task = NULL;
        }
    }
    ESP_LOGI(TAG, "WiFi capture stopped");
}

void wifi_sniffer_next_channel(void)
{
    if (s_channel_mode >= WIFI_MAX_CHANNEL) {
        s_channel_mode = 0;
    } else {
        s_channel_mode++;
    }
    if (s_channel_mode == 0) {
        s_scan_ch = 1;
    }
}

int wifi_sniffer_channel_mode(void)
{
    return s_channel_mode;
}

int wifi_sniffer_scan_channel(void)
{
    return (s_channel_mode == 0) ? s_scan_ch : s_channel_mode;
}

const char *wifi_sniffer_channel_str(void)
{
    static char buf[16];
    if (s_channel_mode == 0) {
        snprintf(buf, sizeof(buf), "自动");
    } else {
        snprintf(buf, sizeof(buf), "%d", (int)s_channel_mode);
    }
    return buf;
}

void wifi_sniffer_toggle_scan_mode(void)
{
    s_scan_active_mode = !s_scan_active_mode;
}

bool wifi_sniffer_scan_mode_active(void)
{
    return s_scan_active_mode;
}

int wifi_sniffer_get_aps(wifi_ap_t *out, int max)
{
    if (out == NULL || max <= 0 || s_ap_mutex == NULL) {
        return 0;
    }
    xSemaphoreTake(s_ap_mutex, portMAX_DELAY);
    int n = 0;
    for (int i = 0; i < WIFI_MAX_APS && n < max; i++) {
        if (s_aps[i].used) {
            out[n++] = s_aps[i];
        }
    }
    xSemaphoreGive(s_ap_mutex);
    return n;
}

void wifi_sniffer_clear_aps(void)
{
    wifi_sniffer_clear_captures();
    if (s_ap_mutex) {
        xSemaphoreTake(s_ap_mutex, portMAX_DELAY);
        memset(s_aps, 0, sizeof(s_aps));
        s_ap_count = 0;
        xSemaphoreGive(s_ap_mutex);
    }
    s_sightings = 0;
    s_scans = 0;
    s_drops = 0;
    s_last_num = 0;
}

esp_err_t wifi_sniffer_connect(const char *ssid, const char *pass)
{
    if (ssid == NULL || ssid[0] == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    esp_err_t err = wifi_ensure_init();
    if (err != ESP_OK) {
        return err;
    }
    if (s_running) {
        wifi_sniffer_stop();
    }

    wifi_config_t wc;
    memset(&wc, 0, sizeof(wc));
    size_t slen = strnlen(ssid, sizeof(wc.sta.ssid));
    memcpy(wc.sta.ssid, ssid, slen);
    const char *pw = pass ? pass : "";
    size_t plen = strnlen(pw, sizeof(wc.sta.password));
    memcpy(wc.sta.password, pw, plen);
    wc.sta.threshold.authmode = WIFI_AUTH_OPEN;
    wc.sta.pmf_cfg.capable = true;

    if (s_info_mutex) {
        xSemaphoreTake(s_info_mutex, portMAX_DELAY);
    }
    s_sta_connecting = true;
    s_sta_connected = false;
    s_sta_got_ip = false;
    snprintf(s_sta_ssid, sizeof(s_sta_ssid), "%.32s", ssid);
    snprintf(s_sta_ip, sizeof(s_sta_ip), "-");
    snprintf(s_sta_gw, sizeof(s_sta_gw), "-");
    snprintf(s_sta_mask, sizeof(s_sta_mask), "-");
    snprintf(s_sta_state, sizeof(s_sta_state), "正在连接 %.20s", ssid);
    if (s_info_mutex) {
        xSemaphoreGive(s_info_mutex);
    }

    esp_wifi_disconnect();
    err = esp_wifi_set_config(WIFI_IF_STA, &wc);
    if (err != ESP_OK) {
        snprintf(s_sta_state, sizeof(s_sta_state), "配置失败: %.20s", esp_err_to_name(err));
        s_sta_connecting = false;
        return err;
    }
    err = esp_wifi_connect();
    if (err != ESP_OK) {
        snprintf(s_sta_state, sizeof(s_sta_state), "连接失败: %.20s", esp_err_to_name(err));
        s_sta_connecting = false;
        return err;
    }
    ESP_LOGI(TAG, "STA connecting to %.32s", ssid);
    return ESP_OK;
}

void wifi_sniffer_disconnect(void)
{
    if (!s_inited) {
        return;
    }
    esp_wifi_disconnect();
    if (s_info_mutex) {
        xSemaphoreTake(s_info_mutex, portMAX_DELAY);
    }
    s_sta_connecting = false;
    if (s_sta_connected || s_sta_got_ip) {
        snprintf(s_sta_state, sizeof(s_sta_state), "正在断开...");
    }
    if (s_info_mutex) {
        xSemaphoreGive(s_info_mutex);
    }
    ESP_LOGI(TAG, "STA disconnect requested");
}

void wifi_sniffer_get_info(wifi_info_t *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->inited = s_inited;
    out->scanning = s_running;
    out->scan_active_mode = s_scan_active_mode;
    out->channel_mode = s_channel_mode;
    out->cur_ch = s_scan_ch;
    out->scans = s_scans;
    out->sightings = s_sightings;
    out->drops = s_drops;
    out->ap_count = s_ap_count;
    out->sta_netif_ready = (s_sta_netif != NULL);
    if (s_info_mutex) {
        xSemaphoreTake(s_info_mutex, portMAX_DELAY);
    }
    out->sta_connecting = s_sta_connecting;
    out->sta_connected = s_sta_connected;
    out->sta_got_ip = s_sta_got_ip;
    snprintf(out->sta_state, sizeof(out->sta_state), "%s", s_sta_state);
    snprintf(out->sta_ssid, sizeof(out->sta_ssid), "%s", s_sta_ssid);
    snprintf(out->sta_ip, sizeof(out->sta_ip), "%s", s_sta_ip);
    snprintf(out->sta_gw, sizeof(out->sta_gw), "%s", s_sta_gw);
    snprintf(out->sta_mask, sizeof(out->sta_mask), "%s", s_sta_mask);
    out->sta_rssi = s_sta_rssi;
    out->sta_channel = s_sta_channel;
    memcpy(out->sta_bssid, s_sta_bssid, 6);
    snprintf(out->last_err, sizeof(out->last_err), "%s", s_last_err);
    if (s_info_mutex) {
        xSemaphoreGive(s_info_mutex);
    }
}

void wifi_sniffer_get_status(sniffer_status_t *st)
{
    if (st == NULL) {
        return;
    }
    memset(st, 0, sizeof(*st));
    wifi_info_t info;
    wifi_sniffer_get_info(&info);
    st->initialized = info.inited;
    st->running = info.scanning;
    st->link_up = info.sta_got_ip || info.scanning;
    st->packets = info.sightings;
    st->bytes = 0;
    st->drops = info.drops;

    if (!info.inited) {
        snprintf(st->state, sizeof(st->state), "空闲");
    } else if (info.scanning) {
        if (info.last_err[0]) {
            snprintf(st->state, sizeof(st->state), "Error: %.30s", info.last_err);
        } else {
            snprintf(st->state, sizeof(st->state), "Scanning ch %d (%s)",
                     info.cur_ch, info.scan_active_mode ? "ACT" : "PAS");
        }
    } else if (info.sta_connecting) {
        snprintf(st->state, sizeof(st->state), "STA connecting");
    } else if (info.sta_got_ip) {
        snprintf(st->state, sizeof(st->state), "STA %s", info.sta_ip);
    } else {
        snprintf(st->state, sizeof(st->state), "Ready");
    }

    if (info.scanning) {
        snprintf(st->info, sizeof(st->info), "APs %d | Scans %" PRIu32 " | CH %s | %s%s",
                 info.ap_count, info.scans, wifi_sniffer_channel_str(),
                 info.scan_active_mode ? "ACTIVE" : "PASSIVE",
                 info.last_err[0] ? " | err" : "");
    } else if (info.sta_ssid[0]) {
        snprintf(st->info, sizeof(st->info), "SSID %.20s | IP %s | GW %s",
                 info.sta_ssid, info.sta_ip, info.sta_gw);
    } else {
        snprintf(st->info, sizeof(st->info), "APs %d | STA %s", info.ap_count, info.sta_state);
    }
}
