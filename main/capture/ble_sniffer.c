/*
 * P4 NETLAB - 蓝牙抓包与分析实现
 * 文件: ble_sniffer.c
 *
 * 基于 NimBLE Host 实现 BLE 广播扫描、设备与广播记录缓存、GATT 连接/服务特征发现、自动订阅通知与读取可读特征、GATT 数据包抓包。
 */

#include "ble_sniffer.h"

#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <inttypes.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "host/ble_hs.h"
#include "host/util/util.h"

static const char *TAG = "ble_sniffer";

#define BLE_MAX_SVCS 12
#define BLE_MAX_CHRS 32
#define BLE_GATT_UUID_LEN 40

typedef struct {
    uint16_t start_handle;
    uint16_t end_handle;
    char uuid[BLE_GATT_UUID_LEN];
} gatt_svc_t;

typedef struct {
    uint8_t svc_idx;
    uint16_t val_handle;
    uint8_t properties;
    char uuid[BLE_GATT_UUID_LEN];
} gatt_chr_t;

static bool s_inited = false;
static SemaphoreHandle_t s_init_mutex = NULL;
static volatile bool s_running = false;
static volatile bool s_synced = false;
static volatile bool s_scan_active = false;
static volatile bool s_passive_mode = false;
static uint8_t s_own_addr_type = 0;
static char s_last_err[48] = "";

static volatile uint32_t s_adv_total = 0;
static volatile uint32_t s_adv_bytes = 0;
static volatile uint32_t s_drops = 0;
static volatile uint32_t s_c_adv_ind = 0, s_c_adv_direct = 0, s_c_adv_scan = 0;
static volatile uint32_t s_c_adv_nonconn = 0, s_c_scan_rsp = 0, s_c_other = 0;
static volatile uint32_t s_dev_count = 0;

static ble_dev_t s_devs[BLE_MAX_DEVS];
static SemaphoreHandle_t s_dev_mutex = NULL;

static ble_capture_t s_caps[BLE_MAX_CAPTURES];
static int s_cap_pos = 0;
static uint32_t s_cap_seq = 0;
static uint32_t s_cap_total = 0;
static SemaphoreHandle_t s_cap_mutex = NULL;

static ble_data_pkt_t s_data_pkts[BLE_MAX_DATA_PKTS];
static int s_data_pos = 0;
static uint32_t s_data_seq = 0;
static uint32_t s_data_total = 0;
static SemaphoreHandle_t s_data_mutex = NULL;

static volatile bool s_gatt_busy = false;
static volatile bool s_gatt_connected = false;
static volatile uint16_t s_gatt_conn = BLE_HS_CONN_HANDLE_NONE;
static char s_gatt_state[48] = "空闲";
static uint16_t s_gatt_mtu = 23;
static uint8_t s_gatt_peer_addr[6];
static uint8_t s_gatt_peer_type = 0;
static gatt_svc_t s_svcs[BLE_MAX_SVCS];
static int s_svc_count = 0;
static gatt_chr_t s_chrs[BLE_MAX_CHRS];
static int s_chr_count = 0;
static int s_disc_svc_idx = 0;
static SemaphoreHandle_t s_gatt_mutex = NULL;

static int ble_gap_event(struct ble_gap_event *event, void *arg);
static int chr_disc_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                       const struct ble_gatt_chr *chr, void *arg);

static uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

static void fmt_addr(const uint8_t val[6], char *out, size_t n)
{
    snprintf(out, n, "%02x:%02x:%02x:%02x:%02x:%02x",
             val[5], val[4], val[3], val[2], val[1], val[0]);
}

static void gatt_set_state(const char *fmt, ...)
{
    if (s_gatt_mutex) {
        xSemaphoreTake(s_gatt_mutex, portMAX_DELAY);
    }
    va_list args;
    va_start(args, fmt);
    vsnprintf(s_gatt_state, sizeof(s_gatt_state), fmt, args);
    va_end(args);
    if (s_gatt_mutex) {
        xSemaphoreGive(s_gatt_mutex);
    }
}


static void ble_data_push(uint8_t dir, uint16_t handle, const uint8_t *data, uint16_t len)
{
    if (s_data_mutex == NULL) {
        return;
    }
    xSemaphoreTake(s_data_mutex, portMAX_DELAY);
    ble_data_pkt_t *p = &s_data_pkts[s_data_pos];
    memset(p, 0, sizeof(*p));
    p->used = true;
    p->id = ++s_data_seq;
    p->ts_ms = now_ms();
    p->dir = dir;
    p->attr_handle = handle;
    p->len = len;
    if (data && len > 0) {
        int n = len > BLE_DATA_CAPLEN ? BLE_DATA_CAPLEN : len;
        memcpy(p->data, data, n);
    }
    s_data_pos = (s_data_pos + 1) % BLE_MAX_DATA_PKTS;
    s_data_total++;
    xSemaphoreGive(s_data_mutex);
}

static int ble_read_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                       struct ble_gatt_attr *attr, void *arg)
{
    (void)conn_handle;
    (void)arg;
    if (error && error->status == 0 && attr && attr->om) {
        uint8_t buf[BLE_DATA_CAPLEN];
        int n = attr->om->om_len;
        if (n > BLE_DATA_CAPLEN) n = BLE_DATA_CAPLEN;
        os_mbuf_copydata(attr->om, 0, n, buf);
        ble_data_push(1, attr->handle, buf, (uint16_t)attr->om->om_len);
    }
    return 0;
}

static void ble_store_adv(const struct ble_gap_disc_desc *d)
{
    if (s_dev_mutex == NULL) {
        return;
    }
    uint32_t now = now_ms();
    char name[32] = {0};
    bool name_valid = false;
    bool flags_valid = false;
    uint8_t flags = 0;
    bool tx_valid = false;
    int8_t tx_power = 0;
    bool mfr_valid = false;
    uint16_t mfr_id = 0;
    uint8_t mfr_len = 0;
    uint8_t mfr_data[8] = {0};
    uint16_t uuids[BLE_MAX_UUIDS] = {0};
    uint8_t uuid_count = 0;

    const uint8_t *data = d->data;
    uint8_t len = d->length_data;
    int i = 0;
    while (data != NULL && i + 1 < len) {
        uint8_t l = data[i];
        if (l == 0 || (i + 1 + l) > len) {
            break;
        }
        uint8_t type = data[i + 1];
        const uint8_t *v = &data[i + 2];
        uint8_t vl = (uint8_t)(l - 1);
        if ((type == 0x08 || type == 0x09) && vl > 0) {
            if (!name_valid || type == 0x09) {
                size_t n = vl < (sizeof(name) - 1) ? vl : (sizeof(name) - 1);
                for (size_t k = 0; k < n; k++) {
                    char c = (char)v[k];
                    name[k] = (c >= 32 && c < 127) ? c : '.';
                }
                name[n] = 0;
                name_valid = true;
            }
        } else if (type == 0x01 && vl >= 1) {
            flags = v[0];
            flags_valid = true;
        } else if (type == 0x0A && vl >= 1) {
            tx_power = (int8_t)v[0];
            tx_valid = true;
        } else if (type == 0xFF && vl >= 2) {
            mfr_id = (uint16_t)v[0] | ((uint16_t)v[1] << 8);
            mfr_valid = true;
            uint8_t n = (uint8_t)(vl - 2);
            if (n > sizeof(mfr_data)) {
                n = sizeof(mfr_data);
            }
            memcpy(mfr_data, v + 2, n);
            mfr_len = n;
        } else if ((type == 0x02 || type == 0x03) && vl >= 2) {
            for (int k = 0; k + 1 < vl && uuid_count < BLE_MAX_UUIDS; k += 2) {
                uuids[uuid_count++] = (uint16_t)v[k] | ((uint16_t)v[k + 1] << 8);
            }
        }
        i += 1 + l;
    }

    if (s_cap_mutex) {
        xSemaphoreTake(s_cap_mutex, portMAX_DELAY);
        ble_capture_t *c = &s_caps[s_cap_pos];
        memset(c, 0, sizeof(*c));
        c->used = true;
        c->id = ++s_cap_seq;
        c->ts_ms = now;
        memcpy(c->addr, d->addr.val, 6);
        c->addr_type = d->addr.type;
        c->evt_type = d->event_type;
        c->rssi = d->rssi;
        c->len = d->length_data;
        c->name_valid = name_valid;
        snprintf(c->name, sizeof(c->name), "%s", name);
        c->mfr_valid = mfr_valid;
        c->mfr_id = mfr_id;
        s_cap_pos = (s_cap_pos + 1) % BLE_MAX_CAPTURES;
        s_cap_total++;
        xSemaphoreGive(s_cap_mutex);
    }

    xSemaphoreTake(s_dev_mutex, portMAX_DELAY);
    ble_dev_t *dev = NULL;
    for (int k = 0; k < BLE_MAX_DEVS; k++) {
        if (s_devs[k].used && s_devs[k].addr_type == d->addr.type &&
                memcmp(s_devs[k].addr, d->addr.val, 6) == 0) {
            dev = &s_devs[k];
            break;
        }
    }
    if (dev == NULL) {
        int evict = -1;
        for (int k = 0; k < BLE_MAX_DEVS; k++) {
            if (!s_devs[k].used) {
                dev = &s_devs[k];
                break;
            }
            if (evict < 0 || s_devs[k].last_ms < s_devs[evict].last_ms) {
                evict = k;
            }
        }
        if (dev == NULL) {
            dev = &s_devs[evict];
        }
        memset(dev, 0, sizeof(*dev));
        dev->used = true;
        memcpy(dev->addr, d->addr.val, 6);
        dev->addr_type = d->addr.type;
        dev->evt_type = d->event_type;
        dev->first_ms = now;
    }
    if (d->event_type != 4 || dev->count == 0) {
        dev->evt_type = d->event_type;
    }
    dev->rssi = d->rssi;
    dev->len = d->length_data;
    dev->count++;
    dev->last_ms = now;
    if (name_valid) {
        snprintf(dev->name, sizeof(dev->name), "%s", name);
        dev->name_valid = true;
    }
    if (flags_valid) {
        dev->flags_valid = true;
        dev->flags = flags;
    }
    if (tx_valid) {
        dev->tx_power_valid = true;
        dev->tx_power = tx_power;
    }
    if (mfr_valid) {
        dev->mfr_valid = true;
        dev->mfr_id = mfr_id;
        dev->mfr_len = mfr_len;
        memcpy(dev->mfr_data, mfr_data, mfr_len);
    }
    if (uuid_count > 0) {
        dev->uuid_count = uuid_count;
        memcpy(dev->uuids, uuids, uuid_count * sizeof(uint16_t));
    }
    s_dev_count = 0;
    for (int k = 0; k < BLE_MAX_DEVS; k++) {
        if (s_devs[k].used) {
            s_dev_count++;
        }
    }
    xSemaphoreGive(s_dev_mutex);
}

static void ble_start_scan(void)
{
    if (!s_synced) {
        return;
    }
    struct ble_gap_disc_params dp;
    memset(&dp, 0, sizeof(dp));
    dp.itvl = 0x80;   /* 80 ms */
    dp.window = 0x50; /* 50 ms */
    dp.filter_policy = 0;
    dp.limited = 0;
    dp.passive = s_passive_mode ? 1 : 0;
    dp.filter_duplicates = 0;

    int rc = ble_gap_disc(s_own_addr_type, BLE_HS_FOREVER, &dp, ble_gap_event, NULL);
    if (rc == 0 || rc == BLE_HS_EALREADY) {
        s_scan_active = true;
        s_last_err[0] = 0;
        ESP_LOGI(TAG, "BLE scan started (%s)", s_passive_mode ? "passive" : "active");
    } else {
        snprintf(s_last_err, sizeof(s_last_err), "disc rc %d", rc);
        ESP_LOGE(TAG, "ble_gap_disc failed: %d", rc);
    }
}

static void gatt_start_next_chr_disc(void)
{
    uint16_t conn;
    int idx;
    uint16_t start = 0, end = 0;
    if (s_gatt_mutex) {
        xSemaphoreTake(s_gatt_mutex, portMAX_DELAY);
    }
    conn = s_gatt_conn;
    idx = s_disc_svc_idx;
    if (idx < s_svc_count) {
        start = s_svcs[idx].start_handle;
        end = s_svcs[idx].end_handle;
    }
    bool done = (idx >= s_svc_count);
    if (s_gatt_mutex) {
        xSemaphoreGive(s_gatt_mutex);
    }
    if (done || conn == BLE_HS_CONN_HANDLE_NONE) {
        gatt_set_state("就绪 (%d 服务, %d 特征)，自动订阅/读取", s_svc_count, s_chr_count);
        if (conn != BLE_HS_CONN_HANDLE_NONE) {
            for (int i = 0; i < s_chr_count && i < BLE_MAX_CHRS; i++) {
                uint16_t vh = s_chrs[i].val_handle;
                uint8_t props = s_chrs[i].properties;
                if (props & (BLE_GATT_CHR_PROP_NOTIFY | BLE_GATT_CHR_PROP_INDICATE)) {
                    uint8_t v[2] = { (props & BLE_GATT_CHR_PROP_NOTIFY) ? 1 : 2, 0 };
                    ble_gattc_write_flat(conn, (uint16_t)(vh + 1), v, 2, NULL, NULL);
                }
                if (props & BLE_GATT_CHR_PROP_READ) {
                    ble_gattc_read(conn, vh, ble_read_cb, NULL);
                }
            }
        }
        s_gatt_busy = false;
        return;
    }
    int rc = ble_gattc_disc_all_chrs(conn, start, end, chr_disc_cb, (void *)(intptr_t)idx);
    if (rc != 0) {
        gatt_set_state("特征发现错误 %d", rc);
    }
}

static int chr_disc_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                       const struct ble_gatt_chr *chr, void *arg)
{
    (void)conn_handle;
    int idx = (int)(intptr_t)arg;
    if (error->status == BLE_HS_EDONE) {
        if (s_gatt_mutex) {
            xSemaphoreTake(s_gatt_mutex, portMAX_DELAY);
        }
        s_disc_svc_idx = idx + 1;
        if (s_gatt_mutex) {
            xSemaphoreGive(s_gatt_mutex);
        }
        gatt_start_next_chr_disc();
        return 0;
    }
    if (error->status != 0 || chr == NULL) {
        return 0;
    }
    char uuid[BLE_GATT_UUID_LEN];
    ble_uuid_to_str(&chr->uuid.u, uuid);
    if (s_gatt_mutex) {
        xSemaphoreTake(s_gatt_mutex, portMAX_DELAY);
    }
    if (s_chr_count < BLE_MAX_CHRS) {
        gatt_chr_t *c = &s_chrs[s_chr_count++];
        c->svc_idx = (uint8_t)idx;
        c->val_handle = chr->val_handle;
        c->properties = chr->properties;
        snprintf(c->uuid, sizeof(c->uuid), "%s", uuid);
    }
    if (s_gatt_mutex) {
        xSemaphoreGive(s_gatt_mutex);
    }
    gatt_set_state("正在发现特征... (%d)", s_chr_count);
    return 0;
}

static int svc_disc_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                       const struct ble_gatt_svc *service, void *arg)
{
    (void)conn_handle;
    (void)arg;
    if (error->status == BLE_HS_EDONE) {
        gatt_set_state("服务发现完成 (%d)", s_svc_count);
        if (s_gatt_mutex) {
            xSemaphoreTake(s_gatt_mutex, portMAX_DELAY);
        }
        s_disc_svc_idx = 0;
        if (s_gatt_mutex) {
            xSemaphoreGive(s_gatt_mutex);
        }
        gatt_start_next_chr_disc();
        return 0;
    }
    if (error->status != 0 || service == NULL) {
        gatt_set_state("Svc disc error 0x%x", error->status);
        return 0;
    }
    char uuid[BLE_GATT_UUID_LEN];
    ble_uuid_to_str(&service->uuid.u, uuid);
    if (s_gatt_mutex) {
        xSemaphoreTake(s_gatt_mutex, portMAX_DELAY);
    }
    if (s_svc_count < BLE_MAX_SVCS) {
        gatt_svc_t *sv = &s_svcs[s_svc_count++];
        sv->start_handle = service->start_handle;
        sv->end_handle = service->end_handle;
        snprintf(sv->uuid, sizeof(sv->uuid), "%s", uuid);
    }
    if (s_gatt_mutex) {
        xSemaphoreGive(s_gatt_mutex);
    }
    gatt_set_state("正在发现服务... (%d)", s_svc_count);
    return 0;
}

static int ble_gap_event(struct ble_gap_event *event, void *arg)
{
    (void)arg;
    switch (event->type) {
    case BLE_GAP_EVENT_DISC: {
        const struct ble_gap_disc_desc *d = &event->disc;
        switch (d->event_type) {
        case 0: s_c_adv_ind++; break;
        case 1: s_c_adv_direct++; break;
        case 2: s_c_adv_scan++; break;
        case 3: s_c_adv_nonconn++; break;
        case 4: s_c_scan_rsp++; break;
        default: s_c_other++; break;
        }
        s_adv_total++;
        s_adv_bytes += d->length_data;
        ble_store_adv(d);
        break;
    }
    case BLE_GAP_EVENT_DISC_COMPLETE:
        s_scan_active = false;
        ESP_LOGI(TAG, "BLE scan complete, reason=%d", event->disc_complete.reason);
        if (s_running && s_synced) {
            ble_start_scan();
        }
        break;
    case BLE_GAP_EVENT_CONNECT:
        if (event->connect.status == 0) {
            s_gatt_conn = event->connect.conn_handle;
            s_gatt_connected = true;
            s_gatt_busy = true;
            gatt_set_state("已连接，正在发现服务...");
            int rc = ble_gattc_disc_all_svcs(event->connect.conn_handle, svc_disc_cb, NULL);
            if (rc != 0) {
                gatt_set_state("服务发现错误 %d", rc);
            }
        } else {
            s_gatt_busy = false;
            s_gatt_connected = false;
            s_gatt_conn = BLE_HS_CONN_HANDLE_NONE;
            gatt_set_state("连接失败(状态 %d)", event->connect.status);
        }
        break;
    case BLE_GAP_EVENT_DISCONNECT:
        s_gatt_conn = BLE_HS_CONN_HANDLE_NONE;
        s_gatt_connected = false;
        s_gatt_busy = false;
        gatt_set_state("已断开(原因 %d)", event->disconnect.reason);
        break;
    case BLE_GAP_EVENT_MTU:
        s_gatt_mtu = event->mtu.value;
        break;
    case BLE_GAP_EVENT_NOTIFY_RX: {
        struct os_mbuf *om = event->notify_rx.om;
        if (om != NULL) {
            uint8_t buf[BLE_DATA_CAPLEN];
            int n = om->om_len;
            if (n > BLE_DATA_CAPLEN) n = BLE_DATA_CAPLEN;
            os_mbuf_copydata(om, 0, n, buf);
            ble_data_push(event->notify_rx.indication ? 3 : 0, event->notify_rx.attr_handle,
                          buf, (uint16_t)om->om_len);
        }
        break;
    }
    default:
        break;
    }
    return 0;
}

static void ble_on_reset(int reason)
{
    ESP_LOGW(TAG, "NimBLE host reset, reason=%d", reason);
    s_synced = false;
    s_scan_active = false;
    snprintf(s_last_err, sizeof(s_last_err), "host reset %d", reason);
}

static void ble_on_sync(void)
{
    int rc = ble_hs_util_ensure_addr(0);
    if (rc != 0) {
        ESP_LOGW(TAG, "ble_hs_util_ensure_addr rc=%d", rc);
    }
    rc = ble_hs_id_infer_auto(0, &s_own_addr_type);
    if (rc != 0) {
        ESP_LOGE(TAG, "ble_hs_id_infer_auto rc=%d", rc);
        snprintf(s_last_err, sizeof(s_last_err), "addr rc %d", rc);
        return;
    }
    s_synced = true;
    s_last_err[0] = 0;
    ESP_LOGI(TAG, "NimBLE host synced, addr_type=%u", s_own_addr_type);
    if (s_running) {
        ble_start_scan();
    }
}

static void ble_host_task(void *param)
{
    (void)param;
    ESP_LOGI(TAG, "BLE host task started");
    nimble_port_run();
    nimble_port_freertos_deinit();
}


int ble_sniffer_get_captures(ble_capture_t *out, int max)
{
    if (out == NULL || max <= 0 || s_cap_mutex == NULL) {
        return 0;
    }
    xSemaphoreTake(s_cap_mutex, portMAX_DELAY);
    int n = 0;
    for (int k = 0; k < BLE_MAX_CAPTURES && n < max; k++) {
        int idx = (s_cap_pos - 1 - k + BLE_MAX_CAPTURES * 2) % BLE_MAX_CAPTURES;
        if (s_caps[idx].used) {
            out[n++] = s_caps[idx];
        }
    }
    xSemaphoreGive(s_cap_mutex);
    return n;
}

void ble_sniffer_clear_captures(void)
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

uint32_t ble_sniffer_capture_count(void)
{
    return s_cap_total;
}


int ble_sniffer_get_data_pkts(ble_data_pkt_t *out, int max)
{
    if (out == NULL || max <= 0 || s_data_mutex == NULL) {
        return 0;
    }
    xSemaphoreTake(s_data_mutex, portMAX_DELAY);
    int n = 0;
    for (int k = 0; k < BLE_MAX_DATA_PKTS && n < max; k++) {
        int idx = (s_data_pos - 1 - k + BLE_MAX_DATA_PKTS * 2) % BLE_MAX_DATA_PKTS;
        if (s_data_pkts[idx].used) {
            out[n++] = s_data_pkts[idx];
        }
    }
    xSemaphoreGive(s_data_mutex);
    return n;
}

void ble_sniffer_clear_data_pkts(void)
{
    if (s_data_mutex) {
        xSemaphoreTake(s_data_mutex, portMAX_DELAY);
    }
    memset(s_data_pkts, 0, sizeof(s_data_pkts));
    s_data_pos = 0;
    s_data_total = 0;
    if (s_data_mutex) {
        xSemaphoreGive(s_data_mutex);
    }
}

bool ble_sniffer_format_data_detail(uint32_t id, char *buf, size_t sz)
{
    if (buf == NULL || sz == 0) return false;
    buf[0] = 0;
    if (s_data_mutex) xSemaphoreTake(s_data_mutex, portMAX_DELAY);
    ble_data_pkt_t *p = NULL;
    for (int i = 0; i < BLE_MAX_DATA_PKTS; i++) {
        if (s_data_pkts[i].used && s_data_pkts[i].id == id) {
            p = &s_data_pkts[i];
            break;
        }
    }
    if (p == NULL) {
        if (s_data_mutex) xSemaphoreGive(s_data_mutex);
        snprintf(buf, sz, "GATT 数据包已不在缓冲区。");
        return false;
    }
    ble_data_pkt_t copy = *p;
    if (s_data_mutex) xSemaphoreGive(s_data_mutex);
    static const char *dirs[] = {"GATT 通知", "GATT 读取", "GATT 写入", "GATT 指示"};
    int len = snprintf(buf, sz,
                       "BLE GATT 数据包 #%u\n\n"
                       "时间   : %u.%03u s\n"
                       "类型   : %s\n"
                       "句柄   : 0x%04x\n"
                       "长度   : %u B\n\nHex:\n",
                       (unsigned)copy.id,
                       (unsigned)(copy.ts_ms / 1000), (unsigned)(copy.ts_ms % 1000),
                       dirs[copy.dir <= 3 ? copy.dir : 0],
                       copy.attr_handle, (unsigned)copy.len);
    int n = copy.len > BLE_DATA_CAPLEN ? BLE_DATA_CAPLEN : copy.len;
    for (int i = 0; i < n && len < (int)sz - 8; i++) {
        if (i % 16 == 0) len += snprintf(buf + len, sz - (size_t)len, "%04x: ", i);
        len += snprintf(buf + len, sz - (size_t)len, "%02x ", copy.data[i]);
        if (i % 16 == 15 || i + 1 == n) len += snprintf(buf + len, sz - (size_t)len, "\n");
    }
    return true;
}

uint32_t ble_sniffer_data_count(void) { return s_data_total; }

void ble_sniffer_prepare(void)
{
    if (s_dev_mutex == NULL) {
        s_dev_mutex = xSemaphoreCreateMutex();
        s_gatt_mutex = xSemaphoreCreateMutex();
        s_init_mutex = xSemaphoreCreateMutex();
        s_cap_mutex = xSemaphoreCreateMutex();
        s_data_mutex = xSemaphoreCreateMutex();
        configASSERT(s_dev_mutex && s_gatt_mutex && s_init_mutex && s_cap_mutex && s_data_mutex);
    }
}

static esp_err_t ble_ensure_init_locked(void)
{
    if (s_inited) {
        return ESP_OK;
    }
    s_last_err[0] = 0;
    if (s_dev_mutex == NULL) {
        ble_sniffer_prepare();
    }
    int rc = nimble_port_init();
    if (rc != 0) {
        snprintf(s_last_err, sizeof(s_last_err), "nimble init %d", rc);
        ESP_LOGE(TAG, "nimble_port_init failed: %d", rc);
        return ESP_FAIL;
    }
    ble_hs_cfg.reset_cb = ble_on_reset;
    ble_hs_cfg.sync_cb = ble_on_sync;
    nimble_port_freertos_init(ble_host_task);
    s_inited = true;
    ESP_LOGI(TAG, "NimBLE via ESP-Hosted VHCI initialized");
    return ESP_OK;
}

static esp_err_t ble_ensure_init(void)
{
    if (s_inited) {
        return ESP_OK;
    }
    if (s_init_mutex == NULL) {
        ble_sniffer_prepare();
    }
    xSemaphoreTake(s_init_mutex, portMAX_DELAY);
    esp_err_t err = ble_ensure_init_locked();
    xSemaphoreGive(s_init_mutex);
    return err;
}

esp_err_t ble_sniffer_preinit(void)
{
    return ble_ensure_init();
}

esp_err_t ble_sniffer_start(void)
{
    if (s_running) {
        return ESP_OK;
    }
    esp_err_t err = ble_ensure_init();
    if (err != ESP_OK) {
        return err;
    }
    s_running = true;
    if (s_synced) {
        ble_start_scan();
    }
    ESP_LOGI(TAG, "BLE capture started");
    return ESP_OK;
}

void ble_sniffer_stop(void)
{
    if (!s_running) {
        return;
    }
    s_running = false;
    if (s_synced && s_scan_active) {
        ble_gap_disc_cancel();
    }
    s_scan_active = false;
    ESP_LOGI(TAG, "BLE capture stopped");
}

void ble_sniffer_toggle_scan_mode(void)
{
    s_passive_mode = !s_passive_mode;
    if (s_running && s_synced && s_scan_active) {
        ble_gap_disc_cancel();
    }
}

bool ble_sniffer_passive_mode(void)
{
    return s_passive_mode;
}

int ble_sniffer_get_devices(ble_dev_t *out, int max)
{
    if (out == NULL || max <= 0 || s_dev_mutex == NULL) {
        return 0;
    }
    xSemaphoreTake(s_dev_mutex, portMAX_DELAY);
    int n = 0;
    for (int i = 0; i < BLE_MAX_DEVS && n < max; i++) {
        if (s_devs[i].used) {
            out[n++] = s_devs[i];
        }
    }
    xSemaphoreGive(s_dev_mutex);
    return n;
}

void ble_sniffer_clear_devices(void)
{
    ble_sniffer_clear_data_pkts();
    ble_sniffer_clear_captures();
    if (s_dev_mutex) {
        xSemaphoreTake(s_dev_mutex, portMAX_DELAY);
        memset(s_devs, 0, sizeof(s_devs));
        s_dev_count = 0;
        xSemaphoreGive(s_dev_mutex);
    }
    s_adv_total = 0;
    s_adv_bytes = 0;
    s_drops = 0;
    s_c_adv_ind = 0;
    s_c_adv_direct = 0;
    s_c_adv_scan = 0;
    s_c_adv_nonconn = 0;
    s_c_scan_rsp = 0;
    s_c_other = 0;
}

esp_err_t ble_sniffer_gatt_connect(const uint8_t addr[6], uint8_t addr_type)
{
    esp_err_t err = ble_ensure_init();
    if (err != ESP_OK) {
        return err;
    }
    if (!s_synced) {
        gatt_set_state("蓝牙尚未就绪");
        return ESP_ERR_INVALID_STATE;
    }
    if (s_gatt_busy || s_gatt_connected) {
        gatt_set_state("忙碌，请先断开");
        return ESP_ERR_INVALID_STATE;
    }
    if (s_running) {
        ble_sniffer_stop();
        for (int i = 0; i < 10 && s_scan_active; i++) {
            vTaskDelay(pdMS_TO_TICKS(50));
        }
    }

    if (s_gatt_mutex) {
        xSemaphoreTake(s_gatt_mutex, portMAX_DELAY);
    }
    s_svc_count = 0;
    s_chr_count = 0;
    s_disc_svc_idx = 0;
    s_gatt_mtu = 23;
    memcpy(s_gatt_peer_addr, addr, 6);
    s_gatt_peer_type = addr_type;
    snprintf(s_gatt_state, sizeof(s_gatt_state), "连接中...");
    if (s_gatt_mutex) {
        xSemaphoreGive(s_gatt_mutex);
    }

    ble_addr_t peer;
    peer.type = addr_type;
    memcpy(peer.val, addr, 6);
    struct ble_gap_conn_params params;
    memset(&params, 0, sizeof(params));
    params.scan_itvl = 0x60;
    params.scan_window = 0x50;
    params.itvl_min = 24;
    params.itvl_max = 40;
    params.latency = 0;
    params.supervision_timeout = 400;
    params.min_ce_len = 0;
    params.max_ce_len = 0;

    s_gatt_busy = true;
    s_gatt_connected = false;
    int rc = ble_gap_connect(s_own_addr_type, &peer, 8000, &params, ble_gap_event, NULL);
    if (rc != 0) {
        s_gatt_busy = false;
        gatt_set_state("连接错误 %d", rc);
        return ESP_FAIL;
    }
    char a[18];
    fmt_addr(addr, a, sizeof(a));
    ESP_LOGI(TAG, "GATT connecting to %s", a);
    return ESP_OK;
}

void ble_sniffer_gatt_disconnect(void)
{
    if (!s_gatt_busy && !s_gatt_connected) {
        return;
    }
    uint16_t conn = s_gatt_conn;
    if (conn != BLE_HS_CONN_HANDLE_NONE) {
        ble_gap_terminate(conn, 0x13);
        gatt_set_state("正在断开...");
    } else {
        ble_gap_conn_cancel();
        s_gatt_busy = false;
        gatt_set_state("已取消连接");
    }
}

void ble_sniffer_gatt_get_text(char *buf, size_t sz)
{
    if (buf == NULL || sz == 0) {
        return;
    }
    buf[0] = 0;
    if (s_gatt_mutex) {
        xSemaphoreTake(s_gatt_mutex, portMAX_DELAY);
    }
    char peer[18];
    fmt_addr(s_gatt_peer_addr, peer, sizeof(peer));
    int len = snprintf(buf, sz,
                       "GATT 浏览器\n状态 : %s\n对端 : %s (类型 %u)\nMTU  : %u\n服务 : %d   特征 : %d\n",
                       s_gatt_state, peer, s_gatt_peer_type, s_gatt_mtu, s_svc_count, s_chr_count);
    if (s_svc_count == 0 && len < (int)sz - 1) {
        len += snprintf(buf + len, sz - (size_t)len, "-\n");
    }
    int lines = 0;
    for (int i = 0; i < s_svc_count && lines < 16; i++) {
        if (len < (int)sz - 1) {
            len += snprintf(buf + len, sz - (size_t)len, "服务 %s [%04x-%04x]\n",
                            s_svcs[i].uuid, s_svcs[i].start_handle, s_svcs[i].end_handle);
        }
        lines++;
        for (int k = 0; k < s_chr_count && lines < 16; k++) {
            if (s_chrs[k].svc_idx == (uint8_t)i) {
                if (len < (int)sz - 1) {
                    len += snprintf(buf + len, sz - (size_t)len, "  特征 %s 句柄=%04x 属性=%02x\n",
                                    s_chrs[k].uuid, s_chrs[k].val_handle, s_chrs[k].properties);
                }
                lines++;
            }
        }
        if (len >= (int)sz - 1) {
            break;
        }
    }
    if (s_gatt_mutex) {
        xSemaphoreGive(s_gatt_mutex);
    }
}

void ble_sniffer_get_info(ble_info_t *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->inited = s_inited;
    out->running = s_running;
    out->synced = s_synced;
    out->scan_active = s_scan_active;
    out->passive_mode = s_passive_mode;
    out->adv_total = s_adv_total;
    out->adv_bytes = s_adv_bytes;
    out->drops = s_drops;
    out->c_adv_ind = s_c_adv_ind;
    out->c_adv_direct = s_c_adv_direct;
    out->c_adv_scan = s_c_adv_scan;
    out->c_adv_nonconn = s_c_adv_nonconn;
    out->c_scan_rsp = s_c_scan_rsp;
    out->c_other = s_c_other;
    out->devices_count = s_dev_count;
    snprintf(out->last_err, sizeof(out->last_err), "%s", s_last_err);
    out->gatt_busy = s_gatt_busy;
    out->gatt_connected = s_gatt_connected;
    if (s_gatt_mutex) {
        xSemaphoreTake(s_gatt_mutex, portMAX_DELAY);
    }
    snprintf(out->gatt_state, sizeof(out->gatt_state), "%s", s_gatt_state);
    if (s_gatt_mutex) {
        xSemaphoreGive(s_gatt_mutex);
    }
}

void ble_sniffer_get_status(sniffer_status_t *st)
{
    if (st == NULL) {
        return;
    }
    memset(st, 0, sizeof(*st));
    ble_info_t info;
    ble_sniffer_get_info(&info);
    st->initialized = info.inited;
    st->running = info.running;
    st->link_up = info.synced;
    st->packets = info.adv_total;
    st->bytes = info.adv_bytes;
    st->drops = info.drops;

    if (!info.inited) {
        snprintf(st->state, sizeof(st->state), "空闲");
    } else if (info.running) {
        if (info.synced && info.scan_active) {
            snprintf(st->state, sizeof(st->state), "Scanning (%s)",
                     info.passive_mode ? "PASSIVE" : "ACTIVE");
        } else {
            snprintf(st->state, sizeof(st->state), "Starting...");
        }
    } else if (info.gatt_busy || info.gatt_connected) {
        snprintf(st->state, sizeof(st->state), "GATT: %.30s", info.gatt_state);
    } else {
        snprintf(st->state, sizeof(st->state), "Ready");
    }

    if (info.gatt_busy || info.gatt_connected) {
        snprintf(st->info, sizeof(st->info), "Devices %" PRIu32 " | %.48s",
                 info.devices_count, info.gatt_state);
    } else {
        snprintf(st->info, sizeof(st->info), "Devices %" PRIu32 " | Adv %" PRIu32 " | %s",
                 info.devices_count, info.adv_total,
                 info.synced ? "C6 synced" : "syncing...");
    }
}
