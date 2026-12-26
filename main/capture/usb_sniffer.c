/*
 * P4 NETLAB - USB 抓包实现
 * 文件: usb_sniffer.c
 *
 * 初始化 ESP32-P4 USB Host，枚举设备并认领 HID/CDC/ACM/Vendor 接口，提交并捕获 IN 中断/批量传输，保存设备与传输记录。
 */

#include "usb_sniffer.h"

#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "bsp/esp32_p4_function_ev_board.h"
#include "usb/usb_host.h"
#include "usb/usb_helpers.h"

static const char *TAG = "usb_sniffer";

#define USB_MAX_DEVS     4
#define USB_MAX_EPS      10
#define USB_MAX_CLAIMED  6
#define USB_CLIENT_STACK 4096
#define USB_CLIENT_PRIO  4
#define USB_MAX_XFER_LEN 2048

typedef struct usb_dev_ctx_s usb_dev_ctx_t;

typedef struct {
    usb_dev_ctx_t *dev;
    uint8_t ep_addr;
    uint16_t mps;
    int xfer_len;
    usb_transfer_t *xfer;
    bool armed;
    bool in_flight;
    bool stalled;
} usb_ep_ctx_t;

struct usb_dev_ctx_s {
    bool in_use;
    bool gone;
    uint8_t dev_addr;
    usb_device_handle_t dev_hdl;
    uint16_t vid;
    uint16_t pid;
    uint8_t dev_class;
    uint8_t speed;
    char name[36];
    char manufacturer[28];
    char serial[24];
    int n_interfaces;
    char iface_desc[150];
    uint8_t claimed[USB_MAX_CLAIMED];
    int n_claimed;
    usb_ep_ctx_t eps[USB_MAX_EPS];
    int n_eps;
};

static usb_dev_ctx_t s_devs[USB_MAX_DEVS];
static usb_host_client_handle_t s_client = NULL;
static TaskHandle_t s_task = NULL;
static volatile bool s_inited = false;
static volatile bool s_enabled = false;
static volatile uint32_t s_packets = 0;
static volatile uint32_t s_bytes = 0;
static volatile uint32_t s_drops = 0;
static volatile uint8_t s_dev_count = 0;
static char s_last_err[48] = "";

static uint8_t s_pending_new[8];
static int s_pending_new_count = 0;
static SemaphoreHandle_t s_dev_mutex = NULL;

static usb_capture_t s_caps[USB_MAX_CAPTURES];
static int s_cap_pos = 0;
static uint32_t s_cap_seq = 0;
static uint32_t s_cap_total = 0;
static SemaphoreHandle_t s_cap_mutex = NULL;

static void usb_xfer_cb(usb_transfer_t *xfer);

static uint32_t now_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

static void str_desc_to_ascii(const usb_str_desc_t *s, char *out, size_t out_sz)
{
    if (out == NULL || out_sz == 0) {
        return;
    }
    out[0] = 0;
    if (s == NULL || s->bLength <= 2) {
        return;
    }
    int nchars = (s->bLength - 2) / 2;
    size_t j = 0;
    for (int i = 0; i < nchars && j + 1 < out_sz; i++) {
        uint16_t w = s->wData[i];
        out[j++] = (w >= 32 && w < 127) ? (char)w : '?';
    }
    out[j] = 0;
}

static void usb_ep_submit(usb_ep_ctx_t *ep)
{
    usb_dev_ctx_t *dev = ep->dev;
    if (dev == NULL || !dev->in_use || dev->gone) {
        return;
    }
    if (ep->xfer == NULL) {
        usb_transfer_t *xfer = NULL;
        esp_err_t err = usb_host_transfer_alloc((size_t)ep->xfer_len, 0, &xfer);
        if (err != ESP_OK || xfer == NULL) {
            snprintf(s_last_err, sizeof(s_last_err), "xfer alloc %s", esp_err_to_name(err));
            s_drops++;
            return;
        }
        xfer->device_handle = dev->dev_hdl;
        xfer->bEndpointAddress = ep->ep_addr;
        xfer->callback = usb_xfer_cb;
        xfer->context = ep;
        ep->xfer = xfer;
    }
    ep->xfer->num_bytes = ep->xfer_len;
    esp_err_t err = usb_host_transfer_submit(ep->xfer);
    if (err != ESP_OK) {
        snprintf(s_last_err, sizeof(s_last_err), "submit %s", esp_err_to_name(err));
        usb_host_transfer_free(ep->xfer);
        ep->xfer = NULL;
        ep->in_flight = false;
        ep->armed = false;
        s_drops++;
        return;
    }
    ep->in_flight = true;
    ep->armed = true;
}

static void usb_xfer_cb(usb_transfer_t *xfer)
{
    if (xfer == NULL) {
        return;
    }
    usb_ep_ctx_t *ep = (usb_ep_ctx_t *)xfer->context;
    if (ep == NULL) {
        return;
    }
    usb_dev_ctx_t *dev = ep->dev;
    ep->in_flight = false;

    if (xfer->status == USB_TRANSFER_STATUS_COMPLETED) {
        int n = xfer->actual_num_bytes;
        if (n > 0 && ep->armed && s_enabled && dev && dev->in_use && !dev->gone) {
            s_packets++;
            s_bytes += (uint32_t)n;

            char hex[40];
            int hp = 0;
            int m = (n > 12) ? 12 : n;
            hex[0] = 0;
            for (int i = 0; i < m && hp < (int)sizeof(hex); i++) {
                hp += snprintf(hex + hp, sizeof(hex) - (size_t)hp, "%02x%s",
                               xfer->data_buffer[i], (i + 1 < m) ? " " : "");
            }
            if (n > m) {
                snprintf(hex + hp, sizeof(hex) - (size_t)hp, "..");
            }
            if (!sniffer_emit_line(SNIFFER_IFACE_USB, 0x01, (uint16_t)n, 0, 0, NULL,
                                   "EP%02X IN %d B: %s", xfer->bEndpointAddress, n, hex)) {
                s_drops++;
            }
            if (s_cap_mutex) {
                xSemaphoreTake(s_cap_mutex, portMAX_DELAY);
                usb_capture_t *c = &s_caps[s_cap_pos];
                memset(c, 0, sizeof(*c));
                c->used = true;
                c->id = ++s_cap_seq;
                c->ts_ms = now_ms();
                c->dev_addr = dev->dev_addr;
                c->vid = dev->vid;
                c->pid = dev->pid;
                c->ep_addr = xfer->bEndpointAddress;
                c->len = (uint16_t)n;
                int cp = n < (int)sizeof(c->data) ? n : (int)sizeof(c->data);
                memcpy(c->data, xfer->data_buffer, cp);
                c->data_len = (uint8_t)cp;
                s_cap_pos = (s_cap_pos + 1) % USB_MAX_CAPTURES;
                s_cap_total++;
                xSemaphoreGive(s_cap_mutex);
            }
        }
        if (ep->armed && s_enabled && dev && dev->in_use && !dev->gone) {
            xfer->num_bytes = ep->xfer_len;
            if (usb_host_transfer_submit(xfer) == ESP_OK) {
                ep->in_flight = true;
                return;
            }
        }
        usb_host_transfer_free(xfer);
        ep->xfer = NULL;
        return;
    }

    usb_transfer_status_t status = xfer->status;
    if (status == USB_TRANSFER_STATUS_STALL) {
        ep->stalled = true;
    }
    usb_host_transfer_free(xfer);
    ep->xfer = NULL;
    ep->armed = false;
    if (status != USB_TRANSFER_STATUS_CANCELED &&
            status != USB_TRANSFER_STATUS_NO_DEVICE) {
        ESP_LOGW(TAG, "transfer status %d on EP%02X", (int)status, ep->ep_addr);
    }
}

static void usb_setup_interfaces(usb_dev_ctx_t *ctx)
{
    const usb_config_desc_t *cfg = NULL;
    if (usb_host_get_active_config_descriptor(ctx->dev_hdl, &cfg) != ESP_OK || cfg == NULL) {
        return;
    }

    int offset = 0;
    const usb_standard_desc_t *desc = (const usb_standard_desc_t *)cfg;
    while ((desc = usb_parse_next_descriptor(desc, cfg->wTotalLength, &offset)) != NULL) {
        if (desc->bDescriptorType != USB_B_DESCRIPTOR_TYPE_INTERFACE) {
            continue;
        }
        const usb_intf_desc_t *intf = (const usb_intf_desc_t *)desc;
        uint8_t cls = intf->bInterfaceClass;
        bool want = (cls == 0x03 || cls == 0x02 || cls == 0x0A || cls == 0xFF);
        if (!want || ctx->n_claimed >= USB_MAX_CLAIMED) {
            continue;
        }
        esp_err_t err = usb_host_interface_claim(s_client, ctx->dev_hdl,
                                                 intf->bInterfaceNumber,
                                                 intf->bAlternateSetting);
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "claim intf %u class 0x%02x failed: %s",
                     intf->bInterfaceNumber, cls, esp_err_to_name(err));
            continue;
        }
        ctx->claimed[ctx->n_claimed++] = intf->bInterfaceNumber;
        ctx->n_interfaces++;
        if (ctx->iface_desc[0] != 0) {
            strlcat(ctx->iface_desc, " ", sizeof(ctx->iface_desc));
        }
        char id[24];
        snprintf(id, sizeof(id), "if%u:cls%02x:ep%u", intf->bInterfaceNumber,
                 cls, intf->bNumEndpoints);
        strlcat(ctx->iface_desc, id, sizeof(ctx->iface_desc));

        int intf_off = (int)((const uint8_t *)intf - (const uint8_t *)cfg);
        int ep_off = intf_off;
        for (int i = 0; i < intf->bNumEndpoints && ctx->n_eps < USB_MAX_EPS; i++) {
            const usb_ep_desc_t *epd = usb_parse_endpoint_descriptor_by_index(
                                          intf, i, cfg->wTotalLength, &ep_off);
            if (epd == NULL) {
                break;
            }
            if (USB_EP_DESC_GET_EP_DIR(epd) != 1) {
                continue;
            }
            usb_transfer_type_t tt = USB_EP_DESC_GET_XFERTYPE(epd);
            if (tt != USB_TRANSFER_TYPE_INTR && tt != USB_TRANSFER_TYPE_BULK) {
                continue;
            }
            uint16_t mps = (uint16_t)USB_EP_DESC_GET_MPS(epd);
            if (mps == 0) {
                mps = 8;
            }
            int xlen = (int)mps * 4;
            if (xlen > USB_MAX_XFER_LEN) {
                xlen = (USB_MAX_XFER_LEN / mps) * mps;
            }
            if (xlen < mps) {
                xlen = mps;
            }
            usb_ep_ctx_t *ep = &ctx->eps[ctx->n_eps++];
            memset(ep, 0, sizeof(*ep));
            ep->dev = ctx;
            ep->ep_addr = epd->bEndpointAddress;
            ep->mps = mps;
            ep->xfer_len = xlen;
            ESP_LOGI(TAG, "dev %u EP %02X %s mps %u", ctx->dev_addr,
                     ep->ep_addr, (tt == USB_TRANSFER_TYPE_INTR) ? "INTR" : "BULK", mps);
        }
    }
}

static void usb_handle_new_dev(uint8_t addr)
{
    usb_dev_ctx_t *ctx = NULL;
    for (int i = 0; i < USB_MAX_DEVS; i++) {
        if (!s_devs[i].in_use) {
            ctx = &s_devs[i];
            break;
        }
    }
    if (ctx == NULL) {
        sniffer_emit_line(SNIFFER_IFACE_USB, SNIFFER_KIND_STATUS, 0, 0, 0, NULL,
                          "USB: device table full");
        return;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->in_use = true;
    ctx->dev_addr = addr;

    esp_err_t err = usb_host_device_open(s_client, addr, &ctx->dev_hdl);
    if (err != ESP_OK || ctx->dev_hdl == NULL) {
        snprintf(s_last_err, sizeof(s_last_err), "open %s", esp_err_to_name(err));
        ctx->in_use = false;
        return;
    }

    const usb_device_desc_t *dd = NULL;
    if (usb_host_get_device_descriptor(ctx->dev_hdl, &dd) == ESP_OK && dd != NULL) {
        ctx->vid = dd->idVendor;
        ctx->pid = dd->idProduct;
    }
    if (dd != NULL) {
        ctx->dev_class = dd->bDeviceClass;
    }
    usb_device_info_t info;
    memset(&info, 0, sizeof(info));
    if (usb_host_device_info(ctx->dev_hdl, &info) == ESP_OK) {
        str_desc_to_ascii(info.str_desc_product, ctx->name, sizeof(ctx->name));
        str_desc_to_ascii(info.str_desc_manufacturer, ctx->manufacturer, sizeof(ctx->manufacturer));
        str_desc_to_ascii(info.str_desc_serial_num, ctx->serial, sizeof(ctx->serial));
        ctx->speed = (uint8_t)info.speed;
    }
    if (ctx->name[0] == 0) {
        snprintf(ctx->name, sizeof(ctx->name), "USB device");
    }
    if (s_dev_mutex) {
        xSemaphoreTake(s_dev_mutex, portMAX_DELAY);
    }
    usb_setup_interfaces(ctx);
    s_dev_count++;
    s_last_err[0] = 0;
    int neps = ctx->n_eps;
    uint16_t vid = ctx->vid, pid = ctx->pid;
    char name[36];
    snprintf(name, sizeof(name), "%s", ctx->name);
    if (s_dev_mutex) {
        xSemaphoreGive(s_dev_mutex);
    }
    ESP_LOGI(TAG, "Device %u: %04x:%04x %s eps=%d", addr, vid, pid, name, neps);
    sniffer_emit_line(SNIFFER_IFACE_USB, 0x10, 0, 0, 0, NULL,
                      "USB + %04x:%04x %s (%d IN eps)", vid, pid, name, neps);
}

static void usb_try_cleanup_dev(usb_dev_ctx_t *ctx)
{
    if (!ctx->in_use || !ctx->gone) {
        return;
    }
    for (int i = 0; i < ctx->n_eps; i++) {
        if (ctx->eps[i].in_flight) {
            return;
        }
    }
    uint16_t vid = ctx->vid;
    uint16_t pid = ctx->pid;
    char name[36];
    snprintf(name, sizeof(name), "%s", ctx->name);
    for (int i = 0; i < ctx->n_claimed; i++) {
        usb_host_interface_release(s_client, ctx->dev_hdl, ctx->claimed[i]);
    }
    usb_host_device_close(s_client, ctx->dev_hdl);
    if (s_dev_mutex) {
        xSemaphoreTake(s_dev_mutex, portMAX_DELAY);
    }
    memset(ctx, 0, sizeof(*ctx));
    if (s_dev_count > 0) {
        s_dev_count--;
    }
    if (s_dev_mutex) {
        xSemaphoreGive(s_dev_mutex);
    }
    ESP_LOGI(TAG, "Device removed: %04x:%04x %s", vid, pid, name);
    sniffer_emit_line(SNIFFER_IFACE_USB, 0x11, 0, 0, 0, NULL,
                      "USB - %04x:%04x %s", vid, pid, name);
}

static void usb_client_event_cb(const usb_host_client_event_msg_t *event_msg, void *arg)
{
    (void)arg;
    switch (event_msg->event) {
    case USB_HOST_CLIENT_EVENT_NEW_DEV:
        if (s_pending_new_count < (int)sizeof(s_pending_new)) {
            s_pending_new[s_pending_new_count++] = event_msg->new_dev.address;
        }
        break;
    case USB_HOST_CLIENT_EVENT_DEV_GONE: {
        usb_device_handle_t h = event_msg->dev_gone.dev_hdl;
        for (int i = 0; i < USB_MAX_DEVS; i++) {
            if (s_devs[i].in_use && s_devs[i].dev_hdl == h) {
                s_devs[i].gone = true;
                for (int e = 0; e < s_devs[i].n_eps; e++) {
                    s_devs[i].eps[e].armed = false;
                }
            }
        }
        break;
    }
    default:
        break;
    }
}

static void usb_client_task(void *arg)
{
    (void)arg;
    bool prev_enabled = false;
    uint32_t last_arm_ms = 0;

    ESP_LOGI(TAG, "USB client task started");

    while (1) {
        usb_host_client_handle_events(s_client, pdMS_TO_TICKS(50));

        while (s_pending_new_count > 0) {
            uint8_t addr = s_pending_new[0];
            for (int i = 0; i < s_pending_new_count - 1; i++) {
                s_pending_new[i] = s_pending_new[i + 1];
            }
            s_pending_new_count--;
            usb_handle_new_dev(addr);
        }

        for (int i = 0; i < USB_MAX_DEVS; i++) {
            if (s_devs[i].in_use && s_devs[i].gone) {
                usb_try_cleanup_dev(&s_devs[i]);
            }
        }

        bool en = s_enabled;
        if (en != prev_enabled) {
            prev_enabled = en;
            for (int i = 0; i < USB_MAX_DEVS; i++) {
                usb_dev_ctx_t *ctx = &s_devs[i];
                if (!ctx->in_use || ctx->gone) {
                    continue;
                }
                for (int e = 0; e < ctx->n_eps; e++) {
                    usb_ep_ctx_t *ep = &ctx->eps[e];
                    if (en) {
                        ep->armed = true;
                        if (ep->stalled) {
                            usb_host_endpoint_clear(ctx->dev_hdl, ep->ep_addr);
                            ep->stalled = false;
                        }
                        if (!ep->in_flight) {
                            usb_ep_submit(ep);
                        }
                    } else {
                        ep->armed = false;
                    }
                }
            }
            sniffer_emit_line(SNIFFER_IFACE_USB, SNIFFER_KIND_STATUS, 0, 0, 0, NULL,
                              "USB capture %s", en ? "STARTED" : "STOPPED");
            last_arm_ms = now_ms();
        }

        if (en) {
            uint32_t now = now_ms();
            if (now - last_arm_ms >= 200) {
                last_arm_ms = now;
                for (int i = 0; i < USB_MAX_DEVS; i++) {
                    usb_dev_ctx_t *ctx = &s_devs[i];
                    if (!ctx->in_use || ctx->gone) {
                        continue;
                    }
                    for (int e = 0; e < ctx->n_eps; e++) {
                        usb_ep_ctx_t *ep = &ctx->eps[e];
                        if (ep->stalled) {
                            continue;
                        }
                        if (!ep->in_flight && ep->xfer == NULL) {
                            ep->armed = true;
                            usb_ep_submit(ep);
                        }
                    }
                }
            }
        }
    }
}

static esp_err_t usb_ensure_init(void)
{
    if (s_inited) {
        return ESP_OK;
    }
    s_last_err[0] = 0;
    if (s_dev_mutex == NULL) {
        s_dev_mutex = xSemaphoreCreateMutex();
        s_cap_mutex = xSemaphoreCreateMutex();
        configASSERT(s_dev_mutex != NULL && s_cap_mutex != NULL);
    }

    esp_err_t err = bsp_usb_host_start(BSP_USB_HOST_POWER_MODE_USB_DEV, true);
    if (err != ESP_OK) {
        snprintf(s_last_err, sizeof(s_last_err), "host %s", esp_err_to_name(err));
        ESP_LOGE(TAG, "USB host start failed: %s", esp_err_to_name(err));
        return err;
    }

    usb_host_client_config_t client_config;
    memset(&client_config, 0, sizeof(client_config));
    client_config.is_synchronous = false;
    client_config.max_num_event_msg = 5;
    client_config.async.client_event_callback = usb_client_event_cb;
    client_config.async.callback_arg = NULL;

    err = usb_host_client_register(&client_config, &s_client);
    if (err != ESP_OK) {
        snprintf(s_last_err, sizeof(s_last_err), "client %s", esp_err_to_name(err));
        ESP_LOGE(TAG, "USB client register failed: %s", esp_err_to_name(err));
        return err;
    }

    BaseType_t ok = xTaskCreatePinnedToCore(usb_client_task, "usb_sniff",
                                            USB_CLIENT_STACK, NULL,
                                            USB_CLIENT_PRIO, &s_task, 0);
    if (ok != pdPASS) {
        snprintf(s_last_err, sizeof(s_last_err), "no task mem");
        return ESP_FAIL;
    }
    s_inited = true;
    ESP_LOGI(TAG, "USB host initialized");
    sniffer_emit_line(SNIFFER_IFACE_USB, SNIFFER_KIND_STATUS, 0, 0, 0, NULL,
                      "USB host initialized");
    return ESP_OK;
}


int usb_sniffer_get_captures(usb_capture_t *out, int max)
{
    if (out == NULL || max <= 0 || s_cap_mutex == NULL) {
        return 0;
    }
    xSemaphoreTake(s_cap_mutex, portMAX_DELAY);
    int n = 0;
    for (int k = 0; k < USB_MAX_CAPTURES && n < max; k++) {
        int idx = (s_cap_pos - 1 - k + USB_MAX_CAPTURES * 2) % USB_MAX_CAPTURES;
        if (s_caps[idx].used) {
            out[n++] = s_caps[idx];
        }
    }
    xSemaphoreGive(s_cap_mutex);
    return n;
}

void usb_sniffer_clear_captures(void)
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

uint32_t usb_sniffer_capture_count(void)
{
    return s_cap_total;
}

esp_err_t usb_sniffer_enumerate(void)
{
    return usb_ensure_init();
}

esp_err_t usb_sniffer_start(void)
{
    if (s_enabled) {
        return ESP_OK;
    }
    esp_err_t err = usb_ensure_init();
    if (err != ESP_OK) {
        return err;
    }
    s_packets = 0;
    s_bytes = 0;
    s_drops = 0;
    s_last_err[0] = 0;
    usb_sniffer_clear_captures();
    s_enabled = true;
    ESP_LOGI(TAG, "USB capture started");
    return ESP_OK;
}

void usb_sniffer_stop(void)
{
    if (!s_enabled) {
        return;
    }
    s_enabled = false;
    ESP_LOGI(TAG, "USB capture stopped");
}

void usb_sniffer_get_info(usb_info_t *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    out->inited = s_inited;
    out->running = s_enabled;
    out->packets = s_packets;
    out->bytes = s_bytes;
    out->drops = s_drops;
    out->dev_count = s_dev_count;
    snprintf(out->last_err, sizeof(out->last_err), "%s", s_last_err);
}

int usb_sniffer_get_devices(usb_dev_info_t *out, int max)
{
    if (out == NULL || max <= 0 || s_dev_mutex == NULL) {
        return 0;
    }
    xSemaphoreTake(s_dev_mutex, portMAX_DELAY);
    int n = 0;
    for (int i = 0; i < USB_MAX_DEVS && n < max; i++) {
        usb_dev_ctx_t *ctx = &s_devs[i];
        if (!ctx->in_use || ctx->gone) {
            continue;
        }
        usb_dev_info_t *d = &out[n++];
        memset(d, 0, sizeof(*d));
        d->used = true;
        d->addr = ctx->dev_addr;
        d->vid = ctx->vid;
        d->pid = ctx->pid;
        d->dev_class = ctx->dev_class;
        d->speed = ctx->speed;
        snprintf(d->product, sizeof(d->product), "%s", ctx->name);
        snprintf(d->manufacturer, sizeof(d->manufacturer), "%s", ctx->manufacturer);
        snprintf(d->serial, sizeof(d->serial), "%s", ctx->serial);
        d->n_interfaces = ctx->n_interfaces;
        d->n_in_eps = ctx->n_eps;
        d->n_claimed = ctx->n_claimed;
        snprintf(d->iface_desc, sizeof(d->iface_desc), "%s", ctx->iface_desc);
    }
    xSemaphoreGive(s_dev_mutex);
    return n;
}

void usb_sniffer_get_status(sniffer_status_t *st)
{
    if (st == NULL) {
        return;
    }
    st->initialized = s_inited;
    st->running = s_enabled;
    st->link_up = s_inited;
    st->packets = s_packets;
    st->bytes = s_bytes;
    st->drops = s_drops;

    if (!s_inited) {
        snprintf(st->state, sizeof(st->state), "Idle");
    } else if (s_last_err[0]) {
        snprintf(st->state, sizeof(st->state), "Error: %.30s", s_last_err);
    } else if (s_enabled) {
        snprintf(st->state, sizeof(st->state), "Capturing");
    } else {
        snprintf(st->state, sizeof(st->state), "Stopped");
    }

    snprintf(st->info, sizeof(st->info), "USB host | Devices %u | IN ep monitor",
             (unsigned)s_dev_count);
}
