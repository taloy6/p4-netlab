/*
 * P4 NETLAB - 竖屏中文触控界面
 * 文件: ui.c
 *
 * 实现 600x1024 竖屏应用界面：顶部下拉栏、底部标签栏、探测抓包页、资产页、无线分析页、告警页、设置页、弹窗/下拉菜单/虚拟键盘、定时刷新与异步导出任务。
 */

#include "ui.h"
#include "sniffer_common.h"
#include "eth_sniffer.h"
#include "wifi_sniffer.h"
#include "ble_sniffer.h"
#include "usb_sniffer.h"
#include "config.h"
#include "alerts.h"
#include "storage.h"
#include "oui.h"
#include "net_utils.h"
#include "time_utils.h"
#include "cloud_monitor.h"

#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <stdlib.h>
#include <inttypes.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_timer.h"
#include "esp_log.h"
#include "bsp/esp32_p4_function_ev_board.h"

static const char *TAG = "p4_netlab_ui";

LV_FONT_DECLARE(ui_font_14)
LV_FONT_DECLARE(ui_font_16)
LV_FONT_DECLARE(ui_font_20)
LV_FONT_DECLARE(ui_font_24)

/* Portrait logical resolution after 90-degree rotation */
#define SCREEN_W 600
#define SCREEN_H 1024
#define TOPBAR_H 56
#define TABBAR_H 78
#define PAGE_Y   TOPBAR_H
#define PAGE_H   (SCREEN_H - TABBAR_H - TOPBAR_H)
#define LIST_LINE_SPACE 2
#define LIST_MAX_ITEMS 48

#define COL_BG      0x0B1220
#define COL_PANEL   0x111C2E
#define COL_PANEL2  0x0C1627
#define COL_BORDER  0x1E3A5F
#define COL_BORDER2 0x1A2B45
#define COL_TEXT    0xE5EDF8
#define COL_MUTED   0x8FA3BF
#define COL_ACCENT  0x22D3EE
#define COL_GREEN   0x16A34A
#define COL_GREEN_D 0x14532D
#define COL_RED     0xDC2626
#define COL_RED_D   0x7F1D1D
#define COL_BLUE    0x1E3A5B
#define COL_BLUE_D  0x334155
#define COL_AMBER   0xB45309
#define COL_AMBER_D 0x78350F
#define COL_GRAY    0x1F2937
#define COL_GRAY_D  0x374151

#define CLR_GREEN   0x4ADE80
#define CLR_BLUE    0x60A5FA
#define CLR_YELLOW  0xFBBF24
#define CLR_RED     0xF87171

typedef enum {
    TAB_PROBE = 0,
    TAB_ASSETS,
    TAB_WIRELESS,
    TAB_ALERTS,
    TAB_SETTINGS,
    TAB_COUNT
} tab_id_t;

typedef enum {
    LIST_PROBE = 0,
    LIST_ASSETS,
    LIST_WIFI,
    LIST_BLE,
    LIST_ALERTS,
    LIST_COUNT
} list_id_t;

typedef enum {
    POPUP_NONE = 0,
    POPUP_FRAME,
    POPUP_AP,
    POPUP_HOST,
    POPUP_BLE,
    POPUP_ALERT,
    POPUP_DIR,
    POPUP_WIFI_PKT,
    POPUP_BLE_PKT,
} popup_type_t;

typedef enum {
    IN_NONE = 0,
    IN_WIFI_SSID,
    IN_WIFI_PASS,
    IN_CLOUD_HOST,
    IN_CLOUD_PORT,
    IN_CLOUD_INTERVAL,
    IN_ETH_IP,
    IN_ETH_MASK,
    IN_ETH_GW,
    IN_RTC_TIME,
} input_op_t;

typedef enum {
    OP_NONE = 0,
    OP_EXPORT_ARP,
    OP_EXPORT_WIFI,
    OP_EXPORT_BLE,
    OP_EXPORT_USB,
    OP_EXPORT_WIFI_PKTS,
    OP_EXPORT_BLE_PKTS,
    OP_EXPORT_ALERTS,
    OP_FORMAT_SD,
    OP_REFRESH_SD,
} op_t;

typedef struct {
    lv_obj_t *cont;
    lv_obj_t *lbl;
    int lines_per_item;
    int item_count;
    int total_lines;
    uint8_t keys[LIST_MAX_ITEMS][8];
    char text[8192];
} list_view_t;

static int s_list_line_h = 20;

static lv_obj_t *s_root = NULL;
static lv_obj_t *s_title_lbl = NULL;
static lv_obj_t *s_title_btn = NULL, *s_title_btn_lbl = NULL;
static sniffer_iface_t s_probe_iface = SNIFFER_IFACE_ETH;
static sniffer_iface_t s_asset_iface = SNIFFER_IFACE_ETH;
static int s_asset_mode = 0; /* 0 passive, 1 active */
static lv_obj_t *s_dd_backdrop = NULL, *s_dd_menu = NULL;
static lv_obj_t *s_dd_row[4], *s_dd_row_lbl[4];
static int s_dd_mode = 0;
static lv_obj_t *s_right_lbl = NULL;
static lv_obj_t *s_page[TAB_COUNT];
static lv_obj_t *s_tab_btn[TAB_COUNT];
static lv_obj_t *s_tab_lbl[TAB_COUNT];
static int s_tab = TAB_PROBE;
static int s_wireless_sub = 0;

static list_view_t s_lists[LIST_COUNT];
static uint32_t s_list_update_ms[LIST_COUNT];

/* 探测 widgets */
static lv_obj_t *s_probe_link_dot = NULL;
static lv_obj_t *s_probe_link_lbl = NULL;
static lv_obj_t *s_probe_ip_lbl = NULL;
static lv_obj_t *s_probe_stats_lbl = NULL;
static lv_obj_t *s_probe_pcap_lbl = NULL;
static lv_obj_t *s_probe_run_btn = NULL, *s_probe_run_lbl = NULL;
static lv_obj_t *s_probe_rec_btn = NULL, *s_probe_rec_lbl = NULL;
static lv_obj_t *s_probe_clr_btn = NULL;
static lv_obj_t *s_probe_spin = NULL;
static lv_obj_t *s_filter_btn[ETH_FILTER_COUNT];
static lv_obj_t *s_filter_lbl[ETH_FILTER_COUNT];
static int s_probe_filter[SNIFFER_IFACE_COUNT];
static lv_obj_t *s_chart_title = NULL;
static lv_obj_t *s_chart_fill[8];
static lv_obj_t *s_chart_val[8];
static uint32_t s_rate_prev_bytes = 0;
static uint32_t s_rate_prev_ms = 0;
static uint32_t s_rate_bps = 0;

/* Assets widgets */
static lv_obj_t *s_asset_title_lbl = NULL;
static lv_obj_t *s_asset_info1 = NULL, *s_asset_info2 = NULL;
static lv_obj_t *s_asset_mode_btn = NULL, *s_asset_mode_lbl = NULL;
static lv_obj_t *s_asset_scan_btn = NULL, *s_asset_scan_lbl = NULL;
static lv_obj_t *s_asset_auto_btn = NULL, *s_asset_auto_lbl = NULL;
static lv_obj_t *s_asset_export_btn = NULL, *s_asset_export_lbl = NULL;
static lv_obj_t *s_asset_spin = NULL;

/* Wireless widgets */
static lv_obj_t *s_wsub_btn[2], *s_wsub_lbl[2];
static lv_obj_t *s_wifi_view = NULL, *s_ble_view = NULL;
static lv_obj_t *s_wifi_scan_lbl = NULL, *s_wifi_scan_btn = NULL, *s_wifi_scan_lblbtn = NULL;
static lv_obj_t *s_wifi_mode_btn = NULL, *s_wifi_mode_lbl = NULL;
static lv_obj_t *s_wifi_spin = NULL;
static lv_obj_t *s_wifi_analysis_lbl = NULL;
static lv_obj_t *s_ble_scan_lbl = NULL, *s_ble_scan_btn = NULL, *s_ble_scan_lblbtn = NULL;
static lv_obj_t *s_ble_mode_btn = NULL, *s_ble_mode_lbl = NULL;
static lv_obj_t *s_ble_spin = NULL;
static lv_obj_t *s_ble_analysis_lbl = NULL;

/* Alerts widgets */
static lv_obj_t *s_alert_counts[3];
static lv_obj_t *s_alert_export_btn = NULL, *s_alert_export_lbl = NULL;
static lv_obj_t *s_alert_enabled_lbl = NULL;

/* Settings widgets */
static lv_obj_t *s_set_content = NULL;
static lv_obj_t *s_set_bright_lbl = NULL;
static lv_obj_t *s_set_sleep_lbl = NULL;
static lv_obj_t *s_set_rtc_lbl = NULL;
static lv_obj_t *s_set_alerts_lbl = NULL;
static lv_obj_t *s_set_sd_lbl = NULL;
static lv_obj_t *s_set_sd_hint = NULL;
static lv_obj_t *s_set_format_btn = NULL, *s_set_format_lbl = NULL;
static lv_obj_t *s_set_eth_mode_lbl = NULL;
static lv_obj_t *s_set_eth_info_lbl = NULL;
static lv_obj_t *s_set_wifi_lbl = NULL;
static lv_obj_t *s_set_wifi_pass_lbl = NULL;
static lv_obj_t *s_set_wifi_state_lbl = NULL;
static lv_obj_t *s_set_cloud_tog_lbl = NULL;
static lv_obj_t *s_set_cloud_host_lbl = NULL;
static lv_obj_t *s_set_cloud_port_lbl = NULL;
static lv_obj_t *s_set_cloud_int_lbl = NULL;
static lv_obj_t *s_set_cloud_online_lbl = NULL;
static lv_obj_t *s_set_cloud_detail_lbl = NULL;
static lv_obj_t *s_set_cloud_last_lbl = NULL;

/* Popup overlays */
static lv_obj_t *s_popup_overlay = NULL, *s_popup_panel = NULL;
static lv_obj_t *s_popup_title = NULL, *s_popup_content_lbl = NULL, *s_popup_scroll = NULL;
static lv_obj_t *s_popup_btn1 = NULL, *s_popup_btn2 = NULL;
static lv_obj_t *s_popup_btn1_lbl = NULL, *s_popup_btn2_lbl = NULL;
static popup_type_t s_popup_type = POPUP_NONE;
static uint8_t s_popup_key[8];
static void (*s_popup_act1)(void) = NULL;
static void (*s_popup_act2)(void) = NULL;
static char s_popup_buf[10000];
static bool s_popup_auto_gatt = false;

/* Input modal */
static lv_obj_t *s_input_overlay = NULL, *s_input_panel = NULL;
static lv_obj_t *s_input_title = NULL, *s_input_prompt = NULL, *s_input_ta = NULL;
static lv_obj_t *s_input_err = NULL, *s_input_kb = NULL, *s_input_hint = NULL;
static input_op_t s_input_op = IN_NONE;
static input_op_t s_input_chain = IN_NONE;
static char s_pending_ssid[33] = "";

/* Confirm modal */
static lv_obj_t *s_confirm_overlay = NULL, *s_confirm_title = NULL, *s_confirm_msg = NULL;
static void (*s_confirm_cb)(void) = NULL;

/* Busy overlay */
static lv_obj_t *s_busy_overlay = NULL, *s_busy_lbl = NULL;
static lv_obj_t *s_toast_box = NULL, *s_toast_lbl = NULL;

/* Async UI operations */
static volatile bool s_op_busy = false;
static volatile bool s_op_done = false;
static volatile bool s_op_ok = false;
static op_t s_op = OP_NONE;
static char s_op_msg[120];
static char s_op_csv[8192];

/* Misc state */
static uint32_t s_last_slow = 0;
static uint32_t s_last_sec = 0;
static bool s_sleeping = false;
static char s_toast[72] = "";
static uint32_t s_toast_until = 0;
static int s_pcap_expect = -1;
static uint32_t s_pcap_expect_ms = 0;

/* Snapshot buffers (avoid big LVGL-task stack arrays) */
static eth_frame_t s_frame_snap[LIST_MAX_ITEMS];
static eth_host_t s_host_snap[ETH_MAX_HOSTS];
static wifi_arp_host_t s_wifi_host_snap[WIFI_MAX_ARP_HOSTS];
static usb_dev_info_t s_usb_snap[8];
static wifi_ap_t s_ap_snap[WIFI_MAX_APS];
static wifi_capture_t s_wcap_snap[WIFI_MAX_CAPTURES];
static wifi_data_pkt_t s_wdata_snap[WIFI_MAX_DATA_PKTS];
static ble_capture_t s_bcap_snap[BLE_MAX_CAPTURES];
static ble_data_pkt_t s_bdata_snap[BLE_MAX_DATA_PKTS];
static usb_capture_t s_ucap_snap[USB_MAX_CAPTURES];
static ble_dev_t s_ble_snap[BLE_MAX_DEVS];
static alert_entry_t s_alert_snap[LIST_MAX_ITEMS];
static cloud_status_t s_cloud_snap;

static void ui_update_tab(void);
static void ui_update_page(void);
static void ui_popup_refresh(void);
static void ui_input_open(input_op_t op, const char *title, const char *prompt,
                          const char *initial, bool password);
static void ui_confirm_open(const char *title, const char *msg, void (*cb)(void));
static void ui_start_op(op_t op, const char *label);
static void dd_hide(void);
static void popup_open_ap(const uint8_t bssid[6]);
static void popup_open_host(const uint8_t ip[4]);
static void popup_open_ble(const uint8_t key[8], bool auto_gatt);
static void popup_open_wifi_pkt(uint32_t id);
static void popup_open_ble_pkt(uint32_t id);
static void asset_mode_cb(lv_event_t *e);

static uint32_t up_ms(void)
{
    return (uint32_t)(esp_timer_get_time() / 1000);
}

/* ---------------- generic helpers ---------------- */

static void set_label(lv_obj_t *l, const char *txt)
{
    if (l == NULL) {
        return;
    }
    const char *cur = lv_label_get_text(l);
    if (cur == NULL || strcmp(cur, txt) != 0) {
        lv_label_set_text(l, txt);
    }
}


static const sniffer_iface_t s_probe_dd_map[4] = {
    SNIFFER_IFACE_WIFI, SNIFFER_IFACE_BLE, SNIFFER_IFACE_USB, SNIFFER_IFACE_ETH
};
static const sniffer_iface_t s_asset_dd_map[4] = {
    SNIFFER_IFACE_ETH, SNIFFER_IFACE_WIFI, SNIFFER_IFACE_BLE, SNIFFER_IFACE_USB
};
static const char *const s_probe_dd_labels[4] = {
    "Wi-Fi 抓包", "蓝牙抓包", "USB 抓包", "以太网抓包"
};
static const char *const s_asset_dd_labels[4] = {
    "以太网 ARP", "Wi-Fi ARP", "蓝牙（不支持）", "USB（不支持）"
};

static const char *probe_title_text(sniffer_iface_t f)
{
    switch (f) {
    case SNIFFER_IFACE_WIFI: return "Wi-Fi 抓包 v";
    case SNIFFER_IFACE_BLE: return "蓝牙抓包 v";
    case SNIFFER_IFACE_USB: return "USB 抓包 v";
    default: return "以太网抓包 v";
    }
}

static const char *asset_title_text(sniffer_iface_t f)
{
    switch (f) {
    case SNIFFER_IFACE_WIFI: return "ARP: Wi-Fi v";
    case SNIFFER_IFACE_BLE: return "ARP: 蓝牙 v";
    case SNIFFER_IFACE_USB: return "ARP: USB v";
    default: return "ARP: 以太网 v";
    }
}

static int dd_selected_index(void)
{
    const sniffer_iface_t *map = (s_dd_mode == 1) ? s_probe_dd_map : s_asset_dd_map;
    sniffer_iface_t cur = (s_dd_mode == 1) ? s_probe_iface : s_asset_iface;
    for (int i = 0; i < 4; i++) {
        if (map[i] == cur) {
            return i;
        }
    }
    return 0;
}

static lv_obj_t *make_label(lv_obj_t *parent, const lv_font_t *font, uint32_t color, const char *text)
{
    lv_obj_t *l = lv_label_create(parent);
    lv_obj_set_style_text_font(l, font, 0);
    lv_obj_set_style_text_color(l, lv_color_hex(color), 0);
    lv_label_set_text(l, text);
    return l;
}

static void style_button(lv_obj_t *btn, uint32_t bg, uint32_t border)
{
    lv_obj_set_style_bg_color(btn, lv_color_hex(bg), 0);
    lv_obj_set_style_bg_opa(btn, LV_OPA_COVER, 0);
    lv_obj_set_style_border_color(btn, lv_color_hex(border), 0);
    lv_obj_set_style_border_width(btn, 1, 0);
    lv_obj_set_style_radius(btn, 9, 0);
    lv_obj_set_style_shadow_width(btn, 0, 0);
    lv_obj_set_style_transform_width(btn, 0, 0);
    lv_obj_set_style_transform_height(btn, 0, 0);
}

static lv_obj_t *make_button(lv_obj_t *parent, int x, int y, int w, int h,
                             const char *text, const lv_font_t *font,
                             uint32_t bg, uint32_t border, lv_event_cb_t cb, void *ud)
{
    lv_obj_t *btn = lv_button_create(parent);
    lv_obj_set_pos(btn, x, y);
    lv_obj_set_size(btn, w, h);
    style_button(btn, bg, border);
    lv_obj_t *lbl = make_label(btn, font, COL_TEXT, text);
    lv_obj_center(lbl);
    if (cb) {
        lv_obj_add_event_cb(btn, cb, LV_EVENT_CLICKED, ud);
    }
    return btn;
}

static void make_card(lv_obj_t *obj, uint32_t bg)
{
    lv_obj_set_style_bg_color(obj, lv_color_hex(bg), 0);
    lv_obj_set_style_bg_opa(obj, LV_OPA_COVER, 0);
    lv_obj_set_style_border_color(obj, lv_color_hex(COL_BORDER), 0);
    lv_obj_set_style_border_width(obj, 1, 0);
    lv_obj_set_style_radius(obj, 12, 0);
    lv_obj_set_style_pad_all(obj, 0, 0);
    lv_obj_set_style_shadow_width(obj, 0, 0);
    lv_obj_remove_flag(obj, LV_OBJ_FLAG_SCROLLABLE);
}

static lv_obj_t *make_card_obj(lv_obj_t *parent, int x, int y, int w, int h)
{
    lv_obj_t *c = lv_obj_create(parent);
    lv_obj_set_pos(c, x, y);
    lv_obj_set_size(c, w, h);
    make_card(c, COL_PANEL);
    return c;
}

static void toast(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    vsnprintf(s_toast, sizeof(s_toast), fmt, args);
    va_end(args);
    s_toast_until = lv_tick_get() + 3200;
    ESP_LOGI(TAG, "提示: %s", s_toast);
}

static void btn_set_text(lv_obj_t *btn, const char *text)
{
    if (btn == NULL) {
        return;
    }
    lv_obj_t *lbl = lv_obj_get_child(btn, 0);
    if (lbl) {
        set_label(lbl, text);
    }
}

static void btn_set_state(lv_obj_t *btn, const char *text, uint32_t bg, uint32_t border)
{
    if (btn == NULL) {
        return;
    }
    lv_obj_t *lbl = lv_obj_get_child(btn, 0);
    if (lbl && text) {
        set_label(lbl, text);
    }
    lv_color_t cbg = lv_color_hex(bg);
    lv_color_t cbd = lv_color_hex(border);
    if (!lv_color_eq(lv_obj_get_style_bg_color(btn, 0), cbg) ||
            !lv_color_eq(lv_obj_get_style_border_color(btn, 0), cbd)) {
        style_button(btn, bg, border);
    }
}

static void obj_set_bg_if_changed(lv_obj_t *obj, uint32_t color)
{
    if (obj == NULL) {
        return;
    }
    lv_color_t c = lv_color_hex(color);
    if (!lv_color_eq(lv_obj_get_style_bg_color(obj, 0), c)) {
        lv_obj_set_style_bg_color(obj, c, 0);
    }
}

static void obj_set_hidden_if_changed(lv_obj_t *obj, bool hidden)
{
    if (obj == NULL) {
        return;
    }
    if (lv_obj_has_flag(obj, LV_OBJ_FLAG_HIDDEN) != hidden) {
        if (hidden) {
            lv_obj_add_flag(obj, LV_OBJ_FLAG_HIDDEN);
        } else {
            lv_obj_remove_flag(obj, LV_OBJ_FLAG_HIDDEN);
        }
    }
}

static void dd_hide(void)
{
    if (s_dd_menu) {
        lv_obj_add_flag(s_dd_menu, LV_OBJ_FLAG_HIDDEN);
    }
    if (s_dd_backdrop) {
        lv_obj_add_flag(s_dd_backdrop, LV_OBJ_FLAG_HIDDEN);
    }
}

static void dd_backdrop_cb(lv_event_t *e)
{
    (void)e;
    dd_hide();
}

static void dd_refresh_rows(void)
{
    const char *const *labels = (s_dd_mode == 1) ? s_probe_dd_labels : s_asset_dd_labels;
    int sel = dd_selected_index();
    for (int i = 0; i < 4; i++) {
        if (s_dd_row_lbl[i]) {
            set_label(s_dd_row_lbl[i], labels[i]);
        }
        if (s_dd_row[i]) {
            if (i == sel) {
                style_button(s_dd_row[i], 0x0E7490, COL_ACCENT);
            } else {
                style_button(s_dd_row[i], COL_PANEL2, COL_BORDER);
            }
        }
    }
}

static void dd_open(int mode, int x, int y)
{
    s_dd_mode = mode;
    dd_refresh_rows();
    lv_obj_set_pos(s_dd_menu, x, y);
    lv_obj_remove_flag(s_dd_backdrop, LV_OBJ_FLAG_HIDDEN);
    lv_obj_remove_flag(s_dd_menu, LV_OBJ_FLAG_HIDDEN);
    lv_obj_move_foreground(s_dd_backdrop);
    lv_obj_move_foreground(s_dd_menu);
}

static void dd_toggle(int mode, int x, int y)
{
    if (s_dd_mode == mode && s_dd_menu && !lv_obj_has_flag(s_dd_menu, LV_OBJ_FLAG_HIDDEN)) {
        dd_hide();
        return;
    }
    dd_open(mode, x, y);
}

static void dd_row_cb(lv_event_t *e)
{
    int idx = (int)(intptr_t)lv_event_get_user_data(e);
    int mode = s_dd_mode;
    dd_hide();
    if (idx < 0 || idx >= 4) {
        return;
    }
    if (mode == 1) {
        s_probe_iface = s_probe_dd_map[idx];
        ui_update_tab();
        ui_update_page();
    } else if (mode == 2) {
        s_asset_iface = s_asset_dd_map[idx];
        if (s_asset_iface == SNIFFER_IFACE_BLE || s_asset_iface == SNIFFER_IFACE_USB) {
            toast("该接口不支持 ARP（仅以太网/Wi-Fi STA）");
        }
        ui_update_tab();
        ui_update_page();
    }
}

static void title_dd_cb(lv_event_t *e)
{
    (void)e;
    if (s_tab == TAB_PROBE) {
        dd_toggle(1, 8, TOPBAR_H + 6);
    } else if (s_tab == TAB_ASSETS) {
        dd_toggle(2, 8, TOPBAR_H + 6);
    }
}



static const char *wifi_auth_str(uint8_t mode)
{
    switch ((int)mode) {
    case 0: return "OPEN";
    case 1: return "WEP";
    case 2: return "WPA";
    case 3: return "WPA2";
    case 4: return "WPA/2";
    case 5: return "WPA2E";
    case 6: return "WPA3";
    case 7: return "WPA2/3";
    case 8: return "WAPI";
    case 9: return "OWE";
    case 10: return "WPA3-192";
    case 15: return "UNKNOWN";
    default: return "?";
    }
}

static const char *wifi_cipher_str(uint8_t c)
{
    switch (c) {
    case 0: return "NONE";
    case 1: return "WEP40";
    case 2: return "WEP104";
    case 3: return "TKIP";
    case 4: return "CCMP";
    case 5: return "TKIP+CCMP";
    case 6: return "CMAC";
    case 7: return "SMS4";
    default: return "?";
    }
}

static void wifi_phy_str(uint8_t mask, char *out, size_t sz)
{
    char b[24];
    b[0] = 0;
    if (mask & 0x01) strlcat(b, "b/", sizeof(b));
    if (mask & 0x02) strlcat(b, "g/", sizeof(b));
    if (mask & 0x04) strlcat(b, "n/", sizeof(b));
    if (mask & 0x08) strlcat(b, "LR/", sizeof(b));
    if (mask & 0x10) strlcat(b, "ax/", sizeof(b));
    size_t n = strlen(b);
    if (n > 0) {
        b[n - 1] = 0;
    } else {
        strlcpy(b, "?", sizeof(b));
    }
    snprintf(out, sz, "%s", b);
}

static const char *ble_adv_short(uint8_t t)
{
    switch (t) {
    case 0: return "可连接";
    case 1: return "定向";
    case 2: return "可扫描";
    case 3: return "不可连";
    case 4: return "扫描响应";
    default: return "广播";
    }
}

static const char *ble_adv_long(uint8_t t)
{
    switch (t) {
    case 0: return "ADV_IND（可连接）";
    case 1: return "ADV_DIRECT_IND（定向）";
    case 2: return "ADV_SCAN_IND（可扫描）";
    case 3: return "ADV_NONCONN_IND（不可连接）";
    case 4: return "SCAN_RSP（扫描响应）";
    default: return "未知广播";
    }
}

static const char *cloud_level_str(uint8_t lvl)
{
    switch (lvl) {
    case ALERT_CRIT: return "严重";
    case ALERT_WARN: return "警告";
    default: return "信息";
    }
}

static void appendf(char *buf, size_t sz, int *len, const char *fmt, ...)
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

/* ---------------- list views (scroll + single monospace label + tap mapping) ---------------- */

static void list_tap_dispatch(int id, int item);

static void list_tap_cb(lv_event_t *e)
{
    int id = (int)(intptr_t)lv_event_get_user_data(e);
    if (id < 0 || id >= LIST_COUNT) {
        return;
    }
    lv_indev_t *indev = lv_indev_active();
    if (indev == NULL) {
        return;
    }
    lv_point_t p;
    lv_indev_get_point(indev, &p);
    lv_area_t ca;
    lv_obj_get_content_coords(s_lists[id].cont, &ca);
    int rel_y = p.y - ca.y1 + lv_obj_get_scroll_y(s_lists[id].cont);
    if (rel_y < 0) {
        return;
    }
    if (s_list_line_h <= 0) {
        return;
    }
    int line = rel_y / s_list_line_h;
    int per = s_lists[id].lines_per_item > 0 ? s_lists[id].lines_per_item : 1;
    int item = line / per;
    if (item >= 0 && item < s_lists[id].item_count) {
        list_tap_dispatch(id, item);
    }
}

static void list_create(list_id_t id, lv_obj_t *parent, int x, int y, int w, int h)
{
    lv_obj_t *cont = lv_obj_create(parent);
    lv_obj_set_pos(cont, x, y);
    lv_obj_set_size(cont, w, h);
    lv_obj_set_style_bg_color(cont, lv_color_hex(COL_PANEL2), 0);
    lv_obj_set_style_bg_opa(cont, LV_OPA_COVER, 0);
    lv_obj_set_style_border_color(cont, lv_color_hex(COL_BORDER), 0);
    lv_obj_set_style_border_width(cont, 1, 0);
    lv_obj_set_style_radius(cont, 12, 0);
    lv_obj_set_style_pad_all(cont, 6, 0);
    lv_obj_set_scroll_dir(cont, LV_DIR_VER);
    lv_obj_set_scrollbar_mode(cont, LV_SCROLLBAR_MODE_AUTO);
    lv_obj_set_scroll_momentum(cont, true);
    lv_obj_set_scroll_elastic(cont, true);
    lv_obj_add_event_cb(cont, list_tap_cb, LV_EVENT_CLICKED, (void *)(intptr_t)id);

    lv_obj_t *lbl = make_label(cont, &ui_font_16, 0xD7E3F4, "");
    lv_obj_set_pos(lbl, 0, 0);
    lv_obj_set_width(lbl, w - 16);
    lv_obj_set_style_text_line_space(lbl, LIST_LINE_SPACE, 0);
    lv_label_set_long_mode(lbl, LV_LABEL_LONG_MODE_CLIP);

    s_lists[id].cont = cont;
    s_lists[id].lbl = lbl;
    s_lists[id].lines_per_item = 2;
    s_lists[id].item_count = 0;
    s_lists[id].total_lines = 0;
    memset(s_lists[id].keys, 0, sizeof(s_lists[id].keys));
}

static void list_set_text(list_id_t id, const char *text, int total_lines)
{
    if (s_lists[id].lbl == NULL) {
        return;
    }
    s_lists[id].total_lines = total_lines;
    int lines = total_lines > 0 ? total_lines : 1;
    lv_obj_set_height(s_lists[id].lbl, lines * s_list_line_h);
    set_label(s_lists[id].lbl, text);
}

static bool list_should_update(list_id_t id, uint32_t interval_ms)
{
    if (s_lists[id].cont && lv_obj_is_scrolling(s_lists[id].cont)) {
        return false;
    }
    uint32_t now = lv_tick_get();
    if (s_list_update_ms[id] != 0 && (now - s_list_update_ms[id]) < interval_ms) {
        return false;
    }
    s_list_update_ms[id] = now;
    return true;
}

/* ---------------- frame / host / wifi / ble / alert rendering ---------------- */

static void probe_list_render(void)
{
    if (s_probe_iface != SNIFFER_IFACE_ETH) {
        if (!list_should_update(LIST_PROBE, 350)) {
            return;
        }
        int len = 0;
        int count = 0;
        int total_lines = 1;
        int filt = s_probe_filter[s_probe_iface];
        if (s_probe_iface == SNIFFER_IFACE_WIFI) {
            int n = wifi_sniffer_get_data_pkts(s_wdata_snap, WIFI_MAX_DATA_PKTS);
            for (int i = 0; i < n && count < LIST_MAX_ITEMS; i++) {
                wifi_data_pkt_t *p = &s_wdata_snap[i];
                bool keep = true;
                switch (filt) {
                case 1: keep = (p->flags & 0x01) != 0; break;
                case 2: keep = (p->flags & 0x02) != 0; break;
                case 3: keep = (p->flags & 0x04) != 0; break;
                case 4: keep = (p->flags & 0x08) != 0; break;
                case 5: keep = (p->flags & 0x10) != 0; break;
                case 6: keep = (p->flags & 0x20) != 0; break;
                case 7: keep = (p->flags & 0x40) != 0; break;
                default: break;
                }
                if (!keep) {
                    continue;
                }
                memset(s_lists[LIST_PROBE].keys[count], 0, 8);
                memcpy(s_lists[LIST_PROBE].keys[count], &p->id, 4);
                appendf(s_lists[LIST_PROBE].text, sizeof(s_lists[LIST_PROBE].text), &len,
                        "#%u  %.3fs  [%s]  %uB\n",
                        (unsigned)p->id, p->ts_ms / 1000.0, p->dir ? "TX" : "RX",
                        (unsigned)p->len);
                appendf(s_lists[LIST_PROBE].text, sizeof(s_lists[LIST_PROBE].text), &len,
                        "  %s\n", p->summary);
                count++;
            }
            total_lines = count * 2;
            if (count == 0) {
                wifi_info_t wi;
                wifi_sniffer_get_info(&wi);
                appendf(s_lists[LIST_PROBE].text, sizeof(s_lists[LIST_PROBE].text), &len,
                        wi.sta_got_ip ? "暂无数据包，点击“开始”抓取 STA 通信数据\n"
                                      : "请先在“设置”连接 Wi-Fi STA，再开始抓包\n");
                total_lines = 1;
            }
        } else if (s_probe_iface == SNIFFER_IFACE_BLE) {
            ble_info_t bi;
            ble_sniffer_get_info(&bi);
            bool data_view = (ble_sniffer_data_count() > 0 || bi.gatt_connected);
            if (data_view) {
                static const char *dname[] = {"通知", "读取", "写入", "指示"};
                int n = ble_sniffer_get_data_pkts(s_bdata_snap, BLE_MAX_DATA_PKTS);
                for (int i = 0; i < n && count < LIST_MAX_ITEMS; i++) {
                    ble_data_pkt_t *p = &s_bdata_snap[i];
                    bool keep = true;
                    switch (filt) {
                    case 1: keep = (p->dir == 0); break;
                    case 2: keep = (p->dir == 1); break;
                    case 3: keep = (p->dir == 2); break;
                    case 4: keep = (p->dir == 3); break;
                    case 5: keep = (p->len <= 8); break;
                    case 6: keep = (p->len >= 32); break;
                    case 7: keep = (p->len > 8 && p->len < 32); break;
                    default: break;
                    }
                    if (!keep) continue;
                    memset(s_lists[LIST_PROBE].keys[count], 0, 8);
                    memcpy(s_lists[LIST_PROBE].keys[count], &p->id, 4);
                    char hex[80];
                    int hp = 0;
                    hex[0] = 0;
                    int m = p->len > BLE_DATA_CAPLEN ? BLE_DATA_CAPLEN : p->len;
                    for (int k = 0; k < m && hp < (int)sizeof(hex) - 3; k++) {
                        hp += snprintf(hex + hp, sizeof(hex) - (size_t)hp, "%02x", p->data[k]);
                    }
                    appendf(s_lists[LIST_PROBE].text, sizeof(s_lists[LIST_PROBE].text), &len,
                            "#%u  %.3fs  [%s]  %uB  H:0x%04x\n",
                            (unsigned)p->id, p->ts_ms / 1000.0,
                            dname[p->dir <= 3 ? p->dir : 0], (unsigned)p->len, p->attr_handle);
                    appendf(s_lists[LIST_PROBE].text, sizeof(s_lists[LIST_PROBE].text), &len,
                            "  %s%s\n", hex[0] ? hex : "(空数据)",
                            p->len > BLE_DATA_CAPLEN ? " .." : "");
                    count++;
                }
                total_lines = count * 2;
                if (count == 0) {
                    appendf(s_lists[LIST_PROBE].text, sizeof(s_lists[LIST_PROBE].text), &len,
                            bi.gatt_connected ? "GATT 已连接，等待通知/读取数据...\n"
                                              : "暂无 GATT 数据，请连接设备后进行抓包\n");
                    total_lines = 1;
                }
            } else {
                int n = ble_sniffer_get_captures(s_bcap_snap, BLE_MAX_CAPTURES);
                for (int i = 0; i < n && count < LIST_MAX_ITEMS; i++) {
                    ble_capture_t *c = &s_bcap_snap[i];
                    bool keep = true;
                    switch (filt) {
                    case 1: keep = (c->evt_type == 0 || c->evt_type == 1); break;
                    case 2: keep = (c->evt_type == 3); break;
                    case 3: keep = (c->evt_type == 4); break;
                    case 4: keep = c->name_valid; break;
                    case 5: keep = !c->name_valid; break;
                    case 6: keep = c->rssi > -60; break;
                    case 7: keep = c->rssi < -80; break;
                    default: break;
                    }
                    if (!keep) continue;
                    memset(s_lists[LIST_PROBE].keys[count], 0, 8);
                    memcpy(s_lists[LIST_PROBE].keys[count], c->addr, 6);
                    s_lists[LIST_PROBE].keys[count][6] = c->addr_type;
                    appendf(s_lists[LIST_PROBE].text, sizeof(s_lists[LIST_PROBE].text), &len,
                            "#%u  %.3fs  [广播]  %uB  %s\n",
                            (unsigned)c->id, c->ts_ms / 1000.0, (unsigned)c->len,
                            c->name_valid ? c->name : "(无名称)");
                    appendf(s_lists[LIST_PROBE].text, sizeof(s_lists[LIST_PROBE].text), &len,
                            "  %02x:%02x:%02x:%02x:%02x:%02x  %d dBm  %s%s  [点击连接GATT]\n",
                            c->addr[5], c->addr[4], c->addr[3],
                            c->addr[2], c->addr[1], c->addr[0],
                            (int)c->rssi, ble_adv_short(c->evt_type),
                            c->mfr_valid ? "  厂商" : "");
                    count++;
                }
                total_lines = count * 2;
                if (count == 0) {
                    appendf(s_lists[LIST_PROBE].text, sizeof(s_lists[LIST_PROBE].text), &len,
                            "暂无数据，点击“开始”扫描设备；点击设备建立 GATT 连接后抓取通信数据\n");
                    total_lines = 1;
                }
            }
        } else {
            int n = usb_sniffer_get_captures(s_ucap_snap, USB_MAX_CAPTURES);
            for (int i = 0; i < n && count < LIST_MAX_ITEMS; i++) {
                usb_capture_t *c = &s_ucap_snap[i];
                bool keep = true;
                if (filt >= 1 && filt <= 4) {
                    keep = (c->dev_addr == (uint8_t)filt);
                } else if (filt == 5) {
                    keep = c->len <= 8;
                } else if (filt == 6) {
                    keep = c->len >= 64;
                } else if (filt == 7) {
                    keep = (c->len > 8 && c->len < 64);
                }
                if (!keep) {
                    continue;
                }
                memset(s_lists[LIST_PROBE].keys[count], 0, 8);
                memcpy(s_lists[LIST_PROBE].keys[count], &c->id, 4);
                char hex[80];
                int hp = 0;
                hex[0] = 0;
                for (int k = 0; k < c->data_len && hp < (int)sizeof(hex) - 4; k++) {
                    hp += snprintf(hex + hp, sizeof(hex) - (size_t)hp, "%02x", c->data[k]);
                }
                appendf(s_lists[LIST_PROBE].text, sizeof(s_lists[LIST_PROBE].text), &len,
                        "#%u  %.3fs  [USB IN]  %uB\n",
                        (unsigned)c->id, c->ts_ms / 1000.0, (unsigned)c->len);
                appendf(s_lists[LIST_PROBE].text, sizeof(s_lists[LIST_PROBE].text), &len,
                        "  设备%u  %04x:%04x  EP%02x  %s\n",
                        (unsigned)c->dev_addr, c->vid, c->pid, c->ep_addr,
                        c->data_len ? hex : "(无数据)");
                count++;
            }
            total_lines = count * 2;
            if (count == 0) {
                appendf(s_lists[LIST_PROBE].text, sizeof(s_lists[LIST_PROBE].text), &len,
                        "暂无 USB 抓包记录，接入设备后点击“开始”\n");
                total_lines = 1;
            }
        }
        s_lists[LIST_PROBE].item_count = count;
        list_set_text(LIST_PROBE, s_lists[LIST_PROBE].text, total_lines);
        return;
    }

    if (!list_should_update(LIST_PROBE, 250)) {
        return;
    }
    int n = eth_sniffer_get_frames(s_frame_snap, LIST_MAX_ITEMS);
    int len = 0;
    int count = 0;
    for (int i = 0; i < n && count < LIST_MAX_ITEMS; i++) {
        eth_frame_t *f = &s_frame_snap[i];
        const char *proto = "其他";
        if (f->flags & 0x01) proto = "ARP";
        else if (f->flags & 0x08) proto = "TCP";
        else if (f->flags & 0x10) proto = "UDP";
        else if (f->flags & 0x20) proto = "ICMP";
        else if (f->flags & 0x40) proto = "DNS";
        else if (f->flags & 0x02) proto = "IPv4";
        else if (f->flags & 0x04) proto = "IPv6";
        memset(s_lists[LIST_PROBE].keys[count], 0, 8);
        memcpy(s_lists[LIST_PROBE].keys[count], &f->id, 4);
        appendf(s_lists[LIST_PROBE].text, sizeof(s_lists[LIST_PROBE].text), &len,
                "%6.2fs  %s  %u 字节\n", f->ts_ms / 1000.0, proto, (unsigned)f->len);
        appendf(s_lists[LIST_PROBE].text, sizeof(s_lists[LIST_PROBE].text), &len,
                "  %s\n", f->summary);
        count++;
    }
    int total_lines = count * 2;
    if (count == 0) {
        appendf(s_lists[LIST_PROBE].text, sizeof(s_lists[LIST_PROBE].text), &len,
                "暂无数据，点击“开始”抓包\n");
        total_lines = 1;
    }
    s_lists[LIST_PROBE].item_count = count;
    list_set_text(LIST_PROBE, s_lists[LIST_PROBE].text, total_lines);
}

static bool host_ip_sort_less(const eth_host_t *a, const eth_host_t *b)
{
    return memcmp(a->ip, b->ip, 4) < 0;
}

static void assets_list_render(void)
{
    if (!list_should_update(LIST_ASSETS, 400)) {
        return;
    }
    int len = 0;
    int count = 0;
    int total_lines = 1;
    if (s_asset_iface == SNIFFER_IFACE_ETH) {
        int n = eth_sniffer_get_hosts(s_host_snap, ETH_MAX_HOSTS);
        for (int i = 0; i < n; i++) {
            for (int j = i + 1; j < n; j++) {
                if (host_ip_sort_less(&s_host_snap[j], &s_host_snap[i])) {
                    eth_host_t tmp = s_host_snap[i];
                    s_host_snap[i] = s_host_snap[j];
                    s_host_snap[j] = tmp;
                }
            }
        }
        uint32_t now = up_ms();
        for (int i = 0; i < n && count < LIST_MAX_ITEMS; i++) {
            eth_host_t *h = &s_host_snap[i];
            char ip[16], mac[18], vendor[24];
            net_format_ipv4(h->ip, ip, sizeof(ip));
            net_format_mac(h->mac, mac, sizeof(mac), false);
            vendor[0] = 0;
            oui_lookup(h->mac, vendor, sizeof(vendor));
            memset(s_lists[LIST_ASSETS].keys[count], 0, 8);
            memcpy(s_lists[LIST_ASSETS].keys[count], h->ip, 4);
            char flags[40];
            flags[0] = 0;
            if (h->is_gateway) strlcat(flags, " [网关]", sizeof(flags));
            if (h->conflict) strlcat(flags, " [冲突]", sizeof(flags));
            if ((now > h->first_ms) && (now - h->first_ms) < 60000) {
                strlcat(flags, " [新]", sizeof(flags));
            }
            appendf(s_lists[LIST_ASSETS].text, sizeof(s_lists[LIST_ASSETS].text), &len,
                    "%s%s\n", ip, flags);
            appendf(s_lists[LIST_ASSETS].text, sizeof(s_lists[LIST_ASSETS].text), &len,
                    "  %s  %.16s  最后 %" PRIu32 "s  命中 %" PRIu32 "\n",
                    mac, vendor, h->last_ms / 1000, h->count);
            count++;
        }
        total_lines = count * 2;
        if (count == 0) {
            appendf(s_lists[LIST_ASSETS].text, sizeof(s_lists[LIST_ASSETS].text), &len,
                    s_asset_mode == 0 ? "暂无被动 ARP 主机，产生 ARP 流量或切换主动扫描\n"
                                      : "暂无主机，点击“立即扫描”发现资产\n");
            total_lines = 1;
        }
    } else if (s_asset_iface == SNIFFER_IFACE_WIFI && s_asset_mode == 0) {
        int n = wifi_sniffer_get_aps(s_ap_snap, WIFI_MAX_APS);
        for (int i = 0; i < n; i++) {
            for (int j = i + 1; j < n; j++) {
                if (s_ap_snap[j].rssi > s_ap_snap[i].rssi) {
                    wifi_ap_t tmp = s_ap_snap[i];
                    s_ap_snap[i] = s_ap_snap[j];
                    s_ap_snap[j] = tmp;
                }
            }
        }
        for (int i = 0; i < n && count < LIST_MAX_ITEMS; i++) {
            wifi_ap_t *a = &s_ap_snap[i];
            memset(s_lists[LIST_ASSETS].keys[count], 0, 8);
            memcpy(s_lists[LIST_ASSETS].keys[count], a->bssid, 6);
            appendf(s_lists[LIST_ASSETS].text, sizeof(s_lists[LIST_ASSETS].text), &len,
                    "%s\n", a->ssid[0] ? a->ssid : "<隐藏>");
            appendf(s_lists[LIST_ASSETS].text, sizeof(s_lists[LIST_ASSETS].text), &len,
                    "  %02x:%02x:%02x:%02x:%02x:%02x  CH%u  %d dBm  %s%s\n",
                    a->bssid[0], a->bssid[1], a->bssid[2],
                    a->bssid[3], a->bssid[4], a->bssid[5],
                    a->channel, (int)a->rssi, wifi_auth_str(a->authmode),
                    a->wps ? "  WPS" : "");
            count++;
        }
        total_lines = count * 2;
        if (count == 0) {
            appendf(s_lists[LIST_ASSETS].text, sizeof(s_lists[LIST_ASSETS].text), &len,
                    "暂无 Wi-Fi 资产，点击“开始监听”收集 AP\n");
            total_lines = 1;
        }
    } else if (s_asset_iface == SNIFFER_IFACE_WIFI) {
        int n = wifi_sniffer_get_arp_hosts(s_wifi_host_snap, WIFI_MAX_ARP_HOSTS);
        uint32_t now = up_ms();
        for (int i = 0; i < n; i++) {
            for (int j = i + 1; j < n; j++) {
                if (memcmp(s_wifi_host_snap[j].ip, s_wifi_host_snap[i].ip, 4) < 0) {
                    wifi_arp_host_t tmp = s_wifi_host_snap[i];
                    s_wifi_host_snap[i] = s_wifi_host_snap[j];
                    s_wifi_host_snap[j] = tmp;
                }
            }
        }
        for (int i = 0; i < n && count < LIST_MAX_ITEMS; i++) {
            wifi_arp_host_t *h = &s_wifi_host_snap[i];
            char ip[16], mac[18], vendor[24];
            net_format_ipv4(h->ip, ip, sizeof(ip));
            net_format_mac(h->mac, mac, sizeof(mac), false);
            vendor[0] = 0;
            oui_lookup(h->mac, vendor, sizeof(vendor));
            memset(s_lists[LIST_ASSETS].keys[count], 0, 8);
            memcpy(s_lists[LIST_ASSETS].keys[count], h->ip, 4);
            char flags[32];
            flags[0] = 0;
            if (h->is_gateway) strlcat(flags, " [网关]", sizeof(flags));
            if ((now > h->first_ms) && (now - h->first_ms) < 60000) {
                strlcat(flags, " [新]", sizeof(flags));
            }
            appendf(s_lists[LIST_ASSETS].text, sizeof(s_lists[LIST_ASSETS].text), &len,
                    "%s%s\n", ip, flags);
            appendf(s_lists[LIST_ASSETS].text, sizeof(s_lists[LIST_ASSETS].text), &len,
                    "  %s  %.16s  最后 %" PRIu32 "s  命中 %" PRIu32 "\n",
                    mac, vendor, h->last_ms / 1000, h->count);
            count++;
        }
        total_lines = count * 2;
        if (count == 0) {
            appendf(s_lists[LIST_ASSETS].text, sizeof(s_lists[LIST_ASSETS].text), &len,
                    "暂无 Wi-Fi ARP 主机，连接 STA 后点击“立即扫描”\n");
            total_lines = 1;
        }
    } else if (s_asset_iface == SNIFFER_IFACE_BLE) {
        int n = ble_sniffer_get_devices(s_ble_snap, BLE_MAX_DEVS);
        for (int i = 0; i < n; i++) {
            for (int j = i + 1; j < n; j++) {
                if (s_ble_snap[j].rssi > s_ble_snap[i].rssi) {
                    ble_dev_t tmp = s_ble_snap[i];
                    s_ble_snap[i] = s_ble_snap[j];
                    s_ble_snap[j] = tmp;
                }
            }
        }
        for (int i = 0; i < n && count < LIST_MAX_ITEMS; i++) {
            ble_dev_t *d = &s_ble_snap[i];
            memset(s_lists[LIST_ASSETS].keys[count], 0, 8);
            memcpy(s_lists[LIST_ASSETS].keys[count], d->addr, 6);
            s_lists[LIST_ASSETS].keys[count][6] = d->addr_type;
            appendf(s_lists[LIST_ASSETS].text, sizeof(s_lists[LIST_ASSETS].text), &len,
                    "%s\n", d->name_valid ? d->name : "(无名称)");
            appendf(s_lists[LIST_ASSETS].text, sizeof(s_lists[LIST_ASSETS].text), &len,
                    "  %02x:%02x:%02x:%02x:%02x:%02x  %d dBm  %s  %s\n",
                    d->addr[5], d->addr[4], d->addr[3], d->addr[2], d->addr[1], d->addr[0],
                    (int)d->rssi, d->addr_type ? "随机" : "公共", ble_adv_short(d->evt_type));
            count++;
        }
        total_lines = count * 2;
        if (count == 0) {
            appendf(s_lists[LIST_ASSETS].text, sizeof(s_lists[LIST_ASSETS].text), &len,
                    "暂无蓝牙资产，点击“开始监听”\n");
            total_lines = 1;
        }
    } else {
        int n = usb_sniffer_get_devices(s_usb_snap, 8);
        for (int i = 0; i < n && count < LIST_MAX_ITEMS; i++) {
            usb_dev_info_t *d = &s_usb_snap[i];
            memset(s_lists[LIST_ASSETS].keys[count], 0, 8);
            s_lists[LIST_ASSETS].keys[count][0] = d->addr;
            appendf(s_lists[LIST_ASSETS].text, sizeof(s_lists[LIST_ASSETS].text), &len,
                    "%s\n", d->product[0] ? d->product : "USB device");
            appendf(s_lists[LIST_ASSETS].text, sizeof(s_lists[LIST_ASSETS].text), &len,
                    "  %04x:%04x  地址 %u  接口 %d  端点 %d  已抓 %d\n",
                    d->vid, d->pid, (unsigned)d->addr, d->n_interfaces,
                    d->n_in_eps, d->n_claimed);
            count++;
        }
        total_lines = count * 2;
        if (count == 0) {
            appendf(s_lists[LIST_ASSETS].text, sizeof(s_lists[LIST_ASSETS].text), &len,
                    "未发现 USB 设备，点击“刷新设备”\n");
            total_lines = 1;
        }
    }
    s_lists[LIST_ASSETS].item_count = count;
    list_set_text(LIST_ASSETS, s_lists[LIST_ASSETS].text, total_lines);
}

static void wifi_list_render(void)
{
    if (!list_should_update(LIST_WIFI, 500)) {
        return;
    }
    int n = wifi_sniffer_get_aps(s_ap_snap, WIFI_MAX_APS);
    for (int i = 0; i < n; i++) {
        for (int j = i + 1; j < n; j++) {
            if (s_ap_snap[j].rssi > s_ap_snap[i].rssi) {
                wifi_ap_t tmp = s_ap_snap[i];
                s_ap_snap[i] = s_ap_snap[j];
                s_ap_snap[j] = tmp;
            }
        }
    }
    int len = 0;
    int count = 0;
    for (int i = 0; i < n && count < LIST_MAX_ITEMS; i++) {
        wifi_ap_t *a = &s_ap_snap[i];
        memset(s_lists[LIST_WIFI].keys[count], 0, 8);
        memcpy(s_lists[LIST_WIFI].keys[count], a->bssid, 6);
        appendf(s_lists[LIST_WIFI].text, sizeof(s_lists[LIST_WIFI].text), &len,
                "%s\n", a->ssid[0] ? a->ssid : "<隐藏>");
        appendf(s_lists[LIST_WIFI].text, sizeof(s_lists[LIST_WIFI].text), &len,
                "  %02x:%02x:%02x:%02x:%02x:%02x  信道 %u  信号 %d dBm  %s\n",
                a->bssid[0], a->bssid[1], a->bssid[2],
                a->bssid[3], a->bssid[4], a->bssid[5],
                a->channel, (int)a->rssi, wifi_auth_str(a->authmode));
        count++;
    }
    int total_lines = count * 2;
    if (count == 0) {
        appendf(s_lists[LIST_WIFI].text, sizeof(s_lists[LIST_WIFI].text), &len,
                "暂无热点，点击“开始扫描”\n");
        total_lines = 1;
    }
    s_lists[LIST_WIFI].item_count = count;
    list_set_text(LIST_WIFI, s_lists[LIST_WIFI].text, total_lines);
}

static void ble_list_render(void)
{
    if (!list_should_update(LIST_BLE, 500)) {
        return;
    }
    int n = ble_sniffer_get_devices(s_ble_snap, BLE_MAX_DEVS);
    int order[BLE_MAX_DEVS];
    bool fav_cache[BLE_MAX_DEVS];
    for (int i = 0; i < n; i++) {
        order[i] = i;
        fav_cache[i] = config_ble_fav_has(s_ble_snap[i].addr, s_ble_snap[i].addr_type);
    }
    for (int i = 0; i < n; i++) {
        for (int j = i + 1; j < n; j++) {
            bool fa = fav_cache[order[i]];
            bool fb = fav_cache[order[j]];
            bool swap = false;
            if (fa != fb) {
                swap = fb;
            } else if (s_ble_snap[order[j]].rssi > s_ble_snap[order[i]].rssi) {
                swap = true;
            }
            if (swap) {
                int tmp = order[i];
                order[i] = order[j];
                order[j] = tmp;
            }
        }
    }
    int len = 0;
    int count = 0;
    for (int i = 0; i < n && count < LIST_MAX_ITEMS; i++) {
        ble_dev_t *d = &s_ble_snap[order[i]];
        bool fav = fav_cache[order[i]];
        memset(s_lists[LIST_BLE].keys[count], 0, 8);
        memcpy(s_lists[LIST_BLE].keys[count], d->addr, 6);
        s_lists[LIST_BLE].keys[count][6] = d->addr_type;
        char uuid[8] = "----";
        if (d->uuid_count > 0) {
            snprintf(uuid, sizeof(uuid), "%04x", d->uuids[0]);
        }
        appendf(s_lists[LIST_BLE].text, sizeof(s_lists[LIST_BLE].text), &len,
                "%c %s\n", fav ? '*' : ' ', d->name_valid ? d->name : "(无名称)");
        appendf(s_lists[LIST_BLE].text, sizeof(s_lists[LIST_BLE].text), &len,
                "  %02x:%02x:%02x:%02x:%02x:%02x  信号 %d dBm  %s  服务 %s\n",
                d->addr[5], d->addr[4], d->addr[3],
                d->addr[2], d->addr[1], d->addr[0],
                (int)d->rssi, ble_adv_short(d->evt_type), uuid);
        count++;
    }
    int total_lines = count * 2;
    if (count == 0) {
        appendf(s_lists[LIST_BLE].text, sizeof(s_lists[LIST_BLE].text), &len,
                "暂无设备，点击“开始扫描”\n");
        total_lines = 1;
    }
    s_lists[LIST_BLE].item_count = count;
    list_set_text(LIST_BLE, s_lists[LIST_BLE].text, total_lines);
}

static void alerts_list_render(void)
{
    if (!list_should_update(LIST_ALERTS, 300)) {
        return;
    }
    int n = alerts_get(s_alert_snap, LIST_MAX_ITEMS);
    int len = 0;
    int count = 0;
    for (int i = 0; i < n && count < LIST_MAX_ITEMS; i++) {
        alert_entry_t *a = &s_alert_snap[i];
        memset(s_lists[LIST_ALERTS].keys[count], 0, 8);
        memcpy(s_lists[LIST_ALERTS].keys[count], &a->seq, 4);
        const char *t = a->time_str;
        if (strlen(t) > 8) {
            t += strlen(t) - 8;
        }
        appendf(s_lists[LIST_ALERTS].text, sizeof(s_lists[LIST_ALERTS].text), &len,
                "%s [%s] %s\n", t, cloud_level_str(a->level), a->source);
        appendf(s_lists[LIST_ALERTS].text, sizeof(s_lists[LIST_ALERTS].text), &len,
                "  %s\n", a->msg);
        count++;
    }
    int total_lines = count * 2;
    if (count == 0) {
        appendf(s_lists[LIST_ALERTS].text, sizeof(s_lists[LIST_ALERTS].text), &len,
                "暂无告警\n");
        total_lines = 1;
    }
    s_lists[LIST_ALERTS].item_count = count;
    list_set_text(LIST_ALERTS, s_lists[LIST_ALERTS].text, total_lines);
}

/* ---------------- popups ---------------- */

static void popup_close(void)
{
    if (s_popup_type == POPUP_BLE) {
        ble_info_t bi;
        ble_sniffer_get_info(&bi);
        if (bi.gatt_busy || bi.gatt_connected) {
            sniffer_submit_cmd(SNIFFER_IFACE_BLE, SNIFFER_CMD_BLE_GATT_DISCONNECT);
        }
    }
    s_popup_type = POPUP_NONE;
    s_popup_act1 = NULL;
    s_popup_act2 = NULL;
    s_popup_auto_gatt = false;
    if (s_popup_overlay) {
        lv_obj_add_flag(s_popup_overlay, LV_OBJ_FLAG_HIDDEN);
    }
}

static void popup_close_cb(lv_event_t *e)
{
    (void)e;
    popup_close();
}

static void popup_btn1_cb(lv_event_t *e)
{
    (void)e;
    if (s_popup_act1) {
        s_popup_act1();
    }
}

static void popup_btn2_cb(lv_event_t *e)
{
    (void)e;
    if (s_popup_act2) {
        s_popup_act2();
    }
}

static void popup_set_actions(const char *t1, void (*a1)(void), const char *t2, void (*a2)(void))
{
    if (t1 && a1) {
        lv_obj_remove_flag(s_popup_btn1, LV_OBJ_FLAG_HIDDEN);
        set_label(s_popup_btn1_lbl, t1);
        s_popup_act1 = a1;
    } else {
        lv_obj_add_flag(s_popup_btn1, LV_OBJ_FLAG_HIDDEN);
        s_popup_act1 = NULL;
    }
    if (t2 && a2) {
        lv_obj_remove_flag(s_popup_btn2, LV_OBJ_FLAG_HIDDEN);
        set_label(s_popup_btn2_lbl, t2);
        s_popup_act2 = a2;
    } else {
        lv_obj_add_flag(s_popup_btn2, LV_OBJ_FLAG_HIDDEN);
        s_popup_act2 = NULL;
    }
}

static void popup_open(popup_type_t type, const uint8_t key[8], const char *title)
{
    dd_hide();
    s_popup_type = type;
    memset(s_popup_key, 0, sizeof(s_popup_key));
    if (key) {
        memcpy(s_popup_key, key, sizeof(s_popup_key));
    }
    set_label(s_popup_title, title ? title : "");
    s_popup_auto_gatt = false;
    lv_obj_remove_flag(s_popup_overlay, LV_OBJ_FLAG_HIDDEN);
    lv_obj_scroll_to_y(s_popup_scroll, 0, LV_ANIM_OFF);
    ui_popup_refresh();
}

static void ble_fav_action(void)
{
    uint8_t type = s_popup_key[6];
    bool fav = config_ble_fav_toggle(s_popup_key, type);
    toast(fav ? "已加入蓝牙收藏" : "已取消收藏");
    ui_popup_refresh();
}

static void ble_gatt_action(void)
{
    ble_info_t bi;
    ble_sniffer_get_info(&bi);
    if (bi.gatt_busy || bi.gatt_connected) {
        sniffer_submit_cmd(SNIFFER_IFACE_BLE, SNIFFER_CMD_BLE_GATT_DISCONNECT);
    } else {
        sniffer_submit_ble_connect(s_popup_key, s_popup_key[6]);
        toast("GATT 连接中...");
    }
    ui_popup_refresh();
}

static void dir_refresh_action(void)
{
    storage_build_dir_preview(s_popup_buf, sizeof(s_popup_buf));
    set_label(s_popup_content_lbl, s_popup_buf);
}

static void popup_open_alert(const uint8_t key[8]);

static void ui_popup_refresh(void)
{
    if (s_popup_type == POPUP_NONE) {
        return;
    }
    if (s_popup_type == POPUP_FRAME) {
        uint32_t id = 0;
        memcpy(&id, s_popup_key, 4);
        eth_sniffer_format_frame_detail(id, s_popup_buf, sizeof(s_popup_buf));
        set_label(s_popup_content_lbl, s_popup_buf);
        popup_set_actions(NULL, NULL, "关闭", popup_close);
    } else if (s_popup_type == POPUP_AP) {
        int n = wifi_sniffer_get_aps(s_ap_snap, WIFI_MAX_APS);
        wifi_ap_t *a = NULL;
        for (int i = 0; i < n; i++) {
            if (memcmp(s_ap_snap[i].bssid, s_popup_key, 6) == 0) {
                a = &s_ap_snap[i];
                break;
            }
        }
        if (a == NULL) {
            snprintf(s_popup_buf, sizeof(s_popup_buf), "热点已不在扫描列表中。");
        } else {
            char bssid[18], phy[24], first[16], last[16];
            net_format_mac(a->bssid, bssid, sizeof(bssid), false);
            wifi_phy_str(a->phy_mask, phy, sizeof(phy));
            snprintf(first, sizeof(first), "%" PRIu32 "s", a->first_ms / 1000);
            snprintf(last, sizeof(last), "%" PRIu32 "s", a->last_ms / 1000);
            snprintf(s_popup_buf, sizeof(s_popup_buf),
                     "Wi-Fi 热点详情\n\n"
                     "名称      : %s\n"
                     "BSSID     : %s\n"
                     "信道      : %u\n"
                     "信号      : %d dBm\n"
                     "认证      : %s\n"
                     "加密      : %s (组 %s)\n"
                     "物理层    : %s\n"
                     "WPS       : %s\n"
                     "发现次数  : %" PRIu32 " 次\n"
                     "首次发现  : %s\n"
                     "最近发现  : %s\n\n"
                     "仅进行被动分析，不会发送解除认证或攻击帧。\n"
                     "如需连接，请到“设置 > Wi-Fi 连接”操作。",
                     a->ssid[0] ? a->ssid : "<隐藏>",
                     bssid, a->channel, (int)a->rssi,
                     wifi_auth_str(a->authmode),
                     wifi_cipher_str(a->pairwise_cipher),
                     wifi_cipher_str(a->group_cipher),
                     phy, a->wps ? "是" : "否", a->seen, first, last);
        }
        set_label(s_popup_content_lbl, s_popup_buf);
        popup_set_actions(NULL, NULL, "关闭", popup_close);
    } else if (s_popup_type == POPUP_HOST) {
        if (s_asset_iface == SNIFFER_IFACE_WIFI) {
            int n = wifi_sniffer_get_arp_hosts(s_wifi_host_snap, WIFI_MAX_ARP_HOSTS);
            wifi_arp_host_t *h = NULL;
            for (int i = 0; i < n; i++) {
                if (memcmp(s_wifi_host_snap[i].ip, s_popup_key, 4) == 0) {
                    h = &s_wifi_host_snap[i];
                    break;
                }
            }
            if (h == NULL) {
                snprintf(s_popup_buf, sizeof(s_popup_buf), "主机已不在 Wi-Fi ARP 表中。");
            } else {
                char ip[16], mac[18], vendor[32], first[20], last[20];
                net_format_ipv4(h->ip, ip, sizeof(ip));
                net_format_mac(h->mac, mac, sizeof(mac), false);
                oui_lookup(h->mac, vendor, sizeof(vendor));
                snprintf(first, sizeof(first), "%" PRIu32 "s", h->first_ms / 1000);
                snprintf(last, sizeof(last), "%" PRIu32 "s", h->last_ms / 1000);
                snprintf(s_popup_buf, sizeof(s_popup_buf),
                         "Wi-Fi ARP 资产详情\n\n"
                         "IP      : %s\n"
                         "MAC     : %s\n"
                         "厂商    : %s\n"
                         "角色    : %s\n"
                         "ARP命中 : %" PRIu32 "\n"
                         "首次    : %s\n"
                         "最近    : %s\n\n"
                         "来源: Wi-Fi STA (lwIP ARP 表)\n",
                         ip, mac, vendor, h->is_gateway ? "网关" : "主机",
                         h->count, first, last);
            }
            set_label(s_popup_content_lbl, s_popup_buf);
            popup_set_actions(NULL, NULL, "关闭", popup_close);
        } else {
        int n = eth_sniffer_get_hosts(s_host_snap, ETH_MAX_HOSTS);
        eth_host_t *h = NULL;
        for (int i = 0; i < n; i++) {
            if (memcmp(s_host_snap[i].ip, s_popup_key, 4) == 0) {
                h = &s_host_snap[i];
                break;
            }
        }
        if (h == NULL) {
            snprintf(s_popup_buf, sizeof(s_popup_buf), "主机已不在 ARP 表中。");
        } else {
            char ip[16], mac[18], other[18], vendor[32], first[20], last[20];
            net_format_ipv4(h->ip, ip, sizeof(ip));
            net_format_mac(h->mac, mac, sizeof(mac), false);
            net_format_mac(h->other_mac, other, sizeof(other), false);
            oui_lookup(h->mac, vendor, sizeof(vendor));
            snprintf(first, sizeof(first), "%" PRIu32 "s", h->first_ms / 1000);
            snprintf(last, sizeof(last), "%" PRIu32 "s", h->last_ms / 1000);
            int len = snprintf(s_popup_buf, sizeof(s_popup_buf),
                               "ARP 资产详情\n\n"
                               "IP      : %s\n"
                               "MAC     : %s\n"
                               "厂商    : %s\n"
                               "角色    : %s\n"
                               "状态    : %s\n"
                               "ARP命中 : %" PRIu32 "\n"
                               "首次    : %s\n"
                               "最近    : %s\n",
                               ip, mac, vendor,
                               h->is_gateway ? "网关" : "主机",
                               h->conflict ? "冲突 / 疑似欺骗" : "正常",
                               h->count, first, last);
            if (h->conflict) {
                appendf(s_popup_buf, sizeof(s_popup_buf), &len,
                        "其他 MAC: %s\n", other);
            }
            appendf(s_popup_buf, sizeof(s_popup_buf), &len, "\n");
            eth_sniffer_get_host_packets(h->ip, h->mac, s_popup_buf + len,
                                         sizeof(s_popup_buf) - (size_t)len);
        }
        set_label(s_popup_content_lbl, s_popup_buf);
        popup_set_actions(NULL, NULL, "关闭", popup_close);
        }
    } else if (s_popup_type == POPUP_BLE) {
        int n = ble_sniffer_get_devices(s_ble_snap, BLE_MAX_DEVS);
        ble_dev_t *d = NULL;
        for (int i = 0; i < n; i++) {
            if (s_ble_snap[i].addr_type == s_popup_key[6] &&
                    memcmp(s_ble_snap[i].addr, s_popup_key, 6) == 0) {
                d = &s_ble_snap[i];
                break;
            }
        }
        ble_info_t bi;
        ble_sniffer_get_info(&bi);
        if (d == NULL) {
            snprintf(s_popup_buf, sizeof(s_popup_buf), "设备已不在扫描列表中。");
        } else {
            char addr[18], mfr[96], uuids[96];
            net_format_mac(d->addr, addr, sizeof(addr), true);
            if (d->mfr_valid) {
                char hex[40];
                int pos = 0;
                hex[0] = 0;
                for (int k = 0; k < d->mfr_len && pos < (int)sizeof(hex) - 3; k++) {
                    pos += snprintf(hex + pos, sizeof(hex) - (size_t)pos, "%02x", d->mfr_data[k]);
                }
                snprintf(mfr, sizeof(mfr), "编号 %04x 数据 %s", d->mfr_id, hex);
            } else {
                snprintf(mfr, sizeof(mfr), "(无)");
            }
            uuids[0] = 0;
            for (int k = 0; k < d->uuid_count; k++) {
                char u[12];
                snprintf(u, sizeof(u), "0x%04x ", d->uuids[k]);
                strlcat(uuids, u, sizeof(uuids));
            }
            bool fav = config_ble_fav_has(d->addr, d->addr_type);
            int len = snprintf(s_popup_buf, sizeof(s_popup_buf),
                               "BLE 设备详情\n\n"
                               "名称    : %s\n"
                               "地址    : %s (%s)\n"
                               "信号    : %d dBm\n"
                               "广播类型: %s\n"
                               "广播长度: %u\n"
                               "出现次数: %" PRIu32 "\n"
                               "标志位  : %s\n"
                               "发射功率: %s\n"
                               "厂商数据: %s\n"
                               "服务UUID: %s\n"
                               "已收藏  : %s\n\n",
                               d->name_valid ? d->name : "(无名称)",
                               addr, d->addr_type ? "随机" : "公共",
                               (int)d->rssi, ble_adv_long(d->evt_type), d->len, d->count,
                               d->flags_valid ? "有效" : "-",
                               d->tx_power_valid ? "有效" : "-",
                               mfr, d->uuid_count ? uuids : "(无)",
                               fav ? "是" : "否");
            if (len < 0 || len >= (int)sizeof(s_popup_buf)) {
                len = (int)sizeof(s_popup_buf) - 1;
            }
            ble_sniffer_gatt_get_text(s_popup_buf + len, sizeof(s_popup_buf) - (size_t)len);
        }
        set_label(s_popup_content_lbl, s_popup_buf);
        bool fav = config_ble_fav_has(s_popup_key, s_popup_key[6]);
        bool active = bi.gatt_busy || bi.gatt_connected;
        popup_set_actions(fav ? "取消收藏" : "收藏", ble_fav_action,
                          active ? "GATT 断开" : "GATT 连接", ble_gatt_action);
    } else if (s_popup_type == POPUP_ALERT) {
        uint32_t seq = 0;
        memcpy(&seq, s_popup_key, 4);
        int n = alerts_get(s_alert_snap, ALERTS_MAX);
        alert_entry_t *a = NULL;
        for (int i = 0; i < n; i++) {
            if (s_alert_snap[i].seq == seq) {
                a = &s_alert_snap[i];
                break;
            }
        }
        if (a == NULL) {
            snprintf(s_popup_buf, sizeof(s_popup_buf), "告警已不存在。");
        } else {
            snprintf(s_popup_buf, sizeof(s_popup_buf),
                     "告警 #%" PRIu32 "\n\n"
                     "级别 : %s\n"
                     "时间 : %s\n"
                     "来源 : %s\n\n"
                     "%s\n",
                     a->seq, alerts_level_str(a->level), a->time_str,
                     a->source, a->msg);
        }
        set_label(s_popup_content_lbl, s_popup_buf);
        popup_set_actions(NULL, NULL, "关闭", popup_close);
    } else if (s_popup_type == POPUP_DIR) {
        storage_build_dir_preview(s_popup_buf, sizeof(s_popup_buf));
        set_label(s_popup_content_lbl, s_popup_buf);
        popup_set_actions("刷新", dir_refresh_action, "关闭", popup_close);
    } else if (s_popup_type == POPUP_WIFI_PKT) {
        uint32_t id = 0;
        memcpy(&id, s_popup_key, 4);
        wifi_sniffer_format_data_detail(id, s_popup_buf, sizeof(s_popup_buf));
        set_label(s_popup_content_lbl, s_popup_buf);
        popup_set_actions(NULL, NULL, "关闭", popup_close);
    } else if (s_popup_type == POPUP_BLE_PKT) {
        uint32_t id = 0;
        memcpy(&id, s_popup_key, 4);
        ble_sniffer_format_data_detail(id, s_popup_buf, sizeof(s_popup_buf));
        set_label(s_popup_content_lbl, s_popup_buf);
        popup_set_actions(NULL, NULL, "关闭", popup_close);
    }
}

static void popup_open_frame(uint32_t id)
{
    uint8_t key[8];
    memset(key, 0, sizeof(key));
    memcpy(key, &id, 4);
    char title[32];
    snprintf(title, sizeof(title), "帧 #%u", (unsigned)id);
    popup_open(POPUP_FRAME, key, title);
}

static void popup_open_host(const uint8_t ip[4])
{
    uint8_t key[8];
    memset(key, 0, sizeof(key));
    memcpy(key, ip, 4);
    char ipstr[16];
    net_format_ipv4(ip, ipstr, sizeof(ipstr));
    popup_open(POPUP_HOST, key, ipstr);
}

static void popup_open_ap(const uint8_t bssid[6])
{
    uint8_t key[8];
    memset(key, 0, sizeof(key));
    memcpy(key, bssid, 6);
    int n = wifi_sniffer_get_aps(s_ap_snap, WIFI_MAX_APS);
    char title[40] = "Wi-Fi 热点";
    for (int i = 0; i < n; i++) {
        if (memcmp(s_ap_snap[i].bssid, bssid, 6) == 0) {
            snprintf(title, sizeof(title), "热点: %.24s", s_ap_snap[i].ssid[0] ? s_ap_snap[i].ssid : "<隐藏>");
            break;
        }
    }
    popup_open(POPUP_AP, key, title);
}

static void popup_open_ble(const uint8_t key[8], bool auto_gatt)
{
    char title[48] = "BLE 设备";
    int n = ble_sniffer_get_devices(s_ble_snap, BLE_MAX_DEVS);
    for (int i = 0; i < n; i++) {
        if (s_ble_snap[i].addr_type == key[6] &&
                memcmp(s_ble_snap[i].addr, key, 6) == 0) {
            if (s_ble_snap[i].name_valid) {
                snprintf(title, sizeof(title), "蓝牙: %.30s", s_ble_snap[i].name);
            }
            break;
        }
    }
    popup_open(POPUP_BLE, key, title);
    if (auto_gatt) {
        ble_info_t bi;
        ble_sniffer_get_info(&bi);
        if (!bi.gatt_busy && !bi.gatt_connected) {
            s_popup_auto_gatt = true;
            sniffer_submit_ble_connect(key, key[6]);
        }
    }
}

static void popup_open_wifi_pkt(uint32_t id)
{
    uint8_t key[8];
    memset(key, 0, sizeof(key));
    memcpy(key, &id, 4);
    char title[32];
    snprintf(title, sizeof(title), "Wi-Fi 数据包 #%u", (unsigned)id);
    popup_open(POPUP_WIFI_PKT, key, title);
}

static void popup_open_ble_pkt(uint32_t id)
{
    uint8_t key[8];
    memset(key, 0, sizeof(key));
    memcpy(key, &id, 4);
    char title[32];
    snprintf(title, sizeof(title), "GATT 数据 #%u", (unsigned)id);
    popup_open(POPUP_BLE_PKT, key, title);
}

static void popup_open_alert(const uint8_t key[8])
{
    popup_open(POPUP_ALERT, key, "告警详情");
}

static void popup_open_dir(void)
{
    popup_open(POPUP_DIR, NULL, "SD 卡文件 /sdcard");
}

/* ---------------- input modal ---------------- */

static void input_close(void)
{
    s_input_op = IN_NONE;
    s_input_chain = IN_NONE;
    if (s_input_overlay) {
        lv_obj_add_flag(s_input_overlay, LV_OBJ_FLAG_HIDDEN);
    }
    if (s_input_kb) {
        lv_obj_add_flag(s_input_kb, LV_OBJ_FLAG_HIDDEN);
    }
    if (s_input_ta) {
        lv_obj_remove_state(s_input_ta, LV_STATE_FOCUSED);
    }
}

static bool input_commit(void);

static void input_ok_cb(lv_event_t *e)
{
    (void)e;
    input_commit();
}

static void input_cancel_cb(lv_event_t *e)
{
    (void)e;
    input_close();
}

static void input_kb_cb(lv_event_t *e)
{
    lv_event_code_t code = lv_event_get_code(e);
    if (code == LV_EVENT_READY) {
        input_commit();
    } else if (code == LV_EVENT_CANCEL) {
        input_close();
    }
}

static void input_ta_cb(lv_event_t *e)
{
    lv_event_code_t code = lv_event_get_code(e);
    if (s_input_kb == NULL || s_input_ta == NULL) {
        return;
    }
    if (lv_obj_has_flag(s_input_kb, LV_OBJ_FLAG_HIDDEN)) {
        ESP_LOGI("ui", "input tap(%d): show keyboard", (int)code);
    }
    lv_keyboard_set_textarea(s_input_kb, s_input_ta);
    lv_obj_remove_flag(s_input_kb, LV_OBJ_FLAG_HIDDEN);
    lv_obj_add_state(s_input_ta, LV_STATE_FOCUSED);
    if (s_input_hint) {
        lv_obj_add_flag(s_input_hint, LV_OBJ_FLAG_HIDDEN);
    }
}

static void ui_input_open(input_op_t op, const char *title, const char *prompt,
                          const char *initial, bool password)
{
    dd_hide();
    s_input_op = op;
    set_label(s_input_title, title ? title : "");
    set_label(s_input_prompt, prompt ? prompt : "");
    lv_textarea_set_text(s_input_ta, initial ? initial : "");
    lv_textarea_set_password_mode(s_input_ta, password);
    set_label(s_input_err, "");
    lv_keyboard_set_textarea(s_input_kb, s_input_ta);
    lv_obj_remove_state(s_input_ta, LV_STATE_FOCUSED);
    lv_obj_add_flag(s_input_kb, LV_OBJ_FLAG_HIDDEN);
    if (s_input_hint) {
        lv_obj_remove_flag(s_input_hint, LV_OBJ_FLAG_HIDDEN);
    }
    lv_obj_remove_flag(s_input_overlay, LV_OBJ_FLAG_HIDDEN);
}

static bool input_commit(void)
{
    const char *txt = lv_textarea_get_text(s_input_ta);
    netlab_config_t *cfg = config_get();
    char err[64] = "";
    input_op_t op = s_input_op;
    bool ok = false;

    switch (op) {
    case IN_WIFI_SSID: {
        size_t len = strlen(txt);
        if (len < 1 || len > 32) {
            snprintf(err, sizeof(err), "SSID 需为 1-32 个字符");
            break;
        }
        config_wifi_set(txt, cfg->wifi_pass);
        toast("Wi-Fi SSID 已保存");
        ok = true;
        break;
    }
    case IN_WIFI_PASS: {
        size_t len = strlen(txt);
        if (len > 0 && (len < 8 || len > 63)) {
            snprintf(err, sizeof(err), "密码需为 8-63 个字符（或留空）");
            break;
        }
        config_wifi_set(cfg->wifi_ssid, txt);
        toast("Wi-Fi 密码已保存");
        ok = true;
        break;
    }
    case IN_CLOUD_HOST:
        if (!net_host_valid(txt)) {
            snprintf(err, sizeof(err), "主机名/IP 地址无效");
            break;
        }
        snprintf(cfg->cloud_host, sizeof(cfg->cloud_host), "%s", txt);
        config_save();
        cloud_monitor_trigger();
        toast("云端主机已保存");
        ok = true;
        break;
    case IN_CLOUD_PORT: {
        char *endp = NULL;
        long v = strtol(txt, &endp, 10);
        if (endp == txt || *endp != 0 || v < 1 || v > 65535) {
            snprintf(err, sizeof(err), "端口必须为 1-65535");
            break;
        }
        cfg->cloud_port = (uint16_t)v;
        config_save();
        cloud_monitor_trigger();
        toast("云端端口已保存");
        ok = true;
        break;
    }
    case IN_CLOUD_INTERVAL: {
        char *endp = NULL;
        long v = strtol(txt, &endp, 10);
        if (endp == txt || *endp != 0 || v < 5 || v > 3600) {
            snprintf(err, sizeof(err), "间隔必须为 5-3600 秒");
            break;
        }
        cfg->cloud_interval = (uint16_t)v;
        config_save();
        cloud_monitor_trigger();
        toast("轮询间隔已保存");
        ok = true;
        break;
    }
    case IN_ETH_IP:
        if (!net_validate_ipv4(txt)) {
            snprintf(err, sizeof(err), "IPv4 地址无效");
            break;
        }
        snprintf(cfg->eth_ip, sizeof(cfg->eth_ip), "%s", txt);
        config_save();
        s_input_chain = IN_ETH_MASK;
        ok = true;
        break;
    case IN_ETH_MASK:
        if (!net_validate_ipv4(txt)) {
            snprintf(err, sizeof(err), "子网掩码无效");
            break;
        }
        snprintf(cfg->eth_mask, sizeof(cfg->eth_mask), "%s", txt);
        config_save();
        s_input_chain = IN_ETH_GW;
        ok = true;
        break;
    case IN_ETH_GW:
        if (!net_validate_ipv4(txt)) {
            snprintf(err, sizeof(err), "网关 IPv4 无效");
            break;
        }
        snprintf(cfg->eth_gw, sizeof(cfg->eth_gw), "%s", txt);
        config_save();
        if (!cfg->eth_use_dhcp) {
            eth_sniffer_apply_net_config(false, cfg->eth_ip, cfg->eth_mask, cfg->eth_gw);
            toast("静态 IP 已应用");
        } else {
            toast("静态 IP 已保存（请切换到静态IP模式）");
        }
        ok = true;
        break;
    case IN_RTC_TIME:
        if (!time_set_from_str(txt, err, sizeof(err))) {
            break;
        }
        config_save();
        toast("RTC 时间已更新");
        ok = true;
        break;
    default:
        break;
    }

    if (!ok) {
        set_label(s_input_err, err[0] ? err : "输入无效");
        return false;
    }
    input_op_t chain = s_input_chain;
    input_close();
    if (op == IN_ETH_IP && chain == IN_ETH_MASK) {
        ui_input_open(IN_ETH_MASK, "静态 IP：子网掩码", "输入子网掩码（如 255.255.255.0）",
                      cfg->eth_mask, false);
    } else if (op == IN_ETH_MASK && chain == IN_ETH_GW) {
        ui_input_open(IN_ETH_GW, "静态 IP：网关", "输入网关 IPv4 地址",
                      cfg->eth_gw, false);
    }
    return true;
}

/* ---------------- confirm modal ---------------- */

static void confirm_cancel_cb(lv_event_t *e)
{
    (void)e;
    s_confirm_cb = NULL;
    lv_obj_add_flag(s_confirm_overlay, LV_OBJ_FLAG_HIDDEN);
}

static void confirm_ok_cb(lv_event_t *e)
{
    (void)e;
    void (*cb)(void) = s_confirm_cb;
    s_confirm_cb = NULL;
    lv_obj_add_flag(s_confirm_overlay, LV_OBJ_FLAG_HIDDEN);
    if (cb) {
        cb();
    }
}

static void ui_confirm_open(const char *title, const char *msg, void (*cb)(void))
{
    dd_hide();
    s_confirm_cb = cb;
    set_label(s_confirm_title, title ? title : "确认");
    set_label(s_confirm_msg, msg ? msg : "");
    lv_obj_remove_flag(s_confirm_overlay, LV_OBJ_FLAG_HIDDEN);
}

/* ---------------- async operations (export CSV, SD format/refresh) ---------------- */

static void ui_op_task(void *arg)
{
    (void)arg;
    char path[64] = "";
    bool ok = false;
    char msg[120] = "";
    switch (s_op) {
    case OP_EXPORT_ARP: {
        if (s_asset_iface == SNIFFER_IFACE_WIFI) {
            int n = wifi_sniffer_get_arp_hosts(s_wifi_host_snap, WIFI_MAX_ARP_HOSTS);
            int len = snprintf(s_op_csv, sizeof(s_op_csv),
                               "ip,mac,vendor,gateway,count,first_s,last_s\n");
            for (int i = 0; i < n && len < (int)sizeof(s_op_csv) - 140; i++) {
                wifi_arp_host_t *h = &s_wifi_host_snap[i];
                char ip[16], vendor[32];
                net_format_ipv4(h->ip, ip, sizeof(ip));
                oui_lookup(h->mac, vendor, sizeof(vendor));
                for (size_t k = 0; vendor[k]; k++) {
                    if (vendor[k] == ',') vendor[k] = ';';
                }
                len += snprintf(s_op_csv + len, sizeof(s_op_csv) - (size_t)len,
                                "%s,%02x:%02x:%02x:%02x:%02x:%02x,%s,%d,%" PRIu32 ",%u,%u\n",
                                ip, h->mac[0], h->mac[1], h->mac[2], h->mac[3], h->mac[4], h->mac[5],
                                vendor, h->is_gateway ? 1 : 0, h->count,
                                (unsigned)(h->first_ms / 1000), (unsigned)(h->last_ms / 1000));
            }
            ok = storage_save_in("csv/assets", "wifi_arp_assets", "csv", s_op_csv, (size_t)len, path, sizeof(path));
            snprintf(msg, sizeof(msg), ok ? "已保存 %s" : "导出失败", path);
        } else {
        int n = eth_sniffer_get_hosts(s_host_snap, ETH_MAX_HOSTS);
        int len = snprintf(s_op_csv, sizeof(s_op_csv),
                           "ip,mac,vendor,gateway,conflict,other_mac,count,first_s,last_s\n");
        for (int i = 0; i < n && len < (int)sizeof(s_op_csv) - 160; i++) {
            eth_host_t *h = &s_host_snap[i];
            char ip[16], vendor[32];
            net_format_ipv4(h->ip, ip, sizeof(ip));
            oui_lookup(h->mac, vendor, sizeof(vendor));
            for (size_t k = 0; vendor[k]; k++) {
                if (vendor[k] == ',') vendor[k] = ';';
            }
            len += snprintf(s_op_csv + len, sizeof(s_op_csv) - (size_t)len,
                            "%s,%02x:%02x:%02x:%02x:%02x:%02x,%s,%d,%d,%02x:%02x:%02x:%02x:%02x:%02x,%" PRIu32 ",%u,%u\n",
                            ip, h->mac[0], h->mac[1], h->mac[2], h->mac[3], h->mac[4], h->mac[5],
                            vendor, h->is_gateway ? 1 : 0, h->conflict ? 1 : 0,
                            h->other_mac[0], h->other_mac[1], h->other_mac[2],
                            h->other_mac[3], h->other_mac[4], h->other_mac[5],
                            h->count, (unsigned)(h->first_ms / 1000), (unsigned)(h->last_ms / 1000));
        }
        ok = storage_save_in("csv/assets", "arp_assets", "csv", s_op_csv, (size_t)len, path, sizeof(path));
        snprintf(msg, sizeof(msg), ok ? "已保存 %s" : "导出失败", path);
        }
        break;
    }
    case OP_EXPORT_WIFI: {
        int n = wifi_sniffer_get_aps(s_ap_snap, WIFI_MAX_APS);
        int len = snprintf(s_op_csv, sizeof(s_op_csv),
                           "ssid,bssid,channel,rssi,auth,cipher,phy,seen,first_s,last_s\n");
        for (int i = 0; i < n && len < (int)sizeof(s_op_csv) - 180; i++) {
            wifi_ap_t *a = &s_ap_snap[i];
            char ssid[34], phy[24];
            snprintf(ssid, sizeof(ssid), "%s", a->ssid[0] ? a->ssid : "<隐藏>");
            for (size_t k = 0; ssid[k]; k++) {
                if (ssid[k] == ',' || ssid[k] == '"') ssid[k] = ';';
            }
            wifi_phy_str(a->phy_mask, phy, sizeof(phy));
            len += snprintf(s_op_csv + len, sizeof(s_op_csv) - (size_t)len,
                            "%s,%02x:%02x:%02x:%02x:%02x:%02x,%u,%d,%s,%s,%s,%" PRIu32 ",%u,%u\n",
                            ssid, a->bssid[0], a->bssid[1], a->bssid[2],
                            a->bssid[3], a->bssid[4], a->bssid[5],
                            a->channel, (int)a->rssi, wifi_auth_str(a->authmode),
                            wifi_cipher_str(a->pairwise_cipher), phy, a->seen,
                            (unsigned)(a->first_ms / 1000), (unsigned)(a->last_ms / 1000));
        }
        ok = storage_save_in("csv/assets", "wifi_aps", "csv", s_op_csv, (size_t)len, path, sizeof(path));
        snprintf(msg, sizeof(msg), ok ? "已保存 %s" : "导出失败", path);
        break;
    }
    case OP_EXPORT_BLE: {
        int n = ble_sniffer_get_devices(s_ble_snap, BLE_MAX_DEVS);
        int len = snprintf(s_op_csv, sizeof(s_op_csv),
                           "address,addr_type,name,rssi,adv_type,count,mfr_id,uuids,favorite,first_s,last_s\n");
        for (int i = 0; i < n && len < (int)sizeof(s_op_csv) - 220; i++) {
            ble_dev_t *d = &s_ble_snap[i];
            char name[34], uuids[64];
            snprintf(name, sizeof(name), "%s", d->name_valid ? d->name : "");
            for (size_t k = 0; name[k]; k++) {
                if (name[k] == ',' || name[k] == '"') name[k] = ';';
            }
            uuids[0] = 0;
            for (int k = 0; k < d->uuid_count; k++) {
                char u[12];
                snprintf(u, sizeof(u), "0x%04x ", d->uuids[k]);
                strlcat(uuids, u, sizeof(uuids));
            }
            len += snprintf(s_op_csv + len, sizeof(s_op_csv) - (size_t)len,
                            "%02x:%02x:%02x:%02x:%02x:%02x,%u,%s,%d,%s,%" PRIu32 ",%s,%s,%d,%u,%u\n",
                            d->addr[5], d->addr[4], d->addr[3], d->addr[2], d->addr[1], d->addr[0],
                            d->addr_type, name, (int)d->rssi, ble_adv_short(d->evt_type), d->count,
                            d->mfr_valid ? "有效" : "", uuids,
                            config_ble_fav_has(d->addr, d->addr_type) ? 1 : 0,
                            (unsigned)(d->first_ms / 1000), (unsigned)(d->last_ms / 1000));
        }
        ok = storage_save_in("csv/assets", "ble_devices", "csv", s_op_csv, (size_t)len, path, sizeof(path));
        snprintf(msg, sizeof(msg), ok ? "已保存 %s" : "导出失败", path);
        break;
    }
    case OP_EXPORT_WIFI_PKTS: {
        int n = wifi_sniffer_get_data_pkts(s_wdata_snap, WIFI_MAX_DATA_PKTS);
        int len = snprintf(s_op_csv, sizeof(s_op_csv),
                           "id,time_s,dir,len,flags,summary,hex\n");
        for (int i = 0; i < n && len < (int)sizeof(s_op_csv) - 420; i++) {
            wifi_data_pkt_t *p = &s_wdata_snap[i];
            char hex[180];
            int hp = 0;
            hex[0] = 0;
            int m = p->caplen > 64 ? 64 : p->caplen;
            for (int k = 0; k < m && hp < (int)sizeof(hex) - 3; k++) {
                hp += snprintf(hex + hp, sizeof(hex) - (size_t)hp, "%02x", p->data[k]);
            }
            char sum[96];
            snprintf(sum, sizeof(sum), "%s", p->summary);
            for (size_t k = 0; sum[k]; k++) {
                if (sum[k] == ',' || sum[k] == '"' || sum[k] == '\n') sum[k] = ';';
            }
            len += snprintf(s_op_csv + len, sizeof(s_op_csv) - (size_t)len,
                            "%u,%.3f,%s,%u,%u,%s,%s\n",
                            (unsigned)p->id, p->ts_ms / 1000.0, p->dir ? "TX" : "RX",
                            (unsigned)p->len, (unsigned)p->flags, sum, hex);
        }
        ok = storage_save_in("csv/assets", "wifi_packets", "csv", s_op_csv, (size_t)len, path, sizeof(path));
        snprintf(msg, sizeof(msg), ok ? "已保存 %s" : "导出失败", path);
        break;
    }
    case OP_EXPORT_BLE_PKTS: {
        int n = ble_sniffer_get_data_pkts(s_bdata_snap, BLE_MAX_DATA_PKTS);
        int len = snprintf(s_op_csv, sizeof(s_op_csv),
                           "id,time_s,dir,attr_handle,len,hex\n");
        static const char *dirs[] = {"notify", "read", "write", "indicate"};
        for (int i = 0; i < n && len < (int)sizeof(s_op_csv) - 220; i++) {
            ble_data_pkt_t *p = &s_bdata_snap[i];
            char hex[100];
            int hp = 0;
            hex[0] = 0;
            int m = p->len > BLE_DATA_CAPLEN ? BLE_DATA_CAPLEN : p->len;
            for (int k = 0; k < m && hp < (int)sizeof(hex) - 3; k++) {
                hp += snprintf(hex + hp, sizeof(hex) - (size_t)hp, "%02x", p->data[k]);
            }
            len += snprintf(s_op_csv + len, sizeof(s_op_csv) - (size_t)len,
                            "%u,%.3f,%s,0x%04x,%u,%s\n",
                            (unsigned)p->id, p->ts_ms / 1000.0,
                            dirs[p->dir <= 3 ? p->dir : 0], p->attr_handle,
                            (unsigned)p->len, hex);
        }
        ok = storage_save_in("csv/assets", "ble_gatt_data", "csv", s_op_csv, (size_t)len, path, sizeof(path));
        snprintf(msg, sizeof(msg), ok ? "已保存 %s" : "导出失败", path);
        break;
    }
    case OP_EXPORT_USB: {
        int n = usb_sniffer_get_devices(s_usb_snap, 8);
        int len = snprintf(s_op_csv, sizeof(s_op_csv),
                           "addr,vid,pid,class,speed,product,manufacturer,serial,interfaces,in_eps,claimed,iface\n");
        for (int i = 0; i < n && len < (int)sizeof(s_op_csv) - 300; i++) {
            usb_dev_info_t *d = &s_usb_snap[i];
            char prod[36], man[28], ser[24], ifa[40];
            snprintf(prod, sizeof(prod), "%s", d->product);
            snprintf(man, sizeof(man), "%s", d->manufacturer);
            snprintf(ser, sizeof(ser), "%s", d->serial);
            snprintf(ifa, sizeof(ifa), "%.36s", d->iface_desc);
            char *strs[4] = {prod, man, ser, ifa};
            for (int k = 0; k < 4; k++) {
                for (size_t j = 0; strs[k][j]; j++) {
                    if (strs[k][j] == ',' || strs[k][j] == '"' || strs[k][j] == '\n') {
                        strs[k][j] = ';';
                    }
                }
            }
            len += snprintf(s_op_csv + len, sizeof(s_op_csv) - (size_t)len,
                            "%u,%04x,%04x,%02x,%u,%s,%s,%s,%d,%d,%d,%s\n",
                            (unsigned)d->addr, d->vid, d->pid, d->dev_class, (unsigned)d->speed,
                            prod, man, ser, d->n_interfaces, d->n_in_eps, d->n_claimed, ifa);
        }
        ok = storage_save_in("csv/assets", "usb_devices", "csv", s_op_csv, (size_t)len, path, sizeof(path));
        snprintf(msg, sizeof(msg), ok ? "已保存 %s" : "导出失败", path);
        break;
    }
    case OP_EXPORT_ALERTS: {
        alerts_build_csv(s_op_csv, sizeof(s_op_csv));
        size_t len = strlen(s_op_csv);
        ok = storage_save_in("csv/alerts", "alerts", "csv", s_op_csv, len, path, sizeof(path));
        snprintf(msg, sizeof(msg), ok ? "已保存 %s" : "导出失败", path);
        break;
    }
    case OP_FORMAT_SD: {
        esp_err_t e = storage_sd_format();
        ok = (e == ESP_OK);
        snprintf(msg, sizeof(msg), ok ? "SD 卡格式化完成" : "格式化失败: %s", esp_err_to_name(e));
        break;
    }
    case OP_REFRESH_SD: {
        storage_sd_refresh();
        ok = storage_sd_mounted();
        snprintf(msg, sizeof(msg), "%s", storage_sd_status());
        break;
    }
    default:
        snprintf(msg, sizeof(msg), "未知操作");
        break;
    }
    if (!ok && msg[0] == 0) {
        snprintf(msg, sizeof(msg), "操作失败");
    }
    snprintf(s_op_msg, sizeof(s_op_msg), "%s", msg);
    s_op_ok = ok;
    s_op_done = true;
    vTaskDelete(NULL);
}

static void ui_start_op(op_t op, const char *label)
{
    if (s_op_busy) {
        return;
    }
    if (op != OP_REFRESH_SD && op != OP_FORMAT_SD && !storage_sd_mounted()) {
        toast("无 SD 卡，请插入后在“设置”中刷新");
        return;
    }
    if (op == OP_FORMAT_SD && !storage_sd_mounted()) {
        toast("无 SD 卡可格式化");
        return;
    }
    dd_hide();
    s_op = op;
    s_op_busy = true;
    s_op_done = false;
    s_op_ok = false;
    s_op_msg[0] = 0;
    set_label(s_busy_lbl, label);
    lv_obj_remove_flag(s_busy_overlay, LV_OBJ_FLAG_HIDDEN);
    BaseType_t ok = xTaskCreatePinnedToCore(ui_op_task, "ui_op", 5120, NULL, 3, NULL, 0);
    if (ok != pdPASS) {
        s_op_busy = false;
        lv_obj_add_flag(s_busy_overlay, LV_OBJ_FLAG_HIDDEN);
        toast("内存不足，操作失败");
    }
}

/* ---------------- list tap dispatch ---------------- */

static void list_tap_dispatch(int id, int item)
{
    if (item < 0 || item >= s_lists[id].item_count) {
        return;
    }
    uint8_t *key = s_lists[id].keys[item];
    if (id == LIST_PROBE) {
        if (s_probe_iface == SNIFFER_IFACE_ETH) {
            uint32_t fid = 0;
            memcpy(&fid, key, 4);
            popup_open_frame(fid);
        } else if (s_probe_iface == SNIFFER_IFACE_WIFI) {
            uint32_t pid = 0;
            memcpy(&pid, key, 4);
            popup_open_wifi_pkt(pid);
        } else if (s_probe_iface == SNIFFER_IFACE_BLE) {
            ble_info_t bi;
            ble_sniffer_get_info(&bi);
            if (ble_sniffer_data_count() > 0 || bi.gatt_connected) {
                uint32_t pid = 0;
                memcpy(&pid, key, 4);
                popup_open_ble_pkt(pid);
            } else {
                popup_open_ble(key, false);
            }
        }
    } else if (id == LIST_ASSETS) {
        if (s_asset_iface == SNIFFER_IFACE_ETH) {
            popup_open_host(key);
        } else if (s_asset_iface == SNIFFER_IFACE_WIFI) {
            if (s_asset_mode == 0) {
                popup_open_ap(key);
            } else {
                popup_open_host(key);
            }
        } else if (s_asset_iface == SNIFFER_IFACE_BLE) {
            popup_open_ble(key, s_asset_mode == 1);
        }
    } else if (id == LIST_WIFI) {
        popup_open_ap(key);
    } else if (id == LIST_BLE) {
        popup_open_ble(key, true);
    } else if (id == LIST_ALERTS) {
        popup_open_alert(key);
    }
}

/* ---------------- 探测 page callbacks ---------------- */

static void probe_run_cb(lv_event_t *e)
{
    (void)e;
    if (s_probe_iface == SNIFFER_IFACE_WIFI) {
        wifi_info_t wi;
        wifi_sniffer_get_info(&wi);
        if (wifi_sniffer_data_running()) {
            wifi_sniffer_data_stop();
            toast("Wi-Fi 抓包已停止");
            return;
        }
        if (!wi.sta_got_ip) {
            toast("请先在“设置”中连接 Wi-Fi STA 后再抓包");
            return;
        }
        wifi_sniffer_data_start();
        toast("Wi-Fi 抓包已开始（采集 STA 通信数据包）");
        return;
    }
    if (s_probe_iface == SNIFFER_IFACE_BLE) {
        ble_info_t bi;
        ble_sniffer_get_info(&bi);
        if (bi.gatt_connected) {
            sniffer_submit_cmd(SNIFFER_IFACE_BLE, SNIFFER_CMD_BLE_GATT_DISCONNECT);
            toast("已断开 GATT，停止数据抓包");
            return;
        }
        sniffer_submit_cmd(SNIFFER_IFACE_BLE, bi.running ? SNIFFER_CMD_STOP : SNIFFER_CMD_START);
        toast(bi.running ? "蓝牙扫描已停止" : "蓝牙扫描已开始，点击设备建立 GATT 连接后抓取数据");
        return;
    }
    sniffer_status_t st;
    sniffer_get_status(s_probe_iface, &st);
    sniffer_submit_cmd(s_probe_iface, st.running ? SNIFFER_CMD_STOP : SNIFFER_CMD_START);
}

static void probe_rec_cb(lv_event_t *e)
{
    (void)e;
    if (s_probe_iface == SNIFFER_IFACE_WIFI) {
        ui_start_op(OP_EXPORT_WIFI_PKTS, "正在导出 Wi-Fi 抓包记录 CSV...");
        return;
    }
    if (s_probe_iface == SNIFFER_IFACE_BLE) {
        ble_info_t bi;
        ble_sniffer_get_info(&bi);
        if (ble_sniffer_data_count() > 0 || bi.gatt_connected) {
            ui_start_op(OP_EXPORT_BLE_PKTS, "正在导出 GATT 数据抓包 CSV...");
        } else {
            ui_start_op(OP_EXPORT_BLE, "正在导出蓝牙设备 CSV...");
        }
        return;
    }
    if (s_probe_iface == SNIFFER_IFACE_USB) {
        ui_start_op(OP_EXPORT_USB, "正在导出 USB 设备 CSV...");
        return;
    }
    if (!storage_sd_mounted()) {
        toast("无 SD 卡，请插入后在“设置”中刷新");
        return;
    }
    eth_info_t ei;
    eth_sniffer_get_info(&ei);
    s_pcap_expect = ei.pcap_recording ? 0 : 1;
    s_pcap_expect_ms = lv_tick_get();
    set_label(s_busy_lbl, ei.pcap_recording ? "正在结束抓包..." : "正在开始抓包...");
    lv_obj_remove_flag(s_busy_overlay, LV_OBJ_FLAG_HIDDEN);
    sniffer_submit_cmd(SNIFFER_IFACE_ETH, SNIFFER_CMD_ETH_PCAP_TOGGLE);
}

static void probe_clear_cb(lv_event_t *e)
{
    (void)e;
    if (s_probe_iface == SNIFFER_IFACE_WIFI) {
        wifi_sniffer_clear_data_pkts();
        toast("Wi-Fi 抓包记录已清空");
    } else if (s_probe_iface == SNIFFER_IFACE_BLE) {
        ble_sniffer_clear_data_pkts();
        ble_sniffer_clear_captures();
        toast("蓝牙抓包记录已清空");
    } else if (s_probe_iface == SNIFFER_IFACE_USB) {
        usb_sniffer_clear_captures();
        toast("USB 抓包记录已清空");
    } else {
        eth_sniffer_clear_frames();
        toast("抓包日志已清空");
    }
}

static void probe_filter_refresh(void)
{
    int idx = (s_probe_iface == SNIFFER_IFACE_ETH) ? (int)eth_sniffer_get_filter()
              : s_probe_filter[s_probe_iface];
    if (idx < 0 || idx >= ETH_FILTER_COUNT) {
        idx = 0;
    }
    for (int i = 0; i < ETH_FILTER_COUNT; i++) {
        style_button(s_filter_btn[i], (i == idx) ? 0x0E7490 : COL_BLUE,
                     (i == idx) ? COL_ACCENT : COL_BLUE_D);
    }
}

static void filter_click_cb(lv_event_t *e)
{
    int idx = (int)(intptr_t)lv_event_get_user_data(e);
    if (idx < 0 || idx >= ETH_FILTER_COUNT) {
        return;
    }
    if (s_probe_iface == SNIFFER_IFACE_ETH) {
        eth_sniffer_set_filter((eth_filter_t)idx);
    } else {
        s_probe_filter[s_probe_iface] = idx;
    }
    probe_filter_refresh();
    s_list_update_ms[LIST_PROBE] = 0;
    ui_update_page();
}

/* ---------------- Assets callbacks ---------------- */

static void asset_mode_cb(lv_event_t *e)
{
    (void)e;
    s_asset_mode = s_asset_mode ? 0 : 1;
    s_list_update_ms[LIST_ASSETS] = 0;
    ui_update_page();
}

static void asset_scan_cb(lv_event_t *e)
{
    (void)e;
    if (s_asset_iface == SNIFFER_IFACE_ETH) {
        if (s_asset_mode == 0) {
            eth_info_t ei;
            eth_sniffer_get_info(&ei);
            sniffer_submit_cmd(SNIFFER_IFACE_ETH, ei.running ? SNIFFER_CMD_STOP : SNIFFER_CMD_START);
            toast(ei.running ? "以太网被动监听已停止" : "以太网被动监听已开始");
        } else {
            sniffer_submit_cmd(SNIFFER_IFACE_ETH, SNIFFER_CMD_ETH_ARP_SCAN);
            toast("已请求以太网 ARP 主动扫描");
        }
    } else if (s_asset_iface == SNIFFER_IFACE_WIFI) {
        if (s_asset_mode == 0) {
            wifi_info_t wi;
            wifi_sniffer_get_info(&wi);
            sniffer_submit_cmd(SNIFFER_IFACE_WIFI, wi.scanning ? SNIFFER_CMD_STOP : SNIFFER_CMD_START);
            toast(wi.scanning ? "Wi-Fi 资产监听已停止" : "Wi-Fi 资产监听已开始");
        } else {
            wifi_info_t wi;
            wifi_sniffer_get_info(&wi);
            if (!wi.sta_got_ip) {
                toast("请先在“设置”中连接 Wi-Fi STA");
                return;
            }
            wifi_sniffer_arp_trigger();
            toast("已请求 Wi-Fi 主动 ARP 扫描");
        }
    } else if (s_asset_iface == SNIFFER_IFACE_BLE) {
        ble_info_t bi;
        ble_sniffer_get_info(&bi);
        if (!bi.running) {
            bool want_passive = (s_asset_mode == 0);
            if (bi.passive_mode != want_passive) {
                ble_sniffer_toggle_scan_mode();
            }
        }
        sniffer_submit_cmd(SNIFFER_IFACE_BLE, bi.running ? SNIFFER_CMD_STOP : SNIFFER_CMD_START);
        toast(bi.running ? "蓝牙资产扫描已停止" : "蓝牙资产扫描已开始");
    } else {
        usb_info_t ui;
        usb_sniffer_get_info(&ui);
        if (s_asset_mode == 0) {
            usb_sniffer_enumerate();
            toast("正在刷新 USB 设备");
        } else {
            sniffer_submit_cmd(SNIFFER_IFACE_USB, ui.running ? SNIFFER_CMD_STOP : SNIFFER_CMD_START);
            toast(ui.running ? "USB 主动采集已停止" : "USB 主动采集已开始");
        }
    }
}

static void asset_auto_cb(lv_event_t *e)
{
    (void)e;
    if (s_asset_mode == 1 && s_asset_iface == SNIFFER_IFACE_ETH) {
        sniffer_submit_cmd(SNIFFER_IFACE_ETH, SNIFFER_CMD_ETH_ARP_TOGGLE);
    } else if (s_asset_mode == 1 && s_asset_iface == SNIFFER_IFACE_WIFI) {
        wifi_info_t wi;
        wifi_sniffer_get_info(&wi);
        if (!wi.sta_got_ip && !wifi_sniffer_arp_auto()) {
            toast("请先在“设置”中连接 Wi-Fi STA");
            return;
        }
        wifi_sniffer_arp_set_auto(!wifi_sniffer_arp_auto());
    } else {
        toast("仅主动模式支持自动轮询");
    }
}

static void asset_clear_do(void)
{
    if (s_asset_iface == SNIFFER_IFACE_WIFI) {
        if (s_asset_mode == 0) {
            wifi_sniffer_clear_aps();
            toast("Wi-Fi 资产列表已清空");
        } else {
            wifi_sniffer_clear_arp_hosts();
            toast("Wi-Fi ARP 资产表已清空");
        }
    } else if (s_asset_iface == SNIFFER_IFACE_ETH) {
        eth_sniffer_clear_hosts();
        toast("资产表已清空");
    } else if (s_asset_iface == SNIFFER_IFACE_BLE) {
        ble_sniffer_clear_devices();
        toast("蓝牙资产列表已清空");
    } else {
        toast("USB 设备列表实时更新，无需清空");
    }
}

static void asset_clear_cb(lv_event_t *e)
{
    (void)e;
    ui_confirm_open("清空资产", "确定清空当前接口的资产列表？", asset_clear_do);
}

static void asset_export_cb(lv_event_t *e)
{
    (void)e;
    if (s_asset_iface == SNIFFER_IFACE_BLE) {
        ui_start_op(OP_EXPORT_BLE, "正在导出蓝牙资产 CSV...");
    } else if (s_asset_iface == SNIFFER_IFACE_USB) {
        ui_start_op(OP_EXPORT_USB, "正在导出 USB 资产 CSV...");
    } else if (s_asset_iface == SNIFFER_IFACE_WIFI && s_asset_mode == 0) {
        ui_start_op(OP_EXPORT_WIFI, "正在导出 Wi-Fi 资产 CSV...");
    } else {
        ui_start_op(OP_EXPORT_ARP, "正在导出 ARP 资产 CSV...");
    }
}

/* ---------------- Wireless callbacks ---------------- */

static void wsub_click_cb(lv_event_t *e)
{
    int idx = (int)(intptr_t)lv_event_get_user_data(e);
    s_wireless_sub = idx;
    if (idx == 0) {
        lv_obj_remove_flag(s_wifi_view, LV_OBJ_FLAG_HIDDEN);
        lv_obj_add_flag(s_ble_view, LV_OBJ_FLAG_HIDDEN);
    } else {
        lv_obj_add_flag(s_wifi_view, LV_OBJ_FLAG_HIDDEN);
        lv_obj_remove_flag(s_ble_view, LV_OBJ_FLAG_HIDDEN);
    }
    for (int i = 0; i < 2; i++) {
        if (i == idx) {
            style_button(s_wsub_btn[i], 0x0E7490, COL_ACCENT);
        } else {
            style_button(s_wsub_btn[i], COL_PANEL, COL_BORDER);
        }
    }
    ui_update_page();
}

static void wifi_scan_cb(lv_event_t *e)
{
    (void)e;
    wifi_info_t wi;
    wifi_sniffer_get_info(&wi);
    sniffer_submit_cmd(SNIFFER_IFACE_WIFI, wi.scanning ? SNIFFER_CMD_STOP : SNIFFER_CMD_START);
}

static void wifi_mode_cb(lv_event_t *e)
{
    (void)e;
    wifi_sniffer_toggle_scan_mode();
    ui_update_page();
}

static void wifi_disconnect_cb(lv_event_t *e)
{
    (void)e;
    sniffer_submit_cmd(SNIFFER_IFACE_WIFI, SNIFFER_CMD_WIFI_DISCONNECT);
    toast("已请求断开 Wi-Fi");
}

static void wifi_clear_cb(lv_event_t *e)
{
    (void)e;
    wifi_sniffer_clear_aps();
    toast("Wi-Fi 扫描列表已清空");
}

static void ble_scan_cb(lv_event_t *e)
{
    (void)e;
    ble_info_t bi;
    ble_sniffer_get_info(&bi);
    sniffer_submit_cmd(SNIFFER_IFACE_BLE, bi.running ? SNIFFER_CMD_STOP : SNIFFER_CMD_START);
}

static void ble_mode_cb(lv_event_t *e)
{
    (void)e;
    ble_sniffer_toggle_scan_mode();
    ui_update_page();
}

static void ble_clear_cb(lv_event_t *e)
{
    (void)e;
    ble_sniffer_clear_devices();
    toast("蓝牙扫描列表已清空");
}

/* ---------------- Alerts callbacks ---------------- */

static void alerts_clear_do(void)
{
    alerts_clear();
    toast("告警已全部清空");
}

static void alerts_clear_cb(lv_event_t *e)
{
    (void)e;
    ui_confirm_open("清空告警", "确定清空所有告警记录？", alerts_clear_do);
}

static void alerts_export_cb(lv_event_t *e)
{
    (void)e;
    ui_start_op(OP_EXPORT_ALERTS, "正在导出告警日志 CSV...");
}

/* ---------------- Settings callbacks ---------------- */

static void settings_bright_step(int delta)
{
    netlab_config_t *cfg = config_get();
    int v = (int)cfg->brightness + delta;
    if (v < 10) v = 10;
    if (v > 100) v = 100;
    cfg->brightness = (uint8_t)v;
    config_save();
    if (!s_sleeping) {
        bsp_display_brightness_set(cfg->brightness);
    }
    ui_update_page();
}

static void set_bright_down_cb(lv_event_t *e)
{
    (void)e;
    settings_bright_step(-10);
}

static void set_bright_up_cb(lv_event_t *e)
{
    (void)e;
    settings_bright_step(10);
}

static void set_sleep_cb(lv_event_t *e)
{
    (void)e;
    static const uint16_t opts[] = {0, 30, 60, 120, 300};
    netlab_config_t *cfg = config_get();
    int idx = 0;
    for (int i = 0; i < 5; i++) {
        if (opts[i] == cfg->auto_sleep_s) {
            idx = i;
            break;
        }
    }
    idx = (idx + 1) % 5;
    cfg->auto_sleep_s = opts[idx];
    config_save();
    ui_update_page();
}

static void set_rtc_cb(lv_event_t *e)
{
    (void)e;
    char init[32] = "";
    if (time_is_valid()) {
        time_now_str(init, sizeof(init));
    }
    ui_input_open(IN_RTC_TIME, "设置 RTC 时间", "格式: YYYY-MM-DD HH:MM:SS (UTC)",
                  init, false);
}

static void set_alerts_cb(lv_event_t *e)
{
    (void)e;
    netlab_config_t *cfg = config_get();
    cfg->alerts_enabled = cfg->alerts_enabled ? 0 : 1;
    config_save();
    toast(cfg->alerts_enabled ? "告警已开启" : "告警已静音");
    ui_update_page();
}

static void set_sd_refresh_cb(lv_event_t *e)
{
    (void)e;
    ui_start_op(OP_REFRESH_SD, "正在检测 SD 卡...");
}

static void set_sd_format_do(void)
{
    ui_start_op(OP_FORMAT_SD, "正在格式化 SD 卡...");
}

static void set_sd_format_cb(lv_event_t *e)
{
    (void)e;
    if (!storage_sd_mounted()) {
        toast("未插入 SD 卡");
        return;
    }
    ui_confirm_open("格式化 SD 卡",
                    "SD 卡上的所有文件将被擦除，是否继续？", set_sd_format_do);
}

static void set_sd_files_cb(lv_event_t *e)
{
    (void)e;
    popup_open_dir();
}

static void set_eth_mode_cb(lv_event_t *e)
{
    (void)e;
    netlab_config_t *cfg = config_get();
    if (cfg->eth_use_dhcp) {
        cfg->eth_use_dhcp = 0;
        config_save();
        eth_sniffer_apply_net_config(false, cfg->eth_ip, cfg->eth_mask, cfg->eth_gw);
        toast("以太网：静态IP");
    } else {
        cfg->eth_use_dhcp = 1;
        config_save();
        eth_sniffer_apply_net_config(true, cfg->eth_ip, cfg->eth_mask, cfg->eth_gw);
        toast("以太网：DHCP");
    }
    ui_update_page();
}

static void set_eth_edit_cb(lv_event_t *e)
{
    (void)e;
    netlab_config_t *cfg = config_get();
    ui_input_open(IN_ETH_IP, "静态 IP：地址", "输入 IPv4 地址", cfg->eth_ip, false);
}

static void set_wifi_connect_saved_cb(lv_event_t *e)
{
    (void)e;
    netlab_config_t *cfg = config_get();
    if (!config_wifi_has()) {
        toast("没有已保存的 Wi-Fi 配置");
        return;
    }
    sniffer_submit_wifi_connect(cfg->wifi_ssid, cfg->wifi_pass);
    toast("正在连接 %.24s...", cfg->wifi_ssid);
}

static void set_wifi_edit_ssid_cb(lv_event_t *e)
{
    (void)e;
    netlab_config_t *cfg = config_get();
    ui_input_open(IN_WIFI_SSID, "Wi-Fi SSID", "输入要连接的 Wi-Fi 名称",
                  cfg->wifi_ssid, false);
}

static void set_wifi_edit_pass_cb(lv_event_t *e)
{
    (void)e;
    netlab_config_t *cfg = config_get();
    ui_input_open(IN_WIFI_PASS, "Wi-Fi 密码", "输入密码（开放网络留空）",
                  cfg->wifi_pass, true);
}

static void set_wifi_disconnect_cb(lv_event_t *e)
{
    (void)e;
    sniffer_submit_cmd(SNIFFER_IFACE_WIFI, SNIFFER_CMD_WIFI_DISCONNECT);
    toast("已请求断开 Wi-Fi");
}

static void set_wifi_forget_cb(lv_event_t *e)
{
    (void)e;
    config_wifi_clear();
    sniffer_submit_cmd(SNIFFER_IFACE_WIFI, SNIFFER_CMD_WIFI_DISCONNECT);
    toast("已清除保存的 Wi-Fi");
    ui_update_page();
}

static void set_cloud_toggle_cb(lv_event_t *e)
{
    (void)e;
    netlab_config_t *cfg = config_get();
    cfg->cloud_enabled = cfg->cloud_enabled ? 0 : 1;
    config_save();
    cloud_monitor_trigger();
    toast(cfg->cloud_enabled ? "云端监测已开启" : "云端监测已关闭");
    ui_update_page();
}

static void set_cloud_host_cb(lv_event_t *e)
{
    (void)e;
    netlab_config_t *cfg = config_get();
    ui_input_open(IN_CLOUD_HOST, "云端监测目标", "主机名或 IPv4 地址",
                  cfg->cloud_host, false);
}

static void set_cloud_port_cb(lv_event_t *e)
{
    (void)e;
    char init[12];
    snprintf(init, sizeof(init), "%u", (unsigned)config_get()->cloud_port);
    ui_input_open(IN_CLOUD_PORT, "云端监测端口", "TCP 端口 (1-65535)", init, false);
}

static void set_cloud_int_cb(lv_event_t *e)
{
    (void)e;
    char init[12];
    snprintf(init, sizeof(init), "%u", (unsigned)config_get()->cloud_interval);
    ui_input_open(IN_CLOUD_INTERVAL, "轮询间隔", "轮询间隔秒数 (5-3600)", init, false);
}

static void set_cloud_check_cb(lv_event_t *e)
{
    (void)e;
    netlab_config_t *cfg = config_get();
    if (!cfg->cloud_enabled) {
        toast("请先开启云端监测");
        return;
    }
    cloud_monitor_trigger();
    toast("已安排云端检测");
}

/* ---------------- page construction ---------------- */


static void create_dropdown_widgets(void)
{
    s_dd_backdrop = lv_obj_create(s_root);
    lv_obj_set_pos(s_dd_backdrop, 0, 0);
    lv_obj_set_size(s_dd_backdrop, SCREEN_W, SCREEN_H);
    lv_obj_set_style_bg_opa(s_dd_backdrop, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(s_dd_backdrop, 0, 0);
    lv_obj_set_style_pad_all(s_dd_backdrop, 0, 0);
    lv_obj_remove_flag(s_dd_backdrop, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(s_dd_backdrop, LV_OBJ_FLAG_HIDDEN);
    lv_obj_add_event_cb(s_dd_backdrop, dd_backdrop_cb, LV_EVENT_CLICKED, NULL);

    s_dd_menu = lv_obj_create(s_root);
    lv_obj_set_pos(s_dd_menu, 8, TOPBAR_H + 6);
    lv_obj_set_size(s_dd_menu, 304, 196);
    make_card(s_dd_menu, COL_PANEL);
    lv_obj_set_style_border_color(s_dd_menu, lv_color_hex(COL_ACCENT), 0);
    lv_obj_add_flag(s_dd_menu, LV_OBJ_FLAG_HIDDEN);
    for (int i = 0; i < 4; i++) {
        lv_obj_t *b = make_button(s_dd_menu, 6, 6 + i * 46, 292, 40, "", &ui_font_16,
                                  COL_PANEL2, COL_BORDER, dd_row_cb, (void *)(intptr_t)i);
        s_dd_row[i] = b;
        s_dd_row_lbl[i] = lv_obj_get_child(b, 0);
    }
}

static void create_topbar(void)
{
    lv_obj_t *bar = lv_obj_create(s_root);
    lv_obj_set_pos(bar, 0, 0);
    lv_obj_set_size(bar, SCREEN_W, TOPBAR_H);
    lv_obj_set_style_bg_color(bar, lv_color_hex(COL_PANEL), 0);
    lv_obj_set_style_bg_opa(bar, LV_OPA_COVER, 0);
    lv_obj_set_style_border_color(bar, lv_color_hex(COL_BORDER), 0);
    lv_obj_set_style_border_width(bar, 1, 0);
    lv_obj_set_style_border_side(bar, LV_BORDER_SIDE_BOTTOM, 0);
    lv_obj_set_style_radius(bar, 0, 0);
    lv_obj_set_style_pad_all(bar, 0, 0);
    lv_obj_remove_flag(bar, LV_OBJ_FLAG_SCROLLABLE);
    s_title_lbl = make_label(bar, &ui_font_24, COL_TEXT, "探测");
    lv_obj_set_pos(s_title_lbl, 16, 14);
    s_title_btn = make_button(bar, 6, 8, 310, 40, "以太网抓包 v", &ui_font_24,
                              0x15243A, COL_ACCENT, title_dd_cb, NULL);
    s_title_btn_lbl = lv_obj_get_child(s_title_btn, 0);
    lv_obj_set_style_text_color(s_title_btn_lbl, lv_color_hex(COL_ACCENT), 0);
    lv_obj_add_flag(s_title_btn, LV_OBJ_FLAG_HIDDEN);
    s_right_lbl = make_label(bar, &ui_font_14, COL_MUTED, "SD --  --:--:--");
    lv_obj_set_pos(s_right_lbl, 330, 20);
    lv_obj_set_width(s_right_lbl, 254);
    lv_obj_set_style_text_align(s_right_lbl, LV_TEXT_ALIGN_RIGHT, 0);
}

static void create_tabbar(void)
{
    lv_obj_t *bar = lv_obj_create(s_root);
    lv_obj_set_pos(bar, 0, SCREEN_H - TABBAR_H);
    lv_obj_set_size(bar, SCREEN_W, TABBAR_H);
    lv_obj_set_style_bg_color(bar, lv_color_hex(COL_PANEL), 0);
    lv_obj_set_style_bg_opa(bar, LV_OPA_COVER, 0);
    lv_obj_set_style_border_color(bar, lv_color_hex(COL_BORDER), 0);
    lv_obj_set_style_border_width(bar, 1, 0);
    lv_obj_set_style_border_side(bar, LV_BORDER_SIDE_TOP, 0);
    lv_obj_set_style_radius(bar, 0, 0);
    lv_obj_set_style_pad_all(bar, 0, 0);
    lv_obj_remove_flag(bar, LV_OBJ_FLAG_SCROLLABLE);

    static const char *names[TAB_COUNT] = {"探测", "资产", "无线", "告警", "设置"};
    for (int i = 0; i < TAB_COUNT; i++) {
        lv_obj_t *btn = lv_button_create(bar);
        s_tab_btn[i] = btn;
        lv_obj_set_pos(btn, i * (SCREEN_W / TAB_COUNT), 0);
        lv_obj_set_size(btn, SCREEN_W / TAB_COUNT, TABBAR_H);
        lv_obj_set_style_bg_color(btn, lv_color_hex(COL_PANEL), 0);
        lv_obj_set_style_bg_opa(btn, LV_OPA_COVER, 0);
        lv_obj_set_style_border_width(btn, 0, 0);
        lv_obj_set_style_radius(btn, 0, 0);
        lv_obj_set_style_shadow_width(btn, 0, 0);
        lv_obj_set_style_transform_width(btn, 0, 0);
        lv_obj_set_style_transform_height(btn, 0, 0);
        s_tab_lbl[i] = make_label(btn, &ui_font_20, COL_MUTED, names[i]);
        lv_obj_center(s_tab_lbl[i]);
    }
}

static void ui_switch_tab(int idx)
{
    if (idx < 0 || idx >= TAB_COUNT || idx == s_tab) {
        return;
    }
    dd_hide();
    if (s_popup_type != POPUP_NONE) {
        popup_close();
    }
    s_tab = idx;
    for (int i = 0; i < LIST_COUNT; i++) {
        s_list_update_ms[i] = 0;
    }
    for (int i = 0; i < TAB_COUNT; i++) {
        if (i == s_tab) {
            lv_obj_remove_flag(s_page[i], LV_OBJ_FLAG_HIDDEN);
        } else {
            lv_obj_add_flag(s_page[i], LV_OBJ_FLAG_HIDDEN);
        }
    }
    ui_update_tab();
    ui_update_page();
}

static void tab_click_cb(lv_event_t *e)
{
    int idx = (int)(intptr_t)lv_event_get_user_data(e);
    ui_switch_tab(idx);
}

static void wire_tab_buttons(void)
{
    for (int i = 0; i < TAB_COUNT; i++) {
        lv_obj_add_event_cb(s_tab_btn[i], tab_click_cb, LV_EVENT_CLICKED, (void *)(intptr_t)i);
    }
}

static void create_page_probe(void)
{
    lv_obj_t *p = s_page[TAB_PROBE];
    lv_obj_set_style_bg_color(p, lv_color_hex(COL_BG), 0);
    lv_obj_set_style_bg_opa(p, LV_OPA_COVER, 0);
    lv_obj_remove_flag(p, LV_OBJ_FLAG_SCROLLABLE);

    lv_obj_t *card = make_card_obj(p, 8, 6, 584, 146);
    lv_obj_t *t = make_label(card, &ui_font_16, COL_MUTED, "接口状态");
    lv_obj_set_pos(t, 12, 8);

    s_probe_link_dot = lv_obj_create(card);
    lv_obj_set_pos(s_probe_link_dot, 12, 42);
    lv_obj_set_size(s_probe_link_dot, 12, 12);
    lv_obj_set_style_radius(s_probe_link_dot, 6, 0);
    lv_obj_set_style_border_width(s_probe_link_dot, 0, 0);
    lv_obj_set_style_bg_color(s_probe_link_dot, lv_color_hex(COL_MUTED), 0);
    lv_obj_set_style_bg_opa(s_probe_link_dot, LV_OPA_COVER, 0);
    lv_obj_remove_flag(s_probe_link_dot, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_remove_flag(s_probe_link_dot, LV_OBJ_FLAG_CLICKABLE);

    s_probe_link_lbl = make_label(card, &ui_font_16, COL_TEXT, "链路 --");
    lv_obj_set_pos(s_probe_link_lbl, 32, 36);
    s_probe_ip_lbl = make_label(card, &ui_font_14, COL_MUTED, "IP --");
    lv_obj_set_pos(s_probe_ip_lbl, 150, 39);
    lv_obj_set_width(s_probe_ip_lbl, 270);
    lv_label_set_long_mode(s_probe_ip_lbl, LV_LABEL_LONG_MODE_DOTS);

    s_probe_run_btn = make_button(card, 444, 6, 128, 40, "开始", &ui_font_16,
                                  COL_GREEN, COL_GREEN_D, probe_run_cb, NULL);
    s_probe_run_lbl = lv_obj_get_child(s_probe_run_btn, 0);
    s_probe_rec_btn = make_button(card, 444, 52, 128, 36, "保存抓包", &ui_font_14,
                                  COL_BLUE, COL_BLUE_D, probe_rec_cb, NULL);
    s_probe_rec_lbl = lv_obj_get_child(s_probe_rec_btn, 0);

    s_probe_spin = lv_spinner_create(card);
    lv_obj_set_pos(s_probe_spin, 414, 16);
    lv_obj_set_size(s_probe_spin, 22, 22);
    lv_obj_set_style_arc_width(s_probe_spin, 3, 0);
    lv_obj_set_style_arc_width(s_probe_spin, 3, LV_PART_INDICATOR);
    lv_obj_set_style_arc_color(s_probe_spin, lv_color_hex(COL_BORDER), 0);
    lv_obj_set_style_arc_color(s_probe_spin, lv_color_hex(COL_ACCENT), LV_PART_INDICATOR);
    lv_obj_add_flag(s_probe_spin, LV_OBJ_FLAG_HIDDEN);

    s_probe_stats_lbl = make_label(card, &ui_font_14, COL_MUTED, "帧数 0  丢包 0  速率 0 bps");
    lv_obj_set_pos(s_probe_stats_lbl, 12, 74);
    lv_obj_set_width(s_probe_stats_lbl, 560);
    s_probe_pcap_lbl = make_label(card, &ui_font_14, COL_MUTED, "抓包: 空闲");
    lv_obj_set_pos(s_probe_pcap_lbl, 12, 112);
    lv_obj_set_width(s_probe_pcap_lbl, 400);
    lv_label_set_long_mode(s_probe_pcap_lbl, LV_LABEL_LONG_MODE_DOTS);
    s_probe_clr_btn = make_button(card, 444, 100, 128, 34, "清空日志", &ui_font_14,
                                  COL_GRAY, COL_GRAY_D, probe_clear_cb, NULL);

    /* Filter chips: 8 buttons */
    static const char *fnames[ETH_FILTER_COUNT] = {"全部", "ARP", "IPv4", "IPv6", "TCP", "UDP", "ICMP", "DNS"};
    for (int i = 0; i < ETH_FILTER_COUNT; i++) {
        lv_obj_t *b = make_button(p, 8 + i * 73, 158, 68, 34, fnames[i], &ui_font_14,
                                  i == 0 ? 0x0E7490 : COL_BLUE,
                                  i == 0 ? COL_ACCENT : COL_BLUE_D, filter_click_cb, (void *)(intptr_t)i);
        s_filter_btn[i] = b;
        s_filter_lbl[i] = lv_obj_get_child(b, 0);
    }

    /* Protocol mix chart */
    lv_obj_t *chart = make_card_obj(p, 8, 198, 584, 112);
    lv_obj_t *ct = make_label(chart, &ui_font_14, COL_MUTED, "协议占比");
    lv_obj_set_pos(ct, 10, 4);
    s_chart_title = ct;
    static const char *clabels[8] = {"ARP", "IPv4", "IPv6", "TCP", "UDP", "ICMP", "DNS", "其他"};
    static const uint32_t ccolors[8] = {
        0xF59E0B, 0x22D3EE, 0xA78BFA, 0x34D399, 0x60A5FA, 0xF472B6, 0xFBBF24, 0x94A3B8
    };
    for (int i = 0; i < 8; i++) {
        int gx = 10 + i * 70;
        lv_obj_t *track = lv_obj_create(chart);
        lv_obj_set_pos(track, gx + 12, 24);
        lv_obj_set_size(track, 26, 54);
        lv_obj_set_style_bg_color(track, lv_color_hex(0x0A1424), 0);
        lv_obj_set_style_bg_opa(track, LV_OPA_COVER, 0);
        lv_obj_set_style_border_color(track, lv_color_hex(COL_BORDER), 0);
        lv_obj_set_style_border_width(track, 1, 0);
        lv_obj_set_style_radius(track, 4, 0);
        lv_obj_set_style_pad_all(track, 0, 0);
        lv_obj_remove_flag(track, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_remove_flag(track, LV_OBJ_FLAG_CLICKABLE);

        lv_obj_t *fill = lv_obj_create(track);
        lv_obj_set_size(fill, 24, 0);
        lv_obj_align(fill, LV_ALIGN_BOTTOM_MID, 0, 0);
        lv_obj_set_style_bg_color(fill, lv_color_hex(ccolors[i]), 0);
        lv_obj_set_style_bg_opa(fill, LV_OPA_COVER, 0);
        lv_obj_set_style_border_width(fill, 0, 0);
        lv_obj_set_style_radius(fill, 3, 0);
        lv_obj_remove_flag(fill, LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_remove_flag(fill, LV_OBJ_FLAG_CLICKABLE);
        s_chart_fill[i] = fill;

        lv_obj_t *vl = make_label(chart, &ui_font_14, ccolors[i], clabels[i]);
        lv_obj_set_pos(vl, gx - 2, 82);
        lv_obj_set_width(vl, 66);
        lv_obj_set_style_text_align(vl, LV_TEXT_ALIGN_CENTER, 0);
        s_chart_val[i] = vl;
    }

    list_create(LIST_PROBE, p, 8, 316, 584, 568);
}

static void create_page_assets(void)
{
    lv_obj_t *p = s_page[TAB_ASSETS];
    lv_obj_set_style_bg_color(p, lv_color_hex(COL_BG), 0);
    lv_obj_set_style_bg_opa(p, LV_OPA_COVER, 0);
    lv_obj_remove_flag(p, LV_OBJ_FLAG_SCROLLABLE);

    lv_obj_t *card = make_card_obj(p, 8, 6, 584, 130);
    lv_obj_t *t = make_label(card, &ui_font_16, COL_MUTED, "ARP 资产发现");
    lv_obj_set_pos(t, 12, 8);
    s_asset_title_lbl = t;
    s_asset_mode_btn = make_button(card, 414, 3, 156, 30, "模式：被动", &ui_font_14,
                                   COL_BLUE, COL_BLUE_D, asset_mode_cb, NULL);
    s_asset_mode_lbl = lv_obj_get_child(s_asset_mode_btn, 0);
    s_asset_info1 = make_label(card, &ui_font_14, COL_TEXT, "链路 --  IP --  网关 --");
    lv_obj_set_pos(s_asset_info1, 12, 34);
    lv_obj_set_width(s_asset_info1, 560);
    lv_label_set_long_mode(s_asset_info1, LV_LABEL_LONG_MODE_DOTS);
    s_asset_info2 = make_label(card, &ui_font_14, COL_MUTED, "主机 0  告警 0");
    lv_obj_set_pos(s_asset_info2, 12, 56);
    lv_obj_set_width(s_asset_info2, 560);
    lv_label_set_long_mode(s_asset_info2, LV_LABEL_LONG_MODE_DOTS);

    s_asset_spin = lv_spinner_create(card);
    lv_obj_set_pos(s_asset_spin, 392, 9);
    lv_obj_set_size(s_asset_spin, 18, 18);
    lv_obj_set_style_arc_width(s_asset_spin, 2, 0);
    lv_obj_set_style_arc_width(s_asset_spin, 2, LV_PART_INDICATOR);
    lv_obj_set_style_arc_color(s_asset_spin, lv_color_hex(COL_BORDER), 0);
    lv_obj_set_style_arc_color(s_asset_spin, lv_color_hex(COL_ACCENT), LV_PART_INDICATOR);
    lv_obj_add_flag(s_asset_spin, LV_OBJ_FLAG_HIDDEN);

    s_asset_scan_btn = make_button(card, 10, 80, 132, 40, "立即扫描", &ui_font_14,
                                   COL_GREEN, COL_GREEN_D, asset_scan_cb, NULL);
    s_asset_scan_lbl = lv_obj_get_child(s_asset_scan_btn, 0);
    s_asset_auto_btn = make_button(card, 148, 80, 136, 40, "自动：关", &ui_font_14,
                                   COL_BLUE, COL_BLUE_D, asset_auto_cb, NULL);
    s_asset_auto_lbl = lv_obj_get_child(s_asset_auto_btn, 0);
    make_button(card, 290, 80, 124, 40, "清空", &ui_font_14,
                COL_BLUE, COL_BLUE_D, asset_clear_cb, NULL);
    s_asset_export_btn = make_button(card, 420, 80, 152, 40, "导出CSV", &ui_font_14,
                                     COL_BLUE, COL_BLUE_D, asset_export_cb, NULL);
    s_asset_export_lbl = lv_obj_get_child(s_asset_export_btn, 0);

    list_create(LIST_ASSETS, p, 8, 142, 584, 742);
}

static void create_page_wireless(void)
{
    lv_obj_t *p = s_page[TAB_WIRELESS];
    lv_obj_set_style_bg_color(p, lv_color_hex(COL_BG), 0);
    lv_obj_set_style_bg_opa(p, LV_OPA_COVER, 0);
    lv_obj_remove_flag(p, LV_OBJ_FLAG_SCROLLABLE);

    s_wsub_btn[0] = make_button(p, 8, 6, 288, 42, "Wi-Fi", &ui_font_16,
                                0x0E7490, COL_ACCENT, wsub_click_cb, (void *)0);
    s_wsub_lbl[0] = lv_obj_get_child(s_wsub_btn[0], 0);
    s_wsub_btn[1] = make_button(p, 304, 6, 288, 42, "蓝牙", &ui_font_16,
                                COL_PANEL, COL_BORDER, wsub_click_cb, (void *)1);
    s_wsub_lbl[1] = lv_obj_get_child(s_wsub_btn[1], 0);

    /* Wi-Fi sub-view */
    s_wifi_view = lv_obj_create(p);
    lv_obj_set_pos(s_wifi_view, 0, 54);
    lv_obj_set_size(s_wifi_view, SCREEN_W, PAGE_H - 54);
    lv_obj_set_style_bg_opa(s_wifi_view, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(s_wifi_view, 0, 0);
    lv_obj_set_style_pad_all(s_wifi_view, 0, 0);
    lv_obj_remove_flag(s_wifi_view, LV_OBJ_FLAG_SCROLLABLE);

    lv_obj_t *wc1 = make_card_obj(s_wifi_view, 8, 0, 584, 108);
    lv_obj_t *wt = make_label(wc1, &ui_font_16, COL_MUTED, "AP 扫描");
    lv_obj_set_pos(wt, 12, 8);
    s_wifi_scan_lbl = make_label(wc1, &ui_font_14, COL_TEXT, "AP 0  扫描 0");
    lv_obj_set_pos(s_wifi_scan_lbl, 12, 34);
    lv_obj_set_width(s_wifi_scan_lbl, 470);
    lv_label_set_long_mode(s_wifi_scan_lbl, LV_LABEL_LONG_MODE_DOTS);
    s_wifi_spin = lv_spinner_create(wc1);
    lv_obj_set_pos(s_wifi_spin, 556, 8);
    lv_obj_set_size(s_wifi_spin, 18, 18);
    lv_obj_set_style_arc_width(s_wifi_spin, 2, 0);
    lv_obj_set_style_arc_width(s_wifi_spin, 2, LV_PART_INDICATOR);
    lv_obj_set_style_arc_color(s_wifi_spin, lv_color_hex(COL_BORDER), 0);
    lv_obj_set_style_arc_color(s_wifi_spin, lv_color_hex(COL_ACCENT), LV_PART_INDICATOR);
    lv_obj_add_flag(s_wifi_spin, LV_OBJ_FLAG_HIDDEN);

    s_wifi_scan_btn = make_button(wc1, 10, 62, 160, 38, "开始扫描", &ui_font_14,
                                  COL_GREEN, COL_GREEN_D, wifi_scan_cb, NULL);
    s_wifi_scan_lblbtn = lv_obj_get_child(s_wifi_scan_btn, 0);
    s_wifi_mode_btn = make_button(wc1, 180, 62, 190, 38, "模式：被动", &ui_font_14,
                                  COL_BLUE, COL_BLUE_D, wifi_mode_cb, NULL);
    s_wifi_mode_lbl = lv_obj_get_child(s_wifi_mode_btn, 0);
    make_button(wc1, 380, 62, 192, 38, "清空列表", &ui_font_14,
                COL_BLUE, COL_BLUE_D, wifi_clear_cb, NULL);

    lv_obj_t *wc2 = make_card_obj(s_wifi_view, 8, 114, 584, 118);
    lv_obj_t *st = make_label(wc2, &ui_font_16, COL_MUTED, "Wi-Fi 安全分析（防御）");
    lv_obj_set_pos(st, 12, 8);
    s_wifi_analysis_lbl = make_label(wc2, &ui_font_14, 0xD7E3F4, "等待扫描数据...");
    lv_obj_set_pos(s_wifi_analysis_lbl, 12, 32);
    lv_obj_set_size(s_wifi_analysis_lbl, 560, 80);
    lv_obj_set_style_text_line_space(s_wifi_analysis_lbl, 1, 0);
    lv_label_set_long_mode(s_wifi_analysis_lbl, LV_LABEL_LONG_MODE_DOTS);

    list_create(LIST_WIFI, s_wifi_view, 8, 238, 584, 592);

    /* BLE sub-view */
    s_ble_view = lv_obj_create(p);
    lv_obj_set_pos(s_ble_view, 0, 54);
    lv_obj_set_size(s_ble_view, SCREEN_W, PAGE_H - 54);
    lv_obj_set_style_bg_opa(s_ble_view, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(s_ble_view, 0, 0);
    lv_obj_set_style_pad_all(s_ble_view, 0, 0);
    lv_obj_remove_flag(s_ble_view, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(s_ble_view, LV_OBJ_FLAG_HIDDEN);

    lv_obj_t *bc = make_card_obj(s_ble_view, 8, 0, 584, 148);
    lv_obj_t *bt = make_label(bc, &ui_font_16, COL_MUTED, "BLE 广播扫描");
    lv_obj_set_pos(bt, 12, 8);
    s_ble_scan_lbl = make_label(bc, &ui_font_14, COL_TEXT, "设备 0  广播 0");
    lv_obj_set_pos(s_ble_scan_lbl, 12, 34);
    lv_obj_set_width(s_ble_scan_lbl, 470);
    lv_label_set_long_mode(s_ble_scan_lbl, LV_LABEL_LONG_MODE_DOTS);
    s_ble_spin = lv_spinner_create(bc);
    lv_obj_set_pos(s_ble_spin, 556, 8);
    lv_obj_set_size(s_ble_spin, 18, 18);
    lv_obj_set_style_arc_width(s_ble_spin, 2, 0);
    lv_obj_set_style_arc_width(s_ble_spin, 2, LV_PART_INDICATOR);
    lv_obj_set_style_arc_color(s_ble_spin, lv_color_hex(COL_BORDER), 0);
    lv_obj_set_style_arc_color(s_ble_spin, lv_color_hex(COL_ACCENT), LV_PART_INDICATOR);
    lv_obj_add_flag(s_ble_spin, LV_OBJ_FLAG_HIDDEN);

    s_ble_scan_btn = make_button(bc, 10, 62, 160, 38, "开始扫描", &ui_font_14,
                                 COL_GREEN, COL_GREEN_D, ble_scan_cb, NULL);
    s_ble_scan_lblbtn = lv_obj_get_child(s_ble_scan_btn, 0);
    s_ble_mode_btn = make_button(bc, 180, 62, 190, 38, "模式：主动", &ui_font_14,
                                 COL_BLUE, COL_BLUE_D, ble_mode_cb, NULL);
    s_ble_mode_lbl = lv_obj_get_child(s_ble_mode_btn, 0);
    make_button(bc, 380, 62, 192, 38, "清空列表", &ui_font_14,
                COL_BLUE, COL_BLUE_D, ble_clear_cb, NULL);
    s_ble_analysis_lbl = make_label(bc, &ui_font_14, 0xD7E3F4,
                                    "蓝牙安全分析：等待扫描数据...");
    lv_obj_set_pos(s_ble_analysis_lbl, 12, 106);
    lv_obj_set_width(s_ble_analysis_lbl, 560);
    lv_label_set_long_mode(s_ble_analysis_lbl, LV_LABEL_LONG_MODE_DOTS);

    list_create(LIST_BLE, s_ble_view, 8, 154, 584, 676);
}

static void create_page_alerts(void)
{
    lv_obj_t *p = s_page[TAB_ALERTS];
    lv_obj_set_style_bg_color(p, lv_color_hex(COL_BG), 0);
    lv_obj_set_style_bg_opa(p, LV_OPA_COVER, 0);
    lv_obj_remove_flag(p, LV_OBJ_FLAG_SCROLLABLE);

    lv_obj_t *card = make_card_obj(p, 8, 6, 584, 122);
    lv_obj_t *t = make_label(card, &ui_font_16, COL_MUTED, "告警中心");
    lv_obj_set_pos(t, 12, 8);
    s_alert_enabled_lbl = make_label(card, &ui_font_14, COL_MUTED, "告警：开");
    lv_obj_set_pos(s_alert_enabled_lbl, 430, 10);
    lv_obj_set_width(s_alert_enabled_lbl, 142);
    lv_obj_set_style_text_align(s_alert_enabled_lbl, LV_TEXT_ALIGN_RIGHT, 0);

    s_alert_counts[2] = make_label(card, &ui_font_16, CLR_RED, "严重 0");
    lv_obj_set_pos(s_alert_counts[2], 12, 38);
    s_alert_counts[1] = make_label(card, &ui_font_16, CLR_YELLOW, "警告 0");
    lv_obj_set_pos(s_alert_counts[1], 196, 38);
    s_alert_counts[0] = make_label(card, &ui_font_16, CLR_BLUE, "信息 0");
    lv_obj_set_pos(s_alert_counts[0], 386, 38);

    make_button(card, 10, 74, 180, 38, "清空全部", &ui_font_14,
                COL_BLUE, COL_BLUE_D, alerts_clear_cb, NULL);
    s_alert_export_btn = make_button(card, 200, 74, 190, 38, "导出CSV", &ui_font_14,
                                     COL_BLUE, COL_BLUE_D, alerts_export_cb, NULL);
    s_alert_export_lbl = lv_obj_get_child(s_alert_export_btn, 0);

    list_create(LIST_ALERTS, p, 8, 134, 584, 750);
}

static void create_page_settings(void)
{
    lv_obj_t *p = s_page[TAB_SETTINGS];
    lv_obj_set_style_bg_color(p, lv_color_hex(COL_BG), 0);
    lv_obj_set_style_bg_opa(p, LV_OPA_COVER, 0);
    lv_obj_set_style_pad_all(p, 0, 0);
    lv_obj_add_flag(p, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_scroll_momentum(p, true);
    lv_obj_set_scroll_dir(p, LV_DIR_VER);
    lv_obj_set_scrollbar_mode(p, LV_SCROLLBAR_MODE_AUTO);

    lv_obj_t *c = lv_obj_create(p);
    s_set_content = c;
    lv_obj_set_pos(c, 0, 0);
    lv_obj_set_size(c, SCREEN_W, 1580);
    lv_obj_set_style_bg_opa(c, LV_OPA_TRANSP, 0);
    lv_obj_set_style_border_width(c, 0, 0);
    lv_obj_set_style_pad_all(c, 0, 0);
    lv_obj_remove_flag(c, LV_OBJ_FLAG_SCROLLABLE);

    /* System card */
    lv_obj_t *sys = make_card_obj(c, 8, 6, 584, 214);
    lv_obj_t *t = make_label(sys, &ui_font_16, COL_MUTED, "系统");
    lv_obj_set_pos(t, 12, 8);
    lv_obj_t *l1 = make_label(sys, &ui_font_14, COL_TEXT, "屏幕亮度");
    lv_obj_set_pos(l1, 12, 42);
    make_button(sys, 150, 34, 46, 36, "-", &ui_font_20, COL_BLUE, COL_BLUE_D,
                set_bright_down_cb, NULL);
    s_set_bright_lbl = make_label(sys, &ui_font_16, COL_TEXT, "100%");
    lv_obj_set_pos(s_set_bright_lbl, 204, 42);
    lv_obj_set_width(s_set_bright_lbl, 76);
    lv_obj_set_style_text_align(s_set_bright_lbl, LV_TEXT_ALIGN_CENTER, 0);
    make_button(sys, 286, 34, 46, 36, "+", &ui_font_20, COL_BLUE, COL_BLUE_D,
                set_bright_up_cb, NULL);

    lv_obj_t *l2 = make_label(sys, &ui_font_14, COL_TEXT, "自动息屏");
    lv_obj_set_pos(l2, 12, 86);
    lv_obj_t *sb = make_button(sys, 150, 78, 182, 36, "关", &ui_font_14,
                               COL_BLUE, COL_BLUE_D, set_sleep_cb, NULL);
    s_set_sleep_lbl = lv_obj_get_child(sb, 0);

    lv_obj_t *l3 = make_label(sys, &ui_font_14, COL_TEXT, "RTC 时间 (UTC)");
    lv_obj_set_pos(l3, 12, 130);
    s_set_rtc_lbl = make_label(sys, &ui_font_14, COL_MUTED, "--");
    lv_obj_set_pos(s_set_rtc_lbl, 150, 130);
    lv_obj_set_width(s_set_rtc_lbl, 270);
    make_button(sys, 430, 122, 142, 36, "设置时间", &ui_font_14,
                COL_BLUE, COL_BLUE_D, set_rtc_cb, NULL);

    lv_obj_t *l4 = make_label(sys, &ui_font_14, COL_TEXT, "告警生成");
    lv_obj_set_pos(l4, 12, 172);
    lv_obj_t *ab = make_button(sys, 190, 162, 130, 36, "开", &ui_font_14,
                               COL_GREEN, COL_GREEN_D, set_alerts_cb, NULL);
    s_set_alerts_lbl = lv_obj_get_child(ab, 0);

    /* Storage card */
    lv_obj_t *sto = make_card_obj(c, 8, 228, 584, 162);
    lv_obj_t *st = make_label(sto, &ui_font_16, COL_MUTED, "存储 (SD 卡)");
    lv_obj_set_pos(st, 12, 8);
    s_set_sd_lbl = make_label(sto, &ui_font_14, COL_TEXT, "未检测");
    lv_obj_set_pos(s_set_sd_lbl, 12, 38);
    lv_obj_set_width(s_set_sd_lbl, 560);
    s_set_sd_hint = make_label(sto, &ui_font_14, COL_MUTED,
                               "插入 SD 卡后点击“刷新”，导出目录 /pcap /csv /log");
    lv_obj_set_pos(s_set_sd_hint, 12, 62);
    lv_obj_set_width(s_set_sd_hint, 560);
    lv_label_set_long_mode(s_set_sd_hint, LV_LABEL_LONG_MODE_DOTS);
    make_button(sto, 10, 108, 168, 40, "刷新", &ui_font_14,
                COL_BLUE, COL_BLUE_D, set_sd_refresh_cb, NULL);
    s_set_format_btn = make_button(sto, 188, 108, 168, 40, "格式化", &ui_font_14,
                                   COL_RED, COL_RED_D, set_sd_format_cb, NULL);
    s_set_format_lbl = lv_obj_get_child(s_set_format_btn, 0);
    make_button(sto, 366, 108, 208, 40, "文件", &ui_font_14,
                COL_BLUE, COL_BLUE_D, set_sd_files_cb, NULL);

    /* Network card */
    lv_obj_t *net = make_card_obj(c, 8, 398, 584, 326);
    lv_obj_t *nt = make_label(net, &ui_font_16, COL_MUTED, "网络与 Wi-Fi 连接");
    lv_obj_set_pos(nt, 12, 8);
    lv_obj_t *ne = make_label(net, &ui_font_14, COL_TEXT, "以太网：DHCP");
    lv_obj_set_pos(ne, 12, 40);
    s_set_eth_mode_lbl = ne;
    make_button(net, 220, 32, 128, 36, "切换", &ui_font_14,
                COL_BLUE, COL_BLUE_D, set_eth_mode_cb, NULL);
    make_button(net, 358, 32, 214, 36, "编辑静态IP", &ui_font_14,
                COL_BLUE, COL_BLUE_D, set_eth_edit_cb, NULL);
    s_set_eth_info_lbl = make_label(net, &ui_font_16, 0xD7E3F4,
                                    "IP --  掩码 --\n网关 --");
    lv_obj_set_pos(s_set_eth_info_lbl, 12, 78);
    lv_obj_set_size(s_set_eth_info_lbl, 560, 46);
    lv_obj_set_style_text_line_space(s_set_eth_info_lbl, 2, 0);

    lv_obj_t *nw = make_label(net, &ui_font_14, COL_ACCENT, "Wi-Fi 连接（ESP32-C6 STA）");
    lv_obj_set_pos(nw, 12, 132);
    s_set_wifi_state_lbl = make_label(net, &ui_font_14, COL_MUTED, "状态: 空闲");
    lv_obj_set_pos(s_set_wifi_state_lbl, 12, 156);
    lv_obj_set_width(s_set_wifi_state_lbl, 560);
    lv_label_set_long_mode(s_set_wifi_state_lbl, LV_LABEL_LONG_MODE_DOTS);

    lv_obj_t *ws = make_label(net, &ui_font_14, COL_TEXT, "SSID");
    lv_obj_set_pos(ws, 12, 190);
    s_set_wifi_lbl = make_label(net, &ui_font_16, COL_TEXT, "(未设置)");
    lv_obj_set_pos(s_set_wifi_lbl, 74, 188);
    lv_obj_set_width(s_set_wifi_lbl, 210);
    lv_label_set_long_mode(s_set_wifi_lbl, LV_LABEL_LONG_MODE_DOTS);
    make_button(net, 294, 180, 128, 36, "改SSID", &ui_font_14,
                COL_BLUE, COL_BLUE_D, set_wifi_edit_ssid_cb, NULL);
    make_button(net, 432, 180, 140, 36, "改密码", &ui_font_14,
                COL_BLUE, COL_BLUE_D, set_wifi_edit_pass_cb, NULL);

    lv_obj_t *wp = make_label(net, &ui_font_14, COL_TEXT, "密码");
    lv_obj_set_pos(wp, 12, 230);
    s_set_wifi_pass_lbl = make_label(net, &ui_font_14, COL_MUTED, "(空)");
    lv_obj_set_pos(s_set_wifi_pass_lbl, 74, 230);
    lv_obj_set_width(s_set_wifi_pass_lbl, 210);
    lv_label_set_long_mode(s_set_wifi_pass_lbl, LV_LABEL_LONG_MODE_DOTS);
    make_button(net, 294, 220, 128, 36, "连接", &ui_font_14,
                COL_GREEN, COL_GREEN_D, set_wifi_connect_saved_cb, NULL);
    make_button(net, 432, 220, 140, 36, "断开", &ui_font_14,
                COL_RED, COL_RED_D, set_wifi_disconnect_cb, NULL);

    make_button(net, 10, 266, 128, 36, "忘记", &ui_font_14,
                COL_BLUE, COL_BLUE_D, set_wifi_forget_cb, NULL);
    lv_obj_t *note = make_label(net, &ui_font_14, COL_MUTED,
                                "Wi-Fi 连接统一在此设置；C6 STA 合法连接，不发送攻击帧。");
    lv_obj_set_pos(note, 150, 272);
    lv_obj_set_width(note, 422);
    lv_label_set_long_mode(note, LV_LABEL_LONG_MODE_DOTS);

    /* Cloud monitor card */
    lv_obj_t *cl = make_card_obj(c, 8, 734, 584, 292);
    lv_obj_t *ct = make_label(cl, &ui_font_16, COL_MUTED, "云端服务器监测");
    lv_obj_set_pos(ct, 12, 8);
    s_set_cloud_tog_lbl = lv_obj_get_child(
                              make_button(cl, 430, 2, 142, 34, "关", &ui_font_14,
                                          COL_BLUE, COL_BLUE_D, set_cloud_toggle_cb, NULL), 0);

    lv_obj_t *ch = make_label(cl, &ui_font_14, COL_TEXT, "目标主机");
    lv_obj_set_pos(ch, 12, 48);
    s_set_cloud_host_lbl = make_label(cl, &ui_font_14, COL_MUTED, "example.com");
    lv_obj_set_pos(s_set_cloud_host_lbl, 130, 48);
    lv_obj_set_width(s_set_cloud_host_lbl, 300);
    lv_label_set_long_mode(s_set_cloud_host_lbl, LV_LABEL_LONG_MODE_DOTS);
    make_button(cl, 442, 40, 130, 34, "编辑", &ui_font_14,
                COL_BLUE, COL_BLUE_D, set_cloud_host_cb, NULL);

    lv_obj_t *cp = make_label(cl, &ui_font_14, COL_TEXT, "TCP 端口");
    lv_obj_set_pos(cp, 12, 88);
    s_set_cloud_port_lbl = make_label(cl, &ui_font_14, COL_MUTED, "80");
    lv_obj_set_pos(s_set_cloud_port_lbl, 130, 88);
    make_button(cl, 442, 80, 130, 34, "编辑", &ui_font_14,
                COL_BLUE, COL_BLUE_D, set_cloud_port_cb, NULL);

    lv_obj_t *ci = make_label(cl, &ui_font_14, COL_TEXT, "轮询间隔");
    lv_obj_set_pos(ci, 12, 128);
    s_set_cloud_int_lbl = make_label(cl, &ui_font_14, COL_MUTED, "30 秒");
    lv_obj_set_pos(s_set_cloud_int_lbl, 130, 128);
    make_button(cl, 442, 120, 130, 34, "编辑", &ui_font_14,
                COL_BLUE, COL_BLUE_D, set_cloud_int_cb, NULL);

    lv_obj_t *status_card = lv_obj_create(cl);
    lv_obj_set_pos(status_card, 10, 164);
    lv_obj_set_size(status_card, 562, 116);
    lv_obj_set_style_bg_color(status_card, lv_color_hex(0x0F1B2E), 0);
    lv_obj_set_style_bg_opa(status_card, LV_OPA_COVER, 0);
    lv_obj_set_style_border_color(status_card, lv_color_hex(COL_BORDER), 0);
    lv_obj_set_style_border_width(status_card, 1, 0);
    lv_obj_set_style_radius(status_card, 8, 0);
    lv_obj_set_style_pad_all(status_card, 0, 0);
    lv_obj_remove_flag(status_card, LV_OBJ_FLAG_SCROLLABLE);
    s_set_cloud_online_lbl = make_label(status_card, &ui_font_16, COL_MUTED, "已禁用");
    lv_obj_set_pos(s_set_cloud_online_lbl, 10, 8);
    s_set_cloud_detail_lbl = make_label(status_card, &ui_font_14, COL_TEXT, "暂无数据");
    lv_obj_set_pos(s_set_cloud_detail_lbl, 10, 38);
    lv_obj_set_width(s_set_cloud_detail_lbl, 540);
    lv_label_set_long_mode(s_set_cloud_detail_lbl, LV_LABEL_LONG_MODE_DOTS);
    s_set_cloud_last_lbl = make_label(status_card, &ui_font_14, COL_MUTED, "上次: --");
    lv_obj_set_pos(s_set_cloud_last_lbl, 10, 62);
    lv_obj_set_width(s_set_cloud_last_lbl, 390);
    lv_label_set_long_mode(s_set_cloud_last_lbl, LV_LABEL_LONG_MODE_DOTS);
    make_button(status_card, 410, 74, 142, 34, "立即检测", &ui_font_14,
                COL_BLUE, COL_BLUE_D, set_cloud_check_cb, NULL);

    /* About card */
    lv_obj_t *about_card = make_card_obj(c, 8, 1036, 584, 500);
    lv_obj_t *at = make_label(about_card, &ui_font_16, COL_MUTED, "关于");
    lv_obj_set_pos(at, 12, 8);
    lv_obj_t *about = make_label(about_card, &ui_font_14, COL_TEXT,
                                 "P4 NETLAB v2.0 - 便携式网络安全探测仪\n\n"
                                 "硬件：ESP32-P4（以太网 EMAC、MIPI-DSI 触摸屏、SD 卡）"
                                 " + ESP32-C6（通过 SDIO ESP-Hosted 提供 Wi-Fi / BLE）。\n\n"
                                 "功能：以太网被动抓包与协议解析、ARP 资产发现与异常检测、"
                                 "Wi-Fi 热点分析与合法 STA 连接、BLE 广播分析与 GATT 浏览器、"
                                 "云端可达性监测。\n\n"
                                 "安全声明：本设备仅用于被动网络检测与防御性学习，"
                                 "仅可在你拥有或隔离的实验网络中使用。"
                                 "不包含 ARP 投毒、解除认证、握手攻击等主动攻击功能；"
                                 "任何主动发送操作均需用户明确确认。\n\n"
                                 "禁止在公共网络或第三方私有局域网中使用。");
    lv_obj_set_pos(about, 12, 40);
    lv_obj_set_width(about, 556);
    lv_obj_set_style_text_line_space(about, 3, 0);
    lv_label_set_long_mode(about, LV_LABEL_LONG_MODE_WRAP);
}

static void create_overlays(void)
{
    /* Popup overlay */
    s_popup_overlay = lv_obj_create(s_root);
    lv_obj_set_pos(s_popup_overlay, 0, 0);
    lv_obj_set_size(s_popup_overlay, SCREEN_W, SCREEN_H);
    lv_obj_set_style_bg_color(s_popup_overlay, lv_color_hex(0x000000), 0);
    lv_obj_set_style_bg_opa(s_popup_overlay, LV_OPA_70, 0);
    lv_obj_set_style_border_width(s_popup_overlay, 0, 0);
    lv_obj_set_style_radius(s_popup_overlay, 0, 0);
    lv_obj_set_style_pad_all(s_popup_overlay, 0, 0);
    lv_obj_remove_flag(s_popup_overlay, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(s_popup_overlay, LV_OBJ_FLAG_HIDDEN);

    s_popup_panel = lv_obj_create(s_popup_overlay);
    lv_obj_set_pos(s_popup_panel, 20, 86);
    lv_obj_set_size(s_popup_panel, 560, 846);
    make_card(s_popup_panel, COL_PANEL);
    lv_obj_set_style_radius(s_popup_panel, 14, 0);
    s_popup_title = make_label(s_popup_panel, &ui_font_20, COL_TEXT, "详情");
    lv_obj_set_pos(s_popup_title, 16, 14);
    lv_obj_set_width(s_popup_title, 460);
    lv_label_set_long_mode(s_popup_title, LV_LABEL_LONG_MODE_DOTS);
    make_button(s_popup_panel, 494, 8, 52, 44, "X", &ui_font_20,
                COL_BLUE, COL_BLUE_D, popup_close_cb, NULL);

    s_popup_scroll = lv_obj_create(s_popup_panel);
    lv_obj_set_pos(s_popup_scroll, 12, 58);
    lv_obj_set_size(s_popup_scroll, 536, 690);
    lv_obj_set_style_bg_color(s_popup_scroll, lv_color_hex(COL_PANEL2), 0);
    lv_obj_set_style_bg_opa(s_popup_scroll, LV_OPA_COVER, 0);
    lv_obj_set_style_border_color(s_popup_scroll, lv_color_hex(COL_BORDER), 0);
    lv_obj_set_style_border_width(s_popup_scroll, 1, 0);
    lv_obj_set_style_radius(s_popup_scroll, 8, 0);
    lv_obj_set_style_pad_all(s_popup_scroll, 8, 0);
    lv_obj_set_scroll_dir(s_popup_scroll, LV_DIR_VER);
    lv_obj_set_scrollbar_mode(s_popup_scroll, LV_SCROLLBAR_MODE_AUTO);
    lv_obj_set_scroll_momentum(s_popup_scroll, true);
    s_popup_content_lbl = make_label(s_popup_scroll, &ui_font_16, 0xD7E3F4, "");
    lv_obj_set_pos(s_popup_content_lbl, 0, 0);
    lv_obj_set_width(s_popup_content_lbl, 500);
    lv_obj_set_style_text_line_space(s_popup_content_lbl, 3, 0);
    lv_label_set_long_mode(s_popup_content_lbl, LV_LABEL_LONG_MODE_WRAP);

    s_popup_btn1 = make_button(s_popup_panel, 14, 772, 256, 52, "操作 1", &ui_font_16,
                               COL_GREEN, COL_GREEN_D, popup_btn1_cb, NULL);
    s_popup_btn1_lbl = lv_obj_get_child(s_popup_btn1, 0);
    s_popup_btn2 = make_button(s_popup_panel, 290, 772, 256, 52, "关闭", &ui_font_16,
                               COL_BLUE, COL_BLUE_D, popup_btn2_cb, NULL);
    s_popup_btn2_lbl = lv_obj_get_child(s_popup_btn2, 0);

    /* Input overlay */
    s_input_overlay = lv_obj_create(s_root);
    lv_obj_set_pos(s_input_overlay, 0, 0);
    lv_obj_set_size(s_input_overlay, SCREEN_W, SCREEN_H);
    lv_obj_set_style_bg_color(s_input_overlay, lv_color_hex(0x000000), 0);
    lv_obj_set_style_bg_opa(s_input_overlay, LV_OPA_70, 0);
    lv_obj_set_style_border_width(s_input_overlay, 0, 0);
    lv_obj_set_style_radius(s_input_overlay, 0, 0);
    lv_obj_set_style_pad_all(s_input_overlay, 0, 0);
    lv_obj_remove_flag(s_input_overlay, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(s_input_overlay, LV_OBJ_FLAG_HIDDEN);

    s_input_panel = lv_obj_create(s_input_overlay);
    lv_obj_set_pos(s_input_panel, 20, 70);
    lv_obj_set_size(s_input_panel, 560, 302);
    make_card(s_input_panel, COL_PANEL);
    lv_obj_set_style_radius(s_input_panel, 14, 0);
    s_input_title = make_label(s_input_panel, &ui_font_20, COL_TEXT, "输入");
    lv_obj_set_pos(s_input_title, 16, 12);
    lv_obj_set_width(s_input_title, 470);
    lv_label_set_long_mode(s_input_title, LV_LABEL_LONG_MODE_DOTS);
    make_button(s_input_panel, 494, 8, 52, 44, "X", &ui_font_20,
                COL_BLUE, COL_BLUE_D, input_cancel_cb, NULL);
    s_input_prompt = make_label(s_input_panel, &ui_font_14, COL_MUTED, "");
    lv_obj_set_pos(s_input_prompt, 16, 52);
    lv_obj_set_width(s_input_prompt, 528);
    lv_obj_set_height(s_input_prompt, 40);
    lv_label_set_long_mode(s_input_prompt, LV_LABEL_LONG_MODE_WRAP);

    s_input_ta = lv_textarea_create(s_input_panel);
    lv_obj_set_pos(s_input_ta, 16, 98);
    lv_obj_set_size(s_input_ta, 528, 48);
    lv_textarea_set_one_line(s_input_ta, true);
    lv_textarea_set_max_length(s_input_ta, 96);
    lv_textarea_set_placeholder_text(s_input_ta, "点击输入框弹出键盘");
    lv_obj_set_style_text_font(s_input_ta, &ui_font_16, 0);
    lv_obj_set_style_bg_color(s_input_ta, lv_color_hex(0x0F1B2E), 0);
    lv_obj_set_style_bg_opa(s_input_ta, LV_OPA_COVER, 0);
    lv_obj_set_style_text_color(s_input_ta, lv_color_hex(COL_TEXT), 0);
    lv_obj_set_style_border_color(s_input_ta, lv_color_hex(COL_ACCENT), 0);
    lv_obj_set_style_border_width(s_input_ta, 1, 0);
    lv_obj_set_style_radius(s_input_ta, 8, 0);
    lv_obj_set_style_pad_left(s_input_ta, 10, 0);
    lv_obj_set_style_pad_right(s_input_ta, 10, 0);
    lv_obj_add_event_cb(s_input_ta, input_ta_cb, LV_EVENT_PRESSED, NULL);
    lv_obj_add_event_cb(s_input_ta, input_ta_cb, LV_EVENT_CLICKED, NULL);

    s_input_err = make_label(s_input_panel, &ui_font_14, CLR_RED, "");
    lv_obj_set_pos(s_input_err, 16, 150);
    lv_obj_set_width(s_input_err, 528);
    lv_obj_set_height(s_input_err, 20);
    lv_label_set_long_mode(s_input_err, LV_LABEL_LONG_MODE_DOTS);

    s_input_hint = make_label(s_input_panel, &ui_font_14, COL_MUTED, "点击输入框弹出键盘");
    lv_obj_set_pos(s_input_hint, 16, 174);
    lv_obj_set_width(s_input_hint, 528);

    make_button(s_input_panel, 256, 204, 132, 46, "取消", &ui_font_16,
                COL_BLUE, COL_BLUE_D, input_cancel_cb, NULL);
    make_button(s_input_panel, 400, 204, 138, 46, "确定", &ui_font_16,
                COL_GREEN, COL_GREEN_D, input_ok_cb, NULL);

    s_input_kb = lv_keyboard_create(s_input_overlay);
    lv_obj_set_size(s_input_kb, SCREEN_W, 310);
    lv_obj_align(s_input_kb, LV_ALIGN_BOTTOM_MID, 0, 0);
    lv_keyboard_set_mode(s_input_kb, LV_KEYBOARD_MODE_TEXT_LOWER);
    lv_obj_set_style_text_font(s_input_kb, &lv_font_montserrat_16, 0);
    lv_obj_set_style_bg_color(s_input_kb, lv_color_hex(COL_PANEL), 0);
    lv_obj_set_style_bg_opa(s_input_kb, LV_OPA_COVER, 0);
    lv_obj_set_style_border_color(s_input_kb, lv_color_hex(COL_BORDER), 0);
    lv_obj_set_style_border_width(s_input_kb, 1, 0);
    lv_obj_set_style_border_side(s_input_kb, LV_BORDER_SIDE_TOP, 0);
    lv_obj_set_style_radius(s_input_kb, 0, 0);
    lv_obj_set_style_bg_color(s_input_kb, lv_color_hex(COL_BLUE), LV_PART_ITEMS);
    lv_obj_set_style_bg_opa(s_input_kb, LV_OPA_COVER, LV_PART_ITEMS);
    lv_obj_set_style_text_color(s_input_kb, lv_color_hex(COL_TEXT), LV_PART_ITEMS);
    lv_obj_set_style_border_color(s_input_kb, lv_color_hex(COL_BORDER2), LV_PART_ITEMS);
    lv_obj_set_style_border_width(s_input_kb, 1, LV_PART_ITEMS);
    lv_obj_set_style_radius(s_input_kb, 6, LV_PART_ITEMS);
    lv_obj_add_event_cb(s_input_kb, input_kb_cb, LV_EVENT_READY, NULL);
    lv_obj_add_event_cb(s_input_kb, input_kb_cb, LV_EVENT_CANCEL, NULL);
    lv_obj_add_flag(s_input_kb, LV_OBJ_FLAG_HIDDEN);

    /* Confirm overlay */
    s_confirm_overlay = lv_obj_create(s_root);
    lv_obj_set_pos(s_confirm_overlay, 0, 0);
    lv_obj_set_size(s_confirm_overlay, SCREEN_W, SCREEN_H);
    lv_obj_set_style_bg_color(s_confirm_overlay, lv_color_hex(0x000000), 0);
    lv_obj_set_style_bg_opa(s_confirm_overlay, LV_OPA_70, 0);
    lv_obj_set_style_border_width(s_confirm_overlay, 0, 0);
    lv_obj_set_style_radius(s_confirm_overlay, 0, 0);
    lv_obj_set_style_pad_all(s_confirm_overlay, 0, 0);
    lv_obj_remove_flag(s_confirm_overlay, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(s_confirm_overlay, LV_OBJ_FLAG_HIDDEN);

    lv_obj_t *cp = lv_obj_create(s_confirm_overlay);
    lv_obj_set_pos(cp, 40, 360);
    lv_obj_set_size(cp, 520, 250);
    make_card(cp, COL_PANEL);
    lv_obj_set_style_radius(cp, 14, 0);
    s_confirm_title = make_label(cp, &ui_font_20, COL_TEXT, "确认");
    lv_obj_set_pos(s_confirm_title, 18, 16);
    s_confirm_msg = make_label(cp, &ui_font_14, COL_MUTED, "");
    lv_obj_set_pos(s_confirm_msg, 18, 58);
    lv_obj_set_size(s_confirm_msg, 484, 90);
    lv_obj_set_style_text_line_space(s_confirm_msg, 3, 0);
    lv_label_set_long_mode(s_confirm_msg, LV_LABEL_LONG_MODE_WRAP);
    make_button(cp, 18, 178, 232, 52, "取消", &ui_font_16,
                COL_BLUE, COL_BLUE_D, confirm_cancel_cb, NULL);
    make_button(cp, 270, 178, 232, 52, "确定", &ui_font_16,
                COL_RED, COL_RED_D, confirm_ok_cb, NULL);

    /* Busy overlay */
    s_busy_overlay = lv_obj_create(s_root);
    lv_obj_set_pos(s_busy_overlay, 0, 0);
    lv_obj_set_size(s_busy_overlay, SCREEN_W, SCREEN_H);
    lv_obj_set_style_bg_color(s_busy_overlay, lv_color_hex(0x000000), 0);
    lv_obj_set_style_bg_opa(s_busy_overlay, LV_OPA_70, 0);
    lv_obj_set_style_border_width(s_busy_overlay, 0, 0);
    lv_obj_set_style_radius(s_busy_overlay, 0, 0);
    lv_obj_set_style_pad_all(s_busy_overlay, 0, 0);
    lv_obj_remove_flag(s_busy_overlay, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(s_busy_overlay, LV_OBJ_FLAG_HIDDEN);

    lv_obj_t *bp = lv_obj_create(s_busy_overlay);
    lv_obj_set_pos(bp, 80, 400);
    lv_obj_set_size(bp, 440, 170);
    make_card(bp, COL_PANEL);
    lv_obj_set_style_radius(bp, 14, 0);
    lv_obj_t *sp = lv_spinner_create(bp);
    lv_obj_set_pos(sp, 28, 52);
    lv_obj_set_size(sp, 52, 52);
    lv_obj_set_style_arc_width(sp, 5, 0);
    lv_obj_set_style_arc_width(sp, 5, LV_PART_INDICATOR);
    lv_obj_set_style_arc_color(sp, lv_color_hex(COL_BORDER), 0);
    lv_obj_set_style_arc_color(sp, lv_color_hex(COL_ACCENT), LV_PART_INDICATOR);
    s_busy_lbl = make_label(bp, &ui_font_16, COL_TEXT, "处理中...");
    lv_obj_set_pos(s_busy_lbl, 100, 62);
    lv_obj_set_width(s_busy_lbl, 310);
    lv_obj_set_height(s_busy_lbl, 60);
    lv_label_set_long_mode(s_busy_lbl, LV_LABEL_LONG_MODE_WRAP);

    /* Toast notification (above tab bar, below modal overlays) */
    s_toast_box = lv_obj_create(s_root);
    lv_obj_set_pos(s_toast_box, 30, 880);
    lv_obj_set_size(s_toast_box, 540, 46);
    lv_obj_set_style_bg_color(s_toast_box, lv_color_hex(0x0F1B2E), 0);
    lv_obj_set_style_bg_opa(s_toast_box, LV_OPA_COVER, 0);
    lv_obj_set_style_border_color(s_toast_box, lv_color_hex(COL_ACCENT), 0);
    lv_obj_set_style_border_width(s_toast_box, 1, 0);
    lv_obj_set_style_radius(s_toast_box, 10, 0);
    lv_obj_set_style_pad_all(s_toast_box, 0, 0);
    lv_obj_set_style_shadow_width(s_toast_box, 0, 0);
    lv_obj_remove_flag(s_toast_box, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_add_flag(s_toast_box, LV_OBJ_FLAG_HIDDEN);
    s_toast_lbl = make_label(s_toast_box, &ui_font_14, COL_TEXT, "");
    lv_obj_center(s_toast_lbl);
    lv_obj_set_width(s_toast_lbl, 520);
    lv_obj_set_style_text_align(s_toast_lbl, LV_TEXT_ALIGN_CENTER, 0);
    lv_label_set_long_mode(s_toast_lbl, LV_LABEL_LONG_MODE_DOTS);

    create_dropdown_widgets();
}

/* ---------------- periodic updates ---------------- */

static void update_topbar(void)
{
    static const char *titles[TAB_COUNT] = {
        "探测", "资产发现", "无线分析", "告警中心", "系统设置"
    };
    if (s_tab == TAB_PROBE || s_tab == TAB_ASSETS) {
        if (!lv_obj_has_flag(s_title_lbl, LV_OBJ_FLAG_HIDDEN)) {
            lv_obj_add_flag(s_title_lbl, LV_OBJ_FLAG_HIDDEN);
        }
        if (lv_obj_has_flag(s_title_btn, LV_OBJ_FLAG_HIDDEN)) {
            lv_obj_remove_flag(s_title_btn, LV_OBJ_FLAG_HIDDEN);
        }
        btn_set_text(s_title_btn, s_tab == TAB_PROBE ? probe_title_text(s_probe_iface)
                                                    : asset_title_text(s_asset_iface));
    } else {
        if (lv_obj_has_flag(s_title_lbl, LV_OBJ_FLAG_HIDDEN)) {
            lv_obj_remove_flag(s_title_lbl, LV_OBJ_FLAG_HIDDEN);
        }
        if (!lv_obj_has_flag(s_title_btn, LV_OBJ_FLAG_HIDDEN)) {
            lv_obj_add_flag(s_title_btn, LV_OBJ_FLAG_HIDDEN);
        }
        set_label(s_title_lbl, titles[s_tab]);
    }

    char right[72];
    char t[24];
    time_short_str(t, sizeof(t));
    snprintf(right, sizeof(right), "SD %s  %s", storage_sd_mounted() ? "正常" : "无卡", t);
    set_label(s_right_lbl, right);
}

static void update_probe_page(void)
{
    sniffer_iface_t iface = s_probe_iface;
    sniffer_status_t st;
    sniffer_get_status(iface, &st);
    char link[48] = "链路 --";
    char ipinfo[160] = "";
    char stats[160] = "";
    char pcap[160] = "";
    char chart_title[24] = "协议占比";
    char labels[8][16];
    const char *eth_labels[8] = {"ARP", "IPv4", "IPv6", "TCP", "UDP", "ICMP", "DNS", "其他"};
    for (int i = 0; i < 8; i++) {
        snprintf(labels[i], sizeof(labels[i]), "%s", eth_labels[i]);
    }
    uint32_t vals[8] = {0};
    uint32_t dot_color = 0x94A3B8;
    char rec_txt[16] = "保存抓包";
    uint32_t rec_bg = COL_BLUE, rec_bd = COL_BLUE_D;
    bool running = st.running;
    bool ble_data_view = false;
    char btn_run_override[16] = "";

    if (iface == SNIFFER_IFACE_ETH) {
        eth_info_t ei;
        eth_sniffer_get_info(&ei);
        running = ei.running;
        dot_color = ei.link_up ? CLR_GREEN : CLR_RED;
        snprintf(link, sizeof(link), "%s", ei.link_up ? "链路已连接" : "链路已断开");
        if (ei.ip_valid) {
            snprintf(ipinfo, sizeof(ipinfo), "%s IP %s 网关 %s", ei.eth_use_dhcp ? "DHCP" : "静态",
                     ei.ip, ei.gw);
        } else {
            snprintf(ipinfo, sizeof(ipinfo), "%s 等待获取 IP...", ei.eth_use_dhcp ? "DHCP" : "静态");
        }
        if (s_rate_bps >= 1000000) {
            snprintf(stats, sizeof(stats), "帧数 %" PRIu32 "  丢包 %" PRIu32 "  速率 %.1f Mbps",
                     ei.packets, ei.drops, s_rate_bps / 1000000.0);
        } else if (s_rate_bps >= 1000) {
            snprintf(stats, sizeof(stats), "帧数 %" PRIu32 "  丢包 %" PRIu32 "  速率 %.1f kbps",
                     ei.packets, ei.drops, s_rate_bps / 1000.0);
        } else {
            snprintf(stats, sizeof(stats), "帧数 %" PRIu32 "  丢包 %" PRIu32 "  速率 %" PRIu32 " bps",
                     ei.packets, ei.drops, s_rate_bps);
        }
        if (ei.pcap_recording) {
            snprintf(pcap, sizeof(pcap), "录制 %" PRIu32 "B  %.44s", ei.pcap_bytes, ei.pcap_path);
        } else if (ei.last_err[0]) {
            snprintf(pcap, sizeof(pcap), "抓包: %.60s", ei.last_err);
        } else {
            snprintf(pcap, sizeof(pcap), "抓包: 空闲");
        }
        if (!storage_sd_mounted()) {
            snprintf(rec_txt, sizeof(rec_txt), "无SD卡");
            rec_bg = COL_GRAY;
            rec_bd = COL_GRAY_D;
        } else if (ei.pcap_recording) {
            snprintf(rec_txt, sizeof(rec_txt), "停止录制");
            rec_bg = COL_RED;
            rec_bd = COL_RED_D;
        }
        vals[0] = ei.c_arp; vals[1] = ei.c_ipv4; vals[2] = ei.c_ipv6; vals[3] = ei.c_tcp;
        vals[4] = ei.c_udp; vals[5] = ei.c_icmp; vals[6] = ei.c_dns; vals[7] = ei.c_other;
    } else if (iface == SNIFFER_IFACE_WIFI) {
        wifi_info_t wi;
        wifi_sniffer_get_info(&wi);
        running = wifi_sniffer_data_running();
        dot_color = wi.sta_got_ip ? CLR_GREEN : 0x94A3B8;
        snprintf(link, sizeof(link), "%s",
                 wi.sta_got_ip ? (running ? "Wi-Fi 抓包中" : "Wi-Fi 已连接") : "Wi-Fi 未连接");
        if (wi.sta_got_ip) {
            snprintf(ipinfo, sizeof(ipinfo), "SSID %.16s IP %s 网关 %s",
                     wi.sta_ssid[0] ? wi.sta_ssid : "-", wi.sta_ip, wi.sta_gw);
        } else {
            snprintf(ipinfo, sizeof(ipinfo), "请先在“设置”中连接 Wi-Fi STA");
        }
        snprintf(stats, sizeof(stats), "包 %" PRIu32 "  字节 %" PRIu32 "  丢弃 %" PRIu32,
                 wifi_sniffer_data_count(), wifi_sniffer_data_bytes(), wifi_sniffer_data_drops());
        if (!wi.sta_got_ip) {
            snprintf(pcap, sizeof(pcap), "抓包: 请先在“设置”连接 Wi-Fi STA");
        } else if (wi.last_err[0]) {
            snprintf(pcap, sizeof(pcap), "抓包: %.60s", wi.last_err);
        } else {
            snprintf(pcap, sizeof(pcap), "%s",
                     running ? "抓包: STA 通信数据包采集中" : "抓包: 已连接，点击“开始”抓包");
        }
        snprintf(chart_title, sizeof(chart_title), "Wi-Fi 协议占比");
        int dn = wifi_sniffer_get_data_pkts(s_wdata_snap, WIFI_MAX_DATA_PKTS);
        for (int i = 0; i < dn; i++) {
            uint8_t fl = s_wdata_snap[i].flags;
            bool any = false;
            if (fl & 0x01) { vals[0]++; any = true; }
            if (fl & 0x02) { vals[1]++; any = true; }
            if (fl & 0x04) { vals[2]++; any = true; }
            if (fl & 0x08) { vals[3]++; any = true; }
            if (fl & 0x10) { vals[4]++; any = true; }
            if (fl & 0x20) { vals[5]++; any = true; }
            if (fl & 0x40) { vals[6]++; any = true; }
            if (!any) vals[7]++;
        }
        snprintf(rec_txt, sizeof(rec_txt), "%s", storage_sd_mounted() ? "导出CSV" : "无SD卡");
        if (!storage_sd_mounted()) { rec_bg = COL_GRAY; rec_bd = COL_GRAY_D; }
    } else if (iface == SNIFFER_IFACE_BLE) {
        ble_info_t bi;
        ble_sniffer_get_info(&bi);
        ble_data_view = (ble_sniffer_data_count() > 0 || bi.gatt_connected);
        running = bi.gatt_connected || bi.running;
        dot_color = bi.gatt_connected ? CLR_GREEN : (bi.running ? CLR_YELLOW : 0x94A3B8);
        if (bi.gatt_connected) {
            snprintf(btn_run_override, sizeof(btn_run_override), "断开");
        }
        snprintf(link, sizeof(link), "%s",
                 bi.gatt_connected ? "GATT 已连接 抓包中" : (bi.running ? "蓝牙扫描中" : "蓝牙就绪"));
        if (bi.gatt_connected) {
            snprintf(ipinfo, sizeof(ipinfo), "GATT 数据 %" PRIu32 " 包（通知/读取）",
                     ble_sniffer_data_count());
        } else {
            snprintf(ipinfo, sizeof(ipinfo), "设备 %" PRIu32 "  广播 %" PRIu32 "  %s",
                     bi.devices_count, bi.adv_total, bi.passive_mode ? "被动" : "主动");
        }
        if (ble_data_view) {
            snprintf(stats, sizeof(stats), "GATT 记录 %" PRIu32 "  设备 %" PRIu32 "  丢包 %" PRIu32,
                     ble_sniffer_data_count(), bi.devices_count, bi.drops);
            snprintf(chart_title, sizeof(chart_title), "GATT 数据统计");
            snprintf(labels[0], sizeof(labels[0]), "通知"); snprintf(labels[1], sizeof(labels[1]), "读取");
            snprintf(labels[2], sizeof(labels[2]), "写入"); snprintf(labels[3], sizeof(labels[3]), "指示");
            for (int i = 4; i < 8; i++) labels[i][0] = 0;
            int bn = ble_sniffer_get_data_pkts(s_bdata_snap, BLE_MAX_DATA_PKTS);
            for (int i = 0; i < bn; i++) {
                if (s_bdata_snap[i].dir <= 3) vals[s_bdata_snap[i].dir]++;
            }
        } else {
            snprintf(stats, sizeof(stats), "广播记录 %" PRIu32 "  设备 %" PRIu32 "  丢包 %" PRIu32,
                     ble_sniffer_capture_count(), bi.devices_count, bi.drops);
            snprintf(chart_title, sizeof(chart_title), "蓝牙统计");
            snprintf(labels[0], sizeof(labels[0]), "设备"); snprintf(labels[1], sizeof(labels[1]), "广播");
            snprintf(labels[2], sizeof(labels[2]), "丢包"); snprintf(labels[3], sizeof(labels[3]), "连接");
            for (int i = 4; i < 8; i++) labels[i][0] = 0;
            vals[0] = bi.devices_count; vals[1] = bi.adv_total; vals[2] = bi.drops; vals[3] = bi.c_adv_ind;
        }
        if (bi.last_err[0]) {
            snprintf(pcap, sizeof(pcap), "抓包: %.60s", bi.last_err);
        } else if (bi.gatt_connected) {
            snprintf(pcap, sizeof(pcap), "抓包: GATT 通知/读取数据采集中");
        } else if (ble_data_view) {
            snprintf(pcap, sizeof(pcap), "抓包: 已断开，保留 GATT 数据");
        } else {
            snprintf(pcap, sizeof(pcap), "%s", bi.running ? "抓包: 扫描中，连接设备后抓 GATT 数据" : "抓包: 空闲");
        }
        snprintf(rec_txt, sizeof(rec_txt), "%s", storage_sd_mounted() ? "导出CSV" : "无SD卡");
        if (!storage_sd_mounted()) { rec_bg = COL_GRAY; rec_bd = COL_GRAY_D; }
    } else {
        usb_info_t ui;
        usb_sniffer_get_info(&ui);
        running = ui.running;
        dot_color = (ui.running || ui.inited) ? CLR_GREEN : 0x94A3B8;
        snprintf(link, sizeof(link), "%s", ui.running ? "USB 抓包中" : "USB 就绪");
        snprintf(ipinfo, sizeof(ipinfo), "设备 %d  USB Host 端点采集", ui.dev_count);
        snprintf(stats, sizeof(stats), "记录 %" PRIu32 "  设备 %d  包 %" PRIu32 "  字节 %" PRIu32,
                 usb_sniffer_capture_count(), ui.dev_count, ui.packets, ui.bytes);
        if (ui.last_err[0]) {
            snprintf(pcap, sizeof(pcap), "抓包: %.60s", ui.last_err);
        } else {
            snprintf(pcap, sizeof(pcap), "%s", ui.running ? "抓包: USB 端点采集" : "抓包: 空闲");
        }
        snprintf(chart_title, sizeof(chart_title), "USB 统计");
        snprintf(labels[0], sizeof(labels[0]), "设备"); snprintf(labels[1], sizeof(labels[1]), "包");
        snprintf(labels[2], sizeof(labels[2]), "KB"); snprintf(labels[3], sizeof(labels[3]), "丢包");
        for (int i = 4; i < 8; i++) labels[i][0] = 0;
        vals[0] = (uint32_t)ui.dev_count; vals[1] = ui.packets; vals[2] = ui.bytes / 1024; vals[3] = ui.drops;
        snprintf(rec_txt, sizeof(rec_txt), "%s", storage_sd_mounted() ? "导出USB" : "无SD卡");
        if (!storage_sd_mounted()) { rec_bg = COL_GRAY; rec_bd = COL_GRAY_D; }
    }

    obj_set_bg_if_changed(s_probe_link_dot, dot_color);
    set_label(s_probe_link_lbl, link);
    set_label(s_probe_ip_lbl, ipinfo);
    btn_set_state(s_probe_run_btn, btn_run_override[0] ? btn_run_override : (running ? "停止" : "开始"),
                  running ? COL_RED : COL_GREEN,
                  running ? COL_RED_D : COL_GREEN_D);
    obj_set_hidden_if_changed(s_probe_spin, !running);
    btn_set_state(s_probe_rec_btn, rec_txt, rec_bg, rec_bd);
    set_label(s_probe_stats_lbl, stats);
    set_label(s_probe_pcap_lbl, pcap);

    static const char *const fl_eth[8] = {"全部", "ARP", "IPv4", "IPv6", "TCP", "UDP", "ICMP", "DNS"};
    static const char *const fl_ble[8] = {"全部", "可连", "无连", "扫描", "有名", "无名", "强信号", "弱信号"};
    static const char *const fl_bledata[8] = {"全部", "通知", "读取", "写入", "指示", "短包", "长包", "其他"};
    static const char *const fl_usb[8] = {"全部", "设备1", "设备2", "设备3", "设备4", "短包", "长包", "其他"};
    const char *const *fl = fl_eth;
    if (iface == SNIFFER_IFACE_BLE) fl = ble_data_view ? fl_bledata : fl_ble;
    else if (iface == SNIFFER_IFACE_USB) fl = fl_usb;
    for (int i = 0; i < ETH_FILTER_COUNT; i++) {
        if (lv_obj_has_flag(s_filter_btn[i], LV_OBJ_FLAG_HIDDEN)) {
            lv_obj_remove_flag(s_filter_btn[i], LV_OBJ_FLAG_HIDDEN);
        }
        set_label(s_filter_lbl[i], fl[i]);
    }
    probe_filter_refresh();

    set_label(s_chart_title, chart_title);
    uint32_t maxv = 1;
    for (int i = 0; i < 8; i++) {
        if (vals[i] > maxv) maxv = vals[i];
    }
    for (int i = 0; i < 8; i++) {
        set_label(s_chart_val[i], labels[i]);
        int h = (int)((uint64_t)vals[i] * 52 / maxv);
        if (vals[i] > 0 && h < 2) h = 2;
        if (lv_obj_get_height(s_chart_fill[i]) != h) {
            lv_obj_set_height(s_chart_fill[i], h);
        }
    }

    probe_list_render();
}

static void update_assets_page(void)
{
    char l1[220];
    char l2[180];
    bool supported = true;
    bool auto_on = false;
    bool auto_supported = false;
    const char *title = "ARP 资产发现";
    const char *scan_txt = "立即扫描";
    uint32_t scan_bg = COL_GREEN, scan_bd = COL_GREEN_D;
    const char *auto_txt = "自动：--";
    uint32_t auto_bg = COL_GRAY, auto_bd = COL_GRAY_D;
    bool spin_on = false;

    if (s_asset_iface == SNIFFER_IFACE_ETH) {
        eth_info_t ei;
        eth_sniffer_get_info(&ei);
        title = s_asset_mode == 0 ? "以太网资产（被动）" : "ARP 资产发现（主动）";
        if (s_asset_mode == 0) {
            scan_txt = ei.running ? "停止监听" : "开始监听";
            scan_bg = ei.running ? COL_RED : COL_GREEN;
            scan_bd = ei.running ? COL_RED_D : COL_GREEN_D;
            spin_on = ei.running;
            snprintf(l1, sizeof(l1), "链路 %s  IP %s  网关 %s  [被动监听%s]",
                     ei.link_up ? "已连接" : "已断开",
                     ei.ip_valid ? ei.ip : "--", ei.ip_valid ? ei.gw : "--",
                     ei.running ? "中" : "关");
            snprintf(l2, sizeof(l2), "主机 %d   告警 %" PRIu32 "   被动学习 ARP 流量",
                     ei.hosts_count, ei.arp_alerts);
        } else {
            auto_supported = true;
            auto_on = ei.arp_running;
            snprintf(l1, sizeof(l1), "链路 %s  IP %s  网关 %s  %s",
                     ei.link_up ? "已连接" : "已断开",
                     ei.ip_valid ? ei.ip : "--", ei.ip_valid ? ei.gw : "--",
                     auto_on ? "[主动ARP监控中]" : "[主动ARP监控关]");
            snprintf(l2, sizeof(l2), "主机 %d   告警 %" PRIu32 "   轮询 %" PRIu32 "%s%s",
                     ei.hosts_count, ei.arp_alerts, ei.sweeps,
                     ei.last_err[0] ? "   " : "", ei.last_err[0] ? ei.last_err : "");
        }
    } else if (s_asset_iface == SNIFFER_IFACE_WIFI) {
        wifi_info_t wi;
        wifi_sniffer_get_info(&wi);
        if (s_asset_mode == 0) {
            title = "Wi-Fi AP 资产（被动）";
            scan_txt = wi.scanning ? "停止监听" : "开始监听";
            scan_bg = wi.scanning ? COL_RED : COL_GREEN;
            scan_bd = wi.scanning ? COL_RED_D : COL_GREEN_D;
            spin_on = wi.scanning;
            snprintf(l1, sizeof(l1), "AP %d  扫描 %" PRIu32 "  信道 %s  发现记录 %" PRIu32,
                     wi.ap_count, wi.scans, wifi_sniffer_channel_str(), wi.sightings);
            snprintf(l2, sizeof(l2), "被动收集附近 Wi-Fi 热点资产%s%s",
                     wi.last_err[0] ? "   " : "", wi.last_err[0] ? wi.last_err : "");
        } else {
            auto_supported = true;
            auto_on = wifi_sniffer_arp_auto();
            int hosts = wifi_sniffer_get_arp_hosts(s_wifi_host_snap, WIFI_MAX_ARP_HOSTS);
            title = "Wi-Fi ARP 资产（主动）";
            snprintf(l1, sizeof(l1), "STA %s  IP %s  网关 %s  %s",
                     wi.sta_got_ip ? "已连接" : "未连接",
                     wi.sta_got_ip ? wi.sta_ip : "--",
                     wi.sta_got_ip ? wi.sta_gw : "--",
                     auto_on ? "[ARP 监控中]" : "[ARP 监控关]");
            snprintf(l2, sizeof(l2), "主机 %d   轮询 %" PRIu32 "%s%s",
                     hosts, wifi_sniffer_arp_sweeps(),
                     wi.last_err[0] ? "   " : "", wi.last_err[0] ? wi.last_err : "");
        }
    } else if (s_asset_iface == SNIFFER_IFACE_BLE) {
        ble_info_t bi;
        ble_sniffer_get_info(&bi);
        title = s_asset_mode == 0 ? "蓝牙资产（被动监听）" : "蓝牙资产（主动扫描）";
        scan_txt = bi.running ? "停止监听" : "开始监听";
        scan_bg = bi.running ? COL_RED : COL_GREEN;
        scan_bd = bi.running ? COL_RED_D : COL_GREEN_D;
        spin_on = bi.running;
        int n = ble_sniffer_get_devices(s_ble_snap, BLE_MAX_DEVS);
        int pub = 0, rnd = 0, named = 0;
        for (int i = 0; i < n; i++) {
            if (s_ble_snap[i].addr_type) rnd++; else pub++;
            if (s_ble_snap[i].name_valid) named++;
        }
        snprintf(l1, sizeof(l1), "设备 %d  广播 %" PRIu32 "  当前模式：%s%s",
                 n, bi.adv_total, s_asset_mode == 0 ? "被动" : "主动",
                 bi.running ? "（扫描中）" : "（停止）");
        snprintf(l2, sizeof(l2), "公共地址 %d  随机地址 %d  有名称 %d%s%s",
                 pub, rnd, named,
                 bi.last_err[0] ? "   " : "", bi.last_err[0] ? bi.last_err : "");
    } else {
        usb_info_t ui;
        usb_sniffer_get_info(&ui);
        title = s_asset_mode == 0 ? "USB 设备资产（被动）" : "USB 设备资产（主动）";
        int n = usb_sniffer_get_devices(s_usb_snap, 8);
        if (s_asset_mode == 0) {
            scan_txt = "刷新设备";
            scan_bg = COL_BLUE;
            scan_bd = COL_BLUE_D;
            spin_on = ui.running;
            snprintf(l1, sizeof(l1), "USB Host %s  已枚举设备 %d  %s",
                     ui.inited ? "已启动" : "未启动", n,
                     ui.running ? "[采集中]" : "[仅枚举]");
            snprintf(l2, sizeof(l2), "被动枚举 USB 设备与接口信息%s%s",
                     ui.last_err[0] ? "   " : "", ui.last_err[0] ? ui.last_err : "");
        } else {
            scan_txt = ui.running ? "停止采集" : "开始采集";
            scan_bg = ui.running ? COL_RED : COL_GREEN;
            scan_bd = ui.running ? COL_RED_D : COL_GREEN_D;
            spin_on = ui.running;
            snprintf(l1, sizeof(l1), "USB Host %s  已枚举设备 %d  %s",
                     ui.inited ? "已启动" : "未启动", n,
                     ui.running ? "[端点采集中]" : "[待命]");
            snprintf(l2, sizeof(l2), "记录 %" PRIu32 "  包 %" PRIu32 "  字节 %" PRIu32 "%s%s",
                     usb_sniffer_capture_count(), ui.packets, ui.bytes,
                     ui.last_err[0] ? "   " : "", ui.last_err[0] ? ui.last_err : "");
        }
    }

    set_label(s_asset_title_lbl, title);
    btn_set_state(s_asset_mode_btn, s_asset_mode == 0 ? "模式：被动" : "模式：主动",
                  s_asset_mode == 0 ? COL_BLUE : 0x0E7490,
                  s_asset_mode == 0 ? COL_BLUE_D : COL_ACCENT);
    set_label(s_asset_info1, l1);
    set_label(s_asset_info2, l2);
    btn_set_state(s_asset_scan_btn, scan_txt, scan_bg, scan_bd);
    if (auto_supported) {
        btn_set_state(s_asset_auto_btn, auto_on ? "自动：开" : "自动：关",
                      auto_on ? 0x0E7490 : COL_BLUE,
                      auto_on ? COL_ACCENT : COL_BLUE_D);
    } else {
        btn_set_state(s_asset_auto_btn, "自动：--", COL_GRAY, COL_GRAY_D);
    }
    obj_set_hidden_if_changed(s_asset_spin, !spin_on);
    if (storage_sd_mounted()) {
        btn_set_state(s_asset_export_btn, "导出CSV", COL_BLUE, COL_BLUE_D);
    } else {
        btn_set_state(s_asset_export_btn, "导出(无SD)", COL_GRAY, COL_GRAY_D);
    }
    assets_list_render();
}

static void update_wireless_page(void)
{
    if (s_wireless_sub == 0) {
        wifi_info_t wi;
        wifi_sniffer_get_info(&wi);
        char st[160];
        snprintf(st, sizeof(st), "AP %d  扫描 %" PRIu32 "  发现 %" PRIu32 "  CH %s%s%s",
                 wi.ap_count, wi.scans, wi.sightings, wifi_sniffer_channel_str(),
                 wi.last_err[0] ? "  " : "",
                 wi.last_err[0] ? wi.last_err : (wi.scanning ? "" : "空闲"));
        set_label(s_wifi_scan_lbl, st);
        btn_set_state(s_wifi_scan_btn, wi.scanning ? "停止扫描" : "开始扫描",
                      wi.scanning ? COL_RED : COL_GREEN,
                      wi.scanning ? COL_RED_D : COL_GREEN_D);
        obj_set_hidden_if_changed(s_wifi_spin, !wi.scanning);
        btn_set_text(s_wifi_mode_btn, wi.scan_active_mode ? "模式：主动" : "模式：被动");

        int n = wifi_sniffer_get_aps(s_ap_snap, WIFI_MAX_APS);
        int open_n = 0, wep_n = 0, wps_n = 0, hid_n = 0, twin_n = 0;
        int ch_cnt[16] = {0};
        char twin_name[24] = "";
        for (int i = 0; i < n; i++) {
            wifi_ap_t *a = &s_ap_snap[i];
            if (a->authmode == 0) open_n++;
            if (a->authmode == 1) wep_n++;
            if (a->wps) wps_n++;
            if (!a->ssid[0]) hid_n++;
            if (a->channel >= 1 && a->channel <= 14) ch_cnt[a->channel]++;
            if (!a->ssid[0]) continue;
            for (int j = i + 1; j < n; j++) {
                wifi_ap_t *b = &s_ap_snap[j];
                if (b->ssid[0] && strcmp(a->ssid, b->ssid) == 0 &&
                        memcmp(a->bssid, b->bssid, 6) != 0 &&
                        (a->authmode != b->authmode || a->pairwise_cipher != b->pairwise_cipher)) {
                    twin_n++;
                    if (!twin_name[0]) {
                        snprintf(twin_name, sizeof(twin_name), "%.20s", a->ssid);
                    }
                }
            }
        }
        int busy_ch = 0, busy_cnt = 0;
        for (int c = 1; c <= 14; c++) {
            if (ch_cnt[c] > busy_cnt) { busy_cnt = ch_cnt[c]; busy_ch = c; }
        }
        char analysis[320];
        snprintf(analysis, sizeof(analysis),
                 "热点 %d  开放 %d  WEP %d  WPS %d  隐藏 %d\n"
                 "疑似同名双BSSID(钓鱼风险) %d 处%s%s\n"
                 "最拥挤信道 CH%d (%d AP) | 仅防御性分析",
                 n, open_n, wep_n, wps_n, hid_n, twin_n,
                 twin_name[0] ? "  例: " : "", twin_name,
                 busy_ch ? busy_ch : 0, busy_cnt);
        set_label(s_wifi_analysis_lbl, analysis);
        wifi_list_render();
    } else {
        ble_info_t bi;
        ble_sniffer_get_info(&bi);
        char st[160];
        snprintf(st, sizeof(st), "设备 %" PRIu32 "  广播 %" PRIu32 "  丢包 %" PRIu32 "  %s%s%s",
                 bi.devices_count, bi.adv_total, bi.drops,
                 bi.passive_mode ? "被动" : "主动",
                 bi.last_err[0] ? "  " : "",
                 bi.last_err[0] ? bi.last_err : (bi.running ? "" : "空闲"));
        set_label(s_ble_scan_lbl, st);
        btn_set_state(s_ble_scan_btn, bi.running ? "停止扫描" : "开始扫描",
                      bi.running ? COL_RED : COL_GREEN,
                      bi.running ? COL_RED_D : COL_GREEN_D);
        obj_set_hidden_if_changed(s_ble_spin, !bi.running);
        btn_set_text(s_ble_mode_btn, bi.passive_mode ? "模式：被动" : "模式：主动");
        int bn = ble_sniffer_get_devices(s_ble_snap, BLE_MAX_DEVS);
        int pub = 0, rnd = 0, named = 0, mfr = 0, beacon = 0, dup = 0;
        for (int i = 0; i < bn; i++) {
            ble_dev_t *d = &s_ble_snap[i];
            if (d->addr_type) rnd++; else pub++;
            if (d->name_valid) named++;
            if (d->mfr_valid) {
                mfr++;
                if (d->mfr_id == 0x004C || d->mfr_id == 0xFEAA) beacon++;
            }
            if (d->name_valid) {
                for (int j = i + 1; j < bn; j++) {
                    if (s_ble_snap[j].name_valid &&
                            strcmp(s_ble_snap[j].name, d->name) == 0 &&
                            memcmp(s_ble_snap[j].addr, d->addr, 6) != 0) {
                        dup++;
                        break;
                    }
                }
            }
        }
        char banalysis[200];
        snprintf(banalysis, sizeof(banalysis),
                 "公共 %d  随机 %d  有名 %d  厂商数据 %d  信标类 %d  同名多地址 %d（防御性分析）",
                 pub, rnd, named, mfr, beacon, dup);
        set_label(s_ble_analysis_lbl, banalysis);
        ble_list_render();
    }
}

static void update_alerts_page(void)
{
    char b[32];
    snprintf(b, sizeof(b), "严重 %d", alerts_count_level(ALERT_CRIT));
    set_label(s_alert_counts[2], b);
    snprintf(b, sizeof(b), "警告 %d", alerts_count_level(ALERT_WARN));
    set_label(s_alert_counts[1], b);
    snprintf(b, sizeof(b), "信息 %d", alerts_count_level(ALERT_INFO));
    set_label(s_alert_counts[0], b);
    netlab_config_t *cfg = config_get();
    set_label(s_alert_enabled_lbl, cfg->alerts_enabled ? "告警：开" : "告警：关");
    if (storage_sd_mounted()) {
        btn_set_state(s_alert_export_btn, "导出CSV", COL_BLUE, COL_BLUE_D);
    } else {
        btn_set_state(s_alert_export_btn, "导出(无SD)", COL_GRAY, COL_GRAY_D);
    }
    alerts_list_render();
}

static void update_settings_page(void)
{
    netlab_config_t *cfg = config_get();
    char buf[160];

    snprintf(buf, sizeof(buf), "%u%%", (unsigned)cfg->brightness);
    set_label(s_set_bright_lbl, buf);

    if (cfg->auto_sleep_s == 0) {
        set_label(s_set_sleep_lbl, "关");
    } else {
        snprintf(buf, sizeof(buf), "%us", (unsigned)cfg->auto_sleep_s);
        set_label(s_set_sleep_lbl, buf);
    }

    char tbuf[32];
    if (time_is_valid()) {
        time_now_str(tbuf, sizeof(tbuf));
    } else {
        time_short_str(tbuf, sizeof(tbuf));
    }
    set_label(s_set_rtc_lbl, tbuf);

    btn_set_state(lv_obj_get_parent(s_set_alerts_lbl), cfg->alerts_enabled ? "开" : "关",
                  cfg->alerts_enabled ? COL_GREEN : COL_GRAY,
                  cfg->alerts_enabled ? COL_GREEN_D : COL_GRAY_D);

    snprintf(buf, sizeof(buf), "SD卡: %s", storage_sd_status());
    set_label(s_set_sd_lbl, buf);
    if (storage_sd_mounted()) {
        btn_set_state(s_set_format_btn, "格式化", COL_RED, COL_RED_D);
        set_label(s_set_sd_hint, "SD 卡就绪。目录: /pcap /csv/assets /csv/alerts /log/system");
    } else {
        btn_set_state(s_set_format_btn, "格式化(无SD)", COL_GRAY, COL_GRAY_D);
        set_label(s_set_sd_hint, "未检测到 SD 卡，插入后点击“刷新”。");
    }

    set_label(s_set_eth_mode_lbl, cfg->eth_use_dhcp ? "以太网：DHCP" : "以太网：静态IP");
    snprintf(buf, sizeof(buf), "IP %s  掩码 %s\n网关 %s", cfg->eth_ip, cfg->eth_mask, cfg->eth_gw);
    set_label(s_set_eth_info_lbl, buf);

    set_label(s_set_wifi_lbl, config_wifi_has() ? cfg->wifi_ssid : "(未设置)");
    set_label(s_set_wifi_pass_lbl, cfg->wifi_pass[0] ? "已保存（隐藏）" : "(空)");
    wifi_info_t wi;
    wifi_sniffer_get_info(&wi);
    if (wi.sta_got_ip) {
        snprintf(buf, sizeof(buf), "状态: 已连接  IP %s  网关 %s  信号 %d dBm",
                 wi.sta_ip, wi.sta_gw, (int)wi.sta_rssi);
    } else {
        snprintf(buf, sizeof(buf), "状态: %.32s", wi.sta_state[0] ? wi.sta_state : "空闲");
    }
    set_label(s_set_wifi_state_lbl, buf);

    btn_set_state(lv_obj_get_parent(s_set_cloud_tog_lbl), cfg->cloud_enabled ? "开" : "关",
                  cfg->cloud_enabled ? COL_GREEN : COL_GRAY,
                  cfg->cloud_enabled ? COL_GREEN_D : COL_GRAY_D);
    set_label(s_set_cloud_host_lbl, cfg->cloud_host);
    snprintf(buf, sizeof(buf), "%u", (unsigned)cfg->cloud_port);
    set_label(s_set_cloud_port_lbl, buf);
    snprintf(buf, sizeof(buf), "%u 秒", (unsigned)cfg->cloud_interval);
    set_label(s_set_cloud_int_lbl, buf);

    cloud_monitor_get_status(&s_cloud_snap);
    if (!cfg->cloud_enabled) {
        set_label(s_set_cloud_online_lbl, "已禁用");
        if (!lv_color_eq(lv_obj_get_style_text_color(s_set_cloud_online_lbl, 0), lv_color_hex(COL_MUTED))) {
            lv_obj_set_style_text_color(s_set_cloud_online_lbl, lv_color_hex(COL_MUTED), 0);
        }
        set_label(s_set_cloud_detail_lbl, "开启后可轮询目标");
        set_label(s_set_cloud_last_lbl, "上次: --");
    } else if (!s_cloud_snap.wifi_ready) {
        set_label(s_set_cloud_online_lbl, "等待 Wi-Fi 获取 IP");
        if (!lv_color_eq(lv_obj_get_style_text_color(s_set_cloud_online_lbl, 0), lv_color_hex(CLR_YELLOW))) {
            lv_obj_set_style_text_color(s_set_cloud_online_lbl, lv_color_hex(CLR_YELLOW), 0);
        }
        set_label(s_set_cloud_detail_lbl, s_cloud_snap.detail);
        set_label(s_set_cloud_last_lbl, "上次: --");
    } else {
        if (s_cloud_snap.online) {
            snprintf(buf, sizeof(buf), "在线  %d ms", s_cloud_snap.latency_ms);
            if (!lv_color_eq(lv_obj_get_style_text_color(s_set_cloud_online_lbl, 0), lv_color_hex(CLR_GREEN))) {
                lv_obj_set_style_text_color(s_set_cloud_online_lbl, lv_color_hex(CLR_GREEN), 0);
            }
        } else {
            snprintf(buf, sizeof(buf), "离线");
            if (!lv_color_eq(lv_obj_get_style_text_color(s_set_cloud_online_lbl, 0), lv_color_hex(CLR_RED))) {
                lv_obj_set_style_text_color(s_set_cloud_online_lbl, lv_color_hex(CLR_RED), 0);
            }
        }
        set_label(s_set_cloud_online_lbl, buf);
        set_label(s_set_cloud_detail_lbl, s_cloud_snap.detail);
        snprintf(buf, sizeof(buf), "上次: %s  检测 %" PRIu32 "  失败 %" PRIu32,
                 s_cloud_snap.last_time[0] ? s_cloud_snap.last_time : "--",
                 s_cloud_snap.checks, s_cloud_snap.fails);
        set_label(s_set_cloud_last_lbl, buf);
    }
}

static void ui_update_tab(void)
{
    for (int i = 0; i < TAB_COUNT; i++) {
        uint32_t col = (i == s_tab) ? COL_ACCENT : COL_MUTED;
        lv_obj_set_style_text_color(s_tab_lbl[i], lv_color_hex(col), 0);
        lv_obj_set_style_bg_color(s_tab_btn[i],
                                  lv_color_hex((i == s_tab) ? 0x15243A : COL_PANEL), 0);
    }
    update_topbar();
}

static void ui_update_page(void)
{
    if (s_tab == TAB_PROBE) {
        update_probe_page();
    } else if (s_tab == TAB_ASSETS) {
        update_assets_page();
    } else if (s_tab == TAB_WIRELESS) {
        update_wireless_page();
    } else if (s_tab == TAB_ALERTS) {
        update_alerts_page();
    } else if (s_tab == TAB_SETTINGS) {
        update_settings_page();
    }
}

static void check_pcap_pending(void)
{
    if (s_pcap_expect < 0) {
        return;
    }
    eth_info_t ei;
    eth_sniffer_get_info(&ei);
    bool rec = ei.pcap_recording;
    if ((int)rec == s_pcap_expect) {
        lv_obj_add_flag(s_busy_overlay, LV_OBJ_FLAG_HIDDEN);
        if (rec) {
            toast("抓包录制已开始");
        } else {
            toast("抓包已保存");
        }
        s_pcap_expect = -1;
    } else if (lv_tick_get() - s_pcap_expect_ms > 3000) {
        lv_obj_add_flag(s_busy_overlay, LV_OBJ_FLAG_HIDDEN);
        toast("抓包失败: %.40s", ei.last_err[0] ? ei.last_err : "SD 错误");
        s_pcap_expect = -1;
    }
}

static void ui_timer_cb(lv_timer_t *t)
{
    (void)t;
    uint32_t now = lv_tick_get();

    /* Async operation completion */
    if (s_op_busy && s_op_done) {
        s_op_busy = false;
        s_op_done = false;
        lv_obj_add_flag(s_busy_overlay, LV_OBJ_FLAG_HIDDEN);
        if (s_op_ok) {
            toast("%s", s_op_msg);
        } else {
            toast("失败: %.60s", s_op_msg);
        }
        if (s_tab == TAB_SETTINGS) {
            update_settings_page();
        }
    }
    check_pcap_pending();

    if ((now - s_last_slow) >= 150) {
        s_last_slow = now;
        ui_update_page();
        if (s_popup_type == POPUP_BLE || s_popup_type == POPUP_AP || s_popup_type == POPUP_HOST) {
            static uint32_t s_last_popup = 0;
            if (now - s_last_popup >= 350) {
                s_last_popup = now;
                ui_popup_refresh();
            }
        }
    }
    if ((now - s_last_sec) >= 1000) {
        s_last_sec = now;
        update_topbar();

        /* Real-time bitrate */
        eth_info_t ei;
        eth_sniffer_get_info(&ei);
        uint32_t t = up_ms();
        if (s_rate_prev_ms != 0 && t > s_rate_prev_ms) {
            uint32_t db = ei.bytes - s_rate_prev_bytes;
            s_rate_bps = (uint32_t)((uint64_t)db * 8 * 1000 / (t - s_rate_prev_ms));
        }
        s_rate_prev_bytes = ei.bytes;
        s_rate_prev_ms = t;

        /* Auto sleep / wake */
        netlab_config_t *cfg = config_get();
        lv_display_t *disp = lv_display_get_default();
        uint32_t inactive = disp ? lv_display_get_inactive_time(disp) : 0;
        if (cfg->auto_sleep_s > 0 && inactive >= (uint32_t)cfg->auto_sleep_s * 1000u) {
            if (!s_sleeping) {
                bsp_display_brightness_set(0);
                s_sleeping = true;
            }
        } else if (s_sleeping) {
            bsp_display_brightness_set(cfg->brightness);
            s_sleeping = false;
        }

    }
    if (s_toast[0] && (int32_t)(now - s_toast_until) < 0) {
        set_label(s_toast_lbl, s_toast);
        lv_obj_remove_flag(s_toast_box, LV_OBJ_FLAG_HIDDEN);
    } else {
        if (s_toast[0]) {
            s_toast[0] = 0;
        }
        lv_obj_add_flag(s_toast_box, LV_OBJ_FLAG_HIDDEN);
    }
}

void ui_init(void)
{
    s_list_line_h = ui_font_16.line_height + LIST_LINE_SPACE;
    s_root = lv_obj_create(NULL);
    lv_obj_set_style_bg_color(s_root, lv_color_hex(COL_BG), 0);
    lv_obj_set_style_bg_opa(s_root, LV_OPA_COVER, 0);
    lv_obj_remove_flag(s_root, LV_OBJ_FLAG_SCROLLABLE);

    create_topbar();
    for (int i = 0; i < TAB_COUNT; i++) {
        s_page[i] = lv_obj_create(s_root);
        lv_obj_set_pos(s_page[i], 0, PAGE_Y);
        lv_obj_set_size(s_page[i], SCREEN_W, PAGE_H);
        lv_obj_set_style_bg_opa(s_page[i], LV_OPA_TRANSP, 0);
        lv_obj_set_style_border_width(s_page[i], 0, 0);
        lv_obj_set_style_pad_all(s_page[i], 0, 0);
        lv_obj_remove_flag(s_page[i], LV_OBJ_FLAG_SCROLLABLE);
        lv_obj_add_flag(s_page[i], LV_OBJ_FLAG_HIDDEN);
    }
    create_page_probe();
    create_page_assets();
    create_page_wireless();
    create_page_alerts();
    create_page_settings();
    create_tabbar();
    wire_tab_buttons();
    create_overlays();

    s_tab = TAB_PROBE;
    lv_obj_remove_flag(s_page[TAB_PROBE], LV_OBJ_FLAG_HIDDEN);
    lv_screen_load(s_root);
    ui_update_tab();
    ui_update_page();

    s_last_slow = lv_tick_get();
    s_last_sec = s_last_slow;
    lv_timer_create(ui_timer_cb, 150, NULL);
    ESP_LOGI(TAG, "竖屏界面初始化完成");
}
