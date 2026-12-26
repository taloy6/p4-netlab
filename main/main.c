/*
 * P4 NETLAB - 应用入口
 * 文件: main.c
 *
 * 初始化 NVS / 配置 / 时间与网络事件循环，启动显示、PPA 旋转、LVGL 界面，并创建以太网与无线/SD 后台初始化任务。
 */

#include <stdio.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_err.h"
#include "esp_event.h"
#include "esp_log.h"
#include "nvs_flash.h"
#include "lvgl.h"
#include "esp_netif.h"
#include "bsp/esp32_p4_function_ev_board.h"
#include "sniffer_common.h"
#include "eth_sniffer.h"
#include "wifi_sniffer.h"
#include "ble_sniffer.h"
#include "config.h"
#include "alerts.h"
#include "storage.h"
#include "time_utils.h"
#include "cloud_monitor.h"
#include "ui.h"

static const char *TAG = "p4_netlab";

static void nvs_init(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
}

static void eth_boot_task(void *arg)
{
    (void)arg;
    esp_err_t err = eth_sniffer_init();
    if (err == ESP_OK) {
        netlab_config_t *cfg = config_get();
        eth_sniffer_apply_net_config(cfg->eth_use_dhcp != 0, cfg->eth_ip, cfg->eth_mask, cfg->eth_gw);
    }
    ESP_LOGI(TAG, "Ethernet init: %s", esp_err_to_name(err));
    vTaskDelete(NULL);
}

static void radio_boot_task(void *arg)
{
    (void)arg;
    esp_err_t e1 = wifi_sniffer_preinit();
    esp_err_t e2 = ble_sniffer_preinit();
    ESP_LOGI(TAG, "Radio init: wifi %s, ble %s", esp_err_to_name(e1), esp_err_to_name(e2));
    if (storage_sd_mount() == ESP_OK) {
        storage_log("system boot: P4 NETLAB started");
    }
    vTaskDelete(NULL);
}

void app_main(void)
{
    nvs_init();
    time_utils_prepare();
    config_prepare();

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    sniffer_common_init();
    eth_sniffer_prepare();
    wifi_sniffer_prepare();
    ble_sniffer_prepare();
    alerts_prepare();
    storage_prepare();
    cloud_monitor_prepare();

    /* Keep serial log quiet while the Wi-Fi scanner is running */
    esp_log_level_set("rpc_req", ESP_LOG_WARN);
    esp_log_level_set("RPC_WRAP", ESP_LOG_WARN);
    esp_log_level_set("transport", ESP_LOG_WARN);

    bsp_display_cfg_t disp_cfg = {
        .lvgl_port_cfg = {
            .task_priority = 5,
            .task_stack = 10000,
            .task_affinity = -1,
            .task_max_sleep_ms = 500,
            .task_stack_caps = MALLOC_CAP_INTERNAL | MALLOC_CAP_DEFAULT,
            .timer_period_ms = 5,
        },
        .buffer_size = 600 * 24,
        .double_buffer = 0,
        .hw_cfg = {
            .hdmi_resolution = BSP_HDMI_RES_NONE,
            .dsi_bus = {
                .phy_clk_src = 0,
                .lane_bit_rate_mbps = BSP_LCD_MIPI_DSI_LANE_BITRATE_MBPS,
            },
        },
        .flags = {
            .buff_dma = true,
            .buff_spiram = false,
            .sw_rotate = true,
        },
    };
    lv_display_t *disp = bsp_display_start_with_config(&disp_cfg);
    if (disp == NULL) {
        ESP_LOGE(TAG, "Display init failed");
        return;
    }
    /* Portrait handheld layout: logical canvas 600x1024 */
    if (bsp_display_lock(0)) {
        bsp_display_rotate(disp, LV_DISPLAY_ROTATION_90);
        bsp_display_unlock();
    }
    bsp_display_brightness_set(config_get()->brightness);

    if (bsp_display_lock(0)) {
        ui_init();
        lv_indev_t *indev = bsp_display_get_input_dev();
        if (indev) {
            lv_indev_set_scroll_limit(indev, 6);
            lv_indev_set_scroll_throw(indev, 8);
        }
        bsp_display_unlock();
    }

    ESP_LOGI(TAG, "ESP32-P4 portable network security probe ready");

    xTaskCreatePinnedToCore(eth_boot_task, "eth_boot", 5120, NULL, 3, NULL, 1);
    xTaskCreatePinnedToCore(radio_boot_task, "radio_boot", 5120, NULL, 3, NULL, 0);

    while (1) {
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
}
