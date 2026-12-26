/*
 * P4 NETLAB - 存储服务实现
 * 文件: storage.c
 *
 * 管理 SD 卡电源与 FATFS 挂载/重挂/格式化，创建 /pcap、/csv、/log 目录，提供带时间戳的文件写入、系统日志与目录预览。
 */

#include "storage.h"

#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include <sys/unistd.h>
#include <sys/stat.h>
#include <dirent.h>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "esp_log.h"
#include "esp_vfs_fat.h"
#include "driver/sdmmc_host.h"
#include "sdmmc_cmd.h"
#include "sd_pwr_ctrl_by_on_chip_ldo.h"
#include "bsp/esp32_p4_function_ev_board.h"
#include "time_utils.h"

static const char *TAG = "storage";

#define SD_LDO_CHANNEL 4

static sdmmc_card_t *s_card = NULL;
static sd_pwr_ctrl_handle_t s_pwr = NULL;
static bool s_mounted = false;
static char s_status[72] = "未检测";
static SemaphoreHandle_t s_mutex = NULL;

void storage_prepare(void)
{
    if (s_mutex == NULL) {
        s_mutex = xSemaphoreCreateMutex();
        configASSERT(s_mutex != NULL);
    }
}

static void lock(void)
{
    if (s_mutex) {
        xSemaphoreTake(s_mutex, portMAX_DELAY);
    }
}

static void unlock(void)
{
    if (s_mutex) {
        xSemaphoreGive(s_mutex);
    }
}

void storage_ensure_dirs(void)
{
    if (!s_mounted) {
        return;
    }
    mkdir(BSP_SD_MOUNT_POINT "/pcap", 0775);
    mkdir(BSP_SD_MOUNT_POINT "/csv", 0775);
    mkdir(BSP_SD_MOUNT_POINT "/csv/assets", 0775);
    mkdir(BSP_SD_MOUNT_POINT "/csv/alerts", 0775);
    mkdir(BSP_SD_MOUNT_POINT "/log", 0775);
    mkdir(BSP_SD_MOUNT_POINT "/log/system", 0775);
}

static esp_err_t mount_locked(void)
{
    if (s_mounted) {
        return ESP_OK;
    }
    if (s_pwr == NULL) {
        sd_pwr_ctrl_ldo_config_t ldo_config = {
            .ldo_chan_id = SD_LDO_CHANNEL,
        };
        esp_err_t e = sd_pwr_ctrl_new_on_chip_ldo(&ldo_config, &s_pwr);
        if (e != ESP_OK) {
            snprintf(s_status, sizeof(s_status), "LDO 初始化失败 (%s)", esp_err_to_name(e));
            return e;
        }
    }

    sdmmc_host_t host = {0};
    bsp_sdcard_get_sdmmc_host(SDMMC_HOST_SLOT_0, &host);
    host.pwr_ctrl_handle = s_pwr;
    sdmmc_slot_config_t slot = {0};
    bsp_sdcard_sdmmc_get_slot(SDMMC_HOST_SLOT_0, &slot);
    esp_vfs_fat_sdmmc_mount_config_t mcfg = {
        .format_if_mount_failed = false,
        .max_files = 8,
        .allocation_unit_size = 64 * 1024,
    };
    esp_err_t err = esp_vfs_fat_sdmmc_mount(BSP_SD_MOUNT_POINT, &host, &slot, &mcfg, &s_card);
    if (err != ESP_OK) {
        s_card = NULL;
        if (s_pwr) {
            sd_pwr_ctrl_del_on_chip_ldo(s_pwr);
            s_pwr = NULL;
        }
        snprintf(s_status, sizeof(s_status), "未检测到 SD 卡 (%s)", esp_err_to_name(err));
        ESP_LOGW(TAG, "SD mount failed: %s", esp_err_to_name(err));
        return err;
    }
    s_mounted = true;
    snprintf(s_status, sizeof(s_status), "已挂载 %.8s", s_card ? s_card->cid.name : "SD");
    ESP_LOGI(TAG, "SD mounted: %s", s_status);
    storage_ensure_dirs();
    return ESP_OK;
}

esp_err_t storage_sd_mount(void)
{
    storage_prepare();
    lock();
    esp_err_t err = mount_locked();
    unlock();
    return err;
}

void storage_sd_refresh(void)
{
    storage_prepare();
    lock();
    if (s_mounted) {
        s_mounted = false;
        if (s_card) {
            esp_vfs_fat_sdcard_unmount(BSP_SD_MOUNT_POINT, s_card);
            s_card = NULL;
        }
        if (s_pwr) {
            sd_pwr_ctrl_del_on_chip_ldo(s_pwr);
            s_pwr = NULL;
        }
    }
    mount_locked();
    unlock();
}

bool storage_sd_mounted(void)
{
    return s_mounted;
}

const char *storage_sd_status(void)
{
    return s_status;
}

esp_err_t storage_sd_format(void)
{
    storage_prepare();
    lock();
    esp_err_t err = ESP_ERR_INVALID_STATE;
    if (!s_mounted) {
        err = mount_locked();
    }
    if (s_mounted && s_card) {
        ESP_LOGW(TAG, "Formatting SD card...");
        err = esp_vfs_fat_sdcard_format(BSP_SD_MOUNT_POINT, s_card);
        if (err == ESP_OK) {
            storage_ensure_dirs();
            snprintf(s_status, sizeof(s_status), "已挂载(已格式化)");
        } else {
            snprintf(s_status, sizeof(s_status), "格式化失败 (%s)", esp_err_to_name(err));
        }
    }
    unlock();
    return err;
}

FILE *storage_open_in(const char *subdir, const char *prefix, const char *ext,
                      char *path, size_t path_sz)
{
    if (storage_sd_mount() != ESP_OK) {
        return NULL;
    }
    char ts[24];
    time_file_str(ts, sizeof(ts));
    char p[96];
    for (int i = 0; i < 100; i++) {
        if (i == 0) {
            snprintf(p, sizeof(p), "%s/%s/%s_%s.%s", BSP_SD_MOUNT_POINT, subdir, prefix, ts, ext);
        } else {
            snprintf(p, sizeof(p), "%s/%s/%s_%s_%d.%s", BSP_SD_MOUNT_POINT, subdir, prefix, ts, i, ext);
        }
        FILE *check = fopen(p, "rb");
        if (check != NULL) {
            fclose(check);
            continue;
        }
        FILE *fp = fopen(p, "wb");
        if (fp != NULL) {
            if (path && path_sz > 0) {
                snprintf(path, path_sz, "%s", p);
            }
            return fp;
        }
        break;
    }
    return NULL;
}

bool storage_save_in(const char *subdir, const char *prefix, const char *ext,
                     const char *data, size_t len, char *path, size_t path_sz)
{
    FILE *fp = storage_open_in(subdir, prefix, ext, path, path_sz);
    if (fp == NULL) {
        return false;
    }
    bool ok = (len == 0) || (fwrite(data, 1, len, fp) == len);
    fclose(fp);
    return ok;
}

static void append_file_list(char *buf, size_t sz, int *len, const char *subdir)
{
    char dirpath[64];
    snprintf(dirpath, sizeof(dirpath), "%s/%s", BSP_SD_MOUNT_POINT, subdir);
    DIR *d = opendir(dirpath);
    if (d == NULL) {
        return;
    }
    struct dirent *ent;
    int shown = 0;
    while ((ent = readdir(d)) != NULL && shown < 12) {
        if (ent->d_name[0] == '.') {
            continue;
        }
        char full[320];
        snprintf(full, sizeof(full), "%.63s/%.255s", dirpath, ent->d_name);
        struct stat st;
        long size = 0;
        if (stat(full, &st) == 0) {
            size = (long)st.st_size;
        }
        if (*len < (int)sz - 1) {
            int n = snprintf(buf + *len, sz - (size_t)*len, " /%s/%.32s  (%ld B)\n",
                             subdir, ent->d_name, size);
            if (n > 0 && (size_t)n < sz - (size_t)*len) {
                *len += n;
            }
        }
        shown++;
    }
    closedir(d);
    if (shown == 0 && *len < (int)sz - 1) {
        int n = snprintf(buf + *len, sz - (size_t)*len, " /%s/  (空)\n", subdir);
        if (n > 0 && (size_t)n < sz - (size_t)*len) {
            *len += n;
        }
    }
}

void storage_build_dir_preview(char *buf, size_t sz)
{
    if (buf == NULL || sz == 0) {
        return;
    }
    if (!storage_sd_mounted()) {
        snprintf(buf, sz, "SD 卡未挂载。\n%s\n", s_status);
        return;
    }
    int len = snprintf(buf, sz, "SD 卡文件\n");
    static const char *dirs[] = {"pcap", "csv/assets", "csv/alerts", "log/system"};
    for (int i = 0; i < 4; i++) {
        append_file_list(buf, sz, &len, dirs[i]);
    }
}

void storage_log(const char *fmt, ...)
{
    if (!s_mounted) {
        return;
    }
    char msg[192];
    va_list args;
    va_start(args, fmt);
    vsnprintf(msg, sizeof(msg), fmt, args);
    va_end(args);
    char ts[24];
    time_now_str(ts, sizeof(ts));
    FILE *fp = fopen(BSP_SD_MOUNT_POINT "/log/system/netlab.log", "a");
    if (fp) {
        fprintf(fp, "[%s] %s\n", ts, msg);
        fclose(fp);
    }
}
