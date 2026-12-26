/*
 * P4 NETLAB - 存储服务接口
 * 文件: storage.h
 *
 * 声明 SD 卡挂载/刷新/格式化、目录创建、按子目录保存文件、日志与目录预览接口。
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

void storage_prepare(void);
esp_err_t storage_sd_mount(void);
void storage_sd_refresh(void);
bool storage_sd_mounted(void);
const char *storage_sd_status(void);
esp_err_t storage_sd_format(void);
void storage_ensure_dirs(void);

FILE *storage_open_in(const char *subdir, const char *prefix, const char *ext,
                      char *path, size_t path_sz);
bool storage_save_in(const char *subdir, const char *prefix, const char *ext,
                     const char *data, size_t len, char *path, size_t path_sz);
void storage_build_dir_preview(char *buf, size_t sz);
void storage_log(const char *fmt, ...);

#ifdef __cplusplus
}
#endif
