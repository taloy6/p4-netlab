/*
 * P4 NETLAB - 云端监测实现
 * 文件: cloud_monitor.c
 *
 * 通过 STA 网络对目标执行 ICMP/TCP/HTTP 可达性轮询，统计延迟与失败次数并在离线时生成告警。
 */

#include "cloud_monitor.h"
#include "config.h"
#include "alerts.h"
#include "wifi_sniffer.h"
#include "net_utils.h"
#include "time_utils.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/time.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "lwip/sockets.h"
#include "lwip/inet.h"
#include "lwip/netdb.h"

static const char *TAG = "cloud_monitor";

static cloud_status_t s_status;
static SemaphoreHandle_t s_mutex = NULL;
static volatile bool s_force = false;
static bool s_alerted_down = false;
static bool s_was_online = false;
static bool s_started = false;

static uint16_t icmp_checksum(const uint8_t *data, int len)
{
    uint32_t sum = 0;
    while (len > 1) {
        sum += ((uint16_t)data[0] << 8) | data[1];
        data += 2;
        len -= 2;
    }
    if (len == 1) {
        sum += ((uint16_t)data[0] << 8);
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return (uint16_t)(~sum);
}

static bool resolve_host(const char *host, struct sockaddr_in *out)
{
    memset(out, 0, sizeof(*out));
    out->sin_family = AF_INET;
    uint8_t ip[4];
    if (net_parse_ipv4(host, ip)) {
        memcpy(&out->sin_addr.s_addr, ip, 4);
        return true;
    }
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    int rc = getaddrinfo(host, NULL, &hints, &res);
    if (rc != 0 || res == NULL) {
        return false;
    }
    memcpy(out, res->ai_addr, sizeof(struct sockaddr_in));
    freeaddrinfo(res);
    return true;
}

static int icmp_ping(const struct sockaddr_in *dst, int *out_ms)
{
    *out_ms = -1;
    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (sock < 0) {
        return 0;
    }
    struct timeval tv = {.tv_sec = 1, .tv_usec = 0};
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    uint8_t pkt[64];
    memset(pkt, 0, sizeof(pkt));
    const int pkt_len = 40;
    static uint16_t seq = 0;
    seq++;
    uint16_t id = (uint16_t)(esp_timer_get_time() & 0xFFFF);
    pkt[0] = 8; /* echo request */
    pkt[1] = 0;
    pkt[2] = 0;
    pkt[3] = 0;
    pkt[4] = (uint8_t)(id >> 8);
    pkt[5] = (uint8_t)(id & 0xFF);
    pkt[6] = (uint8_t)(seq >> 8);
    pkt[7] = (uint8_t)(seq & 0xFF);
    for (int i = 8; i < pkt_len; i++) {
        pkt[i] = (uint8_t)i;
    }
    uint16_t csum = icmp_checksum(pkt, pkt_len);
    pkt[2] = (uint8_t)(csum >> 8);
    pkt[3] = (uint8_t)(csum & 0xFF);

    int64_t t0 = esp_timer_get_time();
    if (sendto(sock, pkt, pkt_len, 0, (const struct sockaddr *)dst, sizeof(*dst)) < 0) {
        close(sock);
        return 0;
    }
    uint8_t rx[128];
    int n = recvfrom(sock, rx, sizeof(rx), 0, NULL, NULL);
    int64_t t1 = esp_timer_get_time();
    close(sock);
    if (n < 8) {
        return 0;
    }
    /* Raw socket may or may not include the IP header */
    int off = 0;
    if ((rx[0] >> 4) == 4) {
        off = (rx[0] & 0x0F) * 4;
        if (n < off + 8) {
            return 0;
        }
    }
    if (rx[off] != 0) { /* echo reply */
        return 0;
    }
    uint16_t rid = (uint16_t)((rx[off + 4] << 8) | rx[off + 5]);
    if (rid != id) {
        return 0;
    }
    *out_ms = (int)((t1 - t0) / 1000);
    return 1;
}

static int tcp_check(const struct sockaddr_in *dst, uint16_t port, int *out_ms, int *http_code,
                     const char *host)
{
    *out_ms = -1;
    *http_code = 0;
    int sock = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    if (sock < 0) {
        return 0;
    }
    int flags = fcntl(sock, F_GETFL, 0);
    fcntl(sock, F_SETFL, flags | O_NONBLOCK);
    struct sockaddr_in addr = *dst;
    addr.sin_port = htons(port);
    int64_t t0 = esp_timer_get_time();
    int rc = connect(sock, (struct sockaddr *)&addr, sizeof(addr));
    if (rc < 0 && errno != EINPROGRESS) {
        close(sock);
        return 0;
    }
    if (rc != 0) {
        fd_set wfds, efds;
        FD_ZERO(&wfds);
        FD_ZERO(&efds);
        FD_SET(sock, &wfds);
        FD_SET(sock, &efds);
        struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
        rc = select(sock + 1, NULL, &wfds, &efds, &tv);
        if (rc <= 0) {
            close(sock);
            return 0;
        }
        int so_err = 0;
        socklen_t l = sizeof(so_err);
        getsockopt(sock, SOL_SOCKET, SO_ERROR, &so_err, &l);
        if (so_err != 0) {
            close(sock);
            return 0;
        }
    }
    int64_t t1 = esp_timer_get_time();
    *out_ms = (int)((t1 - t0) / 1000);

    int ok = 1;
    if (port == 80 || port == 8080) {
        /* Restore blocking mode so the receive timeout applies to the HTTP response */
        fcntl(sock, F_SETFL, flags);
        char req[192];
        int n = snprintf(req, sizeof(req),
                         "GET / HTTP/1.0\r\nHost: %s\r\nUser-Agent: P4NETLAB\r\nConnection: close\r\n\r\n",
                         host);
        send(sock, req, n, 0);
        struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        char resp[128];
        int r = recv(sock, resp, sizeof(resp) - 1, 0);
        if (r > 0) {
            resp[r] = 0;
            if (strncmp(resp, "HTTP/", 5) == 0) {
                char *sp = strchr(resp, ' ');
                if (sp) {
                    *http_code = atoi(sp + 1);
                }
            }
        }
    }
    close(sock);
    return ok;
}

static void cloud_check(void)
{
    netlab_config_t *cfg = config_get();
    char host[64];
    uint16_t port = cfg->cloud_port;
    snprintf(host, sizeof(host), "%.63s", cfg->cloud_host);
    uint32_t checks = s_status.checks + 1;
    uint32_t fails = s_status.fails;

    bool ping_ok = false, tcp_ok = false;
    int ping_ms = -1, tcp_ms = -1, http_code = 0;
    struct sockaddr_in dst;
    bool resolved = resolve_host(host, &dst);
    if (resolved) {
        ping_ok = icmp_ping(&dst, &ping_ms) != 0;
        tcp_ok = tcp_check(&dst, port, &tcp_ms, &http_code, host) != 0;
    }
    bool online = ping_ok || tcp_ok;
    int latency = -1;
    if (ping_ok) {
        latency = ping_ms;
    } else if (tcp_ok) {
        latency = tcp_ms;
    }
    if (!online) {
        fails++;
    }
    char detail[96];
    if (!resolved) {
        snprintf(detail, sizeof(detail), "域名/地址解析失败: %.32s", host);
    } else {
        char pbuf[24], tbuf[24], hbuf[24];
        if (ping_ok) {
            snprintf(pbuf, sizeof(pbuf), "ICMP %dms", ping_ms);
        } else {
            snprintf(pbuf, sizeof(pbuf), "ICMP 超时");
        }
        if (tcp_ok) {
            snprintf(tbuf, sizeof(tbuf), "TCP%u 正常", (unsigned)port);
        } else {
            snprintf(tbuf, sizeof(tbuf), "TCP%u 失败", (unsigned)port);
        }
        if (http_code > 0) {
            snprintf(hbuf, sizeof(hbuf), "HTTP %d", http_code);
        } else {
            hbuf[0] = 0;
        }
        snprintf(detail, sizeof(detail), "%s | %s%s%s", pbuf, tbuf,
                 hbuf[0] ? " | " : "", hbuf);
    }
    char now_str[24];
    time_now_str(now_str, sizeof(now_str));

    if (s_mutex) {
        xSemaphoreTake(s_mutex, portMAX_DELAY);
    }
    s_status.enabled = true;
    s_status.wifi_ready = true;
    s_status.online = online;
    s_status.ping_ok = ping_ok;
    s_status.tcp_ok = tcp_ok;
    s_status.http_code = http_code;
    s_status.latency_ms = latency;
    s_status.port = port;
    snprintf(s_status.host, sizeof(s_status.host), "%s", host);
    snprintf(s_status.detail, sizeof(s_status.detail), "%s", detail);
    snprintf(s_status.last_time, sizeof(s_status.last_time), "%s", now_str);
    s_status.checks = checks;
    s_status.fails = fails;
    if (s_mutex) {
        xSemaphoreGive(s_mutex);
    }

    if (!online) {
        if (s_was_online || !s_alerted_down) {
            alerts_push(ALERT_CRIT, "云端", "服务器 %s:%u 不可达 (%.40s)",
                        host, (unsigned)port, detail);
            s_alerted_down = true;
        }
    } else if (s_alerted_down) {
        alerts_push(ALERT_INFO, "云端", "服务器 %s:%u 已恢复 (%d ms)",
                    host, (unsigned)port, latency);
        s_alerted_down = false;
    }
    s_was_online = online;
    ESP_LOGI(TAG, "cloud check %s:%u online=%d detail=%s", host, (unsigned)port, online, detail);
}

static void cloud_task(void *arg)
{
    (void)arg;
    uint32_t last_check_ms = 0;
    bool was_enabled = false;
    while (1) {
        vTaskDelay(pdMS_TO_TICKS(500));
        netlab_config_t *cfg = config_get();
        if (!cfg->cloud_enabled) {
            if (s_mutex) {
                xSemaphoreTake(s_mutex, portMAX_DELAY);
            }
            s_status.enabled = false;
            if (s_mutex) {
                xSemaphoreGive(s_mutex);
            }
            was_enabled = false;
            s_alerted_down = false;
            continue;
        }
        if (!was_enabled) {
            was_enabled = true;
            last_check_ms = 0;
            s_alerted_down = false;
        }
        wifi_info_t wi;
        wifi_sniffer_get_info(&wi);
        if (!wi.sta_got_ip) {
            if (s_mutex) {
                xSemaphoreTake(s_mutex, portMAX_DELAY);
            }
            s_status.enabled = true;
            s_status.wifi_ready = false;
            s_status.online = false;
            snprintf(s_status.detail, sizeof(s_status.detail), "Wi-Fi 未连接");
            if (s_mutex) {
                xSemaphoreGive(s_mutex);
            }
            continue;
        }
        uint32_t now = (uint32_t)(esp_timer_get_time() / 1000);
        uint32_t interval_ms = (uint32_t)cfg->cloud_interval * 1000u;
        if (interval_ms < 5000) {
            interval_ms = 5000;
        }
        if (s_force || last_check_ms == 0 || (now - last_check_ms) >= interval_ms) {
            s_force = false;
            last_check_ms = now;
            cloud_check();
        }
    }
}

void cloud_monitor_prepare(void)
{
    if (s_mutex == NULL) {
        s_mutex = xSemaphoreCreateMutex();
        configASSERT(s_mutex != NULL);
    }
    if (!s_started) {
        netlab_config_t *cfg = config_get();
        memset(&s_status, 0, sizeof(s_status));
        s_status.enabled = cfg->cloud_enabled;
        snprintf(s_status.detail, sizeof(s_status.detail), "空闲");
        s_started = true;
        xTaskCreatePinnedToCore(cloud_task, "cloud_mon", 4096, NULL, 3, NULL, 0);
    }
}

void cloud_monitor_get_status(cloud_status_t *st)
{
    if (st == NULL) {
        return;
    }
    if (s_mutex) {
        xSemaphoreTake(s_mutex, portMAX_DELAY);
    }
    *st = s_status;
    if (s_mutex) {
        xSemaphoreGive(s_mutex);
    }
}

void cloud_monitor_trigger(void)
{
    s_force = true;
}
