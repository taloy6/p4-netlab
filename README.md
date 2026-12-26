# P4 NETLAB

基于 **ESP32-P4 + ESP32-C6（ESP-Hosted）** 的便携式网络抓包与安全分析设备。使用 1024×600 MIPI-DSI 触摸屏，界面旋转为 600×1024 竖屏，支持以太网 / Wi-Fi / 蓝牙 / USB 抓包、资产发现、无线安全分析、告警中心、云端监测、SD 卡导出与中文触屏输入。

> 仅用于自有或已获授权的网络进行合法的安全测试、教学与防御性分析。项目不包含解除认证、钓鱼 AP、蓝牙攻击、ARP 投毒等主动攻击功能。

## 功能概览

### 1. 探测（抓包）
顶部左上角下拉栏可切换抓包接口：

| 接口 | 抓取内容 | 说明 |
|---|---|---|
| 以太网 | 原始二层帧（EMAC 混杂模式） | ARP / IPv4 / IPv6 / TCP / UDP / ICMP / DNS 过滤、协议占比图、帧详情、Hex、PCAP 录制、实时速率 |
| Wi-Fi | 已连接 STA 的通信数据包（RX/TX） | 通过 lwIP `netif->input` / `linkoutput` 钩子抓取本机 STA 的 ARP/IPv4/IPv6/TCP/UDP/ICMP/DNS 通信包；需先在“设置”中连接 Wi-Fi；支持协议过滤、Hex 详情、CSV 导出 |
| 蓝牙 | 广播扫描 + 连接后的 GATT 数据 | 未连接时扫描广播并显示记录，点击设备建立 GATT 连接；连接后自动发现服务/特征、订阅通知并读取可读特征，抓取通知/读取/写入/指示数据载荷（Hex、过滤、详情、CSV） |
| USB | USB Host 端点 IN 传输数据 | 自动枚举设备并认领 HID / CDC / ACM / Vendor 接口，捕获中断/批量 IN 传输，显示设备、端点、长度与 Hex，支持过滤与 CSV 导出 |

选中的接口同时更新链路状态、统计、协议/类型图表、过滤列与抓包列表。

> 受 ESP32-C6 ESP-Hosted 固件限制：Wi-Fi 不支持原始 802.11 混杂/监听模式，只能抓取本机 STA 连接收发方向的数据包；蓝牙只能抓取连接后的 GATT 通信数据与广播扫描结果，不支持空口原始 BLE PHY 帧监听。

### 2. 资产
顶部下拉栏选择接口，右上角切换 **被动 / 主动** 模式：

- **以太网**：被动 ARP 监听 / 主动 ARP 扫描与自动轮询；主机列表、网关/冲突/新主机标记、主机详情与包历史、CSV 导出。
- **Wi-Fi**：被动收集 AP 资产 / 主动使用 STA lwIP ARP 表进行 ARP 扫描；AP 或 ARP 主机详情、CSV 导出。
- **蓝牙**：被动监听（Passive Scan）/ 主动扫描（Active Scan）；设备资产列表、点击查看详情并可在主动模式下进行 GATT 探测。
- **USB**：被动枚举刷新 / 主动端点采集；USB 设备列表与 CSV 导出。

### 3. 无线分析
- **Wi-Fi**：AP 主/被动信道扫描、清空列表、AP 详情；防御性安全分析：开放 / WEP / WPS / 隐藏热点统计、相同 SSID 不同 BSSID 且安全配置不同的疑似钓鱼热点提示、最拥挤信道。
- **蓝牙**：BLE 广播扫描（主/被动模式切换）、设备详情、收藏、GATT 服务/特征浏览；防御性分析：公共/随机地址、有名称设备、厂商数据、Beacon 类设备、同名多地址异常统计。
- **Wi-Fi STA 连接**：统一放在“设置”页，支持编辑 SSID、编辑密码、连接、断开、忘记及实时 STA 状态显示。

### 4. 告警 / 设置 / 其他
- 告警中心：分级告警（严重/警告/信息）、清空、CSV 导出。
- 云端监测：ICMP / TCP 端口 / HTTP 可达性轮询与离线告警。
- 设置：屏幕亮度、自动息屏、RTC 时间、告警开关、SD 卡挂载/格式化/文件浏览、静态 IP / DHCP、Wi-Fi 连接、云端目标/端口/间隔。
- 存储：SD 卡自动创建 `/pcap`、`/csv/assets`、`/csv/alerts`、`/log/system`；无卡时禁用保存并提示。
- 显示：PPA 硬件旋转 + DMA2D 加速、LVGL 9、单 DMA 内部绘制缓冲、竖屏 600×1024；中文字体由 Noto Sans Mono（ASCII + 引号）与 Droid Sans Fallback（中文）合并生成，16px 内含 GB2312 全集，14/20/24px 含全部界面用字。
- 输入：点击输入框在底部弹出虚拟键盘（字母/数字/符号），支持密码掩码、输入校验与多步链式输入。

## 硬件要求

- **ESP32-P4 Function EV Board**（ESP32-P4 rev v1.3，16MB Flash，32MB PSRAM）
- EK79007 1024×600 MIPI-DSI 屏 + GT911 电容触摸
- 板载 ESP32-C6，预刷 ESP-Hosted slave 固件（开发环境实测 v0.0.6，SDIO 连接）
- 可选：microSD 卡（用于 PCAP / CSV / 日志）
- USB 数据线连接板载 USB-Serial/JTAG（默认 `/dev/ttyACM0`）

## 目录结构

```
.
├── CMakeLists.txt              # 顶层 ESP-IDF 工程
├── partitions.csv              # NVS / phy / 4MB factory 分区
├── sdkconfig                   # 工程配置（PPA、DMA2D、LVGL、组件等）
├── dependencies.lock
├── doc/
│   └── AGENT.md                # 原始产品/UI 需求规格
└── main/
    ├── CMakeLists.txt          # main 组件源文件注册与头文件搜索路径
    ├── idf_component.yml       # BSP / ESP-Hosted 组件依赖
    ├── main.c                  # 启动、显示/旋转/PPA 配置、后台初始化
    ├── ui/
    │   ├── ui.c / ui.h         # 竖屏中文 UI、页面/弹窗/键盘/下拉栏/定时刷新
    │   └── fonts/
    │       └── ui_font_14/16/20/24.c  # 生成的中文点阵字体（含 ASCII）
    ├── capture/
    │   ├── sniffer_common.c/.h # 公共命令/事件队列、接口状态汇总
    │   ├── eth_sniffer.c/.h    # 以太网 EMAC 抓包、ARP、PCAP、协议解析
    │   ├── wifi_sniffer.c/.h   # Wi-Fi 扫描、STA 连接、lwIP 数据抓包、ARP
    │   ├── ble_sniffer.c/.h    # BLE 广播扫描、GATT 浏览/数据抓包
    │   └── usb_sniffer.c/.h    # USB Host 枚举、端点捕获
    ├── services/
    │   ├── config.c/.h         # NVS 配置（网络、Wi-Fi、云端、BLE 收藏等）
    │   ├── storage.c/.h        # SD 卡挂载/格式化/导入导出/日志
    │   ├── alerts.c/.h         # 告警环形缓冲与 CSV
    │   └── cloud_monitor.c/.h  # ICMP/TCP/HTTP 云监测
    └── utils/
        ├── net_utils.c/.h      # IPv4 / 主机名校验与格式化
        ├── time_utils.c/.h     # RTC/运行时间
        └── oui.c/.h            # MAC OUI 厂商查询
```

`main/` 下所有源文件、头文件、构建脚本和依赖清单开头均带有模块职责注释；各模块通过 `INCLUDE_DIRS` 保持扁平 `#include "xxx.h"` 引用方式。

## 开发环境与构建

- ESP-IDF **v6.1.1**（`/home/ysp/esp/esp-idf` 为当前开发环境路径）
- 目标芯片：`esp32p4`
- 主要组件（由 `main/idf_component.yml` 自动拉取）：
  - `espressif/esp32_p4_function_ev_board`
  - `espressif/esp_hosted`（`>=2.13.1,<3.0.0`）

```bash
# 加载 ESP-IDF 环境
source $IDF_PATH/export.sh

# 配置目标（首次）
idf.py set-target esp32p4

# 构建
idf.py build

# 烧录并查看串口日志（按实际串口修改）
idf.py -p /dev/ttyACM0 flash monitor
```

首次构建会由组件管理器下载 `managed_components/` 依赖；仓库不提交 `build/`、`managed_components/` 等生成目录。

固件大小约 2.8MB，适配 `partitions.csv` 中 4MB `factory` 分区。

## 使用流程

1. 上电进入竖屏界面，默认探测页为 `以太网抓包`。
2. **抓 Wi-Fi 数据包**：进入“设置”→ 网络与 Wi-Fi 连接 → 编辑 SSID/密码 → 点击“连接”，等待状态显示已连接并获取 IP；回到“探测”，左上角下拉选择 `Wi-Fi 抓包` → 点击“开始”，即开始抓取该 STA 的收发通信数据包。
3. **抓蓝牙数据**：探测页选择 `蓝牙抓包` → 点击“开始”扫描广播 → 点击列表中的 BLE 设备建立 GATT 连接 → 自动发现服务/特征并订阅/读取数据，列表切换显示 GATT 数据包；按钮变为“断开”。
4. **抓 USB 数据**：探测页选择 `USB 抓包`，插入 USB 设备后点击“开始”，列出并采集 IN 端点传输。
5. **抓以太网**：探测页选择 `以太网抓包`，配置网口（设置中可切换 DHCP/静态 IP），点击“开始”，可用过滤列筛选协议，点击帧查看详情，SD 卡就绪时可保存 PCAP。
6. **资产发现**：进入“资产”，选择接口并切换“被动/主动”，使用“立即扫描/开始监听/刷新设备”进行资产收集与 CSV 导出。
7. **无线分析**：进入“无线”，Wi-Fi 页可扫描 AP 并查看防御性安全分析；蓝牙页可扫描 BLE 并分析设备与 GATT。

## 安全与已知限制

- 仅进行被动/授权主动探测（ARP 扫描、端口/TCP 测试、GATT 读取等），**不实现**去认证攻击、钓鱼 AP/Evil Twin、BLE 攻击、ARP 欺骗/投毒等攻击能力。
- ESP-Hosted 固件不开放 Wi-Fi 混杂模式与原始帧注入；Wi-Fi 抓包为本机 STA 数据面抓包，不会捕获空口上其他客户端帧；蓝牙抓包为广播扫描 + 已连接 GATT 数据，不是原始 PHY 嗅探。
- USB 抓包仅覆盖已认领接口（HID/CDC/ACM/Vendor 类）的 IN 中断/批量端点，不覆盖控制传输与等时传输。
- 虚拟键盘仅支持 ASCII 字母/数字/符号，不含中文输入法（SSID/密码/IP/主机名均为 ASCII 场景）。
- SD 卡相关导出需插入 FAT32 SD 卡；无卡时界面禁用并提示。
- 中文固件字体已预生成并随仓库提交，正常构建无需本机安装字体；如需重新生成，需要 `lv_font_conv` 及 `NotoSansMono-Regular.ttf`、`DroidSansFallbackFull.ttf`。

## 许可与声明

本项目用于课程设计、教学与授权网络安全测试。使用者应遵守当地法律法规，仅在自己拥有或获得明确授权的网络/设备上使用；因不当使用造成的后果由使用者自行承担。
