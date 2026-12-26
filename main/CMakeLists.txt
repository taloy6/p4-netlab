# P4 NETLAB - main 组件构建脚本
# 按 ui / capture / services / utils 模块组织源文件，并添加对应头文件搜索路径。
idf_component_register(
    SRCS "main.c"
         "ui/ui.c"
         "ui/fonts/ui_font_14.c"
         "ui/fonts/ui_font_16.c"
         "ui/fonts/ui_font_20.c"
         "ui/fonts/ui_font_24.c"
         "capture/sniffer_common.c"
         "capture/eth_sniffer.c"
         "capture/wifi_sniffer.c"
         "capture/ble_sniffer.c"
         "capture/usb_sniffer.c"
         "services/storage.c"
         "services/config.c"
         "services/alerts.c"
         "services/cloud_monitor.c"
         "utils/net_utils.c"
         "utils/time_utils.c"
         "utils/oui.c"
    INCLUDE_DIRS "." "ui" "capture" "services" "utils"
    REQUIRES esp_eth esp_wifi esp_event esp_netif nvs_flash bt usb esp_hosted lwip
)
