# AGENT.md
> Project: ESP32-P4 Portable Network Security Probe
> Role: Agent Development Specification
> Purpose: Guide AI agent to refactor UI, interaction, page flow, while reusing existing underlying parsing / capture logic.
> Hardware: ESP32-P4 + C6 (Wi‑Fi / BLE) + Touch Screen + Optional SD Card
> Boundary: No general SDR, no SubGhz, no built-in attack auto-execution. Passive monitoring only by default.

## 1. Background & Current Defects
The existing firmware implements Ethernet sniffing, ARP host table, protocol statistics, Wi‑Fi scan, BLE scan.
But it has critical usability problems:
- Landscape layout, crowded information, hard to read on handheld device
- No soft input keyboard, cannot input Wi‑Fi SSID / password / static IP / server address
- Industrial-style button layout, inconsistent with mobile App intuition
- Function modules are isolated, jump logic is messy
- Missing unified alert center, persistent configuration, friendly export progress hint
- No dedicated cloud server monitoring panel

Target: Convert to **vertical portrait layout, Android App-style interaction**. Touch-first, tab navigation, popups, list scroll, soft keyboard.

## 2. Hardware Capability & Constraints
| Component | Responsibility | Hard Limit |
|---|---|---|
| ESP32-P4 | Ethernet capture, packet parsing, ARP logic, screen rendering, storage | No built-in RF transceiver |
| C6 | Wi‑Fi STA / AP / scan, BLE scan & GATT | Only Wi‑Fi + BLE; no SubGhz |
| Touch LCD | Main UI, portrait mode | Rotate canvas, all UI reflow vertically |
| SD Card | Optional storage | PCAP, CSV, alert logs, export; disable all save functions when absent |
| Physical Keys | Auxiliary only | Return / confirm, not the primary input |

Rules:
- Do NOT implement automatic ARP spoof, deauth, handshake attack by default
- Any active sending function must require explicit user confirmation, and add warning text in UI
- All radio functions are limited to passive discovery or legal connection

## 3. Global UI & Interaction Specification
### 3.1 Layout Rule
- Portrait mode fixed, vertical flow
- Bottom fixed tab bar for primary navigation (5 tabs)
- Card-based component, dark theme for handheld field usage
- Color mapping:
  - Green: Normal / Online
  - Blue: Info event
  - Yellow: Warning
  - Red: Critical alert
- Font hierarchy: Title > Content > Minor hint text
- Loading animation for blocking operations: scan, save PCAP, export CSV
- Disabled button grayed out with text hint when condition unsatisfied (e.g. no SD card)

### 3.2 Touch Interaction
- Tap: Enter detail, toggle switch, confirm button
- Vertical scroll: long list (packet list, host list, Wi‑Fi / BLE device list)
- Popup modal: detail view, soft keyboard, confirm dialog
- Popup close: cross icon at top-right or cancel button
- Physical return key: close popup first, then back to previous page

### 3.3 Built-in Soft Keyboard
- Popup triggered when text input required
- Support alphanumeric + symbols for Wi‑Fi password, static IP, server host
- Input validation: IP format check
- Save config to flash after confirmation, auto-close keyboard

## 4. Tab Page Definition
Tab order fixed at bottom: `Probe | Assets | Wireless | Alerts | Settings`

### 4.1 Tab 1: Probe (Ethernet Sniff)
- Top status card: Link status, capture toggle, total frames, drop count, real-time bitrate
- Packet list: one packet per line, time + protocol + short summary
- Filter: All / ARP / IPv4 / IPv6 / TCP / UDP / ICMP / DNS
- Tap one packet → popup full decoded frame detail
- Actions: Start / Stop capture, clear log, save PCAP
- Small compact vertical protocol proportion chart

### 4.2 Tab 2: Assets (ARP Host Table)
- List card: IP, MAC, OUI vendor, last seen time, hit count
- Auto mark: gateway, new host, potential IP conflict
- Tap host → popup related recent packet history
- Actions: manual ARP scan, clear table, export asset CSV
- Auto push event to alert tab on gateway MAC change / IP conflict

### 4.3 Tab 3: Wireless (Wi‑Fi + BLE)
Two sub-tabs inside this page: Wi‑Fi, BLE
- Wi‑Fi:
  - Scan list: SSID, BSSID, channel, RSSI, encryption
  - Tap AP → detail popup, connect button triggers soft keyboard for password
  - Connection status card: STA IP, gateway, RSSI
  - No automatic deauth or attack frames
- BLE:
  - Scan list: device name, MAC, RSSI, service UUID
  - Tap device → GATT connect, browse services & characteristics inside popup
  - Favorite list for frequently used BLE devices

### 4.4 Tab 4: Alerts
- Event stream sorted descending by timestamp
- Level tag: Info / Warning / Critical
- Each record: time stamp, source module, description
- Actions: clear all alerts, export alert log
- Alert trigger list:
  - New host discovered
  - Gateway MAC changed
  - IP conflict detected
  - Cloud server unreachable
  - Ethernet link up / down

### 4.5 Tab 5: Settings
- System: screen brightness, auto sleep, RTC time
- Storage: SD card detection, format, file directory preview
- Network: Ethernet static IP config, Wi‑Fi saved STA configuration
- Optional feature toggle: Cloud server monitor
- About: firmware version, hardware intro, safety disclaimer

## 5. Optional Submodule: Cloud Server Monitor
Controlled by switch in Settings page.
- Function: Periodic polling via C6 Wi‑Fi
- Detection method: ICMP ping, TCP port check, simple HTTP health API
- Result display: independent small status card, latency, online status
- Unreachable → generate critical alert to alert list
- No server push required; polling is default implementation

## 6. Data Persistence & Storage Specification
1. Flash persistent config:
   - Saved Wi‑Fi STA info
   - Ethernet static IP
   - Alert enable switch
   - Cloud monitor target & interval
   - UI preference
2. SD card directory structure (only if SD exists):
   - `/pcap/` : capture pcap files, filename with timestamp
   - `/csv/assets/` : ARP asset export
   - `/csv/alerts/` : alert history export
   - `/log/system/` : runtime log
3. All export actions check SD existence first; fail gracefully without crash.

## 7. Reuse Existing Backend Logic
Do NOT rewrite these underlying modules, only replace UI rendering layer:
- Ethernet hardware混杂 capture and frame parser
- ARP resolver, host table maintenance, conflict & gateway anomaly detection
- Layer 2 / Layer 4 protocol statistics counter
- C6 Wi‑Fi scan, BLE scan, GATT stack
- Original PCAP writer and CSV export function

## 8. Test Checklist for Agent
After implementation, verify all items:
- Portrait layout, no overflow UI on all pages
- Soft keyboard complete flow: input → validate → save
- Scrollable list, popup open/close stable
- Graceful handling: cable unplug, Wi‑Fi disconnect, SD card removed
- Alert trigger pipeline works
- Capture + UI refresh run concurrently without heavy lag
- All disabled functions are properly hidden or grayed out

## 9. Safety & Ethics Disclaimer
This device is designed for passive network inspection and defensive learning.
- No attack function enabled by default
- All active packet sending features must carry explicit warning and user confirmation
- User must only test on networks owned by themselves or isolated lab environments
- Prohibited on public or third-party private LAN.

## 10. Deliverable Requirement for Agent
Output: Full firmware UI & interaction implementation, retain all original capture logic, match the above specification.
If partial implementation is made, output a progress summary + remaining todo list.