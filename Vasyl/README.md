# Vasyl — ESP32-C3 Wi-Fi Scan & Discovery USB Firmware

ESP-IDF v6.1.1 firmware for ESP32-C3 that exposes a line-oriented USB serial API to `producer_Valentine/mac`:
1. Scans nearby Wi-Fi access points across 2.4 GHz channels (`WIFI_SCAN_TYPE_ACTIVE`, including hidden SSIDs).
2. Performs directed active Wi-Fi discovery (`DISCOVER <BSSID> [CH]`) targeting a selected access point and reports whether the AP responded along with updated RSSI, channel, bandwidth, security mode, country code, and SSID.

## USB Serial Protocol (115200 baud / USB-Serial-JTAG)

### Host -> Vasyl Commands
- `SCAN` — run a full Wi-Fi scan and stream `@{"type":"scan_begin",...}`, `@{"type":"ap",...}`, and `@{"type":"scan_end",...}`.
- `DISCOVER <AA:BB:CC:DD:EE:FF> [channel]` — send active Wi-Fi discovery probe requests targeting `<BSSID>` on `[channel]` (`0` = all channels, `1..14` = specific channel) and return `@{"type":"discover",...}`.
- `PING` — return `@{"type":"pong","sta_mac":"..."}`.

## Build & Flash

```sh
source ~/.espressif/tools/activate_idf_v6.1.1.sh
cd Vasyl
idf.py build
idf.py -p /dev/cu.usbmodem1101 flash
```
