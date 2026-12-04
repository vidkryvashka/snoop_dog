# ESP32-C3 Wi-Fi Scanner Firmware (`Vasyl`)

Autonomous ESP-IDF (v6.1.1) firmware for **ESP32-C3** that periodically scans surrounding 2.4 GHz Wi-Fi access points, stores full scan history in a RAM ring buffer, and automatically prints all gathered information over serial with no user commands required.

## Captured Access Point Information

Every detected access point in each scan cycle is stored in RAM and printed with:

- **Sequence ID & Scan ID** — monotonic entry number and scan cycle counter
- **Timestamp** — uptime in seconds / milliseconds when the scan finished
- **BSSID (MAC address)** — `XX:XX:XX:XX:XX:XX`
- **SSID** — network name (hidden networks are captured too and shown as `<hidden>` with flag `HID`)
- **RSSI** — signal power in dBm
- **Channel & Bandwidth** — primary channel (`1..14`) and width (`20`, `40+`, `40-`)
- **Security** — auth mode (`OPEN`, `WEP`, `WPA-PSK`, `WPA2-PSK`, `WPA/WPA2`, `WPA3-SAE`, `WPA2/WPA3`, `WPA2-ENT`, `OWE`, `DPP`, etc.), pairwise cipher, and group cipher
- **PHY & Capabilities** — `802.11b/g/n/ax/lr`, `WPS`, `FTMr`/`FTMi`, `DPP`, `HID`
- **Country Code** — 2-letter ISO code when advertised by the AP
- **RAM Buffer & Memory Summary** — stored/capacity records, unique BSSIDs, RSSI min/max, and free heap

## Build, Flash, and Monitor

```bash
source ~/.espressif/tools/activate_idf_v6.1.1.sh
cd Vasyl
idf.py build
idf.py -p /dev/cu.usbmodem* flash monitor
```

## Configuration (`idf.py menuconfig`)

Under **Wi-Fi Scanner Configuration**:
- `SCANNER_RING_BUFFER_CAPACITY` — RAM ring buffer capacity (default: `1024` entries, ~64 KB RAM)
- `SCANNER_INTERVAL_SEC` — delay between scans in seconds (default: `10`)
- `SCANNER_MAX_AP_PER_SCAN` — max APs fetched per scan (default: `64`)
- `SCANNER_PASSIVE_MODE` — passive vs active scan (default: `n` / active)
- `SCANNER_OUTPUT_FORMAT` — `Human-readable table` (default), `CSV`, or `JSON Lines (JSONL)`
