# producer_Valentine (`mac`) — macOS USB CLI

Rust macOS CLI master app for the `Vasyl` ESP32-C3 firmware over USB serial.

## Features
1. Auto-detects `Vasyl` ESP32-C3 (`/dev/cu.usbmodem*`) and requests an AP scan table on connect.
2. Renders a numbered Wi-Fi AP scan table sorted by RSSI.
3. Lets you choose an AP by table row number (`1`, `2`, ...) or BSSID (`select AA:BB:CC:DD:EE:FF [ch]`).
4. Commands `Vasyl` over USB (`DISCOVER <BSSID> <CH>`) to perform active Wi-Fi discovery against the chosen AP and prints the response.

## Run

```sh
cd producer_Valentine/mac
cargo run -- --list-ports
cargo run
```

## Interactive Commands

| Command | Description |
| --- | --- |
| `scan` / `s` | Tell `Vasyl` over USB (`SCAN`) to refresh the AP scan table |
| `table` / `t` | Display the current AP scan table |
| `<num>` or `select <num\|BSSID> [ch]` | Select an AP from the table (e.g. `1`) or by BSSID |
| `discover [N]` / `d [N]` | Tell `Vasyl` over USB (`DISCOVER <BSSID> <CH>`) to send `N` active Wi-Fi discovery request(s) (default `1`) |
| `help` / `h` | Show interactive commands |
| `quit` / `q` | Exit |
