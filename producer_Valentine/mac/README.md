# `snoop_mac` — macOS USB Serial Master CLI (`producer_Valentine/mac`)

macOS Rust CLI application that connects to the ESP32-C3 Wi-Fi scanner over USB serial (`/dev/cu.usbmodem*` or `/dev/cu.usbserial*`), parses live scan output (Table, CSV, or JSONL), manages filtering/throttling/export on the Mac side, and supports USB master actions (`reset-board`, `send`).

## Build & Run

```bash
cd producer_Valentine/mac
cargo build --release
```

### Quick Examples

```bash
# List detected USB serial ports (Espressif ports are scored highest)
cargo run -- --list-ports

# Auto-detect ESP32-C3 USB port and stream interactively
cargo run

# One-shot flags: filter specific MAC prefixes, min RSSI, channel, and log to CSV
cargo run -- --filter-mac AA:BB:CC --filter-mac A4:CF:12 --min-rssi -70 -c 6 -o scans.csv

# Output JSONL for piping into jq / scripts (disable interactive stdin)
cargo run -- -f json --no-interactive --filter-mac AA:BB:CC
```

## Runtime Interactive Commands

While streaming, type any command and press `Enter`:

- `help` — list all runtime commands
- `status` — show USB connection, scan/record counters, and active filters
- `list [N]` — show aggregated unique BSSIDs sorted by strongest RSSI (min/max/last RSSI, seen count, SSID)
- `history [N]` — reprint the last `N` matched AP records
- `filter mac <AA:BB:CC>` — allow only matching MAC/BSSID prefix or full MAC
- `filter deny-mac <AA:BB:CC>` — exclude matching MAC/BSSID
- `filter ssid <text>` — allow only SSIDs containing `<text>` (case-insensitive)
- `filter ch <1..14|all>` — filter by Wi-Fi channel(s)
- `filter rssi <-70|none>` — filter by minimum RSSI (dBm)
- `filter auth <WPA3|OPEN|none>` — filter by authentication mode
- `filter hidden <show|hide>` — include or exclude hidden networks
- `filter show` / `filter clear` — view or reset all filters
- `interval <sec>` — throttle displayed scan cycles on host (`0` = show every scan)
- `format <table|csv|json>` — switch live output format on the fly
- `pause` / `resume` — pause or resume capture
- `export <file.csv|file.jsonl>` — export buffered history to disk
- `reset-board` — reset ESP32-C3 over USB DTR/RTS
- `send <raw>` — send a raw command line over USB serial to ESP32-C3
- `quit` — exit
