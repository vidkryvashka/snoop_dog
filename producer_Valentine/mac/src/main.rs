mod filter;
mod parser;
mod serial_io;

use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{self, BufRead, BufWriter, Write};
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use clap::{Parser, ValueEnum};

use crate::filter::FilterRules;
use crate::parser::{ApRecord, ParsedLine, parse_serial_line};
use crate::serial_io::{SerialEvent, UsbMasterHandle, list_candidate_ports, spawn_serial_reader};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Table,
    Csv,
    Json,
}

#[derive(Parser, Debug)]
#[command(
    name = "snoop_mac",
    about = "macOS USB serial master CLI for ESP32-C3 Wi-Fi scanner"
)]
struct Cli {
    /// Serial device path (e.g. /dev/cu.usbmodem1101). Auto-detected if omitted.
    #[arg(short, long)]
    port: Option<String>,

    /// Serial baud rate
    #[arg(short, long, default_value_t = 115_200)]
    baud: u32,

    /// List available USB serial ports and exit
    #[arg(long)]
    list_ports: bool,

    /// Read input lines from stdin instead of USB serial (for offline logs / testing)
    #[arg(long)]
    stdin: bool,

    /// Disable interactive stdin command reader while monitoring USB serial
    #[arg(long)]
    no_interactive: bool,

    /// Allow only matching MAC/BSSID prefixes or full MACs (repeatable, e.g. --filter-mac AA:BB:CC)
    #[arg(short = 'm', long = "filter-mac")]
    filter_mac: Vec<String>,

    /// Exclude matching MAC/BSSID prefixes or full MACs (repeatable)
    #[arg(long = "deny-mac")]
    deny_mac: Vec<String>,

    /// Allow only SSIDs containing substring (case-insensitive, repeatable)
    #[arg(short = 's', long = "filter-ssid")]
    filter_ssid: Vec<String>,

    /// Allow only specific Wi-Fi channel(s) (repeatable, e.g. -c 1 -c 6)
    #[arg(short = 'c', long = "channel")]
    channels: Vec<u8>,

    /// Minimum RSSI in dBm (e.g. --min-rssi -70)
    #[arg(long)]
    min_rssi: Option<i32>,

    /// Exclude hidden SSIDs
    #[arg(long)]
    no_hidden: bool,

    /// Minimum seconds between emitted scan cycles on host side (0 = emit every cycle)
    #[arg(long, default_value_t = 0)]
    interval: u64,

    /// Output format
    #[arg(short = 'f', long, value_enum, default_value_t = OutputFormat::Table)]
    format: OutputFormat,

    /// Maximum matched AP records retained in host history buffer
    #[arg(long, default_value_t = 10_000)]
    max_history: usize,

    /// Show unparsed/raw serial lines from the board
    #[arg(long)]
    show_raw: bool,

    /// Append matched AP records continuously to a CSV or JSONL file
    #[arg(short = 'o', long)]
    output: Option<PathBuf>,
}

struct BssidAggregate {
    bssid: String,
    last_ssid: String,
    channel: u8,
    auth: String,
    seen_count: u64,
    last_rssi: i32,
    min_rssi: i32,
    max_rssi: i32,
    last_scan: u32,
}

struct AppState {
    filters: FilterRules,
    format: OutputFormat,
    paused: bool,
    show_raw: bool,
    host_interval_sec: u64,
    last_emitted_scan: Option<(u32, Instant)>,
    suppressed_scan_id: Option<u32>,
    max_history: usize,
    history: VecDeque<ApRecord>,
    by_bssid: HashMap<String, BssidAggregate>,
    total_received: u64,
    total_matched: u64,
    scans_seen: u64,
    connected_port: Option<String>,
    csv_header_printed: bool,
    log_file: Option<(PathBuf, BufWriter<File>, bool)>,
}

enum LoopEvent {
    Serial(SerialEvent),
    UserCmd(String),
    StdinClosed,
}

impl AppState {
    fn new(cli: &Cli) -> Result<Self, String> {
        let mut filters = FilterRules {
            channels: cli.channels.clone(),
            min_rssi: cli.min_rssi,
            exclude_hidden: cli.no_hidden,
            ..Default::default()
        };
        for m in &cli.filter_mac {
            filters.add_allow_mac(m)?;
        }
        for m in &cli.deny_mac {
            filters.add_deny_mac(m)?;
        }
        for s in &cli.filter_ssid {
            filters.add_allow_ssid(s);
        }

        let log_file = if let Some(ref path) = cli.output {
            let is_json = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("json") || e.eq_ignore_ascii_case("jsonl"));
            let file = File::create(path)
                .map_err(|e| format!("Cannot create output file {}: {e}", path.display()))?;
            let mut writer = BufWriter::new(file);
            if !is_json {
                writeln!(
                    writer,
                    "seq,scan,ts_ms,bssid,rssi,channel,bandwidth,auth,pairwise,group,country,flags,ssid"
                )
                .map_err(|e| format!("Failed writing header: {e}"))?;
            }
            Some((path.clone(), writer, is_json))
        } else {
            None
        };

        Ok(Self {
            filters,
            format: cli.format,
            paused: false,
            show_raw: cli.show_raw,
            host_interval_sec: cli.interval,
            last_emitted_scan: None,
            suppressed_scan_id: None,
            max_history: cli.max_history.max(64),
            history: VecDeque::new(),
            by_bssid: HashMap::new(),
            total_received: 0,
            total_matched: 0,
            scans_seen: 0,
            connected_port: None,
            csv_header_printed: false,
            log_file,
        })
    }

    fn should_throttle_scan(&mut self, scan_id: u32) -> bool {
        if self.host_interval_sec == 0 {
            return false;
        }
        if self.suppressed_scan_id == Some(scan_id) {
            return true;
        }
        if let Some((last_id, last_inst)) = self.last_emitted_scan {
            if last_id == scan_id {
                return false;
            }
            if last_inst.elapsed() < Duration::from_secs(self.host_interval_sec) {
                self.suppressed_scan_id = Some(scan_id);
                return true;
            }
        }
        self.last_emitted_scan = Some((scan_id, Instant::now()));
        false
    }

    fn handle_serial_line(&mut self, raw_line: &str) {
        match parse_serial_line(raw_line) {
            ParsedLine::HeaderOrDivider => {}
            ParsedLine::Banner(b) => {
                self.scans_seen += 1;
                if self.paused || self.should_throttle_scan(b.scan_id) {
                    return;
                }
                if self.format == OutputFormat::Table {
                    println!(
                        "\n--- Scan #{} (board found {}, {} ms) | filters: {} ---",
                        b.scan_id,
                        b.found,
                        b.duration_ms,
                        self.filters.summary()
                    );
                    print_table_header();
                }
            }
            ParsedLine::Ap(ap) => {
                self.total_received += 1;
                if self.paused || self.should_throttle_scan(ap.scan) {
                    return;
                }
                if !self.filters.matches(&ap) {
                    return;
                }

                self.total_matched += 1;
                self.record_ap(&ap);
                self.print_ap(&ap);
                self.write_ap_to_file(&ap);
            }
            ParsedLine::Other(text) => {
                if self.show_raw && !self.paused {
                    eprintln!("[board] {text}");
                }
            }
        }
    }

    fn record_ap(&mut self, ap: &ApRecord) {
        if self.history.len() >= self.max_history {
            self.history.pop_front();
        }
        self.history.push_back(ap.clone());

        self.by_bssid
            .entry(ap.bssid.clone())
            .and_modify(|agg| {
                agg.seen_count += 1;
                agg.last_rssi = ap.rssi;
                agg.min_rssi = agg.min_rssi.min(ap.rssi);
                agg.max_rssi = agg.max_rssi.max(ap.rssi);
                agg.channel = ap.channel;
                agg.auth.clone_from(&ap.auth);
                agg.last_scan = ap.scan;
                if !ap.ssid.is_empty() {
                    agg.last_ssid.clone_from(&ap.ssid);
                }
            })
            .or_insert_with(|| BssidAggregate {
                bssid: ap.bssid.clone(),
                last_ssid: ap.ssid.clone(),
                channel: ap.channel,
                auth: ap.auth.clone(),
                seen_count: 1,
                last_rssi: ap.rssi,
                min_rssi: ap.rssi,
                max_rssi: ap.rssi,
                last_scan: ap.scan,
            });
    }

    fn print_ap(&mut self, ap: &ApRecord) {
        match self.format {
            OutputFormat::Table => print_ap_table_row(ap),
            OutputFormat::Csv => {
                if !self.csv_header_printed {
                    println!(
                        "seq,scan,ts_ms,bssid,rssi,channel,bandwidth,auth,pairwise,group,country,flags,ssid"
                    );
                    self.csv_header_printed = true;
                }
                println!("{}", format_csv_row(ap));
            }
            OutputFormat::Json => {
                if let Ok(js) = serde_json::to_string(ap) {
                    println!("{js}");
                }
            }
        }
    }

    fn write_ap_to_file(&mut self, ap: &ApRecord) {
        let Some((_, ref mut writer, is_json)) = self.log_file else {
            return;
        };
        let res = if is_json {
            serde_json::to_string(ap)
                .map_err(io::Error::other)
                .and_then(|s| writeln!(writer, "{s}"))
        } else {
            writeln!(writer, "{}", format_csv_row(ap))
        };
        if let Err(e) = res.and_then(|_| writer.flush()) {
            eprintln!("[error] Failed writing log file: {e}");
        }
    }

    fn export_history(&self, path: &PathBuf) -> Result<usize, String> {
        let is_json = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json") || e.eq_ignore_ascii_case("jsonl"));
        let file =
            File::create(path).map_err(|e| format!("Cannot create {}: {e}", path.display()))?;
        let mut w = BufWriter::new(file);
        if !is_json {
            writeln!(
                w,
                "seq,scan,ts_ms,bssid,rssi,channel,bandwidth,auth,pairwise,group,country,flags,ssid"
            )
            .map_err(|e| e.to_string())?;
        }
        for ap in &self.history {
            if is_json {
                let s = serde_json::to_string(ap).map_err(|e| e.to_string())?;
                writeln!(w, "{s}").map_err(|e| e.to_string())?;
            } else {
                writeln!(w, "{}", format_csv_row(ap)).map_err(|e| e.to_string())?;
            }
        }
        w.flush().map_err(|e| e.to_string())?;
        Ok(self.history.len())
    }
}

fn print_table_header() {
    println!(
        "{:<5} {:<5} {:>8} {:<17} {:>5} {:>3} {:<3} {:<10} {:<2} {:<16} {}",
        "SEQ", "SCAN", "TIME(s)", "BSSID", "RSSI", "CH", "BW", "AUTH", "CC", "FLAGS", "SSID"
    );
}

fn print_ap_table_row(ap: &ApRecord) {
    let ssid_disp = if ap.ssid.is_empty() {
        "<hidden>"
    } else {
        ap.ssid.as_str()
    };
    println!(
        "{:<5} {:<5} {:>5}.{:02} {:<17} {:>5} {:>3} {:<3} {:<10} {:<2} {:<16} {}",
        ap.seq,
        ap.scan,
        ap.ts_ms / 1000,
        (ap.ts_ms % 1000) / 10,
        ap.bssid,
        ap.rssi,
        ap.channel,
        ap.bandwidth,
        ap.auth,
        ap.country,
        ap.flags,
        ssid_disp
    );
}

fn format_csv_row(ap: &ApRecord) -> String {
    let escaped_ssid = ap.ssid.replace('"', "\"\"");
    let escaped_flags = ap.flags.replace('"', "\"\"");
    format!(
        "{},{},{},{},{},{},{},{},{},{},{},\"{}\",\"{}\"",
        ap.seq,
        ap.scan,
        ap.ts_ms,
        ap.bssid,
        ap.rssi,
        ap.channel,
        ap.bandwidth,
        ap.auth,
        ap.pairwise,
        ap.group,
        ap.country,
        escaped_flags,
        escaped_ssid
    )
}

fn print_interactive_help() {
    eprintln!(
        "\nInteractive commands (type and press Enter while streaming):
  help                              Show this command reference
  status                            Show USB port, counts, and active filters
  list [N]                          Show unique BSSIDs seen (sorted by strongest RSSI, default top 25)
  history [N]                       Re-print last N matched records (default 20)
  filter show                       Show current filter rules
  filter clear                      Reset all filters (show all APs)
  filter mac <HEX_OR_MAC>           Add allowed MAC/BSSID prefix or full MAC (e.g. AA:BB:CC)
  filter deny-mac <HEX_OR_MAC>      Exclude MAC/BSSID prefix or full MAC
  filter ssid <TEXT>                Add case-insensitive SSID filter
  filter ch <1..14|all>             Filter by channel (or `all` to clear channel filter)
  filter rssi <-dBm|none>           Set minimum RSSI threshold (e.g. `filter rssi -70`)
  filter auth <TEXT|none>           Filter by auth mode (e.g. `OPEN`, `WPA3`, or `none`)
  filter hidden <show|hide>         Include or exclude hidden SSIDs
  interval <SEC>                    Host-side minimum seconds between displayed scans (0 = every scan)
  format <table|csv|json>           Switch live display format
  raw <on|off>                      Toggle printing unparsed board lines
  pause | resume                    Pause or resume live display/capture
  clear                             Clear stored host history & BSSID table
  export <PATH.csv|PATH.jsonl>      Save stored history to CSV or JSONL file
  send <RAW_CMD>                    Send a raw command line to ESP32-C3 over USB serial
  reset-board                       Reset ESP32-C3 via USB DTR/RTS pulse
  quit | exit                       Exit program\n"
    );
}

fn handle_user_command(
    line: &str,
    state: &mut AppState,
    usb: Option<&UsbMasterHandle>,
) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return true;
    }

    let mut parts = trimmed.split_whitespace();
    let cmd = parts.next().unwrap_or("");

    match cmd {
        "help" | "?" => print_interactive_help(),
        "quit" | "exit" | "q" => return false,
        "pause" => {
            state.paused = true;
            eprintln!("[host] Capture paused. Type `resume` to continue.");
        }
        "resume" => {
            state.paused = false;
            eprintln!("[host] Capture resumed.");
        }
        "clear" => {
            state.history.clear();
            state.by_bssid.clear();
            state.total_matched = 0;
            eprintln!("[host] Cleared host history and BSSID summary table.");
        }
        "status" | "stats" => {
            eprintln!(
                "[status] port={} | state={} | scans={} | rx_aps={} | matched={} | stored={}/{} | unique_bssids={} | host_interval={}s | filters=[{}]",
                state.connected_port.as_deref().unwrap_or("disconnected"),
                if state.paused { "PAUSED" } else { "LIVE" },
                state.scans_seen,
                state.total_received,
                state.total_matched,
                state.history.len(),
                state.max_history,
                state.by_bssid.len(),
                state.host_interval_sec,
                state.filters.summary()
            );
        }
        "list" => {
            let limit: usize = parts.next().and_then(|s| s.parse().ok()).unwrap_or(25);
            let mut items: Vec<&BssidAggregate> = state.by_bssid.values().collect();
            items.sort_by(|a, b| b.last_rssi.cmp(&a.last_rssi));
            eprintln!(
                "{:<17} {:>5} {:>11} {:>3} {:<10} {:>6} {:>5} {}",
                "BSSID", "LAST", "MIN..MAX", "CH", "AUTH", "SEEN", "SCAN", "SSID"
            );
            for item in items.into_iter().take(limit) {
                let ssid = if item.last_ssid.is_empty() {
                    "<hidden>"
                } else {
                    item.last_ssid.as_str()
                };
                eprintln!(
                    "{:<17} {:>5} {:>4}..{:<5} {:>3} {:<10} {:>6} {:>5} {}",
                    item.bssid,
                    item.last_rssi,
                    item.min_rssi,
                    item.max_rssi,
                    item.channel,
                    item.auth,
                    item.seen_count,
                    item.last_scan,
                    ssid
                );
            }
        }
        "history" => {
            let n: usize = parts.next().and_then(|s| s.parse().ok()).unwrap_or(20);
            let start = state.history.len().saturating_sub(n);
            print_table_header();
            for ap in state.history.iter().skip(start) {
                print_ap_table_row(ap);
            }
        }
        "interval" => match parts.next().and_then(|s| s.parse::<u64>().ok()) {
            Some(sec) => {
                state.host_interval_sec = sec;
                state.suppressed_scan_id = None;
                eprintln!("[host] Host display interval set to {sec}s.");
            }
            None => eprintln!("Usage: interval <seconds>"),
        },
        "format" => match parts.next() {
            Some("table") => {
                state.format = OutputFormat::Table;
                eprintln!("[host] Output format: table");
            }
            Some("csv") => {
                state.format = OutputFormat::Csv;
                state.csv_header_printed = false;
                eprintln!("[host] Output format: csv");
            }
            Some("json") => {
                state.format = OutputFormat::Json;
                eprintln!("[host] Output format: json");
            }
            _ => eprintln!("Usage: format <table|csv|json>"),
        },
        "raw" => match parts.next() {
            Some("on") => {
                state.show_raw = true;
                eprintln!("[host] Raw board lines: ON");
            }
            Some("off") => {
                state.show_raw = false;
                eprintln!("[host] Raw board lines: OFF");
            }
            _ => eprintln!("Usage: raw <on|off>"),
        },
        "export" => {
            let rest = trimmed.strip_prefix("export").unwrap_or("").trim();
            if rest.is_empty() {
                eprintln!("Usage: export <path.csv|path.jsonl>");
            } else {
                let path = PathBuf::from(rest);
                match state.export_history(&path) {
                    Ok(count) => eprintln!("[host] Exported {count} record(s) to {}", path.display()),
                    Err(e) => eprintln!("[error] {e}"),
                }
            }
        }
        "filter" => handle_filter_subcmd(trimmed.strip_prefix("filter").unwrap_or("").trim(), state),
        "send" => {
            let payload = trimmed.strip_prefix("send").unwrap_or("").trim();
            if payload.is_empty() {
                eprintln!("Usage: send <raw command to ESP32-C3>");
            } else if let Some(handle) = usb {
                match handle.send_line(payload) {
                    Ok(()) => eprintln!("[usb->esp32c3] Sent: {payload}"),
                    Err(e) => eprintln!("[error] {e}"),
                }
            } else {
                eprintln!("[error] USB serial is not active (running in --stdin mode).");
            }
        }
        "reset-board" => {
            if let Some(handle) = usb {
                match handle.reset_board() {
                    Ok(()) => eprintln!("[usb->esp32c3] Board reset triggered."),
                    Err(e) => eprintln!("[error] {e}"),
                }
            } else {
                eprintln!("[error] USB serial is not active.");
            }
        }
        _ => {
            eprintln!("Unknown command: `{cmd}`. Type `help` for available commands.");
        }
    }

    true
}

fn handle_filter_subcmd(rest: &str, state: &mut AppState) {
    let mut parts = rest.split_whitespace();
    let Some(sub) = parts.next() else {
        eprintln!("[filters] {}", state.filters.summary());
        return;
    };
    let arg_rest = rest.strip_prefix(sub).unwrap_or("").trim();

    match sub {
        "show" => eprintln!("[filters] {}", state.filters.summary()),
        "clear" => {
            state.filters.clear();
            eprintln!("[filters] Cleared all filters.");
        }
        "mac" => match state.filters.add_allow_mac(arg_rest) {
            Ok(norm) => eprintln!("[filters] Added allowed MAC pattern: {norm} ({})", state.filters.summary()),
            Err(e) => eprintln!("[error] {e}"),
        },
        "deny-mac" => match state.filters.add_deny_mac(arg_rest) {
            Ok(norm) => eprintln!("[filters] Added denied MAC pattern: {norm} ({})", state.filters.summary()),
            Err(e) => eprintln!("[error] {e}"),
        },
        "ssid" => {
            if arg_rest.is_empty() {
                eprintln!("Usage: filter ssid <substring>");
            } else {
                state.filters.add_allow_ssid(arg_rest);
                eprintln!("[filters] {}", state.filters.summary());
            }
        }
        "ch" | "channel" => {
            if arg_rest.eq_ignore_ascii_case("all") || arg_rest.eq_ignore_ascii_case("clear") {
                state.filters.channels.clear();
                eprintln!("[filters] Channel filter cleared.");
            } else {
                let mut parsed = Vec::new();
                for tok in arg_rest.split(&[',', ' '][..]).filter(|t| !t.is_empty()) {
                    match tok.parse::<u8>() {
                        Ok(ch) if (1..=14).contains(&ch) => parsed.push(ch),
                        _ => {
                            eprintln!("[error] Invalid 2.4 GHz channel `{tok}` (expected 1..14 or `all`).");
                            return;
                        }
                    }
                }
                if parsed.is_empty() {
                    eprintln!("Usage: filter ch <1..14|all>");
                } else {
                    state.filters.channels = parsed;
                    eprintln!("[filters] {}", state.filters.summary());
                }
            }
        }
        "rssi" => {
            if arg_rest.eq_ignore_ascii_case("none") || arg_rest.eq_ignore_ascii_case("clear") {
                state.filters.min_rssi = None;
                eprintln!("[filters] RSSI filter cleared.");
            } else if let Ok(v) = arg_rest.parse::<i32>() {
                state.filters.min_rssi = Some(v);
                eprintln!("[filters] {}", state.filters.summary());
            } else {
                eprintln!("Usage: filter rssi <-dBm|none> (example: filter rssi -70)");
            }
        }
        "auth" => {
            if arg_rest.is_empty() || arg_rest.eq_ignore_ascii_case("none") {
                state.filters.auth_substr = None;
                eprintln!("[filters] Auth filter cleared.");
            } else {
                state.filters.auth_substr = Some(arg_rest.to_ascii_uppercase());
                eprintln!("[filters] {}", state.filters.summary());
            }
        }
        "hidden" => match arg_rest {
            "hide" => {
                state.filters.exclude_hidden = true;
                eprintln!("[filters] Hidden SSIDs excluded.");
            }
            "show" => {
                state.filters.exclude_hidden = false;
                eprintln!("[filters] Hidden SSIDs included.");
            }
            _ => eprintln!("Usage: filter hidden <show|hide>"),
        },
        _ => eprintln!("Unknown filter command `{sub}`. Type `help` for filter syntax."),
    }
}

fn run_stdin_mode(state: &mut AppState) -> Result<(), String> {
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let l = line.map_err(|e| format!("stdin read error: {e}"))?;
        state.handle_serial_line(&l);
    }
    Ok(())
}

fn main() {
    let cli = Cli::parse();

    if cli.list_ports {
        match list_candidate_ports() {
            Ok(ports) if ports.is_empty() => println!("No serial ports found."),
            Ok(ports) => {
                println!("{:<36} {:>5}  {}", "PORT", "SCORE", "DESCRIPTION");
                for p in ports {
                    println!("{:<36} {:>5}  {}", p.port_name, p.score, p.description);
                }
            }
            Err(e) => {
                eprintln!("Error listing ports: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    let mut state = match AppState::new(&cli) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
    };

    if cli.stdin {
        if let Err(e) = run_stdin_mode(&mut state) {
            eprintln!("Error: {e}");
            std::process::exit(1);
        }
        return;
    }

    let (event_tx, event_rx) = mpsc::channel::<LoopEvent>();
    let (serial_tx, serial_rx) = mpsc::channel::<SerialEvent>();

    let usb_handle = spawn_serial_reader(cli.port.clone(), cli.baud, serial_tx);

    // Bridge SerialEvent -> LoopEvent
    let serial_forward_tx = event_tx.clone();
    thread::spawn(move || {
        while let Ok(ev) = serial_rx.recv() {
            if serial_forward_tx.send(LoopEvent::Serial(ev)).is_err() {
                break;
            }
        }
    });

    if !cli.no_interactive {
        let cmd_tx = event_tx;
        thread::spawn(move || {
            let stdin = io::stdin();
            for line in stdin.lock().lines() {
                match line {
                    Ok(cmd) => {
                        if cmd_tx.send(LoopEvent::UserCmd(cmd)).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = cmd_tx.send(LoopEvent::StdinClosed);
        });
        eprintln!(
            "[snoop_mac] Starting USB master monitor (filters: {}). Type `help` + Enter for live commands.",
            state.filters.summary()
        );
    }

    while let Ok(ev) = event_rx.recv() {
        match ev {
            LoopEvent::Serial(SerialEvent::Connected(port)) => {
                state.connected_port = Some(port.clone());
                eprintln!("[usb] Connected to {port} @ {} baud", cli.baud);
            }
            LoopEvent::Serial(SerialEvent::Disconnected(msg)) => {
                state.connected_port = None;
                eprintln!("[usb] {msg}");
            }
            LoopEvent::Serial(SerialEvent::Line(line)) => {
                state.handle_serial_line(&line);
            }
            LoopEvent::UserCmd(cmd) => {
                if !handle_user_command(&cmd, &mut state, Some(&usb_handle)) {
                    break;
                }
            }
            LoopEvent::StdinClosed => {}
        }
    }
}
