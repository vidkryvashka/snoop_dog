mod protocol;
mod serial_io;

use std::io::{self, BufRead, Write};
use std::sync::mpsc;
use std::thread;

use clap::Parser;

use crate::protocol::{
    ApRecord, VasylMessage, format_discover_cmd, format_scan_cmd, normalize_bssid,
    parse_vasyl_line,
};
use crate::serial_io::{SerialEvent, UsbMasterHandle, list_candidate_ports, spawn_serial_reader};

#[derive(Parser, Debug)]
#[command(
    name = "snoop_mac",
    about = "producer_Valentine macOS USB CLI: view Vasyl ESP32-C3 Wi-Fi scan table, select an AP, and trigger Wi-Fi discovery over USB"
)]
struct Cli {
    /// USB serial port path (auto-detects Vasyl ESP32-C3 `/dev/cu.usbmodem*` when omitted)
    #[arg(short, long)]
    port: Option<String>,

    /// Serial baud rate
    #[arg(short, long, default_value_t = 115_200)]
    baud: u32,

    /// List detected USB serial ports and exit
    #[arg(long)]
    list_ports: bool,
}

#[derive(Debug, Clone)]
struct SelectedAp {
    bssid: String,
    ch: u8,
    ssid: String,
}

enum AppEvent {
    Serial(SerialEvent),
    UserInput(String),
    StdinClosed,
}

struct AppState {
    vasyl_mac: Option<String>,
    last_scan_id: u32,
    last_scan_ms: u32,
    scanning_in_progress: Vec<ApRecord>,
    table: Vec<ApRecord>,
    selected: Option<SelectedAp>,
    remaining_discovers: u8,
    last_disconnect_notice: Option<String>,
}

impl AppState {
    fn new() -> Self {
        Self {
            vasyl_mac: None,
            last_scan_id: 0,
            last_scan_ms: 0,
            scanning_in_progress: Vec::new(),
            table: Vec::new(),
            selected: None,
            remaining_discovers: 0,
            last_disconnect_notice: None,
        }
    }

    fn print_table(&self) {
        if self.table.is_empty() {
            println!("\n(Scan table is empty — type `scan` to request a Wi-Fi scan from Vasyl)");
            return;
        }

        let sta_info = self
            .vasyl_mac
            .as_deref()
            .map(|m| format!(" | Vasyl STA: {m}"))
            .unwrap_or_default();

        println!(
            "\n=== Scan #{} ({} APs, {} ms{}) ===",
            self.last_scan_id,
            self.table.len(),
            self.last_scan_ms,
            sta_info
        );
        println!(
            "{:<2} {:>3}  {:<17}  {:>3}  {:>5}  {:<5}  {:<10}  {:<2}  SSID",
            " ", "#", "BSSID", "CH", "RSSI", "BW", "AUTH", "CC"
        );
        println!(
            "-- ---  -----------------  ---  -----  -----  ----------  --  --------------------------------"
        );

        for (i, ap) in self.table.iter().enumerate() {
            let row_num = i + 1;
            let is_sel = self
                .selected
                .as_ref()
                .is_some_and(|s| s.bssid.eq_ignore_ascii_case(&ap.bssid));
            let marker = if is_sel { ">>" } else { "  " };
            let cc = if ap.cc.is_empty() { "-" } else { &ap.cc };
            let bw = if ap.bw.is_empty() { "20" } else { &ap.bw };

            println!(
                "{:<2} {:>3}  {:<17}  {:>3}  {:>5}  {:<5}  {:<10}  {:<2}  {}",
                marker,
                row_num,
                ap.bssid,
                ap.ch,
                ap.rssi,
                bw,
                ap.auth,
                cc,
                ap.display_ssid()
            );
        }

        if let Some(sel) = &self.selected {
            println!(
                "Selected AP: {} (CH {}, SSID: \"{}\") — type `d` to send Wi-Fi discovery",
                sel.bssid, sel.ch, sel.ssid
            );
        } else {
            println!(
                "Tip: type a row number (`1`..`{}`) to choose an AP, then `d` to discover.",
                self.table.len()
            );
        }
    }
}

fn print_prompt(selected: &Option<SelectedAp>) {
    if let Some(sel) = selected {
        print!("producer Valentine [{} ch{}]> ", sel.bssid, sel.ch);
    } else {
        print!("producer Valentine> ");
    }
    let _ = io::stdout().flush();
}

fn print_help() {
    println!(
        "\nCommands:\n  \
         scan | s                   Ask Vasyl over USB to scan nearby Wi-Fi APs\n  \
         table | t                  Display the current AP scan table\n  \
         <num> | select <num|BSSID> Choose an AP from the table (e.g. `1` or `select AA:BB:CC:DD:EE:FF 6`)\n  \
         discover [N] | d [N]       Tell Vasyl over USB to send Wi-Fi discovery request(s) to selected AP (default N=1)\n  \
         help | h                   Show this help\n  \
         quit | q                   Exit\n"
    );
}

fn handle_vasyl_message(msg: VasylMessage, state: &mut AppState, usb: &UsbMasterHandle) {
    match msg {
        VasylMessage::Ready { sta_mac } | VasylMessage::Pong { sta_mac } => {
            state.vasyl_mac = Some(sta_mac);
        }
        VasylMessage::ScanBegin {
            scan_id,
            duration_ms,
            count,
        } => {
            state.last_scan_id = scan_id;
            state.last_scan_ms = duration_ms;
            state.scanning_in_progress = Vec::with_capacity(usize::from(count));
        }
        VasylMessage::Ap(rec) => {
            state.scanning_in_progress.push(rec);
        }
        VasylMessage::ScanEnd { scan_id } => {
            state.last_scan_id = scan_id;
            let mut rows = std::mem::take(&mut state.scanning_in_progress);
            rows.sort_by(|a, b| b.rssi.cmp(&a.rssi));
            for (i, r) in rows.iter_mut().enumerate() {
                r.idx = u16::try_from(i + 1).unwrap_or(u16::MAX);
            }
            if let Some(sel) = &mut state.selected
                && let Some(updated) = rows
                    .iter()
                    .find(|r| r.bssid.eq_ignore_ascii_case(&sel.bssid))
            {
                sel.ch = updated.ch;
                sel.ssid = updated.display_ssid().to_string();
            }
            state.table = rows;
            state.print_table();
            print_prompt(&state.selected);
        }
        VasylMessage::Discover {
            target_bssid,
            sta_mac,
            req_ch,
            responded,
            duration_ms,
            ch,
            rssi,
            bw,
            auth,
            hidden,
            ssid,
            ..
        } => {
            state.vasyl_mac = Some(sta_mac.clone());
            if responded {
                let ssid_disp = match (hidden.unwrap_or(false), ssid.as_deref()) {
                    (true, _) | (_, Some("")) | (_, None) => "<hidden>",
                    (_, Some(s)) => s,
                };
                println!(
                    "\n[DISCOVERY OK] {} -> {} (CH {}, {} ms) | RSSI: {} dBm | BW: {} MHz | AUTH: {} | SSID: {}",
                    sta_mac,
                    target_bssid,
                    ch.unwrap_or(req_ch),
                    duration_ms,
                    rssi.unwrap_or(0),
                    bw.as_deref().unwrap_or("20"),
                    auth.as_deref().unwrap_or("?"),
                    ssid_disp
                );
            } else {
                println!(
                    "\n[DISCOVERY NO RESPONSE] {} -> {} (requested CH {}, {} ms)",
                    sta_mac, target_bssid, req_ch, duration_ms
                );
            }

            if state.remaining_discovers > 0 {
                state.remaining_discovers -= 1;
                if let Some(sel) = &state.selected {
                    let cmd = format_discover_cmd(&sel.bssid, sel.ch);
                    if let Err(e) = usb.send_line(&cmd) {
                        eprintln!("USB error: {e}");
                        state.remaining_discovers = 0;
                        print_prompt(&state.selected);
                    }
                }
            } else {
                print_prompt(&state.selected);
            }
        }
        VasylMessage::Error { msg } => {
            state.remaining_discovers = 0;
            eprintln!("\n[Vasyl error] {msg}");
            print_prompt(&state.selected);
        }
    }
}

fn select_by_index(idx_1based: u16, state: &mut AppState) {
    if state.table.is_empty() {
        println!("Scan table is empty. Run `scan` first.");
        return;
    }
    let idx = usize::from(idx_1based);
    if idx == 0 || idx > state.table.len() {
        println!(
            "Invalid AP number `{idx_1based}` (choose 1..={}).",
            state.table.len()
        );
        return;
    }
    let ap = &state.table[idx - 1];
    let sel = SelectedAp {
        bssid: ap.bssid.clone(),
        ch: ap.ch,
        ssid: ap.display_ssid().to_string(),
    };
    println!(
        "Selected [{}] {} (CH {}, RSSI {} dBm, SSID: \"{}\")",
        idx_1based, sel.bssid, sel.ch, ap.rssi, sel.ssid
    );
    state.selected = Some(sel);
}

fn handle_select_args(arg_str: &str, state: &mut AppState) {
    let parts: Vec<&str> = arg_str.split_whitespace().collect();
    if parts.is_empty() {
        println!("Usage: select <row_number> OR select <AA:BB:CC:DD:EE:FF> [channel]");
        return;
    }

    if let Ok(idx) = parts[0].parse::<u16>() {
        select_by_index(idx, state);
        return;
    }

    let Some(bssid) = normalize_bssid(parts[0]) else {
        println!("Invalid row index or BSSID `{}`.", parts[0]);
        return;
    };

    if let Some((i, ap)) = state
        .table
        .iter()
        .enumerate()
        .find(|(_, r)| r.bssid.eq_ignore_ascii_case(&bssid))
    {
        let ch = parts
            .get(1)
            .and_then(|c| c.parse::<u8>().ok())
            .unwrap_or(ap.ch);
        let sel = SelectedAp {
            bssid: ap.bssid.clone(),
            ch,
            ssid: ap.display_ssid().to_string(),
        };
        println!(
            "Selected [{}] {} (CH {}, SSID: \"{}\")",
            i + 1,
            sel.bssid,
            sel.ch,
            sel.ssid
        );
        state.selected = Some(sel);
    } else {
        let ch = parts
            .get(1)
            .and_then(|c| c.parse::<u8>().ok())
            .unwrap_or(0);
        if ch > 14 {
            println!("Invalid Wi-Fi channel `{ch}` (expected 0..=14).");
            return;
        }
        println!("Selected custom BSSID {bssid} (CH {ch})");
        state.selected = Some(SelectedAp {
            bssid,
            ch,
            ssid: "<manual>".to_string(),
        });
    }
}

fn handle_user_command(line: &str, state: &mut AppState, usb: &UsbMasterHandle) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        print_prompt(&state.selected);
        return true;
    }

    if let Ok(idx) = trimmed.parse::<u16>() {
        select_by_index(idx, state);
        print_prompt(&state.selected);
        return true;
    }

    let (verb, rest) = match trimmed.split_once(char::is_whitespace) {
        Some((v, r)) => (v, r.trim()),
        None => (trimmed, ""),
    };

    match verb.to_ascii_lowercase().as_str() {
        "q" | "quit" | "exit" => return false,
        "h" | "help" | "?" => {
            print_help();
            print_prompt(&state.selected);
        }
        "t" | "table" | "ls" => {
            state.print_table();
            print_prompt(&state.selected);
        }
        "s" | "scan" => {
            println!("Requesting Wi-Fi scan from Vasyl over USB...");
            if let Err(e) = usb.send_line(format_scan_cmd()) {
                eprintln!("USB error: {e}");
                print_prompt(&state.selected);
            }
        }
        "sel" | "select" | "use" => {
            handle_select_args(rest, state);
            print_prompt(&state.selected);
        }
        "d" | "discover" | "send" => {
            let Some(sel) = &state.selected else {
                println!("No AP selected yet. Choose one from the table first (e.g. `1`).");
                print_prompt(&state.selected);
                return true;
            };

            let count: u8 = if rest.is_empty() {
                1
            } else {
                match rest.parse::<u8>() {
                    Ok(n) if (1..=20).contains(&n) => n,
                    _ => {
                        println!("Invalid discovery count `{rest}` (expected 1..=20).");
                        print_prompt(&state.selected);
                        return true;
                    }
                }
            };

            let cmd = format_discover_cmd(&sel.bssid, sel.ch);
            println!(
                "Sending USB command `{cmd}` ({count}x active Wi-Fi discovery request{})...",
                if count == 1 { "" } else { "s" }
            );
            state.remaining_discovers = count - 1;
            if let Err(e) = usb.send_line(&cmd) {
                state.remaining_discovers = 0;
                eprintln!("USB error: {e}");
                print_prompt(&state.selected);
            }
        }
        _ => {
            println!("Unknown command `{verb}`. Type `help` for commands.");
            print_prompt(&state.selected);
        }
    }

    true
}

fn main() {
    let cli = Cli::parse();

    if cli.list_ports {
        match list_candidate_ports() {
            Ok(ports) if ports.is_empty() => println!("No serial ports found."),
            Ok(ports) => {
                println!("{:<32} {:>5}  DESCRIPTION", "PORT", "SCORE");
                for p in ports {
                    println!("{:<32} {:>5}  {}", p.port_name, p.score, p.description);
                }
            }
            Err(e) => {
                eprintln!("Error listing ports: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    let (tx, rx) = mpsc::channel::<AppEvent>();

    let tx_serial = tx.clone();
    let usb = spawn_serial_reader(cli.port, cli.baud, move |ev| {
        tx_serial.send(AppEvent::Serial(ev)).is_ok()
    });

    thread::spawn(move || {
        let stdin = io::stdin();
        for line in stdin.lock().lines() {
            match line {
                Ok(l) => {
                    if tx.send(AppEvent::UserInput(l)).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = tx.send(AppEvent::StdinClosed);
    });

    println!("producer_Valentine macOS CLI — connecting to Vasyl ESP32-C3 over USB...");
    print_help();

    let mut state = AppState::new();

    while let Ok(event) = rx.recv() {
        match event {
            AppEvent::Serial(SerialEvent::Connected(port)) => {
                state.last_disconnect_notice = None;
                println!("[USB connected: {port}] Requesting initial AP scan table...");
                let _ = usb.send_line("PING");
                let _ = usb.send_line(format_scan_cmd());
            }
            AppEvent::Serial(SerialEvent::Disconnected(reason)) => {
                if state.last_disconnect_notice.as_deref() != Some(reason.as_str()) {
                    eprintln!("\n[USB] {reason}");
                    state.last_disconnect_notice = Some(reason);
                    print_prompt(&state.selected);
                }
            }
            AppEvent::Serial(SerialEvent::Line(raw_line)) => {
                if let Some(parsed) = parse_vasyl_line(&raw_line) {
                    match parsed {
                        Ok(msg) => handle_vasyl_message(msg, &mut state, &usb),
                        Err(err) => {
                            eprintln!("\n[Protocol parse warning] {err}");
                            print_prompt(&state.selected);
                        }
                    }
                }
            }
            AppEvent::UserInput(line) => {
                if !handle_user_command(&line, &mut state, &usb) {
                    break;
                }
            }
            AppEvent::StdinClosed => break,
        }
    }
}
