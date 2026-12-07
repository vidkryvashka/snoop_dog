use std::io::{BufRead, BufReader, Write};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serialport::{SerialPort, SerialPortInfo, SerialPortType};

/// Known Espressif + common USB-UART bridge Vendor IDs
const ESPRESSIF_VID: u16 = 0x303A;
const SILABS_CP210X_VID: u16 = 0x10C4;
const WCH_CH34X_VID: u16 = 0x1A86;
const FTDI_VID: u16 = 0x0403;

#[derive(Debug)]
pub enum SerialEvent {
    Connected(String),
    Line(String),
    Disconnected(String),
}

#[derive(Debug, Clone)]
pub struct PortSummary {
    pub port_name: String,
    pub description: String,
    pub score: u8,
}

pub fn list_candidate_ports() -> Result<Vec<PortSummary>, serialport::Error> {
    let ports = serialport::available_ports()?;
    let mut out: Vec<PortSummary> = ports.into_iter().map(score_port).collect();
    // Prefer `/dev/cu.*` over `/dev/tty.*` on macOS for non-blocking dial-out USB master usage
    out.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.port_name.cmp(&b.port_name)));
    Ok(out)
}

pub fn auto_detect_port() -> Result<String, String> {
    let ports = list_candidate_ports().map_err(|e| format!("Failed to enumerate USB ports: {e}"))?;
    ports
        .into_iter()
        .find(|p| p.score > 0)
        .map(|p| p.port_name)
        .ok_or_else(|| {
            "No ESP32-C3 USB serial port detected. Plug in the board or pass `--port /dev/cu.usbmodem...` (run with `--list-ports` to inspect).".to_string()
        })
}

fn score_port(info: SerialPortInfo) -> PortSummary {
    let name = info.port_name;
    let is_cu = name.contains("/cu.");
    let base_bonus: u8 = if is_cu { 10 } else { 0 };

    match info.port_type {
        SerialPortType::UsbPort(usb) => {
            let vid_score: u8 = match usb.vid {
                ESPRESSIF_VID => 80,
                SILABS_CP210X_VID | WCH_CH34X_VID | FTDI_VID => 60,
                _ => 40,
            };
            let prod = usb.product.unwrap_or_else(|| "USB Serial".into());
            let mfg = usb.manufacturer.unwrap_or_default();
            let desc = format!(
                "USB {:04X}:{:04X} {} {}",
                usb.vid,
                usb.pid,
                mfg,
                prod
            )
            .trim()
            .to_string();
            PortSummary {
                port_name: name,
                description: desc,
                score: vid_score + base_bonus,
            }
        }
        other => {
            let name_match = name.contains("usbmodem") || name.contains("usbserial");
            PortSummary {
                port_name: name,
                description: format!("{other:?}"),
                score: if name_match { 30 + base_bonus } else { 0 },
            }
        }
    }
}

pub struct UsbMasterHandle {
    writer: Arc<Mutex<Option<Box<dyn SerialPort>>>>,
}

impl UsbMasterHandle {
    /// Send a raw command line to the ESP32-C3 over USB serial (ready for bidirectional firmware protocol).
    pub fn send_line(&self, cmd: &str) -> Result<(), String> {
        let mut guard = self.writer.lock().map_err(|_| "Serial writer lock poisoned")?;
        let Some(port) = guard.as_mut() else {
            return Err("USB serial port is not currently connected".into());
        };
        port.write_all(cmd.as_bytes())
            .and_then(|_| port.write_all(b"\n"))
            .and_then(|_| port.flush())
            .map_err(|e| format!("Failed writing to USB serial: {e}"))
    }

    /// Pulse DTR/RTS to reset an ESP32-C3 board over USB-UART / USB-Serial-JTAG.
    pub fn reset_board(&self) -> Result<(), String> {
        let mut guard = self.writer.lock().map_err(|_| "Serial writer lock poisoned")?;
        let Some(port) = guard.as_mut() else {
            return Err("USB serial port is not currently connected".into());
        };
        port.write_data_terminal_ready(false)
            .map_err(|e| format!("DTR failed: {e}"))?;
        port.write_request_to_send(true)
            .map_err(|e| format!("RTS failed: {e}"))?;
        thread::sleep(Duration::from_millis(100));
        port.write_request_to_send(false)
            .map_err(|e| format!("RTS release failed: {e}"))?;
        Ok(())
    }
}

pub fn spawn_serial_reader(
    requested_port: Option<String>,
    baud: u32,
    tx: Sender<SerialEvent>,
) -> UsbMasterHandle {
    let writer: Arc<Mutex<Option<Box<dyn SerialPort>>>> = Arc::new(Mutex::new(None));
    let writer_clone = Arc::clone(&writer);

    thread::spawn(move || {
        loop {
            let port_name = match &requested_port {
                Some(p) => p.clone(),
                None => match auto_detect_port() {
                    Ok(p) => p,
                    Err(msg) => {
                        let _ = tx.send(SerialEvent::Disconnected(msg));
                        thread::sleep(Duration::from_secs(2));
                        continue;
                    }
                },
            };

            let opened = serialport::new(&port_name, baud)
                .timeout(Duration::from_millis(250))
                .open();

            let port = match opened {
                Ok(p) => p,
                Err(e) => {
                    let _ = tx.send(SerialEvent::Disconnected(format!(
                        "Cannot open {port_name} @ {baud}: {e} (retrying in 2s...)"
                    )));
                    thread::sleep(Duration::from_secs(2));
                    continue;
                }
            };

            if let Ok(cloned) = port.try_clone() {
                if let Ok(mut guard) = writer_clone.lock() {
                    *guard = Some(cloned);
                }
            }

            let _ = tx.send(SerialEvent::Connected(port_name.clone()));

            let mut reader = BufReader::new(port);
            let mut buf = Vec::with_capacity(256);

            loop {
                buf.clear();
                match reader.read_until(b'\n', &mut buf) {
                    Ok(0) => {
                        let _ = tx.send(SerialEvent::Disconnected(format!(
                            "EOF on {port_name} (reconnecting...)"
                        )));
                        break;
                    }
                    Ok(_) => {
                        let line = String::from_utf8_lossy(&buf).into_owned();
                        if tx.send(SerialEvent::Line(line)).is_err() {
                            return;
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut => {
                        continue;
                    }
                    Err(e) => {
                        let _ = tx.send(SerialEvent::Disconnected(format!(
                            "Lost USB connection on {port_name}: {e} (reconnecting...)"
                        )));
                        break;
                    }
                }
            }

            if let Ok(mut guard) = writer_clone.lock() {
                *guard = None;
            }
            thread::sleep(Duration::from_secs(1));
        }
    });

    UsbMasterHandle { writer }
}
