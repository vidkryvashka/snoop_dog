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
            "No ESP32-C3 USB serial port detected. Plug in Vasyl or pass `--port /dev/cu.usbmodem...` (`--list-ports` to inspect).".to_string()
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
            let desc = format!("USB {:04X}:{:04X} {} {}", usb.vid, usb.pid, mfg, prod)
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

#[derive(Clone)]
pub struct UsbMasterHandle {
    writer: Arc<Mutex<Option<Box<dyn SerialPort>>>>,
}

impl UsbMasterHandle {
    /// Send a command line to Vasyl ESP32-C3 over USB serial.
    pub fn send_line(&self, cmd: &str) -> Result<(), String> {
        let mut guard = self.writer.lock().map_err(|_| "Serial writer lock poisoned")?;
        let Some(port) = guard.as_mut() else {
            return Err("Vasyl USB serial port is not currently connected".into());
        };
        port.write_all(cmd.as_bytes())
            .and_then(|_| port.write_all(b"\n"))
            .and_then(|_| port.flush())
            .map_err(|e| format!("Failed writing to USB serial: {e}"))
    }
}

pub fn spawn_serial_reader<F>(
    requested_port: Option<String>,
    baud: u32,
    mut emit: F,
) -> UsbMasterHandle
where
    F: FnMut(SerialEvent) -> bool + Send + 'static,
{
    let writer: Arc<Mutex<Option<Box<dyn SerialPort>>>> = Arc::new(Mutex::new(None));
    let writer_clone = Arc::clone(&writer);

    thread::spawn(move || {
        loop {
            let port_name = match &requested_port {
                Some(p) => p.clone(),
                None => match auto_detect_port() {
                    Ok(p) => p,
                    Err(msg) => {
                        if !emit(SerialEvent::Disconnected(msg)) {
                            return;
                        }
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
                    if !emit(SerialEvent::Disconnected(format!(
                        "Cannot open {port_name} @ {baud}: {e} (retrying in 2s...)"
                    ))) {
                        return;
                    }
                    thread::sleep(Duration::from_secs(2));
                    continue;
                }
            };

            if let Ok(cloned) = port.try_clone()
                && let Ok(mut guard) = writer_clone.lock()
            {
                *guard = Some(cloned);
            }

            if !emit(SerialEvent::Connected(port_name.clone())) {
                return;
            }

            let mut reader = BufReader::new(port);
            let mut buf = Vec::with_capacity(256);

            loop {
                buf.clear();
                match reader.read_until(b'\n', &mut buf) {
                    Ok(0) => {
                        let _ = emit(SerialEvent::Disconnected(format!(
                            "EOF on {port_name} (reconnecting...)"
                        )));
                        break;
                    }
                    Ok(_) => {
                        let line = String::from_utf8_lossy(&buf).into_owned();
                        if !emit(SerialEvent::Line(line)) {
                            return;
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut => {
                        continue;
                    }
                    Err(e) => {
                        let _ = emit(SerialEvent::Disconnected(format!(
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

#[allow(dead_code)]
pub fn spawn_serial_channel(
    requested_port: Option<String>,
    baud: u32,
    tx: Sender<SerialEvent>,
) -> UsbMasterHandle {
    spawn_serial_reader(requested_port, baud, move |ev| tx.send(ev).is_ok())
}
