use serde::Deserialize;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ApRecord {
    pub idx: u16,
    pub bssid: String,
    pub ch: u8,
    pub rssi: i8,
    #[serde(default)]
    pub bw: String,
    #[serde(default)]
    pub auth: String,
    #[serde(default)]
    pub cc: String,
    #[serde(default)]
    pub hidden: bool,
    #[serde(default)]
    pub ssid: String,
}

impl ApRecord {
    pub fn display_ssid(&self) -> &str {
        if self.hidden || self.ssid.is_empty() {
            "<hidden>"
        } else {
            &self.ssid
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum VasylMessage {
    Ready {
        sta_mac: String,
    },
    Pong {
        sta_mac: String,
    },
    ScanBegin {
        scan_id: u32,
        count: u16,
        duration_ms: u32,
    },
    Ap(ApRecord),
    ScanEnd {
        scan_id: u32,
    },
    Discover {
        target_bssid: String,
        sta_mac: String,
        req_ch: u8,
        responded: bool,
        duration_ms: u32,
        #[serde(default)]
        ch: Option<u8>,
        #[serde(default)]
        rssi: Option<i8>,
        #[serde(default)]
        bw: Option<String>,
        #[serde(default)]
        auth: Option<String>,
        #[serde(default)]
        cc: Option<String>,
        #[serde(default)]
        hidden: Option<bool>,
        #[serde(default)]
        ssid: Option<String>,
    },
    Error {
        msg: String,
    },
}

/// Parse a `@`-prefixed JSON protocol line emitted by `Vasyl` ESP32-C3 firmware.
pub fn parse_vasyl_line(raw: &str) -> Option<Result<VasylMessage, String>> {
    let trimmed = raw.trim();
    // Locate `@{"` in case boot noise precedes `@` on the same line
    let at_pos = trimmed.find("@{")?;
    let json_slice = &trimmed[at_pos + 1..];
    Some(serde_json::from_str::<VasylMessage>(json_slice).map_err(|e| format!("{e}: {json_slice}")))
}

/// Validate and normalize a MAC/BSSID (`aa:bb:cc:dd:ee:ff` or `aa-bb-...`) into uppercase `AA:BB:CC:DD:EE:FF`.
pub fn normalize_bssid(s: &str) -> Option<String> {
    let trimmed = s.trim();
    let parts: Vec<&str> = trimmed.split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut bytes = Vec::with_capacity(6);
    for p in parts {
        if p.len() != 2 {
            return None;
        }
        let b = u8::from_str_radix(p, 16).ok()?;
        bytes.push(format!("{b:02X}"));
    }
    Some(bytes.join(":"))
}

/// Build the `SCAN` USB command sent to `Vasyl`.
pub fn format_scan_cmd() -> &'static str {
    "SCAN"
}

/// Build the `DISCOVER <BSSID> <CHANNEL>` USB command sent to `Vasyl`.
pub fn format_discover_cmd(bssid: &str, channel: u8) -> String {
    format!("DISCOVER {bssid} {channel}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scan_lifecycle_messages() {
        let begin = parse_vasyl_line(r#"@{"type":"scan_begin","scan_id":3,"count":2,"duration_ms":1410}"#)
            .unwrap()
            .unwrap();
        assert_eq!(
            begin,
            VasylMessage::ScanBegin {
                scan_id: 3,
                count: 2,
                duration_ms: 1410,
            }
        );

        let ap = parse_vasyl_line(
            r#"@{"type":"ap","idx":1,"bssid":"AA:BB:CC:11:22:33","ch":6,"rssi":-49,"bw":"20","auth":"WPA2-PSK","cc":"UA","hidden":false,"ssid":"Lab WiFi"}"#,
        )
        .unwrap()
        .unwrap();
        match ap {
            VasylMessage::Ap(rec) => {
                assert_eq!(rec.idx, 1);
                assert_eq!(rec.bssid, "AA:BB:CC:11:22:33");
                assert_eq!(rec.ch, 6);
                assert_eq!(rec.rssi, -49);
                assert_eq!(rec.display_ssid(), "Lab WiFi");
            }
            other => panic!("unexpected: {other:?}"),
        }

        let end = parse_vasyl_line(r#"@{"type":"scan_end","scan_id":3}"#)
            .unwrap()
            .unwrap();
        assert_eq!(end, VasylMessage::ScanEnd { scan_id: 3 });
    }

    #[test]
    fn parses_discover_responded_and_timeout() {
        let ok_msg = parse_vasyl_line(
            r#"@{"type":"discover","target_bssid":"AA:BB:CC:11:22:33","sta_mac":"7C:DF:A1:00:11:22","req_ch":6,"responded":true,"ch":6,"rssi":-47,"bw":"40+","auth":"WPA2-PSK","cc":"UA","hidden":false,"duration_ms":128,"ssid":"Lab WiFi"}"#,
        )
        .unwrap()
        .unwrap();

        match ok_msg {
            VasylMessage::Discover {
                target_bssid,
                responded,
                rssi,
                ssid,
                ..
            } => {
                assert_eq!(target_bssid, "AA:BB:CC:11:22:33");
                assert!(responded);
                assert_eq!(rssi, Some(-47));
                assert_eq!(ssid.as_deref(), Some("Lab WiFi"));
            }
            other => panic!("unexpected: {other:?}"),
        }

        let miss_msg = parse_vasyl_line(
            r#"@{"type":"discover","target_bssid":"AA:BB:CC:11:22:33","sta_mac":"7C:DF:A1:00:11:22","req_ch":11,"responded":false,"duration_ms":150}"#,
        )
        .unwrap()
        .unwrap();
        match miss_msg {
            VasylMessage::Discover {
                responded, rssi, ..
            } => {
                assert!(!responded);
                assert_eq!(rssi, None);
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn ignores_non_protocol_boot_lines() {
        assert!(parse_vasyl_line("ESP-ROM:esp32c3-api1-20210207").is_none());
    }

    #[test]
    fn normalizes_bssid_formats() {
        assert_eq!(
            normalize_bssid("aa:bb:cc:01:02:ff"),
            Some("AA:BB:CC:01:02:FF".to_string())
        );
        assert_eq!(
            normalize_bssid("aa-bb-cc-01-02-ff"),
            Some("AA:BB:CC:01:02:FF".to_string())
        );
        assert_eq!(normalize_bssid("aa:bb:cc"), None);
        assert_eq!(normalize_bssid("zz:bb:cc:01:02:03"), None);
    }
}
