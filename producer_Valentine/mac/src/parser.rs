use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ApRecord {
    pub seq: u32,
    pub scan: u32,
    pub ts_ms: u32,
    pub bssid: String,
    pub rssi: i32,
    pub channel: u8,
    pub bandwidth: String,
    pub auth: String,
    pub pairwise: String,
    pub group: String,
    pub country: String,
    pub flags: String,
    pub hidden: bool,
    pub ssid: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanBanner {
    pub scan_id: u32,
    pub found: u32,
    pub saved: u32,
    pub duration_ms: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedLine {
    Ap(ApRecord),
    Banner(ScanBanner),
    HeaderOrDivider,
    Other(String),
}

#[derive(Deserialize)]
struct RawJsonAp {
    seq: u32,
    scan: u32,
    ts_ms: u32,
    bssid: String,
    rssi: i32,
    ch: u8,
    bw: String,
    auth: String,
    pairwise: String,
    group: String,
    cc: String,
    flags: String,
    hidden: Option<bool>,
    ssid: String,
}

pub fn normalize_mac_fragment(input: &str) -> String {
    input
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

pub fn is_valid_bssid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 17 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if i % 3 == 2 {
            if b != b':' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

pub fn parse_serial_line(raw: &str) -> ParsedLine {
    let line = raw.trim_end_matches(&['\r', '\n'][..]).trim();
    if line.is_empty() {
        return ParsedLine::HeaderOrDivider;
    }

    // 1. JSONL format
    if line.starts_with('{') && line.ends_with('}') {
        if let Ok(j) = serde_json::from_str::<RawJsonAp>(line) {
            let hidden = j
                .hidden
                .unwrap_or_else(|| j.ssid.is_empty() || j.flags.split(',').any(|f| f == "HID"));
            return ParsedLine::Ap(ApRecord {
                seq: j.seq,
                scan: j.scan,
                ts_ms: j.ts_ms,
                bssid: j.bssid.to_ascii_uppercase(),
                rssi: j.rssi,
                channel: j.ch,
                bandwidth: j.bw,
                auth: j.auth,
                pairwise: j.pairwise,
                group: j.group,
                country: if j.cc.is_empty() { "-".into() } else { j.cc },
                flags: j.flags,
                hidden,
                ssid: j.ssid,
            });
        }
    }

    // 2. Table / CSV headers & dividers
    if line.starts_with("SEQ ")
        || line.starts_with("-----")
        || line.starts_with("seq_id,scan_id,")
        || line == "(No access points found)"
    {
        return ParsedLine::HeaderOrDivider;
    }

    // 3. Scan summary banner:
    // === Scan #1 | found: 12 (saved: 12) | duration: 1920 ms | ... ===
    if let Some(banner) = parse_scan_banner(line) {
        return ParsedLine::Banner(banner);
    }

    // 4. Table data row (13 columns, SSID is remainder of line)
    if let Some(ap) = parse_table_row(line) {
        return ParsedLine::Ap(ap);
    }

    // 5. CSV data row
    if let Some(ap) = parse_csv_row(line) {
        return ParsedLine::Ap(ap);
    }

    ParsedLine::Other(line.to_string())
}

fn parse_scan_banner(line: &str) -> Option<ScanBanner> {
    if !line.starts_with("=== Scan #") {
        return None;
    }
    let after_hash = line.strip_prefix("=== Scan #")?;
    let mut parts = after_hash.split('|');

    let scan_id: u32 = parts.next()?.trim().parse().ok()?;

    let found_part = parts.next()?.trim(); // found: 12 (saved: 12)
    let found_rest = found_part.strip_prefix("found:")?.trim();
    let mut fs_iter = found_rest.split('(');
    let found: u32 = fs_iter.next()?.trim().parse().ok()?;
    let saved_str = fs_iter
        .next()?
        .trim()
        .strip_prefix("saved:")?
        .trim()
        .trim_end_matches(')');
    let saved: u32 = saved_str.parse().ok()?;

    let dur_part = parts.next()?.trim(); // duration: 1920 ms
    let dur_str = dur_part
        .strip_prefix("duration:")?
        .trim()
        .trim_end_matches("ms")
        .trim();
    let duration_ms: u32 = dur_str.parse().ok()?;

    Some(ScanBanner {
        scan_id,
        found,
        saved,
        duration_ms,
    })
}

fn parse_table_row(line: &str) -> Option<ApRecord> {
    // Extract first 12 whitespace-separated tokens, keep the exact rest as SSID
    let mut tokens: Vec<&str> = Vec::with_capacity(12);
    let mut idx = 0;
    let bytes = line.as_bytes();
    let len = bytes.len();

    while tokens.len() < 12 {
        while idx < len && bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        if idx >= len {
            return None;
        }
        let start = idx;
        while idx < len && !bytes[idx].is_ascii_whitespace() {
            idx += 1;
        }
        tokens.push(&line[start..idx]);
    }

    while idx < len && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    let raw_ssid = if idx < len { line[idx..].trim() } else { "" };

    let seq: u32 = tokens[0].parse().ok()?;
    let scan: u32 = tokens[1].parse().ok()?;
    let ts_ms = parse_seconds_to_ms(tokens[2])?;
    let bssid = tokens[3];
    if !is_valid_bssid(bssid) {
        return None;
    }
    let rssi: i32 = tokens[4].parse().ok()?;
    let channel: u8 = tokens[5].parse().ok()?;
    let bandwidth = tokens[6].to_string();
    let auth = tokens[7].to_string();
    let pairwise = tokens[8].to_string();
    let group = tokens[9].to_string();
    let country = tokens[10].to_string();
    let flags = tokens[11].to_string();

    let hidden = raw_ssid == "<hidden>" || flags.split(',').any(|f| f == "HID");
    let ssid = if raw_ssid == "<hidden>" {
        String::new()
    } else {
        raw_ssid.to_string()
    };

    Some(ApRecord {
        seq,
        scan,
        ts_ms,
        bssid: bssid.to_ascii_uppercase(),
        rssi,
        channel,
        bandwidth,
        auth,
        pairwise,
        group,
        country,
        flags,
        hidden,
        ssid,
    })
}

fn parse_seconds_to_ms(s: &str) -> Option<u32> {
    if let Some((sec_s, frac_s)) = s.split_once('.') {
        let secs: u32 = sec_s.parse().ok()?;
        let mut frac_ms: u32 = 0;
        let digits: Vec<u8> = frac_s.bytes().take(3).collect();
        if digits.iter().any(|d| !d.is_ascii_digit()) {
            return None;
        }
        for (i, d) in digits.iter().enumerate() {
            let mul = match i {
                0 => 100,
                1 => 10,
                _ => 1,
            };
            frac_ms += ((d - b'0') as u32) * mul;
        }
        Some(secs.saturating_mul(1000).saturating_add(frac_ms))
    } else {
        let secs: u32 = s.parse().ok()?;
        Some(secs.saturating_mul(1000))
    }
}

fn parse_csv_row(line: &str) -> Option<ApRecord> {
    let fields = split_csv_fields(line)?;
    if fields.len() != 13 {
        return None;
    }
    let seq: u32 = fields[0].parse().ok()?;
    let scan: u32 = fields[1].parse().ok()?;
    let ts_ms: u32 = fields[2].parse().ok()?;
    if !is_valid_bssid(&fields[3]) {
        return None;
    }
    let rssi: i32 = fields[4].parse().ok()?;
    let channel: u8 = fields[5].parse().ok()?;
    let flags = fields[11].clone();
    let ssid = fields[12].clone();
    let hidden = ssid.is_empty() || flags.split(',').any(|f| f == "HID");

    Some(ApRecord {
        seq,
        scan,
        ts_ms,
        bssid: fields[3].to_ascii_uppercase(),
        rssi,
        channel,
        bandwidth: fields[6].clone(),
        auth: fields[7].clone(),
        pairwise: fields[8].clone(),
        group: fields[9].clone(),
        country: if fields[10].is_empty() {
            "-".into()
        } else {
            fields[10].clone()
        },
        flags,
        hidden,
        ssid,
    })
}

fn split_csv_fields(line: &str) -> Option<Vec<String>> {
    let mut fields = Vec::with_capacity(13);
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            in_quotes = true;
        } else if c == ',' {
            fields.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    if in_quotes {
        return None;
    }
    fields.push(cur);
    Some(fields)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_table_row_with_spaces_in_ssid() {
        let row = "12    2         14.23 A4:CF:12:98:76:54   -61   6 40+ WPA2-PSK   CCMP      CCMP      UA b,g,n,WPS          My Home WiFi 2.4G";
        let ParsedLine::Ap(ap) = parse_serial_line(row) else {
            panic!("expected Ap");
        };
        assert_eq!(ap.seq, 12);
        assert_eq!(ap.scan, 2);
        assert_eq!(ap.ts_ms, 14_230);
        assert_eq!(ap.bssid, "A4:CF:12:98:76:54");
        assert_eq!(ap.rssi, -61);
        assert_eq!(ap.channel, 6);
        assert_eq!(ap.bandwidth, "40+");
        assert_eq!(ap.auth, "WPA2-PSK");
        assert_eq!(ap.country, "UA");
        assert_eq!(ap.flags, "b,g,n,WPS");
        assert!(!ap.hidden);
        assert_eq!(ap.ssid, "My Home WiFi 2.4G");
    }

    #[test]
    fn parses_hidden_table_row() {
        let row = "1     1          2.05 11:22:33:44:55:66   -80  11 20  WPA3-SAE   CCMP      CCMP      -  b,g,n,ax,HID       <hidden>";
        let ParsedLine::Ap(ap) = parse_serial_line(row) else {
            panic!("expected Ap");
        };
        assert!(ap.hidden);
        assert_eq!(ap.ssid, "");
    }

    #[test]
    fn parses_csv_row() {
        let row = r#"7,1,3450,AA:BB:CC:DD:EE:FF,-52,1,20,WPA2-PSK,CCMP,CCMP,US,"b,g,n","Cafe ""Guest"" Net""#;
        let ParsedLine::Ap(ap) = parse_serial_line(row) else {
            panic!("expected Ap");
        };
        assert_eq!(ap.seq, 7);
        assert_eq!(ap.bssid, "AA:BB:CC:DD:EE:FF");
        assert_eq!(ap.ssid, r#"Cafe "Guest" Net"#);
    }

    #[test]
    fn parses_json_row() {
        let row = r#"{"seq":3,"scan":1,"ts_ms":2100,"bssid":"aa:bb:cc:11:22:33","rssi":-45,"ch":6,"bw":"20","auth":"OPEN","pairwise":"NONE","group":"NONE","cc":"","flags":"b,g,n","hidden":false,"ssid":"OpenNet"}"#;
        let ParsedLine::Ap(ap) = parse_serial_line(row) else {
            panic!("expected Ap");
        };
        assert_eq!(ap.bssid, "AA:BB:CC:11:22:33");
        assert_eq!(ap.country, "-");
        assert_eq!(ap.ssid, "OpenNet");
    }

    #[test]
    fn parses_scan_banner() {
        let line = "=== Scan #4 | found: 18 (saved: 18) | duration: 1842 ms | RAM: 72/1024 (unique BSSIDs: 21, RSSI: -89..-38 dBm) | heap: 175200 B ===";
        let ParsedLine::Banner(b) = parse_serial_line(line) else {
            panic!("expected Banner");
        };
        assert_eq!(b.scan_id, 4);
        assert_eq!(b.found, 18);
        assert_eq!(b.saved, 18);
        assert_eq!(b.duration_ms, 1842);
    }
}
