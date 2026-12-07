use crate::parser::{ApRecord, normalize_mac_fragment};

#[derive(Debug, Clone, Default)]
pub struct FilterRules {
    /// Hex-normalized MAC prefixes/substrings to include (empty = allow all).
    pub allow_macs: Vec<String>,
    /// Hex-normalized MAC prefixes/substrings to exclude.
    pub deny_macs: Vec<String>,
    /// Case-insensitive SSID substrings to include (empty = allow all).
    pub allow_ssids: Vec<String>,
    /// Allowed channels (empty = allow all).
    pub channels: Vec<u8>,
    /// Minimum RSSI threshold in dBm (e.g. -70 means >= -70 dBm).
    pub min_rssi: Option<i32>,
    /// Optional auth substring filter (e.g. "OPEN", "WPA3").
    pub auth_substr: Option<String>,
    /// Hide hidden SSIDs if true.
    pub exclude_hidden: bool,
}

impl FilterRules {
    pub fn matches(&self, ap: &ApRecord) -> bool {
        if self.exclude_hidden && ap.hidden {
            return false;
        }

        if let Some(min) = self.min_rssi {
            if ap.rssi < min {
                return false;
            }
        }

        if !self.channels.is_empty() && !self.channels.contains(&ap.channel) {
            return false;
        }

        let bssid_hex = normalize_mac_fragment(&ap.bssid);

        if self.deny_macs.iter().any(|pat| bssid_hex.contains(pat)) {
            return false;
        }

        if !self.allow_macs.is_empty()
            && !self.allow_macs.iter().any(|pat| bssid_hex.contains(pat))
        {
            return false;
        }

        if !self.allow_ssids.is_empty() {
            let ssid_lower = ap.ssid.to_lowercase();
            if !self
                .allow_ssids
                .iter()
                .any(|pat| ssid_lower.contains(pat.as_str()))
            {
                return false;
            }
        }

        if let Some(ref auth_pat) = self.auth_substr {
            if !ap.auth.to_ascii_uppercase().contains(auth_pat.as_str()) {
                return false;
            }
        }

        true
    }

    pub fn add_allow_mac(&mut self, raw: &str) -> Result<String, &'static str> {
        let norm = normalize_mac_fragment(raw);
        if norm.is_empty() || norm.len() > 12 {
            return Err("MAC filter must contain 1..12 hex digits (e.g. AA:BB:CC or AABBCCDDEEFF)");
        }
        if !self.allow_macs.contains(&norm) {
            self.allow_macs.push(norm.clone());
        }
        Ok(norm)
    }

    pub fn add_deny_mac(&mut self, raw: &str) -> Result<String, &'static str> {
        let norm = normalize_mac_fragment(raw);
        if norm.is_empty() || norm.len() > 12 {
            return Err("MAC filter must contain 1..12 hex digits");
        }
        if !self.deny_macs.contains(&norm) {
            self.deny_macs.push(norm.clone());
        }
        Ok(norm)
    }

    pub fn add_allow_ssid(&mut self, raw: &str) {
        let pat = raw.trim().to_lowercase();
        if !pat.is_empty() && !self.allow_ssids.contains(&pat) {
            self.allow_ssids.push(pat);
        }
    }

    pub fn clear(&mut self) {
        *self = Self::default();
    }

    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if !self.allow_macs.is_empty() {
            parts.push(format!("mac={}", self.allow_macs.join(",")));
        }
        if !self.deny_macs.is_empty() {
            parts.push(format!("deny_mac={}", self.deny_macs.join(",")));
        }
        if !self.allow_ssids.is_empty() {
            parts.push(format!("ssid={}", self.allow_ssids.join(",")));
        }
        if !self.channels.is_empty() {
            let chs: Vec<String> = self.channels.iter().map(|c| c.to_string()).collect();
            parts.push(format!("ch={}", chs.join(",")));
        }
        if let Some(min) = self.min_rssi {
            parts.push(format!("min_rssi={min}dBm"));
        }
        if let Some(ref auth) = self.auth_substr {
            parts.push(format!("auth={auth}"));
        }
        if self.exclude_hidden {
            parts.push("no_hidden=true".to_string());
        }
        if parts.is_empty() {
            "none (showing all APs)".to_string()
        } else {
            parts.join(" | ")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ap(bssid: &str, ssid: &str, rssi: i32, channel: u8) -> ApRecord {
        ApRecord {
            seq: 1,
            scan: 1,
            ts_ms: 1000,
            bssid: bssid.to_string(),
            rssi,
            channel,
            bandwidth: "20".into(),
            auth: "WPA2-PSK".into(),
            pairwise: "CCMP".into(),
            group: "CCMP".into(),
            country: "UA".into(),
            flags: "b,g,n".into(),
            hidden: ssid.is_empty(),
            ssid: ssid.to_string(),
        }
    }

    #[test]
    fn filters_by_mac_prefix_and_deny() {
        let mut f = FilterRules::default();
        f.add_allow_mac("aa:bb:cc").unwrap();
        f.add_deny_mac("AA:BB:CC:00:00:99").unwrap();

        assert!(f.matches(&sample_ap("AA:BB:CC:11:22:33", "Office", -55, 6)));
        assert!(!f.matches(&sample_ap("AA:BB:CC:00:00:99", "Blocked", -50, 6)));
        assert!(!f.matches(&sample_ap("11:22:33:44:55:66", "Other", -45, 1)));
    }

    #[test]
    fn filters_by_rssi_and_channel() {
        let mut f = FilterRules {
            min_rssi: Some(-65),
            channels: vec![1, 6],
            ..Default::default()
        };
        assert!(f.matches(&sample_ap("AA:BB:CC:11:22:33", "Strong", -60, 6)));
        assert!(!f.matches(&sample_ap("AA:BB:CC:11:22:33", "Weak", -75, 6)));
        assert!(!f.matches(&sample_ap("AA:BB:CC:11:22:33", "WrongCh", -50, 11)));

        f.clear();
        assert!(f.matches(&sample_ap("AA:BB:CC:11:22:33", "WrongCh", -75, 11)));
    }
}
