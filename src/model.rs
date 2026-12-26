use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum SecurityType {
    Open,
    Wep,
    Wpa,
    Wpa3,
    Enterprise,
    Unknown(String),
}

impl SecurityType {
    pub fn label(&self) -> &str {
        match self {
            SecurityType::Open => "Abierta",
            SecurityType::Wep => "WEP",
            SecurityType::Wpa => "WPA/WPA2",
            SecurityType::Wpa3 => "WPA3",
            SecurityType::Enterprise => "802.1X",
            SecurityType::Unknown(s) if !s.is_empty() => s.as_str(),
            SecurityType::Unknown(_) => "—",
        }
    }

    /// Standard ZXing Wi-Fi QR `T:` field value.
    pub fn qr_auth_type(&self) -> &'static str {
        match self {
            SecurityType::Open => "nopass",
            SecurityType::Wep => "WEP",
            SecurityType::Wpa
            | SecurityType::Wpa3
            | SecurityType::Enterprise
            | SecurityType::Unknown(_) => "WPA",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordState {
    NotLoaded,
    Loading,
    Loaded(Option<String>),
    Error(String),
}

#[derive(Debug, Clone)]
pub struct WifiProfile {
    /// Platform-specific unique identifier (UUID on Linux, SSID on macOS/Windows).
    pub id: String,
    pub ssid: String,
    pub security: SecurityType,
    pub autoconnect: bool,
    pub is_active: bool,
    pub password: PasswordState,
}

impl WifiProfile {
    pub fn qr_payload(&self) -> String {
        let pass = match &self.password {
            PasswordState::Loaded(Some(p)) => Some(p.as_str()),
            _ => None,
        };
        wifi_qr_payload(&self.ssid, &self.security, pass)
    }
}

/// Escapes special characters (`\`, `;`, `,`, `"`, `:`) for the ZXing `WIFI:` QR format.
pub fn escape_wifi_qr(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' | ';' | ',' | '"' | ':' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Builds a standard `WIFI:T:...;S:...;P:...;;` payload readable by iOS and Android cameras.
pub fn wifi_qr_payload(ssid: &str, security: &SecurityType, password: Option<&str>) -> String {
    let auth = match (security, password) {
        (SecurityType::Open, _) => "nopass",
        (_, None) | (_, Some("")) => "nopass",
        _ => security.qr_auth_type(),
    };
    let esc_ssid = escape_wifi_qr(ssid);
    match password {
        Some(p) if !p.is_empty() && auth != "nopass" => {
            format!("WIFI:T:{auth};S:{esc_ssid};P:{};;", escape_wifi_qr(p))
        }
        _ => format!("WIFI:T:nopass;S:{esc_ssid};;"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_special_characters_in_qr() {
        assert_eq!(
            escape_wifi_qr(r#"Loco5AC:9C05;a,b"c\d"#),
            r#"Loco5AC\:9C05\;a\,b\"c\\d"#
        );
    }

    #[test]
    fn builds_wpa_qr_payload() {
        let payload = wifi_qr_payload("Eventek4G", &SecurityType::Wpa, Some("pass:123;"));
        assert_eq!(payload, r"WIFI:T:WPA;S:Eventek4G;P:pass\:123\;;;");
    }

    #[test]
    fn builds_open_qr_payload() {
        let payload = wifi_qr_payload("INVITADOS", &SecurityType::Open, None);
        assert_eq!(payload, "WIFI:T:nopass;S:INVITADOS;;");
    }
}
