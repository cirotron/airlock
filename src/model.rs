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
    /// Returns `None` for 802.1X/Enterprise networks which cannot be encoded as personal WPA QR.
    pub fn qr_auth_type(&self) -> Option<&'static str> {
        match self {
            SecurityType::Open => Some("nopass"),
            SecurityType::Wep => Some("WEP"),
            SecurityType::Wpa | SecurityType::Wpa3 | SecurityType::Unknown(_) => Some("WPA"),
            SecurityType::Enterprise => None,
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
    /// Platform-specific unique identifier (UUID on Linux, profile name on Windows, SSID on macOS).
    pub id: String,
    pub ssid: String,
    pub security: SecurityType,
    pub autoconnect: bool,
    pub is_active: bool,
    pub password: PasswordState,
}

impl WifiProfile {
    /// Returns a standard `WIFI:` QR payload, or `None` if this is an Enterprise network
    /// or a protected network whose password has not been loaded or failed to read.
    pub fn qr_payload(&self) -> Option<String> {
        if self.security == SecurityType::Enterprise {
            return None;
        }
        let pass = match &self.password {
            PasswordState::Loaded(Some(p)) => Some(p.as_str()),
            PasswordState::Loaded(None) => None,
            PasswordState::NotLoaded | PasswordState::Loading | PasswordState::Error(_) => {
                if self.security == SecurityType::Open {
                    None
                } else {
                    return None;
                }
            }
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
///
/// Returns `None` for Enterprise (802.1X) networks and for protected networks when no password
/// is available so we never emit a misleading `WIFI:T:nopass` or broken WPA-personal QR code.
pub fn wifi_qr_payload(
    ssid: &str,
    security: &SecurityType,
    password: Option<&str>,
) -> Option<String> {
    let auth = security.qr_auth_type()?;
    let esc_ssid = escape_wifi_qr(ssid);
    match security {
        SecurityType::Open => Some(format!("WIFI:T:nopass;S:{esc_ssid};;")),
        _ => match password {
            Some(p) if !p.is_empty() => Some(format!(
                "WIFI:T:{auth};S:{esc_ssid};P:{};;",
                escape_wifi_qr(p)
            )),
            _ => None,
        },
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
        assert_eq!(
            payload.as_deref(),
            Some(r"WIFI:T:WPA;S:Eventek4G;P:pass\:123\;;;")
        );
    }

    #[test]
    fn returns_none_for_protected_or_enterprise_networks() {
        assert_eq!(wifi_qr_payload("Test", &SecurityType::Wpa, None), None);
        assert_eq!(wifi_qr_payload("Test", &SecurityType::Wpa3, Some("")), None);
        assert_eq!(wifi_qr_payload("Test", &SecurityType::Wep, None), None);
        assert_eq!(
            wifi_qr_payload("CorpWiFi", &SecurityType::Enterprise, Some("secret")),
            None
        );
    }

    #[test]
    fn builds_open_qr_payload() {
        let payload = wifi_qr_payload("INVITADOS", &SecurityType::Open, None);
        assert_eq!(payload.as_deref(), Some("WIFI:T:nopass;S:INVITADOS;;"));
    }
}
