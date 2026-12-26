use std::path::Path;

use image::{GrayImage, Luma};
use qrcode::{Color, QrCode};
use serde::Serialize;

use crate::model::{PasswordState, WifiProfile};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Csv,
    Json,
    Txt,
}

impl ExportFormat {
    pub fn extension(self) -> &'static str {
        match self {
            ExportFormat::Csv => "csv",
            ExportFormat::Json => "json",
            ExportFormat::Txt => "txt",
        }
    }

    pub fn filter_name(self) -> &'static str {
        match self {
            ExportFormat::Csv => "CSV",
            ExportFormat::Json => "JSON",
            ExportFormat::Txt => "Texto",
        }
    }
}

#[derive(Serialize)]
struct ExportRecord<'a> {
    ssid: &'a str,
    security: &'a str,
    autoconnect: bool,
    password: String,
    qr_payload: String,
}

fn password_as_str(profile: &WifiProfile) -> &str {
    match &profile.password {
        PasswordState::Loaded(Some(p)) => p.as_str(),
        _ => "",
    }
}

fn escape_csv(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') || value.contains('\r') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

pub fn format_export(profiles: &[WifiProfile], format: ExportFormat) -> Result<String, String> {
    match format {
        ExportFormat::Csv => {
            let mut out = String::from("ssid,security,autoconnect,password,qr_payload\n");
            for p in profiles {
                out.push_str(&format!(
                    "{},{},{},{},{}\n",
                    escape_csv(&p.ssid),
                    escape_csv(p.security.label()),
                    p.autoconnect,
                    escape_csv(password_as_str(p)),
                    escape_csv(&p.qr_payload()),
                ));
            }
            Ok(out)
        }
        ExportFormat::Json => {
            let records: Vec<ExportRecord<'_>> = profiles
                .iter()
                .map(|p| ExportRecord {
                    ssid: &p.ssid,
                    security: p.security.label(),
                    autoconnect: p.autoconnect,
                    password: password_as_str(p).to_string(),
                    qr_payload: p.qr_payload(),
                })
                .collect();
            serde_json::to_string_pretty(&records)
                .map_err(|e| format!("Error al serializar JSON: {e}"))
        }
        ExportFormat::Txt => {
            let mut out = String::new();
            for (idx, p) in profiles.iter().enumerate() {
                if idx > 0 {
                    out.push_str("\n---\n");
                }
                let pass = password_as_str(p);
                let pass_display = if pass.is_empty() { "(sin clave)" } else { pass };
                out.push_str(&format!(
                    "SSID: {}\nSeguridad: {}\nAuto-Connect: {}\nContraseña: {}\nQR: {}\n",
                    p.ssid,
                    p.security.label(),
                    if p.autoconnect { "sí" } else { "no" },
                    pass_display,
                    p.qr_payload(),
                ));
            }
            Ok(out)
        }
    }
}

pub fn save_qr_png(payload: &str, path: &Path) -> Result<(), String> {
    let code = QrCode::new(payload.as_bytes())
        .map_err(|e| format!("No se pudo generar el código QR: {e}"))?;
    let width = code.width();
    let quiet_zone = 4usize;
    let scale = 12usize;
    let img_size = ((width + quiet_zone * 2) * scale) as u32;

    let mut img = GrayImage::from_pixel(img_size, img_size, Luma([255u8]));
    for y in 0..width {
        for x in 0..width {
            if code[(x, y)] == Color::Dark {
                let px0 = ((x + quiet_zone) * scale) as u32;
                let py0 = ((y + quiet_zone) * scale) as u32;
                for dy in 0..scale as u32 {
                    for dx in 0..scale as u32 {
                        img.put_pixel(px0 + dx, py0 + dy, Luma([0u8]));
                    }
                }
            }
        }
    }

    img.save(path)
        .map_err(|e| format!("No se pudo guardar PNG: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SecurityType;

    fn sample_profiles() -> Vec<WifiProfile> {
        vec![WifiProfile {
            id: "uuid-1".into(),
            ssid: "Eventek, \"Live\"".into(),
            security: SecurityType::Wpa,
            autoconnect: false,
            is_active: true,
            password: PasswordState::Loaded(Some("clave123".into())),
        }]
    }

    #[test]
    fn exports_valid_csv() {
        let csv = format_export(&sample_profiles(), ExportFormat::Csv).unwrap();
        assert!(csv.starts_with("ssid,security,autoconnect,password,qr_payload\n"));
        assert!(csv.contains("\"Eventek, \"\"Live\"\"\",WPA/WPA2,false,clave123,"));
    }

    #[test]
    fn exports_valid_json() {
        let json = format_export(&sample_profiles(), ExportFormat::Json).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed[0]["ssid"], "Eventek, \"Live\"");
        assert_eq!(parsed[0]["password"], "clave123");
    }
}
