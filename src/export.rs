use std::fs::{self, OpenOptions};
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use image::{GrayImage, ImageFormat, Luma};
use qrcode::{Color, QrCode};
use serde::Serialize;

use crate::model::{PasswordState, SecurityType, WifiProfile};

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
    password: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    password_error: Option<&'a str>,
    qr_payload: Option<String>,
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
            let mut out =
                String::from("ssid,security,autoconnect,password,qr_payload,password_error\n");
            for p in profiles {
                let (pass, err) = match &p.password {
                    PasswordState::Loaded(Some(pw)) => (pw.as_str(), ""),
                    PasswordState::Error(e) => ("", e.as_str()),
                    _ => ("", ""),
                };
                let qr = p.qr_payload().unwrap_or_default();
                out.push_str(&format!(
                    "{},{},{},{},{},{}\n",
                    escape_csv(&p.ssid),
                    escape_csv(p.security.label()),
                    p.autoconnect,
                    escape_csv(pass),
                    escape_csv(&qr),
                    escape_csv(err),
                ));
            }
            Ok(out)
        }
        ExportFormat::Json => {
            let records: Vec<ExportRecord<'_>> = profiles
                .iter()
                .map(|p| {
                    let (password, password_error) = match &p.password {
                        PasswordState::Loaded(Some(pw)) => (Some(pw.as_str()), None),
                        PasswordState::Error(e) => (None, Some(e.as_str())),
                        _ => (None, None),
                    };
                    ExportRecord {
                        ssid: &p.ssid,
                        security: p.security.label(),
                        autoconnect: p.autoconnect,
                        password,
                        password_error,
                        qr_payload: p.qr_payload(),
                    }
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
                let pass_display = match (&p.security, &p.password) {
                    (SecurityType::Open, _) => "(red abierta)".to_string(),
                    (_, PasswordState::Loaded(Some(pw))) => pw.clone(),
                    (_, PasswordState::Loaded(None)) => "(sin clave)".to_string(),
                    (_, PasswordState::Error(e)) => format!("(ERROR al leer clave: {e})"),
                    _ => "(clave no cargada)".to_string(),
                };
                let qr_display = match p.qr_payload() {
                    Some(qr) => qr,
                    None if p.security == SecurityType::Enterprise => {
                        "(no disponible para redes 802.1X)".to_string()
                    }
                    None => "(no disponible sin clave)".to_string(),
                };
                out.push_str(&format!(
                    "SSID: {}\nSeguridad: {}\nAuto-Connect: {}\nContraseña: {}\nQR: {}\n",
                    p.ssid,
                    p.security.label(),
                    if p.autoconnect { "sí" } else { "no" },
                    pass_display,
                    qr_display,
                ));
            }
            Ok(out)
        }
    }
}

fn sibling_temp_path(dest: &Path) -> Result<PathBuf, String> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let file_name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("export");
    Ok(parent.join(format!(".{file_name}.airlock-tmp-{pid}-{nanos}")))
}

/// Atomically writes sensitive bytes with restrictive owner-only permissions (`0600`) on Unix,
/// refusing to follow or overwrite symbolic links and never truncating the destination before
/// the full write succeeds.
pub fn write_restricted_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "Por seguridad no se permite sobrescribir el enlace simbólico {}",
            path.display()
        ));
    }

    let tmp_path = sibling_temp_path(path)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("Error al crear archivo temporal: {e}"))?;

    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Error al escribir archivo: {e}"));
    }
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "No se pudieron establecer permisos 0600 en el archivo: {e}"
            ));
        }
    }

    // Re-check symlink right before rename.
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Por seguridad no se permite sobrescribir el enlace simbólico {}",
            path.display()
        ));
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        #[cfg(windows)]
        {
            if path.exists() && fs::remove_file(path).is_ok() && fs::rename(&tmp_path, path).is_ok()
            {
                return Ok(());
            }
        }
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Error al mover archivo exportado a destino: {e}"));
    }

    Ok(())
}

/// Writes exported plaintext credentials with restrictive owner-only permissions (`0600`) on Unix.
pub fn write_restricted_file(path: &Path, content: &str) -> Result<(), String> {
    write_restricted_bytes(path, content.as_bytes())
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

    let mut png_bytes = Cursor::new(Vec::new());
    img.write_to(&mut png_bytes, ImageFormat::Png)
        .map_err(|e| format!("No se pudo codificar PNG: {e}"))?;
    write_restricted_bytes(path, png_bytes.get_ref())
        .map_err(|e| format!("No se pudo guardar PNG: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_profiles() -> Vec<WifiProfile> {
        vec![
            WifiProfile {
                id: "uuid-1".into(),
                ssid: "Eventek, \"Live\"".into(),
                security: SecurityType::Wpa,
                autoconnect: false,
                is_active: true,
                password: PasswordState::Loaded(Some("clave123".into())),
            },
            WifiProfile {
                id: "uuid-2".into(),
                ssid: "FailedNet".into(),
                security: SecurityType::Wpa,
                autoconnect: true,
                is_active: false,
                password: PasswordState::Error("permission denied".into()),
            },
        ]
    }

    #[test]
    fn exports_valid_csv_without_fake_nopass() {
        let csv = format_export(&sample_profiles(), ExportFormat::Csv).unwrap();
        assert!(csv.starts_with("ssid,security,autoconnect,password,qr_payload,password_error\n"));
        assert!(csv.contains("\"Eventek, \"\"Live\"\"\",WPA/WPA2,false,clave123,"));
        assert!(csv.contains("FailedNet,WPA/WPA2,true,,,permission denied"));
        assert!(!csv.contains("WIFI:T:nopass;S:FailedNet"));
    }

    #[test]
    fn exports_valid_json_with_error_field() {
        let json = format_export(&sample_profiles(), ExportFormat::Json).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed[0]["ssid"], "Eventek, \"Live\"");
        assert_eq!(parsed[0]["password"], "clave123");
        assert_eq!(parsed[1]["ssid"], "FailedNet");
        assert!(parsed[1]["password"].is_null());
        assert!(parsed[1]["qr_payload"].is_null());
        assert_eq!(parsed[1]["password_error"], "permission denied");
    }

    #[test]
    fn exports_txt_marks_password_error_and_omits_nopass_qr() {
        let txt = format_export(&sample_profiles(), ExportFormat::Txt).unwrap();
        assert!(txt.contains("Contraseña: (ERROR al leer clave: permission denied)"));
        assert!(txt.contains("QR: (no disponible sin clave)"));
        assert!(!txt.contains("WIFI:T:nopass;S:FailedNet"));
    }

    #[cfg(unix)]
    #[test]
    fn save_qr_png_sets_0600_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("airlock_qr_test_{}.png", std::process::id()));
        save_qr_png("WIFI:T:WPA;S:Test;P:secret;;", &path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let _ = std::fs::remove_file(&path);
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn write_restricted_bytes_refuses_symlinks() {
        use std::os::unix::fs::symlink;
        let target =
            std::env::temp_dir().join(format!("airlock_sym_target_{}.txt", std::process::id()));
        let link =
            std::env::temp_dir().join(format!("airlock_sym_link_{}.txt", std::process::id()));
        fs::write(&target, "original").unwrap();
        let _ = fs::remove_file(&link);
        symlink(&target, &link).unwrap();

        let res = write_restricted_bytes(&link, b"overwritten");
        assert!(res.is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "original");

        let _ = fs::remove_file(&link);
        let _ = fs::remove_file(&target);
    }
}
