#![allow(dead_code)]

use std::process::Command;

use crate::backend::WifiBackend;
use crate::model::{PasswordState, SecurityType, WifiProfile};

pub struct MacosBackend;

pub fn parse_macos_wifi_device(hardware_ports_output: &str) -> Option<String> {
    let mut is_wifi_section = false;
    for line in hardware_ports_output.lines() {
        let trimmed = line.trim();
        if let Some(port) = trimmed.strip_prefix("Hardware Port:") {
            let p = port.trim().to_ascii_lowercase();
            is_wifi_section = p.contains("wi-fi") || p.contains("airport");
        } else if is_wifi_section && let Some(dev) = trimmed.strip_prefix("Device:") {
            let d = dev.trim();
            if !d.is_empty() {
                return Some(d.to_string());
            }
        }
    }
    None
}

pub fn parse_macos_preferred_networks(output: &str) -> Vec<String> {
    let mut ssids = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Preferred networks on") {
            continue;
        }
        ssids.push(trimmed.to_string());
    }
    ssids
}

pub fn parse_macos_current_ssid(output: &str) -> Option<String> {
    for line in output.lines() {
        if let Some((_, rest)) = line.split_once("Current Wi-Fi Network:") {
            let ssid = rest.trim();
            if !ssid.is_empty() {
                return Some(ssid.to_string());
            }
        }
    }
    None
}

fn run_cmd(program: &str, args: &[&str]) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| format!("No se pudo ejecutar {program}: {e}"))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        Err(if detail.is_empty() {
            format!("{program} falló con código {:?}", output.status.code())
        } else {
            detail
        })
    }
}

fn detect_wifi_device() -> Result<String, String> {
    let out = run_cmd("networksetup", &["-listallhardwareports"])?;
    parse_macos_wifi_device(&out)
        .ok_or_else(|| "No se encontró interfaz Wi-Fi en macOS".to_string())
}

impl WifiBackend for MacosBackend {
    fn platform_name(&self) -> &'static str {
        "macOS (networksetup + Keychain)"
    }

    fn list_profiles(&self) -> Result<Vec<WifiProfile>, String> {
        let dev = detect_wifi_device()?;
        let active_ssid = run_cmd("networksetup", &["-getairportnetwork", &dev])
            .ok()
            .and_then(|out| parse_macos_current_ssid(&out));

        let preferred_out = run_cmd("networksetup", &["-listpreferredwirelessnetworks", &dev])?;
        let ssids = parse_macos_preferred_networks(&preferred_out);

        let mut profiles: Vec<WifiProfile> = ssids
            .into_iter()
            .map(|ssid| {
                let is_active = active_ssid.as_deref() == Some(ssid.as_str());
                WifiProfile {
                    id: ssid.clone(),
                    ssid,
                    security: SecurityType::Unknown("Keychain".to_string()),
                    autoconnect: true,
                    is_active,
                    password: PasswordState::NotLoaded,
                }
            })
            .collect();

        profiles.sort_by(|a, b| {
            b.is_active
                .cmp(&a.is_active)
                .then_with(|| a.ssid.to_lowercase().cmp(&b.ssid.to_lowercase()))
        });
        Ok(profiles)
    }

    fn get_password(&self, _id: &str, ssid: &str) -> Result<Option<String>, String> {
        match run_cmd(
            "security",
            &[
                "find-generic-password",
                "-D",
                "AirPort network password",
                "-a",
                ssid,
                "-w",
            ],
        ) {
            Ok(out) => {
                let pass = out.trim().to_string();
                if pass.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(pass))
                }
            }
            Err(e) if e.contains("could not be found") => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn set_autoconnect(&self, _id: &str, ssid: &str, enabled: bool) -> Result<(), String> {
        // On modern macOS, per-SSID Auto-Join is stored in com.apple.wifi.known-networks.plist
        // and requires administrator privileges or CoreWLAN entitlement.
        let val = if enabled { "true" } else { "false" };
        let key_path = format!("wifi.network.ssid.{ssid}:AutoJoinDisabled");
        let disabled_val = if enabled { "false" } else { "true" };
        let plist = "/Library/Preferences/com.apple.wifi.known-networks.plist";

        let res = run_cmd(
            "/usr/libexec/PlistBuddy",
            &["-c", &format!("Set :{key_path} {disabled_val}"), plist],
        );
        match res {
            Ok(_) => Ok(()),
            Err(_) => Err(format!(
                "En macOS cambiar Auto-Join ({val}) por red requiere permisos de administrador en Ajustes del Sistema > Wi-Fi o ejecutar con sudo."
            )),
        }
    }

    fn forget(&self, _id: &str, ssid: &str) -> Result<(), String> {
        let dev = detect_wifi_device()?;
        run_cmd(
            "networksetup",
            &["-removepreferredwirelessnetwork", &dev, ssid],
        )?;
        Ok(())
    }

    fn connect(&self, _id: &str, ssid: &str) -> Result<(), String> {
        let dev = detect_wifi_device()?;
        if let Ok(Some(pass)) = self.get_password(ssid, ssid) {
            run_cmd("networksetup", &["-setairportnetwork", &dev, ssid, &pass])?;
        } else {
            run_cmd("networksetup", &["-setairportnetwork", &dev, ssid])?;
        }
        Ok(())
    }

    fn disconnect(&self, _id: &str, _ssid: &str) -> Result<(), String> {
        let dev = detect_wifi_device()?;
        // Toggle Wi-Fi power or disassociate via networksetup
        run_cmd("networksetup", &["-setairportpower", &dev, "off"])?;
        run_cmd("networksetup", &["-setairportpower", &dev, "on"])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_macos_hardware_ports() {
        let sample = "\
Hardware Port: USB 10/100/1000 LAN
Device: en5
Ethernet Address: 00:11:22:33:44:55

Hardware Port: Wi-Fi
Device: en0
Ethernet Address: aa:bb:cc:dd:ee:ff
";
        assert_eq!(parse_macos_wifi_device(sample), Some("en0".to_string()));
    }

    #[test]
    fn parses_macos_preferred_list() {
        let sample = "\
Preferred networks on en0:
\tEventek4G
\tLoco5AC:9C05D69A8B58
";
        assert_eq!(
            parse_macos_preferred_networks(sample),
            vec!["Eventek4G", "Loco5AC:9C05D69A8B58"]
        );
    }

    #[test]
    fn parses_macos_current_network() {
        assert_eq!(
            parse_macos_current_ssid("Current Wi-Fi Network: Eventek4G\n"),
            Some("Eventek4G".to_string())
        );
    }
}
