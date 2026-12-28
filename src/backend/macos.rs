#![allow(dead_code)]

use std::collections::HashMap;

use crate::backend::{
    DEFAULT_CMD_TIMEOUT, INTERACTIVE_CMD_TIMEOUT, WifiBackend, run_command_with_timeout,
};
use crate::model::{PasswordState, SecurityType, WifiProfile};

pub struct MacosBackend;

const KNOWN_NETWORKS_PLIST: &str = "/Library/Preferences/com.apple.wifi.known-networks.plist";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacosKnownNetworkMeta {
    pub autoconnect: Option<bool>,
    pub security: Option<SecurityType>,
}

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

/// Parses `networksetup -listpreferredwirelessnetworks <dev>`.
/// Only skips the first header line (`Preferred networks on ...`) so an SSID that happens
/// to start with `"Preferred networks on"` is never discarded.
pub fn parse_macos_preferred_networks(output: &str) -> Vec<String> {
    let mut ssids = Vec::new();
    for (idx, line) in output.lines().enumerate() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if idx == 0 && line.starts_with("Preferred networks on") {
            continue;
        }
        let stripped = line.strip_prefix('\t').unwrap_or(line);
        if stripped.is_empty() {
            continue;
        }
        ssids.push(stripped.to_string());
    }
    ssids
}

pub fn parse_macos_current_ssid(output: &str) -> Option<String> {
    for line in output.lines() {
        if let Some((_, rest)) = line.split_once("Current Wi-Fi Network:") {
            let ssid = rest
                .strip_prefix(' ')
                .unwrap_or(rest)
                .trim_end_matches('\r');
            if !ssid.is_empty() {
                return Some(ssid.to_string());
            }
        }
    }
    None
}

pub fn parse_macos_security_type(raw: &str) -> SecurityType {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return SecurityType::Unknown(String::new());
    }
    if lower.contains("open") || lower == "none" {
        SecurityType::Open
    } else if lower.contains("wep") {
        SecurityType::Wep
    } else if lower.contains("enterprise") || lower.contains("802.1x") || lower.contains("eap") {
        SecurityType::Enterprise
    } else if lower.contains("wpa3") || lower.contains("sae") {
        SecurityType::Wpa3
    } else if lower.contains("wpa") {
        SecurityType::Wpa
    } else {
        SecurityType::Unknown(raw.trim().to_string())
    }
}

/// Escapes special characters (`\`, `:`, spaces) for `PlistBuddy` key paths.
pub fn escape_plistbuddy_key(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for ch in key.chars() {
        match ch {
            '\\' | ':' | ' ' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Extracts the body of a `<dict>...</dict>` starting at the beginning of `s`,
/// respecting nested `<dict>` elements. Returns `(body, remainder_after_closing_dict)`.
fn split_plist_dict(s: &str) -> Option<(&str, &str)> {
    let rest = s.strip_prefix("<dict>")?;
    let mut depth = 1usize;
    let mut pos = 0usize;
    while pos < rest.len() {
        let tail = &rest[pos..];
        let next_open = tail.find("<dict>");
        let next_close = tail.find("</dict>");
        match (next_open, next_close) {
            (_, None) => return None,
            (Some(o), Some(c)) if o < c => {
                depth += 1;
                pos += o + "<dict>".len();
            }
            (_, Some(c)) => {
                depth -= 1;
                if depth == 0 {
                    let body = &rest[..pos + c];
                    let after = &rest[pos + c + "</dict>".len()..];
                    return Some((body, after));
                }
                pos += c + "</dict>".len();
            }
        }
    }
    None
}

/// Finds the slice immediately following `<key>{key_name}</key>` ONLY at nesting depth 0
/// inside a `<dict>` body (ignoring keys inside nested `<dict>` or `<array>` elements).
fn find_top_level_plist_value<'a>(dict_body: &'a str, key_name: &str) -> Option<&'a str> {
    let target = format!("<key>{key_name}</key>");
    let mut depth = 0usize;
    let mut pos = 0usize;

    while pos < dict_body.len() {
        let tail = &dict_body[pos..];
        let Some(lt) = tail.find('<') else {
            break;
        };
        let tag_start = pos + lt;
        let rest = &dict_body[tag_start..];

        if depth == 0
            && let Some(after) = rest.strip_prefix(&target)
        {
            return Some(after.trim_start());
        }

        if rest.starts_with("<dict>") {
            depth += 1;
            pos = tag_start + "<dict>".len();
        } else if rest.starts_with("</dict>") {
            depth = depth.saturating_sub(1);
            pos = tag_start + "</dict>".len();
        } else if rest.starts_with("<array>") {
            depth += 1;
            pos = tag_start + "<array>".len();
        } else if rest.starts_with("</array>") {
            depth = depth.saturating_sub(1);
            pos = tag_start + "</array>".len();
        } else if let Some(gt) = rest.find('>') {
            pos = tag_start + gt + 1;
        } else {
            break;
        }
    }
    None
}

/// Parses XML output of `plutil -convert xml1 -o - /Library/Preferences/com.apple.wifi.known-networks.plist`
/// to extract per-SSID `AutoJoinDisabled` and `SecurityType` when readable.
pub fn parse_macos_known_networks_plist(xml: &str) -> HashMap<String, MacosKnownNetworkMeta> {
    let mut map = HashMap::new();
    let marker = "<key>wifi.network.ssid.";
    let mut cursor = xml;

    while let Some(idx) = cursor.find(marker) {
        let after_marker = &cursor[idx + marker.len()..];
        let Some(end_key) = after_marker.find("</key>") else {
            break;
        };
        let ssid = crate::backend::windows::unescape_xml(&after_marker[..end_key]);
        let after_key = after_marker[end_key + "</key>".len()..].trim_start();

        if let Some(after_empty) = after_key.strip_prefix("<dict/>") {
            map.insert(
                ssid,
                MacosKnownNetworkMeta {
                    autoconnect: Some(true),
                    security: None,
                },
            );
            cursor = after_empty;
            continue;
        }

        let Some((section, after_dict)) = split_plist_dict(after_key) else {
            cursor = after_key;
            continue;
        };

        let autoconnect =
            if let Some(val_part) = find_top_level_plist_value(section, "AutoJoinDisabled") {
                if val_part.starts_with("<true/>") {
                    Some(false)
                } else if val_part.starts_with("<false/>") {
                    Some(true)
                } else {
                    None
                }
            } else {
                // In macOS known-networks.plist, absence of AutoJoinDisabled means Auto-Join is enabled.
                Some(true)
            };

        let security = if let Some(val_part) = find_top_level_plist_value(section, "SecurityType")
            && let Some(s_rest) = val_part.strip_prefix("<string>")
        {
            s_rest
                .find("</string>")
                .map(|s_end| parse_macos_security_type(&s_rest[..s_end]))
        } else {
            None
        };

        map.insert(
            ssid,
            MacosKnownNetworkMeta {
                autoconnect,
                security,
            },
        );
        cursor = after_dict;
    }

    map
}

fn read_known_networks_metadata() -> HashMap<String, MacosKnownNetworkMeta> {
    run_cmd(
        "plutil",
        &["-convert", "xml1", "-o", "-", KNOWN_NETWORKS_PLIST],
    )
    .ok()
    .map(|xml| parse_macos_known_networks_plist(&xml))
    .unwrap_or_default()
}

fn run_cmd(program: &str, args: &[&str]) -> Result<String, String> {
    run_command_with_timeout(program, args, None, DEFAULT_CMD_TIMEOUT)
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
        let known_meta = read_known_networks_metadata();

        let mut profiles: Vec<WifiProfile> = ssids
            .into_iter()
            .map(|ssid| {
                let is_active = active_ssid.as_deref() == Some(ssid.as_str());
                let meta = known_meta.get(&ssid);
                let security = meta
                    .and_then(|m| m.security.clone())
                    .unwrap_or_else(|| SecurityType::Unknown("Desconocida".to_string()));
                let autoconnect = meta.and_then(|m| m.autoconnect).unwrap_or(true);
                let password = if security == SecurityType::Open {
                    PasswordState::Loaded(None)
                } else {
                    PasswordState::NotLoaded
                };

                WifiProfile {
                    id: ssid.clone(),
                    ssid,
                    security,
                    autoconnect,
                    is_active,
                    password,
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
        match run_command_with_timeout(
            "security",
            &[
                "find-generic-password",
                "-D",
                "AirPort network password",
                "-a",
                ssid,
                "-w",
            ],
            None,
            INTERACTIVE_CMD_TIMEOUT,
        ) {
            Ok(out) => {
                // Strip only trailing newline characters, preserving leading/trailing spaces.
                let pass = out.trim_end_matches(&['\r', '\n'][..]);
                if pass.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(pass.to_string()))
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
        let escaped_ssid = escape_plistbuddy_key(ssid);
        let key_path = format!("wifi.network.ssid.{escaped_ssid}:AutoJoinDisabled");
        let disabled_val = if enabled { "false" } else { "true" };

        let set_res = run_cmd(
            "/usr/libexec/PlistBuddy",
            &[
                "-c",
                &format!("Set :{key_path} {disabled_val}"),
                KNOWN_NETWORKS_PLIST,
            ],
        );
        if set_res.is_ok() {
            return Ok(());
        }

        // If AutoJoinDisabled did not exist yet in the network dict, create it with `Add`.
        let add_res = run_cmd(
            "/usr/libexec/PlistBuddy",
            &[
                "-c",
                &format!("Add :{key_path} bool {disabled_val}"),
                KNOWN_NETWORKS_PLIST,
            ],
        );
        match add_res {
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
        // Connect via CoreWLAN (JXA) passing SSID and optional password over stdin (JSON)
        // so the password is never exposed in process command-line arguments (`argv`).
        let pass = self.get_password(ssid, ssid).ok().flatten();
        let payload = serde_json::json!({
            "ssid": ssid,
            "password": pass,
        })
        .to_string();

        let jxa = r#"
ObjC.import('Foundation');
ObjC.import('CoreWLAN');
const data = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
const raw = ObjC.unwrap($.NSString.alloc.initWithDataEncoding(data, $.NSUTF8StringEncoding));
const cfg = JSON.parse(raw);
const iface = $.CWWiFiClient.sharedWiFiClient.interface;
if (!iface) { throw new Error('Sin interfaz Wi-Fi'); }
const errRef = Ref();
const nets = iface.scanForNetworksWithNameError(cfg.ssid, errRef);
if (!nets || nets.count === 0) { throw new Error('Red no encontrada en el entorno: ' + cfg.ssid); }
const target = nets.anyObject;
const ok = iface.associateToNetworkPasswordError(target, cfg.password ? cfg.password : $(), errRef);
if (!ok) {
    const desc = errRef[0] ? ObjC.unwrap(errRef[0].localizedDescription) : 'error desconocido';
    throw new Error('No se pudo conectar: ' + desc);
}
"#;
        run_command_with_timeout(
            "/usr/bin/osascript",
            &["-l", "JavaScript", "-e", jxa],
            Some(payload.as_bytes()),
            INTERACTIVE_CMD_TIMEOUT,
        )?;
        Ok(())
    }

    fn disconnect(&self, _id: &str, _ssid: &str) -> Result<(), String> {
        // Disassociate cleanly via CoreWLAN (JXA) without power-cycling the Wi-Fi radio,
        // avoiding an immediate automatic reconnect.
        run_cmd(
            "/usr/bin/osascript",
            &[
                "-l",
                "JavaScript",
                "-e",
                "ObjC.import('CoreWLAN'); const iface = $.CWWiFiClient.sharedWiFiClient.interface; if (!iface) { throw new Error('Sin interfaz Wi-Fi'); } iface.disassociate;",
            ],
        )
        .map_err(|e| {
            format!(
                "No se pudo desasociar la red Wi-Fi en macOS (puede requerir permisos de ubicación/admin): {e}"
            )
        })?;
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
    fn parses_macos_preferred_list_including_literal_prefix_ssid() {
        let sample = "\
Preferred networks on en0:
\tEventek4G
\tPreferred networks on stage
\tLoco5AC:9C05D69A8B58
";
        assert_eq!(
            parse_macos_preferred_networks(sample),
            vec![
                "Eventek4G",
                "Preferred networks on stage",
                "Loco5AC:9C05D69A8B58"
            ]
        );
    }

    #[test]
    fn escapes_plistbuddy_colons_and_spaces() {
        assert_eq!(
            escape_plistbuddy_key(r"Loco5AC:9C 05\x"),
            r"Loco5AC\:9C\ 05\\x"
        );
    }

    #[test]
    fn parses_macos_current_network() {
        assert_eq!(
            parse_macos_current_ssid("Current Wi-Fi Network: Eventek4G\n"),
            Some("Eventek4G".to_string())
        );
    }

    #[test]
    fn parses_macos_known_networks_plist_meta() {
        let xml = r#"
<plist version="1.0">
<dict>
    <key>wifi.network.ssid.Eventek4G</key>
    <dict>
        <key>AutoJoinDisabled</key>
        <true/>
        <key>SecurityType</key>
        <string>WPA/WPA2 Personal</string>
    </dict>
    <key>wifi.network.ssid.Guest</key>
    <dict>
        <key>SecurityType</key>
        <string>Open</string>
    </dict>
</dict>
</plist>
"#;
        let meta = parse_macos_known_networks_plist(xml);
        assert_eq!(meta["Eventek4G"].autoconnect, Some(false));
        assert_eq!(meta["Eventek4G"].security, Some(SecurityType::Wpa));
        assert_eq!(meta["Guest"].autoconnect, Some(true));
        assert_eq!(meta["Guest"].security, Some(SecurityType::Open));
    }

    #[test]
    fn empty_dict_does_not_steal_next_network_metadata() {
        let xml = r#"
<plist version="1.0">
<dict>
    <key>wifi.network.ssid.EmptyNet</key>
    <dict/>
    <key>wifi.network.ssid.RealNet</key>
    <dict>
        <key>AutoJoinDisabled</key>
        <true/>
        <key>SecurityType</key>
        <string>WPA3 Personal</string>
    </dict>
</dict>
</plist>
"#;
        let meta = parse_macos_known_networks_plist(xml);
        assert_eq!(meta["EmptyNet"].autoconnect, Some(true));
        assert_eq!(meta["EmptyNet"].security, None);
        assert_eq!(meta["RealNet"].autoconnect, Some(false));
        assert_eq!(meta["RealNet"].security, Some(SecurityType::Wpa3));
    }

    #[test]
    fn nested_dict_keys_do_not_override_top_level_network_metadata() {
        let xml = r#"
<plist version="1.0">
<dict>
    <key>wifi.network.ssid.Studio5G</key>
    <dict>
        <key>NestedMeta</key>
        <dict>
            <key>SecurityType</key>
            <string>Open</string>
            <key>AutoJoinDisabled</key>
            <true/>
        </dict>
        <key>SecurityType</key>
        <string>WPA3 Personal</string>
        <key>AutoJoinDisabled</key>
        <false/>
    </dict>
</dict>
</plist>
"#;
        let meta = parse_macos_known_networks_plist(xml);
        assert_eq!(meta["Studio5G"].security, Some(SecurityType::Wpa3));
        assert_eq!(meta["Studio5G"].autoconnect, Some(true));
    }
}
