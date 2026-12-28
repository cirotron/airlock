#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::backend::{
    DEFAULT_CMD_TIMEOUT, INTERACTIVE_CMD_TIMEOUT, WifiBackend, run_command_with_timeout,
};
use crate::model::{PasswordState, SecurityType, WifiProfile};

pub struct WindowsBackend;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowsActiveInterface {
    pub profile: Option<String>,
    pub ssid: Option<String>,
}

fn unique_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("airlock_{prefix}_{pid}_{nanos}"));
    fs::create_dir_all(&dir).map_err(|e| format!("No se pudo crear directorio temporal: {e}"))?;
    Ok(dir)
}

/// Single-pass XML entity decoder supporting predefined entities and numeric character references
/// without double-decoding (e.g. `&amp;lt;` -> `&lt;`, NOT `<`).
pub fn unescape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx + 1..];
        if let Some(semi_idx) = after_amp.find(';') {
            let entity = &after_amp[..semi_idx];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if entity.starts_with("#x") || entity.starts_with("#X") => {
                    u32::from_str_radix(&entity[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if entity.starts_with('#') => {
                    entity[1..].parse::<u32>().ok().and_then(char::from_u32)
                }
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after_amp[semi_idx + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after_amp;
    }

    out.push_str(rest);
    out
}

/// Extracts the raw XML slice inside `<tag>...</tag>` without decoding entities.
fn extract_xml_tag_slice<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    Some(&rest[..end])
}

/// Extracts raw XML element content decoding XML entities once and preserving leading/trailing spaces.
fn extract_xml_tag_raw(xml: &str, tag: &str) -> Option<String> {
    extract_xml_tag_slice(xml, tag).map(unescape_xml)
}

fn extract_xml_tag_trimmed(xml: &str, tag: &str) -> Option<String> {
    extract_xml_tag_raw(xml, tag).map(|s| s.trim().to_string())
}

/// Maps Windows WLAN XML `<authentication>` + `<encryption>` to [`SecurityType`].
/// Note: Open-system WEP uses `<authentication>open</authentication>` with `<encryption>WEP</encryption>`.
pub fn parse_windows_security(auth: &str, encryption: Option<&str>) -> SecurityType {
    if encryption.is_some_and(|e| e.trim().eq_ignore_ascii_case("wep")) {
        return SecurityType::Wep;
    }
    match auth.trim().to_ascii_lowercase().as_str() {
        "open" => SecurityType::Open,
        "shared" | "wep" => SecurityType::Wep,
        "wpa3sae" | "wpa3" => SecurityType::Wpa3,
        "wpa" | "wpa2" | "wpa3ent" | "wpa3ent192" => SecurityType::Enterprise,
        "wpapsk" | "wpa2psk" => SecurityType::Wpa,
        other if !other.is_empty() => SecurityType::Unknown(other.to_uppercase()),
        _ => SecurityType::Unknown(String::new()),
    }
}

pub fn parse_windows_profile_xml(
    xml: &str,
    active: Option<&WindowsActiveInterface>,
) -> Option<WifiProfile> {
    let profile_name = extract_xml_tag_raw(xml, "name")?;
    let ssid = extract_xml_tag_slice(xml, "SSID")
        .and_then(|ssid_block| extract_xml_tag_raw(ssid_block, "name"))
        .unwrap_or_else(|| profile_name.clone());

    let autoconnect = extract_xml_tag_trimmed(xml, "connectionMode")
        .map(|m| m.eq_ignore_ascii_case("auto"))
        .unwrap_or(false);

    let encryption = extract_xml_tag_trimmed(xml, "encryption");
    let security = extract_xml_tag_trimmed(xml, "authentication")
        .map(|a| parse_windows_security(&a, encryption.as_deref()))
        .unwrap_or(SecurityType::Unknown(String::new()));

    // Match by Profile name when available, otherwise by SSID only (never cross-compare profile_name == ssid).
    let is_active = active
        .map(|a| {
            if let Some(active_profile) = &a.profile {
                active_profile == &profile_name
            } else if let Some(active_ssid) = &a.ssid {
                active_ssid == &ssid
            } else {
                false
            }
        })
        .unwrap_or(false);

    let password = if security == SecurityType::Open {
        PasswordState::Loaded(None)
    } else {
        PasswordState::NotLoaded
    };

    Some(WifiProfile {
        id: profile_name,
        ssid,
        security,
        autoconnect,
        is_active,
        password,
    })
}

pub fn parse_windows_key_material(xml: &str) -> Option<String> {
    let protected = extract_xml_tag_trimmed(xml, "protected")
        .map(|p| p.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    if protected {
        return None;
    }
    extract_xml_tag_raw(xml, "keyMaterial").filter(|s| !s.is_empty())
}

pub fn parse_windows_active_interface(output: &str) -> WindowsActiveInterface {
    let mut info = WindowsActiveInterface::default();
    for line in output.lines() {
        let trimmed = line.trim();
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("SSID")
            && !upper.starts_with("BSSID")
            && let Some((_, val)) = trimmed.split_once(':')
        {
            let ssid = val.trim();
            if !ssid.is_empty() && info.ssid.is_none() {
                info.ssid = Some(ssid.to_string());
            }
        } else if (upper.starts_with("PROFILE") || upper.starts_with("PERFIL"))
            && let Some((_, val)) = trimmed.split_once(':')
        {
            let profile = val.trim();
            if !profile.is_empty() && info.profile.is_none() {
                info.profile = Some(profile.to_string());
            }
        }
    }
    info
}

fn remove_temp_dir_strict(dir: &Path, scrub_files: bool) -> Result<(), String> {
    let mut scrub_errors: Vec<String> = Vec::new();
    if scrub_files {
        match fs::read_dir(dir) {
            Ok(entries) => {
                for entry_res in entries {
                    match entry_res {
                        Ok(entry) => {
                            let path = entry.path();
                            if path.is_file() {
                                match fs::metadata(&path) {
                                    Ok(meta) => {
                                        let zeros = vec![0u8; meta.len() as usize];
                                        if let Err(e) = fs::write(&path, zeros) {
                                            scrub_errors.push(format!(
                                                "No se pudo sobrescribir {}: {e}",
                                                path.display()
                                            ));
                                        }
                                    }
                                    Err(e) => {
                                        scrub_errors.push(format!(
                                            "No se pudo leer metadata de {}: {e}",
                                            path.display()
                                        ));
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            scrub_errors.push(format!(
                                "Error al enumerar archivos temporales en {}: {e}",
                                dir.display()
                            ));
                        }
                    }
                }
            }
            Err(e) => {
                scrub_errors.push(format!(
                    "No se pudo listar el directorio temporal {} para sobrescribirlo: {e}",
                    dir.display()
                ));
            }
        }
    }

    let remove_res = fs::remove_dir_all(dir).map_err(|e| {
        format!(
            "No se pudo eliminar el directorio temporal {}: {e}",
            dir.display()
        )
    });

    match (scrub_errors.is_empty(), remove_res) {
        (true, Ok(())) => Ok(()),
        (false, Ok(())) => Err(scrub_errors.join("; ")),
        (true, Err(rm_err)) => Err(rm_err),
        (false, Err(rm_err)) => Err(format!("{}; {rm_err}", scrub_errors.join("; "))),
    }
}

fn combine_op_and_cleanup<T>(
    op_res: Result<T, String>,
    cleanup_res: Result<(), String>,
) -> Result<T, String> {
    match (op_res, cleanup_res) {
        (Ok(val), Ok(())) => Ok(val),
        (Ok(_), Err(clean_err)) => Err(clean_err),
        (Err(op_err), Ok(())) => Err(op_err),
        (Err(op_err), Err(clean_err)) => Err(format!(
            "{op_err}; además falló la limpieza de archivos temporales: {clean_err}"
        )),
    }
}

fn run_netsh(args: &[&str]) -> Result<String, String> {
    run_command_with_timeout("netsh", args, None, DEFAULT_CMD_TIMEOUT)
}

impl WifiBackend for WindowsBackend {
    fn platform_name(&self) -> &'static str {
        "Windows (netsh WLAN)"
    }

    fn list_profiles(&self) -> Result<Vec<WifiProfile>, String> {
        let active = run_netsh(&["wlan", "show", "interfaces"])
            .ok()
            .map(|out| parse_windows_active_interface(&out));

        let tmp = unique_temp_dir("list")?;
        let folder_arg = format!("folder={}", tmp.display());
        let res = run_netsh(&["wlan", "export", "profile", &folder_arg]);

        let mut profiles = Vec::new();
        let mut parse_errors: Vec<String> = Vec::new();
        if res.is_ok() {
            match fs::read_dir(&tmp) {
                Ok(entries) => {
                    for entry_res in entries {
                        match entry_res {
                            Ok(entry) => {
                                let path = entry.path();
                                if path.extension().and_then(|e| e.to_str()) == Some("xml") {
                                    match fs::read_to_string(&path) {
                                        Ok(xml) => {
                                            match parse_windows_profile_xml(&xml, active.as_ref()) {
                                                Some(p) => profiles.push(p),
                                                None => parse_errors.push(format!(
                                                    "No se pudo interpretar el perfil XML {}",
                                                    path.display()
                                                )),
                                            }
                                        }
                                        Err(e) => parse_errors.push(format!(
                                            "No se pudo leer {}: {e}",
                                            path.display()
                                        )),
                                    }
                                }
                            }
                            Err(e) => parse_errors.push(format!("Error al enumerar XML: {e}")),
                        }
                    }
                }
                Err(e) => parse_errors.push(format!(
                    "No se pudo leer el directorio temporal {}: {e}",
                    tmp.display()
                )),
            }
        }

        let cleanup_res = remove_temp_dir_strict(&tmp, false);
        let op_res = res.and_then(|_| {
            if parse_errors.is_empty() {
                Ok(())
            } else {
                Err(parse_errors.join("; "))
            }
        });
        combine_op_and_cleanup(op_res, cleanup_res)?;

        profiles.sort_by(|a, b| {
            b.is_active
                .cmp(&a.is_active)
                .then_with(|| a.ssid.to_lowercase().cmp(&b.ssid.to_lowercase()))
        });
        Ok(profiles)
    }

    fn get_password(&self, id: &str, _ssid: &str) -> Result<Option<String>, String> {
        let tmp = unique_temp_dir("key")?;
        let name_arg = format!("name={id}");
        let folder_arg = format!("folder={}", tmp.display());
        let res = run_netsh(&[
            "wlan",
            "export",
            "profile",
            &name_arg,
            "key=clear",
            &folder_arg,
        ]);

        let mut key = None;
        let mut read_err: Option<String> = None;
        if res.is_ok() {
            match fs::read_dir(&tmp) {
                Ok(entries) => {
                    for entry_res in entries {
                        match entry_res {
                            Ok(entry) => {
                                let path = entry.path();
                                if path.extension().and_then(|e| e.to_str()) == Some("xml") {
                                    match fs::read_to_string(&path) {
                                        Ok(xml) => {
                                            key = parse_windows_key_material(&xml);
                                            break;
                                        }
                                        Err(e) => {
                                            read_err =
                                                Some(format!("No se pudo leer XML de clave: {e}"));
                                            break;
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                read_err = Some(format!("Error al enumerar XML de clave: {e}"));
                                break;
                            }
                        }
                    }
                }
                Err(e) => {
                    read_err = Some(format!("No se pudo listar directorio temporal: {e}"));
                }
            }
        }
        let cleanup_res = remove_temp_dir_strict(&tmp, true);
        let op_res = res.and(match read_err {
            Some(e) => Err(e),
            None => Ok(()),
        });
        combine_op_and_cleanup(op_res, cleanup_res)?;
        Ok(key)
    }

    fn set_autoconnect(&self, id: &str, _ssid: &str, enabled: bool) -> Result<(), String> {
        let name_arg = format!("name={id}");
        let mode_arg = if enabled {
            "connectionmode=auto"
        } else {
            "connectionmode=manual"
        };
        run_netsh(&["wlan", "set", "profileparameter", &name_arg, mode_arg])?;
        Ok(())
    }

    fn forget(&self, id: &str, _ssid: &str) -> Result<(), String> {
        let name_arg = format!("name={id}");
        run_netsh(&["wlan", "delete", "profile", &name_arg])?;
        Ok(())
    }

    fn connect(&self, id: &str, _ssid: &str) -> Result<(), String> {
        let name_arg = format!("name={id}");
        run_command_with_timeout(
            "netsh",
            &["wlan", "connect", &name_arg],
            None,
            INTERACTIVE_CMD_TIMEOUT,
        )?;
        Ok(())
    }

    fn disconnect(&self, id: &str, ssid: &str) -> Result<(), String> {
        let iface_out = run_netsh(&["wlan", "show", "interfaces"])?;
        let active = parse_windows_active_interface(&iface_out);
        let matches = if let Some(active_profile) = &active.profile {
            active_profile == id
        } else if let Some(active_ssid) = &active.ssid {
            active_ssid == ssid
        } else {
            false
        };
        if !matches {
            return Err(format!(
                "La red «{ssid}» ya no es la conexión activa en Windows; no se desconectó otra red."
            ));
        }
        run_netsh(&["wlan", "disconnect"])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_wlan_xml_and_preserves_spaces_and_entities() {
        let xml = r#"
<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
    <name>Eventek &amp; Co</name>
    <SSIDConfig>
        <SSID>
            <name>Eventek &amp; Co</name>
        </SSID>
    </SSIDConfig>
    <connectionMode>manual</connectionMode>
    <MSM>
        <security>
            <authEncryption>
                <authentication>WPA2PSK</authentication>
                <encryption>AES</encryption>
            </authEncryption>
            <sharedKey>
                <protected>false</protected>
                <keyMaterial> secret&amp;lt;123&gt;&#x21; </keyMaterial>
            </sharedKey>
        </security>
    </MSM>
</WLANProfile>
"#;
        let active = WindowsActiveInterface {
            profile: Some("Eventek & Co".into()),
            ssid: Some("Eventek & Co".into()),
        };
        let profile = parse_windows_profile_xml(xml, Some(&active)).unwrap();
        assert_eq!(profile.ssid, "Eventek & Co");
        assert!(!profile.autoconnect);
        assert!(profile.is_active);
        assert_eq!(profile.security, SecurityType::Wpa);
        assert_eq!(
            parse_windows_key_material(xml),
            Some(" secret&lt;123>! ".to_string())
        );
    }

    #[test]
    fn detects_open_auth_with_wep_encryption_as_wep() {
        let xml = r#"
<WLANProfile>
    <name>OldWep</name>
    <SSIDConfig><SSID><name>OldWep</name></SSID></SSIDConfig>
    <connectionMode>manual</connectionMode>
    <MSM>
        <security>
            <authEncryption>
                <authentication>open</authentication>
                <encryption>WEP</encryption>
            </authEncryption>
        </security>
    </MSM>
</WLANProfile>
"#;
        let profile = parse_windows_profile_xml(xml, None).unwrap();
        assert_eq!(profile.security, SecurityType::Wep);
        assert_eq!(profile.password, PasswordState::NotLoaded);
    }

    #[test]
    fn active_matching_does_not_confuse_profile_name_with_ssid() {
        let xml = r#"
<WLANProfile>
    <name>OtherNet</name>
    <SSIDConfig><SSID><name>RealSSID</name></SSID></SSIDConfig>
    <connectionMode>auto</connectionMode>
    <MSM><security><authEncryption><authentication>open</authentication><encryption>none</encryption></authEncryption></security></MSM>
</WLANProfile>
"#;
        // Active interface is connected to SSID "OtherNet" (profile "RealOtherProfile")
        let active = WindowsActiveInterface {
            profile: Some("RealOtherProfile".into()),
            ssid: Some("OtherNet".into()),
        };
        let profile = parse_windows_profile_xml(xml, Some(&active)).unwrap();
        assert!(!profile.is_active);
    }

    #[test]
    fn unescape_xml_does_not_double_decode() {
        assert_eq!(unescape_xml("&amp;lt;&amp;amp;&#65;&#x42;"), "&lt;&amp;AB");
    }

    #[test]
    fn ssid_xml_entities_are_not_double_decoded() {
        let xml = r#"
<WLANProfile>
    <name>Net &amp;lt; 1</name>
    <SSIDConfig><SSID><name>Net &amp;lt; 1</name></SSID></SSIDConfig>
    <connectionMode>auto</connectionMode>
    <MSM><security><authEncryption><authentication>WPA2PSK</authentication></authEncryption></security></MSM>
</WLANProfile>
"#;
        let profile = parse_windows_profile_xml(xml, None).unwrap();
        assert_eq!(profile.ssid, "Net &lt; 1");
    }

    #[test]
    fn combines_netsh_and_cleanup_errors() {
        let err = combine_op_and_cleanup::<()>(
            Err("netsh failed".into()),
            Err("cannot delete temp".into()),
        )
        .unwrap_err();
        assert!(err.contains("netsh failed"));
        assert!(err.contains("cannot delete temp"));
    }
}
