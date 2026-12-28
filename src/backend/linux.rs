#![allow(dead_code)]

use crate::backend::{
    DEFAULT_CMD_TIMEOUT, INTERACTIVE_CMD_TIMEOUT, WifiBackend, run_command_with_timeout,
};
use crate::model::{PasswordState, SecurityType, WifiProfile};

pub struct LinuxBackend;

/// Splits a `nmcli -t` (terse) line on unescaped `:` characters and unescapes `\:` and `\\`.
pub fn split_nmcli_terse(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars();

    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                current.push(next);
            } else {
                current.push('\\');
            }
        } else if ch == ':' {
            fields.push(std::mem::take(&mut current));
        } else {
            current.push(ch);
        }
    }
    fields.push(current);
    fields
}

/// Maps NetworkManager `802-11-wireless-security.key-mgmt`.
/// Note: in NetworkManager, an open network has NO `802-11-wireless-security` setting (`""`),
/// whereas `key-mgmt=none` indicates static WEP.
pub fn parse_key_mgmt(raw: &str) -> SecurityType {
    match raw.trim().to_lowercase().as_str() {
        "" => SecurityType::Open,
        "none" | "ieee8021x" | "wep" => SecurityType::Wep,
        "wpa-psk" | "wpa-none" => SecurityType::Wpa,
        "sae" => SecurityType::Wpa3,
        "wpa-eap" | "wpa-eap-suite-b-192" => SecurityType::Enterprise,
        other => SecurityType::Unknown(other.to_uppercase()),
    }
}

pub fn parse_nmcli_list(output: &str) -> Vec<WifiProfile> {
    let mut profiles = Vec::new();
    for line in output.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let fields = split_nmcli_terse(line);
        if fields.len() < 5 {
            continue;
        }
        let uuid = fields[0].trim();
        let conn_type = fields[1].trim();
        if conn_type != "802-11-wireless" {
            continue;
        }
        let autoconnect = fields[2].trim().eq_ignore_ascii_case("yes");
        let is_active = fields[3].trim().eq_ignore_ascii_case("yes");
        let name = fields[4].clone();

        profiles.push(WifiProfile {
            id: uuid.to_string(),
            ssid: name,
            security: SecurityType::Unknown(String::new()),
            autoconnect,
            is_active,
            password: PasswordState::NotLoaded,
        });
    }
    profiles
}

/// Parses `nmcli -e no -s -g psk,wep-tx-keyidx,wep-key0,wep-key1,wep-key2,wep-key3` output,
/// preserving leading/trailing spaces in passwords and honoring `wep-tx-keyidx` (0..=3).
pub fn parse_nmcli_password_output(output: &str) -> Option<String> {
    let lines: Vec<&str> = output
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();

    if let Some(psk) = lines.first().copied()
        && !psk.is_empty()
    {
        return Some(psk.to_string());
    }

    let tx_idx = lines
        .get(1)
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&i| i < 4)
        .unwrap_or(0);

    let wep_keys: Vec<&str> = (0..4)
        .map(|i| lines.get(2 + i).copied().unwrap_or(""))
        .collect();

    if let Some(&active_wep) = wep_keys.get(tx_idx)
        && !active_wep.is_empty()
    {
        return Some(active_wep.to_string());
    }

    wep_keys
        .into_iter()
        .find(|k| !k.is_empty())
        .map(ToString::to_string)
}

fn run_nmcli(args: &[&str]) -> Result<String, String> {
    run_command_with_timeout("nmcli", args, None, DEFAULT_CMD_TIMEOUT)
}

fn fetch_profile_metadata(uuid: &str) -> (Option<String>, SecurityType) {
    // `-e no` disables nmcli's backslash escaping so SSIDs with `:` or `\` are returned verbatim.
    let Ok(out) = run_nmcli(&[
        "-e",
        "no",
        "-g",
        "802-11-wireless.ssid,802-11-wireless-security.key-mgmt",
        "connection",
        "show",
        "uuid",
        uuid,
    ]) else {
        return (None, SecurityType::Unknown(String::new()));
    };
    let mut lines = out.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
    let ssid = lines
        .next()
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let key_mgmt = lines.next().unwrap_or("");
    (ssid, parse_key_mgmt(key_mgmt))
}

impl WifiBackend for LinuxBackend {
    fn platform_name(&self) -> &'static str {
        "Linux (NetworkManager)"
    }

    fn list_profiles(&self) -> Result<Vec<WifiProfile>, String> {
        let out = run_nmcli(&[
            "-t",
            "-f",
            "UUID,TYPE,AUTOCONNECT,ACTIVE,NAME",
            "connection",
            "show",
        ])?;
        let mut profiles = parse_nmcli_list(&out);

        for profile in &mut profiles {
            let (ssid_opt, security) = fetch_profile_metadata(&profile.id);
            if let Some(ssid) = ssid_opt {
                profile.ssid = ssid;
            }
            profile.security = security;
            if profile.security == SecurityType::Open {
                profile.password = PasswordState::Loaded(None);
            }
        }

        profiles.sort_by(|a, b| {
            b.is_active
                .cmp(&a.is_active)
                .then_with(|| a.ssid.to_lowercase().cmp(&b.ssid.to_lowercase()))
        });
        Ok(profiles)
    }

    fn get_password(&self, id: &str, _ssid: &str) -> Result<Option<String>, String> {
        // `-e no` disables escaping so passwords with `:` or `\` are preserved verbatim.
        let out = run_nmcli(&[
            "-e",
            "no",
            "-s",
            "-g",
            "802-11-wireless-security.psk,802-11-wireless-security.wep-tx-keyidx,802-11-wireless-security.wep-key0,802-11-wireless-security.wep-key1,802-11-wireless-security.wep-key2,802-11-wireless-security.wep-key3",
            "connection",
            "show",
            "uuid",
            id,
        ])?;
        Ok(parse_nmcli_password_output(&out))
    }

    fn set_autoconnect(&self, id: &str, _ssid: &str, enabled: bool) -> Result<(), String> {
        let val = if enabled { "yes" } else { "no" };
        run_nmcli(&[
            "connection",
            "modify",
            "uuid",
            id,
            "connection.autoconnect",
            val,
        ])?;
        Ok(())
    }

    fn forget(&self, id: &str, _ssid: &str) -> Result<(), String> {
        run_nmcli(&["connection", "delete", "uuid", id])?;
        Ok(())
    }

    fn connect(&self, id: &str, _ssid: &str) -> Result<(), String> {
        run_command_with_timeout(
            "nmcli",
            &["connection", "up", "uuid", id],
            None,
            INTERACTIVE_CMD_TIMEOUT,
        )?;
        Ok(())
    }

    fn disconnect(&self, id: &str, _ssid: &str) -> Result<(), String> {
        run_nmcli(&["connection", "down", "uuid", id])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_escaped_nmcli_colons() {
        let line = r"dd31389b:802-11-wireless:no:yes:Loco5AC\:9C05D69A8B58";
        let fields = split_nmcli_terse(line);
        assert_eq!(
            fields,
            vec![
                "dd31389b",
                "802-11-wireless",
                "no",
                "yes",
                "Loco5AC:9C05D69A8B58"
            ]
        );
    }

    #[test]
    fn distinguishes_open_from_static_wep_key_mgmt_none() {
        assert_eq!(parse_key_mgmt(""), SecurityType::Open);
        assert_eq!(parse_key_mgmt("none"), SecurityType::Wep);
        assert_eq!(parse_key_mgmt("ieee8021x"), SecurityType::Wep);
        assert_eq!(parse_key_mgmt("wpa-psk"), SecurityType::Wpa);
        assert_eq!(parse_key_mgmt("sae"), SecurityType::Wpa3);
        assert_eq!(parse_key_mgmt("wpa-eap"), SecurityType::Enterprise);
    }

    #[test]
    fn parses_nmcli_wifi_profiles_only() {
        let sample = "\
d4735e4b:802-3-ethernet:yes:yes:netplan-enp0s31f6
4fdad8d0:802-11-wireless:no:yes:Eventek4G
dd31389b:802-11-wireless:yes:no:Loco5AC\\:9C05D69A8B58
";
        let profiles = parse_nmcli_list(sample);
        assert_eq!(profiles.len(), 2);
        assert_eq!(profiles[0].ssid, "Eventek4G");
        assert!(profiles[0].is_active);
        assert!(!profiles[0].autoconnect);
        assert_eq!(profiles[1].ssid, "Loco5AC:9C05D69A8B58");
        assert!(!profiles[1].is_active);
        assert!(profiles[1].autoconnect);
    }

    #[test]
    fn preserves_spaces_and_selects_active_wep_slot() {
        assert_eq!(
            parse_nmcli_password_output("  pass:with\\spaces  \n0\n\n\n\n\n"),
            Some("  pass:with\\spaces  ".to_string())
        );
        // Empty PSK, wep-tx-keyidx = 2 -> selects wep-key2
        assert_eq!(
            parse_nmcli_password_output("\n2\nkey0\nkey1\nkey2_active\nkey3\n"),
            Some("key2_active".to_string())
        );
        assert_eq!(parse_nmcli_password_output("\n0\n\n\n\n\n"), None);
    }
}
