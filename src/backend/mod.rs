pub mod linux;
pub mod macos;
pub mod windows;

use crate::model::WifiProfile;

pub trait WifiBackend: Send + Sync {
    fn platform_name(&self) -> &'static str;
    fn list_profiles(&self) -> Result<Vec<WifiProfile>, String>;
    fn get_password(&self, id: &str, ssid: &str) -> Result<Option<String>, String>;
    fn set_autoconnect(&self, id: &str, ssid: &str, enabled: bool) -> Result<(), String>;
    fn forget(&self, id: &str, ssid: &str) -> Result<(), String>;
    fn connect(&self, id: &str, ssid: &str) -> Result<(), String>;
    fn disconnect(&self, id: &str, ssid: &str) -> Result<(), String>;
}

pub fn create_backend() -> Box<dyn WifiBackend> {
    #[cfg(target_os = "linux")]
    {
        Box::new(linux::LinuxBackend)
    }
    #[cfg(target_os = "windows")]
    {
        Box::new(windows::WindowsBackend)
    }
    #[cfg(target_os = "macos")]
    {
        Box::new(macos::MacosBackend)
    }
}
