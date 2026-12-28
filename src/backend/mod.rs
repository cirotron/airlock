pub mod linux;
pub mod macos;
pub mod windows;

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::model::WifiProfile;

pub const DEFAULT_CMD_TIMEOUT: Duration = Duration::from_secs(15);
pub const INTERACTIVE_CMD_TIMEOUT: Duration = Duration::from_secs(30);

pub trait WifiBackend: Send + Sync {
    fn platform_name(&self) -> &'static str;
    fn list_profiles(&self) -> Result<Vec<WifiProfile>, String>;
    fn get_password(&self, id: &str, ssid: &str) -> Result<Option<String>, String>;
    fn set_autoconnect(&self, id: &str, ssid: &str, enabled: bool) -> Result<(), String>;
    fn forget(&self, id: &str, ssid: &str) -> Result<(), String>;
    fn connect(&self, id: &str, ssid: &str) -> Result<(), String>;
    fn disconnect(&self, id: &str, ssid: &str) -> Result<(), String>;
}

/// Runs an external command with a hard timeout, optional stdin payload, and non-blocking
/// pipe readers so a hung external utility can never stall the worker thread indefinitely.
pub fn run_command_with_timeout(
    program: &str,
    args: &[&str],
    stdin_data: Option<&[u8]>,
    timeout: Duration,
) -> Result<String, String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("No se pudo ejecutar {program}: {e}"))?;

    if let Some(data) = stdin_data
        && let Some(mut stdin) = child.stdin.take()
    {
        let _ = stdin.write_all(data);
        // Dropping `stdin` closes EOF so the child can finish reading.
    }

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let stdout_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut out) = stdout_pipe {
            let _ = out.read_to_end(&mut buf);
        }
        buf
    });

    let stderr_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut err) = stderr_pipe {
            let _ = err.read_to_end(&mut buf);
        }
        buf
    });

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!(
                        "{program} excedió el tiempo de espera ({}s)",
                        timeout.as_secs()
                    ));
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("Error al esperar {program}: {e}"));
            }
        }
    };

    let stdout_bytes = stdout_handle.join().unwrap_or_default();
    let stderr_bytes = stderr_handle.join().unwrap_or_default();

    if status.success() {
        Ok(String::from_utf8_lossy(&stdout_bytes).to_string())
    } else {
        let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
        let stdout = String::from_utf8_lossy(&stdout_bytes).trim().to_string();
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        Err(if detail.is_empty() {
            format!("{program} falló con código {:?}", status.code())
        } else {
            detail
        })
    }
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
