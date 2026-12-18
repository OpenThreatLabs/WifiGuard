use serde::{Deserialize, Serialize};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub connected: bool,
    pub ssid: String,
    pub bssid: String,
    pub signal_percent: u8,
    pub channel: String,
}

impl Default for ConnectionInfo {
    fn default() -> Self {
        Self {
            connected: false,
            ssid: String::new(),
            bssid: String::new(),
            signal_percent: 0,
            channel: String::new(),
        }
    }
}

pub fn current_connection() -> ConnectionInfo {
    #[cfg(target_os = "windows")]
    {
        return windows_connection();
    }
    #[cfg(target_os = "linux")]
    {
        return linux_connection();
    }
    #[cfg(target_os = "macos")]
    {
        return macos_connection();
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        ConnectionInfo::default()
    }
}

pub fn disconnect_wifi() -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        let output = Command::new("netsh")
            .args(["wlan", "disconnect"])
            .output()
            .map_err(|e| e.to_string())?;
        if output.status.success() {
            return Ok(String::from_utf8_lossy(&output.stdout).trim().to_string());
        }
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    #[cfg(target_os = "linux")]
    {
        let iface_output = Command::new("nmcli")
            .args(["-t", "-f", "DEVICE,TYPE,STATE", "device"])
            .output()
            .map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&iface_output.stdout);
        let device = text
            .lines()
            .filter_map(|line| {
                let parts: Vec<&str> = line.split(':').collect();
                if parts.len() >= 3 && parts[1] == "wifi" && parts[2] == "connected" {
                    Some(parts[0].to_string())
                } else {
                    None
                }
            })
            .next();
        let Some(dev) = device else {
            return Err("No connected Wi-Fi interface found".to_string());
        };
        let output = Command::new("nmcli")
            .args(["device", "disconnect", &dev])
            .output()
            .map_err(|e| e.to_string())?;
        if output.status.success() {
            return Ok(format!("Disconnected {}", dev));
        }
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    #[cfg(target_os = "macos")]
    {
        let output = Command::new(
            "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport",
        )
        .args(["-z"])
        .output()
        .map_err(|e| e.to_string())?;
        if output.status.success() {
            return Ok("Disconnected Wi-Fi".to_string());
        }
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        Err("Unsupported operating system".to_string())
    }
}

#[cfg(target_os = "windows")]
fn windows_connection() -> ConnectionInfo {
    let output = Command::new("netsh")
        .args(["wlan", "show", "interfaces"])
        .output();
    let Ok(out) = output else {
        return ConnectionInfo::default();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    parse_windows_interface(&text)
}

#[cfg(target_os = "windows")]
fn parse_windows_interface(text: &str) -> ConnectionInfo {
    let mut info = ConnectionInfo::default();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        if key == "State" {
            info.connected = val.eq_ignore_ascii_case("connected");
        } else if key == "SSID" {
            info.ssid = val.to_string();
        } else if key == "BSSID" || key == "AP BSSID" {
            info.bssid = val.to_lowercase();
        } else if key == "Signal" {
            info.signal_percent = val.trim_end_matches('%').parse::<u8>().unwrap_or(0);
        } else if key == "Channel" {
            info.channel = val.to_string();
        }
    }
    if !info.connected {
        return ConnectionInfo::default();
    }
    info
}

#[cfg(target_os = "linux")]
fn linux_connection() -> ConnectionInfo {
    let output = Command::new("nmcli")
        .args(["-t", "-f", "ACTIVE,SSID,BSSID,SIGNAL,CHAN", "dev", "wifi"])
        .output();
    let Ok(out) = output else {
        return ConnectionInfo::default();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        let parts = split_escaped_colons(line);
        if parts.len() >= 5 && parts[0] == "yes" {
            return ConnectionInfo {
                connected: true,
                ssid: parts[1].clone(),
                bssid: parts[2].to_lowercase(),
                signal_percent: parts[3].parse::<u8>().unwrap_or(0),
                channel: parts[4].clone(),
            };
        }
    }
    ConnectionInfo::default()
}

#[cfg(target_os = "linux")]
fn split_escaped_colons(line: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == ':' {
            parts.push(current);
            current = String::new();
        } else {
            current.push(ch);
        }
    }
    parts.push(current);
    parts
}

#[cfg(target_os = "macos")]
fn macos_connection() -> ConnectionInfo {
    let output = Command::new(
        "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport",
    )
    .args(["-I"])
    .output();
    let Ok(out) = output else {
        return ConnectionInfo::default();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut info = ConnectionInfo::default();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        if key == "state" {
            info.connected = val == "running";
        } else if key == "SSID" {
            info.ssid = val.to_string();
        } else if key == "BSSID" {
            info.bssid = val.to_lowercase();
        } else if key == "agrCtlRSSI" {
            let rssi = val.parse::<i32>().unwrap_or(-80);
            info.signal_percent = ((rssi + 100) * 2).clamp(0, 100) as u8;
        } else if key == "channel" {
            info.channel = val.to_string();
        }
    }
    if !info.connected {
        return ConnectionInfo::default();
    }
    info
}
