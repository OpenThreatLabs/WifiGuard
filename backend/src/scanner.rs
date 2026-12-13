use crate::{oui, AccessPoint};
use std::process::Command;

pub fn scan_wifi() -> Vec<AccessPoint> {
    #[cfg(target_os = "windows")]
    {
        return scan_windows_wifi();
    }
    #[cfg(target_os = "linux")]
    {
        return scan_linux_wifi();
    }
    #[cfg(target_os = "macos")]
    {
        return scan_macos_wifi();
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        Vec::new()
    }
}

#[cfg(target_os = "windows")]
fn scan_windows_wifi() -> Vec<AccessPoint> {
    let output = Command::new("netsh")
        .args(["wlan", "show", "networks", "mode=bssid"])
        .output();

    let Ok(out) = output else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    parse_netsh_output(&text)
}

#[cfg(target_os = "linux")]
fn scan_linux_wifi() -> Vec<AccessPoint> {
    let output = Command::new("nmcli")
        .args(["-t", "-f", "SSID,BSSID,SIGNAL,CHAN,SECURITY", "dev", "wifi", "list"])
        .output();

    let Ok(out) = output else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut aps = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 5 {
            let ssid = parts[0].trim();
            let bssid = parts[1].replace("\\:", ":");
            let signal = parts[2].trim().parse::<u8>().unwrap_or(0);
            let channel = parts[3].trim();
            let enc = parts[4].trim();
            aps.push(make_ap(ssid, &bssid, signal, channel, if enc.is_empty() { "Open" } else { enc }));
        }
    }
    aps
}

#[cfg(target_os = "macos")]
fn scan_macos_wifi() -> Vec<AccessPoint> {
    let output = Command::new("/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport")
        .args(["-s"])
        .output();

    let Ok(out) = output else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut aps = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 7 {
            let ssid = cols[0];
            let bssid = cols[1];
            let rssi = cols[2].parse::<i32>().unwrap_or(-80);
            let signal = ((rssi + 100) * 2).clamp(0, 100) as u8;
            let channel = cols[3];
            let enc = cols[6];
            aps.push(make_ap(ssid, bssid, signal, channel, enc));
        }
    }
    aps
}

fn parse_netsh_output(text: &str) -> Vec<AccessPoint> {
    let mut aps = Vec::new();
    let mut current_ssid = String::new();
    let mut current_enc = "Unknown".to_string();
    let mut current_bssid = String::new();
    let mut current_signal: u8 = 0;
    let mut current_channel = "?".to_string();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.starts_with("SSID ") && line.contains(':') {
            if !current_bssid.is_empty() {
                aps.push(make_ap(&current_ssid, &current_bssid, current_signal, &current_channel, &current_enc));
                current_bssid.clear();
            }
            current_ssid = line.split_once(':').map(|x| x.1.trim()).unwrap_or("").to_string();
        } else if line.starts_with("Authentication") {
            current_enc = line.split_once(':').map(|x| x.1.trim()).unwrap_or("Unknown").to_string();
        } else if line.starts_with("BSSID ") {
            if !current_bssid.is_empty() {
                aps.push(make_ap(&current_ssid, &current_bssid, current_signal, &current_channel, &current_enc));
            }
            current_bssid = line.split_once(':').map(|x| x.1.trim()).unwrap_or("").to_string();
            current_signal = 0;
            current_channel = "?".to_string();
        } else if line.starts_with("Signal") {
            if let Some((_, val)) = line.split_once(':') {
                current_signal = val.trim().trim_end_matches('%').parse::<u8>().unwrap_or(0);
            }
        } else if line.starts_with("Channel") {
            current_channel = line.split_once(':').map(|x| x.1.trim()).unwrap_or("?").to_string();
        }
    }

    if !current_bssid.is_empty() {
        aps.push(make_ap(&current_ssid, &current_bssid, current_signal, &current_channel, &current_enc));
    }
    aps
}

fn make_ap(ssid: &str, bssid: &str, signal: u8, channel: &str, enc: &str) -> AccessPoint {
    AccessPoint {
        ssid: if ssid.is_empty() { "<Hidden SSID>".to_string() } else { ssid.to_string() },
        bssid: bssid.to_string(),
        signal_percent: signal,
        channel: channel.to_string(),
        encryption: enc.to_string(),
        vendor: oui::lookup_vendor(bssid),
        risk_score: 0,
        status: "UNKNOWN".to_string(),
        reasons: Vec::new(),
    }
}
