use crate::Alert;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::process::Command;
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsCheck {
    pub domain: String,
    pub resolved: bool,
    pub ips: Vec<String>,
    pub latency_ms: u128,
    pub suspicious: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitmReport {
    pub checked_at: String,
    pub status: String,
    pub risk_score: u8,
    pub gateway_ip: Option<String>,
    pub gateway_mac: Option<String>,
    pub previous_gateway_mac: Option<String>,
    pub gateway_changed: bool,
    pub dns_checks: Vec<DnsCheck>,
    pub findings: Vec<String>,
}

pub fn run_probe(previous_gateway_mac: Option<String>) -> MitmReport {
    let checked_at = Utc::now().to_rfc3339();
    let gateway_ip = default_gateway_ip();
    let gateway_mac = gateway_ip.as_deref().and_then(gateway_mac_for_ip);

    let mut risk: u8 = 0;
    let mut findings = Vec::new();
    let mut gateway_changed = false;

    if let (Some(prev), Some(curr)) = (&previous_gateway_mac, &gateway_mac) {
        if !prev.eq_ignore_ascii_case(curr) {
            gateway_changed = true;
            risk = risk.saturating_add(70);
            findings.push(format!(
                "Gateway MAC changed: {} -> {} (possible ARP spoofing)",
                prev, curr
            ));
        }
    }

    let targets: [(&str, &[&str]); 2] = [
        (
            "one.one.one.one",
            &[
                "1.1.1.1",
                "1.0.0.1",
                "2606:4700:4700::1111",
                "2606:4700:4700::1001",
            ],
        ),
        ("example.com", &[]),
    ];

    let mut dns_checks = Vec::new();
    for (domain, expected) in targets {
        let (check, mut domain_findings, domain_risk) = check_dns(domain, expected);
        risk = risk.saturating_add(domain_risk);
        findings.append(&mut domain_findings);
        dns_checks.push(check);
    }

    risk = risk.min(100);
    let status = if risk >= 60 {
        "COMPROMISED"
    } else if risk >= 25 {
        "SUSPICIOUS"
    } else {
        "CLEAN"
    }
    .to_string();

    MitmReport {
        checked_at,
        status,
        risk_score: risk,
        gateway_ip,
        gateway_mac,
        previous_gateway_mac,
        gateway_changed,
        dns_checks,
        findings,
    }
}

pub fn build_alert(report: &MitmReport, ssid: &str) -> Option<Alert> {
    if report.risk_score < 25 || report.findings.is_empty() {
        return None;
    }
    let severity = if report.risk_score >= 60 {
        "CRITICAL"
    } else {
        "HIGH"
    };
    Some(Alert {
        id: format!("mitm-{}", report.checked_at),
        timestamp: report.checked_at.clone(),
        severity: severity.to_string(),
        ssid: if ssid.is_empty() {
            "Active Network".to_string()
        } else {
            ssid.to_string()
        },
        bssid: report
            .gateway_mac
            .clone()
            .unwrap_or_else(|| "unknown".to_string()),
        message: report.findings.join(" | "),
    })
}

fn check_dns(domain: &str, expected_ips: &[&str]) -> (DnsCheck, Vec<String>, u8) {
    let start = Instant::now();
    let result = (domain, 443).to_socket_addrs();
    let latency_ms = start.elapsed().as_millis();

    let Ok(addrs) = result else {
        return (
            DnsCheck {
                domain: domain.to_string(),
                resolved: false,
                ips: Vec::new(),
                latency_ms,
                suspicious: false,
            },
            Vec::new(),
            0,
        );
    };

    let mut ips: Vec<String> = Vec::new();
    let mut parsed_ips: Vec<IpAddr> = Vec::new();
    for addr in addrs {
        let ip = addr.ip();
        let ip_str = ip.to_string();
        if !ips.contains(&ip_str) {
            ips.push(ip_str);
            parsed_ips.push(ip);
        }
    }

    if ips.is_empty() {
        return (
            DnsCheck {
                domain: domain.to_string(),
                resolved: false,
                ips,
                latency_ms,
                suspicious: false,
            },
            Vec::new(),
            0,
        );
    }

    let mut findings = Vec::new();
    let mut risk: u8 = 0;
    let mut suspicious = false;

    for ip in &parsed_ips {
        if is_private_or_local(*ip) {
            suspicious = true;
            risk = risk.saturating_add(60);
            findings.push(format!(
                "DNS hijack indicator: {} resolved to local/private IP {}",
                domain, ip
            ));
        }
    }

    if !suspicious && !expected_ips.is_empty() {
        let matches_expected = ips
            .iter()
            .any(|ip| expected_ips.iter().any(|exp| exp == ip));
        if !matches_expected {
            suspicious = true;
            risk = risk.saturating_add(50);
            findings.push(format!(
                "DNS mismatch: {} resolved to unexpected IP(s) {}",
                domain,
                ips.join(", ")
            ));
        }
    }

    (
        DnsCheck {
            domain: domain.to_string(),
            resolved: true,
            ips,
            latency_ms,
            suspicious,
        },
        findings,
        risk,
    )
}

fn is_private_or_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || (seg0 & 0xfe00 == 0xfc00)
                || (seg0 & 0xffc0 == 0xfe80)
        }
    }
}

fn default_gateway_ip() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        let output = Command::new("route")
            .args(["print", "0.0.0.0"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 5 && cols[0] == "0.0.0.0" && cols[1] == "0.0.0.0" {
                if cols[2].parse::<Ipv4Addr>().is_ok() {
                    return Some(cols[2].to_string());
                }
            }
        }
        None
    }
    #[cfg(target_os = "linux")]
    {
        let output = Command::new("ip")
            .args(["route", "show", "default"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            for pair in cols.windows(2) {
                if pair[0] == "via" && pair[1].parse::<IpAddr>().is_ok() {
                    return Some(pair[1].to_string());
                }
            }
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        let output = Command::new("route")
            .args(["-n", "get", "default"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            if let Some((key, val)) = line.trim().split_once(':') {
                if key.trim() == "gateway" {
                    let gw = val.trim();
                    if gw.parse::<IpAddr>().is_ok() {
                        return Some(gw.to_string());
                    }
                }
            }
        }
        None
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

fn gateway_mac_for_ip(ip: &str) -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        let output = Command::new("arp").args(["-a", ip]).output().ok()?;
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 2 && cols[0] == ip && is_mac_like(cols[1]) {
                return Some(normalize_mac(cols[1]));
            }
        }
        None
    }
    #[cfg(target_os = "linux")]
    {
        let output = Command::new("ip")
            .args(["neigh", "show", ip])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            for pair in cols.windows(2) {
                if pair[0] == "lladdr" && is_mac_like(pair[1]) {
                    return Some(normalize_mac(pair[1]));
                }
            }
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        let output = Command::new("arp").args(["-n", ip]).output().ok()?;
        let text = String::from_utf8_lossy(&output.stdout);
        for line in text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            for pair in cols.windows(2) {
                if pair[0] == "at" && is_mac_like(pair[1]) {
                    return Some(normalize_mac(pair[1]));
                }
            }
        }
        None
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        let _ = ip;
        None
    }
}

fn is_mac_like(value: &str) -> bool {
    let parts: Vec<&str> = value.split(|c| c == ':' || c == '-').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| (1..=2).contains(&p.len()) && p.chars().all(|c| c.is_ascii_hexdigit()))
}

fn normalize_mac(value: &str) -> String {
    value
        .split(|c| c == ':' || c == '-')
        .map(|p| {
            let lower = p.to_ascii_lowercase();
            if lower.len() == 1 {
                format!("0{}", lower)
            } else {
                lower
            }
        })
        .collect::<Vec<String>>()
        .join(":")
}
