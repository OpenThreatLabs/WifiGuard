use crate::{AccessPoint, BaselineEntry};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApAudit {
    pub ssid: String,
    pub bssid: String,
    pub encryption: String,
    pub protocol_tier: String,
    pub score: u8,
    pub grade: String,
    pub status: String,
    pub issues: Vec<String>,
    pub recommendations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditSummary {
    pub total_audited: usize,
    pub average_score: f32,
    pub grade_counts: HashMap<String, usize>,
    pub weak_networks: usize,
    pub results: Vec<ApAudit>,
}

pub fn audit_networks(
    aps: &[AccessPoint],
    baseline: &HashMap<String, BaselineEntry>,
) -> AuditSummary {
    let mut results = Vec::with_capacity(aps.len());
    let mut grade_counts: HashMap<String, usize> = HashMap::new();
    let mut total_score: u32 = 0;
    let mut weak_networks: usize = 0;

    for ap in aps {
        let audit = audit_single_ap(ap, baseline);
        total_score += audit.score as u32;
        if audit.score < 60 {
            weak_networks += 1;
        }
        *grade_counts.entry(audit.grade.clone()).or_insert(0) += 1;
        results.push(audit);
    }

    results.sort_by_key(|a| a.score);
    let total_audited = results.len();
    let average_score = if total_audited > 0 {
        total_score as f32 / total_audited as f32
    } else {
        0.0
    };

    AuditSummary {
        total_audited,
        average_score,
        grade_counts,
        weak_networks,
        results,
    }
}

fn audit_single_ap(ap: &AccessPoint, baseline: &HashMap<String, BaselineEntry>) -> ApAudit {
    let (protocol_tier, mut score) = classify_protocol(&ap.encryption);
    let mut issues = Vec::new();
    let mut recommendations = Vec::new();
    let enc_upper = ap.encryption.to_ascii_uppercase();

    match protocol_tier {
        "OPEN" => {
            issues.push("Unencrypted open network".to_string());
            recommendations.push("Enable WPA2-AES or WPA3-SAE; avoid sensitive traffic without a VPN".to_string());
        }
        "WEP" => {
            issues.push("Deprecated WEP protocol detected".to_string());
            recommendations.push("Disable WEP immediately and upgrade AP security to WPA2-AES or WPA3".to_string());
        }
        "WPA1" => {
            issues.push("Legacy WPA1 protocol detected".to_string());
            recommendations.push("Upgrade AP security mode to WPA2-AES or WPA3-SAE".to_string());
        }
        "UNKNOWN" => {
            issues.push("Unrecognized encryption advertisement".to_string());
            recommendations.push("Confirm AP wireless security settings manually".to_string());
        }
        "WPA2" => {
            recommendations.push("Consider migrating to WPA3-SAE when client devices support it".to_string());
        }
        "WPA2/WPA3" => {
            recommendations.push("Move to WPA3-only mode once legacy clients are phased out".to_string());
        }
        _ => {}
    }

    if enc_upper.contains("TKIP") {
        score = score.saturating_sub(20);
        issues.push("Weak TKIP cipher advertised".to_string());
        recommendations.push("Switch cipher setting to AES/CCMP only".to_string());
    }

    if ap.ssid == "<Hidden SSID>" {
        recommendations.push("Hidden SSIDs do not replace strong WPA2/WPA3 encryption".to_string());
    }

    let trusted = baseline.contains_key(&ap.bssid.to_lowercase());
    if ap.status == "EVIL_TWIN" {
        score = score.saturating_sub(60);
        issues.push("Untrusted BSSID matches a trusted SSID".to_string());
        recommendations.push("Do not connect and report the rogue AP to the network administrator".to_string());
    } else if ap.status == "DOWNGRADE" {
        score = score.saturating_sub(45);
        issues.push("Encryption changed relative to trusted baseline".to_string());
        recommendations.push("Verify AP configuration with the administrator before connecting".to_string());
    } else if ap.risk_score >= 60 {
        score = score.saturating_sub(20);
        issues.push(format!("Elevated anomaly risk score ({})", ap.risk_score));
        recommendations.push("Review recent alerts and signal history before trusting this AP".to_string());
    } else if trusted && protocol_tier == "WPA3" {
        recommendations.push("Network matches trusted baseline with modern encryption".to_string());
    }

    let grade = score_to_grade(score).to_string();

    ApAudit {
        ssid: ap.ssid.clone(),
        bssid: ap.bssid.clone(),
        encryption: ap.encryption.clone(),
        protocol_tier: protocol_tier.to_string(),
        score,
        grade,
        status: ap.status.clone(),
        issues,
        recommendations,
    }
}

fn classify_protocol(encryption: &str) -> (&'static str, u8) {
    let enc = encryption.trim().to_ascii_uppercase();
    if enc.is_empty() || enc == "OPEN" || enc == "NONE" {
        return ("OPEN", 10);
    }
    if enc.contains("WEP") {
        return ("WEP", 15);
    }
    let has_wpa3 = enc.contains("WPA3") || enc.contains("SAE");
    let has_wpa2 = enc.contains("WPA2") || enc.contains("RSN");
    if has_wpa3 && has_wpa2 {
        return ("WPA2/WPA3", 92);
    }
    if has_wpa3 {
        return ("WPA3", 100);
    }
    if has_wpa2 {
        if enc.contains("ENTERPRISE") || enc.contains("802.1X") || enc.contains("EAP") {
            return ("WPA2", 92);
        }
        return ("WPA2", 85);
    }
    if enc.contains("WPA") {
        return ("WPA1", 40);
    }
    ("UNKNOWN", 50)
}

fn score_to_grade(score: u8) -> &'static str {
    match score {
        90..=100 => "A",
        75..=89 => "B",
        60..=74 => "C",
        40..=59 => "D",
        _ => "F",
    }
}
