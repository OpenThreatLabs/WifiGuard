use crate::{AccessPoint, Alert, BaselineEntry};
use chrono::Utc;
use std::collections::HashMap;

pub fn analyze_networks(
    aps: &mut [AccessPoint],
    baseline: &HashMap<String, BaselineEntry>,
    alerts: &mut Vec<Alert>,
) {
    let mut ssid_to_trusted: HashMap<String, Vec<BaselineEntry>> = HashMap::new();
    for entry in baseline.values() {
        ssid_to_trusted
            .entry(entry.ssid.clone())
            .or_default()
            .push(entry.clone());
    }

    let now = Utc::now().to_rfc3339();
    for ap in aps.iter_mut() {
        let bssid_key = ap.bssid.to_lowercase();
        let mut reasons = Vec::new();
        let mut risk: u8 = 0;

        if let Some(trusted_entry) = baseline.get(&bssid_key) {
            if trusted_entry.encryption != ap.encryption {
                risk = risk.saturating_add(75);
                reasons.push(format!(
                    "Encryption changed: {} -> {}",
                    trusted_entry.encryption, ap.encryption
                ));
                ap.status = "DOWNGRADE".to_string();
            } else {
                ap.status = "TRUSTED".to_string();
            }
        } else if let Some(trusted_list) = ssid_to_trusted.get(&ap.ssid) {
            risk = risk.saturating_add(90);
            reasons.push(format!(
                "Evil-Twin detected: SSID '{}' broadcast from untrusted BSSID {}",
                ap.ssid, ap.bssid
            ));
            if let Some(first) = trusted_list.first() {
                if first.encryption != ap.encryption {
                    risk = risk.saturating_add(10);
                    reasons.push(format!(
                        "Encryption mismatch: expected {}, got {}",
                        first.encryption, ap.encryption
                    ));
                }
            }
            ap.status = "EVIL_TWIN".to_string();

            alerts.insert(
                0,
                Alert {
                    id: format!("{}-{}", ap.bssid, now),
                    timestamp: now.clone(),
                    severity: "CRITICAL".to_string(),
                    ssid: ap.ssid.clone(),
                    bssid: ap.bssid.clone(),
                    message: reasons.join(" | "),
                },
            );
            alerts.truncate(50);
        } else {
            if ap.encryption.eq_ignore_ascii_case("Open") {
                risk = risk.saturating_add(40);
                reasons.push("Open / unencrypted network".to_string());
            } else {
                risk = 10;
            }
            ap.status = "UNKNOWN".to_string();
        }

        ap.risk_score = risk.min(100);
        ap.reasons = reasons;
    }
}
