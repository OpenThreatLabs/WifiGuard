use crate::{defense::ConnectionInfo, AccessPoint, Alert};
use chrono::Utc;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DefensePolicy {
    pub auto_disconnect: bool,
    pub disconnect_risk_threshold: u8,
    pub disconnect_on_evil_twin: bool,
    pub disconnect_on_downgrade: bool,
    pub warn_on_open_network: bool,
    pub scan_interval_secs: u64,
}

impl Default for DefensePolicy {
    fn default() -> Self {
        Self {
            auto_disconnect: false,
            disconnect_risk_threshold: 80,
            disconnect_on_evil_twin: true,
            disconnect_on_downgrade: true,
            warn_on_open_network: true,
            scan_interval_secs: 5,
        }
    }
}

impl DefensePolicy {
    pub fn sanitize(&mut self) {
        self.disconnect_risk_threshold = self.disconnect_risk_threshold.clamp(1, 100);
        self.scan_interval_secs = self.scan_interval_secs.clamp(1, 300);
    }
}

#[derive(Debug, Clone)]
pub struct PolicyDecision {
    pub ssid: String,
    pub bssid: String,
    pub risk_score: u8,
    pub reason: String,
    pub should_disconnect: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyAction {
    pub timestamp: String,
    pub triggered: bool,
    pub disconnected: bool,
    pub ssid: String,
    pub bssid: String,
    pub risk_score: u8,
    pub reason: String,
    pub outcome: String,
}

pub fn evaluate(
    policy: &DefensePolicy,
    aps: &[AccessPoint],
    conn: &ConnectionInfo,
) -> Option<PolicyDecision> {
    if !conn.connected {
        return None;
    }

    let ap = aps
        .iter()
        .find(|item| item.bssid.eq_ignore_ascii_case(&conn.bssid))?;

    if policy.disconnect_on_evil_twin && ap.status == "EVIL_TWIN" {
        return Some(PolicyDecision {
            ssid: ap.ssid.clone(),
            bssid: ap.bssid.clone(),
            risk_score: ap.risk_score,
            reason: "Connected to suspected Evil-Twin AP".to_string(),
            should_disconnect: policy.auto_disconnect,
        });
    }

    if policy.disconnect_on_downgrade && ap.status == "DOWNGRADE" {
        return Some(PolicyDecision {
            ssid: ap.ssid.clone(),
            bssid: ap.bssid.clone(),
            risk_score: ap.risk_score,
            reason: "Connected AP encryption downgrade detected".to_string(),
            should_disconnect: policy.auto_disconnect,
        });
    }

    if ap.risk_score >= policy.disconnect_risk_threshold {
        return Some(PolicyDecision {
            ssid: ap.ssid.clone(),
            bssid: ap.bssid.clone(),
            risk_score: ap.risk_score,
            reason: format!(
                "Connected AP risk score {} >= threshold {}",
                ap.risk_score, policy.disconnect_risk_threshold
            ),
            should_disconnect: policy.auto_disconnect,
        });
    }

    if policy.warn_on_open_network && ap.encryption.eq_ignore_ascii_case("Open") {
        return Some(PolicyDecision {
            ssid: ap.ssid.clone(),
            bssid: ap.bssid.clone(),
            risk_score: ap.risk_score,
            reason: "Connected to unencrypted Open network".to_string(),
            should_disconnect: false,
        });
    }

    None
}

pub fn build_action(decision: &PolicyDecision, disconnected: bool, outcome: String) -> PolicyAction {
    PolicyAction {
        timestamp: Utc::now().to_rfc3339(),
        triggered: true,
        disconnected,
        ssid: decision.ssid.clone(),
        bssid: decision.bssid.clone(),
        risk_score: decision.risk_score,
        reason: decision.reason.clone(),
        outcome,
    }
}

pub fn build_alert(action: &PolicyAction) -> Alert {
    Alert {
        id: format!("pol-{}-{}", action.bssid, action.timestamp),
        timestamp: action.timestamp.clone(),
        severity: if action.disconnected {
            "CRITICAL".to_string()
        } else {
            "HIGH".to_string()
        },
        ssid: action.ssid.clone(),
        bssid: action.bssid.clone(),
        message: format!("{} | {}", action.reason, action.outcome),
    }
}
