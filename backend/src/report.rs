use crate::{Alert, BaselineEntry};
use chrono::Utc;
use std::collections::HashMap;

pub fn generate_csv_report(baseline: &HashMap<String, BaselineEntry>, alerts: &[Alert]) -> String {
    let mut out = String::new();
    out.push_str(&format!("WiFiGuard Forensic Report,Generated At,{}\n", Utc::now().to_rfc3339()));
    out.push_str(&format!("Trusted APs,{},Total Alerts,{}\n\n", baseline.len(), alerts.len()));
    out.push_str("Timestamp,Severity,SSID,BSSID,Message\n");

    for alert in alerts {
        let msg = alert.message.replace('"', "\"\"");
        let ssid = alert.ssid.replace('"', "\"\"");
        out.push_str(&format!(
            "\"{}\",\"{}\",\"{}\",\"{}\",\"{}\"\n",
            alert.timestamp, alert.severity, ssid, alert.bssid, msg
        ));
    }
    out
}
