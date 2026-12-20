use crate::{AccessPoint, Alert};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const MAX_SAMPLES: usize = 60;
const SPIKE_THRESHOLD: i16 = 25;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalSample {
    pub timestamp: String,
    pub signal_percent: u8,
    pub channel: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApHistory {
    pub ssid: String,
    pub bssid: String,
    pub samples: Vec<SignalSample>,
    pub min_signal: u8,
    pub max_signal: u8,
    pub avg_signal: f32,
    pub channels_seen: Vec<String>,
    pub signal_spike: bool,
    pub channel_hop: bool,
}

pub fn record_scan(
    history: &mut HashMap<String, ApHistory>,
    aps: &mut [AccessPoint],
    alerts: &mut Vec<Alert>,
) {
    let now = Utc::now().to_rfc3339();
    for ap in aps.iter_mut() {
        let key = ap.bssid.to_lowercase();
        let entry = history.entry(key.clone()).or_insert_with(|| ApHistory {
            ssid: ap.ssid.clone(),
            bssid: key,
            samples: Vec::new(),
            min_signal: ap.signal_percent,
            max_signal: ap.signal_percent,
            avg_signal: ap.signal_percent as f32,
            channels_seen: Vec::new(),
            signal_spike: false,
            channel_hop: false,
        });

        let mut spiked_now = false;
        if !entry.samples.is_empty() {
            let delta = ap.signal_percent as i16 - entry.avg_signal.round() as i16;
            if delta.abs() >= SPIKE_THRESHOLD {
                spiked_now = true;
                let reason = format!(
                    "Signal anomaly: {}% vs avg {:.0}%",
                    ap.signal_percent, entry.avg_signal
                );
                ap.risk_score = ap.risk_score.saturating_add(20).min(100);
                ap.reasons.push(reason.clone());
                alerts.insert(
                    0,
                    Alert {
                        id: format!("sig-{}-{}", ap.bssid, now),
                        timestamp: now.clone(),
                        severity: "MEDIUM".to_string(),
                        ssid: ap.ssid.clone(),
                        bssid: ap.bssid.clone(),
                        message: reason,
                    },
                );
                alerts.truncate(50);
            }
        }

        if !ap.channel.is_empty() && ap.channel != "?" && !entry.channels_seen.contains(&ap.channel)
        {
            if let Some(prev_channel) = entry.channels_seen.last() {
                let reason = format!(
                    "Channel hop detected: {} -> {}",
                    prev_channel, ap.channel
                );
                ap.risk_score = ap.risk_score.saturating_add(25).min(100);
                ap.reasons.push(reason.clone());
                alerts.insert(
                    0,
                    Alert {
                        id: format!("ch-{}-{}", ap.bssid, now),
                        timestamp: now.clone(),
                        severity: "HIGH".to_string(),
                        ssid: ap.ssid.clone(),
                        bssid: ap.bssid.clone(),
                        message: reason,
                    },
                );
                alerts.truncate(50);
            }
            entry.channels_seen.push(ap.channel.clone());
        }

        entry.ssid = ap.ssid.clone();
        entry.samples.push(SignalSample {
            timestamp: now.clone(),
            signal_percent: ap.signal_percent,
            channel: ap.channel.clone(),
        });
        if entry.samples.len() > MAX_SAMPLES {
            entry.samples.remove(0);
        }

        let mut min_sig = u8::MAX;
        let mut max_sig = 0u8;
        let mut sum = 0u32;
        for sample in &entry.samples {
            min_sig = min_sig.min(sample.signal_percent);
            max_sig = max_sig.max(sample.signal_percent);
            sum += sample.signal_percent as u32;
        }
        entry.min_signal = min_sig;
        entry.max_signal = max_sig;
        entry.avg_signal = sum as f32 / entry.samples.len() as f32;
        entry.signal_spike = spiked_now;
        entry.channel_hop = entry.channels_seen.len() > 1;
    }
}
