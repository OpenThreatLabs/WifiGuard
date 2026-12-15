mod detector;
mod oui;
mod report;
mod scanner;
mod storage;

use axum::{
    extract::{Path, State},
    http::Method,
    routing::{delete, get, post},
    Json, Router,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    process::Command,
    sync::{Arc, Mutex},
};
use tower_http::cors::{Any, CorsLayer};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessPoint {
    pub ssid: String,
    pub bssid: String,
    pub signal_percent: u8,
    pub channel: String,
    pub encryption: String,
    pub vendor: String,
    pub risk_score: u8,
    pub status: String,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub ssid: String,
    pub bssid: String,
    pub encryption: String,
    pub added_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub id: String,
    pub timestamp: String,
    pub severity: String,
    pub ssid: String,
    pub bssid: String,
    pub message: String,
}

#[derive(Debug, Deserialize)]
struct AddBaselineRequest {
    ssid: String,
    bssid: String,
    encryption: String,
}

#[derive(Debug, Deserialize)]
struct SimulateRequest {
    ssid: Option<String>,
    active: bool,
}

#[derive(Default)]
struct AppState {
    baseline: HashMap<String, BaselineEntry>,
    alerts: Vec<Alert>,
    sim_evil_twin: Option<AccessPoint>,
}

type SharedState = Arc<Mutex<AppState>>;

#[tokio::main]
async fn main() {
    let loaded = storage::load_data();
    let state: SharedState = Arc::new(Mutex::new(AppState {
        baseline: loaded.baseline,
        alerts: loaded.alerts,
        sim_evil_twin: None,
    }));

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([Method::GET, Method::POST, Method::DELETE])
        .allow_headers(Any);

    let app = Router::new()
        .route("/api/health", get(health))
        .route("/api/scan", get(scan_networks))
        .route("/api/baseline", get(get_baseline).post(add_baseline))
        .route("/api/baseline/:bssid", delete(remove_baseline))
        .route("/api/alerts", get(get_alerts))
        .route("/api/report", get(export_report))
        .route("/api/simulate", post(toggle_simulation))
        .layer(cors)
        .with_state(state);

    let addr = "0.0.0.0:8080";
    println!("WiFiGuard Rust backend listening on http://{}", addr);
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "status": "ok", "service": "WiFiGuard" }))
}

async fn scan_networks(State(state): State<SharedState>) -> Json<Vec<AccessPoint>> {
    let mut aps = scanner::scan_wifi();

    let mut guard = state.lock().unwrap();
    if let Some(sim) = &guard.sim_evil_twin {
        aps.push(sim.clone());
    }

    let mut alerts = guard.alerts.clone();
    detector::analyze_networks(&mut aps, &guard.baseline, &mut alerts);
    guard.alerts = alerts;

    Json(aps)
}

async fn get_baseline(State(state): State<SharedState>) -> Json<Vec<BaselineEntry>> {
    let guard = state.lock().unwrap();
    Json(guard.baseline.values().cloned().collect())
}

async fn add_baseline(
    State(state): State<SharedState>,
    Json(req): Json<AddBaselineRequest>,
) -> Json<BaselineEntry> {
    let entry = BaselineEntry {
        ssid: req.ssid,
        bssid: req.bssid.to_lowercase(),
        encryption: req.encryption,
        added_at: Utc::now().to_rfc3339(),
    };
    let mut guard = state.lock().unwrap();
    guard.baseline.insert(entry.bssid.clone(), entry.clone());
    storage::save_data(&guard.baseline, &guard.alerts);
    Json(entry)
}

async fn remove_baseline(
    State(state): State<SharedState>,
    Path(bssid): Path<String>,
) -> Json<serde_json::Value> {
    let mut guard = state.lock().unwrap();
    let removed = guard.baseline.remove(&bssid.to_lowercase()).is_some();
    if removed {
        storage::save_data(&guard.baseline, &guard.alerts);
    }
    Json(serde_json::json!({ "removed": removed }))
}

async fn get_alerts(State(state): State<SharedState>) -> Json<Vec<Alert>> {
    let guard = state.lock().unwrap();
    Json(guard.alerts.clone())
}

async fn export_report(State(state): State<SharedState>) -> String {
    let guard = state.lock().unwrap();
    report::generate_csv_report(&guard.baseline, &guard.alerts)
}

async fn toggle_simulation(
    State(state): State<SharedState>,
    Json(req): Json<SimulateRequest>,
) -> Json<serde_json::Value> {
    let mut guard = state.lock().unwrap();
    if req.active {
        let target_ssid = req.ssid.unwrap_or_else(|| {
            guard
                .baseline
                .values()
                .next()
                .map(|b| b.ssid.clone())
                .unwrap_or_else(|| "VIT-Campus-WiFi".to_string())
        });
        guard.sim_evil_twin = Some(AccessPoint {
            ssid: target_ssid,
            bssid: "de:ad:be:ef:13:37".to_string(),
            signal_percent: 96,
            channel: "6".to_string(),
            encryption: "Open".to_string(),
            vendor: "Unknown / Spoofed".to_string(),
            risk_score: 95,
            status: "EVIL_TWIN".to_string(),
            reasons: vec!["Simulated Evil-Twin AP".to_string()],
        });
    } else {
        guard.sim_evil_twin = None;
    }
    Json(serde_json::json!({ "simulation_active": req.active }))
}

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
