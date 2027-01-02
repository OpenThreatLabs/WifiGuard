mod audit;
mod defense;
mod detector;
mod history;
mod mitm;
mod oui;
mod policy;
mod report;
mod scanner;
mod storage;

use axum::{
    extract::{Path, State},
    http::{Method, StatusCode},
    routing::{delete, get, post},
    Json, Router,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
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
    history: HashMap<String, history::ApHistory>,
    last_gateway_mac: Option<String>,
    policy: policy::DefensePolicy,
    last_policy_action: Option<policy::PolicyAction>,
    sim_evil_twin: Option<AccessPoint>,
}

type SharedState = Arc<Mutex<AppState>>;

#[tokio::main]
async fn main() {
    let loaded = storage::load_data();
    let state: SharedState = Arc::new(Mutex::new(AppState {
        baseline: loaded.baseline,
        alerts: loaded.alerts,
        history: HashMap::new(),
        last_gateway_mac: None,
        policy: policy::DefensePolicy::default(),
        last_policy_action: None,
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
        .route("/api/history", get(get_history))
        .route("/api/history/:bssid", get(get_ap_history))
        .route("/api/report", get(export_report))
        .route("/api/connection", get(get_connection))
        .route("/api/disconnect", post(disconnect_network))
        .route("/api/policy", get(get_policy).post(update_policy))
        .route("/api/policy/status", get(get_policy_status))
        .route("/api/audit", get(audit_networks))
        .route("/api/mitm", get(check_mitm))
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
    let conn = defense::current_connection();

    let decision = {
        let mut guard = state.lock().unwrap();
        let AppState {
            baseline,
            alerts,
            history,
            policy,
            sim_evil_twin,
            ..
        } = &mut *guard;
        if let Some(sim) = sim_evil_twin {
            aps.push(sim.clone());
        }

        detector::analyze_networks(&mut aps, baseline, alerts);
        history::record_scan(history, &mut aps, alerts);
        policy::evaluate(policy, &aps, &conn)
    };

    if let Some(decision) = decision {
        if decision.should_disconnect {
            let (disconnected, outcome) = match defense::disconnect_wifi() {
                Ok(msg) => (
                    true,
                    if msg.is_empty() {
                        "Auto-disconnected from threat".to_string()
                    } else {
                        msg
                    },
                ),
                Err(err) => (false, format!("Auto-disconnect failed: {}", err)),
            };
            let action = policy::build_action(&decision, disconnected, outcome);
            let alert = policy::build_alert(&action);
            let mut guard = state.lock().unwrap();
            guard.alerts.insert(0, alert);
            guard.alerts.truncate(50);
            guard.last_policy_action = Some(action);
        } else {
            let action = policy::build_action(
                &decision,
                false,
                "Warning only (auto-disconnect disabled or rule matched warning)".to_string(),
            );
            let mut guard = state.lock().unwrap();
            guard.last_policy_action = Some(action);
        }
    }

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

async fn get_history(State(state): State<SharedState>) -> Json<Vec<history::ApHistory>> {
    let guard = state.lock().unwrap();
    Json(guard.history.values().cloned().collect())
}

async fn get_ap_history(
    State(state): State<SharedState>,
    Path(bssid): Path<String>,
) -> Result<Json<history::ApHistory>, StatusCode> {
    let guard = state.lock().unwrap();
    guard
        .history
        .get(&bssid.to_lowercase())
        .cloned()
        .map(Json)
        .ok_or(StatusCode::NOT_FOUND)
}

async fn export_report(State(state): State<SharedState>) -> String {
    let guard = state.lock().unwrap();
    report::generate_csv_report(&guard.baseline, &guard.alerts)
}

async fn get_connection(State(state): State<SharedState>) -> Json<serde_json::Value> {
    let info = defense::current_connection();
    let guard = state.lock().unwrap();
    let trust_status = if !info.connected {
        "DISCONNECTED"
    } else if guard.baseline.contains_key(&info.bssid) {
        "TRUSTED"
    } else if guard.baseline.values().any(|b| b.ssid == info.ssid) {
        "EVIL_TWIN"
    } else {
        "UNKNOWN"
    };
    Json(serde_json::json!({
        "connected": info.connected,
        "ssid": info.ssid,
        "bssid": info.bssid,
        "signal_percent": info.signal_percent,
        "channel": info.channel,
        "status": trust_status
    }))
}

async fn disconnect_network() -> Json<serde_json::Value> {
    match defense::disconnect_wifi() {
        Ok(message) => Json(serde_json::json!({ "disconnected": true, "message": message })),
        Err(error) => Json(serde_json::json!({ "disconnected": false, "error": error })),
    }
}

async fn get_policy(State(state): State<SharedState>) -> Json<policy::DefensePolicy> {
    let guard = state.lock().unwrap();
    Json(guard.policy.clone())
}

async fn update_policy(
    State(state): State<SharedState>,
    Json(mut req): Json<policy::DefensePolicy>,
) -> Json<policy::DefensePolicy> {
    req.sanitize();
    let mut guard = state.lock().unwrap();
    guard.policy = req.clone();
    Json(req)
}

async fn get_policy_status(State(state): State<SharedState>) -> Json<Option<policy::PolicyAction>> {
    let guard = state.lock().unwrap();
    Json(guard.last_policy_action.clone())
}

async fn audit_networks(State(state): State<SharedState>) -> Json<audit::AuditSummary> {
    let mut aps = scanner::scan_wifi();
    let guard = state.lock().unwrap();
    if let Some(sim) = &guard.sim_evil_twin {
        aps.push(sim.clone());
    }
    let mut scratch_alerts = Vec::new();
    detector::analyze_networks(&mut aps, &guard.baseline, &mut scratch_alerts);
    Json(audit::audit_networks(&aps, &guard.baseline))
}

async fn check_mitm(State(state): State<SharedState>) -> Json<mitm::MitmReport> {
    let previous_mac = {
        let guard = state.lock().unwrap();
        guard.last_gateway_mac.clone()
    };
    let report = mitm::run_probe(previous_mac);
    let active_ssid = defense::current_connection().ssid;
    let mut guard = state.lock().unwrap();
    if let Some(mac) = &report.gateway_mac {
        guard.last_gateway_mac = Some(mac.clone());
    }
    if let Some(alert) = mitm::build_alert(&report, &active_ssid) {
        guard.alerts.insert(0, alert);
        guard.alerts.truncate(50);
    }
    Json(report)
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
