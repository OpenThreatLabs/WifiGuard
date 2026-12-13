use crate::{Alert, BaselineEntry};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

const DATA_FILE: &str = "wifiguard_data.json";

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct PersistedData {
    pub baseline: HashMap<String, BaselineEntry>,
    pub alerts: Vec<Alert>,
}

pub fn load_data() -> PersistedData {
    if !Path::new(DATA_FILE).exists() {
        return PersistedData::default();
    }
    match fs::read_to_string(DATA_FILE) {
        Ok(content) => serde_json::from_str(&content).unwrap_or_default(),
        Err(_) => PersistedData::default(),
    }
}

pub fn save_data(baseline: &HashMap<String, BaselineEntry>, alerts: &[Alert]) {
    let data = PersistedData {
        baseline: baseline.clone(),
        alerts: alerts.to_vec(),
    };
    if let Ok(json) = serde_json::to_string_pretty(&data) {
        let _ = fs::write(DATA_FILE, json);
    }
}
