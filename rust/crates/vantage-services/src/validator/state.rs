//! Atomic `.vantage_runtime/validator_state.json` persistence, chain-proof merge,
//! and shared-memory state reading.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};
use uuid::Uuid;

use vantage_core::protocol::round_6;

use super::{round_1, BaseValidator, MinerTelemetryEntry, SharedValidatorState};

const CHAIN_PROOF_KEYS: [&str; 8] = [
    "sdk_version",
    "network",
    "netuid",
    "block_number",
    "last_weight_tx_status",
    "last_weight_extrinsic_hash",
    "last_weight_block_hash",
    "last_weight_inclusion",
];

/// Read validator state from in-memory `SharedValidatorState` first, falling back to JSON on disk.
pub async fn load_validator_state_from(
    shared_state: Option<&SharedValidatorState>,
    state_path: Option<&PathBuf>,
) -> Option<Value> {
    if let Some(shared) = shared_state {
        if let Ok(guard) = shared.read() {
            if let Some(ref val) = *guard {
                return Some(val.clone());
            }
        }
    }
    let path = state_path?;
    let text = tokio::fs::read_to_string(path).await.ok()?;
    let parsed: Value = serde_json::from_str(&text).ok()?;
    let weights = parsed.get("weights")?.as_object()?;
    let ema = parsed.get("ema_scores")?.as_object()?;
    if weights.is_empty() || ema.is_empty() {
        return None;
    }
    Some(parsed)
}

impl BaseValidator {
    pub fn load_state(&mut self) {
        let Some(ref path) = self.state_path else {
            return;
        };
        let Ok(raw_text) = fs::read_to_string(path) else {
            return;
        };
        let Ok(Value::Object(raw)) = serde_json::from_str::<Value>(&raw_text) else {
            return;
        };

        if let Some(Value::Object(lp)) = raw.get("last_probed") {
            for (k, v) in lp {
                if let Some(num) = v.as_f64().filter(|x| x.is_finite()) {
                    self.last_probed.insert(k.clone(), num);
                }
            }
            self.bound_last_probed();
        }
        if let Some(Value::Object(uh)) = raw.get("uid_hotkeys") {
            for (k, v) in uh {
                if let (Ok(uid), Some(hk)) = (k.parse::<i64>(), v.as_str()) {
                    if !hk.trim().is_empty() {
                        self.miner_hotkeys
                            .entry(uid)
                            .or_insert_with(|| hk.trim().to_string());
                    }
                }
            }
        }
        if let Some(Value::Object(fp)) = raw.get("fabrication_penalty") {
            for (k, v) in fp {
                if let (Ok(uid), Some(until)) = (k.parse::<i64>(), v.as_i64()) {
                    self.fabrication_penalty.insert(uid, until);
                }
            }
        }
        if let Some(Value::Object(emas)) = raw.get("ema_scores") {
            for (k, v) in emas {
                if let (Ok(uid), Some(num)) =
                    (k.parse::<i64>(), v.as_f64().filter(|x| x.is_finite()))
                {
                    self.ema_scores.insert(uid, num);
                }
            }
        }
        if let Some(Value::Object(ws)) = raw.get("weights") {
            for (k, v) in ws {
                if let (Ok(uid), Some(num)) =
                    (k.parse::<i64>(), v.as_f64().filter(|x| x.is_finite()))
                {
                    self.weights.insert(uid, num);
                }
            }
        }
        if let Some(Value::Object(vr)) = raw.get("verified_regions") {
            for (k, v) in vr {
                if let (Ok(uid), Some(s)) = (k.parse::<i64>(), v.as_str()) {
                    self.verified_regions
                        .entry(uid)
                        .or_insert_with(|| s.to_string());
                }
            }
        }
        if let Some(Value::Object(cs)) = raw.get("region_claim_status") {
            for (k, v) in cs {
                if let (Ok(uid), Some(s)) = (k.parse::<i64>(), v.as_str()) {
                    self.region_claim_status
                        .entry(uid)
                        .or_insert_with(|| s.to_string());
                }
            }
        }
        if let Some(Value::Object(op)) = raw.get("observed_prefixes") {
            for (k, v) in op {
                if let (Ok(uid), Some(s)) = (k.parse::<i64>(), v.as_str()) {
                    self.observed_prefixes
                        .entry(uid)
                        .or_insert_with(|| s.to_string());
                }
            }
        }
        if let Some(Value::Object(snap)) = raw.get("miners_snapshot") {
            for (k, v) in snap {
                if let (Ok(uid), Ok(entry)) = (
                    k.parse::<i64>(),
                    serde_json::from_value::<MinerTelemetryEntry>(v.clone()),
                ) {
                    if let Some(ref axon_ip) = entry.network_witness.axon_observed_ip {
                        self.axon_observed_ips
                            .entry(uid)
                            .or_insert_with(|| axon_ip.clone());
                    }
                    self.network_witnesses
                        .entry(uid)
                        .or_insert_with(|| entry.network_witness.clone());
                    self.miner_telemetry.entry(uid).or_insert(entry);
                }
            }
        }
        if let Some(Value::Object(meta)) = raw.get("runtime_metadata") {
            for (k, v) in meta {
                self.runtime_metadata.insert(k.clone(), v.clone());
            }
        }
        let ep = self
            .runtime_metadata
            .get("epoch_count")
            .or_else(|| self.runtime_metadata.get("epoch"))
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .max(0);
        let can = self
            .runtime_metadata
            .get("canary_challenges_total")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .max(0);
        let tot = self
            .runtime_metadata
            .get("total_challenges_total")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .max(0);
        let ratio = if tot > 0 {
            round_1((can as f64 / tot as f64) * 100.0)
        } else {
            0.0
        };
        self.runtime_metadata
            .insert("epoch_count".to_string(), json!(ep));
        self.runtime_metadata.insert("epoch".to_string(), json!(ep));
        self.runtime_metadata
            .insert("canary_challenges_total".to_string(), json!(can));
        self.runtime_metadata
            .insert("total_challenges_total".to_string(), json!(tot));
        self.runtime_metadata
            .insert("canary_ratio_pct".to_string(), json!(ratio));
    }

    /// Build the exact 9-key JSON payload matching Python `.vantage_runtime/validator_state.json`.
    pub fn build_state_payload(&self) -> Value {
        let mut miners_snapshot = serde_json::Map::new();
        let mut asn_tiers = serde_json::Map::new();
        for (uid, entry) in &self.miner_telemetry {
            let mut updated = entry.clone();
            updated.ema = round_6(self.ema_scores.get(uid).copied().unwrap_or(updated.ema));
            updated.weight = round_6(self.weights.get(uid).copied().unwrap_or(updated.weight));
            if updated.asn_tier != "unobserved" && !updated.asn_tier.is_empty() {
                asn_tiers.insert(uid.to_string(), Value::String(updated.asn_tier.clone()));
            }
            if let Ok(val) = serde_json::to_value(&updated) {
                miners_snapshot.insert(uid.to_string(), val);
            }
        }

        let verified_regions_str: BTreeMap<String, String> = self
            .verified_regions
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect();
        let claim_status_str: BTreeMap<String, String> = self
            .region_claim_status
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect();
        let observed_prefixes_str: BTreeMap<String, String> = self
            .observed_prefixes
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect();
        let ema_str: BTreeMap<String, f64> = self
            .ema_scores
            .iter()
            .map(|(k, v)| (k.to_string(), if v.is_finite() { *v } else { 0.0 }))
            .collect();
        let weights_str: BTreeMap<String, f64> = self
            .weights
            .iter()
            .map(|(k, v)| (k.to_string(), if v.is_finite() { *v } else { 0.0 }))
            .collect();

        let mut runtime_meta = self.runtime_metadata.clone();
        // Preserve existing chain-proof keys on disk if in-memory values are null.
        if let Some(ref path) = self.state_path {
            if let Ok(disk_text) = fs::read_to_string(path) {
                if let Ok(Value::Object(disk_obj)) = serde_json::from_str::<Value>(&disk_text) {
                    if let Some(Value::Object(disk_meta)) = disk_obj.get("runtime_metadata") {
                        for key in CHAIN_PROOF_KEYS {
                            let in_mem_null = runtime_meta.get(key).is_none_or(Value::is_null);
                            if in_mem_null {
                                if let Some(disk_val) = disk_meta.get(key) {
                                    if !disk_val.is_null() {
                                        runtime_meta.insert(key.to_string(), disk_val.clone());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let ep = runtime_meta
            .get("epoch_count")
            .or_else(|| runtime_meta.get("epoch"))
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .max(0);
        let can = runtime_meta
            .get("canary_challenges_total")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .max(0);
        let tot = runtime_meta
            .get("total_challenges_total")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            .max(0);
        let ratio = if tot > 0 {
            round_1((can as f64 / tot as f64) * 100.0)
        } else {
            0.0
        };
        runtime_meta.insert("epoch_count".to_string(), json!(ep));
        runtime_meta.insert("epoch".to_string(), json!(ep));
        runtime_meta.insert("canary_challenges_total".to_string(), json!(can));
        runtime_meta.insert("total_challenges_total".to_string(), json!(tot));
        runtime_meta.insert("canary_ratio_pct".to_string(), json!(ratio));
        runtime_meta.insert("verified_regions".to_string(), json!(verified_regions_str));
        runtime_meta.insert("region_claim_status".to_string(), json!(claim_status_str));
        if !runtime_meta.contains_key("last_weight_tx_status") {
            runtime_meta.insert("last_weight_tx_status".to_string(), Value::Null);
        }

        let uid_hotkeys_str: BTreeMap<String, String> = self
            .miner_hotkeys
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect();
        let fabrication_penalty_str: BTreeMap<String, i64> = self
            .fabrication_penalty
            .iter()
            .map(|(k, v)| (k.to_string(), *v))
            .collect();
        json!({
            "last_probed": self.last_probed,
            "uid_hotkeys": uid_hotkeys_str,
            "fabrication_penalty": fabrication_penalty_str,
            "ema_scores": ema_str,
            "weights": weights_str,
            "verified_regions": verified_regions_str,
            "region_claim_status": claim_status_str,
            "observed_prefixes": observed_prefixes_str,
            "asn_tiers": asn_tiers,
            "miners_snapshot": Value::Object(miners_snapshot),
            "runtime_metadata": Value::Object(runtime_meta),
        })
    }

    pub fn save_state(&self) {
        let payload = self.build_state_payload();
        if let Some(ref shared) = self.shared_state {
            if let Ok(mut guard) = shared.write() {
                *guard = Some(payload.clone());
            }
        }
        let Some(ref path) = self.state_path else {
            return;
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        let tmp_name = format!(".vantage_state_{}.tmp", Uuid::new_v4());
        let tmp_path = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(tmp_name);
        let Ok(json_bytes) = serde_json::to_vec_pretty(&payload) else {
            return;
        };
        {
            let Ok(mut f) = File::create(&tmp_path) else {
                return;
            };
            if f.write_all(&json_bytes).is_err() || f.sync_all().is_err() {
                let _ = fs::remove_file(&tmp_path);
                return;
            }
        }

        // Atomic replace with bounded retry on Windows ERROR_SHARING_VIOLATION (os error 32).
        let backoffs_ms = [10u64, 20, 40, 80, 160];
        for (attempt, delay) in backoffs_ms.iter().enumerate() {
            match fs::rename(&tmp_path, path) {
                Ok(()) => return,
                Err(err) if err.raw_os_error() == Some(32) && attempt < backoffs_ms.len() - 1 => {
                    std::thread::sleep(Duration::from_millis(*delay));
                }
                Err(_) => {
                    let _ = fs::remove_file(&tmp_path);
                    return;
                }
            }
        }
        let _ = fs::remove_file(&tmp_path);
    }
}
