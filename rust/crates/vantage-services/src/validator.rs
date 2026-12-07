//! Validator core for HTTP probing, challenge binding, canary verification,
//! atomic `.vantage_runtime/validator_state.json` persistence, and SQLite WAL syncing.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use chrono::Utc;
use reqwest::Client;
use rusqlite::{params, Connection, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::task::JoinSet;
use uuid::Uuid;

use vantage_core::asn_verifier::classify_miner_asn_tier;
use vantage_core::drainer::{analyze_html, compute_cloaking_delta};
use vantage_core::prober::sanitize_target_url;
use vantage_core::protocol::{
    canonical_json_bytes, canonical_request_payload, compute_evidence_hash, constant_time_eq_str,
    hmac_sha256_hex, payload_digest, round_6, sha256_hex, verify_synapse_signature,
    VantageProbeSynapse, HDR_HOTKEY, HDR_NONCE, HDR_SIGNATURE, HDR_TIMESTAMP,
};
use vantage_core::reward::{
    compute_epoch_ema, compute_sybil_factors, normalize_weights, passes_hard_gate, tier_multiplier,
    MinerObservation,
};

pub const MAX_ISSUED_CHALLENGES: usize = 512;
pub const MAX_MINER_HTTP_BODY_BYTES: usize = 512 * 1024;
pub const MAX_EVIDENCE_HTML_CHARS: usize = 65536;

pub type SharedValidatorState = Arc<RwLock<Option<Value>>>;

const VALID_STATUS_CLASSES: [&str; 3] = ["clean", "cloaked_malicious", "waf_blocked"];
const VALID_CLEAN_HTTP_STATUS: [i64; 4] = [200, 301, 302, 304];
const VALID_WAF_HTTP_STATUS: [i64; 3] = [403, 429, 503];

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

#[derive(Debug, Clone)]
pub struct ChallengeRecord {
    pub target_url: String,
    pub target_region: String,
    pub probe_tier: String,
    pub deadline_ms: i64,
    pub task_type: String,
    pub wire_task_type: String,
    pub nonce: String,
    pub baseline_html: Option<String>,
    pub baseline_status: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkWitness {
    pub probe_timestamp_utc: Option<String>,
    pub resolved_target_ip: Option<String>,
    pub dns_answers: Vec<String>,
    pub tls_cert_sha256: Option<String>,
    pub sandbox_mode: Option<String>,
    pub axon_observed_ip: Option<String>,
    pub external_witness_egress_ip: Option<String>,
    pub axon_matches_egress: Option<bool>,
    pub egress_verified_signed: bool,
    pub egress_binding_basis: String,
}

impl NetworkWitness {
    pub fn from_result_map(
        result_map: Option<&serde_json::Map<String, Value>>,
        prior: Option<&NetworkWitness>,
        axon_observed_ip: Option<&str>,
        external_witness_egress_ip: Option<&str>,
        egress_verified_signed: Option<bool>,
    ) -> Self {
        let pick_str = |key: &str| -> Option<String> {
            if let Some(m) = result_map {
                if let Some(s) = m.get(key).and_then(Value::as_str) {
                    let t = s.trim();
                    if !t.is_empty() {
                        return Some(t.to_string());
                    }
                }
            }
            if let Some(p) = prior {
                match key {
                    "probe_timestamp_utc" => p.probe_timestamp_utc.clone(),
                    "resolved_target_ip" => p.resolved_target_ip.clone(),
                    "tls_cert_sha256" => p.tls_cert_sha256.clone(),
                    "sandbox_mode" => p.sandbox_mode.clone(),
                    _ => None,
                }
            } else {
                None
            }
        };

        let resolved_target_ip = pick_str("resolved_target_ip");
        let mut dns_answers: Vec<String> = result_map
            .and_then(|m| m.get("dns_answers"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_else(|| prior.map(|p| p.dns_answers.clone()).unwrap_or_default());
        if dns_answers.is_empty() {
            if let Some(ref ip) = resolved_target_ip {
                dns_answers.push(ip.clone());
            }
        }

        let norm_ip = |raw: Option<&str>| -> Option<String> {
            raw.and_then(|s| s.trim().parse::<IpAddr>().ok())
                .map(|ip| ip.to_string())
        };

        let eff_axon =
            norm_ip(axon_observed_ip).or_else(|| prior.and_then(|p| p.axon_observed_ip.clone()));
        let eff_ext = norm_ip(external_witness_egress_ip)
            .or_else(|| prior.and_then(|p| p.external_witness_egress_ip.clone()));
        let axon_matches_egress = match (&eff_axon, &eff_ext) {
            (Some(a), Some(e)) => Some(a == e),
            _ => None,
        };
        let signed = egress_verified_signed
            .unwrap_or_else(|| prior.is_some_and(|p| p.egress_verified_signed));
        let egress_binding_basis = if signed {
            "signed_egress_attestation"
        } else if eff_ext.is_some() {
            "validator_external_witness_ip"
        } else {
            "canary_beacon_or_axon_only"
        }
        .to_string();

        Self {
            probe_timestamp_utc: pick_str("probe_timestamp_utc"),
            resolved_target_ip,
            dns_answers,
            tls_cert_sha256: pick_str("tls_cert_sha256"),
            sandbox_mode: pick_str("sandbox_mode"),
            axon_observed_ip: eff_axon,
            external_witness_egress_ip: eff_ext,
            axon_matches_egress,
            egress_verified_signed: signed,
            egress_binding_basis,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MinerTelemetryEntry {
    pub uid: i64,
    pub region: String,
    pub region_claim_status: String,
    pub asn_tier: String,
    pub asn_verified_source: String,
    pub tier_multiplier: Option<f64>,
    pub ip_prefix_hash: Option<String>,
    pub sybil_factor: Option<f64>,
    pub hard_gate_passed: Option<bool>,
    pub canary_passed: bool,
    pub latency_ms: Option<f64>,
    pub correctness: Option<f64>,
    pub geo_score: Option<f64>,
    pub status_class: String,
    pub ema: f64,
    pub weight: f64,
    pub network_witness: NetworkWitness,
}

fn round_1(val: f64) -> f64 {
    if !val.is_finite() {
        return 0.0;
    }
    let r = (val * 10.0).round() / 10.0;
    if r == 0.0 {
        0.0
    } else {
        r
    }
}

fn round_4(val: f64) -> f64 {
    if !val.is_finite() {
        return 0.0;
    }
    let r = (val * 10_000.0).round() / 10_000.0;
    if r == 0.0 {
        0.0
    } else {
        r
    }
}

/// Validator core holding EMA state, geo verification, and atomic persistence.
pub struct BaseValidator {
    pub task_type: String,
    pub domain_cooldown_s: f64,
    pub state_path: Option<PathBuf>,
    pub hmac_secret: Option<Vec<u8>>,
    pub require_signature: bool,
    pub allow_hmac: bool,
    pub allow_unverified_geo: bool,
    pub ema_alpha: f64,
    pub require_verifiable_evidence: bool,
    pub asn_db_path: Option<String>,
    pub verified_regions: BTreeMap<i64, String>,
    pub region_claim_status: BTreeMap<i64, String>,
    pub observed_prefixes: BTreeMap<i64, String>,
    pub axon_observed_ips: BTreeMap<i64, String>,
    pub network_witnesses: BTreeMap<i64, NetworkWitness>,
    pub miner_telemetry: BTreeMap<i64, MinerTelemetryEntry>,
    pub last_probed: BTreeMap<String, f64>,
    pub issued_challenges: HashMap<String, ChallengeRecord>,
    pub issued_order: Vec<String>,
    pub counted_challenge_ids: BTreeSet<String>,
    pub ema_scores: BTreeMap<i64, f64>,
    pub weights: BTreeMap<i64, f64>,
    pub runtime_metadata: serde_json::Map<String, Value>,
    pub shared_state: Option<SharedValidatorState>,
}

impl BaseValidator {
    pub fn new(
        task_type: impl Into<String>,
        domain_cooldown_s: f64,
        state_path: Option<PathBuf>,
        hmac_secret: Option<Vec<u8>>,
        allow_unverified_geo: bool,
    ) -> Self {
        let mut meta = serde_json::Map::new();
        meta.insert("sdk_version".to_string(), Value::Null);
        meta.insert("network".to_string(), Value::Null);
        meta.insert("netuid".to_string(), Value::Null);
        meta.insert("block_number".to_string(), Value::Null);
        meta.insert("last_weight_tx_status".to_string(), Value::Null);
        meta.insert("epoch".to_string(), json!(0));
        meta.insert("epoch_count".to_string(), json!(0));
        meta.insert("canary_challenges_total".to_string(), json!(0));
        meta.insert("total_challenges_total".to_string(), json!(0));
        meta.insert("canary_ratio_pct".to_string(), json!(0.0));

        let allow_hmac = hmac_secret.is_some();
        let mut val = Self {
            task_type: task_type.into(),
            domain_cooldown_s,
            state_path,
            hmac_secret,
            require_signature: true,
            allow_hmac,
            allow_unverified_geo,
            ema_alpha: 0.20,
            require_verifiable_evidence: true,
            asn_db_path: std::env::var("VANTAGE_ASN_DB_PATH").ok(),
            verified_regions: BTreeMap::new(),
            region_claim_status: BTreeMap::new(),
            observed_prefixes: BTreeMap::new(),
            axon_observed_ips: BTreeMap::new(),
            network_witnesses: BTreeMap::new(),
            miner_telemetry: BTreeMap::new(),
            last_probed: BTreeMap::new(),
            issued_challenges: HashMap::new(),
            issued_order: Vec::new(),
            counted_challenge_ids: BTreeSet::new(),
            ema_scores: BTreeMap::new(),
            weights: BTreeMap::new(),
            runtime_metadata: meta,
            shared_state: None,
        };
        val.load_state();
        val
    }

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

    fn record_challenge_counter(&mut self, task_id: &str, task_type: &str) {
        let tid = task_id.trim();
        if !tid.is_empty() && self.counted_challenge_ids.contains(tid) {
            return;
        }
        if !tid.is_empty() {
            if self.counted_challenge_ids.len() >= MAX_ISSUED_CHALLENGES * 2 {
                if let Some(first) = self.counted_challenge_ids.iter().next().cloned() {
                    self.counted_challenge_ids.remove(&first);
                }
            }
            self.counted_challenge_ids.insert(tid.to_string());
        }
        let total = self
            .runtime_metadata
            .get("total_challenges_total")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            + 1;
        let mut canary = self
            .runtime_metadata
            .get("canary_challenges_total")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        if task_type.trim() == "canary" {
            canary += 1;
        }
        let ratio = if total > 0 {
            round_1((canary as f64 / total as f64) * 100.0)
        } else {
            0.0
        };
        self.runtime_metadata
            .insert("total_challenges_total".to_string(), json!(total));
        self.runtime_metadata
            .insert("canary_challenges_total".to_string(), json!(canary));
        self.runtime_metadata
            .insert("canary_ratio_pct".to_string(), json!(ratio));
    }

    pub fn build_challenge(
        &mut self,
        target_url: &str,
        target_region: &str,
        probe_tier: &str,
        task_type: Option<&str>,
        baseline_html: Option<String>,
        baseline_status: Option<i64>,
    ) -> VantageProbeSynapse {
        let nonce_raw = Uuid::new_v4();
        let nonce: String = sha256_hex(nonce_raw.as_bytes()).chars().take(16).collect();
        let deadline_ms = if probe_tier == "tier1_fast" {
            5000
        } else {
            12000
        };
        let eff_type = task_type.unwrap_or(&self.task_type).to_string();
        // Mask canary task type on the wire so miners cannot short-circuit canary probes.
        let wire_type = if eff_type == "canary" {
            "live_probe".to_string()
        } else {
            eff_type.clone()
        };
        let task_id = Uuid::new_v4().to_string();

        let rec = ChallengeRecord {
            target_url: target_url.to_string(),
            target_region: target_region.to_string(),
            probe_tier: probe_tier.to_string(),
            deadline_ms,
            task_type: eff_type.clone(),
            wire_task_type: wire_type.clone(),
            nonce: nonce.clone(),
            baseline_html: baseline_html.map(|h| h.chars().take(MAX_EVIDENCE_HTML_CHARS).collect()),
            baseline_status: baseline_status.unwrap_or(200),
        };
        self.issued_challenges.insert(task_id.clone(), rec);
        self.issued_order.push(task_id.clone());
        while self.issued_order.len() > MAX_ISSUED_CHALLENGES {
            let old = self.issued_order.remove(0);
            self.issued_challenges.remove(&old);
        }
        self.record_challenge_counter(&task_id, &eff_type);

        let mut syn = VantageProbeSynapse::new(task_id, wire_type, target_url);
        syn.target_region = target_region.to_string();
        syn.probe_tier = probe_tier.to_string();
        syn.nonce = nonce;
        syn.deadline_ms = deadline_ms;
        syn
    }

    pub fn challenge_constraints_match(&self, resp: &VantageProbeSynapse) -> Option<i64> {
        let Some(issued) = self.issued_challenges.get(&resp.task_id) else {
            // Fail closed when tracking active challenges; allow standalone unit-test
            // synapses only when no challenges have been issued yet.
            return if self.issued_challenges.is_empty() {
                Some(resp.deadline_ms)
            } else {
                None
            };
        };
        if resp.nonce != issued.nonce
            || resp.target_url != issued.target_url
            || resp.target_region != issued.target_region
            || resp.probe_tier != issued.probe_tier
            || resp.task_type != issued.wire_task_type
            || resp.deadline_ms != issued.deadline_ms
        {
            return None;
        }
        Some(issued.deadline_ms)
    }

    pub fn verify_response(&self, resp: &VantageProbeSynapse, expected_uid: Option<i64>) -> bool {
        if let Some(exp_uid) = expected_uid {
            if resp.miner_uid != Some(exp_uid) {
                return false;
            }
        }
        if self.challenge_constraints_match(resp).is_none() {
            return false;
        }
        let Some(ref ev_hash) = resp.evidence_hash else {
            return false;
        };
        if ev_hash.is_empty() || !constant_time_eq_str(ev_hash, &compute_evidence_hash(resp)) {
            return false;
        }
        if self.require_signature || resp.signature.is_some() || self.hmac_secret.is_some() {
            return verify_synapse_signature(
                resp,
                self.hmac_secret.as_deref(),
                None,
                self.allow_hmac,
            );
        }
        true
    }

    pub fn verify_canary_witness(
        &mut self,
        uid: i64,
        resp: &VantageProbeSynapse,
        beacon_secret: &str,
    ) -> bool {
        if beacon_secret.is_empty() {
            return false;
        }
        if !self.verify_response(resp, Some(uid)) {
            return false;
        }
        let claimed = resp.claimed_region.as_deref().map(str::trim).unwrap_or("");
        if claimed.is_empty() || !VALID_STATUS_CLASSES.contains(&resp.status_class.as_str()) {
            return false;
        }
        let result_map = resp.result.as_object();
        let token = result_map
            .and_then(|m| m.get("beacon_token"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let expected_tok =
            sha256_hex(format!("{}:{claimed}:{beacon_secret}", resp.nonce).as_bytes());
        if token.is_empty() || !constant_time_eq_str(token, &expected_tok) {
            return false;
        }
        if let Some(evidence_html) = result_map
            .and_then(|m| m.get("evidence_html"))
            .and_then(Value::as_str)
            .filter(|h| !h.trim().is_empty())
        {
            let dom = resp.dom_hash.as_deref().unwrap_or("");
            if !dom.is_empty() {
                let can_analysis = analyze_html(evidence_html);
                let sha_can = sha256_hex(evidence_html.as_bytes());
                if dom != can_analysis.dom_hash && dom != sha_can {
                    return false;
                }
            }
        }

        let claim_status = "canary_beacon_passed".to_string();
        let witness = NetworkWitness::from_result_map(
            result_map,
            self.network_witnesses.get(&uid),
            self.axon_observed_ips.get(&uid).map(String::as_str),
            None,
            Some(false),
        );
        self.network_witnesses.insert(uid, witness.clone());

        let (eff_tier, asn_source) = classify_miner_asn_tier(
            witness
                .external_witness_egress_ip
                .as_deref()
                .or(witness.axon_observed_ip.as_deref()),
            resp.asn.as_deref(),
            &resp.asn_tier,
            self.asn_db_path.as_deref(),
        );
        let mult = tier_multiplier(&eff_tier);
        let entry = self
            .miner_telemetry
            .entry(uid)
            .or_insert_with(|| MinerTelemetryEntry {
                uid,
                region: claimed.to_string(),
                region_claim_status: claim_status.clone(),
                asn_tier: eff_tier.clone(),
                asn_verified_source: asn_source.clone(),
                tier_multiplier: Some(mult),
                ip_prefix_hash: resp.ip_prefix_hash.clone(),
                sybil_factor: None,
                hard_gate_passed: None,
                canary_passed: true,
                latency_ms: resp.latency_ms,
                correctness: None,
                geo_score: None,
                status_class: "unobserved".to_string(),
                ema: round_6(self.ema_scores.get(&uid).copied().unwrap_or(0.0)),
                weight: round_6(self.weights.get(&uid).copied().unwrap_or(0.0)),
                network_witness: witness.clone(),
            });
        entry.region = claimed.to_string();
        entry.region_claim_status = claim_status.clone();
        entry.asn_tier = eff_tier;
        entry.asn_verified_source = asn_source;
        entry.tier_multiplier = Some(mult);
        entry.canary_passed = true;
        entry.network_witness = witness;

        self.verified_regions.insert(uid, claimed.to_string());
        self.region_claim_status.insert(uid, claim_status);
        true
    }

    pub fn default_scorer(
        &self,
        resp: &VantageProbeSynapse,
        expected_uid: Option<i64>,
        observed_latency_ms: Option<f64>,
        canary_passed: bool,
    ) -> MinerObservation {
        let bound_uid = expected_uid.unwrap_or_else(|| resp.miner_uid.unwrap_or(-1));
        let effective_prefix = self
            .observed_prefixes
            .get(&bound_uid)
            .cloned()
            .or_else(|| resp.ip_prefix_hash.clone());
        let (effective_asn_tier, _) = classify_miner_asn_tier(
            self.axon_observed_ips.get(&bound_uid).map(String::as_str),
            resp.asn.as_deref(),
            &resp.asn_tier,
            self.asn_db_path.as_deref(),
        );
        let auth_deadline = self.challenge_constraints_match(resp);
        let latency_val = observed_latency_ms.unwrap_or_else(|| resp.latency_ms.unwrap_or(0.0));
        let region_fallback = resp
            .claimed_region
            .clone()
            .unwrap_or_else(|| resp.target_region.clone());

        let fail_obs = |max_lat: f64, reg: String| MinerObservation {
            uid: bound_uid,
            correctness: 0.0,
            geo_score: 0.0,
            latency_ms: latency_val,
            evidence_valid: false,
            canary_passed,
            asn_tier: effective_asn_tier.clone(),
            ip_prefix_hash: effective_prefix.clone(),
            dom_hash: resp.dom_hash.clone(),
            status_class: "ok".to_string(),
            max_latency_ms: max_lat,
            region: Some(reg),
            ..Default::default()
        };

        let Some(deadline) = auth_deadline else {
            return fail_obs(resp.deadline_ms as f64, region_fallback);
        };
        if bound_uid < 0
            || !VALID_STATUS_CLASSES.contains(&resp.status_class.as_str())
            || !self.verify_response(resp, expected_uid)
        {
            return fail_obs(deadline as f64, region_fallback);
        }

        let claimed = resp.claimed_region.as_deref().map(str::trim).unwrap_or("");
        let target = resp.target_region.trim();
        let geo_score = if !claimed.is_empty()
            && claimed == target
            && self.verified_regions.get(&bound_uid).map(String::as_str) == Some(claimed)
        {
            1.0
        } else if self.allow_unverified_geo && !claimed.is_empty() && claimed == target {
            0.75
        } else {
            0.50
        };

        let reg_name = if claimed.is_empty() { target } else { claimed }.to_string();
        let result_map = resp.result.as_object();
        let evidence_html = result_map
            .and_then(|m| m.get("evidence_html"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let has_evidence_html = !evidence_html.trim().is_empty();

        if resp.status_class == "waf_blocked" {
            let http_status = result_map
                .and_then(|m| m.get("status_code"))
                .and_then(Value::as_i64)
                .unwrap_or(0);
            if !VALID_WAF_HTTP_STATUS.contains(&http_status) {
                return fail_obs(deadline as f64, reg_name);
            }
            if self.require_verifiable_evidence && !has_evidence_html {
                return fail_obs(deadline as f64, reg_name);
            }
            if has_evidence_html {
                let waf_analysis = analyze_html(evidence_html);
                let sha_waf = sha256_hex(evidence_html.as_bytes());
                let dom = resp.dom_hash.as_deref().unwrap_or("");
                if dom.is_empty() || (dom != waf_analysis.dom_hash && dom != sha_waf) {
                    return fail_obs(deadline as f64, reg_name);
                }
                if waf_analysis.is_malicious {
                    return fail_obs(deadline as f64, reg_name);
                }
            }
            return MinerObservation {
                uid: bound_uid,
                correctness: 0.0,
                geo_score,
                latency_ms: latency_val,
                evidence_valid: true,
                canary_passed,
                asn_tier: effective_asn_tier,
                ip_prefix_hash: effective_prefix,
                dom_hash: resp.dom_hash.clone(),
                status_class: "waf_blocked".to_string(),
                max_latency_ms: deadline as f64,
                region: Some(reg_name),
                ..Default::default()
            };
        }

        if self.require_verifiable_evidence && !has_evidence_html {
            return fail_obs(deadline as f64, reg_name);
        }

        let correctness = if has_evidence_html {
            let analysis = analyze_html(evidence_html);
            let sha_html = sha256_hex(evidence_html.as_bytes());
            let dom = resp.dom_hash.as_deref().unwrap_or("");
            if dom.is_empty() || (dom != analysis.dom_hash && dom != sha_html) {
                return fail_obs(deadline as f64, reg_name);
            }
            let http_status = result_map
                .and_then(|m| m.get("status_code"))
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let issued = self.issued_challenges.get(&resp.task_id);
            let val_delta = match issued.and_then(|i| i.baseline_html.as_deref()) {
                Some(base_html) => {
                    let base_prefix: String =
                        base_html.chars().take(MAX_EVIDENCE_HTML_CHARS).collect();
                    compute_cloaking_delta(
                        &base_prefix,
                        evidence_html,
                        issued.map_or(200, |i| i.baseline_status),
                        if http_status > 0 { http_status } else { 200 },
                    )
                }
                None => 0.0,
            };

            if resp.status_class == "cloaked_malicious" {
                if analysis.signals.is_empty() {
                    return fail_obs(deadline as f64, reg_name);
                }
                val_delta.max(analysis.risk_score).max(0.85).clamp(0.0, 1.0)
            } else {
                let has_drainer_claim = resp
                    .drainer_signals
                    .iter()
                    .any(|s| !s.starts_with("cloaking:") && !s.starts_with("obfuscation:"));
                if analysis.is_malicious
                    || has_drainer_claim
                    || !VALID_CLEAN_HTTP_STATUS.contains(&http_status)
                {
                    return fail_obs(deadline as f64, reg_name);
                }
                if val_delta == 0.0 {
                    0.80
                } else {
                    (0.80 - val_delta).clamp(0.0, 1.0)
                }
            }
        } else {
            return fail_obs(deadline as f64, reg_name);
        };

        MinerObservation {
            uid: bound_uid,
            correctness,
            geo_score,
            latency_ms: latency_val,
            evidence_valid: true,
            canary_passed,
            asn_tier: effective_asn_tier,
            ip_prefix_hash: effective_prefix,
            dom_hash: resp.dom_hash.clone(),
            status_class: "ok".to_string(),
            max_latency_ms: deadline as f64,
            region: Some(reg_name),
            ..Default::default()
        }
    }

    /// Score responses, prune off-metagraph UIDs, zero offline weights, and persist state atomically.
    pub fn evaluate_step(
        &mut self,
        responses: &[VantageProbeSynapse],
        expected_bindings: Option<&[i64]>,
        active_uids: Option<&[i64]>,
        observed_latencies_ms: Option<&[f64]>,
        failed_canary_uids: &BTreeSet<i64>,
    ) -> BTreeMap<i64, f64> {
        let mut observations: Vec<MinerObservation> = Vec::with_capacity(responses.len());
        for (idx, resp) in responses.iter().enumerate() {
            let exp_uid = expected_bindings.and_then(|b| b.get(idx).copied());
            let obs_lat = observed_latencies_ms.and_then(|l| l.get(idx).copied());
            let uid_check = exp_uid.or(resp.miner_uid).unwrap_or(-1);
            let canary_passed = !failed_canary_uids.contains(&uid_check);
            observations.push(self.default_scorer(resp, exp_uid, obs_lat, canary_passed));
        }

        let epoch_cnt = self
            .runtime_metadata
            .get("epoch_count")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            + 1;
        self.runtime_metadata
            .insert("epoch_count".to_string(), json!(epoch_cnt));
        self.runtime_metadata
            .insert("epoch".to_string(), json!(epoch_cnt));
        for resp in responses {
            self.record_challenge_counter(&resp.task_id, &resp.task_type);
        }

        let mut asn_sources = BTreeMap::new();
        for (resp, obs) in responses.iter().zip(observations.iter_mut()) {
            if obs.uid < 0 {
                continue;
            }
            let (eff_tier, asn_src) = classify_miner_asn_tier(
                self.axon_observed_ips.get(&obs.uid).map(String::as_str),
                resp.asn.as_deref(),
                &resp.asn_tier,
                self.asn_db_path.as_deref(),
            );
            asn_sources.insert(obs.uid, asn_src);
            obs.asn_tier = eff_tier;
        }

        let responded_uids: BTreeSet<i64> = observations
            .iter()
            .filter(|o| o.uid >= 0)
            .map(|o| o.uid)
            .collect();
        let sybil_factors = compute_sybil_factors(&observations);
        let step_ema = compute_epoch_ema(&observations, Some(&self.ema_scores), self.ema_alpha)
            .unwrap_or_default();

        for (resp, obs) in responses.iter().zip(observations.iter()) {
            if obs.uid < 0 {
                continue;
            }
            let hard_gate_ok = passes_hard_gate(obs);
            let canary_ok = obs.canary_passed
                && (self.verified_regions.contains_key(&obs.uid) || self.allow_unverified_geo);
            let mult = tier_multiplier(&obs.asn_tier);
            let result_map = if obs.evidence_valid {
                resp.result.as_object()
            } else {
                None
            };
            let witness = NetworkWitness::from_result_map(
                result_map,
                self.network_witnesses.get(&obs.uid),
                self.axon_observed_ips.get(&obs.uid).map(String::as_str),
                None,
                None,
            );
            self.network_witnesses.insert(obs.uid, witness.clone());

            let region = obs
                .region
                .clone()
                .or_else(|| self.verified_regions.get(&obs.uid).cloned())
                .unwrap_or_else(|| "unobserved".to_string());
            let claim_status = self
                .region_claim_status
                .get(&obs.uid)
                .cloned()
                .unwrap_or_else(|| {
                    if self.verified_regions.contains_key(&obs.uid) {
                        "canary_beacon_passed".to_string()
                    } else {
                        "unobserved".to_string()
                    }
                });

            self.miner_telemetry.insert(
                obs.uid,
                MinerTelemetryEntry {
                    uid: obs.uid,
                    region,
                    region_claim_status: claim_status,
                    asn_tier: obs.asn_tier.clone(),
                    asn_verified_source: asn_sources
                        .get(&obs.uid)
                        .cloned()
                        .unwrap_or_else(|| "miner_claimed_unverified".to_string()),
                    tier_multiplier: Some(mult),
                    ip_prefix_hash: self
                        .observed_prefixes
                        .get(&obs.uid)
                        .cloned()
                        .or_else(|| obs.ip_prefix_hash.clone()),
                    sybil_factor: Some(round_4(
                        sybil_factors.get(&obs.uid).copied().unwrap_or(1.0),
                    )),
                    hard_gate_passed: Some(hard_gate_ok),
                    canary_passed: canary_ok,
                    latency_ms: Some(obs.latency_ms),
                    correctness: Some(obs.correctness),
                    geo_score: Some(obs.geo_score),
                    status_class: if hard_gate_ok {
                        obs.status_class.clone()
                    } else {
                        "canary_slashed".to_string()
                    },
                    ema: round_6(step_ema.get(&obs.uid).copied().unwrap_or(0.0)),
                    weight: 0.0,
                    network_witness: witness,
                },
            );
        }

        if let Some(active) = active_uids {
            let active_set: BTreeSet<i64> = active.iter().copied().collect();
            let stale: Vec<i64> = self
                .ema_scores
                .keys()
                .copied()
                .filter(|u| !active_set.contains(u))
                .collect();
            for s in stale {
                self.ema_scores.remove(&s);
                self.verified_regions.remove(&s);
                self.region_claim_status.remove(&s);
                self.observed_prefixes.remove(&s);
                self.axon_observed_ips.remove(&s);
                self.network_witnesses.remove(&s);
                self.miner_telemetry.remove(&s);
            }
            for &missed in active_set.difference(&responded_uids) {
                let prior = self.ema_scores.get(&missed).copied().unwrap_or(0.0);
                self.ema_scores
                    .insert(missed, (1.0 - self.ema_alpha) * prior);
                if let Some(entry) = self.miner_telemetry.get_mut(&missed) {
                    entry.hard_gate_passed = Some(false);
                    entry.status_class = "canary_slashed".to_string();
                }
            }
        }
        for (uid, val) in step_ema {
            self.ema_scores.insert(uid, val);
        }

        let mut eligible_scores = BTreeMap::new();
        for &uid in &responded_uids {
            eligible_scores.insert(uid, self.ema_scores.get(&uid).copied().unwrap_or(0.0));
        }
        if let Some(active) = active_uids {
            for &uid in active {
                if !responded_uids.contains(&uid) {
                    eligible_scores.insert(uid, 0.0);
                }
            }
        }
        self.weights = normalize_weights(&eligible_scores, 1.5).unwrap_or_default();
        for (uid, entry) in &mut self.miner_telemetry {
            entry.ema = round_6(self.ema_scores.get(uid).copied().unwrap_or(0.0));
            entry.weight = round_6(self.weights.get(uid).copied().unwrap_or(0.0));
        }
        self.save_state();
        self.weights.clone()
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

        json!({
            "last_probed": self.last_probed,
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

    /// Persist confirmed cloaked verdicts to SQLite WAL (`scans` table) using `BEGIN IMMEDIATE`.
    pub fn sync_verified_cloaked_findings_to_sqlite(
        &self,
        db_path: &Path,
        responses: &[VantageProbeSynapse],
        observations: &[MinerObservation],
    ) {
        if !db_path.is_file() {
            return;
        }
        let now_iso = Utc::now().to_rfc3339();
        let mut rows: Vec<Vec<String>> = Vec::new();
        let mut numeric_rows: Vec<(i64, f64, f64)> = Vec::new();

        for (resp, obs) in responses.iter().zip(observations.iter()) {
            let issued = self.issued_challenges.get(&resp.task_id);
            let is_canary = resp.task_type.trim() == "canary"
                || issued.is_some_and(|i| i.task_type == "canary");
            if obs.uid < 0
                || !obs.evidence_valid
                || !obs.canary_passed
                || !passes_hard_gate(obs)
                || is_canary
                || resp.status_class != "cloaked_malicious"
            {
                continue;
            }
            let Ok((sanitized_url, domain, _)) = sanitize_target_url(&resp.target_url) else {
                continue;
            };
            let target_region = obs
                .region
                .as_deref()
                .or(resp.claimed_region.as_deref())
                .unwrap_or(&resp.target_region)
                .trim()
                .to_uppercase();
            let result_map = resp.result.as_object();
            let evidence_html = result_map
                .and_then(|m| m.get("evidence_html"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let reg_status = result_map
                .and_then(|m| m.get("status_code"))
                .and_then(Value::as_i64)
                .unwrap_or(200);
            let reg_analysis = if evidence_html.is_empty() {
                None
            } else {
                Some(analyze_html(evidence_html))
            };
            let baseline_html = issued.and_then(|i| i.baseline_html.as_deref());
            let baseline_status = issued.map_or(200, |i| i.baseline_status);
            let base_analysis = baseline_html.map(analyze_html);
            let us_dom_hash = base_analysis
                .as_ref()
                .map(|a| a.dom_hash.clone())
                .unwrap_or_else(|| sha256_hex(format!("US-DC:{domain}").as_bytes()));
            let reg_dom_hash = resp
                .dom_hash
                .clone()
                .or_else(|| reg_analysis.as_ref().map(|a| a.dom_hash.clone()))
                .unwrap_or_default();

            let mut signals: Vec<String> = reg_analysis
                .as_ref()
                .map(|a| a.signals.clone())
                .unwrap_or_default();
            for sig in &resp.drainer_signals {
                if !sig.is_empty() && !signals.contains(sig) {
                    signals.push(sig.clone());
                }
            }
            if signals.is_empty() {
                continue;
            }

            let cloaking_delta = match baseline_html {
                Some(bh) if !evidence_html.is_empty() => {
                    let base_prefix: String = bh.chars().take(MAX_EVIDENCE_HTML_CHARS).collect();
                    compute_cloaking_delta(&base_prefix, evidence_html, baseline_status, reg_status)
                }
                _ => resp.cloaking_delta,
            };
            let risk_score = round_4(
                reg_analysis
                    .as_ref()
                    .map_or(0.0, |a| a.risk_score)
                    .max(cloaking_delta)
                    .max(obs.correctness)
                    .clamp(0.0, 1.0),
            );
            let ev_hash = compute_gateway_evidence_hash(
                &sanitized_url,
                &target_region,
                &us_dom_hash,
                &reg_dom_hash,
                &signals,
            );
            let base_title = base_analysis
                .as_ref()
                .filter(|a| !a.title.is_empty())
                .map(|a| a.title.clone())
                .unwrap_or_else(|| format!("{domain} - Overview"));
            let reg_title = reg_analysis
                .as_ref()
                .filter(|a| !a.title.is_empty())
                .map(|a| a.title.clone())
                .unwrap_or_else(|| base_title.clone());

            let us_dc_json = json!({
                "region": "US-DC",
                "asn_tier": "datacenter",
                "status_code": baseline_status,
                "status_class": if base_analysis.as_ref().is_some_and(|a| a.is_malicious) {
                    "cloaked_malicious"
                } else {
                    "clean"
                },
                "title": base_title,
                "dom_hash": us_dom_hash,
                "dom_snippet": baseline_html.unwrap_or("").chars().take(220).collect::<String>(),
                "drainer_signals": base_analysis.map(|a| a.signals).unwrap_or_default(),
            });

            let valid_obs: Vec<&MinerObservation> = observations
                .iter()
                .filter(|o| o.evidence_valid && o.canary_passed && passes_hard_gate(o))
                .collect();
            let slash24_count = valid_obs
                .iter()
                .map(|o| {
                    o.ip_prefix_hash
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("__unverified__")
                        .to_string()
                })
                .collect::<BTreeSet<_>>()
                .len();

            let regional_json = json!({
                "region": target_region,
                "asn_tier": obs.asn_tier,
                "status_code": reg_status,
                "status_class": "cloaked_malicious",
                "title": reg_title,
                "dom_hash": reg_dom_hash,
                "dom_snippet": evidence_html.chars().take(220).collect::<String>(),
                "drainer_signals": signals,
                "_consensus": {
                    "challenge_nonce": resp.nonce,
                    "consensus_slash24_count": slash24_count,
                    "miner_observations_count": valid_obs.len(),
                    "multi_region_independent": false,
                    "geo_verified": self.region_claim_status.get(&obs.uid).is_some_and(|s| s == "egress_verified"),
                }
            });

            rows.push(vec![
                domain,
                sanitized_url,
                target_region,
                "cloaked_malicious".to_string(),
                serde_json::to_string(&signals).unwrap_or_else(|_| "[]".to_string()),
                us_dc_json.to_string(),
                regional_json.to_string(),
                ev_hash,
                "validator_consensus+http_prober".to_string(),
                "validator_consensus".to_string(),
                now_iso.clone(),
            ]);
            numeric_rows.push((1, round_4(cloaking_delta), risk_score));
        }

        if rows.is_empty() {
            return;
        }
        let Ok(mut conn) = Connection::open(db_path) else {
            return;
        };
        let _ = conn.busy_timeout(Duration::from_millis(5000));
        let Ok(tx) = conn.transaction_with_behavior(TransactionBehavior::Immediate) else {
            return;
        };
        for (str_cols, (is_cloaked, delta, risk)) in rows.iter().zip(numeric_rows.iter()) {
            let _ = tx.execute(
                "INSERT INTO scans (
                    domain, sanitized_url, target_region, is_cloaked, status_class,
                    cloaking_delta, risk_score, drainer_signals, us_dc_json, regional_json,
                    evidence_hash, probe_source, is_simulated, execution_mode,
                    scan_count, first_seen_at, last_seen_at
                )
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 0, ?13, 1, ?14, ?14)
                ON CONFLICT(sanitized_url, target_region, execution_mode) DO UPDATE SET
                    is_cloaked = excluded.is_cloaked,
                    status_class = excluded.status_class,
                    cloaking_delta = excluded.cloaking_delta,
                    risk_score = excluded.risk_score,
                    drainer_signals = excluded.drainer_signals,
                    us_dc_json = excluded.us_dc_json,
                    regional_json = excluded.regional_json,
                    evidence_hash = excluded.evidence_hash,
                    probe_source = excluded.probe_source,
                    is_simulated = excluded.is_simulated,
                    scan_count = scans.scan_count + 1,
                    last_seen_at = excluded.last_seen_at",
                params![
                    str_cols[0],
                    str_cols[1],
                    str_cols[2],
                    is_cloaked,
                    str_cols[3],
                    delta,
                    risk,
                    str_cols[4],
                    str_cols[5],
                    str_cols[6],
                    str_cols[7],
                    str_cols[8],
                    str_cols[9],
                    str_cols[10],
                ],
            );
        }
        let _ = tx.commit();
    }
}

/// Bit-identical gateway `evidence_hash`: lowercase 64-char SHA-256 hex of compact JSON
/// with keys sorted alphabetically (`regional_dom_hash`, `sanitized_url`, `signals`, `target_region`, `us_dom_hash`).
pub fn compute_gateway_evidence_hash(
    sanitized_url: &str,
    target_region: &str,
    us_dom_hash: &str,
    reg_dom_hash: &str,
    signals: &[String],
) -> String {
    let payload = json!({
        "regional_dom_hash": reg_dom_hash,
        "sanitized_url": sanitized_url,
        "signals": signals,
        "target_region": target_region,
        "us_dom_hash": us_dom_hash,
    });
    sha256_hex(&canonical_json_bytes(&payload))
}

/// Fan-out a challenge asynchronously across HTTP miner endpoints via `tokio::task::JoinSet`.
pub async fn query_http_miners_async(
    synapse: &VantageProbeSynapse,
    endpoints: &[String],
    endpoint_uids: Option<&[i64]>,
    timeout_s: Option<f64>,
) -> Vec<(usize, VantageProbeSynapse, f64)> {
    query_http_miners_async_with_auth(synapse, endpoints, endpoint_uids, timeout_s, None, None)
        .await
}

/// Fan-out a challenge asynchronously across HTTP miner endpoints with optional HMAC caller auth
/// and bounded chunked response reading.
pub async fn query_http_miners_async_with_auth(
    synapse: &VantageProbeSynapse,
    endpoints: &[String],
    endpoint_uids: Option<&[i64]>,
    timeout_s: Option<f64>,
    hmac_secret: Option<&[u8]>,
    caller_hotkey: Option<&str>,
) -> Vec<(usize, VantageProbeSynapse, f64)> {
    let eff_timeout =
        timeout_s.unwrap_or_else(|| (synapse.deadline_ms as f64 / 1000.0 + 1.0).max(2.0));
    let Ok(client) = Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs_f64(eff_timeout))
        .build()
    else {
        return Vec::new();
    };

    let auth_headers: Option<(String, String, String, String)> = hmac_secret.and_then(|sec| {
        if sec.is_empty() {
            return None;
        }
        let hotkey = caller_hotkey
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("vantage-validator")
            .to_string();
        let ts = Utc::now().timestamp_millis();
        let pd = payload_digest(&synapse.payload);
        let msg = canonical_request_payload(
            &synapse.task_id,
            &synapse.task_type,
            &synapse.target_url,
            &synapse.target_region,
            &synapse.probe_tier,
            &synapse.nonce,
            synapse.deadline_ms,
            &hotkey,
            ts,
            &pd,
        );
        let sig = hmac_sha256_hex(sec, &msg).ok()?;
        Some((hotkey, sig, ts.to_string(), synapse.nonce.clone()))
    });

    let mut join_set = JoinSet::new();
    for (idx, ep) in endpoints.iter().enumerate() {
        let clean = ep.trim().trim_end_matches('/').to_string();
        if !clean.starts_with("http://") && !clean.starts_with("https://") {
            continue;
        }
        let url = format!("{clean}/probe");
        let client_clone = client.clone();
        let syn_clone = synapse.clone();
        let auth_clone = auth_headers.clone();
        let exp_uid = endpoint_uids.and_then(|u| u.get(idx).copied());
        let expected_task_id = synapse.task_id.clone();
        let expected_nonce = synapse.nonce.clone();

        join_set.spawn(async move {
            let start = Instant::now();
            let mut req = client_clone.post(&url).json(&syn_clone);
            if let Some((hk, sig, ts, nonce)) = auth_clone {
                req = req
                    .header(HDR_HOTKEY, hk)
                    .header(HDR_SIGNATURE, sig)
                    .header(HDR_TIMESTAMP, ts)
                    .header(HDR_NONCE, nonce);
            }
            let mut resp = req.send().await.ok()?;
            if !resp.status().is_success() {
                return None;
            }
            if let Some(cl) = resp.content_length() {
                if cl > MAX_MINER_HTTP_BODY_BYTES as u64 {
                    return None;
                }
            }
            let mut buf = Vec::new();
            while let Some(chunk) = resp.chunk().await.ok()? {
                if buf.len().saturating_add(chunk.len()) > MAX_MINER_HTTP_BODY_BYTES {
                    return None;
                }
                buf.extend_from_slice(&chunk);
            }
            let parsed: VantageProbeSynapse = serde_json::from_slice(&buf).ok()?;
            if parsed.task_id != expected_task_id || parsed.nonce != expected_nonce {
                return None;
            }
            if let Some(u) = exp_uid {
                if parsed.miner_uid != Some(u) {
                    return None;
                }
            }
            let elapsed = ((start.elapsed().as_secs_f64() * 1000.0) * 1000.0).round() / 1000.0;
            Some((idx, parsed, elapsed))
        });
    }

    let mut out = Vec::new();
    while let Some(res) = join_set.join_next().await {
        if let Ok(Some(item)) = res {
            out.push(item);
        }
    }
    out.sort_by_key(|(idx, _, _)| *idx);
    out
}
