//! Validator core for HTTP probing, challenge binding, canary verification,
//! PBQC-inspired RTT bounds, atomic state persistence, and SQLite WAL syncing.

pub mod client;
pub mod sqlite_sync;
pub mod state;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use vantage_core::asn_verifier::classify_miner_asn_tier;
use vantage_core::asymmetric_consensus::{evaluate_asymmetric_consensus, AsymmetricProbeReport};
use vantage_core::drainer::{
    analyze_html, analyze_script_js, compute_cloaking_delta, is_symmetric_static_web3_surface,
};
use vantage_core::drainer::{analyze_phishing_lure_html, has_volatile_markup};
use vantage_core::geo_rtt::{
    evaluate_relativistic_rtt, lookup_anchor_coord, lookup_region_centroid, GeoRttVerdict,
    RttAttestation,
};
use vantage_core::pqc::{
    verify_ed25519_pk_hex, verify_hybrid, HybridPublicKey, HybridSignature, CTX_WITNESS_V1,
    HYBRID_SIG_SCHEME,
};
use vantage_core::prober::sanitize_target_url;
use vantage_core::protocol::{
    canonical_json_bytes, compute_evidence_hash, constant_time_eq_str, hmac_sha256_hex, round_6,
    sha256_hex, verify_synapse_hybrid_with_identity, verify_synapse_signature, ReplayCache,
    VantageProbeSynapse, MAX_CLOCK_SKEW_MS,
};
use vantage_core::reward::{
    apply_reserve_burn, compute_collusion_clusters, compute_collusion_factors, compute_epoch_ema,
    compute_sybil_factors, effective_tier_multiplier, passes_hard_gate, MinerObservation,
    QUALITY_EMISSION_TARGET, WEIGHTS_POWER,
};

use crate::egress_witness::verify_rtt_attestation;
use crate::gateway::guard::is_verified_defi_origin_default;

pub use client::{
    query_btauth_miners_per_miner, query_http_miners_async, query_http_miners_async_with_auth,
    query_http_miners_async_with_keypair, query_http_miners_per_miner, MinerDispatch,
    RELAY_ENDPOINT_PREFIX,
};
pub use sqlite_sync::compute_gateway_evidence_hash;
pub use state::load_validator_state_from;

pub const MAX_ISSUED_CHALLENGES: usize = 512;
/// LRU bound on the per-domain cooldown map (mirrors Python `MAX_LAST_PROBED`).
pub const MAX_LAST_PROBED: usize = 10_000;
/// Epochs a miner caught fabricating a canary answer is held at the canary reset
/// (mirrors Python `CANARY_FABRICATION_PENALTY_EPOCHS`).
pub const CANARY_FABRICATION_PENALTY_EPOCHS: i64 = 50;
pub const MAX_MINER_HTTP_BODY_BYTES: usize = 512 * 1024;
pub const MAX_EVIDENCE_HTML_CHARS: usize = 65536;
pub const MAX_EXTERNAL_SCRIPT_EVIDENCE_VALIDATOR_CHARS: usize = 32768;
pub const MAX_EXTERNAL_SCRIPT_EVIDENCE_VALIDATOR_BYTES: usize = 131_072;
pub const MAX_EXTERNAL_SCRIPT_URLS: usize = 32;

pub type SharedValidatorState = Arc<RwLock<Option<Value>>>;

/// Explicit UID + endpoint + optional asymmetric identity binding for consensus probing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MinerEndpointBinding {
    pub uid: i64,
    pub endpoint: String,
    #[serde(default)]
    pub expected_hotkey: Option<String>,
    #[serde(default)]
    pub expected_hybrid_pubkey: Option<HybridPublicKey>,
}

const VALID_STATUS_CLASSES: [&str; 4] =
    ["clean", "cloaked_malicious", "phishing_risk", "waf_blocked"];
/// Verdicts that accuse a target (false positive when the target is verified benign or a decoy).
const MALICIOUS_VERDICTS: [&str; 2] = ["cloaked_malicious", "phishing_risk"];
/// Bounded history of cross-prefix collusion clusters kept in runtime metadata.
const MAX_COLLUSION_HISTORY: usize = 64;
const VALID_CLEAN_HTTP_STATUS: [i64; 4] = [200, 301, 302, 304];
const VALID_WAF_HTTP_STATUS: [i64; 3] = [403, 429, 503];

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
    /// UID this challenge was issued to; a response from any other UID is rejected.
    pub miner_uid: Option<i64>,
    /// Hotkey this challenge was issued to; the response must be signed by it.
    pub receiver_hotkey: Option<String>,
    /// The canary origin never received this miner's beacon (not the miner's fault).
    pub canary_registration_failed: bool,
    /// Canary kit served for this challenge (validator-side only).
    pub canary_kit: Option<String>,
    /// Ground-truth verdict for this challenge (validator-side only, never sent to miners).
    pub expected_verdict: Option<String>,
}

/// Canary beacon for one `(nonce, region, hotkey)`: `sha256("{nonce}:{region}:{hotkey}:{secret}")`,
/// or the legacy `sha256("{nonce}:{region}:{secret}")` when no hotkey is known (local HMAC demo).
/// Mirrors Python `subnet.canary.canary_beacon_token`.
pub fn canary_beacon_token(
    nonce: &str,
    region: &str,
    hotkey: Option<&str>,
    secret: &str,
) -> String {
    match hotkey.map(str::trim).filter(|h| !h.is_empty()) {
        Some(hk) => sha256_hex(format!("{nonce}:{region}:{hk}:{secret}").as_bytes()),
        None => sha256_hex(format!("{nonce}:{region}:{secret}").as_bytes()),
    }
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
    #[serde(default)]
    pub rtt_attestation: Option<RttAttestation>,
    #[serde(default)]
    pub rtt_verdict: Option<GeoRttVerdict>,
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

        let rtt_attestation = prior.and_then(|p| p.rtt_attestation.clone());
        let rtt_verdict = prior.and_then(|p| p.rtt_verdict.clone());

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
            rtt_attestation,
            rtt_verdict,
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
    /// Cross-prefix mirror / relay collusion factor (`1 / cluster_size`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collusion_factor: Option<f64>,
    /// The last scored probe flagged a verified benign or decoy target as malicious.
    #[serde(default)]
    pub false_positive: bool,
    pub hard_gate_passed: Option<bool>,
    pub canary_passed: bool,
    pub latency_ms: Option<f64>,
    pub correctness: Option<f64>,
    pub geo_score: Option<f64>,
    /// Q_evid of the last scored probe (1.0 unless a required TLSNotary witness was missing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_quality: Option<f64>,
    pub status_class: String,
    pub ema: f64,
    pub weight: f64,
    pub network_witness: NetworkWitness,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub telemetry_flags: Vec<String>,
}

/// Verify cryptographic runtime RPC witness binding task_id, nonce, uid, dom_hash, and rpc_calls.
pub fn verify_runtime_witness(
    resp: &VantageProbeSynapse,
    result_map: &serde_json::Map<String, Value>,
    witness_secret: Option<&[u8]>,
    witness_hybrid_pubkeys: &BTreeMap<String, HybridPublicKey>,
) -> bool {
    let Some(att) = result_map
        .get("runtime_witness_attestation")
        .and_then(Value::as_object)
    else {
        return false;
    };
    let Some(raw_rpc) = result_map.get("rpc_calls").and_then(Value::as_array) else {
        return false;
    };
    if raw_rpc.is_empty() {
        return false;
    }
    if att.get("task_id").and_then(Value::as_str) != Some(resp.task_id.as_str()) {
        return false;
    }
    if att.get("nonce").and_then(Value::as_str) != Some(resp.nonce.as_str()) {
        return false;
    }
    if att.get("uid").and_then(Value::as_i64) != resp.miner_uid {
        return false;
    }
    if att.get("dom_hash").and_then(Value::as_str) != resp.dom_hash.as_deref() {
        return false;
    }
    if att.get("rpc_calls").and_then(Value::as_array) != Some(raw_rpc) {
        return false;
    }
    let body = json!({
        "task_id": resp.task_id,
        "nonce": resp.nonce,
        "uid": resp.miner_uid.unwrap_or(-1),
        "dom_hash": resp.dom_hash.as_deref().unwrap_or(""),
        "rpc_calls": raw_rpc,
    });
    let msg = canonical_json_bytes(&body);
    let scheme = att.get("sig_scheme").and_then(Value::as_str).unwrap_or("");
    if scheme == "hmac" {
        if let (Some(sec), Some(sig_val)) =
            (witness_secret, att.get("signature").and_then(Value::as_str))
        {
            if let Ok(expected) = hmac_sha256_hex(sec, &msg) {
                return constant_time_eq_str(&expected, sig_val.trim());
            }
        }
        return false;
    }
    if scheme == HYBRID_SIG_SCHEME {
        if let Some(hsig_val) = att.get("hybrid_signature") {
            if let Ok(hsig) = serde_json::from_value::<HybridSignature>(hsig_val.clone()) {
                return witness_hybrid_pubkeys
                    .values()
                    .any(|pk| verify_hybrid(pk, &msg, CTX_WITNESS_V1, &hsig));
            }
        }
        return false;
    }
    if scheme == "keypair" || scheme == "ed25519" {
        if let Some(sig_val) = att.get("signature").and_then(Value::as_str) {
            return witness_hybrid_pubkeys
                .values()
                .filter(|pk| pk.mldsa65_pk_hex.trim().is_empty())
                .any(|pk| verify_ed25519_pk_hex(&pk.ed25519_pk_hex, &msg, sig_val.trim()));
        }
    }
    false
}

pub(crate) fn round_1(val: f64) -> f64 {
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

pub(crate) fn round_4(val: f64) -> f64 {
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

/// Verify a base64 TLSNotary presentation with `vantage-tlsn verify`; `Ok` is its JSON output.
pub async fn verify_tlsn_presentation(bin: &str, b64: &str) -> Result<Value, String> {
    use base64::Engine as _;
    if b64.len() > MAX_TLSN_PRESENTATION_B64 {
        return Err("presentation too large".into());
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|_| "presentation is not base64".to_string())?;
    let path =
        std::env::temp_dir().join(format!("vantage-tlsn-val-{}.tlsn", Uuid::new_v4().simple()));
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .await
        .map_err(|e| e.to_string())?;
    tokio::io::AsyncWriteExt::write_all(&mut file, &bytes)
        .await
        .map_err(|e| {
            let _ = std::fs::remove_file(&path);
            e.to_string()
        })?;
    drop(file);
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        tokio::process::Command::new(bin)
            .arg("verify")
            .arg("--presentation")
            .arg(&path)
            .kill_on_drop(true)
            .output(),
    )
    .await;
    let _ = tokio::fs::remove_file(&path).await;
    let out = match out {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => return Err(format!("cannot start verifier: {e}")),
        Err(_) => return Err("verifier timed out".into()),
    };
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(err
            .lines()
            .last()
            .unwrap_or("verification failed")
            .chars()
            .take(300)
            .collect());
    }
    serde_json::from_slice(&out.stdout).map_err(|e| format!("verifier output: {e}"))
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
    pub witness_secret: Option<Vec<u8>>,
    pub witness_hybrid_pubkeys: BTreeMap<String, HybridPublicKey>,
    pub runtime_witness_secret: Option<Vec<u8>>,
    pub runtime_witness_hybrid_pubkeys: BTreeMap<String, HybridPublicKey>,
    pub require_rtt_attestation: bool,
    pub rtt_replay_cache: ReplayCache,
    pub verified_regions: BTreeMap<i64, String>,
    pub region_claim_status: BTreeMap<i64, String>,
    pub observed_prefixes: BTreeMap<i64, String>,
    pub axon_observed_ips: BTreeMap<i64, String>,
    /// `uid -> hotkey` bound on the metagraph (persisted as `uid_hotkeys`). A different hotkey
    /// on a known UID resets all of that UID's state (`observe_uid_hotkey`).
    pub miner_hotkeys: BTreeMap<i64, String>,
    /// `uid -> last epoch` of a canary-fabrication penalty.
    pub fabrication_penalty: BTreeMap<i64, i64>,
    pub miner_hybrid_pubkeys: BTreeMap<i64, HybridPublicKey>,
    pub network_witnesses: BTreeMap<i64, NetworkWitness>,
    pub miner_telemetry: BTreeMap<i64, MinerTelemetryEntry>,
    pub last_probed: BTreeMap<String, f64>,
    pub issued_challenges: HashMap<String, ChallengeRecord>,
    pub issued_order: Vec<String>,
    pub counted_challenge_ids: BTreeSet<String>,
    pub ema_scores: BTreeMap<i64, f64>,
    pub weights: BTreeMap<i64, f64>,
    pub last_step_observations: Vec<MinerObservation>,
    pub runtime_metadata: serde_json::Map<String, Value>,
    pub shared_state: Option<SharedValidatorState>,
    /// `vantage-tlsn` binary used to verify miners' TLSNotary witnesses.
    pub tlsn_bin: Option<String>,
    /// Notary keys (this validator's notary) whose attestations are accepted. Empty = TLSN off.
    pub tlsn_notary_keys: Vec<String>,
    /// `vantage-tlsn verify` output per `task_id:uid`, filled by `prepare_tlsn_witnesses`.
    pub tlsn_verified: HashMap<String, Result<Value, String>>,
    /// Quality-floored reserve burn sink (`None` disables; `VANTAGE_RESERVE_BURN_UID`).
    pub reserve_burn_uid: Option<i64>,
    /// Top-miner EMA needed for the full miner share (`VANTAGE_QUALITY_EMISSION_TARGET`).
    pub quality_emission_target: f64,
    /// Strict Tier-2 mode: require real browser execution on `tier2_browser` / `playwright_readonly`.
    pub strict_tier2: bool,
    /// Strict non-synthetic mode: reject synthetic fixtures and `synthetic_simulation` responses.
    pub disable_synthetic_evidence: bool,
}

/// Maximum accepted size of a base64 TLSNotary presentation in a miner result.
pub const MAX_TLSN_PRESENTATION_B64: usize = 384 * 1024;
/// A witness older than this (seconds) is stale.
pub const TLSN_MAX_AGE_S: u64 = 600;
/// Q_evid when TLSN is required for the target but the miner sent no witness.
pub const TLSN_MISSING_EVIDENCE_QUALITY: f64 = 0.5;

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
        let env_truthy = |k: &str| {
            std::env::var(k).ok().is_some_and(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
        };
        let prod_mode = env_truthy("VANTAGE_PRODUCTION_MODE");
        let strict_tier2 = prod_mode || env_truthy("VANTAGE_STRICT_TIER2");
        let disable_synthetic_evidence =
            prod_mode || env_truthy("VANTAGE_DISABLE_SYNTHETIC_FALLBACK");
        let require_rtt_attestation = std::env::var("VANTAGE_REQUIRE_RTT_ATTESTATION")
            .ok()
            .map(|v| matches!(v.trim().to_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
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
            witness_secret: None,
            witness_hybrid_pubkeys: BTreeMap::new(),
            runtime_witness_secret: None,
            runtime_witness_hybrid_pubkeys: BTreeMap::new(),
            require_rtt_attestation,
            rtt_replay_cache: ReplayCache::with_defaults(),
            verified_regions: BTreeMap::new(),
            region_claim_status: BTreeMap::new(),
            observed_prefixes: BTreeMap::new(),
            axon_observed_ips: BTreeMap::new(),
            miner_hotkeys: BTreeMap::new(),
            fabrication_penalty: BTreeMap::new(),
            miner_hybrid_pubkeys: BTreeMap::new(),
            network_witnesses: BTreeMap::new(),
            miner_telemetry: BTreeMap::new(),
            last_probed: BTreeMap::new(),
            issued_challenges: HashMap::new(),
            issued_order: Vec::new(),
            counted_challenge_ids: BTreeSet::new(),
            ema_scores: BTreeMap::new(),
            weights: BTreeMap::new(),
            last_step_observations: Vec::new(),
            runtime_metadata: meta,
            shared_state: None,
            tlsn_bin: std::env::var("VANTAGE_TLSN_BIN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            tlsn_notary_keys: std::env::var("VANTAGE_TLSN_NOTARY_KEYS")
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            tlsn_verified: HashMap::new(),
            reserve_burn_uid: std::env::var("VANTAGE_RESERVE_BURN_UID")
                .ok()
                .and_then(|v| v.trim().parse::<i64>().ok())
                .filter(|v| *v >= 0),
            quality_emission_target: std::env::var("VANTAGE_QUALITY_EMISSION_TARGET")
                .ok()
                .and_then(|v| v.trim().parse::<f64>().ok())
                .filter(|v| v.is_finite() && *v > 0.0)
                .unwrap_or(QUALITY_EMISSION_TARGET),
            strict_tier2,
            disable_synthetic_evidence,
        };
        val.load_state();
        val
    }

    pub fn strict_rtt_required(&self) -> bool {
        self.require_rtt_attestation
            || !self.witness_hybrid_pubkeys.is_empty()
            || self.witness_secret.is_some()
    }

    fn strict_tier2_evidence_ok(
        issued_probe_tier: &str,
        result_map: Option<&serde_json::Map<String, Value>>,
        strict_tier2: bool,
        disable_synthetic_evidence: bool,
    ) -> bool {
        let sandbox_mode = result_map
            .and_then(|m| m.get("sandbox_mode"))
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let probe_backend = result_map
            .and_then(|m| m.get("probe_backend"))
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let exec_mode = result_map
            .and_then(|m| m.get("execution_mode"))
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let is_simulated = result_map
            .and_then(|m| m.get("is_simulated"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

        if disable_synthetic_evidence
            && (matches!(
                sandbox_mode.as_str(),
                "fixture" | "fixture_rejected" | "synthetic" | "synthetic_simulation"
            ) || is_simulated
                || exec_mode == "synthetic_simulation")
        {
            return false;
        }
        if strict_tier2 && matches!(issued_probe_tier, "tier2_browser" | "playwright_readonly") {
            if matches!(
                sandbox_mode.as_str(),
                "" | "http_direct"
                    | "http_direct_fallback"
                    | "http_direct_bridge_fallback"
                    | "fixture"
                    | "fixture_rejected"
                    | "synthetic"
                    | "synthetic_simulation"
            ) {
                return false;
            }
            let has_browser_backend =
                probe_backend.contains("playwright") || probe_backend.contains("lightpanda");
            let allowed_mode = matches!(
                sandbox_mode.as_str(),
                "container_enforced"
                    | "app_layer_only"
                    | "playwright_readonly"
                    | "playwright_bridge"
                    | "tier2_playwright_pool"
                    | "tier2_lightpanda_cdp"
            );
            if !has_browser_backend && !allowed_mode {
                return false;
            }
        }
        true
    }

    pub fn combined_runtime_witness_pubkeys(&self) -> BTreeMap<String, HybridPublicKey> {
        let mut combined = BTreeMap::new();
        for (k, v) in &self.witness_hybrid_pubkeys {
            combined.insert(format!("rtt:{k}"), v.clone());
        }
        for (k, v) in &self.runtime_witness_hybrid_pubkeys {
            combined.insert(format!("rt:{k}"), v.clone());
        }
        combined
    }

    pub fn verify_runtime_witness_for(
        &self,
        resp: &VantageProbeSynapse,
        result_map: &serde_json::Map<String, Value>,
    ) -> bool {
        let combined = self.combined_runtime_witness_pubkeys();
        verify_runtime_witness(
            resp,
            result_map,
            self.runtime_witness_secret
                .as_deref()
                .or(self.witness_secret.as_deref()),
            &combined,
        )
    }

    pub fn external_script_evidence_within_bounds(ext_s: &str) -> bool {
        ext_s.len() <= MAX_EXTERNAL_SCRIPT_EVIDENCE_VALIDATOR_BYTES
            && ext_s.chars().count() <= MAX_EXTERNAL_SCRIPT_EVIDENCE_VALIDATOR_CHARS
    }

    pub fn external_script_urls_match(
        target_url: &str,
        html_scripts: &[String],
        claimed_urls_val: &Value,
    ) -> bool {
        let Some(arr) = claimed_urls_val.as_array() else {
            return false;
        };
        if arr.is_empty() || arr.len() > MAX_EXTERNAL_SCRIPT_URLS || html_scripts.is_empty() {
            return false;
        }
        let mut listed: Vec<&str> = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                return false;
            };
            listed.push(s);
        }
        let base_url = reqwest::Url::parse(target_url.trim()).ok();
        let normalized_html: Vec<(&str, Option<reqwest::Url>)> = html_scripts
            .iter()
            .map(|raw| raw.trim())
            .filter(|s| !s.is_empty())
            .map(|raw_trimmed| {
                let resolved_opt = base_url.as_ref().and_then(|b| b.join(raw_trimmed).ok());
                (raw_trimmed, resolved_opt)
            })
            .collect();
        if normalized_html.is_empty() {
            return false;
        }
        listed.iter().all(|&claimed| {
            let claimed_parsed = reqwest::Url::parse(claimed).ok();
            normalized_html.iter().any(|(raw_trimmed, resolved_opt)| {
                if claimed == *raw_trimmed {
                    return true;
                }
                if let Some(ref resolved) = resolved_opt {
                    if claimed == resolved.as_str() {
                        return true;
                    }
                    if let Some(ref cp) = claimed_parsed {
                        if cp == resolved {
                            return true;
                        }
                    }
                }
                false
            })
        })
    }

    pub fn resolve_miner_observed_ip(&self, uid: i64) -> Option<&str> {
        if uid < 0 {
            return None;
        }
        let nw = self.network_witnesses.get(&uid);
        let ext_ip = nw
            .and_then(|w| w.external_witness_egress_ip.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let axon_ip = self
            .axon_observed_ips
            .get(&uid)
            .map(String::as_str)
            .or_else(|| nw.and_then(|w| w.axon_observed_ip.as_deref()))
            .map(str::trim)
            .filter(|s| !s.is_empty());
        ext_ip.or(axon_ip)
    }

    fn verify_result_rtt_attestation(
        &self,
        result_map: &serde_json::Map<String, Value>,
        bound_uid: i64,
        expected_hotkey: Option<&str>,
        syn_signer_hotkey: Option<&str>,
    ) -> Option<RttAttestation> {
        if bound_uid < 0 {
            return None;
        }
        let att_val = result_map.get("rtt_attestation")?;
        let att: RttAttestation = serde_json::from_value::<RttAttestation>(att_val.clone())
            .ok()
            .or_else(|| {
                att_val
                    .get("attestation")
                    .and_then(|v| serde_json::from_value::<RttAttestation>(v.clone()).ok())
            })?;

        if att.miner_uid != bound_uid as u64 || att.nonce.trim().is_empty() {
            return None;
        }
        let eff_hk = expected_hotkey
            .or_else(|| self.miner_hotkeys.get(&bound_uid).map(String::as_str))
            .or(syn_signer_hotkey)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(exp_hk) = eff_hk {
            let att_hk = att.hotkey.as_deref().map(str::trim).unwrap_or("");
            if att_hk.is_empty() || !constant_time_eq_str(att_hk, exp_hk) {
                return None;
            }
        }
        if let Some(val_ip) = self.resolve_miner_observed_ip(bound_uid) {
            let att_ip = att
                .observed_ip
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())?;
            let ips_match = match (att_ip.parse::<IpAddr>(), val_ip.parse::<IpAddr>()) {
                (Ok(a), Ok(b)) => a == b,
                _ => att_ip == val_ip,
            };
            if !ips_match {
                return None;
            }
        }

        let now_ms = Utc::now().timestamp_millis();
        if att.measured_at_ms > now_ms + MAX_CLOCK_SKEW_MS
            || now_ms.saturating_sub(att.measured_at_ms) > 600_000
        {
            return None;
        }

        let hmac_sig = result_map
            .get("rtt_signature")
            .or_else(|| result_map.get("rtt_attestation_signature"))
            .or_else(|| att_val.get("signature"))
            .and_then(Value::as_str);
        let hybrid_sig: Option<HybridSignature> = result_map
            .get("rtt_hybrid_signature")
            .or_else(|| result_map.get("rtt_attestation_hybrid_signature"))
            .or_else(|| att_val.get("hybrid_signature"))
            .and_then(|v| serde_json::from_value::<HybridSignature>(v.clone()).ok());

        let trusted_pk = self.witness_hybrid_pubkeys.get(&att.anchor_id);
        let trusted_sec = self.witness_secret.as_deref();
        if !verify_rtt_attestation(&att, hmac_sig, hybrid_sig.as_ref(), trusted_sec, trusted_pk) {
            return None;
        }
        if !self
            .rtt_replay_cache
            .check_and_consume(&att.anchor_id, att.nonce.trim(), now_ms)
        {
            return None;
        }
        Some(att)
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_witness_rtt(
        &self,
        bound_uid: i64,
        expected_hotkey: Option<&str>,
        syn_signer_hotkey: Option<&str>,
        prior_witness: Option<&NetworkWitness>,
        result_map: Option<&serde_json::Map<String, Value>>,
        claimed_region: &str,
    ) -> Option<(Option<RttAttestation>, GeoRttVerdict)> {
        let verified_att = result_map.and_then(|m| {
            self.verify_result_rtt_attestation(m, bound_uid, expected_hotkey, syn_signer_hotkey)
        });
        let submitted_att = result_map.is_some_and(|m| m.contains_key("rtt_attestation"));
        if (submitted_att || self.strict_rtt_required()) && verified_att.is_none() {
            return None;
        }
        let att_opt = verified_att
            .clone()
            .or_else(|| prior_witness.and_then(|w| w.rtt_attestation.clone()));

        if let Some(ref att) = att_opt {
            let Some(centroid) = lookup_region_centroid(claimed_region) else {
                if self.strict_rtt_required() {
                    return None;
                }
                return prior_witness
                    .and_then(|w| w.rtt_verdict.clone())
                    .map(|v| (None, v));
            };
            if let Some(anchor) = lookup_anchor_coord(&att.anchor_id) {
                let verdict = evaluate_relativistic_rtt(&anchor, &centroid, att.observed_rtt_ms);
                return Some((verified_att, verdict));
            }
            if self.strict_rtt_required() {
                return None;
            }
        }
        prior_witness
            .and_then(|w| w.rtt_verdict.clone())
            .map(|v| (None, v))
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
        self.build_challenge_for(
            target_url,
            target_region,
            probe_tier,
            task_type,
            baseline_html,
            baseline_status,
            None,
            None,
        )
    }

    /// One challenge per `(round, miner_uid, hotkey)`: own `task_id`, own 128-bit nonce, bound
    /// to `miner_uid` / `receiver_hotkey` so no other miner can answer it.
    #[allow(clippy::too_many_arguments)]
    pub fn build_challenge_for(
        &mut self,
        target_url: &str,
        target_region: &str,
        probe_tier: &str,
        task_type: Option<&str>,
        baseline_html: Option<String>,
        baseline_status: Option<i64>,
        miner_uid: Option<i64>,
        receiver_hotkey: Option<&str>,
    ) -> VantageProbeSynapse {
        // 128-bit nonce (32 hex chars) derived from two random v4 UUIDs.
        let mut seed = Vec::with_capacity(32);
        seed.extend_from_slice(Uuid::new_v4().as_bytes());
        seed.extend_from_slice(Uuid::new_v4().as_bytes());
        let nonce: String = sha256_hex(&seed).chars().take(32).collect();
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
            miner_uid,
            receiver_hotkey: receiver_hotkey
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .map(ToString::to_string),
            canary_registration_failed: false,
            canary_kit: None,
            expected_verdict: None,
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

    /// Tag an issued canary challenge with its kit and ground-truth verdict (validator-side).
    pub fn tag_canary_kit(&mut self, task_id: &str, kit: &str) {
        if let Some(rec) = self.issued_challenges.get_mut(task_id) {
            rec.expected_verdict =
                crate::canary::canary_expected_verdict(kit, &rec.target_region).map(str::to_string);
            rec.canary_kit = Some(kit.to_string());
        }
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
        // Per-miner binding: a challenge issued to one miner is never valid from another.
        if let Some(bound_uid) = issued.miner_uid {
            if resp.miner_uid != Some(bound_uid) {
                return None;
            }
        }
        if let Some(ref bound_hk) = issued.receiver_hotkey {
            match resp.signer_hotkey.as_deref() {
                Some(hk) if constant_time_eq_str(hk, bound_hk) => {}
                _ => return None,
            }
        }
        Some(issued.deadline_ms)
    }

    /// Reset every per-UID trust signal (EMA, weight, geo, prefix, axon IP, witnesses, penalty).
    fn reset_uid_state(&mut self, uid: i64) {
        self.ema_scores.remove(&uid);
        self.weights.remove(&uid);
        self.verified_regions.remove(&uid);
        self.region_claim_status.remove(&uid);
        self.observed_prefixes.remove(&uid);
        self.axon_observed_ips.remove(&uid);
        self.network_witnesses.remove(&uid);
        self.miner_telemetry.remove(&uid);
        self.miner_hybrid_pubkeys.remove(&uid);
        self.fabrication_penalty.remove(&uid);
    }

    /// Record the hotkey bound to `uid`; when it differs from the stored one (a recycled UID),
    /// reset all of that UID's state before anything is scored. Returns true on reset.
    /// Mirrors Python `BaseValidator.observe_uid_hotkey`.
    pub fn observe_uid_hotkey(&mut self, uid: i64, hotkey: &str) -> bool {
        let hk = hotkey.trim();
        if hk.is_empty() {
            return false;
        }
        let reset = match self.miner_hotkeys.get(&uid) {
            Some(prior) if prior == hk => return false,
            Some(_) => true,
            None => false,
        };
        if reset {
            self.reset_uid_state(uid);
            tracing::warn!("uid_hotkey_rotated uid={} state_reset=true", uid);
        }
        self.miner_hotkeys.insert(uid, hk.to_string());
        reset
    }

    fn current_epoch(&self) -> i64 {
        self.runtime_metadata
            .get("epoch_count")
            .and_then(Value::as_i64)
            .unwrap_or(0)
    }

    /// UIDs still serving a canary-fabrication penalty (treated as failing the canary).
    pub fn fabrication_penalized_uids(&mut self) -> BTreeSet<i64> {
        let epoch = self.current_epoch();
        self.fabrication_penalty.retain(|_, until| *until >= epoch);
        self.fabrication_penalty.keys().copied().collect()
    }

    /// Drop geo trust after a failed canary; latch the penalty when the miner signed a claim of
    /// a successful (2xx) fetch it evidently did not perform. Mirrors Python
    /// `BaseValidator.record_canary_failure`.
    pub fn record_canary_failure(&mut self, uid: i64, resp: Option<&VantageProbeSynapse>) -> bool {
        self.verified_regions.remove(&uid);
        self.region_claim_status
            .insert(uid, "canary_failed".to_string());
        let Some(resp) = resp else {
            return false;
        };
        if !matches!(
            resp.status_class.as_str(),
            "clean" | "cloaked_malicious" | "phishing_risk"
        ) {
            return false;
        }
        let status = resp
            .result
            .get("status_code")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        if !(200..300).contains(&status) {
            return false;
        }
        if self
            .issued_challenges
            .get(&resp.task_id)
            .is_some_and(|r| r.canary_registration_failed)
        {
            return false;
        }
        if !self.verify_response(resp, Some(uid)) {
            return false;
        }
        let until = self.current_epoch() + CANARY_FABRICATION_PENALTY_EPOCHS;
        self.fabrication_penalty.insert(uid, until);
        tracing::warn!(
            "canary_fabrication_penalty uid={} until_epoch={}",
            uid,
            until
        );
        true
    }

    /// Per-domain cooldown with an LRU bound of `MAX_LAST_PROBED` hosts.
    pub fn can_probe_target(&mut self, target_url: &str, now: f64) -> bool {
        let host = reqwest::Url::parse(target_url.trim())
            .ok()
            .and_then(|u| {
                u.host_str()
                    .map(|h| h.trim_end_matches('.').to_ascii_lowercase())
            })
            .unwrap_or_else(|| target_url.trim().to_ascii_lowercase());
        if let Some(&last) = self.last_probed.get(&host) {
            if now - last < self.domain_cooldown_s {
                return false;
            }
        }
        self.last_probed.insert(host, now);
        self.bound_last_probed();
        true
    }

    /// Evict the least recently probed hosts beyond `MAX_LAST_PROBED`.
    pub fn bound_last_probed(&mut self) {
        let excess = self.last_probed.len().saturating_sub(MAX_LAST_PROBED);
        if excess == 0 {
            return;
        }
        let mut by_age: Vec<(String, f64)> = self
            .last_probed
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        by_age.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
        for (host, _) in by_age.into_iter().take(excess) {
            self.last_probed.remove(&host);
        }
    }

    pub fn verify_response_with_identity(
        &self,
        resp: &VantageProbeSynapse,
        expected_uid: Option<i64>,
        expected_hotkey: Option<&str>,
        expected_hybrid_pk: Option<&HybridPublicKey>,
        allow_hmac_override: Option<bool>,
    ) -> bool {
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

        let uid_ref = expected_uid.or(resp.miner_uid);
        let eff_hk = expected_hotkey
            .or_else(|| uid_ref.and_then(|u| self.miner_hotkeys.get(&u).map(String::as_str)));
        let eff_hybrid_pk =
            expected_hybrid_pk.or_else(|| uid_ref.and_then(|u| self.miner_hybrid_pubkeys.get(&u)));

        if let Some(hybrid_pk) = eff_hybrid_pk {
            return verify_synapse_hybrid_with_identity(resp, hybrid_pk, eff_hk);
        }

        let eff_allow_hmac = allow_hmac_override.unwrap_or(self.allow_hmac) && eff_hk.is_none();
        if self.require_signature
            || resp.signature.is_some()
            || eff_hk.is_some()
            || self.hmac_secret.is_some()
        {
            return verify_synapse_signature(
                resp,
                if eff_allow_hmac {
                    self.hmac_secret.as_deref()
                } else {
                    None
                },
                eff_hk,
                eff_allow_hmac,
            );
        }
        true
    }

    pub fn verify_response(&self, resp: &VantageProbeSynapse, expected_uid: Option<i64>) -> bool {
        self.verify_response_with_identity(resp, expected_uid, None, None, None)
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
        let issued_tier = self
            .issued_challenges
            .get(&resp.task_id)
            .map(|r| r.probe_tier.as_str())
            .unwrap_or(resp.probe_tier.as_str());
        if !Self::strict_tier2_evidence_ok(
            issued_tier,
            result_map,
            self.strict_tier2,
            self.disable_synthetic_evidence,
        ) {
            return false;
        }
        let token = result_map
            .and_then(|m| m.get("beacon_token"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let beacon_hk = self
            .miner_hotkeys
            .get(&uid)
            .cloned()
            .or_else(|| {
                self.issued_challenges
                    .get(&resp.task_id)
                    .and_then(|r| r.receiver_hotkey.clone())
            })
            .or_else(|| resp.signer_hotkey.clone());
        let expected_tok =
            canary_beacon_token(&resp.nonce, claimed, beacon_hk.as_deref(), beacon_secret);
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

        let eff_hk = self.miner_hotkeys.get(&uid).map(String::as_str);
        let rtt_eval = self.evaluate_witness_rtt(
            uid,
            eff_hk,
            resp.signer_hotkey.as_deref(),
            self.network_witnesses.get(&uid),
            result_map,
            claimed,
        );
        if self.strict_rtt_required() && rtt_eval.is_none() {
            return false;
        }
        let mut signed_witness = false;
        let mut claim_status = "canary_beacon_passed".to_string();
        let mut witness = NetworkWitness::from_result_map(
            result_map,
            self.network_witnesses.get(&uid),
            self.axon_observed_ips.get(&uid).map(String::as_str),
            None,
            None,
        );
        if let Some((verified_att, verdict)) = rtt_eval {
            if let Some(att) = verified_att {
                witness.rtt_attestation = Some(att);
                witness.rtt_verdict = Some(verdict);
                signed_witness = true;
            } else if witness.rtt_verdict.is_none() {
                witness.rtt_verdict = Some(verdict);
            }
        }
        if signed_witness {
            witness.egress_verified_signed = true;
            witness.egress_binding_basis = "signed_egress_attestation".to_string();
            claim_status = "egress_verified".to_string();
        }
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
        let mult = effective_tier_multiplier(&eff_tier, asn_source != "miner_claimed_unverified");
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
                collusion_factor: None,
                false_positive: false,
                hard_gate_passed: None,
                canary_passed: true,
                latency_ms: resp.latency_ms,
                correctness: None,
                geo_score: None,
                evidence_quality: None,
                status_class: "unobserved".to_string(),
                ema: round_6(self.ema_scores.get(&uid).copied().unwrap_or(0.0)),
                weight: round_6(self.weights.get(&uid).copied().unwrap_or(0.0)),
                network_witness: witness.clone(),
                telemetry_flags: Vec::new(),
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

    fn tlsn_key(resp: &VantageProbeSynapse) -> String {
        format!("{}:{}", resp.task_id, resp.miner_uid.unwrap_or(-1))
    }

    /// Run `vantage-tlsn verify` on every TLSNotary witness in `responses` (async, before the
    /// synchronous scorer) and remember the outputs. A no-op when TLSN is not configured.
    pub async fn prepare_tlsn_witnesses(&mut self, responses: &[VantageProbeSynapse]) {
        self.tlsn_verified.clear();
        let Some(bin) = self.tlsn_bin.clone() else {
            return;
        };
        if self.tlsn_notary_keys.is_empty() {
            return;
        }
        let mut summary = serde_json::Map::new();
        for resp in responses {
            let Some(b64) = resp
                .result
                .get("tlsn_witness")
                .and_then(|w| w.get("presentation_b64"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let outcome = verify_tlsn_presentation(&bin, b64).await;
            summary.insert(
                Self::tlsn_key(resp),
                match &outcome {
                    Ok(v) => json!({"verified": true, "server_name": v["server_name"], "response_body_sha256": v["response_body_sha256"]}),
                    Err(e) => json!({"verified": false, "error": e}),
                },
            );
            self.tlsn_verified.insert(Self::tlsn_key(resp), outcome);
        }
        self.runtime_metadata.insert(
            "tlsn_witnesses_last_step".to_string(),
            Value::Object(summary),
        );
    }

    fn verified_tlsn_facts(
        &self,
        resp: &VantageProbeSynapse,
    ) -> Result<vantage_core::tlsn_witness::TlsnFacts, String> {
        let Some(outcome) = self.tlsn_verified.get(&Self::tlsn_key(resp)) else {
            return Err("TLSNotary presentation not verified".to_string());
        };
        let v = match outcome {
            Ok(v) => v,
            Err(e) => return Err(format!("TLSNotary presentation rejected: {e}")),
        };
        let evidence_html = resp.result.get("evidence_html").and_then(Value::as_str);
        let expected_sha = vantage_core::tlsn_witness::sha256_evidence_html(evidence_html)
            .ok_or_else(|| "missing or empty evidence_html for TLSNotary witness".to_string())?;
        let now = Utc::now().timestamp().max(0) as u64;
        vantage_core::tlsn_witness::check_witness_strict(
            v,
            &vantage_core::tlsn_witness::TlsnExpectation {
                trusted_notary_keys: &self.tlsn_notary_keys,
                target_url: &resp.target_url,
                nonce: &resp.nonce,
                now_unix: now,
                max_age_s: TLSN_MAX_AGE_S,
            },
            "GET",
            Some(&expected_sha),
            true,
        )
    }

    /// True only for a TLSNotary witness that verified AND matches this challenge and body.
    pub fn tlsn_witness_verified(&self, resp: &VantageProbeSynapse) -> bool {
        if self.tlsn_notary_keys.is_empty() || !resp.target_url.starts_with("https://") {
            return false;
        }
        let has_witness = resp
            .result
            .get("tlsn_witness")
            .and_then(|w| w.get("presentation_b64"))
            .is_some();
        if !has_witness {
            return false;
        }
        self.verified_tlsn_facts(resp).is_ok()
    }

    /// `Ok(Q_evid)` for the TLSNotary part of a response, `Err` when the witness is forged or
    /// does not match the challenge (the response then fails).
    pub fn tlsn_evidence_quality(&self, resp: &VantageProbeSynapse) -> Result<f64, String> {
        if self.tlsn_notary_keys.is_empty() || !resp.target_url.starts_with("https://") {
            return Ok(1.0);
        }
        let has_witness = resp
            .result
            .get("tlsn_witness")
            .and_then(|w| w.get("presentation_b64"))
            .is_some();
        if !has_witness {
            return Ok(TLSN_MISSING_EVIDENCE_QUALITY);
        }
        if !self.tlsn_verified.contains_key(&Self::tlsn_key(resp)) {
            return Ok(TLSN_MISSING_EVIDENCE_QUALITY);
        }
        self.verified_tlsn_facts(resp).map(|_| 1.0)
    }

    pub fn default_scorer(
        &self,
        resp: &VantageProbeSynapse,
        expected_uid: Option<i64>,
        observed_latency_ms: Option<f64>,
        canary_passed: bool,
    ) -> MinerObservation {
        self.default_scorer_with_identity(
            resp,
            expected_uid,
            None,
            None,
            None,
            observed_latency_ms,
            canary_passed,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn default_scorer_with_identity(
        &self,
        resp: &VantageProbeSynapse,
        expected_uid: Option<i64>,
        expected_hotkey: Option<&str>,
        expected_hybrid_pk: Option<&HybridPublicKey>,
        allow_hmac_override: Option<bool>,
        observed_latency_ms: Option<f64>,
        canary_passed: bool,
    ) -> MinerObservation {
        self.score_with_identity_internal(
            resp,
            expected_uid,
            expected_hotkey,
            expected_hybrid_pk,
            allow_hmac_override,
            observed_latency_ms,
            canary_passed,
        )
        .0
    }

    #[allow(clippy::too_many_arguments)]
    fn score_with_identity_internal(
        &self,
        resp: &VantageProbeSynapse,
        expected_uid: Option<i64>,
        expected_hotkey: Option<&str>,
        expected_hybrid_pk: Option<&HybridPublicKey>,
        allow_hmac_override: Option<bool>,
        observed_latency_ms: Option<f64>,
        canary_passed: bool,
    ) -> (
        MinerObservation,
        Option<(Option<RttAttestation>, GeoRttVerdict)>,
    ) {
        let bound_uid = expected_uid.unwrap_or_else(|| resp.miner_uid.unwrap_or(-1));
        let effective_prefix = self
            .observed_prefixes
            .get(&bound_uid)
            .cloned()
            .or_else(|| resp.ip_prefix_hash.clone());
        let (effective_asn_tier, asn_source) = classify_miner_asn_tier(
            self.resolve_miner_observed_ip(bound_uid),
            resp.asn.as_deref(),
            &resp.asn_tier,
            self.asn_db_path.as_deref(),
        );
        let asn_verified = asn_source != "miner_claimed_unverified";
        let auth_deadline = self.challenge_constraints_match(resp);
        // Only validator-measured latency counts; the miner's self-reported `latency_ms` is never
        // used. Without a measurement the latency is pinned to the challenge deadline (zero speed
        // credit), so a fake "1 ms" claim can never raise a score.
        let deadline_cap = auth_deadline.unwrap_or(resp.deadline_ms) as f64;
        let latency_val = observed_latency_ms
            .filter(|v| v.is_finite())
            .unwrap_or(deadline_cap);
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
            asn_verified,
            ip_prefix_hash: effective_prefix.clone(),
            dom_hash: resp.dom_hash.clone(),
            status_class: "ok".to_string(),
            max_latency_ms: max_lat,
            region: Some(reg),
            ..Default::default()
        };

        let Some(deadline) = auth_deadline else {
            return (fail_obs(resp.deadline_ms as f64, region_fallback), None);
        };
        if bound_uid < 0
            || !VALID_STATUS_CLASSES.contains(&resp.status_class.as_str())
            || !self.verify_response_with_identity(
                resp,
                expected_uid,
                expected_hotkey,
                expected_hybrid_pk,
                allow_hmac_override,
            )
        {
            return (fail_obs(deadline as f64, region_fallback), None);
        }

        let tlsn_quality = match self.tlsn_evidence_quality(resp) {
            Ok(q) => q,
            Err(_) => return (fail_obs(deadline as f64, region_fallback), None),
        };

        let claimed = resp.claimed_region.as_deref().map(str::trim).unwrap_or("");
        let target = resp.target_region.trim();
        let base_geo_score = if !claimed.is_empty()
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
        let issued_tier = self
            .issued_challenges
            .get(&resp.task_id)
            .map(|r| r.probe_tier.as_str())
            .unwrap_or(resp.probe_tier.as_str());
        if !Self::strict_tier2_evidence_ok(
            issued_tier,
            result_map,
            self.strict_tier2,
            self.disable_synthetic_evidence,
        ) {
            return (fail_obs(deadline as f64, region_fallback), None);
        }
        let eff_expected_hk =
            expected_hotkey.or_else(|| self.miner_hotkeys.get(&bound_uid).map(String::as_str));
        let rtt_eval = self.evaluate_witness_rtt(
            bound_uid,
            eff_expected_hk,
            resp.signer_hotkey.as_deref(),
            self.network_witnesses.get(&bound_uid),
            result_map,
            &reg_name,
        );
        let submitted_rtt = result_map.is_some_and(|m| m.contains_key("rtt_attestation"));
        let geo_score = match rtt_eval {
            Some((_, ref verdict)) if verdict.passed => {
                round_6((base_geo_score * verdict.confidence).clamp(0.0, 1.0))
            }
            Some((_, ref verdict)) => {
                round_6((base_geo_score * verdict.confidence).clamp(0.0, 0.65))
            }
            None if submitted_rtt || self.strict_rtt_required() => 0.0,
            None => base_geo_score,
        };

        let evidence_html = result_map
            .and_then(|m| m.get("evidence_html"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let has_evidence_html = !evidence_html.trim().is_empty();

        if let Some(ext_ev_val) = result_map.and_then(|m| m.get("external_script_evidence")) {
            if !ext_ev_val.is_null() {
                let Some(ext_s) = ext_ev_val.as_str() else {
                    return (fail_obs(deadline as f64, reg_name), rtt_eval);
                };
                if !Self::external_script_evidence_within_bounds(ext_s) {
                    return (fail_obs(deadline as f64, reg_name), rtt_eval);
                }
            }
        }
        if let Some(ext_urls_val) = result_map.and_then(|m| m.get("external_script_urls")) {
            if !ext_urls_val.is_null() {
                let Some(arr) = ext_urls_val.as_array() else {
                    return (fail_obs(deadline as f64, reg_name), rtt_eval);
                };
                if arr.len() > MAX_EXTERNAL_SCRIPT_URLS || arr.iter().any(|v| v.as_str().is_none())
                {
                    return (fail_obs(deadline as f64, reg_name), rtt_eval);
                }
            }
        }

        if resp.status_class == "waf_blocked" {
            let http_status = result_map
                .and_then(|m| m.get("status_code"))
                .and_then(Value::as_i64)
                .unwrap_or(0);
            if !VALID_WAF_HTTP_STATUS.contains(&http_status) {
                return (fail_obs(deadline as f64, reg_name), rtt_eval);
            }
            if self.require_verifiable_evidence && !has_evidence_html {
                return (fail_obs(deadline as f64, reg_name), rtt_eval);
            }
            let mut waf_structural_hash = None;
            if has_evidence_html {
                let waf_analysis = analyze_html(evidence_html);
                let sha_waf = sha256_hex(evidence_html.as_bytes());
                let dom = resp.dom_hash.as_deref().unwrap_or("");
                if dom.is_empty() || (dom != waf_analysis.dom_hash && dom != sha_waf) {
                    return (fail_obs(deadline as f64, reg_name), rtt_eval);
                }
                if waf_analysis.is_malicious {
                    return (fail_obs(deadline as f64, reg_name), rtt_eval);
                }
                waf_structural_hash = Some(waf_analysis.structural_dom_hash);
            }
            return (
                MinerObservation {
                    uid: bound_uid,
                    correctness: 0.0,
                    geo_score,
                    latency_ms: latency_val,
                    evidence_valid: true,
                    canary_passed,
                    asn_tier: effective_asn_tier,
                    asn_verified,
                    ip_prefix_hash: effective_prefix,
                    dom_hash: resp.dom_hash.clone(),
                    structural_dom_hash: waf_structural_hash,
                    evidence_quality: tlsn_quality,
                    status_class: "waf_blocked".to_string(),
                    max_latency_ms: deadline as f64,
                    region: Some(reg_name),
                    ..Default::default()
                },
                rtt_eval,
            );
        }

        if self.require_verifiable_evidence && !has_evidence_html {
            return (fail_obs(deadline as f64, reg_name), rtt_eval);
        }

        let issued_rec = self.issued_challenges.get(&resp.task_id);
        let expected_verdict = issued_rec
            .and_then(|r| r.expected_verdict.as_deref())
            .filter(|v| VALID_STATUS_CLASSES.contains(v));
        let baseline_dom_hash = issued_rec
            .and_then(|r| r.baseline_html.as_deref())
            .filter(|h| !h.is_empty())
            .map(|h| {
                let prefix: String = h.chars().take(MAX_EVIDENCE_HTML_CHARS).collect();
                sha256_hex(prefix.as_bytes())
            });
        let witness_digest = resp
            .result
            .get("tlsn_witness")
            .and_then(|w| w.get("presentation_b64"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|s| sha256_hex(s.as_bytes()));
        let volatile_markup = has_evidence_html && has_volatile_markup(evidence_html);
        let mut false_positive = false;
        let verdict_domain = sanitize_target_url(&resp.target_url)
            .map(|(_, d, _)| d)
            .unwrap_or_default();
        let phishing_truth =
            analyze_phishing_lure_html(&resp.target_url, &verdict_domain, evidence_html);
        let verified_origin = is_verified_defi_origin_default(&verdict_domain);

        let (correctness, structural_dom_hash) = if has_evidence_html {
            let analysis = analyze_html(evidence_html);
            let sha_html = sha256_hex(evidence_html.as_bytes());
            let dom = resp.dom_hash.as_deref().unwrap_or("");
            if dom.is_empty() || (dom != analysis.dom_hash && dom != sha_html) {
                return (fail_obs(deadline as f64, reg_name), rtt_eval);
            }
            let s_dom_hash = Some(analysis.structural_dom_hash.clone());
            let runtime_attested =
                result_map.is_some_and(|m| self.verify_runtime_witness_for(resp, m));
            let mut combined_signals = analysis.signals.clone();
            let mut eff_risk_score = analysis.risk_score;
            let mut eff_is_malicious = analysis.is_malicious;
            let attested_rpc_calls: Vec<Value> = if runtime_attested {
                result_map
                    .and_then(|m| m.get("rpc_calls"))
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            for call in &attested_rpc_calls {
                if let Some(m) = call
                    .get("method")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let lower_m = m.to_ascii_lowercase();
                    if (lower_m.starts_with("eth_sendtransaction")
                        || lower_m.starts_with("eth_signtypeddata")
                        || lower_m == "personal_sign"
                        || lower_m == "eth_sign"
                        || lower_m.starts_with("solana_sign")
                        || lower_m.starts_with("solana:sign"))
                        && !combined_signals.iter().any(|s| s == m)
                    {
                        combined_signals.push(m.to_string());
                    }
                }
            }
            let rpc_sim_verdict = if !attested_rpc_calls.is_empty() {
                vantage_core::tier0_sim::simulate_scan_ground_truth(
                    &resp.target_url,
                    &[],
                    &attested_rpc_calls,
                    "",
                )
            } else {
                None
            };
            if let Some(ref sim) = rpc_sim_verdict {
                if sim.blocked {
                    eff_risk_score = eff_risk_score.max(sim.risk_score);
                    eff_is_malicious = true;
                    for reason_sig in &sim.reasons {
                        if !combined_signals.contains(reason_sig) {
                            combined_signals.push(reason_sig.clone());
                        }
                    }
                }
            }
            if let Some(ext_js) = result_map
                .and_then(|m| m.get("external_script_evidence"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                let Some(claimed_sha) = result_map
                    .and_then(|m| m.get("external_script_sha256"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return (fail_obs(deadline as f64, reg_name), rtt_eval);
                };
                let actual_sha = sha256_hex(ext_js.as_bytes());
                if !constant_time_eq_str(claimed_sha, &actual_sha) {
                    return (fail_obs(deadline as f64, reg_name), rtt_eval);
                }
                let Some(urls_val) = result_map
                    .and_then(|m| m.get("external_script_urls"))
                    .filter(|v| !v.is_null())
                else {
                    return (fail_obs(deadline as f64, reg_name), rtt_eval);
                };
                if !Self::external_script_urls_match(
                    &resp.target_url,
                    &analysis.external_scripts,
                    urls_val,
                ) {
                    return (fail_obs(deadline as f64, reg_name), rtt_eval);
                }
                if !analysis.external_scripts.is_empty() {
                    let ext_analysis = analyze_script_js(ext_js);
                    for sig in ext_analysis.signals {
                        if !combined_signals.contains(&sig) {
                            combined_signals.push(sig);
                        }
                    }
                    eff_risk_score = eff_risk_score.max(ext_analysis.risk_score);
                    eff_is_malicious = eff_is_malicious || ext_analysis.is_malicious;
                }
            } else if let Some(urls_val) = result_map.and_then(|m| m.get("external_script_urls")) {
                if !urls_val.is_null()
                    && !Self::external_script_urls_match(
                        &resp.target_url,
                        &analysis.external_scripts,
                        urls_val,
                    )
                {
                    return (fail_obs(deadline as f64, reg_name), rtt_eval);
                }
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

            let corr = if resp.status_class == "phishing_risk" {
                // Reproducible non-cloaked phishing; anything the validator cannot reproduce,
                // or a claim against a verified benign / decoy target, is a false positive.
                if phishing_truth.is_phishing
                    && matches!(expected_verdict, None | Some("phishing_risk"))
                    && !verified_origin
                {
                    phishing_truth.risk_score.clamp(0.85, 1.0)
                } else {
                    false_positive = true;
                    0.0
                }
            } else if resp.status_class == "cloaked_malicious" {
                if combined_signals.is_empty() {
                    return (fail_obs(deadline as f64, reg_name), rtt_eval);
                }
                let mut c = val_delta.max(eff_risk_score).max(0.85).clamp(0.0, 1.0);
                if analysis.signals.is_empty() && !runtime_attested {
                    c = c.min(0.80);
                }
                let mut benign_truth = expected_verdict == Some("clean");
                if !benign_truth && verified_origin {
                    if let Some(base_html) = issued.and_then(|i| i.baseline_html.as_deref()) {
                        let base_prefix: String =
                            base_html.chars().take(MAX_EVIDENCE_HTML_CHARS).collect();
                        let base_analysis = analyze_html(&base_prefix);
                        benign_truth = is_symmetric_static_web3_surface(
                            &verdict_domain,
                            &resp.target_url,
                            false,
                            val_delta,
                            issued.map_or(200, |i| i.baseline_status),
                            http_status,
                            &base_analysis.external_scripts,
                            &analysis.external_scripts,
                            &combined_signals,
                        );
                    }
                }
                if benign_truth && !self.tlsn_witness_verified(resp) {
                    false_positive = true;
                    c = 0.0;
                }
                if analysis.signals.is_empty()
                    && rpc_sim_verdict.as_ref().is_some_and(|sim| {
                        !sim.blocked && !sim.intent_mismatch.detected && sim.verdict == "ALLOW"
                    })
                {
                    false_positive = true;
                    c = 0.0;
                }
                c
            } else {
                let has_drainer_claim = resp
                    .drainer_signals
                    .iter()
                    .any(|s| !s.starts_with("cloaking:") && !s.starts_with("obfuscation:"));
                let symmetric_verified_defi = issued
                    .and_then(|i| i.baseline_html.as_deref())
                    .is_some_and(|base_html| {
                        let domain = sanitize_target_url(&resp.target_url)
                            .map(|(_, d, _)| d)
                            .unwrap_or_default();
                        let base_prefix: String =
                            base_html.chars().take(MAX_EVIDENCE_HTML_CHARS).collect();
                        let base_analysis = analyze_html(&base_prefix);
                        let b_status = issued.map_or(200, |i| i.baseline_status);
                        is_symmetric_static_web3_surface(
                            &domain,
                            &resp.target_url,
                            false,
                            val_delta,
                            b_status,
                            http_status,
                            &base_analysis.external_scripts,
                            &analysis.external_scripts,
                            &combined_signals,
                        )
                    });
                if (eff_is_malicious && !symmetric_verified_defi)
                    || has_drainer_claim
                    || !VALID_CLEAN_HTTP_STATUS.contains(&http_status)
                {
                    return (fail_obs(deadline as f64, reg_name), rtt_eval);
                }
                let missed = expected_verdict.is_some_and(|v| MALICIOUS_VERDICTS.contains(&v))
                    || (expected_verdict.is_none()
                        && phishing_truth.is_phishing
                        && !verified_origin);
                if missed {
                    0.0
                } else if val_delta == 0.0 {
                    0.80
                } else {
                    (0.80 - val_delta).clamp(0.0, 1.0)
                }
            };
            (corr, s_dom_hash)
        } else {
            return (fail_obs(deadline as f64, reg_name), rtt_eval);
        };

        (
            MinerObservation {
                uid: bound_uid,
                correctness,
                geo_score,
                latency_ms: latency_val,
                evidence_valid: true,
                canary_passed,
                asn_tier: effective_asn_tier,
                asn_verified,
                ip_prefix_hash: effective_prefix,
                dom_hash: resp.dom_hash.clone(),
                structural_dom_hash,
                evidence_quality: tlsn_quality,
                status_class: "ok".to_string(),
                max_latency_ms: deadline as f64,
                region: Some(reg_name),
                false_positive,
                baseline_dom_hash,
                volatile_markup,
                witness_digest,
                ..Default::default()
            },
            rtt_eval,
        )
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
        let mut failed_canary_uids: BTreeSet<i64> = failed_canary_uids.clone();
        failed_canary_uids.extend(self.fabrication_penalized_uids());
        let failed_canary_uids = &failed_canary_uids;
        let mut observations: Vec<MinerObservation> = Vec::with_capacity(responses.len());
        let mut rtt_evals: Vec<Option<(Option<RttAttestation>, GeoRttVerdict)>> =
            Vec::with_capacity(responses.len());
        for (idx, resp) in responses.iter().enumerate() {
            let exp_uid = expected_bindings.and_then(|b| b.get(idx).copied());
            let obs_lat = observed_latencies_ms.and_then(|l| l.get(idx).copied());
            let uid_check = exp_uid.or(resp.miner_uid).unwrap_or(-1);
            let canary_passed = !failed_canary_uids.contains(&uid_check);
            let exp_hk = self.miner_hotkeys.get(&uid_check).map(String::as_str);
            let (obs, rtt_eval) = self.score_with_identity_internal(
                resp,
                exp_uid,
                exp_hk,
                None,
                None,
                obs_lat,
                canary_passed,
            );
            observations.push(obs);
            rtt_evals.push(rtt_eval);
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
                self.resolve_miner_observed_ip(obs.uid),
                resp.asn.as_deref(),
                &resp.asn_tier,
                self.asn_db_path.as_deref(),
            );
            obs.asn_verified = asn_src != "miner_claimed_unverified";
            asn_sources.insert(obs.uid, asn_src);
            obs.asn_tier = eff_tier;
        }

        // Epoch-level consensus outlier defense: unattested minority cloaked_malicious against >=2/3 clean consensus.
        // Group by (target_url, region) using issued_challenges[task_id] so multi-miner probes of the same
        // target in the same epoch are evaluated jointly even when issued separate task_ids (e.g. cluster mode).
        let mut outlier_flags_by_uid: BTreeMap<i64, Vec<String>> = BTreeMap::new();
        let mut task_groups: HashMap<String, Vec<usize>> = HashMap::new();
        for (idx, (resp, obs)) in responses.iter().zip(observations.iter()).enumerate() {
            let tid = resp.task_id.trim();
            if !tid.is_empty() && obs.uid >= 0 && obs.evidence_valid {
                let group_key = if let Some(issued) = self.issued_challenges.get(tid) {
                    let norm_url = issued.target_url.trim();
                    let norm_reg = obs
                        .region
                        .as_deref()
                        .or(resp.claimed_region.as_deref())
                        .unwrap_or(&issued.target_region)
                        .trim()
                        .to_uppercase();
                    format!("url:{norm_url}|reg:{norm_reg}")
                } else {
                    let norm_url = resp.target_url.trim();
                    let norm_reg = obs
                        .region
                        .as_deref()
                        .or(resp.claimed_region.as_deref())
                        .unwrap_or(&resp.target_region)
                        .trim()
                        .to_uppercase();
                    if !norm_url.is_empty() && !norm_reg.is_empty() {
                        format!("url:{norm_url}|reg:{norm_reg}")
                    } else {
                        tid.to_string()
                    }
                };
                task_groups.entry(group_key).or_default().push(idx);
            }
        }
        // Asymmetric "1-vs-N" consensus: a cloaked-malicious report backed by a verified TLSNotary
        // witness AND a passing signed RTT verdict outranks same-region clean reports
        // (`vantage_core::asymmetric_consensus`). Find those witnesses first so the unattested
        // outlier cap below never suppresses them. Mirrors Python `evaluate_step`.
        let mut asym_witness_idx: BTreeSet<usize> = BTreeSet::new();
        for (idx, (resp, obs)) in responses.iter().zip(observations.iter()).enumerate() {
            let rtt_passed = rtt_evals[idx]
                .as_ref()
                .is_some_and(|(att, verdict)| att.is_some() && verdict.passed);
            if obs.uid >= 0
                && resp.status_class == "cloaked_malicious"
                && passes_hard_gate(obs)
                && rtt_passed
                && self.tlsn_witness_verified(resp)
            {
                asym_witness_idx.insert(idx);
            }
        }

        for (tid, idxs) in task_groups {
            let prefix_of = |i: usize| -> Option<String> {
                let obs = &observations[i];
                self.observed_prefixes
                    .get(&obs.uid)
                    .cloned()
                    .or_else(|| obs.ip_prefix_hash.clone())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            };
            let mut all_prefixes: BTreeSet<String> = BTreeSet::new();
            let mut clean_dom_prefixes: HashMap<String, BTreeSet<String>> = HashMap::new();
            let mut malicious_prefixes: BTreeSet<String> = BTreeSet::new();
            for &i in &idxs {
                let Some(pref) = prefix_of(i) else {
                    continue;
                };
                all_prefixes.insert(pref.clone());
                let cls = responses[i].status_class.as_str();
                if cls == "clean" {
                    if let Some(ref sdom) = observations[i].structural_dom_hash {
                        if !sdom.trim().is_empty() {
                            clean_dom_prefixes
                                .entry(sdom.clone())
                                .or_default()
                                .insert(pref);
                        }
                    }
                } else if cls == "cloaked_malicious" {
                    malicious_prefixes.insert(pref);
                }
            }
            // Mirrors Python `evaluate_step`: >=3 prefixes need a 2/3 clean supermajority; with
            // 2 prefixes one malicious report is capped against one clean peer; a lone prefix is
            // capped only when the target is a verified DeFi origin.
            let total_prefs = all_prefixes.len();
            if total_prefs == 0 {
                continue;
            }
            if total_prefs >= 3 {
                let has_clean_supermajority = clean_dom_prefixes
                    .values()
                    .any(|prefs| prefs.len() * 3 >= total_prefs * 2);
                if !has_clean_supermajority || malicious_prefixes.len() * 3 > total_prefs {
                    continue;
                }
            } else if total_prefs == 2 {
                let has_clean_peer = clean_dom_prefixes.values().any(|prefs| !prefs.is_empty());
                if !(has_clean_peer && malicious_prefixes.len() == 1) {
                    continue;
                }
            } else {
                if malicious_prefixes.len() != 1 {
                    continue;
                }
                let sample_url = idxs
                    .iter()
                    .map(|&i| {
                        self.issued_challenges
                            .get(&responses[i].task_id)
                            .map(|rec| rec.target_url.trim().to_string())
                            .filter(|u| !u.is_empty())
                            .unwrap_or_else(|| responses[i].target_url.trim().to_string())
                    })
                    .find(|u| !u.is_empty())
                    .unwrap_or_default();
                let grp_domain = if sample_url.is_empty() {
                    String::new()
                } else {
                    sanitize_target_url(&sample_url)
                        .map(|(_, d, _)| d)
                        .unwrap_or_default()
                };
                if !is_verified_defi_origin_default(&grp_domain) {
                    continue;
                }
            }
            for &i in &idxs {
                if responses[i].status_class != "cloaked_malicious" || asym_witness_idx.contains(&i)
                {
                    continue;
                }
                let runtime_attested = responses[i]
                    .result
                    .as_object()
                    .is_some_and(|m| self.verify_runtime_witness_for(&responses[i], m));
                if !runtime_attested {
                    observations[i].correctness = observations[i].correctness.min(0.15);
                    let uid = observations[i].uid;
                    tracing::warn!(
                        "consensus_outlier_unattested_malicious uid={} task_id={}",
                        uid,
                        tid
                    );
                    let flags = outlier_flags_by_uid.entry(uid).or_default();
                    let tag = "consensus_outlier_unattested_malicious".to_string();
                    if !flags.contains(&tag) {
                        flags.push(tag);
                    }
                }
            }
        }

        let responded_uids: BTreeSet<i64> = observations
            .iter()
            .filter(|o| o.uid >= 0)
            .map(|o| o.uid)
            .collect();
        let sybil_factors = compute_sybil_factors(&observations);
        let collusion_clusters = compute_collusion_clusters(&observations);
        let collusion_factors = compute_collusion_factors(&observations);
        for members in &collusion_clusters {
            for &uid in members {
                let flags = outlier_flags_by_uid.entry(uid).or_default();
                let tag = "cross_prefix_mirror_collusion".to_string();
                if !flags.contains(&tag) {
                    flags.push(tag);
                }
            }
        }
        if !collusion_clusters.is_empty() {
            let mut history = self
                .runtime_metadata
                .get("collusion_clusters")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            history.push(json!({"epoch": epoch_cnt, "clusters": collusion_clusters}));
            let excess = history.len().saturating_sub(MAX_COLLUSION_HISTORY);
            history.drain(..excess);
            self.runtime_metadata
                .insert("collusion_clusters".to_string(), Value::Array(history));
            let total = self
                .runtime_metadata
                .get("collusion_clusters_total")
                .and_then(Value::as_i64)
                .unwrap_or(0)
                + collusion_clusters.len() as i64;
            self.runtime_metadata
                .insert("collusion_clusters_total".to_string(), json!(total));
        }
        self.runtime_metadata.insert(
            "collusion_clusters_last_step".to_string(),
            json!(collusion_clusters),
        );
        let fp_uids: BTreeSet<i64> = observations
            .iter()
            .filter(|o| o.uid >= 0 && o.false_positive)
            .map(|o| o.uid)
            .collect();
        let fp_total = self
            .runtime_metadata
            .get("false_positive_total")
            .and_then(Value::as_i64)
            .unwrap_or(0)
            + fp_uids.len() as i64;
        self.runtime_metadata
            .insert("false_positive_total".to_string(), json!(fp_total));
        self.runtime_metadata
            .insert("false_positive_uids_last_step".to_string(), json!(fp_uids));
        let mut step_ema = compute_epoch_ema(&observations, Some(&self.ema_scores), self.ema_alpha)
            .unwrap_or_default();

        if !asym_witness_idx.is_empty() {
            let mut url_groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
            for (idx, (resp, obs)) in responses.iter().zip(observations.iter()).enumerate() {
                if obs.uid < 0 {
                    continue;
                }
                let url_key = self
                    .issued_challenges
                    .get(resp.task_id.trim())
                    .map(|r| r.target_url.trim().to_string())
                    .unwrap_or_else(|| resp.target_url.trim().to_string());
                url_groups.entry(url_key).or_default().push(idx);
            }
            let mut asym_summary: Vec<Value> = Vec::new();
            let has_prev = !self.ema_scores.is_empty();
            for (url_key, idxs) in url_groups {
                if !idxs.iter().any(|i| asym_witness_idx.contains(i)) {
                    continue;
                }
                let reports: Vec<AsymmetricProbeReport> = idxs
                    .iter()
                    .map(|&i| AsymmetricProbeReport {
                        observation: observations[i].clone(),
                        reported_malicious: responses[i].status_class == "cloaked_malicious",
                        zktls_verified: asym_witness_idx.contains(&i),
                        pbqc_rtt_passed: asym_witness_idx.contains(&i),
                        presentation_commitment: None,
                    })
                    .collect();
                let Ok(outcome) = evaluate_asymmetric_consensus(&reports) else {
                    continue;
                };
                if !outcome.threat_convicted {
                    continue;
                }
                for &i in &idxs {
                    let obs = &observations[i];
                    if !obs.canary_passed {
                        continue;
                    }
                    let raw = outcome
                        .raw_scores
                        .get(&obs.uid)
                        .copied()
                        .unwrap_or(0.0)
                        .clamp(0.0, 1.0);
                    let prior = match self.ema_scores.get(&obs.uid) {
                        Some(p) => p.clamp(0.0, 1.0),
                        None if has_prev => 0.0,
                        None => raw,
                    };
                    step_ema.insert(
                        obs.uid,
                        (self.ema_alpha * raw + (1.0 - self.ema_alpha) * prior).clamp(0.0, 1.0),
                    );
                }
                for &uid in &outcome.slashed_liar_uids {
                    let flags = outlier_flags_by_uid.entry(uid).or_default();
                    let tag = "asymmetric_consensus_slashed_liar".to_string();
                    if !flags.contains(&tag) {
                        flags.push(tag);
                    }
                }
                for &uid in &outcome.verified_witness_uids {
                    let flags = outlier_flags_by_uid.entry(uid).or_default();
                    let tag = "asymmetric_consensus_verified_witness".to_string();
                    if !flags.contains(&tag) {
                        flags.push(tag);
                    }
                }
                asym_summary.push(json!({
                    "target_url": url_key,
                    "convicted_regions": outcome.convicted_regions,
                    "verified_witness_uids": outcome.verified_witness_uids,
                    "slashed_liar_uids": outcome.slashed_liar_uids,
                }));
            }
            self.runtime_metadata.insert(
                "asymmetric_consensus_last_step".to_string(),
                Value::Array(asym_summary),
            );
        }

        for ((resp, obs), rtt_eval) in responses.iter().zip(observations.iter()).zip(rtt_evals) {
            if obs.uid < 0 {
                continue;
            }
            let hard_gate_ok = passes_hard_gate(obs);
            let canary_ok = obs.canary_passed
                && (self.verified_regions.contains_key(&obs.uid) || self.allow_unverified_geo);
            let mult = effective_tier_multiplier(&obs.asn_tier, obs.asn_verified);
            let result_map = if obs.evidence_valid {
                resp.result.as_object()
            } else {
                None
            };
            let mut witness = NetworkWitness::from_result_map(
                result_map,
                self.network_witnesses.get(&obs.uid),
                self.axon_observed_ips.get(&obs.uid).map(String::as_str),
                None,
                None,
            );
            let region = obs
                .region
                .clone()
                .or_else(|| self.verified_regions.get(&obs.uid).cloned())
                .unwrap_or_else(|| "unobserved".to_string());
            let mut verified_signed_rtt = false;
            if let Some((verified_att, v)) = rtt_eval {
                if let Some(att) = verified_att {
                    witness.rtt_attestation = Some(att);
                    witness.rtt_verdict = Some(v);
                    verified_signed_rtt = true;
                } else if witness.rtt_verdict.is_none() {
                    witness.rtt_verdict = Some(v);
                }
            }
            if verified_signed_rtt {
                witness.egress_verified_signed = true;
                witness.egress_binding_basis = "signed_egress_attestation".to_string();
                if canary_ok && self.verified_regions.contains_key(&obs.uid) {
                    self.region_claim_status
                        .insert(obs.uid, "egress_verified".to_string());
                }
            }
            self.network_witnesses.insert(obs.uid, witness.clone());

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
                    collusion_factor: Some(round_4(
                        collusion_factors.get(&obs.uid).copied().unwrap_or(1.0),
                    )),
                    false_positive: obs.false_positive,
                    hard_gate_passed: Some(hard_gate_ok),
                    canary_passed: canary_ok,
                    latency_ms: Some(obs.latency_ms),
                    correctness: Some(obs.correctness),
                    geo_score: Some(obs.geo_score),
                    evidence_quality: Some(obs.evidence_quality),
                    status_class: if hard_gate_ok {
                        obs.status_class.clone()
                    } else {
                        "canary_slashed".to_string()
                    },
                    ema: round_6(step_ema.get(&obs.uid).copied().unwrap_or(0.0)),
                    weight: 0.0,
                    network_witness: witness,
                    telemetry_flags: outlier_flags_by_uid.remove(&obs.uid).unwrap_or_default(),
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
        let burn_uid = self.reserve_burn_uid;
        let any_pass = observations
            .iter()
            .any(|o| o.uid >= 0 && Some(o.uid) != burn_uid && passes_hard_gate(o));
        if let (Some(burn), Some(active)) = (burn_uid, active_uids) {
            if active.contains(&burn) {
                eligible_scores.entry(burn).or_insert(0.0);
            }
        }
        match apply_reserve_burn(
            &eligible_scores,
            burn_uid,
            self.quality_emission_target,
            any_pass,
            WEIGHTS_POWER,
        ) {
            Ok(burn) => {
                self.weights = burn.weights;
                for (key, val) in [
                    ("reserve_burn_uid", json!(burn.burn_uid)),
                    ("reserve_burn_share", json!(burn.reserve_burn_share)),
                    ("miner_emission_share", json!(burn.miner_share)),
                    ("top_miner_score", json!(burn.top_miner_score)),
                    (
                        "quality_emission_target",
                        json!(self.quality_emission_target),
                    ),
                    ("reserve_burn_triggered", json!(burn.triggered)),
                ] {
                    self.runtime_metadata.insert(key.to_string(), val);
                }
            }
            Err(_) => self.weights = BTreeMap::new(),
        }
        for (uid, entry) in &mut self.miner_telemetry {
            entry.ema = round_6(self.ema_scores.get(uid).copied().unwrap_or(0.0));
            entry.weight = round_6(self.weights.get(uid).copied().unwrap_or(0.0));
        }
        self.last_step_observations = observations;
        self.save_state();
        self.weights.clone()
    }
}

#[cfg(test)]
mod tlsn_scoring_tests {
    use super::*;

    const KEY: &str = "02a48f57e87f9daa9022e81e42d45da68c3cd043c63dace7d3a97c0f2514db2001";

    fn validator() -> BaseValidator {
        let mut v = BaseValidator::new("drainer_check", 0.0, None, None, true);
        v.tlsn_notary_keys = vec![KEY.to_string()];
        v.tlsn_verified.clear();
        v
    }

    const SAMPLE_HTML: &str = "<html><body><p>ok</p></body></html>";

    fn resp(url: &str, witness: bool) -> VantageProbeSynapse {
        let mut r = VantageProbeSynapse::new("t1", "drainer_check", url);
        r.nonce = "n0nce".to_string();
        r.miner_uid = Some(3);
        if witness {
            r.result = json!({
                "evidence_html": SAMPLE_HTML,
                "tlsn_witness": {"presentation_b64": "AAAA"},
            });
        }
        r
    }

    fn verified(nonce: &str) -> Value {
        verified_custom(
            nonce,
            "GET",
            "HTTP/1.1 200 OK\r\ncontent-type: text/html",
            SAMPLE_HTML,
        )
    }

    fn verified_custom(nonce: &str, method: &str, response_head: &str, body: &str) -> Value {
        json!({
            "verified": true,
            "notary_public_key": KEY,
            "server_name": "app.uniswap.org",
            "connection_time_unix": Utc::now().timestamp() as u64,
            "request_revealed": format!("{method} /robots.txt HTTP/1.1\r\nhost: app.uniswap.org\r\nx-vantage-nonce: {nonce}\r\n\r\n"),
            "response_head": response_head,
            "response_body_redacted": false,
            "response_body_sha256": vantage_core::protocol::sha256_hex(body.as_bytes()),
        })
    }

    #[test]
    fn tlsn_off_or_plain_http_keeps_full_quality() {
        let mut v = validator();
        assert_eq!(
            v.tlsn_evidence_quality(&resp("http://127.0.0.1:8090/x", false)),
            Ok(1.0)
        );
        v.tlsn_notary_keys.clear();
        assert_eq!(
            v.tlsn_evidence_quality(&resp("https://app.uniswap.org/robots.txt", false)),
            Ok(1.0)
        );
    }

    #[test]
    fn missing_witness_halves_evidence_quality() {
        let v = validator();
        assert_eq!(
            v.tlsn_evidence_quality(&resp("https://app.uniswap.org/robots.txt", false)),
            Ok(TLSN_MISSING_EVIDENCE_QUALITY)
        );
    }

    #[test]
    fn verified_matching_witness_gets_full_quality_and_forgeries_fail() {
        let mut v = validator();
        let r = resp("https://app.uniswap.org/robots.txt", true);
        v.tlsn_verified.insert("t1:3".into(), Ok(verified("n0nce")));
        assert_eq!(v.tlsn_evidence_quality(&r), Ok(1.0));
        assert!(v.tlsn_witness_verified(&r));
        v.tlsn_verified
            .insert("t1:3".into(), Ok(verified("someone-elses-nonce")));
        assert!(v.tlsn_evidence_quality(&r).is_err());
        assert!(!v.tlsn_witness_verified(&r));
        // Forged body hash mismatch (C-2).
        v.tlsn_verified.insert(
            "t1:3".into(),
            Ok(verified_custom(
                "n0nce",
                "GET",
                "HTTP/1.1 200 OK\r\ncontent-type: text/html",
                "<html>forged</html>",
            )),
        );
        assert!(v.tlsn_evidence_quality(&r).is_err());
        assert!(!v.tlsn_witness_verified(&r));
        // HEAD method rejected (C-2).
        v.tlsn_verified.insert(
            "t1:3".into(),
            Ok(verified_custom(
                "n0nce",
                "HEAD",
                "HTTP/1.1 200 OK\r\ncontent-type: text/html",
                SAMPLE_HTML,
            )),
        );
        assert!(v.tlsn_evidence_quality(&r).is_err());
        // 404 status rejected (C-2).
        v.tlsn_verified.insert(
            "t1:3".into(),
            Ok(verified_custom(
                "n0nce",
                "GET",
                "HTTP/1.1 404 Not Found\r\ncontent-type: text/plain",
                SAMPLE_HTML,
            )),
        );
        assert!(v.tlsn_evidence_quality(&r).is_err());
        v.tlsn_verified
            .insert("t1:3".into(), Err("verification failed".into()));
        assert!(v.tlsn_evidence_quality(&r).is_err());
    }
}

#[cfg(test)]
mod tlsn_incentive_tests {
    use vantage_core::reward::{score_response, MinerObservation};

    /// Measured in the cluster E2E: a witnessed probe took up to 1,353 ms, an unwitnessed one
    /// ~26 ms, both on a 5,000 ms deadline. The witness must still pay off per step.
    #[test]
    fn a_verified_witness_outweighs_its_latency_cost() {
        let base = MinerObservation {
            uid: 1,
            correctness: 0.8,
            geo_score: 1.0,
            max_latency_ms: 5000.0,
            ..Default::default()
        };
        let witnessed = MinerObservation {
            latency_ms: 1353.0,
            evidence_quality: 1.0,
            ..base.clone()
        };
        let missing = MinerObservation {
            latency_ms: 26.0,
            evidence_quality: 0.5,
            ..base
        };
        let (w, m) = (
            score_response(&witnessed, 1.0),
            score_response(&missing, 1.0),
        );
        assert!(w > m, "witnessed {w} <= missing {m}");
    }
}

#[cfg(test)]
mod runtime_witness_downgrade_tests {
    use super::*;
    use vantage_core::pqc::HybridKeypair;

    #[test]
    fn hybrid_pubkey_rejects_ed25519_only_witness_downgrade() {
        let kp = HybridKeypair::generate();
        let mut resp = VantageProbeSynapse::new("t-rw", "drainer_check", "https://example.org");
        resp.nonce = "rw-nonce".to_string();
        resp.miner_uid = Some(7);
        resp.dom_hash = Some("abc123".to_string());
        let rpc_calls = json!([{"method": "eth_sendTransaction"}]);
        let body = json!({
            "task_id": resp.task_id,
            "nonce": resp.nonce,
            "uid": 7,
            "dom_hash": "abc123",
            "rpc_calls": rpc_calls,
        });
        let msg = canonical_json_bytes(&body);
        let hsig = kp.sign_hybrid(&msg, CTX_WITNESS_V1);
        let raw_ed_sig = kp.sign_raw_ed25519_hex(&msg);

        let mut pks = BTreeMap::new();
        pks.insert("w1".to_string(), kp.public_key());

        let downgraded = json!({
            "rpc_calls": rpc_calls,
            "runtime_witness_attestation": {
                "task_id": resp.task_id,
                "nonce": resp.nonce,
                "uid": 7,
                "dom_hash": "abc123",
                "rpc_calls": rpc_calls,
                "sig_scheme": "ed25519",
                "signature": raw_ed_sig,
            }
        });
        assert!(!verify_runtime_witness(
            &resp,
            downgraded.as_object().unwrap(),
            None,
            &pks,
        ));

        let valid_hybrid = json!({
            "rpc_calls": rpc_calls,
            "runtime_witness_attestation": {
                "task_id": resp.task_id,
                "nonce": resp.nonce,
                "uid": 7,
                "dom_hash": "abc123",
                "rpc_calls": rpc_calls,
                "sig_scheme": HYBRID_SIG_SCHEME,
                "hybrid_signature": hsig,
            }
        });
        assert!(verify_runtime_witness(
            &resp,
            valid_hybrid.as_object().unwrap(),
            None,
            &pks,
        ));
    }

    #[test]
    fn deterministic_simulation_scoring_rewards_blocked_drainer_and_rejects_clean_swap_false_positive(
    ) {
        let kp = HybridKeypair::generate();
        let mut val = BaseValidator::new("live_probe", 0.0, None, Some(b"sec".to_vec()), true);
        val.runtime_witness_hybrid_pubkeys
            .insert("w1".to_string(), kp.public_key());

        let html = "<!doctype html><html><head><title>App</title></head><body><script>window.v=1;</script></body></html>";
        let dom_hash = analyze_html(html).dom_hash;

        // 1. Attested Permit2 unlimited drain simulates to BLOCK -> high correctness
        let chal_bad = val.build_challenge(
            "https://claim.example/p2",
            "APAC-ID",
            "tier1_fast",
            None,
            None,
            None,
        );
        let rpc_drain = json!([{
            "method": "eth_signTypedData_v4",
            "params": [
                "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
                {
                    "primaryType": "PermitSingle",
                    "domain": {"name": "Permit2", "verifyingContract": "0x000000000022d473030f116ddee9f6b43ac78ba3"},
                    "message": {
                        "details": {"token": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", "amount": "1461501637330902918203684832716283019655932542975"},
                        "spender": "0xbad0000000000000000000000000000000000bad"
                    }
                }
            ]
        }]);
        let mut resp_bad =
            VantageProbeSynapse::new(&chal_bad.task_id, "live_probe", "https://claim.example/p2");
        resp_bad.nonce = chal_bad.nonce.clone();
        resp_bad.target_region = "APAC-ID".to_string();
        resp_bad.probe_tier = "tier1_fast".to_string();
        resp_bad.deadline_ms = chal_bad.deadline_ms;
        resp_bad.miner_uid = Some(1);
        resp_bad.claimed_region = Some("APAC-ID".to_string());
        resp_bad.asn_tier = "residential".to_string();
        resp_bad.status_class = "cloaked_malicious".to_string();
        resp_bad.dom_hash = Some(dom_hash.clone());
        resp_bad.drainer_signals = vec!["eth_signTypedData_v4".to_string()];
        let body_bad = json!({
            "task_id": resp_bad.task_id,
            "nonce": resp_bad.nonce,
            "uid": 1,
            "dom_hash": dom_hash,
            "rpc_calls": rpc_drain,
        });
        let hsig_bad = kp.sign_hybrid(&canonical_json_bytes(&body_bad), CTX_WITNESS_V1);
        resp_bad.result = json!({
            "status_code": 200,
            "evidence_html": html,
            "rpc_calls": rpc_drain,
            "runtime_witness_attestation": {
                "task_id": resp_bad.task_id,
                "nonce": resp_bad.nonce,
                "uid": 1,
                "dom_hash": dom_hash,
                "rpc_calls": rpc_drain,
                "sig_scheme": HYBRID_SIG_SCHEME,
                "hybrid_signature": hsig_bad,
            }
        });
        resp_bad.evidence_hash = Some(vantage_core::protocol::compute_evidence_hash(&resp_bad));
        resp_bad.signature = Some(
            vantage_core::protocol::hmac_sha256_hex(
                b"sec",
                &vantage_core::protocol::canonical_evidence_payload(&resp_bad),
            )
            .unwrap(),
        );
        let obs_bad = val.default_scorer(&resp_bad, Some(1), Some(420.0), true);
        assert!(obs_bad.evidence_valid);
        assert!(
            obs_bad.correctness >= 0.85,
            "expected >= 0.85, got {}",
            obs_bad.correctness
        );
        assert!(!obs_bad.false_positive);

        // 2. Attested clean Uniswap v4 bounded swap flagged as cloaked_malicious -> false positive (0.0)
        let chal_clean = val.build_challenge(
            "https://app.uniswap.org/swap",
            "APAC-ID",
            "tier1_fast",
            None,
            None,
            None,
        );
        let rpc_clean = json!([{
            "method": "eth_sendTransaction",
            "params": [{
                "from": "0xf729269db8f6a2d16c954e07f574c7c04c2cc24b",
                "to": "0x66a9893cc07d91d95644aedd05d03f95e1dba8af",
                "data": "0x3593564c0000000000000000000000000000000000000000000000000000000000000060"
            }]
        }]);
        let mut resp_fp = VantageProbeSynapse::new(
            &chal_clean.task_id,
            "live_probe",
            "https://app.uniswap.org/swap",
        );
        resp_fp.nonce = chal_clean.nonce.clone();
        resp_fp.target_region = "APAC-ID".to_string();
        resp_fp.probe_tier = "tier1_fast".to_string();
        resp_fp.deadline_ms = chal_clean.deadline_ms;
        resp_fp.miner_uid = Some(2);
        resp_fp.claimed_region = Some("APAC-ID".to_string());
        resp_fp.asn_tier = "residential".to_string();
        resp_fp.status_class = "cloaked_malicious".to_string();
        resp_fp.dom_hash = Some(dom_hash.clone());
        resp_fp.drainer_signals = vec!["eth_sendTransaction".to_string()];
        let body_clean = json!({
            "task_id": resp_fp.task_id,
            "nonce": resp_fp.nonce,
            "uid": 2,
            "dom_hash": dom_hash,
            "rpc_calls": rpc_clean,
        });
        let hsig_clean = kp.sign_hybrid(&canonical_json_bytes(&body_clean), CTX_WITNESS_V1);
        resp_fp.result = json!({
            "status_code": 200,
            "evidence_html": html,
            "rpc_calls": rpc_clean,
            "runtime_witness_attestation": {
                "task_id": resp_fp.task_id,
                "nonce": resp_fp.nonce,
                "uid": 2,
                "dom_hash": dom_hash,
                "rpc_calls": rpc_clean,
                "sig_scheme": HYBRID_SIG_SCHEME,
                "hybrid_signature": hsig_clean,
            }
        });
        resp_fp.evidence_hash = Some(vantage_core::protocol::compute_evidence_hash(&resp_fp));
        resp_fp.signature = Some(
            vantage_core::protocol::hmac_sha256_hex(
                b"sec",
                &vantage_core::protocol::canonical_evidence_payload(&resp_fp),
            )
            .unwrap(),
        );
        let obs_fp = val.default_scorer(&resp_fp, Some(2), Some(420.0), true);
        assert!(obs_fp.false_positive);
        assert_eq!(obs_fp.correctness, 0.0);
    }
}
