//! Axum HTTP Threat & Telemetry Gateway (`GET /health`, `/v1/scan`, `/v1/check`,
//! `/v1/rpc`, `/v1/feed`, `/v1/telemetry`, `/v1/simulate`, `/v1/economics`) backed by SQLite WAL.

pub mod auth;
pub mod db;
pub mod evm_registry;
pub mod guard;
pub mod merkle;
pub mod scan;
pub mod telemetry;
pub mod witness;

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::extract::State;
use axum::http::{HeaderValue, Method, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use ipnet::IpNet;
use serde_json::{json, Value};
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tracing::{error, warn};

use vantage_core::btauth::{decode_ss58_pubkey, Sr25519Signer};
use vantage_core::pqc::{HybridKeypair, HybridPublicKey};
use vantage_core::pricing::get_pricing_telemetry;

pub use crate::validator::MinerEndpointBinding;
use crate::validator::{load_validator_state_from, SharedValidatorState, RELAY_ENDPOINT_PREFIX};

pub use db::init_db;

pub const LIVE_SCAN_CACHE_TTL_S: i64 = 600;
pub const CLEAN_SCAN_CACHE_TTL_S: i64 = 60;
pub const DEFAULT_READ_RATE_LIMIT_PER_MIN: usize = 180;
/// Public scans per minute that may be handed to miners, over all callers together.
pub const DEFAULT_MINER_SCANS_PER_MIN: usize = 30;
pub const MAX_RATE_BUCKETS: usize = 4096;
pub const MAX_SIMULATE_MINERS: usize = 64;
pub const CLOAKING_DELTA_THRESHOLD: f64 = 0.45;
pub const PERMIT2_ADDRESS: &str = "0x000000000022d473030f116ddee9f6b43ac78ba3";

pub(crate) type ApiErr = (StatusCode, Json<Value>);

fn env_truthy(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_lowercase().as_str(), "1" | "true" | "yes"))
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

pub(crate) fn round_2(val: f64) -> f64 {
    if !val.is_finite() {
        return 0.0;
    }
    let r = (val * 100.0).round() / 100.0;
    if r == 0.0 {
        0.0
    } else {
        r
    }
}

pub(crate) fn api_err(status: StatusCode, detail: impl Into<String>) -> ApiErr {
    (status, Json(json!({"detail": detail.into()})))
}

pub(crate) fn db_err(context: &str, err: impl std::fmt::Display) -> ApiErr {
    error!(context = context, error = %err, "gateway database error");
    api_err(StatusCode::INTERNAL_SERVER_ERROR, "Database error")
}

pub(crate) fn join_err(context: &str, err: impl std::fmt::Display) -> ApiErr {
    error!(context = context, error = %err, "gateway task join error");
    api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal server error")
}

pub(crate) fn normalize_region(raw: &str) -> Result<String, String> {
    let val = raw.trim().to_uppercase();
    let valid = (2..=24).contains(&val.len())
        && val
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-');
    if !valid {
        return Err("Invalid target_region format".to_string());
    }
    Ok(val)
}

#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub db_path: PathBuf,
    pub validator_state_path: Option<PathBuf>,
    pub shared_validator_state: Option<SharedValidatorState>,
    pub miner_endpoints: Vec<String>,
    pub miner_bindings: Vec<MinerEndpointBinding>,
    pub endpoint_config_errors: Vec<String>,
    pub hmac_secret: Option<Vec<u8>>,
    pub caller_keypair: Option<Arc<HybridKeypair>>,
    /// The gateway's own Bittensor hotkey. When set, miners are called with `btauth/1`.
    pub caller_sr25519: Option<Arc<Sr25519Signer>>,
    /// Scans per minute handed to miners, over all callers. `0` turns miner scans off.
    pub miner_scans_per_min: usize,
    pub runtime_witness_secret: Option<Vec<u8>>,
    pub runtime_witness_pubkeys: BTreeMap<String, HybridPublicKey>,
    pub scan_cache_ttl_s: i64,
    pub clean_scan_cache_ttl_s: i64,
    pub netuid: Option<i64>,
    pub allow_local_canary: bool,
    pub allow_loopback_ports: Vec<u16>,
    pub disable_synthetic_fallback: bool,
    pub require_api_key: bool,
    pub api_keys: Vec<String>,
    pub rate_limit_per_min: usize,
    pub read_rate_limit_per_min: usize,
    pub cors_origins: Vec<String>,
    pub verified_origins: BTreeSet<String>,
    pub trust_reverse_proxy: bool,
    pub trusted_proxies: Vec<IpNet>,
    pub simulation_rpc_url: Option<String>,
    /// Solana JSON-RPC used to fork accounts for LiteSVM simulation of `solana_sign*` requests.
    pub solana_simulation_rpc_url: Option<String>,
    /// `vantage-tlsn` binary used to verify TLSNotary presentations.
    pub tlsn_bin: Option<String>,
    /// Notary (validator) keys whose TLSNotary attestations are accepted.
    pub tlsn_notary_keys: Vec<String>,
    pub simulation_fail_closed: bool,
    pub evm_rpc_url: Option<String>,
    pub registry_address: Option<String>,
    pub production_mode: bool,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            db_path: PathBuf::from("vantage.db"),
            validator_state_path: None,
            shared_validator_state: None,
            miner_endpoints: Vec::new(),
            miner_bindings: Vec::new(),
            endpoint_config_errors: Vec::new(),
            hmac_secret: None,
            caller_keypair: None,
            caller_sr25519: None,
            miner_scans_per_min: DEFAULT_MINER_SCANS_PER_MIN,
            runtime_witness_secret: None,
            runtime_witness_pubkeys: BTreeMap::new(),
            scan_cache_ttl_s: LIVE_SCAN_CACHE_TTL_S,
            clean_scan_cache_ttl_s: CLEAN_SCAN_CACHE_TTL_S,
            netuid: None,
            allow_local_canary: false,
            allow_loopback_ports: Vec::new(),
            disable_synthetic_fallback: false,
            require_api_key: false,
            api_keys: Vec::new(),
            rate_limit_per_min: 60,
            read_rate_limit_per_min: DEFAULT_READ_RATE_LIMIT_PER_MIN,
            cors_origins: Vec::new(),
            verified_origins: BTreeSet::new(),
            trust_reverse_proxy: false,
            trusted_proxies: Vec::new(),
            simulation_rpc_url: None,
            solana_simulation_rpc_url: None,
            tlsn_bin: None,
            tlsn_notary_keys: Vec::new(),
            simulation_fail_closed: false,
            evm_rpc_url: None,
            registry_address: None,
            production_mode: false,
        }
    }
}

/// Miners without a public port share one relay URL, so it does not identify a single miner.
fn is_relay_endpoint(endpoint: &str) -> bool {
    endpoint.starts_with(RELAY_ENDPOINT_PREFIX)
}

/// The relay delivers by UID, so the reply is only trustworthy when the binding pins the hotkey.
fn check_relay_binding(binding: &MinerEndpointBinding) -> Result<(), String> {
    let pinned = binding
        .expected_hotkey
        .as_deref()
        .is_some_and(|hk| decode_ss58_pubkey(hk).is_some());
    if is_relay_endpoint(&binding.endpoint) && !pinned {
        return Err(format!(
            "relayed miner uid={} needs its SS58 hotkey",
            binding.uid
        ));
    }
    Ok(())
}

fn normalize_endpoint_url(raw: &str) -> Result<String, String> {
    let clean = raw.trim().trim_end_matches('/').to_string();
    let http_part = clean.strip_prefix(RELAY_ENDPOINT_PREFIX).unwrap_or(&clean);
    let parsed = reqwest::Url::parse(http_part)
        .map_err(|e| format!("invalid miner endpoint URL '{clean}': {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(format!(
            "miner endpoint must be http/https with host: {clean}"
        ));
    }
    Ok(clean)
}

pub fn parse_runtime_witness_pubkeys(raw: &str) -> BTreeMap<String, HybridPublicKey> {
    let mut out = BTreeMap::new();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return out;
    }
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) else {
        return out;
    };
    for (k, v) in map {
        let key = k.trim().to_string();
        if key.is_empty() {
            continue;
        }
        if let Ok(pk) = serde_json::from_value::<HybridPublicKey>(v.clone()) {
            if !pk.ed25519_pk_hex.trim().is_empty() {
                out.insert(key, pk);
                continue;
            }
        }
        if let Some(ed_hex) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            out.insert(
                key.clone(),
                HybridPublicKey {
                    key_id: key,
                    ed25519_pk_hex: ed_hex.to_string(),
                    mldsa65_pk_hex: String::new(),
                },
            );
        }
    }
    out
}

pub fn parse_miner_endpoint_binding(raw: &str) -> Result<MinerEndpointBinding, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty miner endpoint entry".to_string());
    }
    let Some(scheme_pos) = trimmed.find("://") else {
        return Err(format!("missing URL scheme in miner endpoint '{trimmed}'"));
    };
    let prefix = &trimmed[..scheme_pos];
    let Some(at_pos) = prefix.rfind('@') else {
        return Err(format!(
            "unbound miner endpoint '{trimmed}' (expected uid@url or uid|hotkey@url)"
        ));
    };
    let identity_part = trimmed[..at_pos].trim();
    let url_part = &trimmed[at_pos + 1..];
    let endpoint = normalize_endpoint_url(url_part)?;
    let (uid_raw, expected_hotkey) = if let Some((u, hk)) = identity_part.split_once('|') {
        let hk_clean = hk.trim();
        if hk_clean.is_empty() {
            return Err(format!("empty hotkey in miner binding '{trimmed}'"));
        }
        (u.trim(), Some(hk_clean.to_string()))
    } else {
        (identity_part, None)
    };
    let uid: i64 = uid_raw
        .parse()
        .map_err(|_| format!("invalid miner uid '{uid_raw}' in '{trimmed}'"))?;
    if uid < 0 {
        return Err(format!("miner uid must be non-negative in '{trimmed}'"));
    }
    Ok(MinerEndpointBinding {
        uid,
        endpoint,
        expected_hotkey,
        expected_hybrid_pubkey: None,
    })
}

#[derive(serde::Deserialize)]
struct RawMinerBindingJson {
    uid: i64,
    endpoint: String,
    #[serde(default)]
    hotkey: Option<String>,
    #[serde(default)]
    expected_hotkey: Option<String>,
    #[serde(default)]
    hybrid_pubkey: Option<HybridPublicKey>,
    #[serde(default)]
    expected_hybrid_pubkey: Option<HybridPublicKey>,
}

pub fn resolve_miner_bindings(
    raw_endpoints: &[String],
    raw_bindings_json: Option<&str>,
) -> (Vec<MinerEndpointBinding>, Vec<String>) {
    let mut errors = Vec::new();
    let mut json_bindings: Vec<MinerEndpointBinding> = Vec::new();
    let mut json_uids = std::collections::BTreeSet::new();
    let mut json_eps = std::collections::BTreeSet::new();

    if let Some(raw_json) = raw_bindings_json.map(str::trim).filter(|s| !s.is_empty()) {
        match serde_json::from_str::<Vec<RawMinerBindingJson>>(raw_json) {
            Ok(items) => {
                for item in items {
                    if item.uid < 0 {
                        errors.push(format!(
                            "negative uid {} in VANTAGE_MINER_BINDINGS",
                            item.uid
                        ));
                        continue;
                    }
                    let endpoint = match normalize_endpoint_url(&item.endpoint) {
                        Ok(ep) => ep,
                        Err(e) => {
                            errors.push(e);
                            continue;
                        }
                    };
                    if !json_uids.insert(item.uid) {
                        errors.push(format!(
                            "duplicate uid {} in VANTAGE_MINER_BINDINGS",
                            item.uid
                        ));
                        continue;
                    }
                    if !is_relay_endpoint(&endpoint) && !json_eps.insert(endpoint.clone()) {
                        errors.push(format!(
                            "duplicate endpoint {} in VANTAGE_MINER_BINDINGS",
                            endpoint
                        ));
                        continue;
                    }
                    let expected_hotkey = item
                        .hotkey
                        .or(item.expected_hotkey)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    let expected_hybrid_pubkey = item.hybrid_pubkey.or(item.expected_hybrid_pubkey);
                    json_bindings.push(MinerEndpointBinding {
                        uid: item.uid,
                        endpoint,
                        expected_hotkey,
                        expected_hybrid_pubkey,
                    });
                }
            }
            Err(e) => {
                errors.push(format!("invalid VANTAGE_MINER_BINDINGS JSON: {e}"));
            }
        }
    }

    let mut out: Vec<MinerEndpointBinding> = Vec::new();
    let mut seen_uids = std::collections::BTreeSet::new();
    let mut seen_eps = std::collections::BTreeSet::new();

    for raw in raw_endpoints {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut binding = match parse_miner_endpoint_binding(trimmed) {
            Ok(b) => b,
            Err(err) => {
                if let Ok(norm_ep) = normalize_endpoint_url(trimmed) {
                    if let Some(jb) = json_bindings
                        .iter()
                        .find(|j| j.endpoint == norm_ep && !is_relay_endpoint(&norm_ep))
                    {
                        jb.clone()
                    } else {
                        warn!(endpoint = %trimmed, error = %err, "rejecting unbound miner endpoint");
                        errors.push(err);
                        continue;
                    }
                } else {
                    warn!(endpoint = %trimmed, error = %err, "rejecting invalid miner endpoint");
                    errors.push(err);
                    continue;
                }
            }
        };

        if let Some(jb) = json_bindings.iter().find(|j| {
            j.uid == binding.uid
                || (j.endpoint == binding.endpoint && !is_relay_endpoint(&binding.endpoint))
        }) {
            if jb.uid != binding.uid || jb.endpoint != binding.endpoint {
                errors.push(format!(
                    "conflicting VANTAGE_MINER_BINDINGS entry for uid={} endpoint={}",
                    binding.uid, binding.endpoint
                ));
                continue;
            }
            if jb.expected_hotkey.is_some() {
                binding.expected_hotkey = jb.expected_hotkey.clone();
            }
            if jb.expected_hybrid_pubkey.is_some() {
                binding.expected_hybrid_pubkey = jb.expected_hybrid_pubkey.clone();
            }
        }

        if !seen_uids.insert(binding.uid) {
            errors.push(format!("duplicate miner uid {} in endpoints", binding.uid));
            continue;
        }
        if !is_relay_endpoint(&binding.endpoint) && !seen_eps.insert(binding.endpoint.clone()) {
            errors.push(format!("duplicate miner endpoint {}", binding.endpoint));
            continue;
        }
        if let Err(err) = check_relay_binding(&binding) {
            errors.push(err);
            continue;
        }
        out.push(binding);
    }

    for jb in json_bindings {
        if seen_uids.contains(&jb.uid) || seen_eps.contains(&jb.endpoint) {
            continue;
        }
        if let Err(err) = check_relay_binding(&jb) {
            errors.push(err);
            continue;
        }
        seen_uids.insert(jb.uid);
        if !is_relay_endpoint(&jb.endpoint) {
            seen_eps.insert(jb.endpoint.clone());
        }
        out.push(jb);
    }

    (out, errors)
}

impl GatewayConfig {
    pub fn effective_miner_bindings(&self) -> (Vec<MinerEndpointBinding>, Vec<String>) {
        if !self.miner_bindings.is_empty() {
            let mut out = Vec::new();
            let mut errs = self.endpoint_config_errors.clone();
            let mut seen_uids = std::collections::BTreeSet::new();
            let mut seen_eps = std::collections::BTreeSet::new();
            for b in &self.miner_bindings {
                let norm_ep = match normalize_endpoint_url(&b.endpoint) {
                    Ok(ep) => ep,
                    Err(e) => {
                        errs.push(e);
                        continue;
                    }
                };
                if b.uid < 0 {
                    errs.push(format!("negative miner uid {}", b.uid));
                    continue;
                }
                if !seen_uids.insert(b.uid) {
                    errs.push(format!("duplicate miner uid {}", b.uid));
                    continue;
                }
                if !is_relay_endpoint(&norm_ep) && !seen_eps.insert(norm_ep.clone()) {
                    errs.push(format!("duplicate miner endpoint {norm_ep}"));
                    continue;
                }
                out.push(MinerEndpointBinding {
                    uid: b.uid,
                    endpoint: norm_ep,
                    expected_hotkey: b.expected_hotkey.clone(),
                    expected_hybrid_pubkey: b.expected_hybrid_pubkey.clone(),
                });
            }
            return (out, errs);
        }
        if self.endpoint_config_errors.is_empty() && !self.miner_endpoints.is_empty() {
            return resolve_miner_bindings(&self.miner_endpoints, None);
        }
        (Vec::new(), self.endpoint_config_errors.clone())
    }

    pub fn validate_production(&self) -> Result<(), String> {
        if !self.production_mode {
            return Ok(());
        }
        if !self.require_api_key || self.api_keys.is_empty() {
            return Err(
                "VANTAGE_PRODUCTION_MODE=1 requires VANTAGE_REQUIRE_API_KEY=1 and non-empty VANTAGE_API_KEYS"
                    .to_string(),
            );
        }
        if self.cors_origins.is_empty() || self.cors_origins.iter().any(|o| o.trim() == "*") {
            return Err(
                "VANTAGE_PRODUCTION_MODE=1 requires explicit non-wildcard VANTAGE_CORS_ORIGINS"
                    .to_string(),
            );
        }
        if !self.disable_synthetic_fallback {
            return Err(
                "VANTAGE_PRODUCTION_MODE=1 requires VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1"
                    .to_string(),
            );
        }
        if self.allow_local_canary {
            return Err(
                "VANTAGE_PRODUCTION_MODE=1 forbids VANTAGE_ALLOW_LOCAL_CANARY=1".to_string(),
            );
        }
        if !self.endpoint_config_errors.is_empty() {
            return Err(format!(
                "VANTAGE_PRODUCTION_MODE=1 invalid miner endpoint config: {}",
                self.endpoint_config_errors.join("; ")
            ));
        }
        let (bindings, errs) = self.effective_miner_bindings();
        if !errs.is_empty() {
            return Err(format!(
                "VANTAGE_PRODUCTION_MODE=1 invalid miner endpoint config: {}",
                errs.join("; ")
            ));
        }
        if (!self.miner_endpoints.is_empty() || !self.miner_bindings.is_empty())
            && bindings.is_empty()
        {
            return Err(
                "VANTAGE_PRODUCTION_MODE=1 configured miner endpoints yielded zero valid bindings"
                    .to_string(),
            );
        }
        for b in &bindings {
            let has_hk = b
                .expected_hotkey
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            if b.uid < 0 || (!has_hk && b.expected_hybrid_pubkey.is_none()) {
                return Err(format!(
                    "VANTAGE_PRODUCTION_MODE=1 requires explicit uid and asymmetric identity for consensus endpoint {}",
                    b.endpoint
                ));
            }
        }
        Ok(())
    }

    pub fn from_env() -> Self {
        let db_path = std::env::var("VANTAGE_DB_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("vantage.db"));

        let validator_state_path = std::env::var("VANTAGE_VALIDATOR_STATE_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);

        let miner_endpoints: Vec<String> = std::env::var("VANTAGE_MINER_ENDPOINTS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.trim_end_matches('/').to_string())
            .collect();
        let raw_bindings_json = std::env::var("VANTAGE_MINER_BINDINGS").ok();
        let (miner_bindings, endpoint_config_errors) =
            resolve_miner_bindings(&miner_endpoints, raw_bindings_json.as_deref());

        let hmac_secret = std::env::var("VANTAGE_HMAC_SECRET")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(|s| s.into_bytes());

        let caller_keypair = std::env::var("VANTAGE_VALIDATOR_CALLER_SEED_HEX")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .and_then(|hex_seed| match HybridKeypair::from_seed_hex(&hex_seed) {
                Ok(kp) => Some(Arc::new(kp)),
                Err(e) => {
                    warn!(error = %e, "ignoring invalid VANTAGE_VALIDATOR_CALLER_SEED_HEX");
                    None
                }
            });

        let caller_sr25519 = std::env::var("VANTAGE_GATEWAY_SR25519_SEED_HEX")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .and_then(|seed| match Sr25519Signer::from_seed_hex(&seed) {
                Ok(signer) => Some(Arc::new(signer)),
                Err(e) => {
                    warn!(error = %e, "ignoring invalid VANTAGE_GATEWAY_SR25519_SEED_HEX");
                    None
                }
            });
        let miner_scans_per_min = std::env::var("VANTAGE_MINER_SCANS_PER_MIN")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_MINER_SCANS_PER_MIN);

        let runtime_witness_secret = std::env::var("VANTAGE_RUNTIME_WITNESS_SECRET")
            .ok()
            .or_else(|| std::env::var("VANTAGE_WITNESS_SECRET").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(|s| s.into_bytes());

        let runtime_witness_pubkeys = std::env::var("VANTAGE_RUNTIME_WITNESS_PUBKEYS")
            .ok()
            .map(|raw| parse_runtime_witness_pubkeys(&raw))
            .unwrap_or_default();

        let scan_cache_ttl_s = std::env::var("VANTAGE_SCAN_CACHE_TTL_S")
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .map(|v| v.clamp(1, 86_400))
            .unwrap_or(LIVE_SCAN_CACHE_TTL_S);

        let clean_scan_cache_ttl_s = std::env::var("VANTAGE_CLEAN_SCAN_CACHE_TTL_S")
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .map(|v| v.clamp(1, 3_600))
            .unwrap_or(CLEAN_SCAN_CACHE_TTL_S);

        let netuid = std::env::var("VANTAGE_NETUID")
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .filter(|&n| n >= 0);

        let allow_local_canary = env_truthy("VANTAGE_ALLOW_LOCAL_CANARY");
        let mut allow_loopback_ports = Vec::new();
        if allow_local_canary {
            allow_loopback_ports.push(8090);
        }
        if let Ok(raw_ports) = std::env::var("VANTAGE_ALLOW_LOOPBACK_PORTS") {
            for part in raw_ports.split(',') {
                if let Ok(p) = part.trim().parse::<u16>() {
                    if p >= 1 && !allow_loopback_ports.contains(&p) {
                        allow_loopback_ports.push(p);
                    }
                }
            }
        }

        let api_keys = std::env::var("VANTAGE_API_KEYS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();

        let rate_limit_per_min = std::env::var("VANTAGE_RATE_LIMIT_PER_MIN")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(60);

        let read_rate_limit_per_min = std::env::var("VANTAGE_READ_RATE_LIMIT_PER_MIN")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_READ_RATE_LIMIT_PER_MIN);

        let cors_origins = std::env::var("VANTAGE_CORS_ORIGINS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();

        let verified_origins = std::env::var("VANTAGE_VERIFIED_ORIGINS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().trim_end_matches('.').to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

        let trusted_proxies = std::env::var("VANTAGE_TRUSTED_PROXIES")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .filter_map(|item| {
                item.parse::<IpNet>()
                    .ok()
                    .or_else(|| item.parse::<std::net::IpAddr>().ok().map(IpNet::from))
            })
            .collect();

        let simulation_rpc_url = std::env::var("VANTAGE_SIMULATION_RPC_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let solana_simulation_rpc_url = std::env::var("VANTAGE_SOLANA_SIMULATION_RPC_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let tlsn_bin = std::env::var("VANTAGE_TLSN_BIN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let tlsn_notary_keys: Vec<String> = std::env::var("VANTAGE_TLSN_NOTARY_KEYS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let evm_rpc_url = std::env::var("VANTAGE_EVM_RPC_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let registry_address = std::env::var("VANTAGE_REGISTRY_ADDRESS")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        Self {
            db_path,
            validator_state_path,
            shared_validator_state: None,
            miner_endpoints,
            miner_bindings,
            endpoint_config_errors,
            hmac_secret,
            caller_keypair,
            caller_sr25519,
            miner_scans_per_min,
            runtime_witness_secret,
            runtime_witness_pubkeys,
            scan_cache_ttl_s,
            clean_scan_cache_ttl_s,
            netuid,
            allow_local_canary,
            allow_loopback_ports,
            disable_synthetic_fallback: env_truthy("VANTAGE_DISABLE_SYNTHETIC_FALLBACK"),
            require_api_key: env_truthy("VANTAGE_REQUIRE_API_KEY"),
            api_keys,
            rate_limit_per_min,
            read_rate_limit_per_min,
            cors_origins,
            verified_origins,
            trust_reverse_proxy: env_truthy("VANTAGE_TRUST_REVERSE_PROXY"),
            trusted_proxies,
            simulation_rpc_url,
            solana_simulation_rpc_url,
            tlsn_bin,
            tlsn_notary_keys,
            simulation_fail_closed: env_truthy("VANTAGE_SIMULATION_FAIL_CLOSED"),
            evm_rpc_url,
            registry_address,
            production_mode: env_truthy("VANTAGE_PRODUCTION_MODE"),
        }
    }
}

#[derive(Clone)]
pub struct GatewayState {
    pub cfg: Arc<GatewayConfig>,
    pub db_write_lock: Arc<Mutex<()>>,
    pub(crate) rate_buckets: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
    pub(crate) host_rate_buckets: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
    pub(crate) read_rate_buckets: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
    pub(crate) auto_scan_inflight: Arc<Mutex<HashMap<String, Instant>>>,
    pub(crate) miner_scan_rate: Arc<Mutex<VecDeque<Instant>>>,
}

impl GatewayState {
    pub fn try_new(cfg: GatewayConfig) -> Result<Self, String> {
        cfg.validate_production()?;
        init_db(&cfg.db_path)
            .map_err(|e| format!("failed to initialize gateway SQLite database: {e}"))?;
        Ok(Self {
            cfg: Arc::new(cfg),
            db_write_lock: Arc::new(Mutex::new(())),
            rate_buckets: Arc::new(Mutex::new(HashMap::new())),
            host_rate_buckets: Arc::new(Mutex::new(HashMap::new())),
            read_rate_buckets: Arc::new(Mutex::new(HashMap::new())),
            auto_scan_inflight: Arc::new(Mutex::new(HashMap::new())),
            miner_scan_rate: Arc::new(Mutex::new(VecDeque::new())),
        })
    }

    pub fn new(cfg: GatewayConfig) -> Self {
        Self::try_new(cfg).unwrap_or_else(|err| panic!("{err}"))
    }
}

async fn health(State(state): State<GatewayState>) -> Json<Value> {
    let val_state = load_validator_state_from(
        state.cfg.shared_validator_state.as_ref(),
        state.cfg.validator_state_path.as_ref(),
    )
    .await;
    let netuid = val_state
        .as_ref()
        .and_then(|v| v.get("runtime_metadata"))
        .and_then(|m| m.get("netuid"))
        .and_then(Value::as_i64)
        .filter(|&n| n >= 0)
        .or(state.cfg.netuid);
    Json(json!({
        "status": "ok",
        "netuid": netuid,
        "mode": "vantage",
        "storage": "sqlite-wal",
        "engine": "vantage-rs",
        "version": "0.1.0",
    }))
}

async fn economics() -> Json<Value> {
    Json(get_pricing_telemetry())
}

/// Build the Axum router for the Vantage Threat & Telemetry Gateway.
pub fn gateway_router(cfg: GatewayConfig) -> Router {
    let cors = if cfg.cors_origins.is_empty() || cfg.cors_origins.iter().any(|o| o == "*") {
        CorsLayer::new()
            .allow_origin(AllowOrigin::any())
            .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
            .allow_headers(Any)
    } else {
        let origins: Vec<HeaderValue> = cfg
            .cors_origins
            .iter()
            .filter_map(|o| HeaderValue::from_str(o).ok())
            .collect();
        CorsLayer::new()
            .allow_origin(origins)
            .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
            .allow_headers(Any)
    };

    let state = GatewayState::new(cfg);
    Router::new()
        .route("/health", get(health))
        .route("/v1/network/health", get(telemetry::network_health))
        .route("/v1/scan", post(scan::scan_url))
        .route("/v1/sandbox", post(scan::sandbox_evaluate))
        .route("/v1/check", get(guard::check_url))
        .route("/v1/rpc", post(guard::rpc_guard))
        .route("/v1/guard", post(guard::rpc_guard))
        .route("/v1/feed", get(telemetry::threat_feed))
        .route("/v1/telemetry", get(telemetry::telemetry))
        .route("/v1/simulate", post(telemetry::simulate_incentives))
        .route("/v1/economics", get(economics))
        .route("/v1/keys", post(auth::create_demo_key))
        .route("/v1/keys/me", get(auth::get_my_key))
        .route("/v1/merkle/latest", get(merkle::merkle_latest))
        .route("/v1/merkle/proof", post(merkle::merkle_proof))
        .route("/v1/witness/tlsn/verify", post(witness::tlsn_verify))
        .layer(cors)
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gateway_config_validate_production_fail_closed() {
        let kp = vantage_core::pqc::HybridKeypair::from_seed([0x55u8; 32]);
        let mut cfg = GatewayConfig {
            production_mode: true,
            require_api_key: true,
            api_keys: vec!["prod-key-1".to_string()],
            cors_origins: vec!["https://vantage-subnet.vercel.app".to_string()],
            disable_synthetic_fallback: true,
            allow_local_canary: false,
            miner_endpoints: vec![format!(
                "1|{}@https://m1.vantage.example",
                kp.ed25519_hotkey()
            )],
            ..Default::default()
        };
        assert!(cfg.validate_production().is_ok());

        cfg.require_api_key = false;
        assert!(cfg.validate_production().is_err());
        cfg.require_api_key = true;

        cfg.api_keys.clear();
        assert!(cfg.validate_production().is_err());
        cfg.api_keys = vec!["prod-key-1".to_string()];

        cfg.cors_origins = vec!["*".to_string()];
        assert!(cfg.validate_production().is_err());
        cfg.cors_origins = vec!["https://vantage-subnet.vercel.app".to_string()];

        cfg.disable_synthetic_fallback = false;
        assert!(cfg.validate_production().is_err());
        cfg.disable_synthetic_fallback = true;

        cfg.allow_local_canary = true;
        assert!(cfg.validate_production().is_err());
        cfg.allow_local_canary = false;

        // Bound uid without asymmetric hotkey must fail closed in production mode
        cfg.miner_endpoints = vec!["1@https://m1.vantage.example".to_string()];
        assert!(cfg.validate_production().is_err());

        // Bare unbound endpoint must fail closed in production mode
        cfg.miner_endpoints = vec!["https://m1.vantage.example".to_string()];
        assert!(cfg.validate_production().is_err());
    }
}
