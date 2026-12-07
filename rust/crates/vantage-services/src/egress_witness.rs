//! Independent regional egress witness microservice (`GET /health`, `POST /witness`).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use vantage_core::asn_verifier::{classify_miner_asn_tier, parse_public_ip};
use vantage_core::protocol::{
    canonical_json_bytes, constant_time_eq_str, hmac_sha256_hex, ReplayCache, MAX_CLOCK_SKEW_MS,
};

#[derive(Debug, Clone)]
pub struct WitnessConfig {
    pub witness_secret: Option<Vec<u8>>,
    pub caller_hmac_secret: Option<Vec<u8>>,
    pub allowed_hotkeys: Option<BTreeSet<String>>,
    pub trust_x_forwarded_for: bool,
    pub asn_db_path: Option<String>,
    pub region: String,
}

impl Default for WitnessConfig {
    fn default() -> Self {
        Self {
            witness_secret: std::env::var("VANTAGE_WITNESS_SECRET")
                .ok()
                .filter(|s| !s.is_empty())
                .map(|s| s.into_bytes()),
            caller_hmac_secret: std::env::var("VANTAGE_CALLER_HMAC_SECRET")
                .ok()
                .or_else(|| std::env::var("VANTAGE_HMAC_SECRET").ok())
                .filter(|s| !s.is_empty())
                .map(|s| s.into_bytes()),
            allowed_hotkeys: std::env::var("VANTAGE_ALLOWED_HOTKEYS")
                .ok()
                .map(|raw| {
                    raw.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToString::to_string)
                        .collect::<BTreeSet<_>>()
                })
                .filter(|s| !s.is_empty()),
            trust_x_forwarded_for: std::env::var("VANTAGE_TRUST_X_FORWARDED_FOR")
                .ok()
                .is_some_and(|v| matches!(v.trim().to_lowercase().as_str(), "1" | "true" | "yes")),
            asn_db_path: std::env::var("VANTAGE_ASN_DB_PATH").ok(),
            region: std::env::var("VANTAGE_WITNESS_REGION")
                .unwrap_or_else(|_| "GLOBAL".to_string()),
        }
    }
}

#[derive(Clone)]
pub struct WitnessState {
    pub cfg: Arc<WitnessConfig>,
    pub replay_cache: ReplayCache,
}

impl WitnessState {
    pub fn new(cfg: WitnessConfig) -> Self {
        Self {
            cfg: Arc::new(cfg),
            replay_cache: ReplayCache::with_defaults(),
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct WitnessRequest {
    pub uid: u64,
    pub hotkey: String,
    pub nonce: String,
    pub timestamp_ms: i64,
    #[serde(default = "default_scheme")]
    pub sig_scheme: String,
    pub signature: String,
    #[serde(default)]
    pub claimed_asn: Option<String>,
    #[serde(default = "default_tier")]
    pub claimed_tier: String,
}

fn default_scheme() -> String {
    "hmac".to_string()
}
fn default_tier() -> String {
    "residential".to_string()
}

#[derive(Debug, Serialize)]
pub struct SignedAttestation {
    pub uid: u64,
    pub hotkey: String,
    pub nonce: String,
    pub egress_ip: String,
    pub observed_at_ts: f64,
    pub sig_scheme: String,
    pub signature: String,
}

pub fn canonical_witness_request_bytes(
    uid: u64,
    hotkey: &str,
    nonce: &str,
    timestamp_ms: i64,
) -> Vec<u8> {
    let body = json!({
        "uid": uid,
        "hotkey": hotkey.trim(),
        "nonce": nonce.trim(),
        "timestamp_ms": timestamp_ms,
    });
    canonical_json_bytes(&body)
}

fn extract_observed_peer_ip(
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    trust_xff: bool,
) -> Result<(String, bool), (StatusCode, Json<Value>)> {
    if trust_xff {
        if let Some(raw_xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            let trimmed = raw_xff.trim();
            if !trimmed.is_empty() {
                let mut parsed_hops = Vec::new();
                for hop in trimmed.split(',').map(str::trim).filter(|h| !h.is_empty()) {
                    let parsed: IpAddr = hop.parse().map_err(|_| {
                        (
                            StatusCode::BAD_REQUEST,
                            Json(json!({"detail": "Invalid IP in X-Forwarded-For header"})),
                        )
                    })?;
                    parsed_hops.push(parsed);
                }
                if let Some(last) = parsed_hops.last() {
                    // Pick the rightmost globally routable hop appended by the trusted proxy
                    // chain so a caller cannot spoof a residential IP via a leftmost XFF value.
                    for addr in parsed_hops.iter().rev() {
                        if parse_public_ip(Some(&addr.to_string())).is_some() {
                            return Ok((addr.to_string(), true));
                        }
                    }
                    return Ok((last.to_string(), true));
                }
            }
        }
    }

    let ip = peer_addr
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    Ok((ip.to_string(), false))
}

async fn witness_health(State(state): State<WitnessState>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "vantage-egress-witness",
        "region": state.cfg.region,
        "trust_x_forwarded_for": state.cfg.trust_x_forwarded_for,
        "signing_configured": state.cfg.witness_secret.is_some(),
    }))
}

async fn issue_witness(
    State(state): State<WitnessState>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<WitnessRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(ref witness_secret) = state.cfg.witness_secret else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"detail": "Witness signing key/secret is not configured"})),
        ));
    };

    let clean_hk = req.hotkey.trim().to_string();
    let clean_nonce = req.nonce.trim().to_string();
    if clean_hk.is_empty() || clean_nonce.is_empty() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"detail": "hotkey and nonce must not be blank"})),
        ));
    }

    if let Some(ref allowlist) = state.cfg.allowed_hotkeys {
        if !allowlist.contains(&clean_hk) {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({"detail": "Caller hotkey is not allowlisted"})),
            ));
        }
    }

    let now_ms = Utc::now().timestamp_millis();
    if now_ms.abs_diff(req.timestamp_ms) > MAX_CLOCK_SKEW_MS as u64 {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "Stale or future request timestamp"})),
        ));
    }

    let msg = canonical_witness_request_bytes(req.uid, &clean_hk, &clean_nonce, req.timestamp_ms);
    let scheme = req.sig_scheme.trim().to_lowercase();
    let mut sig_ok = false;
    if scheme == "hmac" {
        if let Some(ref caller_sec) = state.cfg.caller_hmac_secret {
            if let Ok(expected) = hmac_sha256_hex(caller_sec, &msg) {
                sig_ok = constant_time_eq_str(&expected, req.signature.trim());
            }
        }
    }
    if !sig_ok {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "Invalid caller signature"})),
        ));
    }

    if !state
        .replay_cache
        .check_and_consume(&clean_hk, &clean_nonce, now_ms)
    {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "Replay detected: nonce already used"})),
        ));
    }

    let (observed_ip, used_xff) =
        extract_observed_peer_ip(&headers, Some(peer_addr), state.cfg.trust_x_forwarded_for)?;
    let (effective_tier, verification_source) = classify_miner_asn_tier(
        Some(&observed_ip),
        req.claimed_asn.as_deref(),
        &req.claimed_tier,
        state.cfg.asn_db_path.as_deref(),
    );

    let observed_at_ts = now_ms as f64 / 1000.0;
    let att_body = json!({
        "uid": req.uid,
        "hotkey": clean_hk,
        "nonce": clean_nonce,
        "egress_ip": observed_ip,
        "observed_at_ts": observed_at_ts,
    });
    let att_bytes = canonical_json_bytes(&att_body);
    let att_sig = hmac_sha256_hex(witness_secret, &att_bytes).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"detail": e.to_string()})),
        )
    })?;

    let attestation = SignedAttestation {
        uid: req.uid,
        hotkey: clean_hk,
        nonce: clean_nonce,
        egress_ip: observed_ip.clone(),
        observed_at_ts,
        sig_scheme: "hmac".to_string(),
        signature: att_sig.clone(),
    };

    Ok(Json(json!({
        "uid": req.uid,
        "hotkey": attestation.hotkey,
        "nonce": attestation.nonce,
        "egress_ip": observed_ip,
        "observed_at_ts": observed_at_ts,
        "sig_scheme": "hmac",
        "signature": att_sig,
        "effective_asn_tier": effective_tier,
        "asn_verification_source": verification_source,
        "witness_region": state.cfg.region,
        "trusted_proxy_used": used_xff,
        "attestation": attestation,
    })))
}

/// Build the Axum router for the regional egress witness service (uses `ConnectInfo` fallback safely).
pub fn witness_router(cfg: WitnessConfig) -> Router {
    let state = WitnessState::new(cfg);
    Router::new()
        .route("/health", get(witness_health))
        .route("/witness", post(issue_witness))
        .with_state(state)
}
