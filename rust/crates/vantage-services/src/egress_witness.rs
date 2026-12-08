//! Independent regional egress witness microservice (`GET /health`, `POST /witness`,
//! `POST /rtt-challenge/init`, `POST /rtt-challenge/complete`).

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use vantage_core::asn_verifier::{classify_miner_asn_tier, parse_public_ip};
use vantage_core::geo_rtt::{
    evaluate_relativistic_rtt, lookup_anchor_coord, lookup_region_centroid, RttAttestation,
};
use vantage_core::pqc::{
    parse_ed25519_hotkey, verify_ed25519_pk_hex, verify_hybrid, HybridKeypair, HybridPublicKey,
    HybridSignature, CTX_WITNESS_V1, HYBRID_SIG_SCHEME,
};
use vantage_core::protocol::{
    canonical_json_bytes, compute_blinded_prefix_nullifier, constant_time_eq_str, hmac_sha256_hex,
    ip_to_prefix_cidr, sha256_hex, ReplayCache, MAX_CLOCK_SKEW_MS,
};

const MAX_RTT_CHALLENGES: usize = 4096;
const RTT_CHALLENGE_TTL: Duration = Duration::from_secs(30);
const MAX_RTT_INIT_PER_MINUTE_PER_IP: usize = 30;
const RTT_INIT_RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_RTT_RATE_LIMIT_IPS: usize = 4096;

fn env_truthy(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_lowercase().as_str(), "1" | "true" | "yes"))
}

fn parse_trusted_proxies(raw: &str) -> Vec<IpNet> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .filter_map(|item| {
            item.parse::<IpNet>()
                .ok()
                .or_else(|| item.parse::<IpAddr>().ok().map(IpNet::from))
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct WitnessConfig {
    pub witness_secret: Option<Vec<u8>>,
    pub caller_hmac_secret: Option<Vec<u8>>,
    pub allowed_hotkeys: Option<BTreeSet<String>>,
    pub trust_x_forwarded_for: bool,
    pub trusted_proxies: Vec<IpNet>,
    pub asn_db_path: Option<String>,
    pub region: String,
    pub hybrid_keypair: Option<Arc<HybridKeypair>>,
    pub epoch_salt: Option<Vec<u8>>,
}

impl Default for WitnessConfig {
    fn default() -> Self {
        let hybrid_keypair = std::env::var("VANTAGE_WITNESS_PQC_SEED_HEX")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .and_then(|hex| HybridKeypair::from_seed_hex(&hex).ok())
            .map(Arc::new)
            .or_else(|| {
                if env_truthy("VANTAGE_WITNESS_PQC_ENABLED") {
                    Some(Arc::new(HybridKeypair::generate()))
                } else {
                    None
                }
            });

        let trusted_proxies = std::env::var("VANTAGE_TRUSTED_PROXIES")
            .ok()
            .map(|raw| parse_trusted_proxies(&raw))
            .unwrap_or_default();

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
            trust_x_forwarded_for: env_truthy("VANTAGE_TRUST_X_FORWARDED_FOR"),
            trusted_proxies,
            asn_db_path: std::env::var("VANTAGE_ASN_DB_PATH").ok(),
            region: std::env::var("VANTAGE_WITNESS_REGION")
                .unwrap_or_else(|_| "GLOBAL".to_string()),
            hybrid_keypair,
            epoch_salt: std::env::var("VANTAGE_WITNESS_EPOCH_SALT")
                .ok()
                .filter(|s| !s.is_empty())
                .map(|s| s.into_bytes()),
        }
    }
}

#[derive(Debug, Clone)]
struct RttChallengeEntry {
    uid: u64,
    hotkey: String,
    observed_ip: String,
    claimed_region: Option<String>,
    issued_at: Instant,
}

#[derive(Debug, Default)]
struct RttChallengeCache {
    entries: HashMap<String, RttChallengeEntry>,
    order: VecDeque<String>,
}

impl RttChallengeCache {
    fn insert(&mut self, nonce: String, entry: RttChallengeEntry) -> Result<(), StatusCode> {
        let now = Instant::now();
        while let Some(front) = self.order.front() {
            let expired = self
                .entries
                .get(front)
                .is_none_or(|e| now.duration_since(e.issued_at) > RTT_CHALLENGE_TTL);
            if expired {
                if let Some(old_key) = self.order.pop_front() {
                    self.entries.remove(&old_key);
                }
            } else {
                break;
            }
        }
        if self.entries.len() >= MAX_RTT_CHALLENGES {
            self.entries
                .retain(|_, e| now.duration_since(e.issued_at) <= RTT_CHALLENGE_TTL);
            self.order.retain(|k| self.entries.contains_key(k));
        } else if self.order.len() > MAX_RTT_CHALLENGES * 2 {
            self.order.retain(|k| self.entries.contains_key(k));
        }
        if self.entries.len() >= MAX_RTT_CHALLENGES {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        self.order.push_back(nonce.clone());
        self.entries.insert(nonce, entry);
        Ok(())
    }

    fn take_valid(&mut self, nonce: &str) -> Option<RttChallengeEntry> {
        let entry = self.entries.remove(nonce)?;
        if entry.issued_at.elapsed() > RTT_CHALLENGE_TTL {
            return None;
        }
        Some(entry)
    }
}

#[derive(Debug, Clone)]
struct RttRateWindow {
    window_start: Instant,
    count: usize,
}

#[derive(Debug, Default)]
struct RttIpRateLimiter {
    windows: HashMap<String, RttRateWindow>,
}

impl RttIpRateLimiter {
    fn check_and_record(&mut self, peer_ip: &str, now: Instant) -> bool {
        if let Some(win) = self.windows.get_mut(peer_ip) {
            if now.duration_since(win.window_start) >= RTT_INIT_RATE_WINDOW {
                win.window_start = now;
                win.count = 1;
                return true;
            }
            if win.count >= MAX_RTT_INIT_PER_MINUTE_PER_IP {
                return false;
            }
            win.count += 1;
            return true;
        }

        if self.windows.len() >= MAX_RTT_RATE_LIMIT_IPS {
            self.windows
                .retain(|_, w| now.duration_since(w.window_start) < RTT_INIT_RATE_WINDOW);
            if self.windows.len() >= MAX_RTT_RATE_LIMIT_IPS {
                if let Some(oldest_ip) = self
                    .windows
                    .iter()
                    .min_by_key(|(_, w)| w.window_start)
                    .map(|(k, _)| k.clone())
                {
                    self.windows.remove(&oldest_ip);
                }
            }
        }

        self.windows.insert(
            peer_ip.to_string(),
            RttRateWindow {
                window_start: now,
                count: 1,
            },
        );
        true
    }
}

#[derive(Clone)]
pub struct WitnessState {
    pub cfg: Arc<WitnessConfig>,
    pub replay_cache: ReplayCache,
    rtt_challenges: Arc<Mutex<RttChallengeCache>>,
    rtt_rate_limiter: Arc<Mutex<RttIpRateLimiter>>,
}

impl WitnessState {
    pub fn new(cfg: WitnessConfig) -> Self {
        Self {
            cfg: Arc::new(cfg),
            replay_cache: ReplayCache::with_defaults(),
            rtt_challenges: Arc::new(Mutex::new(RttChallengeCache::default())),
            rtt_rate_limiter: Arc::new(Mutex::new(RttIpRateLimiter::default())),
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
    #[serde(default)]
    pub signature: String,
    #[serde(default)]
    pub claimed_asn: Option<String>,
    #[serde(default = "default_tier")]
    pub claimed_tier: String,
    #[serde(default)]
    pub epoch_id: Option<u64>,
    #[serde(default)]
    pub caller_hybrid_pk: Option<HybridPublicKey>,
    #[serde(default)]
    pub hybrid_signature: Option<HybridSignature>,
    #[serde(default)]
    pub response_sig_scheme: Option<String>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hybrid_signature: Option<HybridSignature>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blinded_prefix_nullifier: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RttChallengeInitRequest {
    pub uid: u64,
    pub hotkey: String,
    #[serde(default)]
    pub claimed_region: Option<String>,
    #[serde(default)]
    pub caller_nonce: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub timestamp_ms: Option<i64>,
    #[serde(default = "default_scheme")]
    pub sig_scheme: String,
    #[serde(default)]
    pub signature: String,
    #[serde(default)]
    pub caller_hybrid_pk: Option<HybridPublicKey>,
    #[serde(default)]
    pub hybrid_signature: Option<HybridSignature>,
}

#[derive(Debug, Deserialize)]
pub struct RttChallengeCompleteRequest {
    pub uid: u64,
    pub hotkey: String,
    pub nonce: String,
    #[serde(default)]
    pub claimed_region: Option<String>,
    #[serde(default)]
    pub caller_nonce: Option<String>,
    #[serde(default)]
    pub timestamp_ms: Option<i64>,
    #[serde(default = "default_scheme")]
    pub sig_scheme: String,
    #[serde(default)]
    pub signature: String,
    #[serde(default)]
    pub caller_hybrid_pk: Option<HybridPublicKey>,
    #[serde(default)]
    pub hybrid_signature: Option<HybridSignature>,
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

pub fn canonical_rtt_attestation_bytes(att: &RttAttestation) -> Vec<u8> {
    let val = serde_json::to_value(att).unwrap_or(Value::Null);
    canonical_json_bytes(&val)
}

pub fn verify_rtt_attestation(
    att: &RttAttestation,
    hmac_signature: Option<&str>,
    hybrid_signature: Option<&HybridSignature>,
    witness_secret: Option<&[u8]>,
    witness_hybrid_pk: Option<&HybridPublicKey>,
) -> bool {
    let msg = canonical_rtt_attestation_bytes(att);
    if let Some(pk) = witness_hybrid_pk {
        return hybrid_signature.is_some_and(|hsig| verify_hybrid(pk, &msg, CTX_WITNESS_V1, hsig));
    }
    if let (Some(sec), Some(sig_hex)) = (witness_secret, hmac_signature) {
        if let Ok(expected) = hmac_sha256_hex(sec, &msg) {
            return constant_time_eq_str(&expected, sig_hex.trim());
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn authenticate_witness_caller(
    state: &WitnessState,
    uid: u64,
    clean_hk: &str,
    auth_nonce: &str,
    timestamp_ms: Option<i64>,
    sig_scheme: &str,
    signature: &str,
    caller_hybrid_pk: Option<&HybridPublicKey>,
    hybrid_signature: Option<&HybridSignature>,
) -> Result<i64, (StatusCode, Json<Value>)> {
    if let Some(ref allowlist) = state.cfg.allowed_hotkeys {
        if !allowlist.contains(clean_hk) {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({"detail": "Caller hotkey is not allowlisted"})),
            ));
        }
    }

    let caller_scheme = sig_scheme.trim().to_lowercase();
    if (caller_scheme == "ed25519" || caller_scheme == HYBRID_SIG_SCHEME)
        && state
            .cfg
            .allowed_hotkeys
            .as_ref()
            .is_none_or(|set| set.is_empty())
    {
        return Err((
            StatusCode::FORBIDDEN,
            Json(
                json!({"detail": "Asymmetric caller auth requires VANTAGE_ALLOWED_HOTKEYS allowlist"}),
            ),
        ));
    }

    let Some(ts_ms) = timestamp_ms else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "Missing request timestamp_ms"})),
        ));
    };
    let now_ms = Utc::now().timestamp_millis();
    if now_ms.abs_diff(ts_ms) > MAX_CLOCK_SKEW_MS as u64 {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "Stale or future request timestamp"})),
        ));
    }

    if auth_nonce.is_empty() {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "Missing caller auth nonce"})),
        ));
    }

    let msg = canonical_witness_request_bytes(uid, clean_hk, auth_nonce, ts_ms);
    let mut sig_ok = false;

    if caller_scheme == "hmac" {
        if let Some(ref caller_sec) = state.cfg.caller_hmac_secret {
            if let Ok(expected) = hmac_sha256_hex(caller_sec, &msg) {
                sig_ok = constant_time_eq_str(&expected, signature.trim());
            }
        }
    } else if caller_scheme == HYBRID_SIG_SCHEME {
        if let Some(caller_pk) = caller_hybrid_pk {
            let Some(hk_pk_bytes) = parse_ed25519_hotkey(clean_hk) else {
                return Err((
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"detail": "Caller hybrid public key does not match hotkey"})),
                ));
            };
            let hk_pk_hex = hex::encode(hk_pk_bytes);
            if !constant_time_eq_str(&hk_pk_hex, &caller_pk.ed25519_pk_hex.trim().to_lowercase()) {
                return Err((
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"detail": "Caller hybrid public key does not match hotkey"})),
                ));
            }
            let sig_opt = hybrid_signature
                .cloned()
                .or_else(|| serde_json::from_str::<HybridSignature>(signature.trim()).ok());
            if let Some(ref hsig) = sig_opt {
                sig_ok = verify_hybrid(caller_pk, &msg, CTX_WITNESS_V1, hsig);
            }
        }
    } else if caller_scheme == "ed25519" {
        if let Some(hk_pk_bytes) = parse_ed25519_hotkey(clean_hk) {
            sig_ok = verify_ed25519_pk_hex(&hex::encode(hk_pk_bytes), &msg, signature.trim());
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
        .check_and_consume(clean_hk, auth_nonce, now_ms)
    {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "Replay detected: nonce already used"})),
        ));
    }

    Ok(now_ms)
}

fn extract_observed_peer_ip(
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    trust_xff: bool,
    trusted_proxies: &[IpNet],
) -> Result<(String, bool), (StatusCode, Json<Value>)> {
    let peer_ip = peer_addr
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let proxy_trusted = if trusted_proxies.is_empty() {
        peer_ip.is_loopback()
    } else {
        trusted_proxies.iter().any(|net| net.contains(&peer_ip))
    };

    if trust_xff && proxy_trusted {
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

    Ok((peer_ip.to_string(), false))
}

async fn witness_health(State(state): State<WitnessState>) -> Json<Value> {
    let hybrid_public_key = state.cfg.hybrid_keypair.as_ref().map(|kp| kp.public_key());
    Json(json!({
        "status": "ok",
        "service": "vantage-egress-witness",
        "region": state.cfg.region,
        "trust_x_forwarded_for": state.cfg.trust_x_forwarded_for,
        "signing_configured": state.cfg.witness_secret.is_some() || state.cfg.hybrid_keypair.is_some(),
        "pqc_configured": state.cfg.hybrid_keypair.is_some(),
        "hybrid_public_key": hybrid_public_key,
    }))
}

async fn issue_witness(
    State(state): State<WitnessState>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<WitnessRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let caller_scheme = req.sig_scheme.trim().to_lowercase();
    let resp_scheme = req
        .response_sig_scheme
        .as_deref()
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_else(|| caller_scheme.clone());
    let want_hybrid_output = resp_scheme == HYBRID_SIG_SCHEME;

    if want_hybrid_output && state.cfg.hybrid_keypair.is_none() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"detail": "Witness PQC keypair is not configured"})),
        ));
    }
    if !want_hybrid_output && state.cfg.witness_secret.is_none() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"detail": "Witness signing key/secret is not configured"})),
        ));
    }

    let clean_hk = req.hotkey.trim().to_string();
    let clean_nonce = req.nonce.trim().to_string();
    if clean_hk.is_empty() || clean_nonce.is_empty() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"detail": "hotkey and nonce must not be blank"})),
        ));
    }

    let now_ms = authenticate_witness_caller(
        &state,
        req.uid,
        &clean_hk,
        &clean_nonce,
        Some(req.timestamp_ms),
        &caller_scheme,
        &req.signature,
        req.caller_hybrid_pk.as_ref(),
        req.hybrid_signature.as_ref(),
    )?;

    let (observed_ip, used_xff) = extract_observed_peer_ip(
        &headers,
        Some(peer_addr),
        state.cfg.trust_x_forwarded_for,
        &state.cfg.trusted_proxies,
    )?;
    let (effective_tier, verification_source) = classify_miner_asn_tier(
        Some(&observed_ip),
        req.claimed_asn.as_deref(),
        &req.claimed_tier,
        state.cfg.asn_db_path.as_deref(),
    );

    let blinded_prefix_nullifier = if let Some(epoch_id) = req.epoch_id {
        let salt = state
            .cfg
            .epoch_salt
            .as_deref()
            .or(state.cfg.witness_secret.as_deref())
            .filter(|s| !s.is_empty());
        match (salt, observed_ip.parse::<IpAddr>().ok()) {
            (Some(s), Some(ip)) => {
                let cidr = ip_to_prefix_cidr(ip);
                compute_blinded_prefix_nullifier(s, &cidr, epoch_id).ok()
            }
            _ => None,
        }
    } else {
        None
    };

    let observed_at_ts = now_ms as f64 / 1000.0;
    let mut att_body = json!({
        "uid": req.uid,
        "hotkey": clean_hk,
        "nonce": clean_nonce,
        "egress_ip": observed_ip,
        "observed_at_ts": observed_at_ts,
    });
    if let Some(ref bpn) = blinded_prefix_nullifier {
        if let Some(obj) = att_body.as_object_mut() {
            obj.insert("blinded_prefix_nullifier".to_string(), json!(bpn));
        }
    }
    let att_bytes = canonical_json_bytes(&att_body);

    let hmac_sig = match state.cfg.witness_secret {
        Some(ref sec) => Some(hmac_sha256_hex(sec, &att_bytes).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"detail": e.to_string()})),
            )
        })?),
        None => None,
    };
    let hybrid_sig = state
        .cfg
        .hybrid_keypair
        .as_ref()
        .map(|kp| kp.sign_hybrid(&att_bytes, CTX_WITNESS_V1));
    let hybrid_public_key = state.cfg.hybrid_keypair.as_ref().map(|kp| kp.public_key());

    let (out_scheme, out_sig) = if want_hybrid_output {
        let hs = hybrid_sig.as_ref().ok_or_else(|| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"detail": "Witness PQC keypair is not configured"})),
            )
        })?;
        (HYBRID_SIG_SCHEME.to_string(), hs.ed25519_sig_hex.clone())
    } else {
        let hs = hmac_sig.ok_or_else(|| {
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"detail": "Witness HMAC secret is not configured"})),
            )
        })?;
        ("hmac".to_string(), hs)
    };

    let attestation = SignedAttestation {
        uid: req.uid,
        hotkey: clean_hk,
        nonce: clean_nonce,
        egress_ip: observed_ip.clone(),
        observed_at_ts,
        sig_scheme: out_scheme.clone(),
        signature: out_sig.clone(),
        hybrid_signature: hybrid_sig.clone(),
        blinded_prefix_nullifier: blinded_prefix_nullifier.clone(),
    };

    Ok(Json(json!({
        "uid": req.uid,
        "hotkey": attestation.hotkey,
        "nonce": attestation.nonce,
        "egress_ip": observed_ip,
        "observed_at_ts": observed_at_ts,
        "sig_scheme": out_scheme,
        "signature": out_sig,
        "hybrid_signature": hybrid_sig,
        "hybrid_public_key": hybrid_public_key,
        "blinded_prefix_nullifier": blinded_prefix_nullifier,
        "effective_asn_tier": effective_tier,
        "asn_verification_source": verification_source,
        "witness_region": state.cfg.region,
        "trusted_proxy_used": used_xff,
        "attestation": attestation,
    })))
}

async fn rtt_challenge_init(
    State(state): State<WitnessState>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<RttChallengeInitRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let clean_hk = req.hotkey.trim().to_string();
    if clean_hk.is_empty() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"detail": "hotkey must not be blank"})),
        ));
    }
    let auth_nonce = req
        .caller_nonce
        .as_deref()
        .or(req.nonce.as_deref())
        .unwrap_or("")
        .trim();
    authenticate_witness_caller(
        &state,
        req.uid,
        &clean_hk,
        auth_nonce,
        req.timestamp_ms,
        &req.sig_scheme,
        &req.signature,
        req.caller_hybrid_pk.as_ref(),
        req.hybrid_signature.as_ref(),
    )?;

    let (observed_ip, _) = extract_observed_peer_ip(
        &headers,
        Some(peer_addr),
        state.cfg.trust_x_forwarded_for,
        &state.cfg.trusted_proxies,
    )?;

    {
        let mut limiter = state
            .rtt_rate_limiter
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !limiter.check_and_record(&observed_ip, Instant::now()) {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({"detail": "Rate limit exceeded for RTT challenge initialization"})),
            ));
        }
    }

    let nonce = sha256_hex(Uuid::new_v4().as_bytes())[..24].to_string();
    let issued_at_ms = Utc::now().timestamp_millis();
    let entry = RttChallengeEntry {
        uid: req.uid,
        hotkey: clean_hk,
        observed_ip,
        claimed_region: req.claimed_region,
        issued_at: Instant::now(),
    };
    {
        let mut cache = state
            .rtt_challenges
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Err(status) = cache.insert(nonce.clone(), entry) {
            return Err((
                status,
                Json(json!({"detail": "RTT challenge cache saturated; retry later"})),
            ));
        }
    }

    let anchor_id = lookup_anchor_coord(&state.cfg.region)
        .map(|a| a.anchor_id)
        .unwrap_or_else(|| format!("anchor-{}", state.cfg.region.to_lowercase()));

    Ok(Json(json!({
        "nonce": nonce,
        "anchor_id": anchor_id,
        "witness_region": state.cfg.region,
        "issued_at_ms": issued_at_ms,
    })))
}

async fn rtt_challenge_complete(
    State(state): State<WitnessState>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<RttChallengeCompleteRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if state.cfg.witness_secret.is_none() && state.cfg.hybrid_keypair.is_none() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"detail": "Witness signing key/secret is not configured"})),
        ));
    }

    let clean_hk = req.hotkey.trim();
    let clean_nonce = req.nonce.trim();
    if clean_hk.is_empty() || clean_nonce.is_empty() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"detail": "hotkey and nonce must not be blank"})),
        ));
    }

    let auth_nonce = req
        .caller_nonce
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(clean_nonce);
    authenticate_witness_caller(
        &state,
        req.uid,
        clean_hk,
        auth_nonce,
        req.timestamp_ms,
        &req.sig_scheme,
        &req.signature,
        req.caller_hybrid_pk.as_ref(),
        req.hybrid_signature.as_ref(),
    )?;

    let (observed_ip, _) = extract_observed_peer_ip(
        &headers,
        Some(peer_addr),
        state.cfg.trust_x_forwarded_for,
        &state.cfg.trusted_proxies,
    )?;

    let entry_opt = {
        let mut cache = state
            .rtt_challenges
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cache.take_valid(clean_nonce)
    };
    let Some(entry) = entry_opt else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "Unknown or expired RTT challenge nonce"})),
        ));
    };
    if entry.uid != req.uid || entry.hotkey != clean_hk || entry.observed_ip != observed_ip {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "RTT challenge uid/hotkey/ip mismatch"})),
        ));
    }

    let observed_rtt_ms =
        ((entry.issued_at.elapsed().as_secs_f64() * 1000.0) * 1000.0).round() / 1000.0;
    let measured_at_ms = Utc::now().timestamp_millis();
    let anchor = lookup_anchor_coord(&state.cfg.region);
    let anchor_id = anchor
        .as_ref()
        .map(|a| a.anchor_id.clone())
        .unwrap_or_else(|| state.cfg.region.clone());

    let attestation = RttAttestation {
        anchor_id,
        miner_uid: req.uid,
        hotkey: Some(clean_hk.to_string()),
        nonce: clean_nonce.to_string(),
        observed_rtt_ms,
        measured_at_ms,
        observed_ip: Some(observed_ip.clone()),
    };

    let claimed_reg = req
        .claimed_region
        .as_deref()
        .or(entry.claimed_region.as_deref());
    let verdict = anchor
        .as_ref()
        .zip(claimed_reg.and_then(lookup_region_centroid))
        .map(|(a, c)| evaluate_relativistic_rtt(a, &c, observed_rtt_ms));

    let att_bytes = canonical_rtt_attestation_bytes(&attestation);

    let hmac_signature = match state.cfg.witness_secret {
        Some(ref sec) => Some(hmac_sha256_hex(sec, &att_bytes).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"detail": e.to_string()})),
            )
        })?),
        None => None,
    };
    let hybrid_signature = state
        .cfg
        .hybrid_keypair
        .as_ref()
        .map(|kp| kp.sign_hybrid(&att_bytes, CTX_WITNESS_V1));
    let hybrid_public_key = state.cfg.hybrid_keypair.as_ref().map(|kp| kp.public_key());

    Ok(Json(json!({
        "attestation": attestation,
        "verdict": verdict,
        "signature": hmac_signature,
        "hybrid_signature": hybrid_signature,
        "hybrid_public_key": hybrid_public_key,
    })))
}

/// Build the Axum router for the regional egress witness service (uses `ConnectInfo` fallback safely).
pub fn witness_router(cfg: WitnessConfig) -> Router {
    let state = WitnessState::new(cfg);
    Router::new()
        .route("/health", get(witness_health))
        .route("/witness", post(issue_witness))
        .route("/rtt-challenge/init", post(rtt_challenge_init))
        .route("/rtt-challenge/complete", post(rtt_challenge_complete))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rtt_challenge_cache_returns_429_instead_of_evicting_active() {
        let mut cache = RttChallengeCache::default();
        for i in 0..MAX_RTT_CHALLENGES {
            let res = cache.insert(
                format!("nonce-{i}"),
                RttChallengeEntry {
                    uid: i as u64,
                    hotkey: format!("hk-{i}"),
                    observed_ip: "198.51.100.1".to_string(),
                    claimed_region: Some("APAC-ID".to_string()),
                    issued_at: Instant::now(),
                },
            );
            assert!(res.is_ok());
        }
        // Saturated cache must return 429 and preserve existing active entry
        let err = cache.insert(
            "nonce-overflow".to_string(),
            RttChallengeEntry {
                uid: 99999,
                hotkey: "hk-overflow".to_string(),
                observed_ip: "198.51.100.2".to_string(),
                claimed_region: Some("APAC-ID".to_string()),
                issued_at: Instant::now(),
            },
        );
        assert_eq!(err, Err(StatusCode::TOO_MANY_REQUESTS));
        assert!(cache.take_valid("nonce-0").is_some());
        // Now 1 slot is free, next insert succeeds
        let ok = cache.insert(
            "nonce-after-free".to_string(),
            RttChallengeEntry {
                uid: 100000,
                hotkey: "hk-after".to_string(),
                observed_ip: "198.51.100.3".to_string(),
                claimed_region: Some("APAC-ID".to_string()),
                issued_at: Instant::now(),
            },
        );
        assert!(ok.is_ok());
    }

    #[test]
    fn test_verify_rtt_attestation_blocks_hybrid_downgrade_to_hmac() {
        let kp = HybridKeypair::from_seed([0x44u8; 32]);
        let pk = kp.public_key();
        let secret = b"witness-hmac-secret";
        let att = RttAttestation {
            anchor_id: "anchor-apac-sg".to_string(),
            miner_uid: 1,
            hotkey: Some(kp.ed25519_hotkey()),
            nonce: "nonce-1".to_string(),
            observed_rtt_ms: 24.0,
            measured_at_ms: Utc::now().timestamp_millis(),
            observed_ip: Some("203.0.113.10".to_string()),
        };
        let msg = canonical_rtt_attestation_bytes(&att);
        let hmac_sig = hmac_sha256_hex(secret, &msg).unwrap();
        let hybrid_sig = kp.sign_hybrid(&msg, CTX_WITNESS_V1);

        assert!(verify_rtt_attestation(
            &att,
            Some(&hmac_sig),
            Some(&hybrid_sig),
            Some(secret),
            Some(&pk),
        ));
        // Stripping hybrid_signature when witness_hybrid_pk is configured MUST fail even with valid HMAC
        assert!(!verify_rtt_attestation(
            &att,
            Some(&hmac_sig),
            None,
            Some(secret),
            Some(&pk),
        ));
    }
}
