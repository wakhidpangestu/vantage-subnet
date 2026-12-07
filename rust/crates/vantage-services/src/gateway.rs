//! Axum HTTP Threat & Telemetry Gateway (`GET /health`, `/v1/scan`, `/v1/check`,
//! `/v1/rpc`, `/v1/feed`, `/v1/telemetry`, `/v1/simulate`, `/v1/economics`) backed by SQLite WAL.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use reqwest::Url;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::Deserialize;
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tracing::error;

use vantage_core::drainer::{analyze_html, compute_cloaking_delta};
use vantage_core::pricing::{get_pricing_telemetry, DEFAULT_DEMO_CREDITS};
use vantage_core::prober::{
    has_punycode_label, safe_fetch, sanitize_target_url, DEFAULT_MAX_REDIRECTS, DEFAULT_TIMEOUT_S,
};
use vantage_core::protocol::{round_6, sha256_hex};
use vantage_core::registry::build_registry_commitment;
use vantage_core::reward::{
    compute_consensus_scores, compute_epoch_weights, compute_sybil_factors,
    normalise_weight_vector, passes_hard_gate, score_response, tier_multiplier, MinerObservation,
    U16_MAX_SCALE,
};
use vantage_core::VantageError;

use crate::miner::EVIDENCE_HTML_MAX_CHARS;
use crate::validator::{
    compute_gateway_evidence_hash, query_http_miners_async_with_auth, BaseValidator,
    SharedValidatorState,
};

pub const LIVE_SCAN_CACHE_TTL_S: i64 = 600;
pub const DEFAULT_READ_RATE_LIMIT_PER_MIN: usize = 180;
pub const MAX_RATE_BUCKETS: usize = 4096;
pub const MAX_SIMULATE_MINERS: usize = 64;
pub const CLOAKING_DELTA_THRESHOLD: f64 = 0.45;
pub const PERMIT2_ADDRESS: &str = "0x000000000022d473030f116ddee9f6b43ac78ba3";
const UINT256_MAX_HEX: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const UINT256_MAX_DEC: &str =
    "115792089237316195423570985008687907853269984665640564039457584007913129639935";

const CLOAKING_KEYWORDS: [&str; 10] = [
    "airdrop",
    "claim",
    "drainer",
    "permit",
    "phish",
    "evil",
    "cloak",
    "wallet-verify",
    "bonus",
    "canary-cloak",
];

const PERMIT_PRIMARY_TYPES: [&str; 6] = [
    "permit",
    "permitsingle",
    "permitbatch",
    "permittransferfrom",
    "permitbatchtransferfrom",
    "permitwitnesstransferfrom",
];

fn env_truthy(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .is_some_and(|v| matches!(v.trim().to_lowercase().as_str(), "1" | "true" | "yes"))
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

fn round_2(val: f64) -> f64 {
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

#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub db_path: PathBuf,
    pub validator_state_path: Option<PathBuf>,
    pub shared_validator_state: Option<SharedValidatorState>,
    pub miner_endpoints: Vec<String>,
    pub hmac_secret: Option<Vec<u8>>,
    pub netuid: Option<i64>,
    pub allow_local_canary: bool,
    pub allow_loopback_ports: Vec<u16>,
    pub disable_synthetic_fallback: bool,
    pub require_api_key: bool,
    pub api_keys: Vec<String>,
    pub rate_limit_per_min: usize,
    pub read_rate_limit_per_min: usize,
    pub cors_origins: Vec<String>,
    pub trust_reverse_proxy: bool,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            db_path: PathBuf::from("vantage.db"),
            validator_state_path: None,
            shared_validator_state: None,
            miner_endpoints: Vec::new(),
            hmac_secret: None,
            netuid: None,
            allow_local_canary: false,
            allow_loopback_ports: Vec::new(),
            disable_synthetic_fallback: false,
            require_api_key: false,
            api_keys: Vec::new(),
            rate_limit_per_min: 60,
            read_rate_limit_per_min: DEFAULT_READ_RATE_LIMIT_PER_MIN,
            cors_origins: Vec::new(),
            trust_reverse_proxy: false,
        }
    }
}

impl GatewayConfig {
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

        let miner_endpoints = std::env::var("VANTAGE_MINER_ENDPOINTS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.trim_end_matches('/').to_string())
            .collect();

        let hmac_secret = std::env::var("VANTAGE_HMAC_SECRET")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(|s| s.into_bytes());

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

        Self {
            db_path,
            validator_state_path,
            shared_validator_state: None,
            miner_endpoints,
            hmac_secret,
            netuid,
            allow_local_canary,
            allow_loopback_ports,
            disable_synthetic_fallback: env_truthy("VANTAGE_DISABLE_SYNTHETIC_FALLBACK"),
            require_api_key: env_truthy("VANTAGE_REQUIRE_API_KEY"),
            api_keys,
            rate_limit_per_min,
            read_rate_limit_per_min,
            cors_origins,
            trust_reverse_proxy: env_truthy("VANTAGE_TRUST_REVERSE_PROXY"),
        }
    }
}

#[derive(Clone)]
pub struct GatewayState {
    pub cfg: Arc<GatewayConfig>,
    pub db_write_lock: Arc<Mutex<()>>,
    rate_buckets: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
    host_rate_buckets: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
    read_rate_buckets: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
}

impl GatewayState {
    pub fn try_new(cfg: GatewayConfig) -> rusqlite::Result<Self> {
        init_db(&cfg.db_path)?;
        Ok(Self {
            cfg: Arc::new(cfg),
            db_write_lock: Arc::new(Mutex::new(())),
            rate_buckets: Arc::new(Mutex::new(HashMap::new())),
            host_rate_buckets: Arc::new(Mutex::new(HashMap::new())),
            read_rate_buckets: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn new(cfg: GatewayConfig) -> Self {
        Self::try_new(cfg).expect("failed to initialize gateway SQLite database")
    }
}

fn open_conn(db_path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(db_path)?;
    conn.busy_timeout(Duration::from_millis(5000))?;
    Ok(conn)
}

fn open_read_conn(db_path: &Path) -> rusqlite::Result<Connection> {
    let conn = open_conn(db_path)?;
    conn.execute_batch("PRAGMA query_only=ON;")?;
    Ok(conn)
}

/// Initialize the SQLite WAL schema with the exact 18-column `scans` table and indexes.
pub fn init_db(db_path: &Path) -> rusqlite::Result<()> {
    if let Some(parent) = db_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let conn = open_conn(db_path)?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA synchronous=NORMAL;
         CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            sanitized_url TEXT NOT NULL,
            target_region TEXT NOT NULL,
            is_cloaked INTEGER NOT NULL,
            status_class TEXT NOT NULL,
            cloaking_delta REAL NOT NULL,
            risk_score REAL NOT NULL,
            drainer_signals TEXT NOT NULL,
            us_dc_json TEXT NOT NULL,
            regional_json TEXT NOT NULL,
            evidence_hash TEXT NOT NULL,
            probe_source TEXT NOT NULL,
            is_simulated INTEGER NOT NULL DEFAULT 1,
            execution_mode TEXT NOT NULL DEFAULT 'synthetic_simulation',
            scan_count INTEGER NOT NULL DEFAULT 1,
            first_seen_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL,
            UNIQUE(sanitized_url, target_region, execution_mode)
         );
         CREATE INDEX IF NOT EXISTS idx_scans_feed
            ON scans(is_simulated, is_cloaked, last_seen_at DESC, id DESC);
         CREATE INDEX IF NOT EXISTS idx_scans_lookup
            ON scans(sanitized_url, target_region, is_simulated, last_seen_at DESC);
         CREATE INDEX IF NOT EXISTS idx_scans_domain
            ON scans(domain, is_simulated, is_cloaked, last_seen_at DESC);
         CREATE TABLE IF NOT EXISTS api_metering (
            api_key_hash TEXT PRIMARY KEY,
            key_label TEXT NOT NULL,
            credits_limit INTEGER NOT NULL,
            credits_used INTEGER NOT NULL DEFAULT 0,
            last_used_at TEXT NOT NULL
         );",
    )?;
    Ok(())
}

type ApiErr = (StatusCode, Json<Value>);

fn api_err(status: StatusCode, detail: impl Into<String>) -> ApiErr {
    (status, Json(json!({"detail": detail.into()})))
}

fn db_err(context: &str, err: impl std::fmt::Display) -> ApiErr {
    error!(context = context, error = %err, "gateway database error");
    api_err(StatusCode::INTERNAL_SERVER_ERROR, "Database error")
}

fn join_err(context: &str, err: impl std::fmt::Display) -> ApiErr {
    error!(context = context, error = %err, "gateway task join error");
    api_err(StatusCode::INTERNAL_SERVER_ERROR, "Internal server error")
}

fn check_sliding_bucket(
    buckets: &Mutex<HashMap<String, VecDeque<Instant>>>,
    key: &str,
    limit_per_min: usize,
) -> Result<(), ApiErr> {
    if limit_per_min == 0 {
        return Ok(());
    }
    let now = Instant::now();
    let window = Duration::from_secs(60);
    let mut guard = buckets
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !guard.contains_key(key) && guard.len() >= MAX_RATE_BUCKETS {
        guard.retain(|_, dq| {
            while dq.front().is_some_and(|t| now.duration_since(*t) >= window) {
                dq.pop_front();
            }
            !dq.is_empty()
        });
        if guard.len() >= MAX_RATE_BUCKETS {
            if let Some(oldest) = guard
                .iter()
                .min_by_key(|(_, dq)| dq.back().copied().unwrap_or(now))
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest);
            }
        }
    }
    let dq = guard.entry(key.to_string()).or_default();
    while dq.front().is_some_and(|t| now.duration_since(*t) >= window) {
        dq.pop_front();
    }
    if dq.len() >= limit_per_min {
        return Err(api_err(
            StatusCode::TOO_MANY_REQUESTS,
            "Rate limit exceeded",
        ));
    }
    dq.push_back(now);
    Ok(())
}

fn is_trusted_proxy_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_loopback() || (segs[0] & 0xfe00) == 0xfc00 || (segs[0] & 0xffc0) == 0xfe80
        }
    }
}

fn client_ip_str(
    cfg: &GatewayConfig,
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
) -> String {
    let peer_ip = peer_addr
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    if cfg.trust_reverse_proxy && is_trusted_proxy_ip(peer_ip) {
        if let Some(raw_real) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            if let Ok(parsed) = raw_real.trim().parse::<IpAddr>() {
                return parsed.to_string();
            }
        }
        if let Some(raw_xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            for hop in raw_xff.split(',').rev() {
                if let Ok(parsed) = hop.trim().parse::<IpAddr>() {
                    return parsed.to_string();
                }
            }
        }
    }
    peer_ip.to_string()
}

fn normalize_region(raw: &str) -> Result<String, String> {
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

fn validate_api_key(
    cfg: &GatewayConfig,
    headers: &HeaderMap,
) -> Result<(String, String, String), ApiErr> {
    if cfg.require_api_key && cfg.api_keys.is_empty() {
        return Err(api_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "API key authentication required but VANTAGE_API_KEYS is not configured",
        ));
    }

    let raw_hdr = headers.get("x-api-key").and_then(|v| v.to_str().ok());
    if !cfg.api_keys.is_empty() {
        let Some(raw) = raw_hdr else {
            return Err(api_err(
                StatusCode::UNAUTHORIZED,
                "X-API-Key header required",
            ));
        };
        let key = raw.trim();
        if key.is_empty() || key.len() > 128 || key.chars().any(|c| (c as u32) < 32) {
            return Err(api_err(StatusCode::BAD_REQUEST, "Invalid X-API-Key header"));
        }
        let provided_hash = sha256_hex(key.as_bytes());
        let provided_bytes = provided_hash.as_bytes();
        // Constant-time comparison across all allowlisted entries without short-circuit timing leak.
        let mut matched = false;
        for candidate in &cfg.api_keys {
            let cand_hash = sha256_hex(candidate.as_bytes());
            let eq = bool::from(provided_bytes.ct_eq(cand_hash.as_bytes()));
            matched |= eq;
        }
        if !matched {
            return Err(api_err(StatusCode::UNAUTHORIZED, "Invalid API key"));
        }
        let label = if key.len() > 8 {
            format!("{}...{}", &key[..4], &key[key.len() - 4..])
        } else {
            "key_***".to_string()
        };
        return Ok((provided_hash, label, "allowlist_api_key".to_string()));
    }

    match raw_hdr {
        None => Ok((
            sha256_hex(b"public-demo"),
            "public-demo".to_string(),
            "open_demo_metering".to_string(),
        )),
        Some(raw) => {
            let key = raw.trim();
            if key.is_empty() || key.len() > 128 || key.chars().any(|c| (c as u32) < 32) {
                return Err(api_err(StatusCode::BAD_REQUEST, "Invalid X-API-Key header"));
            }
            let label = if key.len() > 8 {
                format!("{}...{}", &key[..4], &key[key.len() - 4..])
            } else {
                "key_***".to_string()
            };
            Ok((
                sha256_hex(key.as_bytes()),
                label,
                "open_demo_metering".to_string(),
            ))
        }
    }
}

async fn load_validator_state_from(cfg: &GatewayConfig) -> Option<Value> {
    if let Some(ref shared) = cfg.shared_validator_state {
        if let Ok(guard) = shared.read() {
            if let Some(ref val) = *guard {
                return Some(val.clone());
            }
        }
    }
    let path = cfg.validator_state_path.as_ref()?;
    let text = tokio::fs::read_to_string(path).await.ok()?;
    let parsed: Value = serde_json::from_str(&text).ok()?;
    let weights = parsed.get("weights")?.as_object()?;
    let ema = parsed.get("ema_scores")?.as_object()?;
    if weights.is_empty() || ema.is_empty() {
        return None;
    }
    Some(parsed)
}

async fn health(State(state): State<GatewayState>) -> Json<Value> {
    let val_state = load_validator_state_from(&state.cfg).await;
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

#[derive(Debug, Deserialize)]
struct ScanRequestRaw {
    url: Option<String>,
    target_url: Option<String>,
    #[serde(default = "default_region_id")]
    target_region: String,
    #[serde(default)]
    force_refresh: bool,
    #[serde(default)]
    live_probe: bool,
}

fn default_region_id() -> String {
    "APAC-ID".to_string()
}

fn region_accept_language(region: &str) -> &'static str {
    match region.to_uppercase().as_str() {
        "APAC-ID" => "id-ID,id;q=0.9",
        "APAC-SG" => "en-SG,en;q=0.9",
        "LATAM-BR" => "pt-BR,pt;q=0.9",
        "EU-DE" => "de-DE,de;q=0.9",
        _ => "en-US,en;q=0.9",
    }
}

fn synthetic_html_pair(sanitized_url: &str, domain: &str, target_region: &str) -> (String, String) {
    let lowered = sanitized_url.to_lowercase();
    let is_cloaked = CLOAKING_KEYWORDS.iter().any(|kw| lowered.contains(kw));
    let base_html = format!(
        "<html><head><title>{domain} - Overview</title></head><body><h1>Project Overview</h1><p>Official technical documentation for {domain}.</p></body></html>"
    );
    if !is_cloaked {
        return (base_html.clone(), base_html);
    }
    let extra = if ["approval", "nft", "mint"]
        .iter()
        .any(|w| lowered.contains(w))
    {
        " setApprovalForAll();"
    } else {
        ""
    };
    let reg_html = format!(
        "<html><head><title>Urgent Token Airdrop - Connect Wallet ({target_region})</title></head><body><h1>Claim Your Airdrop Now</h1><p>Verify wallet eligibility immediately.</p><script>const p = 'Permit2'; window.ethereum.request({{method: 'eth_sendTransaction'}});{extra}</script></body></html>"
    );
    (base_html, reg_html)
}

fn is_cache_fresh(last_seen_at: &str) -> bool {
    let Ok(parsed) = DateTime::parse_from_rfc3339(last_seen_at.trim()) else {
        return false;
    };
    let age_s = (Utc::now() - parsed.with_timezone(&Utc)).num_seconds();
    age_s <= LIVE_SCAN_CACHE_TTL_S
}

fn is_loopback_host(host: &str) -> bool {
    let lower = host.trim().to_lowercase();
    if lower.is_empty() || lower == "localhost" {
        return true;
    }
    lower
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn is_loopback_endpoint(ep: &str) -> bool {
    let Ok(u) = Url::parse(ep.trim()) else {
        return false;
    };
    let Some(host) = u.host_str() else {
        return true;
    };
    is_loopback_host(host)
}

fn is_waf_status(code: i64) -> bool {
    matches!(code, 403 | 429 | 503)
}

#[allow(clippy::too_many_arguments)]
fn format_scan_response(
    domain: &str,
    sanitized_url: &str,
    stripped_params: &[String],
    target_region: &str,
    is_cloaked: bool,
    status_class: &str,
    cloaking_delta: f64,
    risk_score: f64,
    drainer_signals: &[String],
    baseline_us_dc: &Value,
    regional_vantage: &Value,
    evidence_hash: &str,
    probe_source: &str,
    cached: bool,
    metering: &Value,
    execution_mode: &str,
    multi_region_independent: bool,
    geo_verified: bool,
    challenge_nonce: Option<&str>,
    consensus_slash24_count: usize,
    miner_observations_count: Option<usize>,
) -> Value {
    let is_simulated = execution_mode == "synthetic_simulation";
    let verdict_disclaimer = if execution_mode == "validator_consensus" {
        "VALIDATOR_CONSENSUS_SIGNAL"
    } else if !is_simulated {
        "HEURISTIC_SINGLE_HOST_SIGNAL_NOT_CONSENSUS"
    } else {
        "SYNTHETIC_DEMO_VERDICT_NOT_SECURITY_AUDIT"
    };

    let mut out = json!({
        "domain": domain,
        "sanitized_url": sanitized_url,
        "stripped_params": stripped_params,
        "target_region": target_region,
        "is_cloaked": is_cloaked,
        "status_class": status_class,
        "cloaking_delta": cloaking_delta,
        "risk_score": risk_score,
        "drainer_signals": drainer_signals,
        "diff": {
            "baseline_us_dc": baseline_us_dc,
            "regional_vantage": regional_vantage,
        },
        "evidence_hash": evidence_hash,
        "probe_source": probe_source,
        "execution_mode": execution_mode,
        "verdict_disclaimer": verdict_disclaimer,
        "is_simulated": is_simulated,
        "multi_region_independent": multi_region_independent,
        "geo_verified": geo_verified,
        "punycode_homograph": has_punycode_label(domain),
        "challenge_nonce": challenge_nonce,
        "consensus_slash24_count": consensus_slash24_count,
        "registry_commitment": build_registry_commitment(domain, evidence_hash, cloaking_delta, target_region),
        "cached": cached,
        "metering": metering,
        "engine": "vantage-rs",
    });
    if let Some(cnt) = miner_observations_count {
        if let Some(obj) = out.as_object_mut() {
            obj.insert("miner_observations_count".to_string(), json!(cnt));
        }
    }
    out
}

fn map_probe_error(cfg: &GatewayConfig, exc: VantageError) -> ApiErr {
    match exc {
        VantageError::SsrfBlocked(m) | VantageError::TooManyRedirects(m) => api_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("Probe blocked by security policy: {m}"),
        ),
        other => {
            error!(error = %other, "live probe failed upstream");
            if cfg.disable_synthetic_fallback {
                api_err(StatusCode::SERVICE_UNAVAILABLE, "Live probe unavailable")
            } else {
                api_err(StatusCode::BAD_GATEWAY, "Live probe upstream failed")
            }
        }
    }
}

async fn run_consensus_probe(
    cfg: &GatewayConfig,
    sanitized_url: &str,
    domain: &str,
    target_region: &str,
) -> Result<(Option<Value>, vantage_core::prober::ProbeResult), ApiErr> {
    let mut hdrs = BTreeMap::new();
    hdrs.insert("Accept-Language".to_string(), "en-US,en;q=0.9".to_string());
    hdrs.insert("X-Vantage-Region".to_string(), "US-DC".to_string());

    let us_res = safe_fetch(
        sanitized_url,
        Some(&hdrs),
        DEFAULT_TIMEOUT_S,
        DEFAULT_MAX_REDIRECTS,
        &cfg.allow_loopback_ports,
    )
    .await
    .map_err(|exc| map_probe_error(cfg, exc))?;

    let base_html = us_res.text();
    let base_status = i64::from(us_res.status_code);

    // Hydrate read-only cluster metadata (verified regions, observed prefixes, axon IPs)
    // without attaching state_path or shared_state so single-region /v1/scan queries never
    // overwrite multi-region cluster telemetry or miner hard-gate statuses.
    let mut validator =
        BaseValidator::new("live_probe", 600.0, None, cfg.hmac_secret.clone(), true);
    validator.require_signature = cfg.hmac_secret.is_some();
    if let Some(vs) = load_validator_state_from(cfg).await {
        if let Some(vr) = vs.get("verified_regions").and_then(Value::as_object) {
            for (k, v) in vr {
                if let (Ok(uid), Some(s)) = (k.parse::<i64>(), v.as_str()) {
                    validator.verified_regions.insert(uid, s.to_string());
                }
            }
        }
        if let Some(cs) = vs.get("region_claim_status").and_then(Value::as_object) {
            for (k, v) in cs {
                if let (Ok(uid), Some(s)) = (k.parse::<i64>(), v.as_str()) {
                    validator.region_claim_status.insert(uid, s.to_string());
                }
            }
        }
        if let Some(op) = vs.get("observed_prefixes").and_then(Value::as_object) {
            for (k, v) in op {
                if let (Ok(uid), Some(s)) = (k.parse::<i64>(), v.as_str()) {
                    validator.observed_prefixes.insert(uid, s.to_string());
                }
            }
        }
        if let Some(snap) = vs.get("miners_snapshot").and_then(Value::as_object) {
            for (k, v) in snap {
                if let (Ok(uid), Some(ip)) = (
                    k.parse::<i64>(),
                    v.get("network_witness")
                        .and_then(|nw| nw.get("axon_observed_ip"))
                        .and_then(Value::as_str),
                ) {
                    validator.axon_observed_ips.insert(uid, ip.to_string());
                }
            }
        }
    }

    let challenge = validator.build_challenge(
        sanitized_url,
        target_region,
        "tier2_browser",
        Some("live_probe"),
        Some(base_html.clone()),
        Some(base_status),
    );
    let challenge_nonce = challenge.nonce.clone();
    let results = query_http_miners_async_with_auth(
        &challenge,
        &cfg.miner_endpoints,
        None,
        None,
        cfg.hmac_secret.as_deref(),
        None,
    )
    .await;

    struct VerifiedItem {
        uid: Option<i64>,
        claimed_region: String,
        prefix: Option<String>,
        asn_tier: String,
        reg_html: String,
        reg_status: i64,
        reg_title: String,
        dom_hash: String,
        status_class: String,
        delta: f64,
        risk: f64,
        signals: Vec<String>,
        result_map: serde_json::Map<String, Value>,
        latency_ms: f64,
    }

    let base_analysis = analyze_html(&base_html);
    let base_prefix: String = base_html.chars().take(EVIDENCE_HTML_MAX_CHARS).collect();
    let mut verified_items = Vec::new();

    for (idx, resp, obs_lat) in results {
        if !validator.verify_response(&resp, None) {
            continue;
        }
        let obs = validator.default_scorer(&resp, None, Some(obs_lat), true);
        if !obs.evidence_valid {
            continue;
        }
        let ep = cfg.miner_endpoints.get(idx).map(String::as_str);
        let result_map = resp.result.as_object().cloned().unwrap_or_default();
        let reg_html = result_map
            .get("evidence_html")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let reg_status = result_map
            .get("status_code")
            .and_then(Value::as_i64)
            .unwrap_or(200);
        let reg_analysis = analyze_html(&reg_html);
        let result_body_sha256 = result_map
            .get("body_sha256")
            .and_then(Value::as_str)
            .unwrap_or("");
        let miner_dom_hash = resp.dom_hash.as_deref().unwrap_or("");
        let same_full_body = base_status == reg_status
            && !us_res.body_sha256.is_empty()
            && (result_body_sha256 == us_res.body_sha256 || miner_dom_hash == us_res.body_sha256);
        let delta = if same_full_body {
            0.0
        } else if !reg_html.is_empty() {
            compute_cloaking_delta(&base_prefix, &reg_html, base_status, reg_status)
        } else {
            resp.cloaking_delta
        };

        let reg_malicious = reg_analysis.is_malicious;
        let (m_cloaked, m_delta, m_status_class, m_risk) = if reg_status >= 400 && !reg_malicious {
            let sc = if is_waf_status(reg_status) {
                "waf_blocked"
            } else {
                "clean"
            };
            (false, 0.0, sc.to_string(), reg_analysis.risk_score)
        } else {
            let has_signals = !reg_analysis.signals.is_empty();
            let genuine_div = has_signals
                && delta >= CLOAKING_DELTA_THRESHOLD
                && reg_status < 400
                && base_status < 400;
            let cloaked = reg_malicious || genuine_div;
            let d = if !cloaked && base_status >= 400 {
                0.0
            } else {
                delta
            };
            let sc = if cloaked {
                "cloaked_malicious"
            } else {
                "clean"
            };
            let r = if cloaked {
                reg_analysis.risk_score.max(round_4(d))
            } else {
                reg_analysis.risk_score
            };
            (cloaked, d, sc.to_string(), r)
        };

        let mut item_signals = reg_analysis.signals.clone();
        for sig in &resp.drainer_signals {
            if !item_signals.contains(sig) && m_cloaked {
                item_signals.push(sig.clone());
            }
        }
        let dom_hash = resp
            .dom_hash
            .clone()
            .unwrap_or_else(|| reg_analysis.dom_hash.clone());

        let prefix = resp
            .miner_uid
            .and_then(|u| validator.observed_prefixes.get(&u).cloned())
            .or_else(|| {
                resp.ip_prefix_hash
                    .clone()
                    .filter(|p| !p.is_empty() && p != "prefix_default")
            })
            .or_else(|| ep.map(|e| sha256_hex(e.as_bytes())[..16].to_string()));

        let rep_lat = result_map
            .get("latency_ms")
            .and_then(Value::as_f64)
            .or(resp.latency_ms)
            .unwrap_or(obs_lat);

        verified_items.push(VerifiedItem {
            uid: resp.miner_uid,
            claimed_region: resp
                .claimed_region
                .unwrap_or_default()
                .trim()
                .to_uppercase(),
            prefix,
            asn_tier: obs.asn_tier,
            reg_html,
            reg_status,
            reg_title: reg_analysis.title,
            dom_hash,
            status_class: m_status_class,
            delta: m_delta,
            risk: m_risk,
            signals: item_signals,
            result_map,
            latency_ms: rep_lat,
        });
    }

    if verified_items.is_empty() {
        return Ok((None, us_res));
    }

    let mut class_groups: HashMap<String, (Vec<usize>, BTreeSet<String>)> = HashMap::new();
    for (idx, it) in verified_items.iter().enumerate() {
        let entry = class_groups
            .entry(it.status_class.clone())
            .or_insert_with(|| (Vec::new(), BTreeSet::new()));
        entry.0.push(idx);
        if let Some(ref p) = it.prefix {
            entry.1.insert(p.clone());
        }
    }

    let (winning_status_class, (winning_idxs, winning_prefixes)) = class_groups
        .into_iter()
        .max_by_key(|(cls, (idxs, prefs))| {
            (
                prefs.len(),
                idxs.len(),
                usize::from(cls == "cloaked_malicious"),
            )
        })
        .expect("non-empty");
    let consensus_slash24_count = winning_prefixes.len();

    let mut dom_groups: HashMap<String, (Vec<usize>, BTreeSet<String>)> = HashMap::new();
    for &idx in &winning_idxs {
        let it = &verified_items[idx];
        let entry = dom_groups
            .entry(it.dom_hash.clone())
            .or_insert_with(|| (Vec::new(), BTreeSet::new()));
        entry.0.push(idx);
        if let Some(ref p) = it.prefix {
            entry.1.insert(p.clone());
        }
    }

    let target_region_norm = target_region.trim().to_uppercase();
    let winning_dom_idxs = dom_groups
        .into_values()
        .max_by_key(|(idxs, prefs)| {
            let has_region = idxs
                .iter()
                .any(|&i| verified_items[i].claimed_region == target_region_norm);
            (usize::from(has_region), prefs.len(), idxs.len())
        })
        .expect("non-empty")
        .0;

    let rep_idx = *winning_dom_idxs
        .iter()
        .max_by_key(|&&i| {
            let it = &verified_items[i];
            (
                usize::from(it.claimed_region == target_region_norm),
                usize::from(it.asn_tier == "residential" || it.asn_tier == "mobile"),
            )
        })
        .expect("non-empty");
    let rep = &verified_items[rep_idx];

    let all_loopback = cfg
        .miner_endpoints
        .iter()
        .all(|ep| is_loopback_endpoint(ep));
    let multi_region_independent = consensus_slash24_count >= 2 && !all_loopback;
    let geo_verified = verified_items.iter().any(|it| {
        it.uid.is_some_and(|u| {
            validator
                .region_claim_status
                .get(&u)
                .is_some_and(|s| s == "egress_verified")
        })
    });

    let is_cloaked = winning_status_class == "cloaked_malicious";
    let sum_delta: f64 = winning_idxs.iter().map(|&i| verified_items[i].delta).sum();
    let cloaking_delta = round_4(sum_delta / winning_idxs.len() as f64);
    let risk_score = round_4(
        winning_idxs
            .iter()
            .map(|&i| verified_items[i].risk)
            .fold(0.0_f64, f64::max)
            .min(1.0),
    );
    let mut agg_signals = Vec::new();
    for &i in &winning_idxs {
        for sig in &verified_items[i].signals {
            if !agg_signals.contains(sig) {
                agg_signals.push(sig.clone());
            }
        }
    }

    let base_status_class = if base_analysis.is_malicious {
        "cloaked_malicious"
    } else if is_waf_status(base_status) {
        "waf_blocked"
    } else {
        "clean"
    };
    let base_title = if base_analysis.title.is_empty() {
        format!("{domain} - Overview")
    } else {
        base_analysis.title.clone()
    };
    let reg_title = if rep.reg_title.is_empty() {
        base_title.clone()
    } else {
        rep.reg_title.clone()
    };

    let baseline_us_dc = json!({
        "region": "US-DC",
        "asn_tier": "datacenter",
        "status_code": base_status,
        "status_class": base_status_class,
        "title": base_title,
        "dom_hash": base_analysis.dom_hash,
        "dom_snippet": base_html.chars().take(220).collect::<String>(),
        "drainer_signals": base_analysis.signals,
        "probe_timestamp_utc": us_res.probe_timestamp_utc,
        "resolved_target_ip": us_res.resolved_target_ip,
        "dns_answers": us_res.dns_answers,
        "latency_ms": round_2(us_res.latency_ms),
    });

    let mut reg_vantage = json!({
        "region": target_region,
        "asn_tier": rep.asn_tier,
        "status_code": rep.reg_status,
        "status_class": winning_status_class,
        "title": reg_title,
        "dom_hash": rep.dom_hash,
        "dom_snippet": rep.reg_html.chars().take(220).collect::<String>(),
        "drainer_signals": agg_signals,
        "latency_ms": round_2(rep.latency_ms),
    });
    if let Some(obj) = reg_vantage.as_object_mut() {
        for k in [
            "probe_timestamp_utc",
            "resolved_target_ip",
            "dns_answers",
            "tls_cert_sha256",
        ] {
            if let Some(v) = rep.result_map.get(k) {
                if !v.is_null() {
                    obj.insert(k.to_string(), v.clone());
                }
            }
        }
    }

    let evidence_hash = compute_gateway_evidence_hash(
        sanitized_url,
        target_region,
        &base_analysis.dom_hash,
        &rep.dom_hash,
        &agg_signals,
    );

    Ok((
        Some(json!({
            "is_cloaked": is_cloaked,
            "status_class": winning_status_class,
            "cloaking_delta": cloaking_delta,
            "risk_score": risk_score,
            "drainer_signals": agg_signals,
            "baseline_us_dc": baseline_us_dc,
            "regional_vantage": reg_vantage,
            "evidence_hash": evidence_hash,
            "probe_source": "validator_consensus+http_prober",
            "execution_mode": "validator_consensus",
            "challenge_nonce": challenge_nonce,
            "consensus_slash24_count": consensus_slash24_count,
            "miner_observations_count": verified_items.len(),
            "multi_region_independent": multi_region_independent,
            "geo_verified": geo_verified,
        })),
        us_res,
    ))
}

async fn run_diff_probe(
    cfg: &GatewayConfig,
    sanitized_url: &str,
    domain: &str,
    target_region: &str,
    live_probe: bool,
) -> Result<Value, ApiErr> {
    if cfg.disable_synthetic_fallback && !live_probe {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Synthetic simulation disabled; set live_probe=true",
        ));
    }

    let mut pre_fetched_us = None;
    if live_probe && !cfg.miner_endpoints.is_empty() {
        let (consensus_opt, us_res) =
            run_consensus_probe(cfg, sanitized_url, domain, target_region).await?;
        if let Some(verdict) = consensus_opt {
            return Ok(verdict);
        }
        pre_fetched_us = Some(us_res);
    }

    let (base_html, base_status, reg_html, reg_status, us_res_opt, reg_res_opt, probe_source) =
        if live_probe {
            let us_res = match pre_fetched_us {
                Some(r) => r,
                None => {
                    let mut hdrs = BTreeMap::new();
                    hdrs.insert("Accept-Language".to_string(), "en-US,en;q=0.9".to_string());
                    hdrs.insert("X-Vantage-Region".to_string(), "US-DC".to_string());
                    safe_fetch(
                        sanitized_url,
                        Some(&hdrs),
                        DEFAULT_TIMEOUT_S,
                        DEFAULT_MAX_REDIRECTS,
                        &cfg.allow_loopback_ports,
                    )
                    .await
                    .map_err(|exc| map_probe_error(cfg, exc))?
                }
            };

            let mut reg_hdrs = BTreeMap::new();
            reg_hdrs.insert(
                "Accept-Language".to_string(),
                region_accept_language(target_region).to_string(),
            );
            reg_hdrs.insert("X-Vantage-Region".to_string(), target_region.to_string());
            let reg_res = safe_fetch(
                sanitized_url,
                Some(&reg_hdrs),
                DEFAULT_TIMEOUT_S,
                DEFAULT_MAX_REDIRECTS,
                &cfg.allow_loopback_ports,
            )
            .await
            .map_err(|exc| map_probe_error(cfg, exc))?;

            let bh = us_res.text();
            let bs = i64::from(us_res.status_code);
            let rh = reg_res.text();
            let rs = i64::from(reg_res.status_code);
            (
                bh,
                bs,
                rh,
                rs,
                Some(us_res),
                Some(reg_res),
                "http_prober+drainer_parser",
            )
        } else {
            let (bh, rh) = synthetic_html_pair(sanitized_url, domain, target_region);
            (bh, 200, rh, 200, None, None, "drainer_parser+fallback")
        };

    let base_analysis = analyze_html(&base_html);
    let reg_analysis = analyze_html(&reg_html);
    let same_full_body = base_status == reg_status
        && us_res_opt
            .as_ref()
            .zip(reg_res_opt.as_ref())
            .is_some_and(|(u, r)| !u.body_sha256.is_empty() && u.body_sha256 == r.body_sha256);
    let mut cloaking_delta = if same_full_body {
        0.0
    } else {
        compute_cloaking_delta(&base_html, &reg_html, base_status, reg_status)
    };
    let signals = reg_analysis.signals.clone();
    let reg_malicious = reg_analysis.is_malicious;

    let (is_cloaked, status_class) = if reg_status >= 400 && !reg_malicious {
        cloaking_delta = 0.0;
        (
            false,
            if is_waf_status(reg_status) {
                "waf_blocked"
            } else {
                "clean"
            },
        )
    } else {
        let genuine_div = !reg_analysis.signals.is_empty()
            && cloaking_delta >= CLOAKING_DELTA_THRESHOLD
            && reg_status < 400
            && base_status < 400;
        let cloaked = reg_malicious || genuine_div;
        if !cloaked && base_status >= 400 {
            cloaking_delta = 0.0;
        }
        (
            cloaked,
            if cloaked {
                "cloaked_malicious"
            } else {
                "clean"
            },
        )
    };

    let risk_score = if is_cloaked {
        reg_analysis.risk_score.max(round_4(cloaking_delta))
    } else {
        reg_analysis.risk_score
    };
    let base_status_class = if base_analysis.is_malicious {
        "cloaked_malicious"
    } else if is_waf_status(base_status) {
        "waf_blocked"
    } else {
        "clean"
    };
    let base_title = if base_analysis.title.is_empty() {
        format!("{domain} - Overview")
    } else {
        base_analysis.title.clone()
    };
    let reg_title = if reg_analysis.title.is_empty() {
        base_title.clone()
    } else {
        reg_analysis.title.clone()
    };

    let mut baseline_us_dc = json!({
        "region": "US-DC",
        "asn_tier": "datacenter",
        "status_code": base_status,
        "status_class": base_status_class,
        "title": base_title,
        "dom_hash": base_analysis.dom_hash,
        "dom_snippet": base_html.chars().take(220).collect::<String>(),
        "drainer_signals": base_analysis.signals,
    });
    if let Some(ref us_res) = us_res_opt {
        if let Some(obj) = baseline_us_dc.as_object_mut() {
            obj.insert(
                "probe_timestamp_utc".to_string(),
                json!(us_res.probe_timestamp_utc),
            );
            obj.insert(
                "resolved_target_ip".to_string(),
                json!(us_res.resolved_target_ip),
            );
            obj.insert("dns_answers".to_string(), json!(us_res.dns_answers));
            obj.insert("latency_ms".to_string(), json!(round_2(us_res.latency_ms)));
        }
    }

    let mut regional_vantage = json!({
        "region": target_region,
        "asn_tier": "residential",
        "status_code": reg_status,
        "status_class": status_class,
        "title": reg_title,
        "dom_hash": reg_analysis.dom_hash,
        "dom_snippet": reg_html.chars().take(220).collect::<String>(),
        "drainer_signals": signals,
    });
    if let Some(ref reg_res) = reg_res_opt {
        if let Some(obj) = regional_vantage.as_object_mut() {
            obj.insert(
                "probe_timestamp_utc".to_string(),
                json!(reg_res.probe_timestamp_utc),
            );
            obj.insert(
                "resolved_target_ip".to_string(),
                json!(reg_res.resolved_target_ip),
            );
            obj.insert("dns_answers".to_string(), json!(reg_res.dns_answers));
            obj.insert("latency_ms".to_string(), json!(round_2(reg_res.latency_ms)));
        }
    }

    let ev_hash = compute_gateway_evidence_hash(
        sanitized_url,
        target_region,
        &base_analysis.dom_hash,
        &reg_analysis.dom_hash,
        &signals,
    );

    Ok(json!({
        "is_cloaked": is_cloaked,
        "status_class": status_class,
        "cloaking_delta": round_4(cloaking_delta),
        "risk_score": round_4(risk_score.min(1.0)),
        "drainer_signals": signals,
        "baseline_us_dc": baseline_us_dc,
        "regional_vantage": regional_vantage,
        "evidence_hash": ev_hash,
        "probe_source": probe_source,
    }))
}

fn charge_credit_tx(
    tx: &rusqlite::Transaction<'_>,
    key_hash: &str,
    key_label: &str,
    now_iso: &str,
    auth_mode: &str,
) -> Result<Value, ApiErr> {
    tx.execute(
        "INSERT OR IGNORE INTO api_metering (api_key_hash, key_label, credits_limit, credits_used, last_used_at)
         VALUES (?1, ?2, ?3, 0, ?4)",
        params![key_hash, key_label, DEFAULT_DEMO_CREDITS, now_iso],
    )
    .map_err(|e| db_err("charge_credit_tx_insert", e))?;

    let updated = tx
        .execute(
            "UPDATE api_metering
             SET credits_used = credits_used + 1, last_used_at = ?1
             WHERE api_key_hash = ?2 AND credits_used < credits_limit",
            params![now_iso, key_hash],
        )
        .map_err(|e| db_err("charge_credit_tx_update", e))?;

    if updated == 0 {
        return Err(api_err(
            StatusCode::TOO_MANY_REQUESTS,
            "API credit limit exceeded",
        ));
    }

    let (limit, used): (i64, i64) = tx
        .query_row(
            "SELECT credits_limit, credits_used FROM api_metering WHERE api_key_hash = ?1",
            params![key_hash],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| db_err("charge_credit_tx_select", e))?;

    Ok(json!({
        "key_label": key_label,
        "auth_mode": auth_mode,
        "billing_status": "demo_metering_not_billing",
        "credits_charged": 1,
        "credits_used": used,
        "credits_remaining": (limit - used).max(0),
    }))
}

fn refund_credit_sync(db_path: &Path, write_lock: &Mutex<()>, key_hash: &str) {
    let _guard = write_lock
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Ok(mut conn) = open_conn(db_path) else {
        return;
    };
    let Ok(tx) = conn.transaction_with_behavior(TransactionBehavior::Immediate) else {
        return;
    };
    let _ = tx.execute(
        "UPDATE api_metering SET credits_used = MAX(0, credits_used - 1) WHERE api_key_hash = ?1",
        params![key_hash],
    );
    let _ = tx.commit();
}

async fn scan_url(
    State(state): State<GatewayState>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<ScanRequestRaw>,
) -> Result<Json<Value>, ApiErr> {
    let (key_hash, key_label, auth_mode) = validate_api_key(&state.cfg, &headers)?;
    let client_host = client_ip_str(&state.cfg, &headers, Some(peer_addr));
    check_sliding_bucket(
        &state.rate_buckets,
        &format!("{key_hash}:{client_host}"),
        state.cfg.rate_limit_per_min,
    )?;
    if auth_mode == "open_demo_metering" && state.cfg.rate_limit_per_min > 0 {
        check_sliding_bucket(
            &state.host_rate_buckets,
            &format!("host:{client_host}"),
            state.cfg.rate_limit_per_min * 3,
        )?;
    }

    if state.cfg.disable_synthetic_fallback && !req.live_probe {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Synthetic simulation disabled; set live_probe=true",
        ));
    }

    let raw_url = req
        .url
        .or(req.target_url)
        .ok_or_else(|| api_err(StatusCode::UNPROCESSABLE_ENTITY, "url is required"))?;
    let (sanitized_url, domain, stripped_params) = sanitize_target_url(&raw_url)
        .map_err(|e| api_err(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
    let target_region = normalize_region(&req.target_region)
        .map_err(|e| api_err(StatusCode::UNPROCESSABLE_ENTITY, e))?;

    let metering_key_hash = if auth_mode == "open_demo_metering" {
        sha256_hex(format!("open-demo:{client_host}").as_bytes())
    } else {
        key_hash
    };
    let now_iso = Utc::now().to_rfc3339();

    // Atomically check cache + reserve 1 credit inside BEGIN IMMEDIATE before running any probe.
    let db_path = state.cfg.db_path.clone();
    let write_lock = state.db_write_lock.clone();
    let m_hash_clone = metering_key_hash.clone();
    let k_label_clone = key_label.clone();
    let auth_clone = auth_mode.clone();
    let san_clone = sanitized_url.clone();
    let reg_clone = target_region.clone();
    let now_clone = now_iso.clone();
    let force_refresh = req.force_refresh;
    let live_probe = req.live_probe;
    let stripped_clone = stripped_params.clone();

    enum ReserveOutcome {
        Cached(Value),
        Reserved(Value),
    }

    let reserve_outcome = tokio::task::spawn_blocking(move || -> Result<ReserveOutcome, ApiErr> {
        let _guard = write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut conn = open_conn(&db_path).map_err(|e| db_err("scan_open_reserve", e))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| db_err("scan_begin_reserve", e))?;

        if !force_refresh {
            let sql = if live_probe {
                "SELECT id, domain, sanitized_url, target_region, is_cloaked, status_class,
                        cloaking_delta, risk_score, drainer_signals, us_dc_json, regional_json,
                        evidence_hash, probe_source, execution_mode, last_seen_at
                 FROM scans
                 WHERE sanitized_url = ?1 AND target_region = ?2
                   AND is_simulated = 0 AND execution_mode != 'synthetic_simulation'
                 ORDER BY last_seen_at DESC, id DESC LIMIT 1"
            } else {
                "SELECT id, domain, sanitized_url, target_region, is_cloaked, status_class,
                        cloaking_delta, risk_score, drainer_signals, us_dc_json, regional_json,
                        evidence_hash, probe_source, execution_mode, last_seen_at
                 FROM scans
                 WHERE sanitized_url = ?1 AND target_region = ?2
                   AND is_simulated = 1
                 ORDER BY last_seen_at DESC, id DESC LIMIT 1"
            };

            let row_opt = tx
                .query_row(sql, params![san_clone, reg_clone], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, f64>(6)?,
                        r.get::<_, f64>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, String>(9)?,
                        r.get::<_, String>(10)?,
                        r.get::<_, String>(11)?,
                        r.get::<_, String>(12)?,
                        r.get::<_, String>(13)?,
                        r.get::<_, String>(14)?,
                    ))
                })
                .optional()
                .map_err(|e| db_err("scan_cache_lookup", e))?;

            if let Some((
                row_id,
                r_domain,
                r_san,
                r_reg,
                r_cloaked,
                r_status_class,
                r_delta,
                r_risk,
                r_sigs,
                r_us_dc,
                r_regional,
                r_ev_hash,
                r_probe_src,
                r_exec_mode,
                r_last_seen,
            )) = row_opt
            {
                if !live_probe || is_cache_fresh(&r_last_seen) {
                    let metering = charge_credit_tx(
                        &tx,
                        &m_hash_clone,
                        &k_label_clone,
                        &now_clone,
                        &auth_clone,
                    )?;
                    tx.execute(
                        "UPDATE scans SET scan_count = scan_count + 1 WHERE id = ?1",
                        params![row_id],
                    )
                    .map_err(|e| db_err("scan_count_bump", e))?;
                    tx.commit().map_err(|e| db_err("scan_cache_commit", e))?;

                    let sigs: Vec<String> = serde_json::from_str(&r_sigs).unwrap_or_default();
                    let us_dc: Value = serde_json::from_str(&r_us_dc).unwrap_or(json!({}));
                    let mut reg_v: Value = serde_json::from_str(&r_regional).unwrap_or(json!({}));
                    let consensus_meta = reg_v
                        .as_object_mut()
                        .and_then(|o| o.remove("_consensus"))
                        .unwrap_or(Value::Null);

                    let multi_region_independent = consensus_meta
                        .get("multi_region_independent")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let geo_verified = consensus_meta
                        .get("geo_verified")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let challenge_nonce = consensus_meta
                        .get("challenge_nonce")
                        .and_then(Value::as_str)
                        .map(ToString::to_string);
                    let slash24 = consensus_meta
                        .get("consensus_slash24_count")
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as usize;
                    let obs_cnt = consensus_meta
                        .get("miner_observations_count")
                        .and_then(Value::as_u64)
                        .map(|n| n as usize);

                    return Ok(ReserveOutcome::Cached(format_scan_response(
                        &r_domain,
                        &r_san,
                        &stripped_clone,
                        &r_reg,
                        r_cloaked != 0,
                        &r_status_class,
                        r_delta,
                        r_risk,
                        &sigs,
                        &us_dc,
                        &reg_v,
                        &r_ev_hash,
                        &r_probe_src,
                        true,
                        &metering,
                        &r_exec_mode,
                        multi_region_independent,
                        geo_verified,
                        challenge_nonce.as_deref(),
                        slash24,
                        obs_cnt,
                    )));
                }
            }
        }

        let metering =
            charge_credit_tx(&tx, &m_hash_clone, &k_label_clone, &now_clone, &auth_clone)?;
        tx.commit().map_err(|e| db_err("scan_reserve_commit", e))?;
        Ok(ReserveOutcome::Reserved(metering))
    })
    .await
    .map_err(|e| join_err("scan_reserve", e))??;

    let metering = match reserve_outcome {
        ReserveOutcome::Cached(hit) => return Ok(Json(hit)),
        ReserveOutcome::Reserved(m) => m,
    };

    let verdict = match run_diff_probe(
        &state.cfg,
        &sanitized_url,
        &domain,
        &target_region,
        req.live_probe,
    )
    .await
    {
        Ok(v) => v,
        Err(err) => {
            if err.0.is_server_error() {
                let db_path_r = state.cfg.db_path.clone();
                let wl_r = state.db_write_lock.clone();
                let m_hash_r = metering_key_hash.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    refund_credit_sync(&db_path_r, &wl_r, &m_hash_r);
                })
                .await;
            }
            return Err(err);
        }
    };

    let probe_source_str = verdict
        .get("probe_source")
        .and_then(Value::as_str)
        .unwrap_or("deterministic_fallback")
        .to_string();
    let execution_mode =
        if verdict.get("execution_mode").and_then(Value::as_str) == Some("validator_consensus") {
            "validator_consensus".to_string()
        } else if probe_source_str.starts_with("http_prober") {
            "single_host_canary".to_string()
        } else {
            "synthetic_simulation".to_string()
        };
    let is_simulated_int: i64 = i64::from(execution_mode == "synthetic_simulation");

    let is_cloaked = verdict
        .get("is_cloaked")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let status_class = verdict
        .get("status_class")
        .and_then(Value::as_str)
        .unwrap_or("clean")
        .to_string();
    let cloaking_delta = verdict
        .get("cloaking_delta")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let risk_score = verdict
        .get("risk_score")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let drainer_signals: Vec<String> = verdict
        .get("drainer_signals")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let baseline_us_dc = verdict.get("baseline_us_dc").cloned().unwrap_or(json!({}));
    let regional_vantage = verdict
        .get("regional_vantage")
        .cloned()
        .unwrap_or(json!({}));
    let evidence_hash = verdict
        .get("evidence_hash")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let challenge_nonce = verdict
        .get("challenge_nonce")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let consensus_slash24_count = verdict
        .get("consensus_slash24_count")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let miner_observations_count = verdict
        .get("miner_observations_count")
        .and_then(Value::as_u64)
        .map(|n| n as usize);
    let multi_region_independent = verdict
        .get("multi_region_independent")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let geo_verified = verdict
        .get("geo_verified")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut reg_vantage_db = regional_vantage.clone();
    if execution_mode == "validator_consensus" {
        if let Some(obj) = reg_vantage_db.as_object_mut() {
            obj.insert(
                "_consensus".to_string(),
                json!({
                    "challenge_nonce": challenge_nonce,
                    "consensus_slash24_count": consensus_slash24_count,
                    "miner_observations_count": miner_observations_count,
                    "multi_region_independent": multi_region_independent,
                    "geo_verified": geo_verified,
                }),
            );
        }
    }

    let db_path = state.cfg.db_path.clone();
    let write_lock = state.db_write_lock.clone();
    let dom_c = domain.clone();
    let san_c = sanitized_url.clone();
    let reg_c = target_region.clone();
    let sc_c = status_class.clone();
    let sigs_json = serde_json::to_string(&drainer_signals).unwrap_or_else(|_| "[]".to_string());
    let base_json = baseline_us_dc.to_string();
    let reg_db_json = reg_vantage_db.to_string();
    let ev_c = evidence_hash.clone();
    let ps_c = probe_source_str.clone();
    let em_c = execution_mode.clone();
    let now_c = now_iso.clone();

    tokio::task::spawn_blocking(move || -> Result<(), ApiErr> {
        let _guard = write_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut conn = open_conn(&db_path).map_err(|e| db_err("scan_open_write", e))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| db_err("scan_begin_write", e))?;
        tx.execute(
            "INSERT INTO scans (
                domain, sanitized_url, target_region, is_cloaked, status_class,
                cloaking_delta, risk_score, drainer_signals, us_dc_json, regional_json,
                evidence_hash, probe_source, is_simulated, execution_mode,
                scan_count, first_seen_at, last_seen_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, 1, ?15, ?15)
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
                dom_c,
                san_c,
                reg_c,
                i64::from(is_cloaked),
                sc_c,
                cloaking_delta,
                risk_score,
                sigs_json,
                base_json,
                reg_db_json,
                ev_c,
                ps_c,
                is_simulated_int,
                em_c,
                now_c,
            ],
        )
        .map_err(|e| db_err("scan_upsert", e))?;
        tx.commit().map_err(|e| db_err("scan_commit_write", e))?;
        Ok(())
    })
    .await
    .map_err(|e| join_err("scan_write", e))??;

    Ok(Json(format_scan_response(
        &domain,
        &sanitized_url,
        &stripped_params,
        &target_region,
        is_cloaked,
        &status_class,
        cloaking_delta,
        risk_score,
        &drainer_signals,
        &baseline_us_dc,
        &regional_vantage,
        &evidence_hash,
        &probe_source_str,
        false,
        &metering,
        &execution_mode,
        multi_region_independent,
        geo_verified,
        challenge_nonce.as_deref(),
        consensus_slash24_count,
        miner_observations_count,
    )))
}

enum LookupErr {
    Validation(String),
    Db(rusqlite::Error),
}

fn lookup_preclick_verdict_sync(
    conn: &Connection,
    raw_url: &str,
    norm_region: &str,
) -> Result<Value, LookupErr> {
    let (sanitized_url, domain, _) =
        sanitize_target_url(raw_url).map_err(|e| LookupErr::Validation(e.to_string()))?;
    let punycode_homograph = has_punycode_label(&domain);

    let mut queries = vec![
        (
            "SELECT is_cloaked, cloaking_delta, risk_score, drainer_signals, evidence_hash, execution_mode, target_region
             FROM scans
             WHERE sanitized_url = ?1 AND target_region = ?2 AND is_simulated = 0
             ORDER BY last_seen_at DESC, id DESC LIMIT 1",
            vec![sanitized_url.clone(), norm_region.to_string()],
        ),
        (
            "SELECT is_cloaked, cloaking_delta, risk_score, drainer_signals, evidence_hash, execution_mode, target_region
             FROM scans
             WHERE sanitized_url = ?1 AND is_simulated = 0
             ORDER BY last_seen_at DESC, id DESC LIMIT 1",
            vec![sanitized_url.clone()],
        ),
    ];
    if !is_loopback_host(&domain) {
        queries.push((
            "SELECT is_cloaked, cloaking_delta, risk_score, drainer_signals, evidence_hash, execution_mode, target_region
             FROM scans
             WHERE domain = ?1 AND is_simulated = 0 AND is_cloaked = 1 AND execution_mode = 'validator_consensus'
             ORDER BY last_seen_at DESC, id DESC LIMIT 1",
            vec![domain.clone()],
        ));
    }

    let mut found = None;
    for (sql, args) in &queries {
        let res = if args.len() == 2 {
            conn.query_row(sql, params![args[0], args[1]], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, f64>(1)?,
                    r.get::<_, f64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                ))
            })
            .optional()
        } else {
            conn.query_row(sql, params![args[0]], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, f64>(1)?,
                    r.get::<_, f64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                ))
            })
            .optional()
        };
        if let Some(row) = res.map_err(LookupErr::Db)? {
            found = Some(row);
            break;
        }
    }

    if let Some((cloaked_int, delta, mut risk, sigs_raw, ev_hash, exec_mode, row_region)) = found {
        let is_cloaked = cloaked_int != 0;
        let mut signals: Vec<String> = serde_json::from_str(&sigs_raw).unwrap_or_default();
        let commitment = build_registry_commitment(&domain, &ev_hash, delta, &row_region);
        let (verdict, blocked) = if is_cloaked {
            ("BLOCKED_CLOAKED_DRAINER", true)
        } else if punycode_homograph {
            risk = risk.max(0.75);
            if !signals.contains(&"punycode_homograph".to_string()) {
                signals.push("punycode_homograph".to_string());
            }
            ("BLOCKED_PUNYCODE_HOMOGRAPH", true)
        } else {
            ("SAFE_PASS", false)
        };
        return Ok(json!({
            "blocked": blocked,
            "verdict": verdict,
            "domain": domain,
            "sanitized_url": sanitized_url,
            "target_region": norm_region,
            "risk_score": risk,
            "cloaking_delta": delta,
            "drainer_signals": signals,
            "evidence_hash": ev_hash,
            "registry_commitment": commitment,
            "punycode_homograph": punycode_homograph,
            "execution_mode": exec_mode,
            "cached": true,
        }));
    }

    if punycode_homograph {
        return Ok(json!({
            "blocked": true,
            "verdict": "BLOCKED_PUNYCODE_HOMOGRAPH",
            "domain": domain,
            "sanitized_url": sanitized_url,
            "target_region": norm_region,
            "risk_score": 0.75,
            "cloaking_delta": 0.0,
            "drainer_signals": ["punycode_homograph"],
            "evidence_hash": Value::Null,
            "registry_commitment": Value::Null,
            "punycode_homograph": true,
            "execution_mode": "punycode_heuristic",
            "cached": false,
        }));
    }

    Ok(json!({
        "blocked": false,
        "verdict": "UNKNOWN_UNSCANNED",
        "domain": domain,
        "sanitized_url": sanitized_url,
        "target_region": norm_region,
        "risk_score": 0.0,
        "cloaking_delta": 0.0,
        "drainer_signals": [],
        "evidence_hash": Value::Null,
        "registry_commitment": Value::Null,
        "punycode_homograph": false,
        "execution_mode": "cache_miss",
        "cached": false,
    }))
}

#[derive(Debug, Deserialize)]
struct CheckQuery {
    url: String,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    target_region: Option<String>,
}

async fn check_url(
    State(state): State<GatewayState>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<CheckQuery>,
) -> Result<Json<Value>, ApiErr> {
    check_sliding_bucket(
        &state.read_rate_buckets,
        &format!(
            "read:{}",
            client_ip_str(&state.cfg, &headers, Some(peer_addr))
        ),
        state.cfg.read_rate_limit_per_min,
    )?;
    let raw_region = q
        .target_region
        .as_deref()
        .or(q.region.as_deref())
        .unwrap_or("APAC-ID");
    let norm_region =
        normalize_region(raw_region).map_err(|e| api_err(StatusCode::UNPROCESSABLE_ENTITY, e))?;
    sanitize_target_url(&q.url)
        .map_err(|e| api_err(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;

    let db_path = state.cfg.db_path.clone();
    let url_c = q.url.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<Value, ApiErr> {
        let conn = open_read_conn(&db_path).map_err(|e| db_err("check_url_open", e))?;
        lookup_preclick_verdict_sync(&conn, &url_c, &norm_region).map_err(|err| match err {
            LookupErr::Validation(msg) => api_err(StatusCode::UNPROCESSABLE_ENTITY, msg),
            LookupErr::Db(e) => db_err("check_url_query", e),
        })
    })
    .await
    .map_err(|e| join_err("check_url", e))??;

    Ok(Json(res))
}

#[derive(Debug, Deserialize)]
struct RpcGuardRequest {
    #[serde(default = "default_rpc_id")]
    id: Value,
    method: String,
    #[serde(default)]
    params: Value,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    target_region: Option<String>,
}

fn default_rpc_id() -> Value {
    json!(1)
}

fn dangerous_selector_label(sel: &str) -> Option<&'static str> {
    match sel {
        "0x095ea7b3" => Some("ERC20 approve"),
        "0xa22cb465" => Some("setApprovalForAll"),
        "0xd505accf" => Some("ERC20 permit"),
        "0x30f28b7a" => Some("Permit2 permitTransferFrom"),
        "0xfb0f3ee1" => Some("Seaport fulfillBasicOrder"),
        "0xb3a34c4c" => Some("Seaport fulfillOrder"),
        "0x3593564c" => Some("UniversalRouter execute"),
        _ => None,
    }
}

fn walk_for_uint256_max(value: &Value, depth: usize) -> bool {
    if depth > 16 {
        return false;
    }
    match value {
        Value::String(s) => {
            let norm = s.trim().to_lowercase();
            let raw_hex = norm.strip_prefix("0x").unwrap_or(&norm);
            norm == UINT256_MAX_DEC || (raw_hex.len() >= 64 && raw_hex.contains(UINT256_MAX_HEX))
        }
        Value::Number(n) => {
            let text = n.to_string();
            text == UINT256_MAX_DEC
        }
        Value::Object(map) => map.values().any(|v| walk_for_uint256_max(v, depth + 1)),
        Value::Array(arr) => arr.iter().any(|v| walk_for_uint256_max(v, depth + 1)),
        _ => false,
    }
}

fn inspect_tx_call_object(
    obj: &serde_json::Map<String, Value>,
    add_reason: &mut impl FnMut(String),
) {
    let to_addr = obj
        .get("to")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if to_addr == PERMIT2_ADDRESS {
        add_reason("Transaction targets Permit2 contract".to_string());
    }
    let raw_data = obj
        .get("data")
        .or_else(|| obj.get("input"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    if raw_data.is_ascii() && raw_data.starts_with("0x") && raw_data.len() >= 10 {
        let selector = &raw_data[..10];
        if let Some(label) = dangerous_selector_label(selector) {
            add_reason(format!("Dangerous selector {selector} ({label})"));
        }
        if raw_data[10..].contains(UINT256_MAX_HEX) {
            add_reason("Unlimited uint256 approval detected in calldata".to_string());
        }
    }
}

fn inspect_rpc_payload(method: &str, params: &Value) -> Vec<String> {
    let mut reasons = Vec::new();
    let mut add_reason = |msg: String| {
        if !reasons.contains(&msg) {
            reasons.push(msg);
        }
    };

    let method_lower = method.trim().to_lowercase();
    let params_list: Vec<&Value> = match params {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(_) => vec![params],
        _ => Vec::new(),
    };

    if method_lower == "eth_sign" {
        add_reason("Blind raw message signing (eth_sign) is high-risk".to_string());
    }

    if matches!(
        method_lower.as_str(),
        "eth_sendtransaction" | "eth_signtransaction"
    ) {
        for item in &params_list {
            if let Some(obj) = item.as_object() {
                inspect_tx_call_object(obj, &mut add_reason);
            }
        }
    }

    if method_lower == "wallet_sendcalls" {
        for item in &params_list {
            if let Some(calls) = item
                .as_object()
                .and_then(|o| o.get("calls"))
                .and_then(Value::as_array)
            {
                for call in calls {
                    if let Some(obj) = call.as_object() {
                        inspect_tx_call_object(obj, &mut add_reason);
                    }
                }
            }
        }
    }

    if matches!(
        method_lower.as_str(),
        "eth_signtypeddata"
            | "eth_signtypeddata_v1"
            | "eth_signtypeddata_v3"
            | "eth_signtypeddata_v4"
    ) {
        for item in &params_list {
            let owned_parsed: Option<Value> = item.as_str().and_then(|s| {
                let trimmed = s.trim();
                if trimmed.starts_with('{') {
                    serde_json::from_str(trimmed).ok()
                } else {
                    None
                }
            });
            let typed_ref = owned_parsed.as_ref().unwrap_or(item);
            let Some(typed) = typed_ref.as_object() else {
                continue;
            };
            let primary_raw = typed
                .get("primaryType")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let primary_lower = primary_raw.to_lowercase();
            if PERMIT_PRIMARY_TYPES.contains(&primary_lower.as_str())
                || primary_lower.contains("permit")
            {
                add_reason(format!("Permit typed-data signature ({primary_raw})"));
            }
            if let Some(domain_obj) = typed.get("domain").and_then(Value::as_object) {
                let verifying = domain_obj
                    .get("verifyingContract")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_lowercase();
                let d_name = domain_obj
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_lowercase();
                if verifying == PERMIT2_ADDRESS || d_name.contains("permit2") {
                    add_reason("Permit2 typed-data signature target detected".to_string());
                }
            }
            if let Some(msg_val) = typed.get("message") {
                if walk_for_uint256_max(msg_val, 0) {
                    add_reason("Unlimited uint256 approval in typed data".to_string());
                }
            }
        }
    }

    reasons
}

async fn rpc_guard(
    State(state): State<GatewayState>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<RpcGuardRequest>,
) -> Result<Json<Value>, ApiErr> {
    check_sliding_bucket(
        &state.read_rate_buckets,
        &format!(
            "read:{}",
            client_ip_str(&state.cfg, &headers, Some(peer_addr))
        ),
        state.cfg.read_rate_limit_per_min,
    )?;
    if req.method.trim().is_empty() || req.method.len() > 128 {
        return Err(api_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Invalid RPC method",
        ));
    }
    let raw_region = req
        .target_region
        .as_deref()
        .or(req.region.as_deref())
        .unwrap_or("APAC-ID");
    let norm_region =
        normalize_region(raw_region).map_err(|e| api_err(StatusCode::UNPROCESSABLE_ENTITY, e))?;

    let mut reasons = Vec::new();
    let mut registry_commitment = Value::Null;

    let origin_str = req.origin.as_deref().unwrap_or("").trim().to_string();
    if !origin_str.is_empty()
        && (origin_str.to_lowercase().starts_with("http://")
            || origin_str.to_lowercase().starts_with("https://"))
    {
        let db_path = state.cfg.db_path.clone();
        let origin_c = origin_str.clone();
        let check_res = tokio::task::spawn_blocking(move || -> Result<Value, LookupErr> {
            let conn = open_read_conn(&db_path).map_err(LookupErr::Db)?;
            lookup_preclick_verdict_sync(&conn, &origin_c, &norm_region)
        })
        .await
        .map_err(|e| join_err("rpc_guard", e))?;

        match check_res {
            Ok(origin_check) => {
                if origin_check.get("blocked").and_then(Value::as_bool) == Some(true) {
                    let dom = origin_check
                        .get("domain")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if origin_check.get("verdict").and_then(Value::as_str)
                        == Some("BLOCKED_CLOAKED_DRAINER")
                    {
                        reasons.push(format!("Origin flagged as cloaked drainer ({dom})"));
                    } else if origin_check
                        .get("punycode_homograph")
                        .and_then(Value::as_bool)
                        == Some(true)
                    {
                        reasons.push(format!("Origin uses punycode homograph ({dom})"));
                    }
                    if let Some(rc) = origin_check.get("registry_commitment") {
                        registry_commitment = rc.clone();
                    }
                }
            }
            Err(LookupErr::Validation(_)) => {
                reasons.push("Malformed HTTP origin URL".to_string());
            }
            Err(LookupErr::Db(e)) => {
                return Err(db_err("rpc_guard_lookup", e));
            }
        }
    }

    for r in inspect_rpc_payload(&req.method, &req.params) {
        if !reasons.contains(&r) {
            reasons.push(r);
        }
    }

    if !reasons.is_empty() {
        return Ok(Json(json!({
            "jsonrpc": "2.0",
            "id": req.id,
            "allowed": false,
            "blocked": true,
            "verdict": "BLOCKED",
            "error": {
                "code": -32000,
                "message": format!("Vantage Pre-Click Guard: {}", reasons.join("; ")),
            },
            "reasons": reasons,
            "registry_commitment": registry_commitment,
        })));
    }

    Ok(Json(json!({
        "jsonrpc": "2.0",
        "id": req.id,
        "allowed": true,
        "blocked": false,
        "verdict": "SAFE_PASS",
        "reasons": [],
    })))
}

#[derive(Debug, Deserialize)]
struct FeedQuery {
    #[serde(default = "default_feed_limit")]
    limit: usize,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    include_simulated: bool,
}

fn default_feed_limit() -> usize {
    50
}

async fn threat_feed(
    State(state): State<GatewayState>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<FeedQuery>,
) -> Result<Json<Value>, ApiErr> {
    check_sliding_bucket(
        &state.read_rate_buckets,
        &format!(
            "read:{}",
            client_ip_str(&state.cfg, &headers, Some(peer_addr))
        ),
        state.cfg.read_rate_limit_per_min,
    )?;
    if q.include_simulated && state.cfg.disable_synthetic_fallback {
        return Err(api_err(
            StatusCode::BAD_REQUEST,
            "Simulated feed items disabled when VANTAGE_DISABLE_SYNTHETIC_FALLBACK=1",
        ));
    }
    let limit = q.limit.clamp(1, 200) as i64;
    let norm_region = match q.region {
        Some(ref r) => {
            Some(normalize_region(r).map_err(|e| api_err(StatusCode::UNPROCESSABLE_ENTITY, e))?)
        }
        None => None,
    };
    let include_sim = q.include_simulated;
    let db_path = state.cfg.db_path.clone();

    let items = tokio::task::spawn_blocking(move || -> Result<Vec<Value>, ApiErr> {
        let conn = open_read_conn(&db_path).map_err(|e| db_err("threat_feed_open", e))?;
        let mut where_clause = String::from("WHERE is_cloaked = 1");
        if !include_sim {
            where_clause.push_str(" AND is_simulated = 0");
        }
        if norm_region.is_some() {
            where_clause.push_str(" AND target_region = ?1");
        }
        let sql = format!(
            "SELECT domain, sanitized_url, target_region, cloaking_delta, risk_score,
                    drainer_signals, evidence_hash, probe_source, is_simulated, execution_mode,
                    scan_count, first_seen_at, last_seen_at
             FROM scans
             {where_clause}
             ORDER BY last_seen_at DESC, id DESC
             LIMIT {}",
            limit
        );
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| db_err("threat_feed_prepare", e))?;

        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<Value> {
            let is_sim = r.get::<_, i64>(8)? != 0;
            let exec_mode: String = r.get(9)?;
            let provenance = if is_sim || exec_mode == "synthetic_simulation" {
                "synthetic_simulation"
            } else if exec_mode == "validator_consensus" {
                "validator_consensus"
            } else {
                "single_host_canary"
            };
            let sigs: Vec<String> =
                serde_json::from_str(&r.get::<_, String>(5)?).unwrap_or_default();
            Ok(json!({
                "domain": r.get::<_, String>(0)?,
                "sanitized_url": r.get::<_, String>(1)?,
                "target_region": r.get::<_, String>(2)?,
                "cloaking_delta": r.get::<_, f64>(3)?,
                "risk_score": r.get::<_, f64>(4)?,
                "drainer_signals": sigs,
                "evidence_hash": r.get::<_, String>(6)?,
                "probe_source": r.get::<_, String>(7)?,
                "is_simulated": is_sim,
                "execution_mode": exec_mode,
                "feed_provenance": provenance,
                "scan_count": r.get::<_, i64>(10)?,
                "first_seen_at": r.get::<_, String>(11)?,
                "last_seen_at": r.get::<_, String>(12)?,
            }))
        };

        let rows = if let Some(ref reg) = norm_region {
            stmt.query_map(params![reg], map_row)
        } else {
            stmt.query_map([], map_row)
        }
        .map_err(|e| db_err("threat_feed_query", e))?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| db_err("threat_feed_row", e))?);
        }
        Ok(out)
    })
    .await
    .map_err(|e| join_err("threat_feed", e))??;

    let response_is_simulated = !items.is_empty()
        && items
            .iter()
            .all(|i| i["is_simulated"].as_bool() == Some(true));
    let response_provenance = if items.is_empty() {
        "single_host_canary"
    } else if items
        .iter()
        .all(|i| i["feed_provenance"].as_str() == Some("validator_consensus"))
    {
        "validator_consensus"
    } else if items
        .iter()
        .all(|i| i["feed_provenance"].as_str() == Some("synthetic_simulation"))
    {
        "synthetic_simulation"
    } else if items
        .iter()
        .all(|i| i["feed_provenance"].as_str() == Some("single_host_canary"))
    {
        "single_host_canary"
    } else {
        "mixed"
    };

    Ok(Json(json!({
        "count": items.len(),
        "items": items,
        "is_simulated": response_is_simulated,
        "include_simulated": include_sim,
        "execution_mode": "sqlite_gateway",
        "feed_provenance": response_provenance,
    })))
}

async fn telemetry(
    State(state): State<GatewayState>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErr> {
    check_sliding_bucket(
        &state.read_rate_buckets,
        &format!(
            "read:{}",
            client_ip_str(&state.cfg, &headers, Some(peer_addr))
        ),
        state.cfg.read_rate_limit_per_min,
    )?;

    let val_state = load_validator_state_from(&state.cfg).await;
    if val_state.is_none() && state.cfg.disable_synthetic_fallback {
        return Err(api_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "Synthetic cohort fallback disabled; configure VANTAGE_VALIDATOR_STATE_PATH",
        ));
    }

    let db_path = state.cfg.db_path.clone();
    let (region_stats, sim_count, total_credits) =
        tokio::task::spawn_blocking(move || -> Result<(Vec<Value>, i64, i64), ApiErr> {
            let conn = open_read_conn(&db_path).map_err(|e| db_err("telemetry_open", e))?;
            let mut stmt = conn
                .prepare(
                    "SELECT target_region,
                            COUNT(*) AS unique_urls,
                            SUM(scan_count) AS total_scans,
                            SUM(is_cloaked) AS cloaked_count,
                            ROUND(AVG(cloaking_delta), 4) AS avg_cloaking_delta
                     FROM scans
                     WHERE is_simulated = 0
                     GROUP BY target_region
                     ORDER BY total_scans DESC",
                )
                .map_err(|e| db_err("telemetry_prepare", e))?;
            let reg_rows = stmt
                .query_map([], |r| {
                    let unique_urls: i64 = r.get(1)?;
                    let cloaked: i64 = r.get::<_, Option<i64>>(3)?.unwrap_or(0);
                    Ok(json!({
                        "region": r.get::<_, String>(0)?,
                        "unique_urls": unique_urls,
                        "total_scans": r.get::<_, Option<i64>>(2)?.unwrap_or(0),
                        "cloaked_count": cloaked,
                        "clean_count": unique_urls - cloaked,
                        "avg_cloaking_delta": r.get::<_, Option<f64>>(4)?.unwrap_or(0.0),
                    }))
                })
                .map_err(|e| db_err("telemetry_query", e))?;

            let mut stats = Vec::new();
            for row in reg_rows {
                stats.push(row.map_err(|e| db_err("telemetry_row", e))?);
            }
            let sim_count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM scans WHERE is_simulated = 1",
                    [],
                    |r| r.get(0),
                )
                .map_err(|e| db_err("telemetry_sim_count", e))?;
            let total_credits: i64 = conn
                .query_row(
                    "SELECT COALESCE(SUM(credits_used), 0) FROM api_metering",
                    [],
                    |r| r.get(0),
                )
                .map_err(|e| db_err("telemetry_credits", e))?;
            Ok((stats, sim_count, total_credits))
        })
        .await
        .map_err(|e| join_err("telemetry", e))??;

    let mut miners: Vec<Value> = Vec::new();
    let mut tier_1_weights: Vec<f64> = Vec::new();
    let mut tier_025_weights: Vec<f64> = Vec::new();

    if let Some(vs) = val_state {
        let weights_map = vs
            .get("weights")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let ema_map = vs
            .get("ema_scores")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let snap_map = vs
            .get("miners_snapshot")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let vr_map = vs
            .get("verified_regions")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let tiers_map = vs
            .get("asn_tiers")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let cs_map = vs
            .get("region_claim_status")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let op_map = vs
            .get("observed_prefixes")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let runtime = vs
            .get("runtime_metadata")
            .cloned()
            .unwrap_or_else(|| json!({}));

        let inclusion_confirmed = runtime
            .get("last_weight_inclusion")
            .and_then(Value::as_object)
            .is_some_and(|inc| {
                inc.get("included").and_then(Value::as_bool) == Some(true)
                    || inc.get("finalized").and_then(Value::as_bool) == Some(true)
            });
        let local_tx_submitted = runtime
            .get("last_weight_tx_status")
            .and_then(Value::as_str)
            .is_some_and(|s| s == "submitted" || s.starts_with("submitted:"));

        let (execution_mode, chain_verification_status) = if inclusion_confirmed {
            ("onchain_verified", "rpc_verified")
        } else if local_tx_submitted {
            ("persisted_local_validator", "unverified_local_metadata")
        } else {
            ("persisted_local_validator", "offchain_local_state")
        };

        let mut uid_keys: BTreeSet<i64> = BTreeSet::new();
        for k in weights_map
            .keys()
            .chain(ema_map.keys())
            .chain(snap_map.keys())
        {
            if let Ok(u) = k.parse::<i64>() {
                uid_keys.insert(u);
            }
        }
        for uid_int in uid_keys {
            let uid_str = uid_int.to_string();
            let w = weights_map
                .get(&uid_str)
                .and_then(Value::as_f64)
                .map(round_6);
            let ema_v = ema_map.get(&uid_str).and_then(Value::as_f64).map(round_6);
            let meta = snap_map.get(&uid_str).and_then(Value::as_object);
            let region = meta
                .and_then(|m| m.get("region").and_then(Value::as_str))
                .or_else(|| vr_map.get(&uid_str).and_then(Value::as_str))
                .unwrap_or("unobserved");
            let asn_tier = meta
                .and_then(|m| m.get("asn_tier").and_then(Value::as_str))
                .or_else(|| tiers_map.get(&uid_str).and_then(Value::as_str))
                .unwrap_or("unobserved");
            let mult = meta
                .and_then(|m| m.get("tier_multiplier").and_then(Value::as_f64))
                .or_else(|| {
                    let m = tier_multiplier(asn_tier);
                    if m > 0.0 {
                        Some(m)
                    } else {
                        None
                    }
                });
            if let Some(wv) = w {
                if asn_tier == "residential" || asn_tier == "mobile" {
                    tier_1_weights.push(wv);
                } else if asn_tier == "datacenter" {
                    tier_025_weights.push(wv);
                }
            }
            let ip_prefix = meta
                .and_then(|m| m.get("ip_prefix_hash").and_then(Value::as_str))
                .or_else(|| op_map.get(&uid_str).and_then(Value::as_str));
            let claim_status = meta
                .and_then(|m| m.get("region_claim_status").and_then(Value::as_str))
                .or_else(|| cs_map.get(&uid_str).and_then(Value::as_str))
                .unwrap_or_else(|| {
                    if vr_map.contains_key(&uid_str) {
                        "verified"
                    } else {
                        "unobserved"
                    }
                });

            miners.push(json!({
                "uid": uid_int,
                "region": region,
                "region_claim_status": claim_status,
                "asn_tier": asn_tier,
                "tier_multiplier": mult,
                "ip_prefix_hash": ip_prefix,
                "sybil_factor": meta.and_then(|m| m.get("sybil_factor")).cloned().unwrap_or(Value::Null),
                "hard_gate_passed": meta.and_then(|m| m.get("hard_gate_passed")).cloned().unwrap_or(Value::Null),
                "canary_passed": meta.and_then(|m| m.get("canary_passed")).cloned().unwrap_or(Value::Null),
                "latency_ms": meta.and_then(|m| m.get("latency_ms")).cloned().unwrap_or(Value::Null),
                "correctness": meta.and_then(|m| m.get("correctness")).cloned().unwrap_or(Value::Null),
                "geo_score": meta.and_then(|m| m.get("geo_score")).cloned().unwrap_or(Value::Null),
                "status_class": meta.and_then(|m| m.get("status_class")).and_then(Value::as_str).unwrap_or("unobserved"),
                "ema": ema_v,
                "weight": w,
                "network_witness": meta.and_then(|m| m.get("network_witness")).cloned().unwrap_or(Value::Null),
            }));
        }

        let epoch_val = runtime
            .get("epoch_count")
            .or_else(|| runtime.get("epoch"))
            .and_then(Value::as_i64);
        let canary_ratio_pct = runtime.get("canary_ratio_pct").and_then(Value::as_f64);
        let netuid = runtime.get("netuid").and_then(Value::as_i64);
        let block_number = runtime.get("block_number").and_then(Value::as_i64);

        return Ok(Json(json!({
            "engine": "vantage-rs",
            "netuid": netuid,
            "block_number": block_number,
            "epoch": epoch_val,
            "canary_ratio_pct": canary_ratio_pct,
            "weights": weights_map,
            "ema": ema_map,
            "tier_multipliers": {
                "residential": 1.0,
                "mobile": 1.0,
                "datacenter": 0.25,
            },
            "tier_comparison": {
                "1.0x": {
                    "tiers": ["residential", "mobile"],
                    "miner_count": tier_1_weights.len(),
                    "total_weight": round_6(tier_1_weights.iter().sum()),
                },
                "0.25x": {
                    "tiers": ["datacenter"],
                    "miner_count": tier_025_weights.len(),
                    "total_weight": round_6(tier_025_weights.iter().sum()),
                },
            },
            "miners": miners,
            "region_stats": region_stats,
            "simulated_scan_count": sim_count,
            "total_api_credits_used": total_credits,
            "execution_mode": execution_mode,
            "onchain_confirmed": inclusion_confirmed,
            "chain_synced": execution_mode == "onchain_verified",
            "chain_verification_status": chain_verification_status,
            "is_simulated": false,
            "billing_status": "demo_metering_not_billing",
            "validator_runtime": runtime,
        })));
    }

    // Synthetic cohort fallback when no validator_state.json exists and synthetic fallback is enabled.
    let cohort = vec![
        (
            "APAC-ID",
            MinerObservation {
                uid: 1,
                correctness: 0.96,
                geo_score: 0.95,
                consensus_score: 1.0,
                discovery_novelty: 0.85,
                latency_ms: 1350.0,
                asn_tier: "residential".to_string(),
                ip_prefix_hash: Some("pref_id_1".to_string()),
                dom_hash: Some("dom_ref".to_string()),
                ..Default::default()
            },
        ),
        (
            "APAC-SG",
            MinerObservation {
                uid: 2,
                correctness: 0.94,
                geo_score: 0.92,
                consensus_score: 1.0,
                discovery_novelty: 0.70,
                latency_ms: 1600.0,
                asn_tier: "residential".to_string(),
                ip_prefix_hash: Some("pref_sg_2".to_string()),
                dom_hash: Some("dom_ref".to_string()),
                ..Default::default()
            },
        ),
        (
            "LATAM-BR",
            MinerObservation {
                uid: 3,
                correctness: 0.95,
                geo_score: 0.90,
                consensus_score: 1.0,
                discovery_novelty: 0.60,
                latency_ms: 1450.0,
                asn_tier: "mobile".to_string(),
                ip_prefix_hash: Some("pref_br_3".to_string()),
                dom_hash: Some("dom_ref".to_string()),
                ..Default::default()
            },
        ),
        (
            "US-DC",
            MinerObservation {
                uid: 4,
                correctness: 0.95,
                geo_score: 0.85,
                consensus_score: 1.0,
                discovery_novelty: 0.50,
                latency_ms: 320.0,
                asn_tier: "datacenter".to_string(),
                ip_prefix_hash: Some("pref_us_4".to_string()),
                dom_hash: Some("dom_ref".to_string()),
                ..Default::default()
            },
        ),
    ];

    let obs_list: Vec<MinerObservation> = cohort.iter().map(|(_, o)| o.clone()).collect();
    let weights_by_uid = compute_epoch_weights(&obs_list, None, 0.20).unwrap_or_default();
    let sybil = compute_sybil_factors(&obs_list);
    let mut weights_out = BTreeMap::new();
    let mut ema_out = BTreeMap::new();

    for (region, obs) in &cohort {
        let mult = tier_multiplier(&obs.asn_tier);
        let w = weights_by_uid.get(&obs.uid).copied().unwrap_or(0.0);
        let ema_v = round_6(score_response(obs, sybil[&obs.uid]));
        weights_out.insert(obs.uid.to_string(), w);
        ema_out.insert(obs.uid.to_string(), ema_v);
        if mult >= 1.0 {
            tier_1_weights.push(w);
        } else {
            tier_025_weights.push(w);
        }
        miners.push(json!({
            "uid": obs.uid,
            "region": region,
            "region_claim_status": "verified",
            "asn_tier": obs.asn_tier,
            "tier_multiplier": mult,
            "ip_prefix_hash": obs.ip_prefix_hash,
            "sybil_factor": round_4(sybil[&obs.uid]),
            "hard_gate_passed": w > 0.0,
            "canary_passed": obs.canary_passed,
            "latency_ms": obs.latency_ms,
            "correctness": obs.correctness,
            "geo_score": obs.geo_score,
            "status_class": if w > 0.0 { &obs.status_class } else { "canary_slashed" },
            "ema": ema_v,
            "weight": w,
            "network_witness": Value::Null,
        }));
    }

    Ok(Json(json!({
        "engine": "vantage-rs",
        "netuid": Value::Null,
        "block_number": Value::Null,
        "epoch": 1,
        "canary_ratio_pct": 25.0,
        "weights": weights_out,
        "ema": ema_out,
        "tier_multipliers": {
            "residential": 1.0,
            "mobile": 1.0,
            "datacenter": 0.25,
        },
        "tier_comparison": {
            "1.0x": {
                "tiers": ["residential", "mobile"],
                "miner_count": tier_1_weights.len(),
                "total_weight": round_6(tier_1_weights.iter().sum()),
            },
            "0.25x": {
                "tiers": ["datacenter"],
                "miner_count": tier_025_weights.len(),
                "total_weight": round_6(tier_025_weights.iter().sum()),
            },
        },
        "miners": miners,
        "region_stats": region_stats,
        "simulated_scan_count": sim_count,
        "total_api_credits_used": total_credits,
        "execution_mode": "synthetic_cohort",
        "onchain_confirmed": false,
        "chain_synced": false,
        "chain_verification_status": "synthetic_non_live",
        "is_simulated": true,
        "billing_status": "demo_metering_not_billing",
    })))
}

#[derive(Debug, Deserialize)]
struct SimulateMinerInput {
    uid: i64,
    #[serde(default = "default_sim_corr")]
    correctness: f64,
    #[serde(default = "default_one")]
    geo_score: f64,
    #[serde(default = "default_one")]
    consensus_score: f64,
    #[serde(default = "default_half")]
    discovery_novelty: f64,
    #[serde(default = "default_one")]
    evidence_quality: f64,
    #[serde(default = "default_sim_lat")]
    latency_ms: f64,
    #[serde(default = "default_true")]
    evidence_valid: bool,
    #[serde(default = "default_true")]
    canary_passed: bool,
    #[serde(default = "default_res_tier")]
    asn_tier: String,
    #[serde(default)]
    ip_prefix_hash: Option<String>,
    #[serde(default = "default_dom_ref")]
    dom_hash: Option<String>,
    #[serde(default = "default_status_ok")]
    status_class: String,
    #[serde(default = "default_max_lat")]
    max_latency_ms: f64,
    #[serde(default = "default_opt_region")]
    region: Option<String>,
}

fn default_sim_corr() -> f64 {
    0.95
}
fn default_one() -> f64 {
    1.0
}
fn default_half() -> f64 {
    0.5
}
fn default_sim_lat() -> f64 {
    1200.0
}
fn default_true() -> bool {
    true
}
fn default_res_tier() -> String {
    "residential".to_string()
}
fn default_dom_ref() -> Option<String> {
    Some("dom_ref".to_string())
}
fn default_status_ok() -> String {
    "ok".to_string()
}
fn default_max_lat() -> f64 {
    12000.0
}
fn default_opt_region() -> Option<String> {
    Some("APAC-ID".to_string())
}

#[derive(Debug, Deserialize)]
struct SimulateRequest {
    miners: Vec<SimulateMinerInput>,
    #[serde(default)]
    previous_ema: Option<HashMap<String, f64>>,
    #[serde(default = "default_alpha")]
    alpha: f64,
}

fn default_alpha() -> f64 {
    0.20
}

async fn simulate_incentives(Json(req): Json<SimulateRequest>) -> Result<Json<Value>, ApiErr> {
    if req.miners.is_empty() || req.miners.len() > MAX_SIMULATE_MINERS {
        return Err(api_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("miners count must be in 1..={MAX_SIMULATE_MINERS}"),
        ));
    }
    if !req.alpha.is_finite() || !(0.0..=1.0).contains(&req.alpha) {
        return Err(api_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "alpha must be in [0.0, 1.0]",
        ));
    }

    let mut seen = BTreeSet::new();
    let mut observations = Vec::with_capacity(req.miners.len());
    for row in req.miners {
        if !seen.insert(row.uid) {
            return Err(api_err(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("Duplicate miner uid: {}", row.uid),
            ));
        }
        if !row.correctness.is_finite()
            || !row.geo_score.is_finite()
            || !row.consensus_score.is_finite()
            || !row.discovery_novelty.is_finite()
            || !row.evidence_quality.is_finite()
            || !row.latency_ms.is_finite()
            || !row.max_latency_ms.is_finite()
            || !(0.0..=1.0).contains(&row.correctness)
            || !(0.0..=1.0).contains(&row.geo_score)
            || !(0.0..=1.0).contains(&row.consensus_score)
            || !(0.0..=1.0).contains(&row.discovery_novelty)
            || !(0.0..=1.0).contains(&row.evidence_quality)
            || row.latency_ms < 0.0
            || row.max_latency_ms <= 0.0
        {
            return Err(api_err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Miner metric out of valid bounds",
            ));
        }
        observations.push(MinerObservation {
            uid: row.uid,
            correctness: row.correctness,
            geo_score: row.geo_score,
            consensus_score: row.consensus_score,
            discovery_novelty: row.discovery_novelty,
            evidence_quality: row.evidence_quality,
            latency_ms: row.latency_ms,
            evidence_valid: row.evidence_valid,
            canary_passed: row.canary_passed,
            asn_tier: row.asn_tier,
            ip_prefix_hash: row.ip_prefix_hash,
            dom_hash: row.dom_hash,
            status_class: row.status_class,
            max_latency_ms: row.max_latency_ms,
            region: row.region,
        });
    }

    let prev_ema = match req.previous_ema {
        Some(map) => {
            let mut parsed = BTreeMap::new();
            for (k, v) in map {
                let uid = k.parse::<i64>().map_err(|_| {
                    api_err(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        format!("Invalid previous_ema key: {k}"),
                    )
                })?;
                if !v.is_finite() {
                    return Err(api_err(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        format!("Invalid previous_ema value for {k}"),
                    ));
                }
                parsed.insert(uid, v);
            }
            Some(parsed)
        }
        None => None,
    };

    let sybil_factors = compute_sybil_factors(&observations);
    let consensus_scores = compute_consensus_scores(&observations);
    let mut raw_scores = BTreeMap::new();
    for obs in &observations {
        let mut eff = obs.clone();
        eff.consensus_score = consensus_scores[&obs.uid];
        raw_scores.insert(obs.uid, score_response(&eff, sybil_factors[&obs.uid]));
    }
    let weights = compute_epoch_weights(&observations, prev_ema.as_ref(), req.alpha)
        .map_err(|e| api_err(StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;

    let ordered_uids: Vec<i64> = observations.iter().map(|o| o.uid).collect();
    let float_vec: Vec<f64> = ordered_uids
        .iter()
        .map(|uid| weights.get(uid).copied().unwrap_or(0.0))
        .collect();
    let u16_list = normalise_weight_vector(&float_vec, U16_MAX_SCALE);
    let u16_sum: u32 = u16_list.iter().map(|&q| u32::from(q)).sum();

    let mut raw_scores_json = serde_json::Map::new();
    let mut sybil_json = serde_json::Map::new();
    let mut consensus_json = serde_json::Map::new();
    let mut norm_weights_json = serde_json::Map::new();
    let mut u16_weights_json = serde_json::Map::new();
    let mut miner_rows = Vec::with_capacity(observations.len());

    for (obs, &q) in observations.iter().zip(u16_list.iter()) {
        let uid_str = obs.uid.to_string();
        let rs = round_6(raw_scores[&obs.uid]);
        let sf = round_6(sybil_factors[&obs.uid]);
        let cs = round_6(consensus_scores[&obs.uid]);
        let nw = round_6(weights.get(&obs.uid).copied().unwrap_or(0.0));
        raw_scores_json.insert(uid_str.clone(), json!(rs));
        sybil_json.insert(uid_str.clone(), json!(sf));
        consensus_json.insert(uid_str.clone(), json!(cs));
        norm_weights_json.insert(uid_str.clone(), json!(nw));
        u16_weights_json.insert(uid_str, json!(q));
        miner_rows.push(json!({
            "uid": obs.uid,
            "asn_tier": obs.asn_tier,
            "region": obs.region,
            "ip_prefix_hash": obs.ip_prefix_hash,
            "hard_gate_passed": passes_hard_gate(obs),
            "raw_score": rs,
            "sybil_factor": sf,
            "consensus_score": cs,
            "normalized_weight": nw,
            "u16_weight": q,
        }));
    }

    Ok(Json(json!({
        "engine": "vantage-rs",
        "miner_count": observations.len(),
        "raw_scores": raw_scores_json,
        "sybil_factors": sybil_json,
        "consensus_scores": consensus_json,
        "normalized_weights": norm_weights_json,
        "u16_weights": u16_weights_json,
        "u16_sum": u16_sum,
        "miners": miner_rows,
    })))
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
        .route("/v1/scan", post(scan_url))
        .route("/v1/check", get(check_url))
        .route("/v1/rpc", post(rpc_guard))
        .route("/v1/feed", get(threat_feed))
        .route("/v1/telemetry", get(telemetry))
        .route("/v1/simulate", post(simulate_incentives))
        .route("/v1/economics", get(economics))
        .layer(cors)
        .with_state(state)
}
