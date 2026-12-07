//! Axum HTTP Threat & Telemetry Gateway (`GET /health`, `/v1/scan`, `/v1/check`,
//! `/v1/rpc`, `/v1/feed`, `/v1/telemetry`, `/v1/simulate`, `/v1/economics`) backed by SQLite WAL.

pub mod auth;
pub mod db;
pub mod guard;
pub mod scan;
pub mod telemetry;

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use axum::extract::State;
use axum::http::{HeaderValue, Method, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use tower_http::cors::{AllowOrigin, Any, CorsLayer};
use tracing::error;

use vantage_core::pricing::get_pricing_telemetry;

use crate::validator::{load_validator_state_from, SharedValidatorState};

pub use db::init_db;

pub const LIVE_SCAN_CACHE_TTL_S: i64 = 600;
pub const DEFAULT_READ_RATE_LIMIT_PER_MIN: usize = 180;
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
    pub(crate) rate_buckets: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
    pub(crate) host_rate_buckets: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
    pub(crate) read_rate_buckets: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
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
        .route("/v1/scan", post(scan::scan_url))
        .route("/v1/check", get(guard::check_url))
        .route("/v1/rpc", post(guard::rpc_guard))
        .route("/v1/feed", get(telemetry::threat_feed))
        .route("/v1/telemetry", get(telemetry::telemetry))
        .route("/v1/simulate", post(telemetry::simulate_incentives))
        .route("/v1/economics", get(economics))
        .layer(cors)
        .with_state(state)
}
