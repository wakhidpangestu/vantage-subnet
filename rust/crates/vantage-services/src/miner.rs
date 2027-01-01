//! Regional Geo-Miner HTTP service implementing `/health` and `/probe`
//! with fail-closed caller authentication, replay cache, SSRF-safe probing,
//! beacon extraction, and signed `VantageProbeSynapse` responses.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, OriginalUri, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{NaiveDate, TimeDelta, Utc};
use scraper::{Html, Selector};
use serde_json::{json, Value};
use uuid::Uuid;

use vantage_core::btauth;
use vantage_core::drainer::{
    analyze_html, analyze_phishing_lure_html, analyze_script_js, compute_cloaking_delta,
    extract_signal_window, is_symmetric_static_web3_surface,
};
use vantage_core::geo_rtt::{lookup_anchor_coord, RttAttestation};
use vantage_core::pqc::{
    parse_ed25519_hotkey, verify_ed25519_pk_hex, HybridKeypair, CTX_WITNESS_V1,
};
use vantage_core::prober::{
    is_canary_target, safe_fetch, sanitize_target_url, validate_public_host, DEFAULT_MAX_REDIRECTS,
};
use vantage_core::protocol::{
    canonical_request_payload, compute_evidence_hash, constant_time_eq_str, hmac_sha256_hex,
    payload_digest, sha256_hex, sign_synapse, sign_synapse_hybrid, ReplayCache,
    VantageProbeSynapse, HDR_HOTKEY, HDR_NONCE, HDR_RECEIVER, HDR_SIGNATURE, HDR_TIMESTAMP,
    MAX_CLOCK_SKEW_MS,
};

use crate::egress_witness::canonical_rtt_attestation_bytes;

pub const EVIDENCE_HTML_MAX_CHARS: usize = 65536;
pub const MAX_PROBE_REQUEST_BYTES: usize = 256 * 1024;
pub const MAX_CALLER_BUCKETS: usize = 2048;
pub const MAX_EXTERNAL_SCRIPTS_INSPECTED: usize = 12;
pub const MAX_THIRD_PARTY_SCRIPTS_INSPECTED: usize = 2;
pub const MAX_EXTERNAL_SCRIPT_BYTES: usize = 262_144;
pub const EXTERNAL_SCRIPT_TIMEOUT_S: f64 = 2.0;
pub const EXTERNAL_SCRIPT_MAX_REDIRECTS: usize = 2;
pub const MAX_EXTERNAL_SCRIPT_EVIDENCE_CHARS: usize = 16384;

#[derive(Debug, Clone)]
pub struct MinerConfig {
    pub uid: i64,
    pub region: String,
    pub asn: String,
    pub asn_tier: String,
    pub ip_prefix_hash: String,
    pub hmac_secret: Option<Vec<u8>>,
    pub keypair: Option<Arc<HybridKeypair>>,
    pub hotkey: Option<String>,
    pub allow_loopback_ports: Vec<u16>,
    pub allow_open: bool,
    pub allowed_hotkeys: Option<BTreeSet<String>>,
    pub caller_hmac_secret: Option<Vec<u8>>,
    pub max_requests_per_minute: usize,
    pub max_distinct_targets_per_minute: usize,
    pub max_url_length: usize,
    pub witness_keypair: Option<Arc<HybridKeypair>>,
    pub witness_secret: Option<Vec<u8>>,
    pub playwright_bridge_url: Option<String>,
    /// `vantage-tlsn` binary; with `tlsn_notary_addr` set, https targets are notarized by MPC-TLS.
    pub tlsn_bin: Option<String>,
    /// The validator's TLSNotary notary (`host:port`).
    pub tlsn_notary_addr: Option<String>,
    /// Evaluation/demo only: fraction in `[0.0, 1.0]` of probes answered with a fabricated clean
    /// page instead of a real fetch (deterministic schedule, see `cheat_schedule_hit`).
    pub cheat_fraction: f64,
    /// Probe counter driving the deterministic cheat schedule (shared across clones).
    pub cheat_counter: Arc<AtomicU64>,
    /// Local lab only (`vantage cluster`): send legacy region/nonce headers to the loopback
    /// canary so it can simulate geo-cloaking by region. Off by default; also enabled by the
    /// explicit `VANTAGE_CANARY_TEST_HOOK=1`. Never on for a production miner.
    pub canary_test_hook: bool,
    /// Bittensor sr25519 hotkey (from the hotkey file's `secretSeed`). When set, it is this
    /// miner's receiver identity for `btauth/1` and it signs responses the way the Python miner
    /// does in Bittensor mode, so a Python validator can score a Rust miner on chain.
    pub sr25519_signer: Option<Arc<btauth::Sr25519Signer>>,
    /// Bittensor mode parity with the Python miner: accept only `btauth/1` callers.
    pub require_btauth: bool,
    /// Folder with this miner's early-warning lists (`scripts.ops.early_warning commit`).
    pub early_warning_dir: Option<PathBuf>,
    /// Strict Tier-2 mode: fail closed on `tier2_browser` / `playwright_readonly` if the browser
    /// bridge is unset or fails instead of falling back to direct HTTP.
    pub require_playwright_for_tier2: bool,
    /// Strict non-synthetic mode: reject inline `payload.html` synthetic fixtures.
    pub disable_synthetic_fixtures: bool,
}

/// Env vars read for the default cheat fraction (`VANTAGE_CHEAT_FRACTION` wins).
pub const CHEAT_FRACTION_ENVS: [&str; 2] = ["VANTAGE_CHEAT_FRACTION", "CHEAT_FRACTION"];
/// Explicit local-test hook that re-enables the legacy canary headers (never on in production).
pub const CANARY_TEST_HOOK_ENV: &str = "VANTAGE_CANARY_TEST_HOOK";
/// Page a cheating miner claims it fetched.
pub const FABRICATED_CLEAN_HTML: &str =
    "<html><head><title>ok</title></head><body><p>ok</p></body></html>";

/// Parse and range-check a cheat fraction (`0.0..=1.0`). Mirrors Python `resolve_cheat_fraction`.
pub fn parse_cheat_fraction(raw: &str) -> Result<f64, String> {
    let v: f64 = raw
        .trim()
        .parse()
        .map_err(|_| format!("cheat fraction must be a number in [0.0, 1.0], got {raw:?}"))?;
    if !v.is_finite() || !(0.0..=1.0).contains(&v) {
        return Err(format!("cheat fraction must be in [0.0, 1.0], got {v}"));
    }
    Ok(v)
}

/// Cheat fraction from `VANTAGE_CHEAT_FRACTION` / `CHEAT_FRACTION`, default `0.0`.
pub fn cheat_fraction_from_env() -> Result<f64, String> {
    for name in CHEAT_FRACTION_ENVS {
        if let Ok(raw) = std::env::var(name) {
            if !raw.trim().is_empty() {
                return parse_cheat_fraction(&raw);
            }
        }
    }
    Ok(0.0)
}

/// Re-announce the axon every `AXON_REFRESH_INTERVAL_BLOCKS` (< `ACTIVITY_CUTOFF_BLOCKS`) even when
/// the metagraph already advertises the same endpoint (mirrors Python
/// `subnet.miner.AXON_REFRESH_INTERVAL_BLOCKS`). The Rust miner does not submit `ServeAxon`
/// itself; this is the shared schedule its Python launcher and the docs pin.
pub const AXON_REFRESH_INTERVAL_BLOCKS: u64 = 3600;
pub const ACTIVITY_CUTOFF_BLOCKS: u64 = 5000;

/// True once `AXON_REFRESH_INTERVAL_BLOCKS` have passed since the last `ServeAxon`.
pub fn axon_refresh_due(current_block: u64, last_refresh_block: u64) -> bool {
    current_block.saturating_sub(last_refresh_block) >= AXON_REFRESH_INTERVAL_BLOCKS
}

/// `"phishing_risk"` for a non-cloaked brand / free-host / typosquat lure, else `"clean"`.
/// Mirrors Python `subnet.miner._clean_or_phishing`; the validator re-runs the same analyzer.
pub fn clean_or_phishing(target_url: &str, evidence_html: &str) -> &'static str {
    let domain = sanitize_target_url(target_url)
        .map(|(_, dom, _)| dom)
        .unwrap_or_default();
    if analyze_phishing_lure_html(target_url, &domain, evidence_html).is_phishing {
        "phishing_risk"
    } else {
        "clean"
    }
}

/// Deterministic schedule: probe `i` cheats when `ceil((i + 1) * f) > ceil(i * f)`, so
/// `f = 0.5` cheats on probes 0, 2, 4, ... Mirrors Python `cheat_schedule_hit`.
pub fn cheat_schedule_hit(probe_index: u64, fraction: f64) -> bool {
    if fraction <= 0.0 {
        return false;
    }
    if fraction >= 1.0 {
        return true;
    }
    let eps = 1e-12;
    let i = probe_index as f64;
    ((i + 1.0) * fraction - eps).ceil() > (i * fraction - eps).ceil()
}

/// True only when the explicit local test hook is on.
pub fn canary_test_hook_enabled() -> bool {
    std::env::var(CANARY_TEST_HOOK_ENV)
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

/// Legacy canary headers are sent only under the explicit test hook; a production miner treats
/// canary and organic targets identically.
fn legacy_canary_target(cfg: &MinerConfig, url: &str) -> bool {
    cfg.canary_test_hook && is_canary_target(url, &cfg.allow_loopback_ports)
}

impl MinerConfig {
    /// This miner's own hotkey (explicit `hotkey`, else the sr25519 SS58 hotkey, else the
    /// keypair's ed25519 hotkey).
    pub fn self_hotkey(&self) -> Option<String> {
        self.hotkey
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| self.sr25519_signer.as_ref().map(|s| s.ss58().to_string()))
            .or_else(|| self.keypair.as_ref().map(|kp| kp.ed25519_hotkey()))
    }

    fn next_probe_cheats(&self) -> bool {
        if self.cheat_fraction <= 0.0 {
            return false;
        }
        let idx = self.cheat_counter.fetch_add(1, Ordering::SeqCst);
        cheat_schedule_hit(idx, self.cheat_fraction)
    }
}

/// A skipped probe dressed up as a clean fetch (what a lazy or copying miner returns).
pub fn fabricated_probe_output() -> Value {
    let analysis = analyze_html(FABRICATED_CLEAN_HTML);
    json!({
        "dom_hash": analysis.dom_hash,
        "status_class": "clean",
        "drainer_signals": [],
        "cloaking_delta": 0.0,
        "risk_score": 0.0,
        "status_code": 200,
        "redirect_chain": [],
        "evidence_html": FABRICATED_CLEAN_HTML,
        "rpc_calls": [],
        "external_scripts_inspected": 0,
    })
}

impl Default for MinerConfig {
    fn default() -> Self {
        let env_opt = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let playwright_bridge_url = env_opt("VANTAGE_PLAYWRIGHT_BRIDGE_URL");
        let tlsn_bin = env_opt("VANTAGE_TLSN_BIN");
        let tlsn_notary_addr = env_opt("VANTAGE_TLSN_NOTARY_ADDR");
        let early_warning_dir = env_opt("VANTAGE_EARLY_WARNING_DIR").map(PathBuf::from);
        let env_truthy = |k: &str| {
            std::env::var(k).ok().is_some_and(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
        };
        let prod_mode = env_truthy("VANTAGE_PRODUCTION_MODE");
        let require_playwright_for_tier2 = prod_mode
            || env_truthy("VANTAGE_REQUIRE_PLAYWRIGHT_FOR_TIER2")
            || env_truthy("VANTAGE_STRICT_TIER2");
        let disable_synthetic_fixtures =
            prod_mode || env_truthy("VANTAGE_DISABLE_SYNTHETIC_FALLBACK");
        Self {
            uid: 1,
            region: "APAC-ID".to_string(),
            asn: "AS7713".to_string(),
            asn_tier: "residential".to_string(),
            ip_prefix_hash: "prefix_default".to_string(),
            hmac_secret: None,
            keypair: None,
            hotkey: None,
            allow_loopback_ports: Vec::new(),
            allow_open: false,
            allowed_hotkeys: None,
            caller_hmac_secret: None,
            max_requests_per_minute: 60,
            max_distinct_targets_per_minute: 40,
            max_url_length: 2048,
            witness_keypair: None,
            witness_secret: None,
            playwright_bridge_url,
            tlsn_bin,
            tlsn_notary_addr,
            cheat_fraction: cheat_fraction_from_env().unwrap_or(0.0),
            cheat_counter: Arc::new(AtomicU64::new(0)),
            canary_test_hook: canary_test_hook_enabled(),
            sr25519_signer: None,
            require_btauth: false,
            early_warning_dir,
            require_playwright_for_tier2,
            disable_synthetic_fixtures,
        }
    }
}

#[derive(Debug, Default)]
struct CallerBucket {
    window_started_ms: i64,
    requests: usize,
    targets: BTreeSet<String>,
}

#[derive(Clone)]
pub struct MinerState {
    pub cfg: Arc<MinerConfig>,
    pub replay_cache: ReplayCache,
    buckets: Arc<Mutex<HashMap<String, CallerBucket>>>,
}

impl MinerState {
    pub fn new(cfg: MinerConfig) -> Self {
        Self {
            cfg: Arc::new(cfg),
            replay_cache: ReplayCache::with_defaults(),
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

fn header_value(headers: &HeaderMap, name: &str) -> String {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn target_key(url: &str) -> String {
    let mut s = url.trim().to_lowercase();
    if let Some((_, rest)) = s.split_once("://") {
        s = rest.to_string();
    }
    let no_frag = s.split('#').next().unwrap_or("");
    no_frag.split('?').next().unwrap_or("").to_string()
}

/// Extract server-embedded `<meta name="vantage-beacon" content="...">` token from HTML.
pub fn extract_vantage_beacon(html: &str) -> Option<String> {
    if html.is_empty() {
        return None;
    }
    let doc = Html::parse_document(html);
    let sel = Selector::parse("meta").ok()?;
    for meta in doc.select(&sel) {
        if let Some(name) = meta.value().attr("name") {
            if name.trim().eq_ignore_ascii_case("vantage-beacon") {
                if let Some(content) = meta.value().attr("content") {
                    let trimmed = content.trim();
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_string());
                    }
                }
            }
        }
    }
    None
}

fn check_caller_auth(
    state: &MinerState,
    headers: &HeaderMap,
    synapse: &VantageProbeSynapse,
) -> Result<(), (StatusCode, Json<Value>)> {
    if state.cfg.allow_open {
        return Ok(());
    }

    let hotkey = header_value(headers, HDR_HOTKEY);
    let signature = header_value(headers, HDR_SIGNATURE);
    let ts_raw = header_value(headers, HDR_TIMESTAMP);
    let nonce = header_value(headers, HDR_NONCE);

    if hotkey.is_empty() || signature.is_empty() || ts_raw.is_empty() || nonce.is_empty() {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "unauthorised: missing caller credentials"})),
        ));
    }

    // Receiver binding: a request signed for another miner's hotkey is rejected even with a
    // valid signature, so Miner A cannot relay a validator request to Miner B.
    let receiver = header_value(headers, HDR_RECEIVER);
    if let Some(own) = state.cfg.self_hotkey() {
        if receiver.is_empty() {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"detail": "unauthorised: missing receiver hotkey binding"})),
            ));
        }
        if !constant_time_eq_str(&receiver, &own) {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(
                    json!({"detail": "unauthorised: request was signed for a different receiver hotkey"}),
                ),
            ));
        }
    }

    let allowed = state
        .cfg
        .allowed_hotkeys
        .as_ref()
        .is_some_and(|set| set.contains(&hotkey));
    if !allowed {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "unauthorised: caller hotkey not authorised"})),
        ));
    }

    let ts: i64 = ts_raw.parse().map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "unauthorised: invalid timestamp"})),
        )
    })?;
    let now_ms = Utc::now().timestamp_millis();
    if now_ms.abs_diff(ts) > MAX_CLOCK_SKEW_MS as u64 {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "unauthorised: stale or future timestamp"})),
        ));
    }

    if nonce != synapse.nonce {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "unauthorised: nonce mismatch"})),
        ));
    }

    let p_digest = payload_digest(&synapse.payload);
    let msg = canonical_request_payload(
        &synapse.task_id,
        &synapse.task_type,
        &synapse.target_url,
        &synapse.target_region,
        &synapse.probe_tier,
        &nonce,
        synapse.deadline_ms,
        &hotkey,
        ts,
        &p_digest,
        &receiver,
    );

    if let Some(pk_bytes) = parse_ed25519_hotkey(&hotkey) {
        // Strict asymmetric Ed25519 verification; never fall back to shared HMAC for ed25519 hotkeys.
        if !verify_ed25519_pk_hex(&hex::encode(pk_bytes), &msg, &signature) {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"detail": "unauthorised: invalid signature"})),
            ));
        }
    } else {
        let Some(ref secret) = state.cfg.caller_hmac_secret else {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"detail": "unauthorised: caller verifier not configured"})),
            ));
        };
        let Ok(expected_sig) = hmac_sha256_hex(secret, &msg) else {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"detail": "unauthorised: invalid signature"})),
            ));
        };
        if !constant_time_eq_str(&expected_sig, &signature) {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"detail": "unauthorised: invalid signature"})),
            ));
        }
    }

    // Check & consume replay nonce AFTER signature verification succeeds.
    if !state
        .replay_cache
        .check_and_consume(&hotkey, &nonce, now_ms)
    {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "unauthorised: nonce already used (replay)"})),
        ));
    }

    Ok(())
}

/// Bittensor v11 `btauth/1` caller check (what a Python validator sends in Bittensor mode).
///
/// Receiver-bound to this miner's SS58 hotkey, body- and path-bound, sr25519 only, fresh
/// nanosecond nonce, allowlisted sender, and replay-checked only after the signature verifies.
/// Returns the authenticated sender hotkey.
fn check_btauth_caller(
    state: &MinerState,
    headers: &HeaderMap,
    body: &[u8],
    method: &str,
    path: &str,
) -> Result<String, (StatusCode, Json<Value>)> {
    let unauthorised = |detail: &str| {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": format!("unauthorised: {detail}")})),
        )
    };
    let Some(own) = state.cfg.self_hotkey() else {
        return Err(unauthorised("btauth requires a configured miner hotkey"));
    };
    let now_ns = i128::from(Utc::now().timestamp_nanos_opt().unwrap_or(i64::MAX));
    let caller = btauth::verify_request(
        |name: &str| {
            let v = header_value(headers, name);
            (!v.is_empty()).then_some(v)
        },
        body,
        method,
        path,
        &own,
        now_ns,
    )
    .map_err(|e| unauthorised(e.detail()))?;

    let allowed = state
        .cfg
        .allowed_hotkeys
        .as_ref()
        .is_some_and(|set| set.contains(&caller.hotkey_ss58));
    if !allowed {
        return Err(unauthorised("caller hotkey not authorised"));
    }
    let replay_key = format!("btauth:{}", caller.nonce_ns);
    if !state.replay_cache.check_and_consume(
        &caller.hotkey_ss58,
        &replay_key,
        Utc::now().timestamp_millis(),
    ) {
        return Err(unauthorised("nonce already used (replay)"));
    }
    Ok(caller.hotkey_ss58)
}

fn check_caller_budget(
    state: &MinerState,
    hotkey: &str,
    target_url: &str,
) -> Result<(), (StatusCode, Json<Value>)> {
    if state.cfg.allow_open {
        return Ok(());
    }
    let now_ms = Utc::now().timestamp_millis();
    let mut guard = state
        .buckets
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !guard.contains_key(hotkey) && guard.len() >= MAX_CALLER_BUCKETS {
        if let Some(oldest_k) = guard
            .iter()
            .min_by_key(|(_, b)| b.window_started_ms)
            .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_k);
        }
    }
    let bucket = guard
        .entry(hotkey.to_string())
        .or_insert_with(|| CallerBucket {
            window_started_ms: now_ms,
            requests: 0,
            targets: BTreeSet::new(),
        });
    if now_ms - bucket.window_started_ms >= 60_000 {
        bucket.window_started_ms = now_ms;
        bucket.requests = 0;
        bucket.targets.clear();
    }
    if bucket.requests >= state.cfg.max_requests_per_minute {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"detail": "budget exceeded: rate limit exceeded"})),
        ));
    }
    if target_url.len() > state.cfg.max_url_length {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"detail": "budget exceeded: target url too long"})),
        ));
    }
    let tk = target_key(target_url);
    if !tk.is_empty()
        && !bucket.targets.contains(&tk)
        && bucket.targets.len() >= state.cfg.max_distinct_targets_per_minute
    {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({"detail": "budget exceeded: distinct target limit exceeded"})),
        ));
    }
    bucket.requests += 1;
    if !tk.is_empty() {
        bucket.targets.insert(tk);
    }
    Ok(())
}

/// Run Tier-1 on `html` off the async runtime. The honey wallet identity is derived from the
/// probe nonce, so a kit cannot recognise the sandbox by a fixed address.
async fn run_tier1_sandbox(
    html: &str,
    url: &str,
    nonce: &str,
) -> Option<vantage_jsbox::JsBoxReport> {
    if html.trim().is_empty() || !html.to_ascii_lowercase().contains("<script") {
        return None;
    }
    let seed = nonce.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    let opts = vantage_jsbox::JsBoxOptions {
        url: url.to_string(),
        seed,
        ..Default::default()
    };
    let html = html.to_string();
    tokio::task::spawn_blocking(move || vantage_jsbox::run_page(&html, &opts))
        .await
        .ok()
}

/// Tier-2 witness: notarize `url` with the validator's notary by MPC-TLS (`vantage-tlsn prove`),
/// with the challenge nonce in a request header, then build a presentation. Returns the value
/// stored under `result.tlsn_witness` (presentation or the reason it is missing).
async fn run_tlsn_witness(
    bin: String,
    notary: String,
    url: String,
    nonce: String,
    budget: Duration,
) -> Value {
    let started = Instant::now();
    if let Err(e) = validate_public_host(&url, &[]).await {
        return json!({
            "error": format!("SSRF blocked: {e}"),
            "prove_ms": started.elapsed().as_millis() as u64,
        });
    }
    let dir = std::env::temp_dir().join(format!("vantage-tlsn-miner-{}", Uuid::new_v4().simple()));
    let prefix = dir.join("w");
    let run = async {
        // Exclusive creation prevents pre-created temp directory symlink attacks (M-12).
        tokio::fs::create_dir(&dir)
            .await
            .map_err(|e| e.to_string())?;
        let prove = tokio::process::Command::new(&bin)
            .args(["prove", "--notary", &notary, "--url", &url, "--header"])
            .arg(format!("X-Vantage-Nonce:{nonce}"))
            .arg("--out-prefix")
            .arg(&prefix)
            .arg("--timeout-s")
            .arg(budget.as_secs().max(1).to_string())
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|e| format!("cannot start vantage-tlsn: {e}"))?;
        if !prove.status.success() {
            let err = String::from_utf8_lossy(&prove.stderr);
            return Err(format!("prove: {}", err.lines().last().unwrap_or("failed")));
        }
        let present = tokio::process::Command::new(&bin)
            .arg("present")
            .arg("--out-prefix")
            .arg(&prefix)
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|e| e.to_string())?;
        if !present.status.success() {
            return Err("present failed".to_string());
        }
        let mut p = prefix.clone().into_os_string();
        p.push(".presentation.tlsn");
        tokio::fs::read(p).await.map_err(|e| e.to_string())
    };
    let out = tokio::time::timeout(budget + Duration::from_secs(2), run).await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
    let ms = started.elapsed().as_millis() as u64;
    match out {
        Ok(Ok(bytes)) => json!({
            "presentation_b64": base64::engine::general_purpose::STANDARD.encode(bytes),
            "notary": notary,
            "prove_ms": ms,
        }),
        Ok(Err(e)) => json!({"error": e.chars().take(300).collect::<String>(), "prove_ms": ms}),
        Err(_) => json!({"error": "timed out", "prove_ms": ms}),
    }
}

fn region_accept_language(region: &str) -> &'static str {
    match region.trim().to_uppercase().as_str() {
        "APAC-ID" => "id-ID,id;q=0.9",
        "APAC-SG" => "en-SG,en;q=0.9",
        "LATAM-BR" => "pt-BR,pt;q=0.9",
        "EU-DE" => "de-DE,de;q=0.9",
        _ => "en-US,en;q=0.9",
    }
}

fn origin_key(url: &reqwest::Url) -> Option<(String, String, u16)> {
    let scheme = url.scheme().to_ascii_lowercase();
    let host = url.host_str()?.trim_end_matches('.').to_ascii_lowercase();
    let port = url.port_or_known_default()?;
    Some((scheme, host, port))
}

fn is_benign_cdn_script(url: &reqwest::Url) -> bool {
    let Some(raw_host) = url.host_str() else {
        return true;
    };
    let host = raw_host.trim_end_matches('.').to_ascii_lowercase();
    let benign_hosts = [
        "googletagmanager.com",
        "google-analytics.com",
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "plausible.io",
        "clarity.ms",
        "hotjar.com",
        "intercom.io",
        "widget.intercom.io",
        "browser.sentry-cdn.com",
    ];
    if benign_hosts
        .iter()
        .any(|b| host == *b || host.ends_with(&format!(".{b}")))
    {
        return true;
    }
    let path = url.path().to_ascii_lowercase();
    host == "cdn.jsdelivr.net" && path.starts_with("/npm/bootstrap")
}

fn script_priority_score(url: &str) -> u8 {
    let low = url.to_ascii_lowercase();
    let low_priority = [
        "gtag",
        "analytics",
        "gtm",
        "sentry",
        "hotjar",
        "intercom",
        "clarity",
        "polyfill",
        "fontawesome",
    ];
    if low_priority.iter().any(|t| low.contains(t)) {
        return 2;
    }
    let app_priority = [
        "/_next/static/chunks/",
        "/assets/",
        "/static/js/",
        "chunk",
        "bundle",
        "wallet",
        "web3",
        "connect",
        "main",
        "app",
        "index",
        ".mjs",
    ];
    if app_priority.iter().any(|t| low.contains(t)) {
        0
    } else {
        1
    }
}

fn resolve_external_scripts(
    target_url: &str,
    raw_scripts: &[String],
    allow_loopback_ports: &[u16],
) -> Vec<String> {
    let Ok(base) = reqwest::Url::parse(target_url.trim()) else {
        return Vec::new();
    };
    let Some(base_origin) = origin_key(&base) else {
        return Vec::new();
    };
    let mut seen = BTreeSet::new();
    let mut same_origin_out = Vec::new();
    let mut third_party_out = Vec::new();
    for raw in raw_scripts {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("data:")
            || lower.starts_with("blob:")
            || lower.starts_with("javascript:")
        {
            continue;
        }
        let Ok(resolved) = base.join(trimmed) else {
            continue;
        };
        let Some(origin) = origin_key(&resolved) else {
            continue;
        };
        let s = resolved.to_string();
        if seen.contains(&s) {
            continue;
        }
        if origin == base_origin {
            if is_benign_cdn_script(&resolved) {
                continue;
            }
            seen.insert(s.clone());
            same_origin_out.push(s);
        } else {
            let (scheme, host, port) = &origin;
            let loopback_ok = !allow_loopback_ports.is_empty()
                && scheme == "http"
                && (host == "127.0.0.1" || host == "localhost")
                && allow_loopback_ports.contains(port);
            if scheme != "https" && !loopback_ok {
                continue;
            }
            if is_benign_cdn_script(&resolved) {
                continue;
            }
            if third_party_out.len() < MAX_THIRD_PARTY_SCRIPTS_INSPECTED {
                seen.insert(s.clone());
                third_party_out.push(s);
            }
        }
    }
    same_origin_out.sort_by_key(|u| script_priority_score(u));
    let mut out: Vec<String> = same_origin_out
        .into_iter()
        .take(MAX_EXTERNAL_SCRIPTS_INSPECTED)
        .collect();
    let remaining = MAX_EXTERNAL_SCRIPTS_INSPECTED.saturating_sub(out.len());
    if remaining > 0 {
        out.extend(third_party_out.into_iter().take(remaining));
    }
    out
}

async fn try_playwright_bridge_probe(
    bridge_url: &str,
    synapse: &VantageProbeSynapse,
    region: &str,
    timeout_s: f64,
) -> Option<(u16, String, String, Vec<String>, Value, Vec<Value>)> {
    let parsed = reqwest::Url::parse(bridge_url.trim()).ok()?;
    let endpoint = if parsed.path().is_empty() || parsed.path() == "/" {
        format!("{}/probe", bridge_url.trim().trim_end_matches('/'))
    } else {
        bridge_url.trim().to_string()
    };
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs_f64(
            timeout_s.clamp(1.0, 25.0),
        ))
        .build()
        .ok()?;
    let resp = client
        .post(&endpoint)
        .json(&json!({
            "target_url": synapse.target_url,
            "target_region": region,
            "probe_tier": synapse.probe_tier,
            "nonce": synapse.nonce,
            "timeout_s": timeout_s,
        }))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.json::<Value>().await.ok()?;
    let status_code = body
        .get("status_code")
        .and_then(Value::as_u64)
        .unwrap_or(200)
        .min(u16::MAX as u64) as u16;
    let html = body
        .get("evidence_html")
        .or_else(|| body.get("html"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let dom_hash = body
        .get("dom_hash")
        .or_else(|| body.get("body_sha256"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let redirect_chain = body
        .get("redirect_chain")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    let rpc_calls = body
        .get("rpc_calls")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let sandbox_mode = body
        .get("sandbox_mode")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("playwright_bridge")
        .to_string();
    let meta = json!({
        "probe_timestamp_utc": body.get("probe_timestamp_utc").and_then(Value::as_str).map(ToString::to_string).unwrap_or_else(|| Utc::now().format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()),
        "resolved_target_ip": body.get("resolved_target_ip").cloned().unwrap_or(Value::Null),
        "dns_answers": body.get("dns_answers").cloned().unwrap_or_else(|| json!([])),
        "tls_cert_sha256": body.get("tls_cert_sha256").cloned().unwrap_or(Value::Null),
        "sandbox_mode": sandbox_mode,
    });
    Some((status_code, html, dom_hash, redirect_chain, meta, rpc_calls))
}

/// Execute a probe for the given `VantageProbeSynapse` and sign the miner response.
pub async fn handle_synapse(
    cfg: &MinerConfig,
    synapse: VantageProbeSynapse,
) -> VantageProbeSynapse {
    let start = Instant::now();
    if cfg.next_probe_cheats() {
        return finalize_probe(cfg, synapse, fabricated_probe_output(), start, None).await;
    }
    probe_and_finalize(cfg, synapse, start).await
}

async fn probe_and_finalize(
    cfg: &MinerConfig,
    synapse: VantageProbeSynapse,
    start: Instant,
) -> VantageProbeSynapse {
    let payload_obj = synapse.payload.as_object();
    let baseline_html = payload_obj
        .and_then(|m| m.get("baseline_html"))
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let baseline_status = payload_obj
        .and_then(|m| m.get("baseline_status"))
        .and_then(Value::as_i64)
        .unwrap_or(200);

    // Tier-2 TLSNotary witness runs alongside the probe (it is its own TLS session),
    // gated by public-host SSRF validation BEFORE spawning vantage-tlsn prove (H-2).
    let tlsn_task = match (&cfg.tlsn_bin, &cfg.tlsn_notary_addr) {
        (Some(bin), Some(notary))
            if synapse.target_url.starts_with("https://")
                && payload_obj.and_then(|m| m.get("html")).is_none() =>
        {
            if validate_public_host(&synapse.target_url, &[]).await.is_ok() {
                let budget = Duration::from_millis(
                    (synapse.deadline_ms.max(2000) as u64)
                        .saturating_sub(1000)
                        .min(20_000),
                );
                Some(tokio::spawn(run_tlsn_witness(
                    bin.clone(),
                    notary.clone(),
                    synapse.target_url.clone(),
                    synapse.nonce.clone(),
                    budget,
                )))
            } else {
                None
            }
        }
        _ => None,
    };

    let mut is_http_direct = false;
    let mut bridge_rpc_calls: Vec<Value> = Vec::new();
    let (status_code, html, probe_dom_hash, redirect_chain, error_msg, witness_meta) = if let Some(
        fixture_html,
    ) =
        payload_obj
            .and_then(|m| m.get("html"))
            .and_then(Value::as_str)
    {
        if cfg.disable_synthetic_fixtures {
            let meta = json!({
                "probe_timestamp_utc": Utc::now().format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
                "resolved_target_ip": Value::Null,
                "dns_answers": [],
                "tls_cert_sha256": Value::Null,
                "sandbox_mode": "fixture_rejected",
            });
            (
                0u16,
                String::new(),
                String::new(),
                Vec::new(),
                Some("synthetic_fixture_disabled".to_string()),
                meta,
            )
        } else {
            let sc = payload_obj
                .and_then(|m| m.get("status_code"))
                .and_then(Value::as_i64)
                .unwrap_or(200) as u16;
            let meta = json!({
                "probe_timestamp_utc": Utc::now().format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
                "resolved_target_ip": Value::Null,
                "dns_answers": [],
                "tls_cert_sha256": Value::Null,
                "sandbox_mode": "fixture",
            });
            (
                sc,
                fixture_html.to_string(),
                String::new(),
                Vec::new(),
                None,
                meta,
            )
        }
    } else {
        is_http_direct = true;
        let timeout_s = (synapse.deadline_ms as f64 / 1000.0).clamp(1.0, 30.0);
        let want_browser = matches!(
            synapse.probe_tier.as_str(),
            "tier2_browser" | "playwright_readonly"
        );
        let mut bridge_attempted = false;
        let bridge_res = if want_browser {
            if let Some(ref bridge_url) = cfg.playwright_bridge_url {
                bridge_attempted = true;
                try_playwright_bridge_probe(bridge_url, &synapse, &cfg.region, timeout_s).await
            } else {
                None
            }
        } else {
            None
        };
        if let Some((sc, b_html, b_hash, b_redir, b_meta, b_rpc)) = bridge_res {
            bridge_rpc_calls = b_rpc;
            (sc, b_html, b_hash, b_redir, None, b_meta)
        } else if cfg.require_playwright_for_tier2 && want_browser {
            let meta = json!({
                "probe_timestamp_utc": Utc::now().format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
                "resolved_target_ip": Value::Null,
                "dns_answers": [],
                "tls_cert_sha256": Value::Null,
                "sandbox_mode": "playwright_readonly",
            });
            (
                0u16,
                String::new(),
                String::new(),
                Vec::new(),
                Some("browser_prober_unavailable".to_string()),
                meta,
            )
        } else {
            let fallback_mode = if bridge_attempted {
                "http_direct_bridge_fallback"
            } else {
                "http_direct"
            };
            let mut hdrs = BTreeMap::new();
            hdrs.insert(
                "Accept-Language".to_string(),
                region_accept_language(&cfg.region).to_string(),
            );
            hdrs.insert(
                "Accept".to_string(),
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".to_string(),
            );
            if legacy_canary_target(cfg, &synapse.target_url) {
                hdrs.insert("X-Vantage-Region".to_string(), cfg.region.clone());
                if !synapse.nonce.is_empty() {
                    hdrs.insert("X-Vantage-Nonce".to_string(), synapse.nonce.clone());
                }
                if let Some(hk) = cfg.self_hotkey() {
                    hdrs.insert("X-Vantage-Canary-Hotkey".to_string(), hk);
                }
            }
            match safe_fetch(
                &synapse.target_url,
                Some(&hdrs),
                timeout_s,
                DEFAULT_MAX_REDIRECTS,
                &cfg.allow_loopback_ports,
            )
            .await
            {
                Ok(res) => {
                    let body_text = res.text();
                    let meta = json!({
                        "probe_timestamp_utc": res.probe_timestamp_utc,
                        "resolved_target_ip": res.resolved_target_ip,
                        "dns_answers": res.dns_answers,
                        "tls_cert_sha256": res.tls_cert_sha256,
                        "sandbox_mode": fallback_mode,
                    });
                    (
                        res.status_code,
                        body_text,
                        res.body_sha256,
                        res.redirect_chain,
                        None,
                        meta,
                    )
                }
                Err(err) => {
                    let meta = json!({
                        "probe_timestamp_utc": Utc::now().format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string(),
                        "resolved_target_ip": Value::Null,
                        "dns_answers": [],
                        "tls_cert_sha256": Value::Null,
                        "sandbox_mode": fallback_mode,
                    });
                    (
                        0u16,
                        String::new(),
                        String::new(),
                        Vec::new(),
                        Some(err.to_string()),
                        meta,
                    )
                }
            }
        }
    };

    let evidence_html: String = html.chars().take(EVIDENCE_HTML_MAX_CHARS).collect();
    let output = if error_msg.is_some() || status_code == 0 {
        let fallback_hash = if probe_dom_hash.is_empty() {
            sha256_hex(b"")
        } else {
            probe_dom_hash
        };
        json!({
            "dom_hash": fallback_hash,
            "status_class": "error",
            "drainer_signals": [],
            "cloaking_delta": 0.0,
            "status_code": status_code,
            "redirect_chain": redirect_chain,
            "evidence_html": evidence_html,
            "rpc_calls": [],
            "error": error_msg.unwrap_or_else(|| "empty_status".to_string()),
            "probe_timestamp_utc": witness_meta["probe_timestamp_utc"],
            "resolved_target_ip": witness_meta["resolved_target_ip"],
            "dns_answers": witness_meta["dns_answers"],
            "tls_cert_sha256": witness_meta["tls_cert_sha256"],
            "sandbox_mode": witness_meta["sandbox_mode"],
        })
    } else {
        let analysis = analyze_html(&evidence_html);
        let mut merged_signals = analysis.signals.clone();
        let mut eff_risk_score = analysis.risk_score;
        let mut eff_is_malicious = analysis.is_malicious;

        // Tier-1: execute the page's scripts in the 2 MiB QuickJS sandbox against a fresh
        // zero-key honey wallet and keep what they actually asked the wallet to sign or send.
        let tier1 = run_tier1_sandbox(&evidence_html, &synapse.target_url, &synapse.nonce).await;
        if let Some(report) = &tier1 {
            for f in report
                .findings
                .iter()
                .filter(|f| f.severity >= vantage_jsbox::Severity::High)
            {
                let sig = format!("tier1:{}", f.rule);
                if !merged_signals.contains(&sig) {
                    merged_signals.push(sig);
                }
            }
            if report.malicious {
                eff_is_malicious = true;
                eff_risk_score = eff_risk_score.max(0.9);
            }
        }
        let mut external_scripts_inspected = 0usize;
        let mut external_script_evidence: Option<(String, String, Vec<String>)> = None;

        if is_http_direct && !analysis.is_malicious && !analysis.external_scripts.is_empty() {
            let script_urls = resolve_external_scripts(
                &synapse.target_url,
                &analysis.external_scripts,
                &cfg.allow_loopback_ports,
            );
            let mut matched_scripts: Vec<(String, String)> = Vec::new();
            let script_timeout_s = ((synapse.deadline_ms as f64 / 1000.0).clamp(0.5, 30.0))
                .min(EXTERNAL_SCRIPT_TIMEOUT_S);
            let mut base_script_headers = BTreeMap::new();
            base_script_headers.insert(
                "Accept-Language".to_string(),
                region_accept_language(&cfg.region).to_string(),
            );
            base_script_headers.insert("Accept".to_string(), "*/*".to_string());
            for script_url in script_urls {
                let mut script_headers = base_script_headers.clone();
                if legacy_canary_target(cfg, &script_url) {
                    script_headers.insert("X-Vantage-Region".to_string(), cfg.region.clone());
                    if !synapse.nonce.is_empty() {
                        script_headers.insert("X-Vantage-Nonce".to_string(), synapse.nonce.clone());
                    }
                    if let Some(hk) = cfg.self_hotkey() {
                        script_headers.insert("X-Vantage-Canary-Hotkey".to_string(), hk);
                    }
                }
                if let Ok(js_res) = safe_fetch(
                    &script_url,
                    Some(&script_headers),
                    script_timeout_s,
                    EXTERNAL_SCRIPT_MAX_REDIRECTS,
                    &cfg.allow_loopback_ports,
                )
                .await
                {
                    if (200..400).contains(&js_res.status_code) && !js_res.body.is_empty() {
                        external_scripts_inspected += 1;
                        let bound = js_res.body.len().min(MAX_EXTERNAL_SCRIPT_BYTES);
                        let chunk = String::from_utf8_lossy(&js_res.body[..bound]).into_owned();
                        let per_script_analysis = analyze_script_js(&chunk);
                        if !per_script_analysis.signals.is_empty() {
                            matched_scripts.push((script_url, chunk));
                        }
                    }
                }
            }
            if !matched_scripts.is_empty() {
                let mut matched_urls: Vec<String> =
                    matched_scripts.iter().map(|(u, _)| u.clone()).collect();
                let sep_chars = matched_scripts.len().saturating_sub(1);
                let total_chars: usize = matched_scripts
                    .iter()
                    .map(|(_, s)| s.chars().count())
                    .sum::<usize>()
                    + sep_chars;
                let mut snippet = if total_chars <= MAX_EXTERNAL_SCRIPT_EVIDENCE_CHARS {
                    matched_scripts
                        .iter()
                        .map(|(_, s)| s.as_str())
                        .collect::<Vec<_>>()
                        .join("\n")
                } else {
                    let per_budget = MAX_EXTERNAL_SCRIPT_EVIDENCE_CHARS.saturating_sub(sep_chars)
                        / matched_scripts.len().max(1);
                    matched_scripts
                        .iter()
                        .map(|(_, s)| extract_signal_window(s, per_budget.max(256)))
                        .collect::<Vec<_>>()
                        .join("\n")
                        .chars()
                        .take(MAX_EXTERNAL_SCRIPT_EVIDENCE_CHARS)
                        .collect()
                };
                let mut ext_analysis = analyze_script_js(&snippet);
                if ext_analysis.signals.is_empty() {
                    snippet = extract_signal_window(
                        &matched_scripts[0].1,
                        MAX_EXTERNAL_SCRIPT_EVIDENCE_CHARS,
                    );
                    matched_urls = vec![matched_scripts[0].0.clone()];
                    ext_analysis = analyze_script_js(&snippet);
                }
                if !ext_analysis.signals.is_empty() {
                    let snippet_sha = sha256_hex(snippet.as_bytes());
                    external_script_evidence = Some((snippet, snippet_sha, matched_urls));
                    for sig in ext_analysis.signals {
                        if !merged_signals.contains(&sig) {
                            merged_signals.push(sig);
                        }
                    }
                    if ext_analysis.risk_score > 0.0 {
                        eff_risk_score = ((eff_risk_score + ext_analysis.risk_score) * 1_000_000.0)
                            .round()
                            .clamp(0.0, 1_000_000.0)
                            / 1_000_000.0;
                    }
                    eff_is_malicious = eff_is_malicious || ext_analysis.is_malicious;
                }
            }
        }

        let mut detected_web3_surface: Vec<String> = Vec::new();
        let delta = match baseline_html {
            Some(ref base) => {
                let base_prefix: String = base.chars().take(EVIDENCE_HTML_MAX_CHARS).collect();
                let d = compute_cloaking_delta(
                    &base_prefix,
                    &evidence_html,
                    baseline_status,
                    i64::from(status_code),
                );
                let domain = sanitize_target_url(&synapse.target_url)
                    .map(|(_, dom, _)| dom)
                    .unwrap_or_default();
                let base_analysis = analyze_html(&base_prefix);
                let is_static_web3_surface = is_symmetric_static_web3_surface(
                    &domain,
                    &synapse.target_url,
                    false,
                    d,
                    baseline_status,
                    i64::from(status_code),
                    &base_analysis.external_scripts,
                    &analysis.external_scripts,
                    &merged_signals,
                );
                if is_static_web3_surface {
                    detected_web3_surface = merged_signals.clone();
                    merged_signals.clear();
                    eff_risk_score = 0.0;
                    eff_is_malicious = false;
                    external_script_evidence = None;
                }
                d
            }
            None => {
                if eff_is_malicious {
                    eff_risk_score
                } else {
                    0.0
                }
            }
        };

        let status_class = if eff_is_malicious || (delta >= 0.5 && !merged_signals.is_empty()) {
            "cloaked_malicious"
        } else if matches!(status_code, 403 | 429 | 503) {
            "waf_blocked"
        } else {
            clean_or_phishing(&synapse.target_url, &evidence_html)
        };

        let mut out = json!({
            "dom_hash": analysis.dom_hash,
            "status_class": status_class,
            "drainer_signals": merged_signals,
            "cloaking_delta": delta,
            "risk_score": eff_risk_score,
            "status_code": status_code,
            "redirect_chain": redirect_chain,
            "evidence_html": evidence_html,
            "rpc_calls": bridge_rpc_calls,
            "external_scripts_inspected": external_scripts_inspected,
            "probe_timestamp_utc": witness_meta["probe_timestamp_utc"],
            "resolved_target_ip": witness_meta["resolved_target_ip"],
            "dns_answers": witness_meta["dns_answers"],
            "tls_cert_sha256": witness_meta["tls_cert_sha256"],
            "sandbox_mode": witness_meta["sandbox_mode"],
        });
        if !detected_web3_surface.is_empty() {
            if let Some(obj) = out.as_object_mut() {
                obj.insert(
                    "detected_web3_surface".to_string(),
                    json!(detected_web3_surface),
                );
            }
        }
        if !probe_dom_hash.is_empty() {
            if let Some(obj) = out.as_object_mut() {
                obj.insert("body_sha256".to_string(), Value::String(probe_dom_hash));
            }
        }
        if let Some((snippet, snippet_sha, urls)) = external_script_evidence {
            if let Some(obj) = out.as_object_mut() {
                obj.insert(
                    "external_script_evidence".to_string(),
                    Value::String(snippet),
                );
                obj.insert(
                    "external_script_sha256".to_string(),
                    Value::String(snippet_sha),
                );
                obj.insert("external_script_urls".to_string(), json!(urls));
            }
        }
        if let Some(token) = extract_vantage_beacon(&html) {
            if let Some(obj) = out.as_object_mut() {
                obj.insert("beacon_token".to_string(), Value::String(token));
            }
        }
        out
    };

    finalize_probe(cfg, synapse, output, start, tlsn_task).await
}

/// This miner's own early-warning lists whose deadline (06:00 UTC on the round's day) has passed and
/// that are not settled yet, newest first. Mirrors Python `subnet.early_warning.load_reveals`.
fn load_reveals(dir: &std::path::Path) -> Vec<Value> {
    const RESOLVE_DAYS: i64 = 7;
    let Ok(entries) = std::fs::read_dir(dir.join("claims")) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    paths.sort_unstable_by(|a, b| b.cmp(a));
    let now = Utc::now().naive_utc();
    paths
        .iter()
        .take(RESOLVE_DAYS as usize + 2)
        .filter_map(|p| serde_json::from_slice::<Value>(&std::fs::read(p).ok()?).ok())
        .filter(|claims| {
            let deadline = claims
                .get("round")
                .and_then(Value::as_str)
                .and_then(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d").ok())
                .and_then(|d| d.and_hms_opt(6, 0, 0));
            deadline.is_some_and(|d| d <= now && now - d <= TimeDelta::days(RESOLVE_DAYS))
        })
        .collect()
}

async fn finalize_probe(
    cfg: &MinerConfig,
    mut synapse: VantageProbeSynapse,
    output: Value,
    start: Instant,
    tlsn_task: Option<tokio::task::JoinHandle<Value>>,
) -> VantageProbeSynapse {
    let elapsed_ms = ((start.elapsed().as_secs_f64() * 1000.0) * 1000.0).round() / 1000.0;
    let mut output = output;
    if let (Some(dir), Some(obj)) = (&cfg.early_warning_dir, output.as_object_mut()) {
        let reveals = load_reveals(dir);
        if !reveals.is_empty() {
            obj.insert("early_warning_reveals".to_string(), json!(reveals));
        }
    }
    if cfg.witness_keypair.is_some() || cfg.witness_secret.is_some() {
        let miner_hk = cfg
            .hotkey
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| cfg.keypair.as_ref().map(|kp| kp.ed25519_hotkey()));
        let anchor_id = lookup_anchor_coord(&cfg.region)
            .map(|a| a.anchor_id)
            .unwrap_or_else(|| "anchor-apac-sg".to_string());
        let att = RttAttestation {
            anchor_id,
            miner_uid: cfg.uid as u64,
            hotkey: miner_hk,
            nonce: sha256_hex(Uuid::new_v4().as_bytes())[..24].to_string(),
            observed_rtt_ms: elapsed_ms.max(0.001),
            measured_at_ms: Utc::now().timestamp_millis(),
            observed_ip: None,
        };
        let att_bytes = canonical_rtt_attestation_bytes(&att);
        if let Some(obj) = output.as_object_mut() {
            obj.insert("rtt_attestation".to_string(), json!(att));
            if let Some(ref wkp) = cfg.witness_keypair {
                let hsig = wkp.sign_hybrid(&att_bytes, CTX_WITNESS_V1);
                obj.insert("rtt_hybrid_signature".to_string(), json!(hsig));
            }
            if let Some(ref wsec) = cfg.witness_secret {
                if let Ok(sig_hex) = hmac_sha256_hex(wsec, &att_bytes) {
                    obj.insert("rtt_signature".to_string(), json!(sig_hex));
                }
            }
        }
    }
    let dom_hash = output
        .get("dom_hash")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    synapse.miner_uid = Some(cfg.uid);
    synapse.claimed_region = Some(cfg.region.clone());
    synapse.asn = Some(cfg.asn.clone());
    synapse.asn_tier = cfg.asn_tier.clone();
    synapse.ip_prefix_hash = Some(cfg.ip_prefix_hash.clone());
    synapse.dom_hash = Some(if dom_hash.is_empty() {
        sha256_hex(b"")
    } else {
        dom_hash
    });
    synapse.status_class = output
        .get("status_class")
        .and_then(Value::as_str)
        .unwrap_or("clean")
        .to_string();
    synapse.drainer_signals = output
        .get("drainer_signals")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToString::to_string)
                .collect()
        })
        .unwrap_or_default();
    synapse.cloaking_delta = output
        .get("cloaking_delta")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    if let Some(task) = tlsn_task {
        let witness = task
            .await
            .unwrap_or_else(|e| json!({"error": format!("task: {e}")}));
        if let Some(obj) = output.as_object_mut() {
            obj.insert("tlsn_witness".to_string(), witness);
        }
    }
    synapse.result = output;
    synapse.evidence_hash = Some(compute_evidence_hash(&synapse));
    synapse.latency_ms = Some(elapsed_ms);

    if let Some(ref signer) = cfg.sr25519_signer {
        synapse.signer_hotkey = Some(
            cfg.self_hotkey()
                .unwrap_or_else(|| signer.ss58().to_string()),
        );
        btauth::sign_synapse_sr25519(&mut synapse, signer);
    } else if let Some(ref kp) = cfg.keypair {
        let hk = cfg
            .hotkey
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| kp.ed25519_hotkey());
        synapse.signer_hotkey = Some(hk);
        let _ = sign_synapse_hybrid(&mut synapse, kp);
    } else {
        if let Some(ref hk) = cfg.hotkey {
            synapse.signer_hotkey = Some(hk.clone());
        }
        if let Some(ref sec) = cfg.hmac_secret {
            let _ = sign_synapse(&mut synapse, sec);
        }
    }

    synapse
}

async fn miner_health(State(state): State<MinerState>) -> Json<Value> {
    let ed25519_pubkey = state
        .cfg
        .keypair
        .as_ref()
        .map(|kp| kp.public_key().ed25519_pk_hex);
    let hotkey = state
        .cfg
        .hotkey
        .clone()
        .or_else(|| state.cfg.keypair.as_ref().map(|kp| kp.ed25519_hotkey()));
    Json(json!({
        "status": "ok",
        "uid": state.cfg.uid,
        "region": state.cfg.region,
        "asn": state.cfg.asn,
        "asn_tier": state.cfg.asn_tier,
        "hotkey": hotkey,
        "ed25519_pubkey": ed25519_pubkey,
        "auth_required": !state.cfg.allow_open,
    }))
}

async fn miner_probe(
    State(state): State<MinerState>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<VantageProbeSynapse>, (StatusCode, Json<Value>)> {
    let btauth_request = !state.cfg.allow_open
        && btauth::has_btauth_headers(|name: &str| {
            let v = header_value(&headers, name);
            (!v.is_empty()).then_some(v)
        });
    if !state.cfg.allow_open && state.cfg.require_btauth && !btauth_request {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "unauthorised: btauth/1 signed request required"})),
        ));
    }
    if !state.cfg.allow_open && !btauth_request {
        let missing = [HDR_HOTKEY, HDR_SIGNATURE, HDR_TIMESTAMP, HDR_NONCE]
            .iter()
            .any(|h| header_value(&headers, h).is_empty());
        if missing {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"detail": "unauthorised: missing caller credentials"})),
            ));
        }
    }

    if body.len() > MAX_PROBE_REQUEST_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"detail": "request body too large"})),
        ));
    }

    let synapse: VantageProbeSynapse = serde_json::from_slice(&body).map_err(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"detail": format!("invalid json body: {e}")})),
        )
    })?;
    synapse.validate_required().map_err(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"detail": e.to_string()})),
        )
    })?;

    let caller_hotkey = if btauth_request {
        // The signature covers the raw body bytes and the request target exactly as sent.
        let path = uri
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| uri.path().to_string());
        check_btauth_caller(&state, &headers, &body, method.as_str(), &path)?
    } else {
        check_caller_auth(&state, &headers, &synapse)?;
        header_value(&headers, HDR_HOTKEY)
    };
    check_caller_budget(&state, &caller_hotkey, &synapse.target_url)?;

    let handled = handle_synapse(&state.cfg, synapse).await;
    Ok(Json(handled))
}

/// Build the Axum router for a Vantage Geo-Miner node.
pub fn miner_router(cfg: MinerConfig) -> Router {
    let state = MinerState::new(cfg);
    Router::new()
        .route("/health", get(miner_health))
        .route("/probe", post(miner_probe))
        .route("/VantageProbeSynapse", post(miner_probe))
        .layer(DefaultBodyLimit::max(MAX_PROBE_REQUEST_BYTES))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reveals_only_own_lists_between_deadline_and_settlement() {
        let dir = std::env::temp_dir().join(format!("vantage-ew-{}", Uuid::new_v4().simple()));
        let claims = dir.join("claims");
        assert!(load_reveals(&dir).is_empty());
        std::fs::create_dir_all(&claims).unwrap();
        let day = |ago: i64| {
            (Utc::now() - TimeDelta::days(ago))
                .format("%Y-%m-%d")
                .to_string()
        };
        for ago in [-1, 2, 9] {
            let body = json!({"round": day(ago), "sites": ["evil.example"]});
            std::fs::write(claims.join(format!("{}.json", day(ago))), body.to_string()).unwrap();
        }
        std::fs::write(claims.join("broken.json"), "{").unwrap();
        let found = load_reveals(&dir);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            found,
            vec![json!({"round": day(2), "sites": ["evil.example"]})]
        );
    }
}
