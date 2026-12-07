//! Pre-click URL check (`GET /v1/check`) and EIP-1193 RPC transaction guard (`POST /v1/rpc`).

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};

use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};

use vantage_core::prober::{has_punycode_label, sanitize_target_url};
use vantage_core::registry::build_registry_commitment;

use super::auth::{check_sliding_bucket, client_ip_str};
use super::db::open_read_conn;
use super::{api_err, db_err, join_err, normalize_region, ApiErr, GatewayState, PERMIT2_ADDRESS};

const UINT256_MAX_HEX: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const UINT256_MAX_DEC: &str =
    "115792089237316195423570985008687907853269984665640564039457584007913129639935";

const PERMIT_PRIMARY_TYPES: [&str; 6] = [
    "permit",
    "permitsingle",
    "permitbatch",
    "permittransferfrom",
    "permitbatchtransferfrom",
    "permitwitnesstransferfrom",
];

const VERIFIED_DEFI_ORIGINS: [&str; 14] = [
    "app.uniswap.org",
    "uniswap.org",
    "opensea.io",
    "app.aave.com",
    "app.1inch.io",
    "blur.io",
    "app.compound.finance",
    "app.curve.fi",
    "stake.lido.fi",
    "lido.fi",
    "app.ens.domains",
    "app.safe.global",
    "jup.ag",
    "raydium.io",
];

fn normalize_origin_host_token(raw: &str) -> String {
    let trimmed = raw.trim().to_lowercase();
    if let Ok(parsed) = reqwest::Url::parse(&trimmed) {
        if let Some(h) = parsed.host_str() {
            return h.trim_end_matches('.').to_lowercase();
        }
    }
    trimmed
        .trim_end_matches('/')
        .trim_end_matches('.')
        .to_string()
}

fn is_verified_defi_origin(domain: &str, cfg_overrides: &BTreeSet<String>) -> bool {
    let norm = domain.trim().trim_end_matches('.').to_lowercase();
    if norm.is_empty() {
        return false;
    }
    if VERIFIED_DEFI_ORIGINS.contains(&norm.as_str()) {
        return true;
    }
    if cfg_overrides
        .iter()
        .any(|o| normalize_origin_host_token(o) == norm)
    {
        return true;
    }
    std::env::var("VANTAGE_VERIFIED_ORIGINS")
        .ok()
        .is_some_and(|raw| {
            raw.split(',')
                .map(normalize_origin_host_token)
                .filter(|s| !s.is_empty())
                .any(|h| h == norm)
        })
}

pub(crate) fn is_loopback_host(host: &str) -> bool {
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

pub(crate) enum LookupErr {
    Validation(String),
    Db(rusqlite::Error),
}

pub(crate) fn lookup_preclick_verdict_sync(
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
pub(crate) struct CheckQuery {
    url: String,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    target_region: Option<String>,
}

pub(crate) async fn check_url(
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
pub(crate) struct RpcGuardRequest {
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
    if let Some(rest) = raw_data.strip_prefix("0x") {
        let sel_hex: String = rest.chars().take(8).collect();
        if sel_hex.len() == 8 && sel_hex.is_ascii() {
            let selector = format!("0x{sel_hex}");
            if let Some(label) = dangerous_selector_label(&selector) {
                add_reason(format!("Dangerous selector {selector} ({label})"));
            }
            if rest[8..].contains(UINT256_MAX_HEX) {
                add_reason("Unlimited uint256 approval detected in calldata".to_string());
            }
        } else if rest.contains(UINT256_MAX_HEX) {
            add_reason("Unlimited uint256 approval detected in calldata".to_string());
        }
    }
}

pub(crate) fn inspect_rpc_payload(method: &str, params: &Value) -> Vec<String> {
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

pub(crate) async fn rpc_guard(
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
    let mut warnings = Vec::new();
    let mut registry_commitment = Value::Null;
    let mut origin_is_verified_https = false;

    let origin_str = req.origin.as_deref().unwrap_or("").trim().to_string();
    let origin_lower = origin_str.to_lowercase();
    let is_https_origin = origin_lower.starts_with("https://");
    if !origin_str.is_empty() && (origin_lower.starts_with("http://") || is_https_origin) {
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
                let dom = origin_check
                    .get("domain")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let is_blocked = origin_check.get("blocked").and_then(Value::as_bool) == Some(true);
                let is_puny = origin_check
                    .get("punycode_homograph")
                    .and_then(Value::as_bool)
                    == Some(true);
                if is_blocked {
                    if origin_check.get("verdict").and_then(Value::as_str)
                        == Some("BLOCKED_CLOAKED_DRAINER")
                    {
                        reasons.push(format!("Origin flagged as cloaked drainer ({dom})"));
                    } else if is_puny {
                        reasons.push(format!("Origin uses punycode homograph ({dom})"));
                    }
                    if let Some(rc) = origin_check.get("registry_commitment") {
                        registry_commitment = rc.clone();
                    }
                } else if is_https_origin
                    && !is_puny
                    && is_verified_defi_origin(dom, &state.cfg.verified_origins)
                {
                    origin_is_verified_https = true;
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

    let method_lower = req.method.trim().to_lowercase();
    for r in inspect_rpc_payload(&req.method, &req.params) {
        if origin_is_verified_https && method_lower != "eth_sign" {
            if !warnings.contains(&r) {
                warnings.push(r);
            }
        } else if !reasons.contains(&r) {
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

    if origin_is_verified_https {
        return Ok(Json(json!({
            "jsonrpc": "2.0",
            "id": req.id,
            "allowed": true,
            "blocked": false,
            "verdict": "SAFE_PASS_VERIFIED_ORIGIN",
            "reasons": [],
            "warnings": warnings,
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
