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
const UINT255_MIN_DEC: &str =
    "57896044618658097711785492504343953926634992332820282019728792003956564819968";
const UINT159_MIN_DEC: &str = "730750818665451459101842416358141509827966271488";
const VERIFIED_HIJACK_MSG: &str =
    "Suspicious non-canonical unlimited spender on verified origin (possible frontend hijack)";

const CANONICAL_PROTOCOL_SPENDERS: [&str; 14] = [
    "0x000000000022d473030f116ddee9f6b43ac78ba3", // Permit2
    "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad", // Uniswap UniversalRouter
    "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45", // Uniswap V3 Router
    "0x00000000000000adc04c56bf30ac9d3c0aaf14dc", // Seaport 1.5
    "0x0000000000000068f116a894984e2db1123eb395", // Seaport 1.6
    "0x1111111254eeb25477b68fb85ed929f73a960582", // 1inch Router v5
    "0x111111125421ca6dc452d289314280a0f8842a65", // 1inch Router v6
    "0xc92e8bdf79f0507f65a392b0ab4667716bfe0110", // CoW VaultRelayer
    "0x87870bca3f3fd6335c3f4ce8392d69350b4fa4e2", // Aave v3 Pool
    "0x888888888889758f76e7103c6cbf23abbf58f946", // Pendle Router
    "0xcf77a3ba9a5ca399b7c97c74d54e5b1beb874e43", // Aerodrome Router
    "0xbbbbbbbbbb9cc5e90e3b3af64bdaf62c37eeffcb", // Morpho Blue
    "0x13f4ea83d0bd40e75c8222255bc855a974568dd4", // PancakeSwap SmartRouter
    "0xba12222222228d8ba445958a75a0704d566bf2c8", // Balancer Vault
];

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
        "0x39509351" => Some("ERC20 increaseAllowance"),
        "0xa22cb465" => Some("setApprovalForAll"),
        "0xd505accf" => Some("ERC20 permit"),
        "0x30f28b7a" => Some("Permit2 permitTransferFrom"),
        "0xfb0f3ee1" => Some("Seaport fulfillBasicOrder"),
        "0xb3a34c4c" => Some("Seaport fulfillOrder"),
        "0x3593564c" => Some("UniversalRouter execute"),
        _ => None,
    }
}

fn is_canonical_spender(addr: &str) -> bool {
    let norm = addr.trim().to_lowercase();
    CANONICAL_PROTOCOL_SPENDERS.contains(&norm.as_str())
}

fn normalize_evm_addr(raw: &str) -> Option<String> {
    let norm = raw.trim().to_lowercase();
    let hex_part = norm.strip_prefix("0x")?;
    if hex_part.len() == 40 && hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(format!("0x{hex_part}"))
    } else {
        None
    }
}

fn decimal_ge(raw_digits: &str, threshold: &str) -> bool {
    let trimmed = raw_digits.trim_start_matches('0');
    let norm = if trimmed.is_empty() { "0" } else { trimmed };
    if norm.len() != threshold.len() {
        return norm.len() > threshold.len();
    }
    norm >= threshold
}

fn hex_ge_bits(raw_hex: &str, bits_threshold: usize) -> bool {
    let stripped = raw_hex.trim_start_matches('0');
    if stripped.is_empty() {
        return false;
    }
    let min_nibbles = bits_threshold / 4; // 160 -> 40, 256 -> 64
    if stripped.len() > min_nibbles {
        return true;
    }
    if stripped.len() == min_nibbles {
        // High bit (2^(bits_threshold - 1)) is set when top hex digit is >= '8'
        return stripped
            .as_bytes()
            .first()
            .is_some_and(|b| matches!(b, b'8'..=b'9' | b'a'..=b'f'));
    }
    false
}

fn value_is_unlimited_amount(value: &Value, is_permit2_ctx: bool, depth: usize) -> bool {
    if depth > 16 {
        return false;
    }
    match value {
        Value::String(s) => {
            let norm = s.trim().to_lowercase();
            if let Some(raw_hex) = norm.strip_prefix("0x") {
                if !raw_hex.is_empty() && raw_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    if hex_ge_bits(raw_hex, 256) {
                        return true;
                    }
                    if is_permit2_ctx && hex_ge_bits(raw_hex, 160) {
                        return true;
                    }
                }
                return raw_hex.len() >= 64 && raw_hex.contains(UINT256_MAX_HEX);
            }
            if !norm.is_empty() && norm.bytes().all(|b| b.is_ascii_digit()) {
                if decimal_ge(&norm, UINT255_MIN_DEC) {
                    return true;
                }
                if is_permit2_ctx && decimal_ge(&norm, UINT159_MIN_DEC) {
                    return true;
                }
            }
            norm == UINT256_MAX_DEC
        }
        Value::Number(n) => {
            let text = n.to_string();
            if text.bytes().all(|b| b.is_ascii_digit()) {
                if decimal_ge(&text, UINT255_MIN_DEC) {
                    return true;
                }
                if is_permit2_ctx && decimal_ge(&text, UINT159_MIN_DEC) {
                    return true;
                }
            }
            text == UINT256_MAX_DEC
        }
        Value::Object(map) => map
            .values()
            .any(|v| value_is_unlimited_amount(v, is_permit2_ctx, depth + 1)),
        Value::Array(arr) => arr
            .iter()
            .any(|v| value_is_unlimited_amount(v, is_permit2_ctx, depth + 1)),
        _ => false,
    }
}

fn collect_typed_data_spenders(value: &Value, out: &mut Vec<String>, depth: usize) {
    if depth > 16 {
        return;
    }
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let k_low = k.trim().to_lowercase();
                if k_low == "spender" || k_low == "operator" {
                    if let Some(raw) = v.as_str() {
                        if let Some(addr) = normalize_evm_addr(raw) {
                            if !out.contains(&addr) {
                                out.push(addr);
                            }
                        }
                    }
                }
                collect_typed_data_spenders(v, out, depth + 1);
            }
        }
        Value::Array(arr) => {
            for v in arr {
                collect_typed_data_spenders(v, out, depth + 1);
            }
        }
        _ => {}
    }
}

#[derive(Default)]
struct RpcPayloadInspection {
    hard_reasons: Vec<String>,
    unverified_block_reasons: Vec<String>,
    verified_hijack_reasons: Vec<String>,
    bounded_warnings: Vec<String>,
}

impl RpcPayloadInspection {
    fn push_unique(vec: &mut Vec<String>, msg: String) {
        if !vec.contains(&msg) {
            vec.push(msg);
        }
    }
}

fn inspect_tx_call_object(obj: &serde_json::Map<String, Value>, out: &mut RpcPayloadInspection) {
    let to_addr = obj
        .get("to")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let targets_permit2 = to_addr == PERMIT2_ADDRESS;
    if targets_permit2 {
        RpcPayloadInspection::push_unique(
            &mut out.unverified_block_reasons,
            "Transaction targets Permit2 contract".to_string(),
        );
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
            let tail = rest.get(8..).unwrap_or("");
            if matches!(selector.as_str(), "0x095ea7b3" | "0x39509351") {
                let label = dangerous_selector_label(&selector).unwrap_or("ERC20 approval");
                let has_valid_args = rest.len() >= 136
                    && rest.as_bytes()[..136].iter().all(|b| b.is_ascii_hexdigit());
                if has_valid_args {
                    let spender = format!("0x{}", &rest[32..72]);
                    let byte36 = u8::from_str_radix(&rest[72..74], 16).unwrap_or(0x80);
                    let is_unlimited = (byte36 & 0x80) != 0 || tail.contains(UINT256_MAX_HEX);
                    if !is_unlimited && !targets_permit2 {
                        RpcPayloadInspection::push_unique(
                            &mut out.bounded_warnings,
                            format!("Bounded approval {selector} ({label}) for spender {spender} (< 2^255)"),
                        );
                    } else {
                        RpcPayloadInspection::push_unique(
                            &mut out.unverified_block_reasons,
                            format!("Dangerous selector {selector} ({label})"),
                        );
                        if is_unlimited {
                            RpcPayloadInspection::push_unique(
                                &mut out.unverified_block_reasons,
                                "Unlimited uint256 approval detected in calldata".to_string(),
                            );
                            if !is_canonical_spender(&spender) {
                                RpcPayloadInspection::push_unique(
                                    &mut out.verified_hijack_reasons,
                                    VERIFIED_HIJACK_MSG.to_string(),
                                );
                            }
                        }
                    }
                } else {
                    RpcPayloadInspection::push_unique(
                        &mut out.unverified_block_reasons,
                        format!("Dangerous selector {selector} ({label})"),
                    );
                    if tail.contains(UINT256_MAX_HEX) {
                        RpcPayloadInspection::push_unique(
                            &mut out.unverified_block_reasons,
                            "Unlimited uint256 approval detected in calldata".to_string(),
                        );
                    }
                }
            } else {
                if let Some(label) = dangerous_selector_label(&selector) {
                    RpcPayloadInspection::push_unique(
                        &mut out.unverified_block_reasons,
                        format!("Dangerous selector {selector} ({label})"),
                    );
                }
                if tail.contains(UINT256_MAX_HEX) {
                    RpcPayloadInspection::push_unique(
                        &mut out.unverified_block_reasons,
                        "Unlimited uint256 approval detected in calldata".to_string(),
                    );
                }
            }
        } else if rest.contains(UINT256_MAX_HEX) {
            RpcPayloadInspection::push_unique(
                &mut out.unverified_block_reasons,
                "Unlimited uint256 approval detected in calldata".to_string(),
            );
        }
    }
}

fn inspect_rpc_payload_detailed(method: &str, params: &Value) -> RpcPayloadInspection {
    let mut out = RpcPayloadInspection::default();
    let method_lower = method.trim().to_lowercase();
    let params_list: Vec<&Value> = match params {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(_) => vec![params],
        _ => Vec::new(),
    };

    if method_lower == "eth_sign" {
        RpcPayloadInspection::push_unique(
            &mut out.hard_reasons,
            "Blind raw message signing (eth_sign) is high-risk".to_string(),
        );
    }

    if matches!(
        method_lower.as_str(),
        "eth_sendtransaction" | "eth_signtransaction"
    ) {
        for item in &params_list {
            if let Some(obj) = item.as_object() {
                inspect_tx_call_object(obj, &mut out);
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
                        inspect_tx_call_object(obj, &mut out);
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
            let is_permit_primary = PERMIT_PRIMARY_TYPES.contains(&primary_lower.as_str())
                || primary_lower.contains("permit");
            if is_permit_primary {
                RpcPayloadInspection::push_unique(
                    &mut out.unverified_block_reasons,
                    format!("Permit typed-data signature ({primary_raw})"),
                );
            }
            let mut is_permit2_domain = false;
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
                    is_permit2_domain = true;
                    RpcPayloadInspection::push_unique(
                        &mut out.unverified_block_reasons,
                        "Permit2 typed-data signature target detected".to_string(),
                    );
                }
            }
            if let Some(msg_val) = typed.get("message") {
                let permit_ctx = is_permit_primary || is_permit2_domain;
                if value_is_unlimited_amount(msg_val, permit_ctx, 0) {
                    RpcPayloadInspection::push_unique(
                        &mut out.unverified_block_reasons,
                        "Unlimited uint256 approval in typed data".to_string(),
                    );
                    if permit_ctx {
                        let mut spenders = Vec::new();
                        collect_typed_data_spenders(msg_val, &mut spenders, 0);
                        if spenders.iter().any(|s| !is_canonical_spender(s)) {
                            RpcPayloadInspection::push_unique(
                                &mut out.verified_hijack_reasons,
                                VERIFIED_HIJACK_MSG.to_string(),
                            );
                        }
                    }
                }
            }
        }
    }

    out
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
    let mut origin_is_clean_https = false;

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
                } else if is_https_origin && !is_puny {
                    if is_verified_defi_origin(dom, &state.cfg.verified_origins) {
                        origin_is_verified_https = true;
                    } else {
                        origin_is_clean_https = true;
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

    let inspection = inspect_rpc_payload_detailed(&req.method, &req.params);
    for r in inspection.hard_reasons {
        RpcPayloadInspection::push_unique(&mut reasons, r);
    }
    if origin_is_verified_https {
        for r in inspection.verified_hijack_reasons {
            RpcPayloadInspection::push_unique(&mut reasons, r);
        }
        for w in inspection.unverified_block_reasons {
            RpcPayloadInspection::push_unique(&mut warnings, w);
        }
        for w in inspection.bounded_warnings {
            RpcPayloadInspection::push_unique(&mut warnings, w);
        }
    } else if origin_is_clean_https {
        for r in inspection.unverified_block_reasons {
            RpcPayloadInspection::push_unique(&mut reasons, r);
        }
        for w in inspection.bounded_warnings {
            RpcPayloadInspection::push_unique(&mut warnings, w);
        }
    } else {
        for r in inspection.unverified_block_reasons {
            RpcPayloadInspection::push_unique(&mut reasons, r);
        }
        for r in inspection.bounded_warnings {
            RpcPayloadInspection::push_unique(&mut reasons, r);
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

    if origin_is_clean_https && !warnings.is_empty() {
        return Ok(Json(json!({
            "jsonrpc": "2.0",
            "id": req.id,
            "allowed": true,
            "blocked": false,
            "verdict": "SAFE_PASS_BOUNDED_APPROVAL",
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
