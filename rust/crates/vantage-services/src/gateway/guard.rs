//! Pre-click URL check (`GET /v1/check`) and EIP-1193 RPC transaction guard (`POST /v1/rpc`).

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use reqwest::redirect::Policy;
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};

use vantage_core::drainer::analyze_phishing_lure;
use vantage_core::prober::{has_punycode_label, sanitize_target_url, validate_public_host};
use vantage_core::registry::build_registry_commitment;
use vantage_core::tier0_sim::{simulate_tier0, Tier0SimulationRequest};

use super::auth::{check_sliding_bucket, client_ip_str};
use super::db::open_read_conn;
use super::{api_err, db_err, join_err, normalize_region, ApiErr, GatewayState, PERMIT2_ADDRESS};

const UINT256_MAX_HEX: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const UINT256_MAX_DEC: &str =
    "115792089237316195423570985008687907853269984665640564039457584007913129639935";
const UINT255_MIN_DEC: &str =
    "57896044618658097711785492504343953926634992332820282019728792003956564819968";
const UINT159_MIN_DEC: &str = "730750818665451459101842416358141509827966271488";
const UINT160_MAX_HEX: &str = "ffffffffffffffffffffffffffffffffffffffff";
const VERIFIED_HIJACK_MSG: &str =
    "Suspicious non-canonical unlimited spender on verified origin (possible frontend hijack)";
const VERIFIED_MULTICALL_HIJACK_MSG: &str =
    "Non-canonical multicall target on verified origin (possible frontend hijack)";
const VERIFIED_ROUTER_HIJACK_MSG: &str =
    "Non-canonical router/marketplace target on verified origin (possible frontend hijack)";
const VERIFIED_ERC20_TRANSFER_MSG: &str =
    "Unexpected ERC20 transfer to non-canonical address (possible drain)";
const VERIFIED_SWEEP_MSG: &str = "Unexpected asset transfer / sweep on DeFi origin";
const SEAPORT_1_5_ADDRESS: &str = "0x00000000000000adc04c56bf30ac9d3c0aaf14dc";
const SEAPORT_1_6_ADDRESS: &str = "0x0000000000000068f116a894984e2db1123eb395";
const ZERO_EVM_ADDRESS: &str = "0x0000000000000000000000000000000000000000";
const SEAPORT_TYPED_DATA_MSG: &str = "Seaport typed-data order signature detected";
const SEAPORT_ZERO_CONSIDERATION_MSG: &str =
    "Seaport zero-consideration / stolen-proceeds typed-data order (possible NFT drain)";
const SIMULATION_REVERT_MSG: &str =
    "Upstream eth_call simulation reverted (possible trap or hijack)";
const SIMULATION_RPC_TIMEOUT: Duration = Duration::from_secs(2);
const SIMULATION_RPC_MAX_BYTES: usize = 64 * 1024;

const CANONICAL_NATIVE_ETH_TARGETS: [&str; 2] = [
    "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2", // WETH9
    "0xae7ab96520de3a18e5e111b5eaab095312d7fe84", // Lido stETH
];

const CANONICAL_PROTOCOL_SPENDERS: [&str; 20] = [
    "0x000000000022d473030f116ddee9f6b43ac78ba3", // Permit2
    "0x3fc91a3afd70395cd496c647d5a6cc9d4b2b7fad", // Uniswap UniversalRouter
    "0x6ff5693b99212da76ad316178a184ab56d299b43", // Uniswap UniversalRouter v2 / Base
    "0xef1c6e67703c7bd7107eed8303fbe6ec2554bf6b", // Uniswap UniversalRouter v1
    "0x68b3465833fb72a70ecdf485e0e4c7bd8665fc45", // Uniswap V3 Router
    "0x2626664c2603336e57b271c5c0b26f421741e481", // Uniswap SwapRouter02 Base
    "0x00000000000001ad428e4906ae43d8f9852d0dd6", // Seaport 1.4
    "0x00000000000000adc04c56bf30ac9d3c0aaf14dc", // Seaport 1.5
    "0x0000000000000068f116a894984e2db1123eb395", // Seaport 1.6
    "0x1111111254eeb25477b68fb85ed929f73a960582", // 1inch Router v5
    "0x111111125421ca6dc452d289314280a0f8842a65", // 1inch Router v6
    "0xc92e8bdf79f0507f65a392b0ab4667716bfe0110", // CoW VaultRelayer
    "0x9008d19f58aabd9ed0d60971565aa8510560ab41", // CoW GPv2Settlement
    "0x87870bca3f3fd6335c3f4ce8392d69350b4fa4e2", // Aave v3 Pool
    "0x888888888889758f76e7103c6cbf23abbf58f946", // Pendle Router
    "0xcf77a3ba9a5ca399b7c97c74d54e5b1beb874e43", // Aerodrome Router
    "0xbbbbbbbbbb9cc5e90e3b3af64bdaf62c37eeffcb", // Morpho Blue
    "0x13f4ea83d0bd40e75c8222255bc855a974568dd4", // PancakeSwap SmartRouter
    "0x1b81d678ffb9c0263b24a97847620c99d213eb14", // PancakeSwap V3 SmartRouter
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

const VERIFIED_DEFI_ORIGINS: [&str; 34] = [
    "app.uniswap.org",
    "uniswap.org",
    "opensea.io",
    "app.aave.com",
    "app.1inch.io",
    "blur.io",
    "app.compound.finance",
    "app.compound.xyz",
    "app.curve.fi",
    "curve.fi",
    "stake.lido.fi",
    "lido.fi",
    "app.ens.domains",
    "app.safe.global",
    "jup.ag",
    "raydium.io",
    "orca.so",
    "marinade.finance",
    "tensor.trade",
    "magiceden.io",
    "app.pendle.finance",
    "swap.cow.fi",
    "pancakeswap.finance",
    "pancake.xyz",
    "app.morpho.org",
    "aerodrome.finance",
    "app.balancer.fi",
    "app.gmx.io",
    "app.ethena.fi",
    "stargate.finance",
    "app.eigenlayer.xyz",
    "eigenlayer.xyz",
    "app.hyperliquid.xyz",
    "polymarket.com",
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

pub(crate) fn is_verified_defi_origin(domain: &str, cfg_overrides: &BTreeSet<String>) -> bool {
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

pub(crate) fn is_verified_defi_origin_default(domain: &str) -> bool {
    is_verified_defi_origin(domain, &BTreeSet::new())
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
            "SELECT is_cloaked, status_class, cloaking_delta, risk_score, drainer_signals, evidence_hash, execution_mode, target_region, regional_json
             FROM scans
             WHERE sanitized_url = ?1 AND target_region = ?2 AND is_simulated = 0
             ORDER BY last_seen_at DESC, id DESC LIMIT 1",
            vec![sanitized_url.clone(), norm_region.to_string()],
        ),
        (
            "SELECT is_cloaked, status_class, cloaking_delta, risk_score, drainer_signals, evidence_hash, execution_mode, target_region, regional_json
             FROM scans
             WHERE sanitized_url = ?1 AND is_simulated = 0
             ORDER BY last_seen_at DESC, id DESC LIMIT 1",
            vec![sanitized_url.clone()],
        ),
    ];
    if !is_loopback_host(&domain) {
        queries.push((
            "SELECT is_cloaked, status_class, cloaking_delta, risk_score, drainer_signals, evidence_hash, execution_mode, target_region, regional_json
             FROM scans
             WHERE domain = ?1 AND is_simulated = 0 AND (is_cloaked = 1 OR status_class = 'phishing_risk') AND execution_mode = 'validator_consensus'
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
                    r.get::<_, String>(1)?,
                    r.get::<_, f64>(2)?,
                    r.get::<_, f64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                ))
            })
            .optional()
        } else {
            conn.query_row(sql, params![args[0]], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, f64>(2)?,
                    r.get::<_, f64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                ))
            })
            .optional()
        };
        if let Some(row) = res.map_err(LookupErr::Db)? {
            found = Some(row);
            break;
        }
    }

    if let Some((
        cloaked_int,
        mut row_status_class,
        delta,
        mut risk,
        sigs_raw,
        ev_hash,
        exec_mode,
        row_region,
        regional_raw,
    )) = found
    {
        let is_cloaked = cloaked_int != 0;
        let mut signals: Vec<String> = serde_json::from_str(&sigs_raw).unwrap_or_default();
        let url_phish = analyze_phishing_lure(&sanitized_url, &domain, "", "");
        if url_phish.is_phishing {
            for sig in &url_phish.signals {
                if !signals.contains(sig) {
                    signals.push(sig.clone());
                }
            }
            risk = risk.max(url_phish.risk_score).max(0.70);
            if !is_cloaked {
                row_status_class = "phishing_risk".to_string();
            }
        }
        let commitment = build_registry_commitment(&domain, &ev_hash, delta, &row_region);
        // A quiet page that no miner on a proven home or mobile network opened proves nothing: cloud
        // servers cannot see what a site shows to a home. Such a row can block, but never calls a
        // site safe. Loopback pages are the operator's own test canaries.
        let home_miner = serde_json::from_str::<Value>(&regional_raw)
            .is_ok_and(|v| v["opened_from_home_network"] == true);
        let confirmed =
            (exec_mode == "validator_consensus" && home_miner) || is_loopback_host(&domain);
        let (verdict, blocked) = if is_cloaked {
            ("BLOCKED_CLOAKED_DRAINER", true)
        } else if row_status_class == "phishing_risk" {
            ("BLOCKED_PHISHING_RISK", true)
        } else if punycode_homograph {
            risk = risk.max(0.75);
            if !signals.contains(&"punycode_homograph".to_string()) {
                signals.push("punycode_homograph".to_string());
            }
            ("BLOCKED_PUNYCODE_HOMOGRAPH", true)
        } else if confirmed {
            ("SAFE_PASS", false)
        } else {
            ("UNKNOWN_UNSCANNED", false)
        };
        return Ok(json!({
            "blocked": blocked,
            "verdict": verdict,
            "status_class": if blocked || confirmed { json!(row_status_class) } else { Value::Null },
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
            // Clients read a cached row that blocks nothing as "safe".
            "cached": blocked || confirmed,
        }));
    }

    if punycode_homograph {
        return Ok(json!({
            "blocked": true,
            "verdict": "BLOCKED_PUNYCODE_HOMOGRAPH",
            "status_class": "phishing_risk",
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

    let url_phish = analyze_phishing_lure(&sanitized_url, &domain, "", "");
    if url_phish.is_phishing {
        return Ok(json!({
            "blocked": true,
            "verdict": "BLOCKED_PHISHING_RISK",
            "status_class": "phishing_risk",
            "domain": domain,
            "sanitized_url": sanitized_url,
            "target_region": norm_region,
            "risk_score": url_phish.risk_score,
            "cloaking_delta": 0.0,
            "drainer_signals": url_phish.signals,
            "evidence_hash": Value::Null,
            "registry_commitment": Value::Null,
            "punycode_homograph": false,
            "execution_mode": "phishing_heuristic",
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
    #[serde(default, alias = "compare_residential")]
    residential: Option<bool>,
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
    let norm_region_c = norm_region.clone();
    let mut res = tokio::task::spawn_blocking(move || -> Result<Value, ApiErr> {
        let conn = open_read_conn(&db_path).map_err(|e| db_err("check_url_open", e))?;
        lookup_preclick_verdict_sync(&conn, &url_c, &norm_region_c).map_err(|err| match err {
            LookupErr::Validation(msg) => api_err(StatusCode::UNPROCESSABLE_ENTITY, msg),
            LookupErr::Db(e) => db_err("check_url_query", e),
        })
    })
    .await
    .map_err(|e| join_err("check_url", e))??;

    let is_blocked = res.get("blocked").and_then(Value::as_bool) == Some(true);
    let domain = res
        .get("domain")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let sanitized_url = res
        .get("sanitized_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    if !is_blocked && !domain.is_empty() {
        if let (Some(ref rpc_url), Some(ref reg_addr)) =
            (&state.cfg.evm_rpc_url, &state.cfg.registry_address)
        {
            if let Ok(onchain) = super::evm_registry::query_is_domain_flagged(
                rpc_url,
                reg_addr,
                &domain,
                &state.cfg.allow_loopback_ports,
                super::evm_registry::DEFAULT_EVM_RPC_TIMEOUT,
            )
            .await
            {
                if onchain.flagged {
                    let delta = f64::from(onchain.cloaking_delta_bps) / 10_000.0;
                    if let Some(obj) = res.as_object_mut() {
                        obj.insert("blocked".to_string(), json!(true));
                        obj.insert("verdict".to_string(), json!("BLOCKED_ONCHAIN_REGISTRY"));
                        obj.insert("risk_score".to_string(), json!(delta.max(0.85)));
                        obj.insert("cloaking_delta".to_string(), json!(delta));
                        obj.insert("execution_mode".to_string(), json!("onchain_evm_registry"));
                        obj.insert("onchain_registry".to_string(), json!(onchain));
                    }
                    return Ok(Json(res));
                }
            }
        }
    }

    if res.get("verdict").and_then(Value::as_str) == Some("UNKNOWN_UNSCANNED") {
        let queued = super::scan::maybe_enqueue_background_autoscan(
            &state,
            &sanitized_url,
            &domain,
            &norm_region,
        );
        if queued {
            if let Some(obj) = res.as_object_mut() {
                obj.insert("auto_scan_queued".to_string(), json!(true));
            }
        }
    }

    if q.residential == Some(true) {
        let has_miners =
            !state.cfg.miner_endpoints.is_empty() || !state.cfg.miner_bindings.is_empty();
        let exec_mode = res
            .get("execution_mode")
            .and_then(Value::as_str)
            .unwrap_or("");
        let auto_queued = res.get("auto_scan_queued").and_then(Value::as_bool) == Some(true);
        let from_home = exec_mode == "validator_consensus"
            && res.get("cached").and_then(Value::as_bool) == Some(true);
        if let Some(obj) = res.as_object_mut() {
            obj.insert(
                "residential_comparison".to_string(),
                json!({
                    "requested": true,
                    "region": norm_region,
                    "relay_configured": has_miners,
                    "compared_from_home_network": from_home,
                    "auto_scan_queued": auto_queued,
                    "status": if from_home {
                        "compared_from_home_network"
                    } else if auto_queued {
                        "residential_autoscan_queued"
                    } else if has_miners {
                        "relay_awaiting_residential_observation"
                    } else {
                        "relay_not_configured"
                    },
                }),
            );
        }
    }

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
    #[serde(default)]
    claimed_intent: Option<String>,
    #[serde(default)]
    known_counterparties: Vec<String>,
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
        "0x2b67b570" => Some("Permit2 permit"),
        "0x30f28b7a" => Some("Permit2 permitTransferFrom"),
        "0xac9650d8" | "0x5ae401dc" => Some("multicall"),
        "0xfb0f3ee1" => Some("Seaport fulfillBasicOrder"),
        "0xb3a34c4c" => Some("Seaport fulfillOrder"),
        "0x3593564c" => Some("UniversalRouter execute"),
        "0xa9059cbb" => Some("ERC20 transfer"),
        "0x23b872dd" => Some("ERC20 transferFrom"),
        "0x42842e0e" => Some("ERC721 safeTransferFrom"),
        "0xb88d4fde" => Some("ERC721 safeTransferFrom(data)"),
        _ => None,
    }
}

fn is_canonical_spender(addr: &str) -> bool {
    let norm = addr.trim().to_lowercase();
    CANONICAL_PROTOCOL_SPENDERS.contains(&norm.as_str())
}

fn is_canonical_native_eth_target(addr: &str) -> bool {
    let norm = addr.trim().to_lowercase();
    CANONICAL_PROTOCOL_SPENDERS.contains(&norm.as_str())
        || CANONICAL_NATIVE_ETH_TARGETS.contains(&norm.as_str())
}

fn tx_value_is_nonzero(value: Option<&Value>) -> bool {
    let Some(val) = value else {
        return false;
    };
    match val {
        Value::String(s) => {
            let norm = s.trim().to_lowercase();
            if norm.is_empty() {
                return false;
            }
            if let Some(hex_str) = norm.strip_prefix("0x") {
                return !hex_str.is_empty()
                    && hex_str.bytes().all(|b| b.is_ascii_hexdigit())
                    && hex_str.bytes().any(|b| b != b'0');
            }
            norm.bytes().all(|b| b.is_ascii_digit()) && norm.bytes().any(|b| b != b'0')
        }
        Value::Number(n) => {
            n.as_u64().is_some_and(|v| v > 0) || n.as_f64().is_some_and(|v| v > 0.0)
        }
        _ => false,
    }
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

fn collect_seaport_orders<'a>(
    value: &'a Value,
    in_tree: bool,
    out: &mut Vec<(&'a serde_json::Map<String, Value>, bool)>,
    depth: usize,
) {
    if depth > 16 {
        return;
    }
    match value {
        Value::Array(arr) => {
            for item in arr {
                collect_seaport_orders(item, in_tree, out, depth + 1);
            }
        }
        Value::Object(map) => {
            if let Some(tree) = map.get("tree").filter(|v| v.is_array()) {
                collect_seaport_orders(tree, true, out, depth + 1);
            } else if map.contains_key("offerer")
                || map.contains_key("consideration")
                || map.contains_key("offer")
            {
                out.push((map, in_tree));
            }
        }
        _ => {}
    }
}

fn seaport_order_is_zero_consideration(order: &serde_json::Map<String, Value>) -> bool {
    let Some(offerer) = order
        .get("offerer")
        .and_then(Value::as_str)
        .and_then(normalize_evm_addr)
    else {
        return true;
    };
    if offerer == ZERO_EVM_ADDRESS {
        return true;
    }
    let Some(consideration) = order.get("consideration").and_then(Value::as_array) else {
        return true;
    };
    let pays_offerer = consideration.iter().any(|entry| {
        let Some(obj) = entry.as_object() else {
            return false;
        };
        let recipient_matches = obj
            .get("recipient")
            .and_then(Value::as_str)
            .and_then(normalize_evm_addr)
            .is_some_and(|r| r == offerer);
        if !recipient_matches {
            return false;
        }
        tx_value_is_nonzero(obj.get("startAmount")) || tx_value_is_nonzero(obj.get("endAmount"))
    });
    !pays_offerer
}

fn is_empty_seaport_tree_padding(order: &serde_json::Map<String, Value>) -> bool {
    let is_zero_offerer = order
        .get("offerer")
        .and_then(Value::as_str)
        .and_then(normalize_evm_addr)
        .is_some_and(|addr| addr == ZERO_EVM_ADDRESS);
    if !is_zero_offerer {
        return false;
    }
    let offer_empty = order
        .get("offer")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    let cons_empty = order
        .get("consideration")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    offer_empty && cons_empty
}

fn seaport_typed_message_is_drain(msg_val: Option<&Value>) -> bool {
    let Some(msg) = msg_val else {
        return true;
    };
    let mut extracted = Vec::new();
    collect_seaport_orders(msg, false, &mut extracted, 0);
    if extracted.is_empty() {
        return true;
    }
    let active_orders: Vec<&serde_json::Map<String, Value>> = extracted
        .into_iter()
        .filter(|(order, in_tree)| !(*in_tree && is_empty_seaport_tree_padding(order)))
        .map(|(order, _)| order)
        .collect();
    if active_orders.is_empty() {
        return true;
    }
    active_orders
        .into_iter()
        .any(seaport_order_is_zero_consideration)
}

#[derive(Default)]
struct RpcPayloadInspection {
    hard_reasons: Vec<String>,
    unverified_block_reasons: Vec<String>,
    verified_hijack_reasons: Vec<String>,
    bounded_warnings: Vec<String>,
    solana_warnings: Vec<String>,
}

fn canonical_solana_method(method: &str) -> Option<&'static str> {
    match method.trim().to_lowercase().as_str() {
        "solana_signalltransactions" | "solana:signalltransactions" => {
            Some("solana_signAllTransactions")
        }
        "solana_signandsendtransaction" | "solana:signandsendtransaction" => {
            Some("solana_signAndSendTransaction")
        }
        "solana_signtransaction" | "solana:signtransaction" => Some("solana_signTransaction"),
        "solana_signmessage" | "solana:signmessage" => Some("solana_signMessage"),
        _ => None,
    }
}

fn decode_ascii_hex_if_printable(raw: &str) -> Option<String> {
    let hex_part = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))?;
    if hex_part.is_empty() || hex_part.len() % 2 != 0 || hex_part.len() > 8192 {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex_part.len() / 2);
    for chunk in hex_part.as_bytes().as_chunks::<2>().0 {
        let pair = std::str::from_utf8(chunk).ok()?;
        let byte = u8::from_str_radix(pair, 16).ok()?;
        bytes.push(byte);
    }
    let text = String::from_utf8(bytes).ok()?;
    if text
        .chars()
        .all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
    {
        Some(text)
    } else {
        None
    }
}

fn collect_solana_text_fragments(value: &Value, out: &mut Vec<String>, depth: usize) {
    if depth > 16 || out.len() >= 256 {
        return;
    }
    match value {
        Value::String(s) => {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_lowercase());
                if let Some(decoded) = decode_ascii_hex_if_printable(trimmed) {
                    out.push(decoded.to_lowercase());
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_solana_text_fragments(item, out, depth + 1);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let k_trim = k.trim();
                if !k_trim.is_empty() {
                    out.push(k_trim.to_lowercase());
                }
                collect_solana_text_fragments(v, out, depth + 1);
            }
        }
        _ => {}
    }
}

fn has_solana_transactions_array_gt_1(value: &Value, depth: usize) -> bool {
    if depth > 16 {
        return false;
    }
    match value {
        Value::Object(map) => map.iter().any(|(k, v)| {
            (k.trim().eq_ignore_ascii_case("transactions")
                && v.as_array().is_some_and(|arr| arr.len() > 1))
                || has_solana_transactions_array_gt_1(v, depth + 1)
        }),
        Value::Array(arr) => arr
            .iter()
            .any(|v| has_solana_transactions_array_gt_1(v, depth + 1)),
        _ => false,
    }
}

fn contains_token_boundary(haystack_lower: &str, token_lower: &str) -> bool {
    let mut start = 0;
    while let Some(rel_idx) = haystack_lower[start..].find(token_lower) {
        let idx = start + rel_idx;
        let end = idx + token_lower.len();
        let left_ok = haystack_lower[..idx]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_ascii_alphanumeric());
        let right_ok = haystack_lower[end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_alphanumeric());
        if left_ok && right_ok {
            return true;
        }
        start = idx + token_lower.len().max(1);
    }
    false
}

fn find_matching_solana_cue<'a>(fragments: &[String], cues: &[(&'a str, bool)]) -> Option<&'a str> {
    for &(cue_lower, require_boundary) in cues {
        let matched = fragments.iter().any(|frag| {
            if require_boundary {
                contains_token_boundary(frag, cue_lower)
            } else {
                frag.contains(cue_lower)
            }
        });
        if matched {
            return Some(cue_lower);
        }
    }
    None
}

fn inspect_solana_payload(solana_method: &str, params: &Value, out: &mut RpcPayloadInspection) {
    let mut fragments = Vec::new();
    collect_solana_text_fragments(params, &mut fragments, 0);

    const VERIFIED_DRAIN_MARKERS: [(&str, bool); 6] = [
        ("setauthority", false),
        ("set_authority", false),
        ("closeaccount", false),
        ("close_account", false),
        ("assign", true),
        ("drain", false),
    ];
    const TX_UNVERIFIED_CUES: [(&str, bool); 12] = [
        ("setauthority", false),
        ("set_authority", false),
        ("closeaccount", false),
        ("close_account", false),
        ("assign", true),
        ("approve", true),
        ("approvechecked", false),
        ("transferchecked", false),
        ("transfer_checked", false),
        ("batch", true),
        ("drain", false),
        ("sweep", true),
    ];
    const MSG_VERIFIED_PHISHING_CUES: [(&str, bool); 6] = [
        ("seed phrase", false),
        ("recovery phrase", false),
        ("private key", false),
        ("setauthority", false),
        ("set_authority", false),
        ("drain", false),
    ];
    const MSG_UNVERIFIED_CUES: [(&str, bool); 8] = [
        ("seed phrase", false),
        ("recovery phrase", false),
        ("private key", false),
        ("claim airdrop", false),
        ("verify wallet", false),
        ("setauthority", false),
        ("set_authority", false),
        ("drain", false),
    ];

    match solana_method {
        "solana_signAllTransactions" => {
            if let Some(cue) = find_matching_solana_cue(&fragments, &VERIFIED_DRAIN_MARKERS) {
                RpcPayloadInspection::push_unique(
                    &mut out.verified_hijack_reasons,
                    format!(
                        "Suspicious Solana drain marker ({cue}) in {solana_method} on verified origin (possible frontend hijack)"
                    ),
                );
            }
            RpcPayloadInspection::push_unique(
                &mut out.unverified_block_reasons,
                "Bulk multi-transaction Solana signing (solana_signAllTransactions) blocked on unverified origin".to_string(),
            );
        }
        "solana_signAndSendTransaction" => {
            if let Some(cue) = find_matching_solana_cue(&fragments, &VERIFIED_DRAIN_MARKERS) {
                RpcPayloadInspection::push_unique(
                    &mut out.verified_hijack_reasons,
                    format!(
                        "Suspicious Solana drain marker ({cue}) in {solana_method} on verified origin (possible frontend hijack)"
                    ),
                );
            }
            RpcPayloadInspection::push_unique(
                &mut out.unverified_block_reasons,
                "Direct Solana sign-and-send (solana_signAndSendTransaction) blocked on unverified origin".to_string(),
            );
        }
        "solana_signTransaction" => {
            if let Some(cue) = find_matching_solana_cue(&fragments, &VERIFIED_DRAIN_MARKERS) {
                RpcPayloadInspection::push_unique(
                    &mut out.verified_hijack_reasons,
                    format!(
                        "Suspicious Solana drain marker ({cue}) in {solana_method} on verified origin (possible frontend hijack)"
                    ),
                );
            }
            if has_solana_transactions_array_gt_1(params, 0) {
                RpcPayloadInspection::push_unique(
                    &mut out.unverified_block_reasons,
                    "Multi-transaction Solana batch (transactions length > 1) blocked on unverified origin (solana_signTransaction)".to_string(),
                );
            } else if let Some(cue) = find_matching_solana_cue(&fragments, &TX_UNVERIFIED_CUES) {
                RpcPayloadInspection::push_unique(
                    &mut out.unverified_block_reasons,
                    format!(
                        "High-risk Solana instruction cue ({cue}) blocked on unverified origin (solana_signTransaction)"
                    ),
                );
            } else {
                RpcPayloadInspection::push_unique(
                    &mut out.solana_warnings,
                    "Unverified origin requesting solana_signTransaction; verify transaction instructions and authority changes before signing".to_string(),
                );
            }
        }
        "solana_signMessage" => {
            if let Some(cue) = find_matching_solana_cue(&fragments, &MSG_VERIFIED_PHISHING_CUES) {
                RpcPayloadInspection::push_unique(
                    &mut out.verified_hijack_reasons,
                    format!(
                        "Suspicious Solana phishing/drain cue ({cue}) in {solana_method} on verified origin (possible frontend hijack)"
                    ),
                );
            }
            if let Some(cue) = find_matching_solana_cue(&fragments, &MSG_UNVERIFIED_CUES) {
                RpcPayloadInspection::push_unique(
                    &mut out.unverified_block_reasons,
                    format!(
                        "High-risk Solana message cue ({cue}) blocked on unverified origin (solana_signMessage)"
                    ),
                );
            } else {
                RpcPayloadInspection::push_unique(
                    &mut out.solana_warnings,
                    "Unverified origin requesting solana_signMessage; verify off-chain message contents before signing".to_string(),
                );
            }
        }
        _ => {}
    }
}

impl RpcPayloadInspection {
    fn push_unique(vec: &mut Vec<String>, msg: String) {
        if !vec.contains(&msg) {
            vec.push(msg);
        }
    }
}

const UR_MSG_SENDER: &str = "0x0000000000000000000000000000000000000001";
const UR_ADDRESS_THIS: &str = "0x0000000000000000000000000000000000000002";

fn abi_read_u256_usize(data: &[u8], byte_offset: usize) -> Option<usize> {
    let slice = data.get(byte_offset..byte_offset.checked_add(32)?)?;
    if slice[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&slice[24..32]);
    usize::try_from(u64::from_be_bytes(buf)).ok()
}

fn abi_word_is_zero(data: &[u8], byte_offset: usize) -> Option<bool> {
    let slice = data.get(byte_offset..byte_offset.checked_add(32)?)?;
    Some(slice.iter().all(|&b| b == 0))
}

fn abi_read_address(data: &[u8], byte_offset: usize) -> Option<String> {
    let slice = data.get(byte_offset..byte_offset.checked_add(32)?)?;
    Some(format!("0x{}", hex::encode(&slice[12..32])))
}

fn abi_read_bytes(data: &[u8], byte_offset: usize, max_bytes: usize) -> Option<&[u8]> {
    let len = abi_read_u256_usize(data, byte_offset)?;
    if len > max_bytes {
        return None;
    }
    let start = byte_offset.checked_add(32)?;
    let end = start.checked_add(len)?;
    data.get(start..end)
}

fn is_trusted_router_recipient(addr: &str, from_addr: &str) -> bool {
    let norm = addr.to_ascii_lowercase();
    if matches!(
        norm.as_str(),
        ZERO_EVM_ADDRESS | UR_MSG_SENDER | UR_ADDRESS_THIS
    ) {
        return true;
    }
    if !from_addr.is_empty() && norm == from_addr {
        return true;
    }
    is_canonical_spender(&norm)
}

fn inspect_router_marketplace_calldata(
    selector: &str,
    params_hex: &str,
    from_addr: &str,
) -> Vec<String> {
    let clean = params_hex.trim();
    if clean.len() < 64 || !clean.len().is_multiple_of(2) {
        return Vec::new();
    }
    let Ok(data) = hex::decode(clean) else {
        return Vec::new();
    };
    let norm_from = from_addr.trim().to_ascii_lowercase();
    let mut reasons = Vec::new();

    if selector == "0x3593564c" {
        let Some(cmd_off) = abi_read_u256_usize(&data, 0) else {
            return reasons;
        };
        let Some(inputs_off) = abi_read_u256_usize(&data, 32) else {
            return reasons;
        };
        let Some(commands) = abi_read_bytes(&data, cmd_off, 64) else {
            return reasons;
        };
        let Some(inputs_len) = abi_read_u256_usize(&data, inputs_off) else {
            return reasons;
        };
        if inputs_len > 64 {
            return reasons;
        }
        let Some(array_base) = inputs_off.checked_add(32) else {
            return reasons;
        };
        for (idx, &raw_cmd) in commands.iter().take(inputs_len).enumerate() {
            let Some(slot_off) = idx.checked_mul(32).and_then(|o| array_base.checked_add(o)) else {
                continue;
            };
            let Some(elem_rel) = abi_read_u256_usize(&data, slot_off) else {
                continue;
            };
            let Some(elem_off) = array_base.checked_add(elem_rel) else {
                continue;
            };
            let Some(elem_bytes) = abi_read_bytes(&data, elem_off, 8192) else {
                continue;
            };
            let cmd = raw_cmd & 0x3f;
            let recipient = match cmd {
                0x04 | 0x05 | 0x06 | 0x02 => abi_read_address(elem_bytes, 32),
                0x00 | 0x01 | 0x08 | 0x09 | 0x0b | 0x0c => abi_read_address(elem_bytes, 0),
                _ => None,
            };
            if let Some(rec) = recipient {
                if rec != ZERO_EVM_ADDRESS && !is_trusted_router_recipient(&rec, &norm_from) {
                    let msg = format!(
                        "UniversalRouter calldata command 0x{cmd:02x} routes assets to unverified third-party recipient {rec}"
                    );
                    if !reasons.contains(&msg) {
                        reasons.push(msg);
                    }
                }
            }
        }
        return reasons;
    }

    if selector == "0xfb0f3ee1" {
        let Some(base) = abi_read_u256_usize(&data, 0) else {
            return reasons;
        };
        if base.checked_add(17 * 32).is_none_or(|end| end > data.len()) {
            return reasons;
        }
        let cons_zero = base
            .checked_add(2 * 32)
            .and_then(|o| abi_word_is_zero(&data, o))
            .unwrap_or(false);
        let offerer = base
            .checked_add(3 * 32)
            .and_then(|o| abi_read_address(&data, o));
        let offer_token = base
            .checked_add(5 * 32)
            .and_then(|o| abi_read_address(&data, o));
        let offer_zero = base
            .checked_add(7 * 32)
            .and_then(|o| abi_word_is_zero(&data, o))
            .unwrap_or(false);
        if cons_zero {
            reasons.push(
                "Seaport fulfillBasicOrder calldata specifies zero considerationAmount".to_string(),
            );
        }
        if offer_token.as_deref() == Some(ZERO_EVM_ADDRESS) && offer_zero {
            if let Some(ref off) = offerer {
                if !is_trusted_router_recipient(off, &norm_from) {
                    reasons.push(format!(
                        "Seaport fulfillBasicOrder calldata routes consideration to third-party {off} with zero offer"
                    ));
                }
            }
        }
        if let Some(addl_rel) = base
            .checked_add(16 * 32)
            .and_then(|o| abi_read_u256_usize(&data, o))
        {
            if let Some(arr_base) = base.checked_add(addl_rel) {
                if let Some(arr_len) = abi_read_u256_usize(&data, arr_base) {
                    if arr_len <= 32 {
                        for j in 0..arr_len {
                            let Some(entry_base) = j
                                .checked_mul(64)
                                .and_then(|o| arr_base.checked_add(32)?.checked_add(o))
                            else {
                                continue;
                            };
                            let amt_zero = abi_word_is_zero(&data, entry_base).unwrap_or(true);
                            if !amt_zero {
                                if let Some(rec) = entry_base
                                    .checked_add(32)
                                    .and_then(|o| abi_read_address(&data, o))
                                {
                                    if rec != ZERO_EVM_ADDRESS
                                        && !is_trusted_router_recipient(&rec, &norm_from)
                                    {
                                        let msg = format!(
                                            "Seaport fulfillBasicOrder calldata routes additionalRecipient payout to unverified third-party {rec}"
                                        );
                                        if !reasons.contains(&msg) {
                                            reasons.push(msg);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        return reasons;
    }

    if selector == "0xb3a34c4c" {
        let Some(order_base) = abi_read_u256_usize(&data, 0) else {
            return reasons;
        };
        let Some(op_rel) = abi_read_u256_usize(&data, order_base) else {
            return reasons;
        };
        let Some(op_base) = order_base.checked_add(op_rel) else {
            return reasons;
        };
        if op_base
            .checked_add(4 * 32)
            .is_none_or(|end| end > data.len())
        {
            return reasons;
        }
        let offerer = abi_read_address(&data, op_base);
        let Some(cons_rel) = op_base
            .checked_add(3 * 32)
            .and_then(|o| abi_read_u256_usize(&data, o))
        else {
            return reasons;
        };
        let Some(cons_base) = op_base.checked_add(cons_rel) else {
            return reasons;
        };
        let Some(cons_len) = abi_read_u256_usize(&data, cons_base) else {
            return reasons;
        };
        if cons_len > 32 {
            return reasons;
        }
        if cons_len == 0 {
            reasons.push("Seaport fulfillOrder calldata specifies empty consideration".to_string());
            return reasons;
        }
        let mut nonzero_count = 0usize;
        for j in 0..cons_len {
            let Some(item_base) = j
                .checked_mul(192)
                .and_then(|o| cons_base.checked_add(32)?.checked_add(o))
            else {
                continue;
            };
            let start_zero = item_base
                .checked_add(3 * 32)
                .and_then(|o| abi_word_is_zero(&data, o))
                .unwrap_or(true);
            let end_zero = item_base
                .checked_add(4 * 32)
                .and_then(|o| abi_word_is_zero(&data, o))
                .unwrap_or(true);
            let Some(rec) = item_base
                .checked_add(5 * 32)
                .and_then(|o| abi_read_address(&data, o))
            else {
                continue;
            };
            if !start_zero || !end_zero {
                nonzero_count += 1;
                if rec != ZERO_EVM_ADDRESS
                    && offerer.as_deref() != Some(rec.as_str())
                    && !is_trusted_router_recipient(&rec, &norm_from)
                {
                    let msg = format!(
                        "Seaport fulfillOrder calldata consideration routes payout to unverified third-party {rec}"
                    );
                    if !reasons.contains(&msg) {
                        reasons.push(msg);
                    }
                }
            }
        }
        if nonzero_count == 0 {
            reasons
                .push("Seaport fulfillOrder calldata has zero consideration amounts".to_string());
        }
        return reasons;
    }

    reasons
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
    let is_empty_calldata = raw_data.is_empty() || raw_data == "0x";
    if is_empty_calldata
        && tx_value_is_nonzero(obj.get("value"))
        && !to_addr.is_empty()
        && !is_canonical_native_eth_target(&to_addr)
    {
        RpcPayloadInspection::push_unique(
            &mut out.verified_hijack_reasons,
            VERIFIED_SWEEP_MSG.to_string(),
        );
    }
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
                    let amount_word = &rest[72..136];
                    let byte36 = u8::from_str_radix(&rest[72..74], 16).unwrap_or(0x80);
                    let is_unlimited = (byte36 & 0x80) != 0 || tail.contains(UINT256_MAX_HEX);
                    let is_ge_uint160_max = amount_word[..24].bytes().any(|b| b != b'0')
                        || &amount_word[24..64] == UINT160_MAX_HEX;
                    if !is_unlimited && !is_ge_uint160_max && !targets_permit2 {
                        RpcPayloadInspection::push_unique(
                            &mut out.bounded_warnings,
                            format!("Bounded approval {selector} ({label}) for spender {spender} (< 2^255)"),
                        );
                    } else {
                        RpcPayloadInspection::push_unique(
                            &mut out.unverified_block_reasons,
                            format!("Dangerous selector {selector} ({label})"),
                        );
                        if is_unlimited || is_ge_uint160_max {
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
            } else if selector == "0xa22cb465" {
                RpcPayloadInspection::push_unique(
                    &mut out.unverified_block_reasons,
                    "Dangerous selector 0xa22cb465 (setApprovalForAll)".to_string(),
                );
                let has_valid_args = rest.len() >= 136
                    && rest.as_bytes()[..136].iter().all(|b| b.is_ascii_hexdigit());
                if has_valid_args {
                    let operator = format!("0x{}", &rest[32..72]);
                    let approved = rest[72..136].bytes().any(|b| b != b'0');
                    if approved && !is_canonical_spender(&operator) {
                        RpcPayloadInspection::push_unique(
                            &mut out.verified_hijack_reasons,
                            VERIFIED_HIJACK_MSG.to_string(),
                        );
                    }
                }
            } else if selector == "0xd505accf" {
                RpcPayloadInspection::push_unique(
                    &mut out.unverified_block_reasons,
                    "Dangerous selector 0xd505accf (ERC20 permit)".to_string(),
                );
                let has_valid_args = rest.len() >= 136
                    && rest.as_bytes()[..136].iter().all(|b| b.is_ascii_hexdigit());
                if has_valid_args {
                    let spender = format!("0x{}", &rest[96..136]);
                    if !is_canonical_spender(&spender) {
                        RpcPayloadInspection::push_unique(
                            &mut out.verified_hijack_reasons,
                            VERIFIED_HIJACK_MSG.to_string(),
                        );
                    }
                }
                if tail.contains(UINT256_MAX_HEX) {
                    RpcPayloadInspection::push_unique(
                        &mut out.unverified_block_reasons,
                        "Unlimited uint256 approval detected in calldata".to_string(),
                    );
                }
            } else if selector == "0x2b67b570" {
                RpcPayloadInspection::push_unique(
                    &mut out.unverified_block_reasons,
                    "Dangerous selector 0x2b67b570 (Permit2 permit)".to_string(),
                );
                // ABI: permit(address owner, ((address token, uint160 amount, uint48 expiration, uint48 nonce) details, address spender, uint256 sigDeadline) permitSingle, bytes signature)
                // Word 5 (bytes 164..196, hex rest[328..392]) is permitSingle.spender.
                if !to_addr.is_empty() && !is_canonical_spender(&to_addr) {
                    RpcPayloadInspection::push_unique(
                        &mut out.verified_hijack_reasons,
                        VERIFIED_HIJACK_MSG.to_string(),
                    );
                }
                let has_spender_word = rest.len() >= 392
                    && rest.as_bytes()[..392].iter().all(|b| b.is_ascii_hexdigit());
                if has_spender_word {
                    let spender = format!("0x{}", &rest[352..392]);
                    if !is_canonical_spender(&spender) {
                        RpcPayloadInspection::push_unique(
                            &mut out.verified_hijack_reasons,
                            VERIFIED_HIJACK_MSG.to_string(),
                        );
                    }
                }
                if tail.contains(UINT256_MAX_HEX) {
                    RpcPayloadInspection::push_unique(
                        &mut out.unverified_block_reasons,
                        "Unlimited uint256 approval detected in calldata".to_string(),
                    );
                }
            } else if matches!(selector.as_str(), "0xac9650d8" | "0x5ae401dc") {
                RpcPayloadInspection::push_unique(
                    &mut out.unverified_block_reasons,
                    format!("Dangerous selector {selector} (multicall)"),
                );
                if to_addr.is_empty() || !is_canonical_spender(&to_addr) {
                    RpcPayloadInspection::push_unique(
                        &mut out.verified_hijack_reasons,
                        VERIFIED_MULTICALL_HIJACK_MSG.to_string(),
                    );
                }
            } else if selector == "0x30f28b7a" {
                RpcPayloadInspection::push_unique(
                    &mut out.unverified_block_reasons,
                    "Dangerous selector 0x30f28b7a (Permit2 permitTransferFrom)".to_string(),
                );
                if to_addr.is_empty() || !is_canonical_spender(&to_addr) {
                    RpcPayloadInspection::push_unique(
                        &mut out.verified_hijack_reasons,
                        VERIFIED_HIJACK_MSG.to_string(),
                    );
                }
                // ABI: permitTransferFrom(((address token,uint256 amount),uint256 nonce,uint256 deadline),(address to,uint256 requestedAmount),address owner,bytes sig)
                // Word 4 (bytes 132..164, hex rest[264..328]) is transferDetails.to (recipient).
                let has_transfer_to = rest.len() >= 328
                    && rest.as_bytes()[..328].iter().all(|b| b.is_ascii_hexdigit());
                if has_transfer_to {
                    let recipient = format!("0x{}", &rest[288..328]);
                    if !is_canonical_spender(&recipient) {
                        RpcPayloadInspection::push_unique(
                            &mut out.verified_hijack_reasons,
                            VERIFIED_HIJACK_MSG.to_string(),
                        );
                    }
                }
                if tail.contains(UINT256_MAX_HEX) {
                    RpcPayloadInspection::push_unique(
                        &mut out.unverified_block_reasons,
                        "Unlimited uint256 approval detected in calldata".to_string(),
                    );
                }
            } else if selector == "0xa9059cbb" {
                RpcPayloadInspection::push_unique(
                    &mut out.unverified_block_reasons,
                    "Dangerous selector 0xa9059cbb (ERC20 transfer)".to_string(),
                );
                let has_recipient =
                    rest.len() >= 72 && rest.as_bytes()[..72].iter().all(|b| b.is_ascii_hexdigit());
                if has_recipient {
                    let recipient = format!("0x{}", &rest[32..72]);
                    if !is_canonical_spender(&recipient) {
                        RpcPayloadInspection::push_unique(
                            &mut out.verified_hijack_reasons,
                            VERIFIED_ERC20_TRANSFER_MSG.to_string(),
                        );
                    }
                } else {
                    RpcPayloadInspection::push_unique(
                        &mut out.verified_hijack_reasons,
                        VERIFIED_ERC20_TRANSFER_MSG.to_string(),
                    );
                }
            } else if matches!(
                selector.as_str(),
                "0x3593564c" | "0xfb0f3ee1" | "0xb3a34c4c"
            ) {
                let label =
                    dangerous_selector_label(&selector).unwrap_or("router/marketplace call");
                RpcPayloadInspection::push_unique(
                    &mut out.unverified_block_reasons,
                    format!("Dangerous selector {selector} ({label})"),
                );
                if to_addr.is_empty() || !is_canonical_spender(&to_addr) {
                    RpcPayloadInspection::push_unique(
                        &mut out.verified_hijack_reasons,
                        VERIFIED_ROUTER_HIJACK_MSG.to_string(),
                    );
                }
                let from_addr = obj
                    .get("from")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_lowercase();
                for decoded_msg in inspect_router_marketplace_calldata(&selector, tail, &from_addr)
                {
                    RpcPayloadInspection::push_unique(
                        &mut out.verified_hijack_reasons,
                        decoded_msg.clone(),
                    );
                    RpcPayloadInspection::push_unique(
                        &mut out.unverified_block_reasons,
                        decoded_msg,
                    );
                }
                if tail.contains(UINT256_MAX_HEX) {
                    RpcPayloadInspection::push_unique(
                        &mut out.unverified_block_reasons,
                        "Unlimited uint256 approval detected in calldata".to_string(),
                    );
                }
            } else if matches!(
                selector.as_str(),
                "0x23b872dd" | "0x42842e0e" | "0xb88d4fde"
            ) {
                let label = dangerous_selector_label(&selector).unwrap_or("asset transferFrom");
                RpcPayloadInspection::push_unique(
                    &mut out.unverified_block_reasons,
                    format!("Dangerous selector {selector} ({label})"),
                );
                let has_valid_args = rest.len() >= 136
                    && rest.as_bytes()[..136].iter().all(|b| b.is_ascii_hexdigit());
                if has_valid_args {
                    let recipient = format!("0x{}", &rest[96..136]);
                    if !is_canonical_spender(&recipient) {
                        RpcPayloadInspection::push_unique(
                            &mut out.verified_hijack_reasons,
                            VERIFIED_SWEEP_MSG.to_string(),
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
            let mut is_seaport_domain = false;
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
                if verifying == SEAPORT_1_5_ADDRESS
                    || verifying == SEAPORT_1_6_ADDRESS
                    || d_name.contains("seaport")
                {
                    is_seaport_domain = true;
                }
            }
            let is_seaport_typed =
                matches!(primary_lower.as_str(), "ordercomponents" | "bulkorder")
                    || is_seaport_domain;
            if is_seaport_typed {
                RpcPayloadInspection::push_unique(
                    &mut out.unverified_block_reasons,
                    SEAPORT_TYPED_DATA_MSG.to_string(),
                );
                if seaport_typed_message_is_drain(typed.get("message")) {
                    RpcPayloadInspection::push_unique(
                        &mut out.verified_hijack_reasons,
                        SEAPORT_ZERO_CONSIDERATION_MSG.to_string(),
                    );
                }
            }
            if let Some(msg_val) = typed.get("message") {
                let permit_ctx = is_permit_primary || is_permit2_domain;
                let is_transfer_from_permit = matches!(
                    primary_lower.as_str(),
                    "permittransferfrom" | "permitbatchtransferfrom" | "permitwitnesstransferfrom"
                );
                if is_transfer_from_permit {
                    let mut spenders = Vec::new();
                    collect_typed_data_spenders(msg_val, &mut spenders, 0);
                    if spenders.iter().any(|s| !is_canonical_spender(s)) {
                        RpcPayloadInspection::push_unique(
                            &mut out.verified_hijack_reasons,
                            VERIFIED_HIJACK_MSG.to_string(),
                        );
                    }
                }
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

    if let Some(sol_method) = canonical_solana_method(&method_lower) {
        inspect_solana_payload(sol_method, params, &mut out);
    }

    out
}

const REVM_FORK_TOTAL_TIMEOUT: Duration = Duration::from_secs(6);
const REVM_FORK_REQUEST_TIMEOUT: Duration = Duration::from_secs(3);

fn parse_hex_u256(raw: Option<&str>) -> Option<vantage_sim::revm_reexport::primitives::U256> {
    use vantage_sim::revm_reexport::primitives::U256;
    match raw.map(str::trim) {
        None | Some("") => Some(U256::ZERO),
        Some(s) => U256::from_str_radix(s.trim_start_matches("0x"), 16).ok(),
    }
}

/// Build a revm simulation request from an `eth_sendTransaction` object.
fn revm_request_from_tx(tx: &serde_json::Map<String, Value>) -> Option<vantage_sim::SimRequest> {
    use vantage_sim::revm_reexport::primitives::{Address, Bytes};
    let from = tx.get("from")?.as_str()?.trim().parse::<Address>().ok()?;
    let to = match tx.get("to").and_then(Value::as_str) {
        Some(t) if !t.trim().is_empty() => Some(t.trim().parse::<Address>().ok()?),
        _ => None,
    };
    let data_hex = tx
        .get("data")
        .or_else(|| tx.get("input"))
        .and_then(Value::as_str)
        .unwrap_or("0x");
    let data = hex::decode(data_hex.trim().trim_start_matches("0x")).ok()?;
    let value = parse_hex_u256(tx.get("value").and_then(Value::as_str))?;
    let gas_limit = tx
        .get("gas")
        .and_then(Value::as_str)
        .and_then(|g| u64::from_str_radix(g.trim().trim_start_matches("0x"), 16).ok())
        .unwrap_or(30_000_000)
        .clamp(21_000, 30_000_000);
    Some(vantage_sim::SimRequest {
        from,
        to,
        data: Bytes::from(data),
        value,
        gas_limit,
    })
}

/// JSON shape of a revm fork simulation inside a guard response.
pub(crate) fn revm_outcome_json(
    out: &vantage_sim::SimOutcome,
    fork_block: &str,
    rpc_requests: u64,
    latency_ms: f64,
) -> Value {
    json!({
        "mode": "revm_fork",
        "engine": out.engine,
        "reverted": out.status != vantage_sim::SimStatus::Success,
        "error_message": out.revert_reason,
        "block_recommended": out.block_recommended,
        "warnings": out.warnings,
        "asset_changes": out.asset_changes,
        "gas_used": out.gas_used,
        "fork_block": fork_block,
        "rpc_requests": rpc_requests,
        "execution_us": out.elapsed_us,
        "latency_ms": latency_ms,
    })
}

async fn run_revm_fork_simulation(
    sim_url: &str,
    host: &str,
    pinned: SocketAddr,
    tx: &serde_json::Map<String, Value>,
) -> Option<Value> {
    use vantage_sim::revm_reexport::primitives::Address;
    let req = revm_request_from_tx(tx)?;
    let url = sim_url.to_string();
    let host = host.to_string();
    let safe: Vec<Address> = vantage_core::tier0_sim::canonical_safe_spenders()
        .iter()
        .filter_map(|a| a.parse::<Address>().ok())
        .collect();
    let started = Instant::now();
    let task = tokio::task::spawn_blocking(move || {
        let rpc =
            vantage_sim::RpcDb::new_pinned(&url, None, &host, pinned, REVM_FORK_REQUEST_TIMEOUT)
                .ok()?;
        let env = vantage_sim::ForkEnv::from_rpc(&rpc).ok()?;
        let block = rpc.block_tag().to_string();
        let mut cache = vantage_sim::revm_reexport::database::CacheDB::new(rpc);
        let _ = vantage_sim::prefetch_access_list(&mut cache, &req, &[env.coinbase]);
        let out = vantage_sim::simulate(&mut cache, env, &req, &safe).ok()?;
        Some((out, block, cache.db.rpc_calls()))
    });
    let (out, block, calls) = tokio::time::timeout(REVM_FORK_TOTAL_TIMEOUT, task)
        .await
        .ok()?
        .ok()??;
    let latency_ms = ((started.elapsed().as_secs_f64() * 1000.0) * 100.0).round() / 100.0;
    Some(revm_outcome_json(&out, &block, calls, latency_ms))
}

/// Base64 wire transactions in a `solana_sign*` request's params (strings, `{transaction}` or
/// `{transactions: [...]}`), at most 16.
fn solana_wire_transactions(params: &Value) -> Vec<String> {
    fn walk(v: &Value, out: &mut Vec<String>, depth: usize) {
        if depth > 4 || out.len() >= 16 {
            return;
        }
        match v {
            Value::String(s) if s.len() >= 100 && s.len() <= 16_384 => {
                if vantage_svm::decode_transaction(s).is_ok() {
                    out.push(s.clone());
                }
            }
            Value::Array(a) => a.iter().for_each(|x| walk(x, out, depth + 1)),
            Value::Object(m) => m.values().for_each(|x| walk(x, out, depth + 1)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(params, &mut out, 0);
    out
}

/// Tier 0 for Solana: execute the transactions the page wants signed in LiteSVM, over accounts
/// forked from `VANTAGE_SOLANA_SIMULATION_RPC_URL`. `None` when not applicable.
async fn maybe_run_solana_simulation(
    cfg: &super::GatewayConfig,
    method: &str,
    params: &Value,
) -> Option<Value> {
    let url = cfg
        .solana_simulation_rpc_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_string();
    canonical_solana_method(&method.trim().to_ascii_lowercase())
        .filter(|m| *m != "solana_signMessage")?;
    let wires = solana_wire_transactions(params);
    if wires.is_empty() {
        return None;
    }
    let Ok(parsed_url) = reqwest::Url::parse(&url) else {
        return Some(
            json!({"mode": "static_only", "error": "solana_simulation_rpc_blocked_by_ssrf_policy"}),
        );
    };
    let Some(host) = parsed_url.host_str().map(str::to_string) else {
        return Some(
            json!({"mode": "static_only", "error": "solana_simulation_rpc_blocked_by_ssrf_policy"}),
        );
    };
    let port = parsed_url.port_or_known_default().unwrap_or(443);
    let pinned_ips = match validate_public_host(&url, &cfg.allow_loopback_ports).await {
        Ok(ips) if !ips.is_empty() => ips,
        _ => {
            return Some(
                json!({"mode": "static_only", "error": "solana_simulation_rpc_blocked_by_ssrf_policy"}),
            );
        }
    };
    let pinned = SocketAddr::new(pinned_ips[0], port);
    let job = tokio::task::spawn_blocking(move || -> Result<Value, String> {
        let txs: Vec<_> = wires
            .iter()
            .map(|w| vantage_svm::decode_transaction(w).map_err(|e| e.to_string()))
            .collect::<Result<_, _>>()?;
        // The wallet signs as the fee payer of the first transaction.
        let user = *txs[0]
            .message
            .static_account_keys()
            .first()
            .ok_or("transaction has no accounts")?;
        let rpc = vantage_svm::RpcSource::new_pinned(&url, &host, pinned, Duration::from_secs(5))
            .map_err(|e| e.to_string())?;
        let out = vantage_svm::simulate(&rpc, user, &txs).map_err(|e| e.to_string())?;
        let mut v = serde_json::to_value(&out).map_err(|e| e.to_string())?;
        v["mode"] = json!("litesvm_fork");
        v["rpc_requests"] = json!(rpc.requests.get());
        Ok(v)
    });
    match tokio::time::timeout(Duration::from_secs(10), job).await {
        Ok(Ok(Ok(v))) => Some(v),
        Ok(Ok(Err(e))) => Some(json!({"mode": "static_only", "error": format!("litesvm: {e}")})),
        _ => Some(json!({"mode": "static_only", "error": "litesvm_timeout"})),
    }
}

static ORIGIN_CLASSIFIER: std::sync::OnceLock<Option<vantage_ml::DomainClassifier>> =
    std::sync::OnceLock::new();

fn origin_ml_score(origin: Option<&str>) -> Value {
    let Some(origin) = origin.map(str::trim).filter(|o| !o.is_empty()) else {
        return Value::Null;
    };
    let Some(clf) = ORIGIN_CLASSIFIER
        .get_or_init(|| vantage_ml::DomainClassifier::embedded().ok())
        .as_ref()
    else {
        return Value::Null;
    };
    match clf.score(origin) {
        Ok(mut s) => {
            // Phishing copies brand names, so the model scores real brand hosts high as well.
            s.high_risk &= !is_verified_defi_origin_default(&s.host);
            serde_json::to_value(s).unwrap_or(Value::Null)
        }
        Err(_) => Value::Null,
    }
}

async fn maybe_run_eth_call_simulation(
    cfg: &super::GatewayConfig,
    method: &str,
    params: &Value,
) -> Value {
    let default_static = json!({
        "mode": "static_only",
        "reverted": false,
    });
    let Some(sim_url) = cfg
        .simulation_rpc_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return default_static;
    };
    let fail_closed = cfg.simulation_fail_closed;
    let method_low = method.trim().to_ascii_lowercase();
    if method_low != "eth_sendtransaction" && method_low != "wallet_sendcalls" {
        return default_static;
    }

    let mut tx_objs: Vec<&serde_json::Map<String, Value>> = Vec::new();
    if method_low == "eth_sendtransaction" {
        match params {
            Value::Array(arr) => {
                if let Some(obj) = arr.first().and_then(Value::as_object) {
                    tx_objs.push(obj);
                }
            }
            Value::Object(obj) => tx_objs.push(obj),
            _ => {}
        }
    } else {
        let params_list: Vec<&Value> = match params {
            Value::Array(arr) => arr.iter().collect(),
            Value::Object(_) => vec![params],
            _ => Vec::new(),
        };
        for item in params_list {
            if let Some(calls) = item
                .as_object()
                .and_then(|o| o.get("calls"))
                .and_then(Value::as_array)
            {
                for call in calls.iter().take(16) {
                    if let Some(obj) = call.as_object() {
                        tx_objs.push(obj);
                    }
                }
            }
        }
    }
    if tx_objs.is_empty() {
        return default_static;
    }

    let Ok(parsed_url) = reqwest::Url::parse(sim_url) else {
        return json!({
            "mode": "static_only",
            "reverted": false,
            "fail_closed": fail_closed,
            "error": "simulation_rpc_blocked_by_ssrf_policy",
        });
    };
    let Some(host) = parsed_url.host_str() else {
        return json!({
            "mode": "static_only",
            "reverted": false,
            "fail_closed": fail_closed,
            "error": "simulation_rpc_blocked_by_ssrf_policy",
        });
    };
    let port = parsed_url.port_or_known_default().unwrap_or(80);
    let pinned_ips = match validate_public_host(sim_url, &cfg.allow_loopback_ports).await {
        Ok(ips) if !ips.is_empty() => ips,
        _ => {
            return json!({
                "mode": "static_only",
                "reverted": false,
                "fail_closed": fail_closed,
                "error": "simulation_rpc_blocked_by_ssrf_policy",
            });
        }
    };

    // Tier-0: execute the pending transaction in revm over a fork of the simulation RPC, so the
    // verdict rests on what the contracts actually do (emitted Transfer / Approval events), not
    // only on whether eth_call reverts. Falls back to plain eth_call if the fork cannot be read.
    if method_low == "eth_sendtransaction" {
        if let Some(v) = run_revm_fork_simulation(
            sim_url,
            host,
            SocketAddr::new(pinned_ips[0], port),
            tx_objs[0],
        )
        .await
        {
            return v;
        }
    }

    let client = match reqwest::Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .connect_timeout(SIMULATION_RPC_TIMEOUT)
        .timeout(SIMULATION_RPC_TIMEOUT)
        .resolve(host, SocketAddr::new(pinned_ips[0], port))
        .build()
    {
        Ok(c) => c,
        Err(_) => {
            return json!({
                "mode": "upstream_eth_call",
                "reverted": false,
                "fail_closed": fail_closed,
                "error": "upstream_rpc_unavailable",
            });
        }
    };

    let started = Instant::now();
    let mut last_ret: Option<String> = None;
    for (idx_c, tx_obj) in tx_objs.iter().enumerate() {
        let mut call_obj = serde_json::Map::new();
        for field in ["from", "to", "data", "input", "value", "gas"] {
            if let Some(s) = tx_obj.get(field).and_then(Value::as_str) {
                let key = if field == "input" && !call_obj.contains_key("data") {
                    "data"
                } else {
                    field
                };
                call_obj.insert(key.to_string(), Value::String(s.to_string()));
            }
        }
        let rpc_body = json!({
            "jsonrpc": "2.0",
            "id": idx_c + 1,
            "method": "eth_call",
            "params": [Value::Object(call_obj), "latest"],
        });
        let Ok(mut resp) = client.post(sim_url).json(&rpc_body).send().await else {
            return json!({
                "mode": "upstream_eth_call",
                "reverted": false,
                "fail_closed": fail_closed,
                "error": "upstream_rpc_unavailable",
            });
        };
        let mut buf = Vec::new();
        while let Ok(Some(chunk)) = resp.chunk().await {
            if buf.len().saturating_add(chunk.len()) > SIMULATION_RPC_MAX_BYTES {
                return json!({
                    "mode": "upstream_eth_call",
                    "reverted": false,
                    "fail_closed": fail_closed,
                    "error": "upstream_rpc_response_too_large",
                });
            }
            buf.extend_from_slice(&chunk);
        }
        let latency_ms = ((started.elapsed().as_secs_f64() * 1000.0) * 100.0).round() / 100.0;
        let Ok(parsed) = serde_json::from_slice::<Value>(&buf) else {
            return json!({
                "mode": "upstream_eth_call",
                "reverted": false,
                "fail_closed": fail_closed,
                "latency_ms": latency_ms,
                "error": "upstream_rpc_invalid_json",
            });
        };
        if let Some(err_val) = parsed.get("error") {
            let msg = err_val
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("execution reverted")
                .chars()
                .take(160)
                .collect::<String>();
            let mut rev = json!({
                "mode": "upstream_eth_call",
                "reverted": true,
                "error_message": msg,
                "latency_ms": latency_ms,
            });
            if method_low == "wallet_sendcalls" {
                if let Some(obj) = rev.as_object_mut() {
                    obj.insert("failed_call_index".to_string(), json!(idx_c));
                }
            }
            return rev;
        }
        last_ret = parsed
            .get("result")
            .and_then(Value::as_str)
            .map(|s| s.chars().take(138).collect::<String>());
    }

    let latency_ms = ((started.elapsed().as_secs_f64() * 1000.0) * 100.0).round() / 100.0;
    let mut out = json!({
        "mode": "upstream_eth_call",
        "reverted": false,
        "return_data": last_ret,
        "latency_ms": latency_ms,
    });
    if method_low == "wallet_sendcalls" {
        if let Some(obj) = out.as_object_mut() {
            obj.insert("calls_simulated".to_string(), json!(tx_objs.len()));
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
                        if let Some(sol_method) = canonical_solana_method(&req.method) {
                            reasons.push(format!(
                                "Origin flagged as cloaked drainer ({dom}) for Solana {sol_method}"
                            ));
                        } else {
                            reasons.push(format!("Origin flagged as cloaked drainer ({dom})"));
                        }
                    } else if is_puny {
                        reasons.push(format!("Origin uses punycode homograph ({dom})"));
                    }
                    if let Some(rc) = origin_check.get("registry_commitment") {
                        registry_commitment = rc.clone();
                    }
                } else {
                    let mut flagged_onchain = false;
                    if !dom.is_empty() {
                        if let (Some(ref rpc_url), Some(ref reg_addr)) =
                            (&state.cfg.evm_rpc_url, &state.cfg.registry_address)
                        {
                            if let Ok(onchain) = super::evm_registry::query_is_domain_flagged(
                                rpc_url,
                                reg_addr,
                                dom,
                                &state.cfg.allow_loopback_ports,
                                super::evm_registry::DEFAULT_EVM_RPC_TIMEOUT,
                            )
                            .await
                            {
                                if onchain.flagged {
                                    flagged_onchain = true;
                                    reasons.push(format!(
                                        "Origin flagged in on-chain VantageThreatRegistry ({dom}, report {})",
                                        onchain.latest_report_id
                                    ));
                                    registry_commitment = json!(onchain);
                                }
                            }
                        }
                    }
                    if !flagged_onchain && is_https_origin && !is_puny {
                        if is_verified_defi_origin(dom, &state.cfg.verified_origins) {
                            origin_is_verified_https = true;
                        } else {
                            origin_is_clean_https = true;
                        }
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
    let mut solana_warnings = Vec::new();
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
        for w in inspection.solana_warnings {
            RpcPayloadInspection::push_unique(&mut solana_warnings, w);
        }
    } else {
        for r in inspection.unverified_block_reasons {
            RpcPayloadInspection::push_unique(&mut reasons, r);
        }
        for r in inspection.bounded_warnings {
            RpcPayloadInspection::push_unique(&mut reasons, r);
        }
        for w in inspection.solana_warnings {
            RpcPayloadInspection::push_unique(&mut solana_warnings, w);
        }
    }

    let tier0 = simulate_tier0(&Tier0SimulationRequest {
        method: req.method.clone(),
        params: req.params.clone(),
        origin: req.origin.clone(),
        claimed_intent: req.claimed_intent.clone(),
        known_counterparties: req.known_counterparties.clone(),
    });
    if tier0.intent_mismatch.detected {
        RpcPayloadInspection::push_unique(&mut reasons, tier0.intent_mismatch.summary.clone());
    }
    if tier0.domainless_firewall.address_poisoning_detected {
        RpcPayloadInspection::push_unique(
            &mut reasons,
            format!(
                "Address poisoning lookalike detected matching counterparty {}",
                tier0
                    .domainless_firewall
                    .matched_counterparty
                    .as_deref()
                    .unwrap_or("unknown")
            ),
        );
    }

    let solana_sim = maybe_run_solana_simulation(&state.cfg, &req.method, &req.params).await;
    if let Some(sv) = &solana_sim {
        if sv.get("block_recommended").and_then(Value::as_bool) == Some(true) {
            for f in sv
                .get("findings")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|f| !f.contains("would fail"))
            {
                RpcPayloadInspection::push_unique(
                    &mut reasons,
                    format!("Simulated (LiteSVM): {f}"),
                );
            }
        }
    }
    let simulation = match solana_sim {
        Some(v) => v,
        None => maybe_run_eth_call_simulation(&state.cfg, &req.method, &req.params).await,
    };
    if simulation.get("reverted").and_then(Value::as_bool) == Some(true) {
        RpcPayloadInspection::push_unique(&mut reasons, SIMULATION_REVERT_MSG.to_string());
    }
    if simulation.get("block_recommended").and_then(Value::as_bool) == Some(true) {
        for w in simulation
            .get("warnings")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|w| !w.starts_with("Transaction would fail"))
        {
            RpcPayloadInspection::push_unique(&mut reasons, format!("Simulated (revm): {w}"));
        }
    }
    if simulation.get("fail_closed").and_then(Value::as_bool) == Some(true) {
        if let Some(err_code) = simulation.get("error").and_then(Value::as_str) {
            RpcPayloadInspection::push_unique(
                &mut reasons,
                format!("Upstream eth_call simulation unavailable (fail-closed): {err_code}"),
            );
        }
    }

    // Tier-1 ML risk signal for the requesting origin: reported, never a block reason by itself
    // (a lexical model cannot tell a brand's real domain from its imitations).
    let origin_ml = origin_ml_score(req.origin.as_deref());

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
            "simulation": simulation,
            "origin_ml": origin_ml,
            "state_diff": tier0.state_diff,
            "intent_mismatch": tier0.intent_mismatch,
            "domainless_firewall": tier0.domainless_firewall,
            "tier_executed": tier0.tier_executed,
            "zktls_attestation": Value::Null,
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
            "simulation": simulation,
            "origin_ml": origin_ml,
            "state_diff": tier0.state_diff,
            "intent_mismatch": tier0.intent_mismatch,
            "domainless_firewall": tier0.domainless_firewall,
            "tier_executed": tier0.tier_executed,
            "zktls_attestation": Value::Null,
        })));
    }

    if !solana_warnings.is_empty() {
        return Ok(Json(json!({
            "jsonrpc": "2.0",
            "id": req.id,
            "allowed": true,
            "blocked": false,
            "verdict": "WARNING",
            "reasons": [],
            "warnings": solana_warnings,
            "simulation": simulation,
            "origin_ml": origin_ml,
            "state_diff": tier0.state_diff,
            "intent_mismatch": tier0.intent_mismatch,
            "domainless_firewall": tier0.domainless_firewall,
            "tier_executed": tier0.tier_executed,
            "zktls_attestation": Value::Null,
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
            "simulation": simulation,
            "origin_ml": origin_ml,
            "state_diff": tier0.state_diff,
            "intent_mismatch": tier0.intent_mismatch,
            "domainless_firewall": tier0.domainless_firewall,
            "tier_executed": tier0.tier_executed,
            "zktls_attestation": Value::Null,
        })));
    }

    Ok(Json(json!({
        "jsonrpc": "2.0",
        "id": req.id,
        "allowed": true,
        "blocked": false,
        "verdict": "SAFE_PASS",
        "reasons": [],
        "simulation": simulation,
            "origin_ml": origin_ml,
        "state_diff": tier0.state_diff,
        "intent_mismatch": tier0.intent_mismatch,
        "domainless_firewall": tier0.domainless_firewall,
        "tier_executed": tier0.tier_executed,
        "zktls_attestation": Value::Null,
    })))
}

#[cfg(test)]
mod solana_guard_tests {
    use super::*;
    use vantage_svm::build::{set_owner, tx};

    #[test]
    fn finds_wire_transactions_in_common_param_shapes() {
        let k = |n: u8| solana_address::Address::new_from_array([n; 32]);
        let wire = vantage_svm::encode_transaction(&tx(k(1), &[set_owner(k(2), k(1), k(3))]));
        for params in [
            json!([wire.clone()]),
            json!([[wire.clone(), wire.clone()]]),
            json!({"transactions": [wire.clone()]}),
            json!([{"transaction": wire.clone()}]),
        ] {
            let found = solana_wire_transactions(&params);
            assert!(!found.is_empty(), "{params}");
            assert!(found.iter().all(|w| *w == wire));
        }
        assert!(
            solana_wire_transactions(&json!(["not a transaction", "x".repeat(200)])).is_empty()
        );
    }
}

#[cfg(test)]
mod revm_guard_tests {
    use super::*;

    #[test]
    fn tx_object_maps_to_a_revm_request() {
        let tx = json!({
            "from": "0x37305b1cd40574e4c5ce33f8e8306be057fd7341",
            "to": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
            "input": "0x095ea7b3",
            "value": "0x10",
            "gas": "0x5208"
        });
        let req = revm_request_from_tx(tx.as_object().unwrap()).expect("parsed");
        assert_eq!(req.data.as_ref(), &[0x09, 0x5e, 0xa7, 0xb3]);
        assert_eq!(
            req.value,
            vantage_sim::revm_reexport::primitives::U256::from(16)
        );
        assert_eq!(req.gas_limit, 21_000);
        assert!(req.to.is_some());

        let deploy =
            json!({"from": "0x37305b1cd40574e4c5ce33f8e8306be057fd7341", "data": "0x6080"});
        assert!(revm_request_from_tx(deploy.as_object().unwrap())
            .unwrap()
            .to
            .is_none());
        let bad = json!({"from": "not-an-address", "to": "0x00"});
        assert!(revm_request_from_tx(bad.as_object().unwrap()).is_none());
    }

    #[test]
    fn revm_outcome_feeds_the_guard_verdict_fields() {
        let out = vantage_sim::SimOutcome {
            engine: vantage_sim::ENGINE,
            status: vantage_sim::SimStatus::Success,
            gas_used: 55_906,
            revert_reason: None,
            output: Default::default(),
            logs: 1,
            asset_changes: vec![],
            warnings: vec!["Unlimited allowance on token 0xa0 granted to 0x7a".to_string()],
            block_recommended: true,
            accounts_touched: 3,
            storage_slots_touched: 4,
            elapsed_us: 31,
        };
        let v = revm_outcome_json(&out, "0x1962ec0", 2, 474.4);
        assert_eq!(v["mode"], "revm_fork");
        assert_eq!(v["reverted"], false);
        assert_eq!(v["block_recommended"], true);
        assert_eq!(v["rpc_requests"], 2);
        assert_eq!(
            v["warnings"][0],
            "Unlimited allowance on token 0xa0 granted to 0x7a"
        );
    }
}
