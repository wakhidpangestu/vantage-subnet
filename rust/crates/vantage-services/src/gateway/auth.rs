//! API-key validation, reverse-proxy IP extraction, and bounded sliding-window rate limiting.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use vantage_core::asn_verifier::parse_public_ip;
use vantage_core::pricing::DEFAULT_DEMO_CREDITS;
use vantage_core::protocol::sha256_hex;

use super::db::{has_issued_keys, insert_issued_key, lookup_issued_key, lookup_metering_row};
use super::{api_err, ApiErr, GatewayConfig, GatewayState, MAX_RATE_BUCKETS};

pub(crate) fn check_sliding_bucket(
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

pub(crate) fn client_ip_str(
    cfg: &GatewayConfig,
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
) -> String {
    let peer_ip = peer_addr
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let peer_trusted = if cfg.trusted_proxies.is_empty() {
        is_trusted_proxy_ip(peer_ip)
    } else {
        peer_ip.is_loopback() || cfg.trusted_proxies.iter().any(|net| net.contains(&peer_ip))
    };
    if cfg.trust_reverse_proxy && peer_trusted {
        // Evaluate X-Forwarded-For FIRST (rightmost globally routable hop, or last valid IP hop).
        // Fall back to X-Real-IP ONLY when X-Forwarded-For is absent or empty.
        if let Some(raw_xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            let trimmed = raw_xff.trim();
            if !trimmed.is_empty() {
                let mut parsed_hops = Vec::new();
                for hop in trimmed.split(',') {
                    let cand = hop.trim().trim_start_matches('[').trim_end_matches(']');
                    if let Ok(parsed) = cand.parse::<IpAddr>() {
                        parsed_hops.push(parsed);
                    }
                }
                if let Some(last) = parsed_hops.last() {
                    for addr in parsed_hops.iter().rev() {
                        if parse_public_ip(Some(&addr.to_string())).is_some() {
                            return addr.to_string();
                        }
                    }
                    return last.to_string();
                }
                return peer_ip.to_string();
            }
        }
        if let Some(raw_real) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            let cand = raw_real
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']');
            if let Ok(parsed) = cand.parse::<IpAddr>() {
                return parsed.to_string();
            }
        }
    }
    peer_ip.to_string()
}

fn sanitize_key_label(raw: Option<&str>) -> String {
    let Some(s) = raw else {
        return "demo-app".to_string();
    };
    let mut cleaned = String::with_capacity(s.len().min(64));
    let mut prev_ws = false;
    for ch in s.chars() {
        if (ch as u32) < 32 || (ch as u32) == 127 {
            continue;
        }
        if ch.is_whitespace() {
            if !prev_ws && !cleaned.is_empty() {
                cleaned.push(' ');
            }
            prev_ws = true;
        } else {
            cleaned.push(ch);
            prev_ws = false;
        }
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return "demo-app".to_string();
    }
    trimmed.chars().take(48).collect()
}

pub(crate) fn validate_api_key(
    cfg: &GatewayConfig,
    headers: &HeaderMap,
) -> Result<(String, String, String), ApiErr> {
    let raw_hdr = headers.get("x-api-key").and_then(|v| v.to_str().ok());

    if let Some(raw) = raw_hdr {
        let key = raw.trim();
        if key.is_empty() || key.len() > 128 || key.chars().any(|c| (c as u32) < 32) {
            return Err(api_err(StatusCode::BAD_REQUEST, "Invalid X-API-Key header"));
        }
        let provided_hash = sha256_hex(key.as_bytes());
        let provided_bytes = provided_hash.as_bytes();

        if !cfg.api_keys.is_empty() {
            // Constant-time comparison across all allowlisted entries without short-circuit timing leak.
            let mut matched = false;
            for candidate in &cfg.api_keys {
                let cand_hash = sha256_hex(candidate.as_bytes());
                let eq = bool::from(provided_bytes.ct_eq(cand_hash.as_bytes()));
                matched |= eq;
            }
            if matched {
                let label = if key.len() > 8 {
                    format!("{}...{}", &key[..4], &key[key.len() - 4..])
                } else {
                    "key_***".to_string()
                };
                return Ok((provided_hash, label, "allowlist_api_key".to_string()));
            }
        }

        if cfg.db_path.exists() {
            if let Some((issued_label, _, _, _)) = lookup_issued_key(&cfg.db_path, &provided_hash)?
            {
                return Ok((provided_hash, issued_label, "issued_demo_key".to_string()));
            }
        }

        if cfg.require_api_key && cfg.api_keys.is_empty() {
            let any_issued = cfg.db_path.exists() && has_issued_keys(&cfg.db_path)?;
            if !any_issued {
                return Err(api_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "API key authentication required but VANTAGE_API_KEYS is not configured",
                ));
            }
            return Err(api_err(StatusCode::UNAUTHORIZED, "Invalid API key"));
        }

        if cfg.require_api_key || !cfg.api_keys.is_empty() {
            return Err(api_err(StatusCode::UNAUTHORIZED, "Invalid API key"));
        }

        let label = if key.len() > 8 {
            format!("{}...{}", &key[..4], &key[key.len() - 4..])
        } else {
            "key_***".to_string()
        };
        return Ok((provided_hash, label, "open_demo_metering".to_string()));
    }

    if cfg.require_api_key && cfg.api_keys.is_empty() {
        let any_issued = cfg.db_path.exists() && has_issued_keys(&cfg.db_path)?;
        if !any_issued {
            return Err(api_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "API key authentication required but VANTAGE_API_KEYS is not configured",
            ));
        }
        return Err(api_err(
            StatusCode::UNAUTHORIZED,
            "X-API-Key header required",
        ));
    }

    if !cfg.api_keys.is_empty() {
        return Err(api_err(
            StatusCode::UNAUTHORIZED,
            "X-API-Key header required",
        ));
    }

    Ok((
        sha256_hex(b"public-demo"),
        "public-demo".to_string(),
        "open_demo_metering".to_string(),
    ))
}

#[derive(Debug, Deserialize)]
struct DemoKeyRequest {
    label: Option<String>,
}

pub(crate) async fn create_demo_key(
    State(state): State<GatewayState>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, ApiErr> {
    let issue_limit = std::env::var("VANTAGE_KEY_ISSUE_RATE_LIMIT_PER_MIN")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(10);
    if issue_limit > 0 {
        let client_host = client_ip_str(&state.cfg, &headers, Some(peer_addr));
        check_sliding_bucket(
            &state.rate_buckets,
            &format!("key_issue:{client_host}"),
            issue_limit,
        )?;
    }

    if body.len() > 4096 {
        return Err(api_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Request body too large",
        ));
    }
    let req_label = if body.is_empty() {
        None
    } else {
        let parsed: DemoKeyRequest = serde_json::from_slice(&body)
            .map_err(|_| api_err(StatusCode::UNPROCESSABLE_ENTITY, "Invalid JSON payload"))?;
        if let Some(ref lbl) = parsed.label {
            if lbl.chars().count() > 64 {
                return Err(api_err(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "label exceeds 64 character maximum",
                ));
            }
        }
        parsed.label
    };

    let key_label = sanitize_key_label(req_label.as_deref());
    let random_hex: String = Uuid::new_v4().simple().to_string();
    let raw_key = format!("vtk_demo_{}", &random_hex[..24]);
    let key_hash = sha256_hex(raw_key.as_bytes());
    let now_iso = Utc::now().to_rfc3339();

    let db_path = state.cfg.db_path.clone();
    let write_lock = state.db_write_lock.clone();
    let hash_clone = key_hash.clone();
    let label_clone = key_label.clone();
    let now_clone = now_iso.clone();

    tokio::task::spawn_blocking(move || {
        insert_issued_key(&db_path, &write_lock, &hash_clone, &label_clone, &now_clone)
    })
    .await
    .map_err(|e| super::join_err("create_demo_key", e))??;

    Ok(Json(json!({
        "api_key": raw_key,
        "key_prefix": &raw_key[..13],
        "key_label": key_label,
        "credits": DEFAULT_DEMO_CREDITS,
        "credits_limit": DEFAULT_DEMO_CREDITS,
        "credits_used": 0,
        "credits_remaining": DEFAULT_DEMO_CREDITS,
        "auth_mode": "issued_demo_key",
        "billing_status": "demo_metering_not_billing",
        "billing_note": "demo_metering_not_billing",
        "created_at": now_iso,
    })))
}

pub(crate) async fn get_my_key(
    State(state): State<GatewayState>,
    ConnectInfo(peer_addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiErr> {
    if state.cfg.read_rate_limit_per_min > 0 {
        let client_host = client_ip_str(&state.cfg, &headers, Some(peer_addr));
        check_sliding_bucket(
            &state.read_rate_buckets,
            &format!("read:{client_host}"),
            state.cfg.read_rate_limit_per_min,
        )?;
    }

    let Some(raw) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) else {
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
    let mut in_allowlist = false;
    for candidate in &state.cfg.api_keys {
        let cand_hash = sha256_hex(candidate.as_bytes());
        let eq = bool::from(provided_bytes.ct_eq(cand_hash.as_bytes()));
        in_allowlist |= eq;
    }

    let row = if state.cfg.db_path.exists() {
        lookup_metering_row(&state.cfg.db_path, &provided_hash)?
    } else {
        None
    };

    let (resolved_label, resolved_mode) = if in_allowlist {
        let label = if key.len() > 8 {
            format!("{}...{}", &key[..4], &key[key.len() - 4..])
        } else {
            "key_***".to_string()
        };
        (label, "allowlist_api_key")
    } else if let Some((ref label, _, _, _, is_issued)) = row {
        if is_issued == 1 {
            (label.clone(), "issued_demo_key")
        } else {
            return Err(api_err(StatusCode::UNAUTHORIZED, "Invalid API key"));
        }
    } else {
        return Err(api_err(StatusCode::UNAUTHORIZED, "Invalid API key"));
    };

    let (credits_limit, credits_used, last_used_at) = match row {
        Some((_, lim, used, ts, _)) => (lim, used, Some(ts)),
        None => (DEFAULT_DEMO_CREDITS, 0, None),
    };

    Ok(Json(json!({
        "authenticated": true,
        "key_label": resolved_label,
        "auth_mode": resolved_mode,
        "credits_limit": credits_limit,
        "credits_used": credits_used,
        "credits_remaining": (credits_limit - credits_used).max(0),
        "billing_status": "demo_metering_not_billing",
        "billing_note": "demo_metering_not_billing",
        "last_used_at": last_used_at,
    })))
}
