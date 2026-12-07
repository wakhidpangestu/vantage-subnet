//! API-key validation, reverse-proxy IP extraction, and bounded sliding-window rate limiting.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::http::{HeaderMap, StatusCode};
use subtle::ConstantTimeEq;

use vantage_core::protocol::sha256_hex;

use super::{api_err, ApiErr, GatewayConfig, MAX_RATE_BUCKETS};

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

pub(crate) fn validate_api_key(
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
