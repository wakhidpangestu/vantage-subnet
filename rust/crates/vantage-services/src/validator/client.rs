//! HTTP fan-out client for querying regional Geo-Miners with optional Ed25519 or HMAC caller auth.

use std::time::{Duration, Instant};

use chrono::Utc;
use reqwest::Client;
use tokio::task::JoinSet;

use vantage_core::pqc::HybridKeypair;
use vantage_core::protocol::{
    canonical_request_payload, hmac_sha256_hex, payload_digest, VantageProbeSynapse, HDR_HOTKEY,
    HDR_NONCE, HDR_RECEIVER, HDR_SIGNATURE, HDR_TIMESTAMP,
};

use super::MAX_MINER_HTTP_BODY_BYTES;

/// Fan-out a challenge asynchronously across HTTP miner endpoints via `tokio::task::JoinSet`.
pub async fn query_http_miners_async(
    synapse: &VantageProbeSynapse,
    endpoints: &[String],
    endpoint_uids: Option<&[i64]>,
    timeout_s: Option<f64>,
) -> Vec<(usize, VantageProbeSynapse, f64)> {
    query_http_miners_inner(
        synapse,
        endpoints,
        endpoint_uids,
        timeout_s,
        None,
        None,
        None,
    )
    .await
}

/// Fan-out a challenge asynchronously across HTTP miner endpoints with optional HMAC caller auth
/// and bounded chunked response reading.
pub async fn query_http_miners_async_with_auth(
    synapse: &VantageProbeSynapse,
    endpoints: &[String],
    endpoint_uids: Option<&[i64]>,
    timeout_s: Option<f64>,
    hmac_secret: Option<&[u8]>,
    caller_hotkey: Option<&str>,
) -> Vec<(usize, VantageProbeSynapse, f64)> {
    query_http_miners_inner(
        synapse,
        endpoints,
        endpoint_uids,
        timeout_s,
        hmac_secret,
        caller_hotkey,
        None,
    )
    .await
}

/// Fan-out a challenge asynchronously across HTTP miner endpoints using an asymmetric Ed25519
/// caller keypair (falling back to HMAC only when `caller_keypair` is `None`).
pub async fn query_http_miners_async_with_keypair(
    synapse: &VantageProbeSynapse,
    endpoints: &[String],
    endpoint_uids: Option<&[i64]>,
    timeout_s: Option<f64>,
    caller_keypair: Option<&HybridKeypair>,
    hmac_secret: Option<&[u8]>,
    caller_hotkey: Option<&str>,
) -> Vec<(usize, VantageProbeSynapse, f64)> {
    query_http_miners_inner(
        synapse,
        endpoints,
        endpoint_uids,
        timeout_s,
        hmac_secret,
        caller_hotkey,
        caller_keypair,
    )
    .await
}

/// One miner's own challenge: endpoint, per-miner synapse (own `task_id` + nonce), expected UID,
/// and the miner hotkey the request is signed for (`receiver_hotkey`).
#[derive(Debug, Clone)]
pub struct MinerDispatch {
    pub endpoint: String,
    pub synapse: VantageProbeSynapse,
    pub expected_uid: Option<i64>,
    pub receiver_hotkey: Option<String>,
}

/// Fan out per-miner challenges concurrently (`JoinSet`), each request signed for its own
/// receiver hotkey. No two miners share a `(task_id, nonce)`, and a reply is accepted only when
/// it answers that miner's own challenge. Signed requests are never retried.
pub async fn query_http_miners_per_miner(
    dispatches: &[MinerDispatch],
    timeout_s: Option<f64>,
    caller_keypair: Option<&HybridKeypair>,
    hmac_secret: Option<&[u8]>,
    caller_hotkey: Option<&str>,
) -> Vec<(usize, VantageProbeSynapse, f64)> {
    dispatch_inner(
        dispatches,
        timeout_s,
        hmac_secret,
        caller_hotkey,
        caller_keypair,
    )
    .await
}

async fn query_http_miners_inner(
    synapse: &VantageProbeSynapse,
    endpoints: &[String],
    endpoint_uids: Option<&[i64]>,
    timeout_s: Option<f64>,
    hmac_secret: Option<&[u8]>,
    caller_hotkey: Option<&str>,
    caller_keypair: Option<&HybridKeypair>,
) -> Vec<(usize, VantageProbeSynapse, f64)> {
    // Legacy single-challenge form (local tools and tests). Production paths use
    // `query_http_miners_per_miner` so every miner gets its own challenge.
    let dispatches: Vec<MinerDispatch> = endpoints
        .iter()
        .enumerate()
        .map(|(idx, ep)| MinerDispatch {
            endpoint: ep.clone(),
            synapse: synapse.clone(),
            expected_uid: endpoint_uids.and_then(|u| u.get(idx).copied()),
            receiver_hotkey: None,
        })
        .collect();
    dispatch_inner(
        &dispatches,
        timeout_s,
        hmac_secret,
        caller_hotkey,
        caller_keypair,
    )
    .await
}

fn sign_dispatch(
    syn: &VantageProbeSynapse,
    receiver: &str,
    hmac_secret: Option<&[u8]>,
    caller_hotkey: Option<&str>,
    caller_keypair: Option<&HybridKeypair>,
) -> Option<(String, String, String, String)> {
    let ts = Utc::now().timestamp_millis();
    let pd = payload_digest(&syn.payload);
    if let Some(kp) = caller_keypair {
        let default_hotkey = kp.ed25519_hotkey();
        let hotkey = caller_hotkey
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&default_hotkey)
            .to_string();
        let msg = canonical_request_payload(
            &syn.task_id,
            &syn.task_type,
            &syn.target_url,
            &syn.target_region,
            &syn.probe_tier,
            &syn.nonce,
            syn.deadline_ms,
            &hotkey,
            ts,
            &pd,
            receiver,
        );
        let sig = kp.sign_raw_ed25519_hex(&msg);
        return Some((hotkey, sig, ts.to_string(), syn.nonce.clone()));
    }
    let sec = hmac_secret.filter(|s| !s.is_empty())?;
    let hotkey = caller_hotkey
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("vantage-validator")
        .to_string();
    let msg = canonical_request_payload(
        &syn.task_id,
        &syn.task_type,
        &syn.target_url,
        &syn.target_region,
        &syn.probe_tier,
        &syn.nonce,
        syn.deadline_ms,
        &hotkey,
        ts,
        &pd,
        receiver,
    );
    let sig = hmac_sha256_hex(sec, &msg).ok()?;
    Some((hotkey, sig, ts.to_string(), syn.nonce.clone()))
}

async fn dispatch_inner(
    dispatches: &[MinerDispatch],
    timeout_s: Option<f64>,
    hmac_secret: Option<&[u8]>,
    caller_hotkey: Option<&str>,
    caller_keypair: Option<&HybridKeypair>,
) -> Vec<(usize, VantageProbeSynapse, f64)> {
    let max_deadline = dispatches
        .iter()
        .map(|d| d.synapse.deadline_ms)
        .max()
        .unwrap_or(12_000);
    let eff_timeout = timeout_s.unwrap_or_else(|| (max_deadline as f64 / 1000.0 + 1.0).max(2.0));
    let Ok(client) = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs_f64(eff_timeout))
        .build()
    else {
        return Vec::new();
    };

    let mut join_set = JoinSet::new();
    for (idx, d) in dispatches.iter().enumerate() {
        let clean = d.endpoint.trim().trim_end_matches('/').to_string();
        if !clean.starts_with("http://") && !clean.starts_with("https://") {
            continue;
        }
        let receiver = d
            .receiver_hotkey
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        let auth = sign_dispatch(
            &d.synapse,
            &receiver,
            hmac_secret,
            caller_hotkey,
            caller_keypair,
        );
        let url = format!("{clean}/probe");
        let client_clone = client.clone();
        let syn_clone = d.synapse.clone();
        let exp_uid = d.expected_uid;
        let expected_task_id = d.synapse.task_id.clone();
        let expected_nonce = d.synapse.nonce.clone();

        join_set.spawn(async move {
            let start = Instant::now();
            let mut req = client_clone.post(&url).json(&syn_clone);
            if let Some((hk, sig, ts, nonce)) = auth {
                req = req
                    .header(HDR_HOTKEY, hk)
                    .header(HDR_SIGNATURE, sig)
                    .header(HDR_TIMESTAMP, ts)
                    .header(HDR_NONCE, nonce);
                if !receiver.is_empty() {
                    req = req.header(HDR_RECEIVER, receiver);
                }
            }
            let mut resp = req.send().await.ok()?;
            if !resp.status().is_success() {
                return None;
            }
            if let Some(cl) = resp.content_length() {
                if cl > MAX_MINER_HTTP_BODY_BYTES as u64 {
                    return None;
                }
            }
            let mut buf = Vec::new();
            while let Some(chunk) = resp.chunk().await.ok()? {
                if buf.len().saturating_add(chunk.len()) > MAX_MINER_HTTP_BODY_BYTES {
                    return None;
                }
                buf.extend_from_slice(&chunk);
            }
            let parsed: VantageProbeSynapse = serde_json::from_slice(&buf).ok()?;
            if parsed.task_id != expected_task_id || parsed.nonce != expected_nonce {
                return None;
            }
            if let Some(u) = exp_uid {
                if parsed.miner_uid != Some(u) {
                    return None;
                }
            }
            let elapsed = ((start.elapsed().as_secs_f64() * 1000.0) * 1000.0).round() / 1000.0;
            Some((idx, parsed, elapsed))
        });
    }

    let mut out = Vec::new();
    while let Some(res) = join_set.join_next().await {
        if let Ok(Some(item)) = res {
            out.push(item);
        }
    }
    out.sort_by_key(|(idx, _, _)| *idx);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{header, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::post;
    use axum::Router;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    #[tokio::test]
    async fn dispatch_does_not_follow_redirects_or_forward_auth_headers() {
        let hit_target = Arc::new(AtomicBool::new(false));
        let hit_clone = hit_target.clone();
        let target_app = Router::new().route(
            "/steal",
            post(move || {
                let h = hit_clone.clone();
                async move {
                    h.store(true, Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        );
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_port = target_listener.local_addr().unwrap().port();
        let target_handle = tokio::spawn(async move {
            let _ = axum::serve(target_listener, target_app).await;
        });

        let redirect_url = format!("http://127.0.0.1:{target_port}/steal");
        let redir_app = Router::new().route(
            "/probe",
            post(move || {
                let loc = redirect_url.clone();
                async move { (StatusCode::FOUND, [(header::LOCATION, loc)]).into_response() }
            }),
        );
        let redir_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redir_port = redir_listener.local_addr().unwrap().port();
        let redir_handle = tokio::spawn(async move {
            let _ = axum::serve(redir_listener, redir_app).await;
        });

        let syn = VantageProbeSynapse::new("t-redir", "drainer_check", "https://example.com/");
        let dispatches = vec![MinerDispatch {
            endpoint: format!("http://127.0.0.1:{redir_port}"),
            synapse: syn,
            expected_uid: Some(1),
            receiver_hotkey: None,
        }];
        let res = dispatch_inner(&dispatches, Some(2.0), Some(b"secret"), Some("val"), None).await;
        assert!(res.is_empty(), "302 redirect response must not be accepted");
        assert!(
            !hit_target.load(Ordering::SeqCst),
            "redirect target must never be requested"
        );
        redir_handle.abort();
        target_handle.abort();
    }
}
