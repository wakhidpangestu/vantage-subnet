//! HTTP fan-out client for querying regional Geo-Miners with optional Ed25519 or HMAC caller auth.

use std::time::{Duration, Instant};

use chrono::Utc;
use reqwest::Client;
use tokio::task::JoinSet;

use vantage_core::pqc::HybridKeypair;
use vantage_core::protocol::{
    canonical_request_payload, hmac_sha256_hex, payload_digest, VantageProbeSynapse, HDR_HOTKEY,
    HDR_NONCE, HDR_SIGNATURE, HDR_TIMESTAMP,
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

async fn query_http_miners_inner(
    synapse: &VantageProbeSynapse,
    endpoints: &[String],
    endpoint_uids: Option<&[i64]>,
    timeout_s: Option<f64>,
    hmac_secret: Option<&[u8]>,
    caller_hotkey: Option<&str>,
    caller_keypair: Option<&HybridKeypair>,
) -> Vec<(usize, VantageProbeSynapse, f64)> {
    let eff_timeout =
        timeout_s.unwrap_or_else(|| (synapse.deadline_ms as f64 / 1000.0 + 1.0).max(2.0));
    let Ok(client) = Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs_f64(eff_timeout))
        .build()
    else {
        return Vec::new();
    };

    let auth_headers: Option<(String, String, String, String)> = if let Some(kp) = caller_keypair {
        let default_hotkey = kp.ed25519_hotkey();
        let hotkey = caller_hotkey
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&default_hotkey)
            .to_string();
        let ts = Utc::now().timestamp_millis();
        let pd = payload_digest(&synapse.payload);
        let msg = canonical_request_payload(
            &synapse.task_id,
            &synapse.task_type,
            &synapse.target_url,
            &synapse.target_region,
            &synapse.probe_tier,
            &synapse.nonce,
            synapse.deadline_ms,
            &hotkey,
            ts,
            &pd,
        );
        let sig = kp.sign_raw_ed25519_hex(&msg);
        Some((hotkey, sig, ts.to_string(), synapse.nonce.clone()))
    } else {
        hmac_secret.and_then(|sec| {
            if sec.is_empty() {
                return None;
            }
            let hotkey = caller_hotkey
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("vantage-validator")
                .to_string();
            let ts = Utc::now().timestamp_millis();
            let pd = payload_digest(&synapse.payload);
            let msg = canonical_request_payload(
                &synapse.task_id,
                &synapse.task_type,
                &synapse.target_url,
                &synapse.target_region,
                &synapse.probe_tier,
                &synapse.nonce,
                synapse.deadline_ms,
                &hotkey,
                ts,
                &pd,
            );
            let sig = hmac_sha256_hex(sec, &msg).ok()?;
            Some((hotkey, sig, ts.to_string(), synapse.nonce.clone()))
        })
    };

    let mut join_set = JoinSet::new();
    for (idx, ep) in endpoints.iter().enumerate() {
        let clean = ep.trim().trim_end_matches('/').to_string();
        if !clean.starts_with("http://") && !clean.starts_with("https://") {
            continue;
        }
        let url = format!("{clean}/probe");
        let client_clone = client.clone();
        let syn_clone = synapse.clone();
        let auth_clone = auth_headers.clone();
        let exp_uid = endpoint_uids.and_then(|u| u.get(idx).copied());
        let expected_task_id = synapse.task_id.clone();
        let expected_nonce = synapse.nonce.clone();

        join_set.spawn(async move {
            let start = Instant::now();
            let mut req = client_clone.post(&url).json(&syn_clone);
            if let Some((hk, sig, ts, nonce)) = auth_clone {
                req = req
                    .header(HDR_HOTKEY, hk)
                    .header(HDR_SIGNATURE, sig)
                    .header(HDR_TIMESTAMP, ts)
                    .header(HDR_NONCE, nonce);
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
