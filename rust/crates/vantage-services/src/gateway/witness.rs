//! Tier-2 TLSNotary witnesses: `POST /v1/witness/tlsn/verify`.
//!
//! A miner proves what a public HTTPS server sent by running MPC-TLS with a notary (a validator),
//! then hands out a presentation. This endpoint verifies such a presentation with the
//! `vantage-tlsn` binary (`rust/tlsn-witness`, kept out of this workspace because of its size)
//! and accepts it only when the notary key is one the operator trusts.
//!
//! Configuration: `VANTAGE_TLSN_BIN` (path to `vantage-tlsn`) and `VANTAGE_TLSN_NOTARY_KEYS`
//! (comma-separated SEC1-compressed secp256k1 keys, hex). Without both the endpoint answers 503.

use std::net::SocketAddr;
use std::time::Duration;

use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};

use super::auth::{check_sliding_bucket, client_ip_str};
use super::{api_err, ApiErr, GatewayState};

const MAX_PRESENTATION_BYTES: usize = 256 * 1024;
const VERIFY_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Deserialize)]
pub struct TlsnVerifyRequest {
    pub presentation_base64: String,
}

/// Normalized trusted-key check (hex, case-insensitive, 33-byte compressed keys only).
pub(crate) fn is_trusted_notary(trusted: &[String], key: &str) -> bool {
    let key = key.trim().to_ascii_lowercase();
    key.len() == 66
        && key.bytes().all(|b| b.is_ascii_hexdigit())
        && trusted.iter().any(|t| t.trim().eq_ignore_ascii_case(&key))
}

pub(crate) async fn tlsn_verify(
    State(state): State<GatewayState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<TlsnVerifyRequest>,
) -> Result<Json<Value>, ApiErr> {
    check_sliding_bucket(
        &state.read_rate_buckets,
        &format!("read:{}", client_ip_str(&state.cfg, &headers, Some(peer))),
        state.cfg.read_rate_limit_per_min,
    )?;
    let (Some(bin), false) = (
        state.cfg.tlsn_bin.clone(),
        state.cfg.tlsn_notary_keys.is_empty(),
    ) else {
        return Err(api_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "TLSNotary verification is not configured (VANTAGE_TLSN_BIN, VANTAGE_TLSN_NOTARY_KEYS)",
        ));
    };
    if req.presentation_base64.len() > MAX_PRESENTATION_BYTES * 4 / 3 + 8 {
        return Err(api_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            "presentation too large",
        ));
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(req.presentation_base64.trim())
        .map_err(|_| {
            api_err(
                StatusCode::UNPROCESSABLE_ENTITY,
                "presentation_base64 is not base64",
            )
        })?;
    if bytes.is_empty() || bytes.len() > MAX_PRESENTATION_BYTES {
        return Err(api_err(
            StatusCode::UNPROCESSABLE_ENTITY,
            "presentation size out of range",
        ));
    }

    let path = std::env::temp_dir().join(format!(
        "vantage-tlsn-{}.tlsn",
        uuid::Uuid::new_v4().simple()
    ));
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .await
        .map_err(|e| api_err(StatusCode::INTERNAL_SERVER_ERROR, format!("temp file: {e}")))?;
    if let Err(e) = tokio::io::AsyncWriteExt::write_all(&mut file, &bytes).await {
        let _ = tokio::fs::remove_file(&path).await;
        return Err(api_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("temp file: {e}"),
        ));
    }
    drop(file);
    let run = tokio::time::timeout(
        VERIFY_TIMEOUT,
        tokio::process::Command::new(&bin)
            .arg("verify")
            .arg("--presentation")
            .arg(&path)
            .kill_on_drop(true)
            .output(),
    )
    .await;
    let _ = tokio::fs::remove_file(&path).await;
    let output = match run {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => {
            return Err(api_err(
                StatusCode::SERVICE_UNAVAILABLE,
                format!("verifier failed to start: {e}"),
            ))
        }
        Err(_) => return Err(api_err(StatusCode::GATEWAY_TIMEOUT, "verifier timed out")),
    };
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        return Ok(Json(json!({
            "valid": false,
            "reason": err.lines().last().unwrap_or("verification failed").chars().take(300).collect::<String>(),
        })));
    }
    let witness: Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| api_err(StatusCode::BAD_GATEWAY, format!("verifier output: {e}")))?;
    let key = witness["notary_public_key"].as_str().unwrap_or("");
    let trusted = is_trusted_notary(&state.cfg.tlsn_notary_keys, key);
    Ok(Json(json!({
        "valid": trusted && witness["verified"] == json!(true),
        "trusted_notary": trusted,
        "reason": if trusted { Value::Null } else { json!("presentation is signed by a notary this gateway does not trust") },
        "witness": witness,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_notary_matching_is_strict() {
        let k = "02a48f57e87f9daa9022e81e42d45da68c3cd043c63dace7d3a97c0f2514db2001".to_string();
        assert!(is_trusted_notary(
            std::slice::from_ref(&k),
            &k.to_uppercase()
        ));
        assert!(!is_trusted_notary(std::slice::from_ref(&k), "02ab"));
        assert!(!is_trusted_notary(&[], &k));
        assert!(!is_trusted_notary(
            std::slice::from_ref(&k),
            &format!("{}zz", &k[..64])
        ));
    }
}
