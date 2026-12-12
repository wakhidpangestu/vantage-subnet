//! Lightweight EVM JSON-RPC client for `VantageThreatRegistry.sol`
//! (`isDomainFlagged`, `anchorReport`, `anchorQuorumReport`, and receipt verification).

use std::net::SocketAddr;
use std::time::Duration;

use reqwest::redirect::Policy;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use vantage_core::prober::validate_public_host;
use vantage_core::registry::{
    compute_domain_hash, decode_is_domain_flagged_result, encode_anchor_report_call,
    encode_is_domain_flagged_call, function_selector, keccak256,
};

const EVM_RPC_MAX_BYTES: usize = 128 * 1024;
pub const DEFAULT_EVM_RPC_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OnchainFlagStatus {
    pub flagged: bool,
    pub latest_report_id: String,
    pub cloaking_delta_bps: u16,
    pub timestamp: u64,
    pub domain_hash: String,
}

#[derive(Debug, Clone)]
pub struct AnchorQuorumParams {
    pub domain_hash: [u8; 32],
    pub evidence_hash: [u8; 32],
    pub miner_bundle_root: [u8; 32],
    pub cloaking_delta_bps: u16,
    pub subtensor_netuid: u16,
    pub subtensor_block: u64,
    pub target_region: String,
    pub evidence_uri: String,
}

fn normalize_contract_address(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex_part.len() != 40 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("contract_address must be a 20-byte hex address".to_string());
    }
    Ok(format!("0x{}", hex_part.to_ascii_lowercase()))
}

fn abi_encode_bytes(raw: &[u8]) -> Vec<u8> {
    let padded_len = raw.len().div_ceil(32) * 32;
    let mut out = Vec::with_capacity(32 + padded_len);
    let mut len_word = [0u8; 32];
    len_word[24..32].copy_from_slice(&(raw.len() as u64).to_be_bytes());
    out.extend_from_slice(&len_word);
    out.extend_from_slice(raw);
    out.resize(out.len() + (padded_len - raw.len()), 0u8);
    out
}

fn abi_word_u64(val: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..32].copy_from_slice(&val.to_be_bytes());
    w
}

/// ABI calldata for `anchorReport(bytes32,bytes32,uint16,string)`.
pub fn encode_anchor_report_calldata(
    domain_hash: &[u8; 32],
    evidence_bytes32: &[u8; 32],
    cloaking_delta_bps: u16,
    target_region: &str,
) -> Result<Vec<u8>, String> {
    encode_anchor_report_call(
        domain_hash,
        evidence_bytes32,
        cloaking_delta_bps,
        target_region,
    )
    .map_err(|e| e.to_string())
}

/// ABI calldata for `anchorQuorumReport((bytes32,bytes32,bytes32,uint16,uint16,uint64,string,string),bytes[])`.
pub fn encode_anchor_quorum_report_calldata(
    params: &AnchorQuorumParams,
    signatures: &[Vec<u8>],
) -> Result<Vec<u8>, String> {
    if params.target_region.trim().is_empty() || params.target_region.len() > 24 {
        return Err("target_region must be 1..=24 bytes".to_string());
    }
    if params.evidence_uri.trim().is_empty() || params.evidence_uri.len() > 256 {
        return Err("evidence_uri must be 1..=256 bytes".to_string());
    }
    if params.cloaking_delta_bps > 10_000 {
        return Err("cloaking_delta_bps must be <= 10000".to_string());
    }

    let selector = function_selector(
        "anchorQuorumReport((bytes32,bytes32,bytes32,uint16,uint16,uint64,string,string),bytes[])",
    );

    let reg_tail = abi_encode_bytes(params.target_region.as_bytes());
    let uri_tail = abi_encode_bytes(params.evidence_uri.as_bytes());
    let mut params_encoded = Vec::with_capacity(8 * 32 + reg_tail.len() + uri_tail.len());
    params_encoded.extend_from_slice(&params.domain_hash);
    params_encoded.extend_from_slice(&params.evidence_hash);
    params_encoded.extend_from_slice(&params.miner_bundle_root);
    params_encoded.extend_from_slice(&abi_word_u64(u64::from(params.cloaking_delta_bps)));
    params_encoded.extend_from_slice(&abi_word_u64(u64::from(params.subtensor_netuid)));
    params_encoded.extend_from_slice(&abi_word_u64(params.subtensor_block));
    let reg_off = 8 * 32_u64;
    let uri_off = reg_off + reg_tail.len() as u64;
    params_encoded.extend_from_slice(&abi_word_u64(reg_off));
    params_encoded.extend_from_slice(&abi_word_u64(uri_off));
    params_encoded.extend_from_slice(&reg_tail);
    params_encoded.extend_from_slice(&uri_tail);

    let mut sig_tails = Vec::with_capacity(signatures.len());
    for sig in signatures {
        sig_tails.push(abi_encode_bytes(sig));
    }
    let mut sigs_encoded = Vec::new();
    sigs_encoded.extend_from_slice(&abi_word_u64(signatures.len() as u64));
    let mut cur_off = (signatures.len() * 32) as u64;
    for tail in &sig_tails {
        sigs_encoded.extend_from_slice(&abi_word_u64(cur_off));
        cur_off += tail.len() as u64;
    }
    for tail in sig_tails {
        sigs_encoded.extend_from_slice(&tail);
    }

    let params_off = 64_u64;
    let sigs_off = params_off + params_encoded.len() as u64;
    let mut out = Vec::with_capacity(4 + 64 + params_encoded.len() + sigs_encoded.len());
    out.extend_from_slice(&selector);
    out.extend_from_slice(&abi_word_u64(params_off));
    out.extend_from_slice(&abi_word_u64(sigs_off));
    out.extend_from_slice(&params_encoded);
    out.extend_from_slice(&sigs_encoded);
    Ok(out)
}

async fn post_evm_json_rpc(
    rpc_url: &str,
    payload: &Value,
    allow_loopback_ports: &[u16],
    timeout: Duration,
) -> Result<Value, String> {
    let parsed_url =
        reqwest::Url::parse(rpc_url.trim()).map_err(|_| "evm_rpc_invalid_url".to_string())?;
    if !matches!(parsed_url.scheme(), "http" | "https") {
        return Err("evm_rpc_invalid_scheme".to_string());
    }
    let host = parsed_url
        .host_str()
        .ok_or_else(|| "evm_rpc_missing_host".to_string())?;
    let port = parsed_url.port_or_known_default().unwrap_or(80);
    let pinned_ips = validate_public_host(rpc_url, allow_loopback_ports)
        .await
        .map_err(|_| "evm_rpc_blocked_by_ssrf_policy".to_string())?;
    if pinned_ips.is_empty() {
        return Err("evm_rpc_blocked_by_ssrf_policy".to_string());
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .connect_timeout(timeout)
        .timeout(timeout)
        .resolve(host, SocketAddr::new(pinned_ips[0], port))
        .build()
        .map_err(|_| "evm_rpc_client_error".to_string())?;

    let mut resp = client
        .post(rpc_url.trim())
        .json(payload)
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                "evm_rpc_timeout".to_string()
            } else {
                "evm_rpc_unavailable".to_string()
            }
        })?;
    if !resp.status().is_success() {
        return Err(format!("evm_rpc_http_{}", resp.status().as_u16()));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| "evm_rpc_read_error".to_string())?
    {
        if buf.len().saturating_add(chunk.len()) > EVM_RPC_MAX_BYTES {
            return Err("evm_rpc_response_too_large".to_string());
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice::<Value>(&buf).map_err(|_| "evm_rpc_invalid_json".to_string())
}

/// Query `VantageThreatRegistry.isDomainFlagged(bytes32)` via `eth_call`.
pub async fn query_is_domain_flagged(
    rpc_url: &str,
    contract_address: &str,
    domain: &str,
    allow_loopback_ports: &[u16],
    timeout: Duration,
) -> Result<OnchainFlagStatus, String> {
    let addr = normalize_contract_address(contract_address)?;
    let domain_hash = compute_domain_hash(domain).map_err(|e| e.to_string())?;
    let calldata = encode_is_domain_flagged_call(&domain_hash);
    let rpc_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_call",
        "params": [
            {
                "to": addr,
                "data": format!("0x{}", hex::encode(calldata)),
            },
            "latest"
        ],
    });
    let parsed = post_evm_json_rpc(rpc_url, &rpc_body, allow_loopback_ports, timeout).await?;
    if let Some(err) = parsed.get("error") {
        return Err(format!("evm_rpc_error: {err}"));
    }
    let raw_result = parsed
        .get("result")
        .and_then(Value::as_str)
        .ok_or_else(|| "evm_rpc_missing_result".to_string())?;
    let decoded = decode_is_domain_flagged_result(raw_result).map_err(|e| e.to_string())?;
    Ok(OnchainFlagStatus {
        flagged: decoded.flagged,
        latest_report_id: decoded.latest_report_id,
        cloaking_delta_bps: decoded.cloaking_delta_bps,
        timestamp: decoded.timestamp,
        domain_hash: format!("0x{}", hex::encode(domain_hash)),
    })
}

/// Verify an `anchorReport` / `anchorQuorumReport` transaction receipt via `eth_getTransactionReceipt`.
///
/// Only `ReportAnchored` logs emitted by `contract_address` count. Any contract can emit a log
/// with the same topic, so without the emitter check a transaction to an attacker contract would
/// read as a confirmed registry anchor.
pub async fn verify_anchor_receipt(
    rpc_url: &str,
    contract_address: &str,
    tx_hash: &str,
    expected_report_id: Option<&str>,
    allow_loopback_ports: &[u16],
    timeout: Duration,
) -> Result<Value, String> {
    let registry = normalize_contract_address(contract_address)?;
    let clean_tx = tx_hash.trim();
    let hex_part = clean_tx
        .strip_prefix("0x")
        .or_else(|| clean_tx.strip_prefix("0X"))
        .unwrap_or(clean_tx);
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("tx_hash must be a 32-byte hex hash".to_string());
    }
    let rpc_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_getTransactionReceipt",
        "params": [format!("0x{}", hex_part.to_ascii_lowercase())],
    });
    let parsed = post_evm_json_rpc(rpc_url, &rpc_body, allow_loopback_ports, timeout).await?;
    if let Some(err) = parsed.get("error") {
        return Err(format!("evm_rpc_error: {err}"));
    }
    let receipt = parsed
        .get("result")
        .filter(|v| !v.is_null())
        .ok_or_else(|| "receipt_not_found".to_string())?;
    let status_hex = receipt
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("0x0")
        .to_ascii_lowercase();
    let confirmed = status_hex == "0x1";
    let report_anchored_topic = format!(
        "0x{}",
        hex::encode(keccak256(
            b"ReportAnchored(bytes32,bytes32,bytes32,uint16,string,address,uint40)"
        ))
    );
    let mut anchored_report_ids = Vec::new();
    if let Some(logs) = receipt.get("logs").and_then(Value::as_array) {
        for log in logs {
            let emitter = log
                .get("address")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase());
            if emitter.as_deref() != Some(registry.as_str()) {
                continue;
            }
            let Some(topics) = log.get("topics").and_then(Value::as_array) else {
                continue;
            };
            let topic0 = topics
                .first()
                .and_then(Value::as_str)
                .map(|s| s.to_ascii_lowercase());
            if topic0.as_deref() == Some(report_anchored_topic.as_str()) {
                if let Some(rid) = topics.get(1).and_then(Value::as_str) {
                    anchored_report_ids.push(rid.to_ascii_lowercase());
                }
            }
        }
    }
    let report_matched = expected_report_id
        .map(|exp| {
            let norm = exp.trim().to_ascii_lowercase();
            anchored_report_ids.iter().any(|rid| rid == &norm)
        })
        .unwrap_or(!anchored_report_ids.is_empty());

    Ok(json!({
        "confirmed": confirmed && report_matched,
        "tx_status": status_hex,
        "block_number": receipt.get("blockNumber").cloned().unwrap_or(Value::Null),
        "anchored_report_ids": anchored_report_ids,
        "report_matched": report_matched,
    }))
}
