//! Bridge between gateway verdicts and the EVM `VantageThreatRegistry` contract.

use serde::{Deserialize, Serialize};
use tiny_keccak::{Hasher, Keccak};

use crate::error::{Result, VantageError};

pub const MAX_REGION_BYTES: usize = 24;
pub const MAX_DELTA_BPS: u16 = 10_000;
pub const ZERO_BYTES32: [u8; 32] = [0u8; 32];

/// Registry commitment attached to gateway scan/check/rpc responses.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegistryCommitment {
    pub domain_hash: String,
    pub evidence_bytes32: String,
    pub cloaking_delta_bps: u16,
    pub report_id: String,
}

/// Ethereum Keccak-256 digest (0x01 padding, NOT NIST SHA3-256).
pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    hasher.update(data);
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out
}

/// Lowercase Keccak-256 hex digest without 0x prefix.
pub fn keccak256_hex(data: &[u8]) -> String {
    hex::encode(keccak256(data))
}

/// 4-byte Solidity function selector for a canonical signature.
pub fn function_selector(signature: &str) -> [u8; 4] {
    let hash = keccak256(signature.as_bytes());
    [hash[0], hash[1], hash[2], hash[3]]
}

/// Selector for `isDomainFlagged(bytes32)`.
pub fn is_domain_flagged_selector() -> [u8; 4] {
    function_selector("isDomainFlagged(bytes32)")
}

/// Lowercase, strip trailing dot, and apply IDNA ASCII normalization so homographs hash identically.
pub fn normalize_domain(domain: &str) -> Result<String> {
    let stripped = domain.trim().trim_end_matches('.');
    if stripped.is_empty() {
        return Err(VantageError::Validation(
            "domain must not be empty".to_string(),
        ));
    }
    let ip_candidate = stripped.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = ip_candidate.parse::<std::net::IpAddr>() {
        return Ok(ip.to_string().to_lowercase());
    }
    let ascii = idna::domain_to_ascii_strict(stripped)
        .map_err(|_| VantageError::Validation("Invalid internationalized domain".to_string()))?;
    Ok(ascii.to_lowercase())
}

/// `keccak256` of normalized domain bytes, matching `keccak256("example.com")`.
pub fn compute_domain_hash(domain: &str) -> Result<[u8; 32]> {
    Ok(keccak256(normalize_domain(domain)?.as_bytes()))
}

/// Decode a 32-byte hex string (with or without `0x` prefix) into `[u8; 32]`.
pub fn coerce_bytes32(value: &str, name: &str) -> Result<[u8; 32]> {
    let text = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .unwrap_or(value);
    let raw =
        hex::decode(text).map_err(|_| VantageError::Encoding(format!("{name} must be hex")))?;
    if raw.len() != 32 {
        return Err(VantageError::Encoding(format!(
            "{name} must be exactly 32 bytes"
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    Ok(arr)
}

/// Solidity `abi.encode(bytes32, bytes32, string)` with a dynamic string tail.
pub fn abi_encode_bytes32_bytes32_string(
    first: &[u8; 32],
    second: &[u8; 32],
    text: &str,
) -> Vec<u8> {
    let body = text.as_bytes();
    let padded_len = body.len().div_ceil(32) * 32;
    let mut out = Vec::with_capacity(32 * 4 + padded_len);
    out.extend_from_slice(first);
    out.extend_from_slice(second);
    let mut offset = [0u8; 32];
    offset[31] = 0x60;
    out.extend_from_slice(&offset);
    let mut len_word = [0u8; 32];
    len_word[24..32].copy_from_slice(&(body.len() as u64).to_be_bytes());
    out.extend_from_slice(&len_word);
    out.extend_from_slice(body);
    out.resize(out.len() + (padded_len - body.len()), 0u8);
    out
}

/// `keccak256(abi.encode(domainHash, evidenceHash, targetRegion))` matching the Solidity contract.
pub fn compute_report_id(
    domain_hash: &[u8; 32],
    evidence_bytes32: &[u8; 32],
    target_region: &str,
) -> Result<[u8; 32]> {
    if target_region.is_empty() {
        return Err(VantageError::Validation(
            "target_region must not be empty".to_string(),
        ));
    }
    if target_region.len() > MAX_REGION_BYTES {
        return Err(VantageError::Validation(format!(
            "target_region exceeds {MAX_REGION_BYTES} bytes"
        )));
    }
    let encoded = abi_encode_bytes32_bytes32_string(domain_hash, evidence_bytes32, target_region);
    Ok(keccak256(&encoded))
}

/// ABI calldata for `isDomainFlagged(bytes32)`.
pub fn encode_is_domain_flagged_call(domain_hash: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&is_domain_flagged_selector());
    out.extend_from_slice(domain_hash);
    out
}

/// Convert a `0.0..1.0` cloaking delta into contract basis points (`0..10_000`) using round-ties-even.
pub fn delta_to_bps(cloaking_delta: f64) -> u16 {
    if !cloaking_delta.is_finite() {
        return 0;
    }
    let scaled = (cloaking_delta * f64::from(MAX_DELTA_BPS)).round_ties_even();
    if scaled <= 0.0 {
        0
    } else if scaled >= f64::from(MAX_DELTA_BPS) {
        MAX_DELTA_BPS
    } else {
        scaled as u16
    }
}

/// ABI calldata for `anchorReport(bytes32,bytes32,uint16,string)`.
pub fn encode_anchor_report_call(
    domain_hash: &[u8; 32],
    evidence_bytes32: &[u8; 32],
    cloaking_delta_bps: u16,
    target_region: &str,
) -> Result<Vec<u8>> {
    if target_region.is_empty() || target_region.len() > MAX_REGION_BYTES {
        return Err(VantageError::Validation(format!(
            "target_region must be 1..={MAX_REGION_BYTES} UTF-8 bytes"
        )));
    }
    let selector = function_selector("anchorReport(bytes32,bytes32,uint16,string)");
    let body = target_region.as_bytes();
    let padded_len = body.len().div_ceil(32) * 32;
    let mut out = Vec::with_capacity(4 + 32 * 5 + padded_len);
    out.extend_from_slice(&selector);
    out.extend_from_slice(domain_hash);
    out.extend_from_slice(evidence_bytes32);

    let mut bps_word = [0u8; 32];
    bps_word[30..32].copy_from_slice(&cloaking_delta_bps.to_be_bytes());
    out.extend_from_slice(&bps_word);

    // Dynamic offset for 4th parameter (`string`): 4 * 32 = 128 = 0x80
    let mut offset_word = [0u8; 32];
    offset_word[31] = 0x80;
    out.extend_from_slice(&offset_word);

    let mut len_word = [0u8; 32];
    len_word[24..32].copy_from_slice(&(body.len() as u64).to_be_bytes());
    out.extend_from_slice(&len_word);
    out.extend_from_slice(body);
    out.resize(out.len() + (padded_len - body.len()), 0u8);
    Ok(out)
}

/// Decoded ABI output of `isDomainFlagged(bytes32)` (`(bool, bytes32, uint16, uint40)`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IsDomainFlaggedDecoded {
    pub flagged: bool,
    pub latest_report_id: String,
    pub cloaking_delta_bps: u16,
    pub timestamp: u64,
}

/// Decode ABI return of `isDomainFlagged(bytes32)` verifying canonical zero-padding on `bool`, `uint16`, and `uint40`.
pub fn decode_is_domain_flagged_result(raw_hex: &str) -> Result<IsDomainFlaggedDecoded> {
    let text = raw_hex
        .strip_prefix("0x")
        .or_else(|| raw_hex.strip_prefix("0X"))
        .unwrap_or(raw_hex);
    if text.len() != 4 * 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(VantageError::Encoding(
            "isDomainFlagged result must be exactly 4 hex ABI words".to_string(),
        ));
    }
    let bytes = hex::decode(text)
        .map_err(|_| VantageError::Encoding("invalid hex in ABI return".to_string()))?;

    // Word 0: bool (top 31 bytes must be 0, last byte 0 or 1)
    if bytes[0..31].iter().any(|&b| b != 0) || bytes[31] > 1 {
        return Err(VantageError::Encoding(
            "non-canonical bool padding in ABI word 0".to_string(),
        ));
    }
    let flagged = bytes[31] == 1;

    // Word 1: bytes32 latestReportId
    let latest_report_id = format!("0x{}", hex::encode(&bytes[32..64]));

    // Word 2: uint16 cloakingDeltaBps (top 30 bytes must be 0)
    if bytes[64..94].iter().any(|&b| b != 0) {
        return Err(VantageError::Encoding(
            "non-canonical uint16 padding in ABI word 2".to_string(),
        ));
    }
    let cloaking_delta_bps = u16::from_be_bytes([bytes[94], bytes[95]]);

    // Word 3: uint40 timestamp (top 27 bytes must be 0)
    if bytes[96..123].iter().any(|&b| b != 0) {
        return Err(VantageError::Encoding(
            "non-canonical uint40 padding in ABI word 3".to_string(),
        ));
    }
    let mut ts_buf = [0u8; 8];
    ts_buf[3..8].copy_from_slice(&bytes[123..128]);
    let timestamp = u64::from_be_bytes(ts_buf);

    Ok(IsDomainFlaggedDecoded {
        flagged,
        latest_report_id,
        cloaking_delta_bps,
        timestamp,
    })
}

/// Build the registry commitment an attester would anchor for a verdict, or `None` if invalid.
pub fn build_registry_commitment(
    domain: &str,
    evidence_hash_hex: &str,
    cloaking_delta: f64,
    target_region: &str,
) -> Option<RegistryCommitment> {
    let domain_hash = compute_domain_hash(domain).ok()?;
    let evidence = coerce_bytes32(evidence_hash_hex, "evidence_hash").ok()?;
    if evidence == ZERO_BYTES32 {
        return None;
    }
    let report_id = compute_report_id(&domain_hash, &evidence, target_region).ok()?;
    Some(RegistryCommitment {
        domain_hash: format!("0x{}", hex::encode(domain_hash)),
        evidence_bytes32: format!("0x{}", hex::encode(evidence)),
        cloaking_delta_bps: delta_to_bps(cloaking_delta),
        report_id: format!("0x{}", hex::encode(report_id)),
    })
}
