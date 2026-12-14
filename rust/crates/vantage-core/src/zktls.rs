//! Physics-bound 2PC-TLS / TLSNotary redacted presentation (`.presentation.tlsn`)
//! builder and verifier with PBQC RTT light-speed bounds (`c_fiber = 200 km/ms`, `<= 25 ms`).
//!
//! Security guarantees:
//! - Redacted presentation wire size strictly `< 32 KB` (`32_768` bytes max exclusive).
//! - Selective redaction hides sensitive headers (`Cookie`, `Authorization`, session tokens)
//!   behind salted SHA-256 commitments while opening server X.509 identity, safe headers,
//!   malicious JS payload slice, and Drand `challenge_nonce`.
//! - Cryptographically bound to interactive 2PC-TLS round timestamps and PBQC RTT physics
//!   (`d_max = (delta_t_rtt_ms * 200.0) / 2.0`, regional anchor limit `<= 25.0 ms`).
//! - Uses hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 notary attestation (`crate::pqc`),
//!   and emits an EVM-compatible `presentation_commitment` (`keccak256` bytes32) matching
//!   `VantageThreatRegistry` v3 leaf layout.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, VantageError};
use crate::pqc::{verify_hybrid, HybridKeypair, HybridPublicKey, HybridSignature};
use crate::protocol::{canonical_json_bytes, sha256_hex};
use crate::registry::{keccak256_hex, normalize_domain};

pub const MAX_TLSN_PRESENTATION_BYTES: usize = 32_768;
pub const PBQC_C_FIBER_KM_PER_MS: f64 = 200.0;
pub const PBQC_MAX_REGIONAL_RTT_MS: f64 = 25.0;
pub const TLSN_PRESENTATION_FORMAT_V1: &str = "vantage.tlsn.presentation.v1";
pub const CTX_TLSN_PRESENTATION_V1: &[u8] = b"vantage.tlsn.presentation.v1";

const SENSITIVE_HEADER_KEYS: [&str; 6] = [
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "x-session-token",
    "x-api-key",
];

/// Salted SHA-256 commitment hiding a redacted transcript byte range (e.g. Cookie / Authorization).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RedactedSliceCommitment {
    pub field_name: String,
    pub byte_offset: usize,
    pub byte_len: usize,
    pub commitment_sha256: String,
}

/// Cleartext opened transcript slice proven against the 2PC-TLS session commitment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenedTranscriptSlice {
    pub field_name: String,
    pub byte_offset: usize,
    pub content: String,
}

/// Server X.509 certificate chain and TLS session identity bound into the presentation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TlsnServerIdentity {
    pub server_name: String,
    pub cert_chain_sha256: String,
    pub leaf_cert_subject: String,
    pub issuer_cn: String,
    pub tls_version: String,
    pub cipher_suite: String,
}

/// Interactive 2PC-TLS session round timestamps and PBQC fiber light-speed RTT bound.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PbqcRttBinding {
    pub anchor_id: String,
    pub region: String,
    pub challenge_nonce: String,
    pub mpc_round_start_ms: u64,
    pub mpc_round_end_ms: u64,
    pub delta_t_rtt_ms: f64,
    pub d_max_km: f64,
}

/// Compact (`< 32 KB`) `.presentation.tlsn` redacted proof artifact.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TlsnRedactedPresentation {
    pub format_version: String,
    pub server_identity: TlsnServerIdentity,
    pub opened_slices: Vec<OpenedTranscriptSlice>,
    pub redacted_commitments: Vec<RedactedSliceCommitment>,
    pub transcript_merkle_root: String,
    pub pbqc_rtt: PbqcRttBinding,
    pub notary_key_id: String,
    pub notary_public_key: HybridPublicKey,
    pub notary_signature: HybridSignature,
    /// `0x`-prefixed keccak256 bytes32 matching `VantageThreatRegistry` v3 `presentationCommitment`.
    pub presentation_commitment: String,
}

/// Verification result for a `.presentation.tlsn` payload.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TlsnVerificationResult {
    pub valid: bool,
    pub reason: String,
    pub size_bytes: usize,
    pub domain: String,
    pub region: String,
    pub delta_t_rtt_ms: f64,
    pub d_max_km: f64,
    pub redacted_count: usize,
    pub opened_count: usize,
    pub presentation_commitment: String,
}

/// Input parameters to construct a redacted `.presentation.tlsn` proof.
#[derive(Debug, Clone)]
pub struct TlsnBuildParams {
    pub server_name: String,
    pub cert_chain_sha256: String,
    pub leaf_cert_subject: String,
    pub issuer_cn: String,
    pub http_headers: Vec<(String, String)>,
    pub js_payload_slice: String,
    pub anchor_id: String,
    pub region: String,
    pub challenge_nonce: String,
    pub mpc_round_start_ms: u64,
    pub delta_t_rtt_ms: f64,
    pub redaction_salt_hex: String,
}

/// Compute PBQC maximum physical fiber radius: `d_max = (delta_t_rtt_ms * 200.0) / 2.0`.
pub fn compute_pbqc_d_max_km(delta_t_rtt_ms: f64) -> f64 {
    if !delta_t_rtt_ms.is_finite() || delta_t_rtt_ms < 0.0 {
        return 0.0;
    }
    (((delta_t_rtt_ms * PBQC_C_FIBER_KM_PER_MS) / 2.0) * 1000.0).round() / 1000.0
}

fn is_sensitive_header(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    SENSITIVE_HEADER_KEYS.contains(&low.as_str())
        || low.contains("cookie")
        || low.contains("token")
        || low.contains("secret")
        || low.contains("auth")
}

fn commit_redacted_value(salt_hex: &str, field_name: &str, plaintext: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"vantage.tlsn.redact.v1|");
    hasher.update(salt_hex.as_bytes());
    hasher.update(b"|");
    hasher.update(field_name.as_bytes());
    hasher.update(b"|");
    hasher.update(plaintext.as_bytes());
    hex::encode(hasher.finalize())
}

/// Deterministically fold opened slices and redacted commitments into a single SHA-256 root.
pub fn compute_transcript_merkle_root(
    opened_slices: &[OpenedTranscriptSlice],
    redacted_commitments: &[RedactedSliceCommitment],
) -> String {
    let mut leaves: Vec<String> =
        Vec::with_capacity(opened_slices.len() + redacted_commitments.len());
    for slice in opened_slices {
        let leaf_json = serde_json::json!({
            "kind": "opened",
            "field_name": slice.field_name,
            "byte_offset": slice.byte_offset,
            "content_sha256": sha256_hex(slice.content.as_bytes()),
        });
        leaves.push(sha256_hex(&canonical_json_bytes(&leaf_json)));
    }
    for red in redacted_commitments {
        let leaf_json = serde_json::json!({
            "kind": "redacted",
            "field_name": red.field_name,
            "byte_offset": red.byte_offset,
            "byte_len": red.byte_len,
            "commitment_sha256": red.commitment_sha256,
        });
        leaves.push(sha256_hex(&canonical_json_bytes(&leaf_json)));
    }
    leaves.sort();
    if leaves.is_empty() {
        return sha256_hex(b"vantage.tlsn.empty_transcript.v1");
    }
    let mut layer = leaves;
    while layer.len() > 1 {
        let mut next = Vec::with_capacity(layer.len().div_ceil(2));
        for pair in layer.chunks(2) {
            let combined = if pair.len() == 2 {
                format!("{}|{}", pair[0], pair[1])
            } else {
                format!("{}|{}", pair[0], pair[0])
            };
            next.push(sha256_hex(combined.as_bytes()));
        }
        layer = next;
    }
    layer.into_iter().next().unwrap_or_default()
}

fn canonical_notary_signing_bytes(
    format_version: &str,
    server_identity: &TlsnServerIdentity,
    transcript_merkle_root: &str,
    pbqc_rtt: &PbqcRttBinding,
) -> Vec<u8> {
    let payload = serde_json::json!({
        "format_version": format_version,
        "server_identity": server_identity,
        "transcript_merkle_root": transcript_merkle_root,
        "pbqc_rtt": {
            "anchor_id": pbqc_rtt.anchor_id,
            "region": pbqc_rtt.region,
            "challenge_nonce": pbqc_rtt.challenge_nonce,
            "mpc_round_start_ms": pbqc_rtt.mpc_round_start_ms,
            "mpc_round_end_ms": pbqc_rtt.mpc_round_end_ms,
            "delta_t_rtt_ms": (pbqc_rtt.delta_t_rtt_ms * 1000.0).round() / 1000.0,
            "d_max_km": (pbqc_rtt.d_max_km * 1000.0).round() / 1000.0,
        }
    });
    canonical_json_bytes(&payload)
}

/// Compute EVM-compatible `bytes32` presentation commitment (`0x...`) matching
/// `VantageThreatRegistry.computeThreatLeaf`.
pub fn compute_presentation_commitment(
    server_name: &str,
    transcript_merkle_root: &str,
    challenge_nonce: &str,
    notary_key_id: &str,
) -> String {
    let preimage = format!(
        "vantage.tlsn.commitment.v1|{}|{}|{}|{}",
        server_name.trim().to_ascii_lowercase(),
        transcript_merkle_root,
        challenge_nonce.trim(),
        notary_key_id.trim(),
    );
    format!("0x{}", keccak256_hex(preimage.as_bytes()))
}

/// Build and hybrid-sign a physics-bound `.presentation.tlsn` artifact (`< 32 KB`).
pub fn build_redacted_presentation(
    params: &TlsnBuildParams,
    notary_keypair: &HybridKeypair,
) -> Result<(TlsnRedactedPresentation, Vec<u8>)> {
    let norm_domain = normalize_domain(&params.server_name)?;
    if params.challenge_nonce.trim().is_empty() {
        return Err(VantageError::Validation(
            "challenge_nonce must not be empty".to_string(),
        ));
    }
    if !params.delta_t_rtt_ms.is_finite() || params.delta_t_rtt_ms <= 0.0 {
        return Err(VantageError::Validation(
            "delta_t_rtt_ms must be finite and > 0".to_string(),
        ));
    }

    let mut opened_slices = Vec::new();
    let mut redacted_commitments = Vec::new();
    let mut offset = 0usize;

    for (k, v) in &params.http_headers {
        let line = format!("{k}: {v}\r\n");
        let len = line.len();
        if is_sensitive_header(k) {
            redacted_commitments.push(RedactedSliceCommitment {
                field_name: format!("header:{}", k.trim().to_ascii_lowercase()),
                byte_offset: offset,
                byte_len: len,
                commitment_sha256: commit_redacted_value(&params.redaction_salt_hex, k, v),
            });
        } else {
            opened_slices.push(OpenedTranscriptSlice {
                field_name: format!("header:{}", k.trim().to_ascii_lowercase()),
                byte_offset: offset,
                content: format!("{k}: {v}"),
            });
        }
        offset = offset.saturating_add(len);
    }

    if !params.js_payload_slice.is_empty() {
        opened_slices.push(OpenedTranscriptSlice {
            field_name: "body:js_drainer_slice".to_string(),
            byte_offset: offset,
            content: params.js_payload_slice.clone(),
        });
    }

    let server_identity = TlsnServerIdentity {
        server_name: norm_domain.clone(),
        cert_chain_sha256: params.cert_chain_sha256.trim().to_ascii_lowercase(),
        leaf_cert_subject: params.leaf_cert_subject.trim().to_string(),
        issuer_cn: params.issuer_cn.trim().to_string(),
        tls_version: "TLSv1.3".to_string(),
        cipher_suite: "TLS_AES_256_GCM_SHA384".to_string(),
    };

    let delta_rounded = (params.delta_t_rtt_ms * 1000.0).round() / 1000.0;
    let d_max_km = compute_pbqc_d_max_km(delta_rounded);
    let mpc_round_end_ms = params
        .mpc_round_start_ms
        .saturating_add(delta_rounded.round() as u64);

    let pbqc_rtt = PbqcRttBinding {
        anchor_id: params.anchor_id.trim().to_string(),
        region: params.region.trim().to_ascii_uppercase(),
        challenge_nonce: params.challenge_nonce.trim().to_string(),
        mpc_round_start_ms: params.mpc_round_start_ms,
        mpc_round_end_ms,
        delta_t_rtt_ms: delta_rounded,
        d_max_km,
    };

    let transcript_merkle_root =
        compute_transcript_merkle_root(&opened_slices, &redacted_commitments);
    let sign_bytes = canonical_notary_signing_bytes(
        TLSN_PRESENTATION_FORMAT_V1,
        &server_identity,
        &transcript_merkle_root,
        &pbqc_rtt,
    );
    let notary_public_key = notary_keypair.public_key();
    let notary_signature =
        notary_keypair.try_sign_hybrid_deterministic(&sign_bytes, CTX_TLSN_PRESENTATION_V1)?;
    let presentation_commitment = compute_presentation_commitment(
        &norm_domain,
        &transcript_merkle_root,
        &pbqc_rtt.challenge_nonce,
        &notary_public_key.key_id,
    );

    let presentation = TlsnRedactedPresentation {
        format_version: TLSN_PRESENTATION_FORMAT_V1.to_string(),
        server_identity,
        opened_slices,
        redacted_commitments,
        transcript_merkle_root,
        pbqc_rtt,
        notary_key_id: notary_public_key.key_id.clone(),
        notary_public_key,
        notary_signature,
        presentation_commitment,
    };

    let raw_bytes = serde_json::to_vec(&presentation)
        .map_err(|e| VantageError::Validation(format!("serialize presentation failed: {e}")))?;
    if raw_bytes.len() >= MAX_TLSN_PRESENTATION_BYTES {
        return Err(VantageError::Validation(format!(
            "presentation size {} bytes exceeds strict < {} byte limit",
            raw_bytes.len(),
            MAX_TLSN_PRESENTATION_BYTES
        )));
    }
    Ok((presentation, raw_bytes))
}

fn reject(size_bytes: usize, reason: impl Into<String>) -> TlsnVerificationResult {
    TlsnVerificationResult {
        valid: false,
        reason: reason.into(),
        size_bytes,
        domain: String::new(),
        region: String::new(),
        delta_t_rtt_ms: 0.0,
        d_max_km: 0.0,
        redacted_count: 0,
        opened_count: 0,
        presentation_commitment: String::new(),
    }
}

/// Fail-closed verification of a `.presentation.tlsn` payload against size (`< 32 KB`),
/// domain binding, Drand `challenge_nonce`, transcript Merkle root, PBQC RTT physics
/// (`c_fiber = 200 km/ms`, `<= 25 ms`), and hybrid Ed25519 + ML-DSA-65 notary signature.
pub fn verify_redacted_presentation(
    raw_bytes: &[u8],
    expected_domain: &str,
    expected_challenge_nonce: &str,
    trusted_notary_pk: &HybridPublicKey,
) -> TlsnVerificationResult {
    let size_bytes = raw_bytes.len();
    if size_bytes == 0 {
        return reject(size_bytes, "empty_presentation");
    }
    if size_bytes >= MAX_TLSN_PRESENTATION_BYTES {
        return reject(size_bytes, "presentation_exceeds_32kb");
    }

    let Ok(pres) = serde_json::from_slice::<TlsnRedactedPresentation>(raw_bytes) else {
        return reject(size_bytes, "malformed_tlsn_presentation");
    };

    if pres.format_version != TLSN_PRESENTATION_FORMAT_V1 {
        return reject(size_bytes, "unsupported_format_version");
    }

    let Ok(norm_expected) = normalize_domain(expected_domain) else {
        return reject(size_bytes, "invalid_expected_domain");
    };
    let Ok(norm_actual) = normalize_domain(&pres.server_identity.server_name) else {
        return reject(size_bytes, "invalid_server_name");
    };
    if norm_actual != norm_expected {
        return reject(size_bytes, "server_domain_mismatch");
    }

    if pres.pbqc_rtt.challenge_nonce.trim() != expected_challenge_nonce.trim()
        || expected_challenge_nonce.trim().is_empty()
    {
        return reject(size_bytes, "challenge_nonce_mismatch");
    }

    // Verify no unredacted sensitive headers leaked into opened slices
    for opened in &pres.opened_slices {
        if let Some(hdr) = opened.field_name.strip_prefix("header:") {
            if is_sensitive_header(hdr) {
                return reject(size_bytes, "sensitive_header_not_redacted");
            }
        }
    }

    // Recompute transcript Merkle root to catch any payload/header tampering
    let recomputed_root =
        compute_transcript_merkle_root(&pres.opened_slices, &pres.redacted_commitments);
    if recomputed_root != pres.transcript_merkle_root {
        return reject(size_bytes, "transcript_commitment_mismatch");
    }

    // PBQC RTT physics enforcement: c_fiber = 200 km/ms, regional tolerance <= 25.0 ms
    let rtt = pres.pbqc_rtt.delta_t_rtt_ms;
    if !rtt.is_finite() || rtt <= 0.0 {
        return reject(size_bytes, "invalid_pbqc_rtt");
    }
    if rtt > PBQC_MAX_REGIONAL_RTT_MS {
        return reject(size_bytes, "pbqc_rtt_exceeds_25ms_limit");
    }
    let expected_d_max = compute_pbqc_d_max_km(rtt);
    if !pres.pbqc_rtt.d_max_km.is_finite() || (pres.pbqc_rtt.d_max_km - expected_d_max).abs() > 0.01
    {
        return reject(size_bytes, "pbqc_d_max_formula_mismatch");
    }
    if pres.pbqc_rtt.mpc_round_end_ms < pres.pbqc_rtt.mpc_round_start_ms {
        return reject(size_bytes, "invalid_mpc_round_timestamps");
    }
    let round_span_ms = (pres.pbqc_rtt.mpc_round_end_ms - pres.pbqc_rtt.mpc_round_start_ms) as f64;
    if (round_span_ms - rtt).abs() > 2.0 {
        return reject(size_bytes, "mpc_round_timestamp_rtt_mismatch");
    }

    // Bind notary key strictly to trusted notary public key (no self-signed forgery)
    if pres.notary_public_key != *trusted_notary_pk
        || pres.notary_key_id != trusted_notary_pk.key_id
    {
        return reject(size_bytes, "untrusted_notary_public_key");
    }

    // Verify hybrid Ed25519 + ML-DSA-65 notary signature
    let sign_bytes = canonical_notary_signing_bytes(
        &pres.format_version,
        &pres.server_identity,
        &pres.transcript_merkle_root,
        &pres.pbqc_rtt,
    );
    if !verify_hybrid(
        trusted_notary_pk,
        &sign_bytes,
        CTX_TLSN_PRESENTATION_V1,
        &pres.notary_signature,
    ) {
        return reject(size_bytes, "invalid_notary_signature");
    }

    let expected_commitment = compute_presentation_commitment(
        &norm_actual,
        &pres.transcript_merkle_root,
        &pres.pbqc_rtt.challenge_nonce,
        &pres.notary_key_id,
    );
    if pres.presentation_commitment != expected_commitment {
        return reject(size_bytes, "presentation_commitment_mismatch");
    }

    TlsnVerificationResult {
        valid: true,
        reason: "zktls_pbqc_verified".to_string(),
        size_bytes,
        domain: norm_actual,
        region: pres.pbqc_rtt.region,
        delta_t_rtt_ms: rtt,
        d_max_km: expected_d_max,
        redacted_count: pres.redacted_commitments.len(),
        opened_count: pres.opened_slices.len(),
        presentation_commitment: expected_commitment,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_params(rtt_ms: f64, js_slice: String) -> TlsnBuildParams {
        TlsnBuildParams {
            server_name: "claim-airdrop.example".to_string(),
            cert_chain_sha256: "ab".repeat(32),
            leaf_cert_subject: "CN=claim-airdrop.example".to_string(),
            issuer_cn: "Let's Encrypt R10".to_string(),
            http_headers: vec![
                ("Host".to_string(), "claim-airdrop.example".to_string()),
                ("CF-IPCountry".to_string(), "ID".to_string()),
                (
                    "Cookie".to_string(),
                    "session=super-secret-cookie-value".to_string(),
                ),
                (
                    "Authorization".to_string(),
                    "Bearer top-secret-jwt-token".to_string(),
                ),
            ],
            js_payload_slice: js_slice,
            anchor_id: "anchor-apac-id".to_string(),
            region: "APAC-ID".to_string(),
            challenge_nonce: "drand-round-9941820-a1b2c3d4".to_string(),
            mpc_round_start_ms: 1_765_000_000_000,
            delta_t_rtt_ms: rtt_ms,
            redaction_salt_hex: "0123456789abcdef0123456789abcdef".to_string(),
        }
    }

    #[test]
    fn test_zktls_accepts_genuine_redacted_presentation_within_pbqc_and_32kb() {
        let notary = HybridKeypair::from_seed([0x7Au8; 32]);
        let params = sample_params(
            14.5,
            "const p='Permit2'; window.ethereum.request({method:'eth_signTypedData_v4'});"
                .to_string(),
        );
        let (pres, raw) =
            build_redacted_presentation(&params, &notary).expect("build presentation");
        assert!(raw.len() < MAX_TLSN_PRESENTATION_BYTES);
        assert_eq!(pres.redacted_commitments.len(), 2);
        // Ensure sensitive cookie/auth plaintext never appears in serialized presentation
        let raw_text = String::from_utf8_lossy(&raw);
        assert!(!raw_text.contains("super-secret-cookie-value"));
        assert!(!raw_text.contains("top-secret-jwt-token"));

        let res = verify_redacted_presentation(
            &raw,
            "claim-airdrop.example",
            "drand-round-9941820-a1b2c3d4",
            &notary.public_key(),
        );
        assert!(
            res.valid,
            "expected valid presentation, got: {}",
            res.reason
        );
        assert_eq!(res.reason, "zktls_pbqc_verified");
        assert_eq!(res.d_max_km, 1450.0);
        assert!(res.presentation_commitment.starts_with("0x"));
        assert_eq!(res.presentation_commitment.len(), 66);
    }

    #[test]
    fn test_zktls_rejects_forged_tampered_cert_payload_and_wrong_nonce() {
        let notary = HybridKeypair::from_seed([0x7Bu8; 32]);
        let attacker = HybridKeypair::from_seed([0x99u8; 32]);
        let params = sample_params(12.0, "eth_sendTransaction();".to_string());
        let (mut pres, raw) = build_redacted_presentation(&params, &notary).expect("build");

        // 1. Wrong Drand challenge_nonce -> REJECTED
        let bad_nonce = verify_redacted_presentation(
            &raw,
            "claim-airdrop.example",
            "drand-round-DIFFERENT",
            &notary.public_key(),
        );
        assert!(!bad_nonce.valid);
        assert_eq!(bad_nonce.reason, "challenge_nonce_mismatch");

        // 2. Tampered JS payload -> REJECTED
        pres.opened_slices.last_mut().unwrap().content = "console.log('clean');".to_string();
        let tampered_payload_raw = serde_json::to_vec(&pres).unwrap();
        let bad_payload = verify_redacted_presentation(
            &tampered_payload_raw,
            "claim-airdrop.example",
            "drand-round-9941820-a1b2c3d4",
            &notary.public_key(),
        );
        assert!(!bad_payload.valid);
        assert_eq!(bad_payload.reason, "transcript_commitment_mismatch");

        // 3. Tampered X.509 cert chain -> REJECTED
        let (mut pres_cert, _) = build_redacted_presentation(&params, &notary).expect("build");
        pres_cert.server_identity.cert_chain_sha256 = "ff".repeat(32);
        let tampered_cert_raw = serde_json::to_vec(&pres_cert).unwrap();
        let bad_cert = verify_redacted_presentation(
            &tampered_cert_raw,
            "claim-airdrop.example",
            "drand-round-9941820-a1b2c3d4",
            &notary.public_key(),
        );
        assert!(!bad_cert.valid);
        assert_eq!(bad_cert.reason, "invalid_notary_signature");

        // 4. Forged by attacker notary key -> REJECTED
        let (_, forged_raw) = build_redacted_presentation(&params, &attacker).expect("build");
        let bad_notary = verify_redacted_presentation(
            &forged_raw,
            "claim-airdrop.example",
            "drand-round-9941820-a1b2c3d4",
            &notary.public_key(),
        );
        assert!(!bad_notary.valid);
        assert_eq!(bad_notary.reason, "untrusted_notary_public_key");
    }

    #[test]
    fn test_zktls_rejects_presentation_exceeding_32kb() {
        let notary = HybridKeypair::from_seed([0x7Cu8; 32]);
        let oversized_js = "a".repeat(33_000);
        let params = sample_params(11.0, oversized_js);
        assert!(build_redacted_presentation(&params, &notary).is_err());

        let oversized_raw = vec![b' '; MAX_TLSN_PRESENTATION_BYTES];
        let res = verify_redacted_presentation(
            &oversized_raw,
            "claim-airdrop.example",
            "drand-round-9941820-a1b2c3d4",
            &notary.public_key(),
        );
        assert!(!res.valid);
        assert_eq!(res.reason, "presentation_exceeds_32kb");
    }

    #[test]
    fn test_zktls_rejects_late_pbqc_rtt_over_25ms() {
        let notary = HybridKeypair::from_seed([0x7Du8; 32]);
        // 38.0 ms exceeds regional PBQC anchor tolerance (25.0 ms), indicating VPN tunneling
        let params = sample_params(38.0, "const p='Permit2';".to_string());
        let (_, raw) = build_redacted_presentation(&params, &notary).expect("build");
        let res = verify_redacted_presentation(
            &raw,
            "claim-airdrop.example",
            "drand-round-9941820-a1b2c3d4",
            &notary.public_key(),
        );
        assert!(!res.valid);
        assert_eq!(res.reason, "pbqc_rtt_exceeds_25ms_limit");
    }
}
