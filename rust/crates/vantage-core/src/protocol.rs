//! Protocol definitions (Synapse schemas), canonical JSON serialization,
//! HMAC-SHA256 signing/verification, and bounded replay protection.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use hmac::{Hmac, Mac};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::btauth::{decode_ss58_pubkey, verify_sr25519_ss58};
use crate::error::{Result, VantageError};
use crate::pqc::{
    parse_ed25519_hotkey, verify_ed25519_pk_hex, verify_hybrid, HybridKeypair, HybridPublicKey,
    HybridSignature, CTX_EVIDENCE_V1, HYBRID_SIG_SCHEME,
};

type HmacSha256 = Hmac<Sha256>;

/// Canonical challenge hash fields bound across validator and miner.
pub const REQUIRED_HASH_FIELDS: [&str; 7] = [
    "task_id",
    "task_type",
    "target_url",
    "target_region",
    "probe_tier",
    "nonce",
    "deadline_ms",
];

pub const HDR_HOTKEY: &str = "X-Vantage-Hotkey";
pub const HDR_SIGNATURE: &str = "X-Vantage-Signature";
pub const HDR_TIMESTAMP: &str = "X-Vantage-Timestamp";
pub const HDR_NONCE: &str = "X-Vantage-Nonce";
/// Hotkey of the miner a request is addressed to; signed, so a request cannot be relayed to
/// another miner (mirrors `subnet.auth.HDR_RECEIVER`).
pub const HDR_RECEIVER: &str = "X-Vantage-Receiver-Hotkey";
/// Vantage protocol spec version sent as `version_key` with every weight submission
/// (major * 1000 + minor * 10 + patch; mirrors `subnet.protocol.SPEC_VERSION`).
pub const SPEC_VERSION: u64 = 2010;

pub const MAX_CLOCK_SKEW_MS: i64 = 60_000;
pub const DEFAULT_REPLAY_CACHE_MAX_ENTRIES: usize = 65_536;

fn default_target_region() -> String {
    "APAC-ID".to_string()
}

fn default_probe_tier() -> String {
    "tier2_browser".to_string()
}

fn default_deadline_ms() -> i64 {
    12000
}

fn default_asn_tier() -> String {
    "residential".to_string()
}

fn default_status_class() -> String {
    "clean".to_string()
}

fn default_empty_object() -> Value {
    Value::Object(serde_json::Map::new())
}

fn default_sig_scheme() -> String {
    "hmac".to_string()
}

/// Challenge and response payload exchanged over HTTP between Validator and Geo-Miner.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VantageProbeSynapse {
    pub task_id: String,
    pub task_type: String,
    pub target_url: String,
    #[serde(default = "default_target_region")]
    pub target_region: String,
    #[serde(default = "default_probe_tier")]
    pub probe_tier: String,
    #[serde(default = "default_empty_object")]
    pub payload: Value,
    #[serde(default)]
    pub nonce: String,
    #[serde(default = "default_deadline_ms")]
    pub deadline_ms: i64,

    // Populated by Miner
    #[serde(default)]
    pub miner_uid: Option<i64>,
    #[serde(default)]
    pub claimed_region: Option<String>,
    #[serde(default)]
    pub asn: Option<String>,
    #[serde(default = "default_asn_tier")]
    pub asn_tier: String,
    #[serde(default)]
    pub ip_prefix_hash: Option<String>,
    #[serde(default = "default_status_class")]
    pub status_class: String,
    #[serde(default)]
    pub dom_hash: Option<String>,
    #[serde(default)]
    pub drainer_signals: Vec<String>,
    #[serde(default)]
    pub cloaking_delta: f64,
    #[serde(default = "default_empty_object")]
    pub result: Value,
    #[serde(default)]
    pub evidence_hash: Option<String>,
    #[serde(default)]
    pub latency_ms: Option<f64>,
    #[serde(default)]
    pub logs: Vec<String>,
    #[serde(default)]
    pub signature: Option<String>,
    #[serde(default)]
    pub signer_hotkey: Option<String>,
    #[serde(default = "default_sig_scheme")]
    pub sig_scheme: String,
    #[serde(default)]
    pub hybrid_signature: Option<HybridSignature>,
}

impl VantageProbeSynapse {
    /// Create a new challenge synapse with default miner response fields.
    pub fn new(
        task_id: impl Into<String>,
        task_type: impl Into<String>,
        target_url: impl Into<String>,
    ) -> Self {
        Self {
            task_id: task_id.into(),
            task_type: task_type.into(),
            target_url: target_url.into(),
            target_region: default_target_region(),
            probe_tier: default_probe_tier(),
            payload: default_empty_object(),
            nonce: String::new(),
            deadline_ms: default_deadline_ms(),
            miner_uid: None,
            claimed_region: None,
            asn: None,
            asn_tier: default_asn_tier(),
            ip_prefix_hash: None,
            status_class: default_status_class(),
            dom_hash: None,
            drainer_signals: Vec::new(),
            cloaking_delta: 0.0,
            result: default_empty_object(),
            evidence_hash: None,
            latency_ms: None,
            logs: Vec::new(),
            signature: None,
            signer_hotkey: None,
            sig_scheme: default_sig_scheme(),
            hybrid_signature: None,
        }
    }

    /// Validate required non-blank fields matching Python `VantageProbeSynapse.from_dict`.
    pub fn validate_required(&self) -> Result<()> {
        if self.task_id.trim().is_empty() {
            return Err(VantageError::Validation(
                "missing or invalid required field: task_id".to_string(),
            ));
        }
        if self.task_type.trim().is_empty() {
            return Err(VantageError::Validation(
                "missing or invalid required field: task_type".to_string(),
            ));
        }
        if self.target_url.trim().is_empty() {
            return Err(VantageError::Validation(
                "missing or invalid required field: target_url".to_string(),
            ));
        }
        Ok(())
    }
}

/// Round floating-point number to 6 decimal places matching Python `round(x, 6)`.
pub fn round_6(val: f64) -> f64 {
    if !val.is_finite() {
        return 0.0;
    }
    let rounded = (val * 1_000_000.0).round() / 1_000_000.0;
    if rounded == 0.0 {
        0.0
    } else {
        rounded
    }
}

fn write_json_ascii_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if c.is_ascii() => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                let units = c.encode_utf16(&mut buf);
                for u in units {
                    out.push_str(&format!("\\u{:04x}", u));
                }
            }
        }
    }
    out.push('"');
}

fn write_canonical_value(val: &Value, out: &mut String) {
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if n.is_i64() || n.is_u64() {
                    out.push_str(&n.to_string());
                } else if f == 0.0 {
                    out.push_str("0.0");
                } else {
                    out.push_str(&n.to_string());
                }
            } else {
                out.push_str(&n.to_string());
            }
        }
        Value::String(s) => write_json_ascii_string(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            out.push('{');
            for (idx, (k, v)) in sorted.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_json_ascii_string(k, out);
                out.push(':');
                write_canonical_value(v, out);
            }
            out.push('}');
        }
    }
}

/// Serialize a JSON Value matching Python `json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.
pub fn canonical_json_bytes(value: &Value) -> Vec<u8> {
    let mut out = String::new();
    write_canonical_value(value, &mut out);
    out.into_bytes()
}

/// Compute SHA-256 hex digest of UTF-8 bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Serialize challenge constraints and miner evidence into canonical JSON bytes.
pub fn canonical_evidence_payload(synapse: &VantageProbeSynapse) -> Vec<u8> {
    let body = json!({
        "task_id": synapse.task_id,
        "task_type": synapse.task_type,
        "nonce": synapse.nonce,
        "target_url": synapse.target_url,
        "target_region": synapse.target_region,
        "probe_tier": synapse.probe_tier,
        "deadline_ms": synapse.deadline_ms,
        "miner_uid": synapse.miner_uid,
        "claimed_region": synapse.claimed_region,
        "asn": synapse.asn,
        "asn_tier": synapse.asn_tier,
        "ip_prefix_hash": synapse.ip_prefix_hash,
        "status_class": synapse.status_class,
        "dom_hash": synapse.dom_hash,
        "drainer_signals": synapse.drainer_signals,
        "cloaking_delta": round_6(synapse.cloaking_delta),
        "result": synapse.result,
    });
    canonical_json_bytes(&body)
}

/// Compute SHA-256 hex digest of canonical evidence payload.
pub fn compute_evidence_hash(synapse: &VantageProbeSynapse) -> String {
    sha256_hex(&canonical_evidence_payload(synapse))
}

/// Compute HMAC-SHA256 hex digest over arbitrary bytes.
pub fn hmac_sha256_hex(secret: &[u8], payload: &[u8]) -> Result<String> {
    if secret.is_empty() {
        return Err(VantageError::Auth(
            "HMAC secret must not be empty".to_string(),
        ));
    }
    let mut mac =
        HmacSha256::new_from_slice(secret).map_err(|e| VantageError::Auth(e.to_string()))?;
    mac.update(payload);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Constant-time comparison of hex-encoded digests (decodes to raw bytes when valid hex).
pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    if let (Ok(da), Ok(db)) = (hex::decode(a), hex::decode(b)) {
        return da.len() == db.len() && bool::from(da.ct_eq(&db));
    }
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    bool::from(ab.ct_eq(bb))
}

/// Constant-time comparison of raw 32-byte digests.
pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// Sign canonical evidence using an HMAC secret and store signature on synapse.
pub fn sign_synapse(synapse: &mut VantageProbeSynapse, secret: &[u8]) -> Result<String> {
    let payload = canonical_evidence_payload(synapse);
    let sig = hmac_sha256_hex(secret, &payload)?;
    synapse.sig_scheme = "hmac".to_string();
    synapse.signature = Some(sig.clone());
    Ok(sig)
}

/// Sign canonical evidence using a hybrid Ed25519 + ML-DSA-65 keypair.
pub fn sign_synapse_hybrid(
    synapse: &mut VantageProbeSynapse,
    keypair: &HybridKeypair,
) -> Result<HybridSignature> {
    let payload = canonical_evidence_payload(synapse);
    let sig = keypair.try_sign_hybrid(&payload, CTX_EVIDENCE_V1)?;
    synapse.sig_scheme = HYBRID_SIG_SCHEME.to_string();
    synapse.hybrid_signature = Some(sig.clone());
    synapse.signature = Some(keypair.sign_raw_ed25519_hex(&payload));
    if synapse.signer_hotkey.is_none() {
        synapse.signer_hotkey = Some(keypair.ed25519_hotkey());
    }
    Ok(sig)
}

/// Verify evidence hash integrity and hybrid Ed25519 + ML-DSA-65 signature.
pub fn verify_synapse_hybrid_signature(
    synapse: &VantageProbeSynapse,
    pk: &HybridPublicKey,
) -> bool {
    let (Some(ev_hash), Some(hsig)) = (&synapse.evidence_hash, &synapse.hybrid_signature) else {
        return false;
    };
    if ev_hash.is_empty() || synapse.sig_scheme != HYBRID_SIG_SCHEME {
        return false;
    }
    let expected_hash = compute_evidence_hash(synapse);
    if !constant_time_eq_str(ev_hash, &expected_hash) {
        return false;
    }
    let payload = canonical_evidence_payload(synapse);
    verify_hybrid(pk, &payload, CTX_EVIDENCE_V1, hsig)
}

/// Verify hybrid signature while strictly enforcing an expected hotkey identity.
pub fn verify_synapse_hybrid_with_identity(
    synapse: &VantageProbeSynapse,
    pk: &HybridPublicKey,
    expected_hotkey: Option<&str>,
) -> bool {
    if let Some(exp_hk) = expected_hotkey {
        if synapse.signer_hotkey.as_deref() != Some(exp_hk) {
            return false;
        }
        if let Some(pk_bytes) = parse_ed25519_hotkey(exp_hk) {
            if hex::encode(pk_bytes) != pk.ed25519_pk_hex.trim().to_ascii_lowercase() {
                return false;
            }
        }
    }
    verify_synapse_hybrid_signature(synapse, pk)
}

/// Verify evidence hash integrity and the Ed25519, sr25519 (SS58 hotkey) or HMAC-SHA256 signature.
pub fn verify_synapse_signature(
    synapse: &VantageProbeSynapse,
    secret: Option<&[u8]>,
    expected_hotkey: Option<&str>,
    allow_hmac: bool,
) -> bool {
    let (Some(ev_hash), Some(sig)) = (&synapse.evidence_hash, &synapse.signature) else {
        return false;
    };
    if ev_hash.is_empty() || sig.is_empty() {
        return false;
    }
    let expected_hash = compute_evidence_hash(synapse);
    if !constant_time_eq_str(ev_hash, &expected_hash) {
        return false;
    }
    if let Some(exp_hk) = expected_hotkey {
        if synapse.signer_hotkey.as_deref() != Some(exp_hk) {
            return false;
        }
    }
    let payload = canonical_evidence_payload(synapse);
    let target_hk = expected_hotkey.or(synapse.signer_hotkey.as_deref());
    if let Some(pk_bytes) = target_hk.and_then(parse_ed25519_hotkey) {
        return verify_ed25519_pk_hex(&hex::encode(pk_bytes), &payload, sig);
    }
    if synapse.sig_scheme == HYBRID_SIG_SCHEME {
        return false;
    }
    // Bittensor-mode miners sign with their sr25519 hotkey. The Python miner does not set
    // `sig_scheme`, so an SS58 identity selects sr25519 wherever shared HMAC is not acceptable.
    if let Some(ss58) = target_hk.filter(|hk| decode_ss58_pubkey(hk).is_some()) {
        if expected_hotkey.is_some() || !allow_hmac || synapse.sig_scheme == "sr25519" {
            return hex::decode(sig.trim())
                .is_ok_and(|raw| verify_sr25519_ss58(&payload, &raw, ss58));
        }
    }
    // Reject shared HMAC when strict keypair auth is required or when a specific hotkey identity was bound.
    if !allow_hmac || expected_hotkey.is_some() {
        return false;
    }
    let Some(sec) = secret else {
        return false;
    };
    if sec.is_empty() {
        return false;
    }
    let Ok(expected_sig) = hmac_sha256_hex(sec, &payload) else {
        return false;
    };
    constant_time_eq_str(&expected_sig, sig)
}

/// Compute truncated 32-hex-char SHA-256 digest of request payload matching `subnet/auth.py`.
pub fn payload_digest(payload: &Value) -> String {
    let normalized = if payload.is_null() {
        Value::Object(serde_json::Map::new())
    } else {
        payload.clone()
    };
    let canonical = canonical_json_bytes(&normalized);
    let digest = sha256_hex(&canonical);
    digest.chars().take(32).collect()
}

/// Canonical bytes for authenticating an inbound validator-to-miner probe request.
///
/// `receiver_hotkey` binds the request to the miner it was issued to (empty when unbound, e.g.
/// relay enqueue). Byte-identical to Python `subnet.auth.canonical_request_payload`.
#[allow(clippy::too_many_arguments)]
pub fn canonical_request_payload(
    task_id: &str,
    task_type: &str,
    target_url: &str,
    target_region: &str,
    probe_tier: &str,
    nonce: &str,
    deadline_ms: i64,
    caller_hotkey: &str,
    timestamp_ms: i64,
    payload_digest_str: &str,
    receiver_hotkey: &str,
) -> Vec<u8> {
    let body = json!({
        "task_id": task_id,
        "task_type": task_type,
        "target_url": target_url,
        "target_region": target_region,
        "probe_tier": probe_tier,
        "nonce": nonce,
        "deadline_ms": deadline_ms,
        "caller_hotkey": caller_hotkey,
        "timestamp_ms": timestamp_ms,
        "payload_digest": payload_digest_str,
        "receiver_hotkey": receiver_hotkey,
    });
    canonical_json_bytes(&body)
}

/// Default maximum entries tracked per caller in `ReplayCache` (H-5 isolation).
pub const DEFAULT_REPLAY_PER_CALLER_MAX: usize = 1_024;
/// Default maximum distinct callers tracked in `ReplayCache`.
pub const DEFAULT_REPLAY_MAX_CALLERS: usize = 4_096;

/// Thread-safe bounded replay cache partitioned per caller hotkey with TTL eviction.
///
/// Partitioning per caller ensures a single compromised or flooding hotkey hits only its own
/// per-caller cap (failing closed for that caller) and cannot lock out honest callers.
#[derive(Debug, Clone)]
pub struct ReplayCache {
    ttl_ms: i64,
    max_entries: usize,
    max_per_caller: usize,
    max_callers: usize,
    inner: Arc<Mutex<ReplayCacheState>>,
}

#[derive(Debug, Default)]
struct CallerReplayBucket {
    entries: HashMap<String, i64>,
    order: VecDeque<(String, i64)>,
    last_seen: i64,
}

impl CallerReplayBucket {
    fn expire(&mut self, cutoff: i64) -> usize {
        let mut removed = 0usize;
        while let Some((_, old_ts)) = self.order.front() {
            if *old_ts < cutoff {
                let (n, ts) = self.order.pop_front().expect("front exists");
                if self.entries.get(&n).copied() == Some(ts) {
                    self.entries.remove(&n);
                    removed += 1;
                }
            } else {
                break;
            }
        }
        removed
    }
}

#[derive(Debug, Default)]
struct ReplayCacheState {
    callers: HashMap<String, CallerReplayBucket>,
    total_entries: usize,
}

impl ReplayCacheState {
    fn expire_all(&mut self, cutoff: i64) {
        let mut empty_callers = Vec::new();
        for (caller, bucket) in &mut self.callers {
            let removed = bucket.expire(cutoff);
            self.total_entries = self.total_entries.saturating_sub(removed);
            if bucket.entries.is_empty() {
                empty_callers.push(caller.clone());
            }
        }
        for c in empty_callers {
            self.callers.remove(&c);
        }
    }
}

impl ReplayCache {
    /// Create a replay cache with the given TTL (in milliseconds) and maximum global capacity.
    pub fn new(ttl_ms: i64, max_entries: usize) -> Self {
        let cap = max_entries.max(1);
        let per_caller = cap.clamp(1, DEFAULT_REPLAY_PER_CALLER_MAX);
        Self::with_limits(ttl_ms, cap, per_caller, DEFAULT_REPLAY_MAX_CALLERS)
    }

    /// Create a replay cache with explicit global, per-caller, and caller-count limits.
    pub fn with_limits(
        ttl_ms: i64,
        max_entries: usize,
        max_per_caller: usize,
        max_callers: usize,
    ) -> Self {
        let cap = max_entries.max(1);
        Self {
            ttl_ms: ttl_ms.max(1),
            max_entries: cap,
            max_per_caller: max_per_caller.max(1).min(cap),
            max_callers: max_callers.max(1),
            inner: Arc::new(Mutex::new(ReplayCacheState::default())),
        }
    }

    /// Default replay cache matching Python `MAX_CLOCK_SKEW_MS * 2` (120s), 65,536 max entries,
    /// and 1,024 per-caller cap.
    pub fn with_defaults() -> Self {
        Self::with_limits(
            MAX_CLOCK_SKEW_MS * 2,
            DEFAULT_REPLAY_CACHE_MAX_ENTRIES,
            DEFAULT_REPLAY_PER_CALLER_MAX,
            DEFAULT_REPLAY_MAX_CALLERS,
        )
    }

    /// Evict expired entries and return `true` if `(caller, nonce)` was fresh (now consumed),
    /// or `false` if already seen within TTL or if the caller/global capacity is exhausted (fail-closed).
    pub fn check_and_consume(&self, caller: &str, nonce: &str, now_ms: i64) -> bool {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let cutoff = now_ms.saturating_sub(self.ttl_ms);

        // First expire stale entries in this caller's own bucket.
        let (removed, already_seen, caller_full) =
            if let Some(bucket) = guard.callers.get_mut(caller) {
                let removed = bucket.expire(cutoff);
                let seen = bucket
                    .entries
                    .get(nonce)
                    .is_some_and(|&seen_ts| seen_ts >= cutoff);
                let full = bucket.entries.len() >= self.max_per_caller;
                (removed, seen, full)
            } else {
                (0, false, false)
            };
        guard.total_entries = guard.total_entries.saturating_sub(removed);
        if already_seen || caller_full {
            return false;
        }

        // If global capacity or caller count is full, sweep expired entries across all callers first.
        let need_new_caller = !guard.callers.contains_key(caller);
        if guard.total_entries >= self.max_entries
            || (need_new_caller && guard.callers.len() >= self.max_callers)
        {
            guard.expire_all(cutoff);
        }

        if guard.total_entries >= self.max_entries {
            return false;
        }
        if !guard.callers.contains_key(caller) && guard.callers.len() >= self.max_callers {
            return false;
        }

        let (inserted_new, rejected) = {
            let bucket = guard.callers.entry(caller.to_string()).or_default();
            if let Some(&seen_ts) = bucket.entries.get(nonce) {
                if seen_ts >= cutoff {
                    (false, true)
                } else {
                    bucket.entries.insert(nonce.to_string(), now_ms);
                    bucket.order.push_back((nonce.to_string(), now_ms));
                    bucket.last_seen = now_ms;
                    (false, false)
                }
            } else {
                bucket.entries.insert(nonce.to_string(), now_ms);
                bucket.order.push_back((nonce.to_string(), now_ms));
                bucket.last_seen = now_ms;
                (true, false)
            }
        };
        if rejected {
            return false;
        }
        if inserted_new {
            guard.total_entries += 1;
        }
        true
    }

    /// Number of currently tracked nonces.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .total_entries
    }

    /// True if no nonces are tracked.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// 4-leaf domain-separated transcript Merkle commitment for 2PC-TLS-ready evidence.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TranscriptCommitment {
    pub leaf_hashes: [String; 4],
    pub transcript_root: String,
}

/// Merkle inclusion proof for one leaf in a 4-leaf [`TranscriptCommitment`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MerkleLeafProof {
    pub leaf_index: usize,
    pub leaf_hash: String,
    pub siblings: [String; 2],
}

/// Canonical fields hashed into the 4 domain-separated transcript leaves.
#[derive(Debug, Clone)]
pub struct TranscriptInput<'a> {
    pub host: &'a str,
    pub resolved_ip: Option<&'a str>,
    pub tls_cert_sha256: Option<&'a str>,
    pub status_code: u16,
    pub final_url: &'a str,
    pub body_sha256: &'a str,
    pub dom_hash: &'a str,
    pub drainer_signals: &'a [String],
    pub task_id: &'a str,
    pub nonce: &'a str,
    pub epoch_id: u64,
    pub blinded_prefix_nullifier: Option<&'a str>,
}

fn merkle_leaf_hash(tag: &str, payload: &Value) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(tag.as_bytes());
    hasher.update(canonical_json_bytes(payload));
    hasher.finalize().into()
}

fn merkle_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

fn decode_digest32(hex_str: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(hex_str.trim()).ok()?;
    bytes.try_into().ok()
}

/// Build a 4-leaf domain-separated Merkle commitment (`tls`, `http`, `dom`, `context`).
pub fn build_transcript_commitment(input: &TranscriptInput<'_>) -> TranscriptCommitment {
    let l0 = merkle_leaf_hash(
        "tls",
        &json!({
            "host": input.host,
            "resolved_ip": input.resolved_ip,
            "tls_cert_sha256": input.tls_cert_sha256,
        }),
    );
    let l1 = merkle_leaf_hash(
        "http",
        &json!({
            "status_code": input.status_code,
            "final_url": input.final_url,
            "body_sha256": input.body_sha256,
        }),
    );
    let l2 = merkle_leaf_hash(
        "dom",
        &json!({
            "dom_hash": input.dom_hash,
            "drainer_signals": input.drainer_signals,
        }),
    );
    let l3 = merkle_leaf_hash(
        "context",
        &json!({
            "task_id": input.task_id,
            "nonce": input.nonce,
            "epoch_id": input.epoch_id,
            "blinded_prefix_nullifier": input.blinded_prefix_nullifier,
        }),
    );

    let left_branch = merkle_node_hash(&l0, &l1);
    let right_branch = merkle_node_hash(&l2, &l3);
    let root = merkle_node_hash(&left_branch, &right_branch);

    TranscriptCommitment {
        leaf_hashes: [
            hex::encode(l0),
            hex::encode(l1),
            hex::encode(l2),
            hex::encode(l3),
        ],
        transcript_root: hex::encode(root),
    }
}

/// Build a Merkle inclusion proof for `leaf_index` in `0..4`.
pub fn build_transcript_leaf_proof(
    commitment: &TranscriptCommitment,
    leaf_index: usize,
) -> Option<MerkleLeafProof> {
    if leaf_index >= 4 {
        return None;
    }
    let l0 = decode_digest32(&commitment.leaf_hashes[0])?;
    let l1 = decode_digest32(&commitment.leaf_hashes[1])?;
    let l2 = decode_digest32(&commitment.leaf_hashes[2])?;
    let l3 = decode_digest32(&commitment.leaf_hashes[3])?;

    let left_branch = merkle_node_hash(&l0, &l1);
    let right_branch = merkle_node_hash(&l2, &l3);
    let sib0 = commitment.leaf_hashes[leaf_index ^ 1].clone();
    let sib1 = if leaf_index < 2 {
        hex::encode(right_branch)
    } else {
        hex::encode(left_branch)
    };

    Some(MerkleLeafProof {
        leaf_index,
        leaf_hash: commitment.leaf_hashes[leaf_index].clone(),
        siblings: [sib0, sib1],
    })
}

/// Verify a 4-leaf [`MerkleLeafProof`] against `transcript_root` in constant time.
pub fn verify_transcript_leaf_proof(transcript_root: &str, proof: &MerkleLeafProof) -> bool {
    if proof.leaf_index >= 4 {
        return false;
    }
    let Some(leaf) = decode_digest32(&proof.leaf_hash) else {
        return false;
    };
    let Some(sib0) = decode_digest32(&proof.siblings[0]) else {
        return false;
    };
    let Some(sib1) = decode_digest32(&proof.siblings[1]) else {
        return false;
    };
    let branch = if proof.leaf_index.is_multiple_of(2) {
        merkle_node_hash(&leaf, &sib0)
    } else {
        merkle_node_hash(&sib0, &leaf)
    };
    let computed_root = if proof.leaf_index < 2 {
        merkle_node_hash(&branch, &sib1)
    } else {
        merkle_node_hash(&sib1, &branch)
    };
    constant_time_eq_str(&hex::encode(computed_root), transcript_root)
}

/// Convert a peer IP into its canonical Sybil clustering prefix (`/24` for IPv4, `/48` for IPv6).
pub fn ip_to_prefix_cidr(ip: IpAddr) -> String {
    let prefix_len = match ip {
        IpAddr::V4(_) => 24,
        IpAddr::V6(_) => 48,
    };
    IpNet::new(ip, prefix_len)
        .map(|n| n.trunc().to_string())
        .unwrap_or_else(|_| ip.to_string())
}

/// Compute truncated SHA-256 hash of a `/24` (IPv4) or `/48` (IPv6) egress prefix matching Python `compute_ip_prefix_hash`.
pub fn compute_ip_prefix_hash(ip_str: &str) -> Option<String> {
    let ip: IpAddr = ip_str.trim().parse().ok()?;
    let prefix_len = match ip {
        IpAddr::V4(_) => 24,
        IpAddr::V6(_) => 48,
    };
    let net = IpNet::new(ip, prefix_len).ok()?.trunc();
    Some(sha256_hex(net.to_string().as_bytes())[..16].to_string())
}

/// Compute an epoch-scoped unlinkable prefix nullifier `HMAC-SHA256(epoch_salt, prefix_cidr|epoch_id)`.
pub fn compute_blinded_prefix_nullifier(
    epoch_salt: &[u8],
    prefix_cidr: &str,
    epoch_id: u64,
) -> Result<String> {
    let msg = format!("{}|{}", prefix_cidr.trim(), epoch_id);
    hmac_sha256_hex(epoch_salt, msg.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hybrid_signing_sets_ed25519_sig_and_rejects_hmac_bypass() {
        let kp1 = HybridKeypair::from_seed([0x31u8; 32]);
        let kp2 = HybridKeypair::from_seed([0x32u8; 32]);
        let pk1 = kp1.public_key();
        let pk2 = kp2.public_key();

        let mut syn = VantageProbeSynapse::new("t-p1a", "live_probe", "https://example.org");
        syn.nonce = "nonce-p1a".to_string();
        syn.miner_uid = Some(1);
        syn.evidence_hash = Some(compute_evidence_hash(&syn));
        sign_synapse_hybrid(&mut syn, &kp1).expect("sign hybrid");

        assert_eq!(syn.sig_scheme, HYBRID_SIG_SCHEME);
        assert_eq!(
            syn.signer_hotkey.as_deref(),
            Some(kp1.ed25519_hotkey().as_str())
        );
        assert!(syn.signature.is_some());
        assert!(verify_synapse_signature(
            &syn,
            None,
            Some(&kp1.ed25519_hotkey()),
            false
        ));
        assert!(!verify_synapse_signature(
            &syn,
            None,
            Some(&kp2.ed25519_hotkey()),
            false
        ));
        assert!(verify_synapse_hybrid_with_identity(
            &syn,
            &pk1,
            Some(&kp1.ed25519_hotkey())
        ));
        assert!(!verify_synapse_hybrid_with_identity(
            &syn,
            &pk2,
            Some(&kp1.ed25519_hotkey())
        ));

        // Shared HMAC cannot bypass an expected hotkey identity even when allow_hmac=true
        let mut hmac_syn = VantageProbeSynapse::new("t-hmac", "live_probe", "https://example.org");
        hmac_syn.nonce = "nonce-hmac".to_string();
        hmac_syn.miner_uid = Some(1);
        hmac_syn.signer_hotkey = Some(kp1.ed25519_hotkey());
        hmac_syn.evidence_hash = Some(compute_evidence_hash(&hmac_syn));
        sign_synapse(&mut hmac_syn, b"shared-secret").unwrap();
        assert!(!verify_synapse_signature(
            &hmac_syn,
            Some(b"shared-secret"),
            Some(&kp1.ed25519_hotkey()),
            true
        ));
    }
}
