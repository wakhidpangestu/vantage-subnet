//! Protocol definitions (Synapse schemas), canonical JSON serialization,
//! HMAC-SHA256 signing/verification, and bounded replay protection.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::error::{Result, VantageError};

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
    synapse.signature = Some(sig.clone());
    Ok(sig)
}

/// Verify evidence hash integrity and HMAC-SHA256 signature using constant-time equality.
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
    let payload = canonical_evidence_payload(synapse);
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
    });
    canonical_json_bytes(&body)
}

/// Thread-safe bounded replay cache with TTL eviction for `(caller_key, nonce)` pairs.
#[derive(Debug, Clone)]
pub struct ReplayCache {
    ttl_ms: i64,
    max_entries: usize,
    inner: Arc<Mutex<ReplayCacheState>>,
}

#[derive(Debug, Default)]
struct ReplayCacheState {
    entries: HashMap<(String, String), i64>,
    order: VecDeque<(String, String, i64)>,
}

impl ReplayCache {
    /// Create a replay cache with the given TTL (in milliseconds) and maximum capacity.
    pub fn new(ttl_ms: i64, max_entries: usize) -> Self {
        Self {
            ttl_ms: ttl_ms.max(1),
            max_entries: max_entries.max(1),
            inner: Arc::new(Mutex::new(ReplayCacheState::default())),
        }
    }

    /// Default replay cache matching Python `MAX_CLOCK_SKEW_MS * 2` (120s) and 65,536 max entries.
    pub fn with_defaults() -> Self {
        Self::new(MAX_CLOCK_SKEW_MS * 2, DEFAULT_REPLAY_CACHE_MAX_ENTRIES)
    }

    /// Evict expired entries and return `true` if `(caller, nonce)` was fresh (now consumed),
    /// or `false` if already seen within TTL or if cache remains full after expiring old entries (fail-closed).
    pub fn check_and_consume(&self, caller: &str, nonce: &str, now_ms: i64) -> bool {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let cutoff = now_ms - self.ttl_ms;

        while let Some((_, _, old_ts)) = guard.order.front() {
            if *old_ts < cutoff {
                let (c, n, ts) = guard.order.pop_front().expect("front exists");
                let key = (c, n);
                if guard.entries.get(&key).copied() == Some(ts) {
                    guard.entries.remove(&key);
                }
            } else {
                break;
            }
        }

        let key = (caller.to_string(), nonce.to_string());
        if let Some(&seen_ts) = guard.entries.get(&key) {
            if seen_ts >= cutoff {
                return false;
            }
        }
        if guard.entries.len() >= self.max_entries && !guard.entries.contains_key(&key) {
            return false;
        }
        guard.entries.insert(key.clone(), now_ms);
        guard.order.push_back((key.0, key.1, now_ms));
        true
    }

    /// Number of currently tracked nonces.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entries
            .len()
    }

    /// True if no nonces are tracked.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
