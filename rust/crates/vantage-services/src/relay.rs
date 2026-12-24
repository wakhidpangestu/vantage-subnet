//! Authenticated outbound-pull CGNAT relay service and miner pull-worker client.
//!
//! Enables residential miners behind ISP CGNAT (IndiHome, Biznet, mobile 4G/5G)
//! to receive validator challenges and return signed `VantageProbeSynapse` responses
//! exclusively via outbound HTTPS connections, with zero open inbound TCP ports.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{oneshot, Notify};
use uuid::Uuid;

use vantage_core::btauth::{decode_ss58_pubkey, verify_sr25519_ss58, Sr25519Signer};
use vantage_core::pqc::{parse_ed25519_hotkey, verify_ed25519_pk_hex, HybridKeypair};
use vantage_core::protocol::{
    canonical_json_bytes, constant_time_eq_str, hmac_sha256_hex, payload_digest, ReplayCache,
    VantageProbeSynapse, HDR_HOTKEY, HDR_NONCE, HDR_SIGNATURE, HDR_TIMESTAMP, MAX_CLOCK_SKEW_MS,
};

use crate::canary::ALLOWED_REGIONS;
use crate::miner::{handle_synapse, MinerConfig};

pub const MAX_PENDING_PER_MINER: usize = 64;
pub const MAX_TOTAL_IN_FLIGHT: usize = 4096;
pub const MAX_NOTIFIER_BUCKETS: usize = 4096;
pub const MAX_RELAY_BODY_BYTES: usize = 512 * 1024;
pub const MAX_ENQUEUE_DEADLINE_MS: u64 = 15_000;
pub const MIN_ENQUEUE_DEADLINE_MS: u64 = 100;
pub const MAX_PULL_WAIT_MS: u64 = 5_000;
pub const DEFAULT_PULL_WAIT_MS: u64 = 3_000;
/// One miner needs one open pull. The rest covers reconnects.
pub const MAX_OPEN_PULLS_PER_UID: usize = 4;
/// Pause after the relay refused the miner's hotkey, so a new miner does not hammer it.
const REFUSED_RETRY: Duration = Duration::from_secs(15);

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub allow_open: bool,
    pub validator_allowed_hotkeys: Option<BTreeSet<String>>,
    pub miner_allowed_hotkeys: Option<BTreeSet<String>>,
    pub miner_uid_bindings: HashMap<String, i64>,
    pub miner_region_bindings: HashMap<String, String>,
    /// Validator state JSON whose `uid_hotkeys` mirror the metagraph. When set, every registered
    /// SS58 hotkey may pull the work of its own UID, with no entry in the lists above.
    pub miner_roster_path: Option<PathBuf>,
    pub validator_hmac_secret: Option<Vec<u8>>,
    pub miner_hmac_secret: Option<Vec<u8>>,
    pub max_pending_per_miner: usize,
    pub relay_id: String,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            allow_open: false,
            validator_allowed_hotkeys: None,
            miner_allowed_hotkeys: None,
            miner_uid_bindings: HashMap::new(),
            miner_region_bindings: HashMap::new(),
            miner_roster_path: None,
            validator_hmac_secret: None,
            miner_hmac_secret: None,
            max_pending_per_miner: MAX_PENDING_PER_MINER,
            relay_id: String::new(),
        }
    }
}

fn validate_canonical_region(region: &str) -> Result<(), (StatusCode, Json<Value>)> {
    if region.is_empty() || ALLOWED_REGIONS.contains(&region) {
        return Ok(());
    }
    Err((
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(json!({"detail": "unsupported canonical region"})),
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayEnqueueRequest {
    #[serde(default)]
    pub target_uid: Option<i64>,
    #[serde(default)]
    pub target_region: Option<String>,
    #[serde(default)]
    pub deadline_ms: Option<u64>,
    pub synapse: VantageProbeSynapse,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayPullRequest {
    pub uid: i64,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub wait_ms: Option<u64>,
    #[serde(default)]
    pub nonce: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayPullResponse {
    pub task_id: String,
    pub synapse: VantageProbeSynapse,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelaySubmitRequest {
    pub uid: i64,
    #[serde(default)]
    pub nonce: String,
    pub synapse: VantageProbeSynapse,
}

#[derive(Debug, Clone)]
struct PendingTask {
    task_id: String,
    synapse: VantageProbeSynapse,
    expires_at: Instant,
}

struct InFlightEntry {
    tx: Option<oneshot::Sender<VantageProbeSynapse>>,
    claimed_by_uid: Option<i64>,
    claimed_by_hotkey: Option<String>,
    expires_at: Instant,
}

#[derive(Default)]
struct RelayBroker {
    uid_queues: HashMap<i64, VecDeque<PendingTask>>,
    region_queues: HashMap<String, VecDeque<PendingTask>>,
    uid_notifiers: HashMap<i64, Arc<Notify>>,
    region_notifiers: HashMap<String, Arc<Notify>>,
    open_pulls: HashMap<i64, usize>,
    in_flight: HashMap<String, InFlightEntry>,
}

impl RelayBroker {
    fn purge_expired(&mut self, now: Instant) {
        self.in_flight.retain(|_, entry| entry.expires_at > now);
        for q in self.uid_queues.values_mut() {
            q.retain(|task| task.expires_at > now && self.in_flight.contains_key(&task.task_id));
        }
        self.uid_queues.retain(|_, q| !q.is_empty());
        for q in self.region_queues.values_mut() {
            q.retain(|task| task.expires_at > now && self.in_flight.contains_key(&task.task_id));
        }
        self.region_queues.retain(|_, q| !q.is_empty());
        self.uid_notifiers
            .retain(|uid, n| self.uid_queues.contains_key(uid) || Arc::strong_count(n) > 1);
        self.region_notifiers
            .retain(|reg, n| self.region_queues.contains_key(reg) || Arc::strong_count(n) > 1);
    }

    fn notifier_for_uid(&mut self, uid: i64) -> Result<Arc<Notify>, (StatusCode, Json<Value>)> {
        if let Some(existing) = self.uid_notifiers.get(&uid) {
            return Ok(existing.clone());
        }
        if self.uid_notifiers.len() >= MAX_NOTIFIER_BUCKETS {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({"detail": "relay uid notifier bucket limit reached"})),
            ));
        }
        let n = Arc::new(Notify::new());
        self.uid_notifiers.insert(uid, n.clone());
        Ok(n)
    }

    fn notifier_for_region(
        &mut self,
        region: &str,
    ) -> Result<Arc<Notify>, (StatusCode, Json<Value>)> {
        if let Some(existing) = self.region_notifiers.get(region) {
            return Ok(existing.clone());
        }
        if self.region_notifiers.len() >= MAX_NOTIFIER_BUCKETS {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({"detail": "relay region notifier bucket limit reached"})),
            ));
        }
        let n = Arc::new(Notify::new());
        self.region_notifiers.insert(region.to_string(), n.clone());
        Ok(n)
    }

    fn try_claim(&mut self, uid: i64, region: &str, hotkey: &str) -> Option<PendingTask> {
        let now = Instant::now();
        self.purge_expired(now);

        if let Some(q) = self.uid_queues.get_mut(&uid) {
            while let Some(task) = q.pop_front() {
                if task.expires_at <= now {
                    continue;
                }
                if let Some(entry) = self.in_flight.get_mut(&task.task_id) {
                    if entry.claimed_by_uid.is_none() && entry.tx.is_some() {
                        entry.claimed_by_uid = Some(uid);
                        if !hotkey.is_empty() {
                            entry.claimed_by_hotkey = Some(hotkey.to_string());
                        }
                        return Some(task);
                    }
                }
            }
        }

        if !region.is_empty() {
            if let Some(q) = self.region_queues.get_mut(region) {
                while let Some(task) = q.pop_front() {
                    if task.expires_at <= now {
                        continue;
                    }
                    if let Some(entry) = self.in_flight.get_mut(&task.task_id) {
                        if entry.claimed_by_uid.is_none() && entry.tx.is_some() {
                            entry.claimed_by_uid = Some(uid);
                            if !hotkey.is_empty() {
                                entry.claimed_by_hotkey = Some(hotkey.to_string());
                            }
                            return Some(task);
                        }
                    }
                }
            }
        }

        None
    }
}

/// Counts one long poll until it is answered or the miner hangs up.
struct OpenPull {
    broker: Arc<Mutex<RelayBroker>>,
    uid: i64,
}

impl OpenPull {
    fn start(
        broker: &Arc<Mutex<RelayBroker>>,
        uid: i64,
    ) -> Result<Self, (StatusCode, Json<Value>)> {
        let mut guard = broker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let open = guard.open_pulls.entry(uid).or_default();
        if *open >= MAX_OPEN_PULLS_PER_UID {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({"detail": "too many open pulls for this miner uid"})),
            ));
        }
        *open += 1;
        Ok(Self {
            broker: broker.clone(),
            uid,
        })
    }
}

impl Drop for OpenPull {
    fn drop(&mut self) {
        let mut guard = self
            .broker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(open) = guard.open_pulls.get_mut(&self.uid) {
            *open -= 1;
            if *open == 0 {
                guard.open_pulls.remove(&self.uid);
            }
        }
    }
}

#[derive(Default)]
struct MinerRoster {
    modified: Option<SystemTime>,
    uids: HashMap<String, i64>,
}

fn read_roster(path: &Path) -> Option<HashMap<String, i64>> {
    let state: Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    let uids = state
        .get("uid_hotkeys")?
        .as_object()?
        .iter()
        .filter_map(|(uid, hotkey)| {
            let hotkey = hotkey.as_str()?.trim();
            decode_ss58_pubkey(hotkey)?;
            Some((hotkey.to_string(), uid.parse().ok()?))
        })
        .collect();
    Some(uids)
}

#[derive(Clone)]
pub struct RelayState {
    pub cfg: Arc<RelayConfig>,
    validator_replay: ReplayCache,
    miner_replay: ReplayCache,
    broker: Arc<Mutex<RelayBroker>>,
    roster: Arc<Mutex<MinerRoster>>,
}

impl RelayState {
    pub fn new(cfg: RelayConfig) -> Self {
        Self {
            cfg: Arc::new(cfg),
            validator_replay: ReplayCache::with_defaults(),
            miner_replay: ReplayCache::with_defaults(),
            broker: Arc::new(Mutex::new(RelayBroker::default())),
            roster: Arc::new(Mutex::new(MinerRoster::default())),
        }
    }

    /// UID the metagraph gives this hotkey. The file is read again only after it changed, and a
    /// missing or half-written file keeps the last good roster.
    fn roster_uid(&self, hotkey: &str) -> Option<i64> {
        let path = self.cfg.miner_roster_path.as_deref()?;
        let mut roster = self
            .roster
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let modified = std::fs::metadata(path).and_then(|m| m.modified()).ok();
        if modified.is_some() && modified != roster.modified {
            if let Some(uids) = read_roster(path) {
                *roster = MinerRoster { modified, uids };
            }
        }
        roster.uids.get(hotkey).copied()
    }

    fn miner_listed(&self, hotkey: &str) -> bool {
        self.cfg
            .miner_allowed_hotkeys
            .as_ref()
            .is_some_and(|set| set.contains(hotkey))
    }

    /// Refuse a miner that asks for the work of another UID.
    fn check_miner_uid(&self, hotkey: &str, uid: i64) -> Result<(), (StatusCode, Json<Value>)> {
        if self.cfg.miner_uid_bindings.is_empty() && self.cfg.miner_roster_path.is_none() {
            return Ok(());
        }
        let bound = self
            .cfg
            .miner_uid_bindings
            .get(hotkey)
            .copied()
            .or_else(|| self.roster_uid(hotkey));
        if bound == Some(uid) {
            return Ok(());
        }
        Err((
            StatusCode::FORBIDDEN,
            Json(json!({"detail": "Caller hotkey is not bound to requested miner uid"})),
        ))
    }
}

/// Canonical JSON bytes signed by validators for `POST /relay/enqueue` (M-2 parity).
/// Binds `target_uid`, `target_region`, effective `deadline_ms`, and `relay_id`.
#[allow(clippy::too_many_arguments)]
pub fn canonical_relay_enqueue_payload(
    synapse: &VantageProbeSynapse,
    target_uid: Option<i64>,
    target_region: &str,
    deadline_ms: u64,
    relay_id: &str,
    caller_hotkey: &str,
    timestamp_ms: i64,
    payload_digest_hex: &str,
) -> Vec<u8> {
    let val = json!({
        "action": "relay_enqueue",
        "caller_hotkey": caller_hotkey,
        "deadline_ms": deadline_ms,
        "nonce": synapse.nonce,
        "payload_digest": payload_digest_hex,
        "probe_tier": synapse.probe_tier,
        "relay_id": relay_id.trim(),
        "synapse_deadline_ms": synapse.deadline_ms,
        "target_region": target_region.trim().to_ascii_uppercase(),
        "target_uid": target_uid,
        "target_url": synapse.target_url,
        "task_id": synapse.task_id,
        "task_type": synapse.task_type,
        "timestamp_ms": timestamp_ms,
    });
    canonical_json_bytes(&val)
}

/// Canonical JSON bytes signed by miners for `POST /relay/pull`.
pub fn canonical_relay_pull_payload(
    uid: i64,
    region: &str,
    wait_ms: u64,
    nonce: &str,
    caller_hotkey: &str,
    timestamp_ms: i64,
) -> Vec<u8> {
    let val = json!({
        "action": "relay_pull",
        "caller_hotkey": caller_hotkey,
        "nonce": nonce,
        "region": region.trim().to_ascii_uppercase(),
        "timestamp_ms": timestamp_ms,
        "uid": uid,
        "wait_ms": wait_ms,
    });
    canonical_json_bytes(&val)
}

/// Canonical JSON bytes signed by miners for `POST /relay/submit`.
pub fn canonical_relay_submit_payload(
    uid: i64,
    task_id: &str,
    evidence_hash: &str,
    nonce: &str,
    caller_hotkey: &str,
    timestamp_ms: i64,
) -> Vec<u8> {
    let val = json!({
        "action": "relay_submit",
        "caller_hotkey": caller_hotkey,
        "evidence_hash": evidence_hash,
        "nonce": nonce,
        "task_id": task_id,
        "timestamp_ms": timestamp_ms,
        "uid": uid,
    });
    canonical_json_bytes(&val)
}

fn header_value(headers: &HeaderMap, name: &str) -> String {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn verify_caller_signature(
    headers: &HeaderMap,
    expected_nonce: &str,
    is_allowed: impl FnOnce(&str) -> bool,
    hmac_secret: Option<&[u8]>,
    replay_cache: &ReplayCache,
    build_msg: impl FnOnce(&str, i64) -> Vec<u8>,
) -> Result<String, (StatusCode, Json<Value>)> {
    let hotkey = header_value(headers, HDR_HOTKEY);
    let signature = header_value(headers, HDR_SIGNATURE);
    let ts_raw = header_value(headers, HDR_TIMESTAMP);
    let nonce = header_value(headers, HDR_NONCE);

    if hotkey.is_empty() || signature.is_empty() || ts_raw.is_empty() || nonce.is_empty() {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "unauthorised: missing caller credentials"})),
        ));
    }

    if !is_allowed(&hotkey) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "unauthorised: caller hotkey not authorised"})),
        ));
    }

    let ts: i64 = ts_raw.parse().map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "unauthorised: invalid timestamp"})),
        )
    })?;
    let now_ms = Utc::now().timestamp_millis();
    if now_ms.abs_diff(ts) > MAX_CLOCK_SKEW_MS as u64 {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "unauthorised: stale or future timestamp"})),
        ));
    }

    if expected_nonce.trim().is_empty() || nonce != expected_nonce {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "unauthorised: nonce mismatch"})),
        ));
    }

    let msg = build_msg(&hotkey, ts);
    if let Some(pk_bytes) = parse_ed25519_hotkey(&hotkey) {
        if !verify_ed25519_pk_hex(&hex::encode(pk_bytes), &msg, &signature) {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"detail": "unauthorised: invalid ed25519 signature"})),
            ));
        }
    } else if decode_ss58_pubkey(&hotkey).is_some() {
        let sig_hex = signature.trim();
        let sig_bytes =
            hex::decode(sig_hex.strip_prefix("0x").unwrap_or(sig_hex)).map_err(|_| {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"detail": "unauthorised: invalid sr25519 signature"})),
                )
            })?;
        if !verify_sr25519_ss58(&msg, &sig_bytes, &hotkey) {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"detail": "unauthorised: invalid sr25519 signature"})),
            ));
        }
    } else {
        let Some(secret) = hmac_secret else {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"detail": "unauthorised: hmac verifier not configured"})),
            ));
        };
        let Ok(expected_sig) = hmac_sha256_hex(secret, &msg) else {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"detail": "unauthorised: invalid hmac signature"})),
            ));
        };
        if !constant_time_eq_str(&expected_sig, &signature) {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({"detail": "unauthorised: invalid hmac signature"})),
            ));
        }
    }

    if !replay_cache.check_and_consume(&hotkey, &nonce, now_ms) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"detail": "unauthorised: nonce already used (replay)"})),
        ));
    }

    Ok(hotkey)
}

async fn relay_health(State(state): State<RelayState>) -> Json<Value> {
    let (pending_uid_tasks, pending_region_tasks, in_flight, uid_buckets, region_buckets) = {
        let mut guard = state
            .broker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.purge_expired(Instant::now());
        let uid_cnt: usize = guard.uid_queues.values().map(VecDeque::len).sum();
        let reg_cnt: usize = guard.region_queues.values().map(VecDeque::len).sum();
        (
            uid_cnt,
            reg_cnt,
            guard.in_flight.len(),
            guard.uid_notifiers.len(),
            guard.region_notifiers.len(),
        )
    };
    Json(json!({
        "status": "ok",
        "service": "vantage-relay",
        "auth_required": !state.cfg.allow_open,
        "max_pending_per_miner": state.cfg.max_pending_per_miner,
        "pending_uid_tasks": pending_uid_tasks,
        "pending_region_tasks": pending_region_tasks,
        "in_flight": in_flight,
        "uid_notifier_buckets": uid_buckets,
        "region_notifier_buckets": region_buckets,
    }))
}

async fn relay_enqueue(
    State(state): State<RelayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<VantageProbeSynapse>, (StatusCode, Json<Value>)> {
    if body.len() > MAX_RELAY_BODY_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"detail": "request body too large"})),
        ));
    }
    let req: RelayEnqueueRequest = serde_json::from_slice(&body).map_err(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"detail": format!("invalid json body: {e}")})),
        )
    })?;
    req.synapse.validate_required().map_err(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"detail": e.to_string()})),
        )
    })?;

    let raw_deadline = req
        .deadline_ms
        .unwrap_or_else(|| u64::try_from(req.synapse.deadline_ms.max(100)).unwrap_or(10_000));
    let deadline_ms = raw_deadline.clamp(MIN_ENQUEUE_DEADLINE_MS, MAX_ENQUEUE_DEADLINE_MS);
    let target_region = req
        .target_region
        .as_deref()
        .unwrap_or(&req.synapse.target_region)
        .trim()
        .to_ascii_uppercase();
    if req.target_uid.is_none() && target_region.is_empty() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"detail": "target_uid or target_region is required"})),
        ));
    }
    validate_canonical_region(&target_region)?;

    if !state.cfg.allow_open {
        let pd = payload_digest(&req.synapse.payload);
        verify_caller_signature(
            &headers,
            &req.synapse.nonce,
            |hotkey| {
                state
                    .cfg
                    .validator_allowed_hotkeys
                    .as_ref()
                    .is_some_and(|set| set.contains(hotkey))
            },
            state.cfg.validator_hmac_secret.as_deref(),
            &state.validator_replay,
            |hotkey, ts| {
                canonical_relay_enqueue_payload(
                    &req.synapse,
                    req.target_uid,
                    &target_region,
                    deadline_ms,
                    &state.cfg.relay_id,
                    hotkey,
                    ts,
                    &pd,
                )
            },
        )?;
    }

    let task_id = req.synapse.task_id.clone();
    let now = Instant::now();
    let expires_at = now + Duration::from_millis(deadline_ms);
    let (tx, rx) = oneshot::channel::<VantageProbeSynapse>();

    let notify_target = {
        let mut guard = state
            .broker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.purge_expired(now);

        if guard.in_flight.len() >= MAX_TOTAL_IN_FLIGHT {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({"detail": "relay in-flight capacity reached"})),
            ));
        }

        if guard.in_flight.contains_key(&task_id) {
            return Err((
                StatusCode::CONFLICT,
                Json(json!({"detail": "duplicate task_id already in flight"})),
            ));
        }

        let cap = state.cfg.max_pending_per_miner.max(1);
        let task = PendingTask {
            task_id: task_id.clone(),
            synapse: req.synapse,
            expires_at,
        };

        let notifier = if let Some(uid) = req.target_uid {
            let q = guard.uid_queues.entry(uid).or_default();
            if q.len() >= cap {
                return Err((
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({"detail": "pending queue full for target_uid"})),
                ));
            }
            q.push_back(task);
            guard.uid_notifiers.get(&uid).cloned()
        } else {
            let q = guard
                .region_queues
                .entry(target_region.clone())
                .or_default();
            if q.len() >= cap {
                return Err((
                    StatusCode::TOO_MANY_REQUESTS,
                    Json(json!({"detail": "pending queue full for target_region"})),
                ));
            }
            q.push_back(task);
            guard.region_notifiers.get(&target_region).cloned()
        };

        guard.in_flight.insert(
            task_id.clone(),
            InFlightEntry {
                tx: Some(tx),
                claimed_by_uid: None,
                claimed_by_hotkey: None,
                expires_at,
            },
        );
        notifier
    };

    if let Some(target) = notify_target {
        target.notify_one();
    }

    match tokio::time::timeout(Duration::from_millis(deadline_ms), rx).await {
        Ok(Ok(signed_synapse)) => Ok(Json(signed_synapse)),
        _ => {
            let mut guard = state
                .broker
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.in_flight.remove(&task_id);
            guard.purge_expired(Instant::now());
            Err((
                StatusCode::GATEWAY_TIMEOUT,
                Json(json!({"detail": "relay timed out waiting for miner worker response"})),
            ))
        }
    }
}

async fn relay_pull(
    State(state): State<RelayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<Value>), (StatusCode, Json<Value>)> {
    if body.len() > MAX_RELAY_BODY_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"detail": "request body too large"})),
        ));
    }
    let req: RelayPullRequest = serde_json::from_slice(&body).map_err(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"detail": format!("invalid json body: {e}")})),
        )
    })?;
    let wait_ms = req
        .wait_ms
        .unwrap_or(DEFAULT_PULL_WAIT_MS)
        .min(MAX_PULL_WAIT_MS);
    let mut region = req.region.trim().to_ascii_uppercase();
    validate_canonical_region(&region)?;

    let caller_hotkey = if state.cfg.allow_open {
        header_value(&headers, HDR_HOTKEY)
    } else {
        let hk = verify_caller_signature(
            &headers,
            &req.nonce,
            |hotkey| state.miner_listed(hotkey) || state.roster_uid(hotkey).is_some(),
            state.cfg.miner_hmac_secret.as_deref(),
            &state.miner_replay,
            |hotkey, ts| {
                canonical_relay_pull_payload(req.uid, &region, wait_ms, &req.nonce, hotkey, ts)
            },
        )?;
        state.check_miner_uid(&hk, req.uid)?;
        if let Some(bound_reg) = state.cfg.miner_region_bindings.get(&hk) {
            if !region.is_empty() && !bound_reg.trim().eq_ignore_ascii_case(&region) {
                return Err((
                    StatusCode::FORBIDDEN,
                    Json(json!({"detail": "Caller hotkey is not bound to requested region"})),
                ));
            }
        }
        // The relay cannot check a stranger's region, so a miner known only from the metagraph
        // gets the work addressed to its UID and none addressed to a whole region.
        if !state.miner_listed(&hk) {
            region.clear();
        }
        hk
    };
    let _open_pull = OpenPull::start(&state.broker, req.uid)?;

    let deadline = Instant::now() + Duration::from_millis(wait_ms);
    loop {
        let (maybe_task, uid_notify, reg_notify, renotify_uid, renotify_reg) = {
            let mut guard = state
                .broker
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(task) = guard.try_claim(req.uid, &region, &caller_hotkey) {
                // Re-notify if queues still have pending work so coalesced notify_one permits never stall waiters (M-3).
                let rn_u = if guard
                    .uid_queues
                    .get(&req.uid)
                    .is_some_and(|q| !q.is_empty())
                {
                    guard.uid_notifiers.get(&req.uid).cloned()
                } else {
                    None
                };
                let rn_r = if !region.is_empty()
                    && guard
                        .region_queues
                        .get(&region)
                        .is_some_and(|q| !q.is_empty())
                {
                    guard.region_notifiers.get(&region).cloned()
                } else {
                    None
                };
                (Some(task), None, None, rn_u, rn_r)
            } else {
                let u_n = guard.notifier_for_uid(req.uid)?;
                let r_n = if region.is_empty() {
                    None
                } else {
                    Some(guard.notifier_for_region(&region)?)
                };
                (None, Some(u_n), r_n, None, None)
            }
        };

        if let Some(n) = renotify_uid {
            n.notify_one();
        }
        if let Some(n) = renotify_reg {
            n.notify_one();
        }

        if let Some(task) = maybe_task {
            return Ok((
                StatusCode::OK,
                Json(json!({
                    "task_id": task.task_id,
                    "synapse": task.synapse,
                })),
            ));
        }

        let now = Instant::now();
        if wait_ms == 0 || now >= deadline {
            drop(uid_notify);
            drop(reg_notify);
            let mut guard = state
                .broker
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.purge_expired(Instant::now());
            return Ok((StatusCode::NO_CONTENT, Json(Value::Null)));
        }
        let remaining = deadline.saturating_duration_since(now);
        let u_notify = uid_notify.expect("uid notify");
        let timed_out = match reg_notify {
            Some(r_notify) => {
                tokio::select! {
                    _ = u_notify.notified() => false,
                    _ = r_notify.notified() => false,
                    _ = tokio::time::sleep(remaining) => true,
                }
            }
            None => {
                tokio::select! {
                    _ = u_notify.notified() => false,
                    _ = tokio::time::sleep(remaining) => true,
                }
            }
        };
        if timed_out {
            let mut guard = state
                .broker
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.purge_expired(Instant::now());
            return Ok((StatusCode::NO_CONTENT, Json(Value::Null)));
        }
    }
}

async fn relay_submit(
    State(state): State<RelayState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if body.len() > MAX_RELAY_BODY_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"detail": "request body too large"})),
        ));
    }
    let req: RelaySubmitRequest = serde_json::from_slice(&body).map_err(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"detail": format!("invalid json body: {e}")})),
        )
    })?;
    let task_id = req.synapse.task_id.trim().to_string();
    if task_id.is_empty() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({"detail": "synapse.task_id is required"})),
        ));
    }
    if let Some(resp_uid) = req.synapse.miner_uid {
        if resp_uid != req.uid {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({"detail": "synapse.miner_uid does not match submit uid"})),
            ));
        }
    }

    let evidence_hash = req.synapse.evidence_hash.as_deref().unwrap_or("");
    let caller_hotkey = if state.cfg.allow_open {
        header_value(&headers, HDR_HOTKEY)
    } else {
        let hk = verify_caller_signature(
            &headers,
            &req.nonce,
            |hotkey| state.miner_listed(hotkey) || state.roster_uid(hotkey).is_some(),
            state.cfg.miner_hmac_secret.as_deref(),
            &state.miner_replay,
            |hotkey, ts| {
                canonical_relay_submit_payload(
                    req.uid,
                    &task_id,
                    evidence_hash,
                    &req.nonce,
                    hotkey,
                    ts,
                )
            },
        )?;
        state.check_miner_uid(&hk, req.uid)?;
        hk
    };

    let sender = {
        let mut guard = state
            .broker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.purge_expired(Instant::now());
        let Some(entry) = guard.in_flight.get(&task_id) else {
            return Err((
                StatusCode::NOT_FOUND,
                Json(json!({"detail": "unknown or expired task_id"})),
            ));
        };
        if entry.claimed_by_uid != Some(req.uid) {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({"detail": "task_id is not owned by this miner uid"})),
            ));
        }
        if !state.cfg.allow_open {
            if let Some(ref owner_hk) = entry.claimed_by_hotkey {
                if owner_hk != &caller_hotkey {
                    return Err((
                        StatusCode::FORBIDDEN,
                        Json(json!({"detail": "task_id is not owned by this miner hotkey"})),
                    ));
                }
            }
        }
        let mut removed = guard.in_flight.remove(&task_id).expect("in_flight entry");
        guard.purge_expired(Instant::now());
        removed.tx.take()
    };

    match sender {
        Some(tx) => {
            if tx.send(req.synapse).is_ok() {
                Ok(Json(json!({"status": "delivered", "task_id": task_id})))
            } else {
                Err((
                    StatusCode::GONE,
                    Json(json!({"detail": "validator waiter already closed"})),
                ))
            }
        }
        None => Err((
            StatusCode::CONFLICT,
            Json(json!({"detail": "task_id already fulfilled"})),
        )),
    }
}

/// Build the Axum router for the CGNAT Outbound Relay service.
pub fn relay_router(cfg: RelayConfig) -> Router {
    let state = RelayState::new(cfg);
    Router::new()
        .route("/health", get(relay_health))
        .route("/relay/enqueue", post(relay_enqueue))
        .route("/relay/pull", post(relay_pull))
        .route("/relay/submit", post(relay_submit))
        .layer(DefaultBodyLimit::max(MAX_RELAY_BODY_BYTES))
        .with_state(state)
}

fn sign_outbound_headers(
    sr25519: Option<&Sr25519Signer>,
    keypair: Option<&HybridKeypair>,
    hmac_secret: Option<&[u8]>,
    hotkey_override: Option<&str>,
    nonce: &str,
    build_msg: impl FnOnce(&str, i64) -> Vec<u8>,
) -> Option<(String, String, String, String)> {
    let ts = Utc::now().timestamp_millis();
    // The relay verifies an SS58 hotkey by its own signature only, never by a shared secret.
    if let Some(signer) = sr25519 {
        let hk = signer.ss58().to_string();
        let sig = hex::encode(signer.sign(&build_msg(&hk, ts)));
        return Some((hk, sig, ts.to_string(), nonce.to_string()));
    }
    if let Some(kp) = keypair {
        let default_hk = kp.ed25519_hotkey();
        let hk = hotkey_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&default_hk)
            .to_string();
        let msg = build_msg(&hk, ts);
        let sig = kp.sign_raw_ed25519_hex(&msg);
        return Some((hk, sig, ts.to_string(), nonce.to_string()));
    }
    if let Some(sec) = hmac_secret {
        let hk = hotkey_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("vantage-relay-caller")
            .to_string();
        let msg = build_msg(&hk, ts);
        if let Ok(sig) = hmac_sha256_hex(sec, &msg) {
            return Some((hk, sig, ts.to_string(), nonce.to_string()));
        }
    }
    None
}

/// Build a proxy-bypassing HTTP client suitable for validator relay calls.
pub fn build_relay_http_client(timeout_secs: u64) -> Result<Client, String> {
    Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .build()
        .map_err(|e| format!("failed to build relay HTTP client: {e}"))
}

/// Validator helper: enqueue a `VantageProbeSynapse` challenge via `/relay/enqueue`
/// and await the miner's signed response.
#[allow(clippy::too_many_arguments)]
pub async fn enqueue_via_relay(
    client: &Client,
    relay_url: &str,
    synapse: &VantageProbeSynapse,
    target_uid: Option<i64>,
    target_region: Option<&str>,
    deadline_ms: Option<u64>,
    caller_keypair: Option<&HybridKeypair>,
    hmac_secret: Option<&[u8]>,
    caller_hotkey: Option<&str>,
) -> Result<VantageProbeSynapse, String> {
    enqueue_via_relay_with_id(
        client,
        relay_url,
        synapse,
        target_uid,
        target_region,
        deadline_ms,
        "",
        caller_keypair,
        hmac_secret,
        caller_hotkey,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn enqueue_via_relay_with_id(
    client: &Client,
    relay_url: &str,
    synapse: &VantageProbeSynapse,
    target_uid: Option<i64>,
    target_region: Option<&str>,
    deadline_ms: Option<u64>,
    relay_id: &str,
    caller_keypair: Option<&HybridKeypair>,
    hmac_secret: Option<&[u8]>,
    caller_hotkey: Option<&str>,
) -> Result<VantageProbeSynapse, String> {
    let base = relay_url.trim().trim_end_matches('/');
    let pd = payload_digest(&synapse.payload);
    let eff_region = target_region
        .unwrap_or(&synapse.target_region)
        .trim()
        .to_ascii_uppercase();
    let eff_deadline = deadline_ms
        .unwrap_or_else(|| u64::try_from(synapse.deadline_ms.max(100)).unwrap_or(10_000))
        .clamp(MIN_ENQUEUE_DEADLINE_MS, MAX_ENQUEUE_DEADLINE_MS);
    let body = RelayEnqueueRequest {
        target_uid,
        target_region: Some(eff_region.clone()),
        deadline_ms: Some(eff_deadline),
        synapse: synapse.clone(),
    };
    let mut req = client.post(format!("{base}/relay/enqueue")).json(&body);
    if let Some((hk, sig, ts, nonce)) = sign_outbound_headers(
        None,
        caller_keypair,
        hmac_secret,
        caller_hotkey,
        &synapse.nonce,
        |hotkey, timestamp_ms| {
            canonical_relay_enqueue_payload(
                synapse,
                target_uid,
                &eff_region,
                eff_deadline,
                relay_id,
                hotkey,
                timestamp_ms,
                &pd,
            )
        },
    ) {
        req = req
            .header(HDR_HOTKEY, hk)
            .header(HDR_SIGNATURE, sig)
            .header(HDR_TIMESTAMP, ts)
            .header(HDR_NONCE, nonce);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("relay enqueue request failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        let text = resp.text().await.unwrap_or_default();
        return Err(format!("relay enqueue HTTP {}: {text}", status.as_u16()));
    }
    resp.json::<VantageProbeSynapse>()
        .await
        .map_err(|e| format!("invalid relay enqueue response json: {e}"))
}

/// Caller helper for Bittensor mode: enqueue a challenge for one bound miner UID, signed with the
/// caller's sr25519 hotkey. Same canonical bytes as Python `sign_relay_enqueue`.
pub async fn enqueue_via_relay_sr25519(
    client: &Client,
    relay_url: &str,
    synapse: &VantageProbeSynapse,
    target_uid: i64,
    deadline_ms: u64,
    signer: &Sr25519Signer,
) -> Result<VantageProbeSynapse, String> {
    let base = relay_url.trim().trim_end_matches('/');
    let region = synapse.target_region.trim().to_ascii_uppercase();
    let deadline_ms = deadline_ms.clamp(MIN_ENQUEUE_DEADLINE_MS, MAX_ENQUEUE_DEADLINE_MS);
    let ts = Utc::now().timestamp_millis();
    let msg = canonical_relay_enqueue_payload(
        synapse,
        Some(target_uid),
        &region,
        deadline_ms,
        "",
        signer.ss58(),
        ts,
        &payload_digest(&synapse.payload),
    );
    let resp = client
        .post(format!("{base}/relay/enqueue"))
        .header(HDR_HOTKEY, signer.ss58())
        .header(HDR_SIGNATURE, hex::encode(signer.sign(&msg)))
        .header(HDR_TIMESTAMP, ts.to_string())
        .header(HDR_NONCE, &synapse.nonce)
        .json(&RelayEnqueueRequest {
            target_uid: Some(target_uid),
            target_region: Some(region),
            deadline_ms: Some(deadline_ms),
            synapse: synapse.clone(),
        })
        .send()
        .await
        .map_err(|e| format!("relay enqueue request failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("relay enqueue HTTP {}", status.as_u16()));
    }
    resp.json::<VantageProbeSynapse>()
        .await
        .map_err(|e| format!("invalid relay enqueue response json: {e}"))
}

/// Miner helper: execute one outbound long-poll cycle (`/relay/pull` -> `handle_synapse` -> `/relay/submit`).
pub async fn run_relay_worker_once(
    client: &Client,
    cfg: &MinerConfig,
    relay_url: &str,
    wait_ms: u64,
    relay_hmac_secret: Option<&[u8]>,
) -> Result<Option<VantageProbeSynapse>, String> {
    let base = relay_url.trim().trim_end_matches('/');
    let pull_nonce = Uuid::new_v4().simple().to_string();
    let eff_wait = wait_ms.min(MAX_PULL_WAIT_MS);
    let pull_body = RelayPullRequest {
        uid: cfg.uid,
        region: cfg.region.clone(),
        wait_ms: Some(eff_wait),
        nonce: pull_nonce.clone(),
    };

    let eff_hmac = relay_hmac_secret.or(cfg.caller_hmac_secret.as_deref());
    let mut pull_req = client.post(format!("{base}/relay/pull")).json(&pull_body);
    if let Some((hk, sig, ts, nonce)) = sign_outbound_headers(
        cfg.sr25519_signer.as_deref(),
        cfg.keypair.as_deref(),
        eff_hmac,
        cfg.hotkey.as_deref(),
        &pull_nonce,
        |hotkey, timestamp_ms| {
            canonical_relay_pull_payload(
                cfg.uid,
                &cfg.region,
                eff_wait,
                &pull_nonce,
                hotkey,
                timestamp_ms,
            )
        },
    ) {
        pull_req = pull_req
            .header(HDR_HOTKEY, hk)
            .header(HDR_SIGNATURE, sig)
            .header(HDR_TIMESTAMP, ts)
            .header(HDR_NONCE, nonce);
    }

    let pull_resp = pull_req
        .send()
        .await
        .map_err(|e| format!("relay pull failed: {e}"))?;
    if pull_resp.status() == StatusCode::NO_CONTENT {
        return Ok(None);
    }
    if !pull_resp.status().is_success() {
        let code = pull_resp.status().as_u16();
        let text = pull_resp.text().await.unwrap_or_default();
        return Err(format!("relay pull HTTP {code}: {text}"));
    }
    let pulled: RelayPullResponse = pull_resp
        .json()
        .await
        .map_err(|e| format!("invalid relay pull json: {e}"))?;

    let handled = handle_synapse(cfg, pulled.synapse).await;
    let submit_nonce = Uuid::new_v4().simple().to_string();
    let ev_hash = handled.evidence_hash.as_deref().unwrap_or("");
    let submit_body = RelaySubmitRequest {
        uid: cfg.uid,
        nonce: submit_nonce.clone(),
        synapse: handled.clone(),
    };
    let mut submit_req = client
        .post(format!("{base}/relay/submit"))
        .json(&submit_body);
    if let Some((hk, sig, ts, nonce)) = sign_outbound_headers(
        cfg.sr25519_signer.as_deref(),
        cfg.keypair.as_deref(),
        eff_hmac,
        cfg.hotkey.as_deref(),
        &submit_nonce,
        |hotkey, timestamp_ms| {
            canonical_relay_submit_payload(
                cfg.uid,
                &handled.task_id,
                ev_hash,
                &submit_nonce,
                hotkey,
                timestamp_ms,
            )
        },
    ) {
        submit_req = submit_req
            .header(HDR_HOTKEY, hk)
            .header(HDR_SIGNATURE, sig)
            .header(HDR_TIMESTAMP, ts)
            .header(HDR_NONCE, nonce);
    }

    let submit_resp = submit_req
        .send()
        .await
        .map_err(|e| format!("relay submit failed: {e}"))?;
    if !submit_resp.status().is_success() {
        let code = submit_resp.status().as_u16();
        let text = submit_resp.text().await.unwrap_or_default();
        return Err(format!("relay submit HTTP {code}: {text}"));
    }

    Ok(Some(handled))
}

/// Run an outbound CGNAT pull-worker loop until Ctrl+C or `max_tasks` handled.
pub async fn run_relay_worker(
    cfg: MinerConfig,
    relay_url: String,
    wait_ms: u64,
    relay_hmac_secret: Option<Vec<u8>>,
    max_tasks: Option<usize>,
) -> Result<usize, String> {
    let client = Client::builder()
        .no_proxy()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_millis(
            wait_ms.min(MAX_PULL_WAIT_MS) + 15_000,
        ))
        .build()
        .map_err(|e| format!("failed to build relay HTTP client: {e}"))?;

    let mut completed = 0usize;
    loop {
        if let Some(limit) = max_tasks {
            if completed >= limit {
                return Ok(completed);
            }
        }
        match run_relay_worker_once(
            &client,
            &cfg,
            &relay_url,
            wait_ms,
            relay_hmac_secret.as_deref(),
        )
        .await
        {
            Ok(Some(_)) => {
                completed += 1;
            }
            Ok(None) => {}
            Err(err) => {
                tracing::warn!("relay worker poll error: {err}");
                let refused = err.contains("HTTP 401") || err.contains("HTTP 403");
                tokio::time::sleep(if refused {
                    REFUSED_RETRY
                } else {
                    Duration::from_millis(500)
                })
                .await;
            }
        }
    }
}
